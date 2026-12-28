'use strict';

// ---------------- 密码工具箱 · 密码消息语法（PKCS#7 / CMS）解析页（page-pkcs7） ----------------
// RFC 2315 / RFC 5652 ContentInfo 结构解析（依赖 asn1.js：asn1ParseTlv / asn1DecodeOid / asn1OidName）。
// ContentInfo ::= SEQ { contentType OID, content [0] EXPLICIT OPTIONAL }
// 解析 signedData / envelopedData / digestedData / encryptedData / data 五类，
// 展开签名者信息（含 signedAttrs 的 contentType/messageDigest/signingTime）、收件人信息与证书统计。

function p7Content(node) { return node.rawBytes.slice(node.headerLen); }

// PEM / Base64 / Hex 自适应 → 字节
function p7InputToBytes(raw) {
    // 按用户手工选择的格式（pem/base64/hex）严格解码，不做自适应
    var fmt = moRadio('p7-fmt');
    var s = (raw || '').trim();
    if (!s) throw new Error('请粘贴 PKCS#7 / CMS 内容');
    if (fmt === 'pem') {
        var pm = s.match(/-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/);
        if (!pm) throw new Error('所选格式为 PEM，但内容缺少 -----BEGIN/END 头');
        var bin = atob(pm[1].replace(/\s+/g, ''));
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    if (fmt === 'base64') {
        var b = s.replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('所选格式为 Base64，但内容不合法（需 4 倍长）');
        var bin2 = atob(b);
        var out2 = new Uint8Array(bin2.length);
        for (var j = 0; j < bin2.length; j++) out2[j] = bin2.charCodeAt(j);
        return out2;
    }
    var h = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(h) || h.length % 2 !== 0) throw new Error('所选格式为 Hex，但内容不合法（需偶长十六进制）');
    var out3 = new Uint8Array(h.length / 2);
    for (var k = 0; k < out3.length; k++) out3[k] = parseInt(h.substr(k * 2, 2), 16);
    return out3;
}

function p7Hex(bytes, max) {
    var s = Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
    return max && s.length > max ? s.slice(0, max) + '…(共 ' + bytes.length + ' 字节)' : s;
}

function p7Oid(node) {
    var dot = asn1DecodeOid(p7Content(node));
    var name = asn1OidName(dot);
    return name ? dot + '（' + name + '）' : dot;
}

function p7Int(node) {
    var c = p7Content(node);
    var v = 0n;
    for (var i = 0; i < c.length; i++) v = v * 256n + BigInt(c[i]);
    return v.toString(10);
}

// 解析 IssuerAndSerialNumber（SEQ { Name, serial INTEGER }）
function p7IssuerSerial(node) {
    if (!node || node.tagFirst !== 0x30 || node.children.length < 2) return '格式异常';
    var serial = p7Int(node.children[1]);
    return '颁发者 DN 字节数 ' + p7Content(node.children[0]).length + '，序列号 ' + serial;
}

// 解析签名属性集合 SET OF SEQ { type OID, values SET }
function p7Attrs(setNode, rows) {
    (setNode.children || []).forEach(function (attr) {
        if (attr.tagFirst !== 0x30 || attr.children.length < 2) return;
        var dot = asn1DecodeOid(p7Content(attr.children[0]));
        var name = asn1OidName(dot) || dot;
        var val = p7Hex(p7Content(attr.children[1]), 64);
        if (dot === '1.2.840.113549.1.9.5') { // signingTime：值为 UTCTime/GeneralizedTime
            var vs = attr.children[1];
            var t = (vs.children && vs.children[0]) ? asn1FormatTime(p7Content(vs.children[0])) : val;
            val = t;
        } else if (dot === '1.2.840.113549.1.9.3') { // contentType：值为 OID
            var vo = attr.children[1];
            if (vo.children && vo.children[0]) val = p7Oid(vo.children[0]);
        }
        rows.push(['属性 ' + name, val]);
    });
}

// 解析单个 SignerInfo
function p7SignerInfo(node, rows) {
    var kids = node.children || [];
    rows.push(['── 签名者', '']);
    if (kids[0] && kids[0].tagFirst === 0x02) rows.push(['版本', p7Int(kids[0])]);
    var idx = 1;
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['标识（颁发者+序列号）', p7IssuerSerial(kids[idx])]); idx++; }
    else if (kids[idx] && kids[idx].tagFirst === 0x80) { rows.push(['标识（SKI）', p7Hex(p7Content(kids[idx]), 32)]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['摘要算法', p7Oid(kids[idx].children[0])]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0xA0) { // signedAttrs [0] IMPLICIT SET
        rows.push(['签名属性', (kids[idx].children || []).length + ' 项']);
        p7Attrs(kids[idx], rows);
        idx++;
    }
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['签名算法', p7Oid(kids[idx].children[0])]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x04) { rows.push(['签名值', p7Hex(p7Content(kids[idx]), 64)]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x81) rows.push(['未签名属性', (kids[idx].children || []).length + ' 项']);
}

// 按内容类型分派解析
function p7ParseContent(ctDot, contentNode, rows) {
    if (contentNode.children.length === 0) { rows.push(['内容', '（缺席 data 形式：内容外置）']); return; }
    var inner = contentNode.children[0];
    if (ctDot === '1.2.840.113549.1.7.1') { // data
        rows.push(['data 内容', p7Hex(p7Content(inner), 128)]);
        return;
    }
    if (inner.tagFirst !== 0x30) { rows.push(['内容', '结构异常（顶层非 SEQUENCE）']); return; }
    var kids = inner.children;
    var idx = 0;
    if (kids[idx] && kids[idx].tagFirst === 0x02) { rows.push(['版本', p7Int(kids[idx])]); idx++; }

    if (ctDot === '1.2.840.113549.1.7.2') { // signedData
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // digestAlgorithms SET
            var algs = (kids[idx].children || []).map(function (a) { return p7Oid(a.children[0]); });
            rows.push(['摘要算法集合', algs.join('、')]);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0x30) { // encapContentInfo
            var enc = kids[idx];
            rows.push(['内嵌内容类型', p7Oid(enc.children[0])]);
            if (enc.children[1] && enc.children[1].tagFirst === 0xA0 && enc.children[1].children.length) {
                rows.push(['内嵌内容', p7Hex(p7Content(enc.children[1].children[0]), 96)]);
            } else rows.push(['内嵌内容', '（外置/分离形式 detached）']);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0xA0) { // certificates [0]
            rows.push(['证书', (kids[idx].children || []).length + ' 张']);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0xA1) idx++; // crls [1] 跳过统计
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // signerInfos SET
            var signers = kids[idx].children || [];
            rows.push(['签名者数量', signers.length + ' 个']);
            signers.forEach(function (si) { p7SignerInfo(si, rows); });
        }
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.3' || ctDot === '1.2.840.113549.1.7.4') { // enveloped / signedAndEnveloped
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // recipientInfos SET
            var rcpts = kids[idx].children || [];
            rows.push(['收件人数量', rcpts.length + ' 个']);
            rcpts.forEach(function (ri) {
                if (ri.tagFirst !== 0x30) return;
                var rk = ri.children || [];
                rows.push(['── 收件人', '']);
                var j = 0;
                if (rk[j] && rk[j].tagFirst === 0x02) { rows.push(['版本', p7Int(rk[j])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x30) { rows.push(['标识', p7IssuerSerial(rk[j])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x30) { rows.push(['密钥加密算法', p7Oid(rk[j].children[0])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x04) rows.push(['加密密钥', p7Hex(p7Content(rk[j]), 48)]);
            });
            idx++;
        }
        if (ctDot === '1.2.840.113549.1.7.4' && kids[idx] && kids[idx].tagFirst === 0x31) idx++; // signedAndEnveloped 的 digestAlgorithms
        if (kids[idx] && kids[idx].tagFirst === 0x30) { // encryptedContentInfo
            var eci = kids[idx];
            rows.push(['内容类型', p7Oid(eci.children[0])]);
            if (eci.children[1] && eci.children[1].tagFirst === 0x30) {
                rows.push(['内容加密算法', p7Oid(eci.children[1].children[0])]);
            }
            if (eci.children[2] && eci.children[2].tagFirst === 0x80) {
                rows.push(['密文', p7Hex(p7Content(eci.children[2]), 96)]);
            } else rows.push(['密文', '（外置/可选缺席）']);
            idx++;
        }
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.5') { // digestedData
        if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['摘要算法', p7Oid(kids[idx].children[0])]); idx++; }
        if (kids[idx] && kids[idx].tagFirst === 0x30) {
            rows.push(['内嵌内容类型', p7Oid(kids[idx].children[0])]);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0x04) rows.push(['摘要值', p7Hex(p7Content(kids[idx]), 96)]);
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.6') { // encryptedData
        if (kids[idx] && kids[idx].tagFirst === 0x30) {
            rows.push(['内容类型', p7Oid(kids[idx].children[0])]);
            if (kids[idx].children[1]) rows.push(['内容加密算法', p7Oid(kids[idx].children[1].children[0])]);
            if (kids[idx].children[2] && kids[idx].children[2].tagFirst === 0x80) {
                rows.push(['密文', p7Hex(p7Content(kids[idx].children[2]), 96)]);
            }
        }
        return;
    }
    rows.push(['内容', '未支持的内容类型，仅列出顶层结构']);
}

// 主解析
function p7Parse() {
    var outEl = document.getElementById('p7-out');
    var raw = document.getElementById('p7-in').value.trim();
    if (!raw) { outEl.textContent = '请粘贴 PKCS#7 / CMS 内容'; return; }
    try {
        var bytes = p7InputToBytes(raw);
        var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
        if (root.tagFirst !== 0x30 || root.children.length < 1) throw new Error('顶层应为 ContentInfo SEQUENCE');
        var ctDot = asn1DecodeOid(p7Content(root.children[0]));
        var rows = [['内容类型', p7Oid(root.children[0])]];
        if (root.children.length > 1) {
            var contentNode = root.children[1];
            if (contentNode.tagFirst !== 0xA0) throw new Error('content 应为 [0] 构造标签');
            p7ParseContent(ctDot, contentNode, rows);
        } else {
            rows.push(['内容', '（缺席，detached 形式）']);
        }
        // 渲染
        outEl.innerHTML = '';
        rows.forEach(function (pair) {
            var d1 = document.createElement('div');
            d1.style.cssText = 'margin-bottom:6px;';
            var b1 = document.createElement('b');
            b1.textContent = pair[0] + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(pair[1]));
            outEl.appendChild(d1);
        });
        showNotification('PKCS#7 解析完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

function p7Clear() {
    document.getElementById('p7-in').value = '';
    document.getElementById('p7-out').textContent = '粘贴内容后点击解析';
}

// ============================================================
// 以下为 page-pkcs7 扩展功能（追加实现，不改动上方解析函数）：
//   封装签名（SignedData）/ 解封验签 / 数字信封（EnvelopedData，多接收者）/
//   解封 / 签名+信封 组合 / 加密数据（EncryptedData，口令 PBKDF2）
// 依赖（页面运行时全局可用，均为 index.html 已加载文件）：
//   asn1.js（asn1ParseTlv / asn1DecodeOid）、gmsm.js（gmDerTlv / gmHexToBytes /
//   gmBytesToHex / gmUtf8ToBytes / gmBase64ToBytes）、keytool.js（ktOidToDerContent /
//   ktParsePrivateKey）、rsatool.js（rsaParseSpki / rsaParsePkcs8Priv /
//   rsaPkcs1EncryptCore / rsaPkcs1DecryptCore / rsaSignCore / rsaVerifyCore）、
//   sm2curve.js（SM2_N / sm2cMul / sm2cIsInf）、sm2k.js（sk2ParsePub /
//   sk2EncryptWithK / sk2ParseCipherBytes / sk2RecoverWithPoint）、
//   vendor/sm-crypto.js（smCrypto.sm2 / smCrypto.sm4）、aes.js（aesEncryptCore /
//   aesDecryptCore / aesPbkdf2Core）、mathops.js（moRadio）、app.js（showNotification）
// ============================================================

// ---------- CMS 使用的 OID 常量（GM/T 0006 / RFC 5652） ----------
var PK7_OID = {
    data: '1.2.840.113549.1.7.1',            // id-data
    signedData: '1.2.840.113549.1.7.2',      // id-signedData
    envelopedData: '1.2.840.113549.1.7.3',   // id-envelopedData
    encryptedData: '1.2.840.113549.1.7.6',   // id-encryptedData
    sha256: '2.16.840.1.101.3.4.2.1',        // SHA-256 摘要
    sm3: '1.2.156.10197.1.401',              // SM3 摘要（GM/T 0006）
    sm4Cbc: '1.2.156.10197.1.104.2',         // SM4-CBC（GM/T 0006）
    aes128Cbc: '2.16.840.1.101.3.4.1.2',     // aes128-CBC
    sm2Sign: '1.2.156.10197.1.501',          // SM2-1 with SM3 签名（GM/T 0006）
    sm2Enc: '1.2.156.10197.1.301',           // SM2 公钥加密（GM/T 0010 密钥加密算法）
    sha256Rsa: '1.2.840.113549.1.1.11',      // sha256WithRSAEncryption
    rsaEncryption: '1.2.840.113549.1.1.1',   // rsaEncryption（RSA 密钥加密）
    pbkdf2: '1.2.840.113549.1.5.12'          // PBKDF2（EncryptedData 口令派生）
};

// SM2 签名 ZA 预处理的默认 UserId（GM/T 0009 / GB/T 32918 惯例值）
var PK7_SM2_USERID = '1234567812345678';

// ---------- DER TLV 编码（复用 gmsm.js 的 gmDerTlv + keytool.js 的 OID 编码） ----------

// 子节点 TLV 数组拼接为纯字节数组（gmDerTlv 要求内容为普通数组）
function pk7Join(parts) {
    var out = [];
    parts.forEach(function (p) {
        for (var i = 0; i < p.length; i++) out.push(p[i] & 0xff);
    });
    return out;
}

function pk7Seq(parts) { return gmDerTlv(0x30, pk7Join(parts)); }
function pk7Set(parts) { return gmDerTlv(0x31, pk7Join(parts)); }
function pk7Octet(bytes) { return gmDerTlv(0x04, pk7Join([bytes])); }
function pk7Null() { return gmDerTlv(0x05, []); }
// 构造上下文标签 [n] EXPLICIT（0xA0|n，内容为完整 TLV，如 eContent / certificates）
function pk7Ctx(n, parts) { return gmDerTlv(0xa0 | n, pk7Join(parts)); }
// 原始上下文标签 [n] IMPLICIT 原始类型（0x80|n，如 encryptedContent）
function pk7CtxPrim(n, bytes) { return gmDerTlv(0x80 | n, pk7Join([bytes])); }
function pk7Oid(dot) { return gmDerTlv(0x06, ktOidToDerContent(dot)); }

// 小整数 → DER INTEGER TLV（version / 迭代次数等；大端，0 也输出单字节 0）
function pk7IntSmall(n) {
    var bytes = [];
    var v = n;
    do { bytes.unshift(v & 0xff); v = Math.floor(v / 256); } while (v > 0);
    return gmDerTlv(0x02, bytes);
}

// 算法标识 AlgorithmIdentifier ::= SEQ { OID, params 可选 }（digestOid 为 sha256 时带 NULL 参数）
function pk7AlgId(oid, withNull) {
    return pk7Seq([pk7Oid(oid)].concat(withNull ? [pk7Null()] : []));
}

// 字节 → Base64（gmBytesToBase64）与 PEM（复用 keyconvert.js 的 kcPem）
function pk7BytesToB64(bytes) { return gmBytesToBase64(pk7Join([bytes])); }

// ---------- 输入解码（显式格式单选，全站去自适应原则） ----------

// raw 文本按 fmt（pem/base64/hex）严格解码为字节数组；what 用于错误提示
function pk7TextToBytes(raw, fmt, what) {
    var s = (raw || '').trim();
    if (!s) throw new Error('请输入' + what);
    if (fmt === 'pem') {
        var pm = s.match(/-----BEGIN [A-Z0-9 ]+-----([A-Za-z0-9+/=\s]+)-----END [A-Z0-9 ]+-----/);
        if (!pm) throw new Error('所选格式为 PEM，但缺少 -----BEGIN/END 头');
        return gmBase64ToBytes(pm[1].replace(/\s+/g, ''));
    }
    if (fmt === 'base64') return gmBase64ToBytes(s.replace(/\s+/g, ''));
    var h = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(h) || h.length % 2 !== 0) {
        throw new Error('所选格式为 Hex，但内容不合法（需偶长十六进制）');
    }
    return gmHexToBytes(h);
}

// 消息输入：utf8 / hex 两种显式格式
function pk7MsgToBytes(raw, fmt, what) {
    var s = (raw || '');
    if (!s.trim()) throw new Error('请输入' + what);
    if (fmt === 'hex') {
        var h = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
        if (!/^[0-9a-fA-F]+$/.test(h) || h.length % 2 !== 0) {
            throw new Error('消息格式为 Hex，但内容不合法（需偶长十六进制）');
        }
        return gmHexToBytes(h);
    }
    return gmUtf8ToBytes(s);
}

// 随机字节（crypto.getRandomValues）
function pk7RandBytes(n) {
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return Array.prototype.slice.call(b);
}

// SM2 信封随机数 k：32 字节随机且在 [1, n-1]（几乎不会触界，保守循环）
function pk7RandKBig() {
    for (;;) {
        var hex = p7Hex(pk7RandBytes(32));
        var k = BigInt('0x' + hex);
        if (k >= 1n && k < SM2_N) return k;
    }
}

// ---------- 证书解析（提取 SPKI / issuer DN / serial，供 IssuerAndSerialNumber） ----------

// 证书 DER → { kind:'sm2'|'rsa', pub130（SM2 130 位 Hex）, rsaParts, spkiRaw, issuerRaw, serialRaw, certDer }
function pk7ParseCert(derBytes) {
    var arr = pk7Join([derBytes]);
    var root = asn1ParseTlv(arr, 0, arr.length, 0);
    if (root.tagFirst !== 0x30 || !root.children || root.children.length < 3) {
        throw new Error('不是合法的 X.509 证书结构（顶层应为 Certificate SEQUENCE）');
    }
    var tbs = root.children[0];
    if (tbs.tagFirst !== 0x30) throw new Error('证书缺少 tbsCertificate SEQUENCE');
    var kids = tbs.children;
    var i = 0;
    if (kids[i] && kids[i].tagFirst === 0xa0) i++; // version [0] 可选
    if (kids[i] === undefined || kids[i].tagFirst !== 0x02) throw new Error('证书缺少 serialNumber');
    var serialRaw = kids[i++].rawBytes;
    i++; // signature 算法标识
    if (kids[i] === undefined || kids[i].tagFirst !== 0x30) throw new Error('证书缺少 issuer');
    var issuerRaw = kids[i++].rawBytes;
    i++; // validity
    i++; // subject
    if (kids[i] === undefined || kids[i].tagFirst !== 0x30) throw new Error('证书缺少 subjectPublicKeyInfo');
    var spki = kids[i];
    // 公钥算法判定
    var algKids = spki.children && spki.children[0] && spki.children[0].children;
    if (!algKids || algKids.length < 1 || algKids[0].tagFirst !== 0x06) {
        throw new Error('subjectPublicKeyInfo 缺少算法标识 OID');
    }
    var algOid = asn1DecodeOid(p7Content(algKids[0]));
    var bitNode = spki.children[1];
    if (!bitNode || bitNode.tagFirst !== 0x03) throw new Error('公钥应为 BIT STRING');
    var keyBytes = p7Content(bitNode).slice(1); // 去掉未用位数字节
    var cert = {
        kind: '', pub130: '', rsaParts: null,
        spkiRaw: spki.rawBytes, issuerRaw: issuerRaw, serialRaw: serialRaw,
        certDer: root.rawBytes, algOid: algOid
    };
    if (algOid === PK7_OID.sm2Enc || algOid === '1.2.840.10045.2.1') {
        // SM2 / EC 公钥：BIT STRING 内容为 04||x(32)||y(32) → 130 位 Hex
        cert.kind = 'sm2';
        cert.pub130 = p7Hex(keyBytes);
        if (!/^04[0-9a-f]{128}$/.test(cert.pub130)) {
            throw new Error('证书公钥不是 65 字节非压缩 EC 点（04 开头）');
        }
    } else if (algOid === PK7_OID.rsaEncryption) {
        cert.kind = 'rsa';
        cert.rsaParts = rsaParseSpki(cert.spkiRaw);
    } else {
        throw new Error('证书公钥算法不支持（OID ' + algOid + '，仅支持 SM2 / RSA）');
    }
    return cert;
}

// 公钥输入（证书 PEM/DER、SPKI 公钥或裸 SM2 130 位 Hex 点）→ 与 pk7ParseCert 同构对象
function pk7PubFromBytes(bytes) {
    var arr = pk7Join([bytes]);
    // 裸 SM2 公钥点：65 字节 04 开头（130 位 Hex 输入），直接构 SM2 公钥对象
    if (arr.length === 65 && arr[0] === 0x04) {
        return { kind: 'sm2', pub130: p7Hex(arr), rsaParts: null, spkiRaw: null, issuerRaw: null, serialRaw: null, certDer: null, algOid: PK7_OID.sm2Enc };
    }
    var root = asn1ParseTlv(arr, 0, arr.length, 0);
    if (root.tagFirst !== 0x30) throw new Error('公钥/证书输入顶层应为 SEQUENCE');
    var childCount = root.children.length;
    var isCert = childCount >= 3 && root.children[0].tagFirst === 0x30 && root.children[2].tagFirst === 0x03;
    var spkiRaw = isCert ? pk7ParseCert(arr).spkiRaw : root.rawBytes;
    if (isCert) return pk7ParseCert(arr);
    // SPKI 形态：直接解析算法与公钥
    var algKids = root.children[0].children;
    var algOid = asn1DecodeOid(p7Content(algKids[0]));
    var bit = root.children[1];
    if (bit.tagFirst !== 0x03) throw new Error('公钥应为 BIT STRING');
    var keyBytes = p7Content(bit).slice(1);
    var out = { kind: '', pub130: '', rsaParts: null, spkiRaw: root.rawBytes, issuerRaw: null, serialRaw: null, certDer: null, algOid: algOid };
    if (algOid === PK7_OID.sm2Enc || algOid === '1.2.840.10045.2.1') {
        out.kind = 'sm2';
        out.pub130 = p7Hex(keyBytes);
        if (!/^04[0-9a-f]{128}$/.test(out.pub130)) throw new Error('SM2 公钥不是 65 字节非压缩点（04 开头 130 位 Hex）');
    } else if (algOid === PK7_OID.rsaEncryption) {
        out.kind = 'rsa';
        out.rsaParts = rsaParseSpki(root.rawBytes);
    } else {
        throw new Error('公钥算法不支持（OID ' + algOid + '）');
    }
    return out;
}

// ---------- 私钥解析 ----------

// SM2 私钥：64 位 Hex 直读，或 PKCS#8/SEC1 PEM（首个 04 20 头后 32 字节，与 SM2 页同口径）
function pk7Sm2Priv(text, fmt) {
    var dHex;
    if (fmt === 'hex') {
        var h = (text || '').trim().replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
        if (!/^[0-9a-fA-F]{64}$/.test(h)) throw new Error('SM2 私钥 Hex 须为 64 位十六进制');
        dHex = h.toLowerCase();
    } else {
        var der = pk7TextToBytes(text, 'pem', 'SM2 私钥');
        var found = null;
        for (var i = 0; i + 33 < der.length; i++) {
            if (der[i] === 0x04 && der[i + 1] === 0x20) { found = i; break; }
        }
        if (found === null) throw new Error('不是有效的 PKCS#8/SEC1 SM2 私钥（未找到 32 字节私钥段）');
        dHex = p7Hex(der.slice(found + 2, found + 34));
    }
    var d = BigInt('0x' + dHex);
    if (d < 1n || d >= SM2_N) throw new Error('SM2 私钥须在 [1, n-1] 范围内');
    return { dHex: dHex };
}

// RSA 私钥：PKCS#8 / PKCS#1 PEM（或 Base64 DER）→ rsaParsePkcs8Priv
function pk7RsaPriv(text) {
    var der = pk7TextToBytes(text, 'pem', 'RSA 私钥');
    return rsaParsePkcs8Priv(der);
}

// ---------- SM2 任意字节加解密（信封会话密钥传输用） ----------

// SM2 公钥加密任意字节：C1C3C2 裸密文（不含 04 前缀），返回字节数组
function pk7Sm2EncryptKey(pub130, keyBytes) {
    var pt = sk2ParsePub(pub130);
    var hex = sk2EncryptWithK(pt, pk7RandKBig(), Array.from(keyBytes), 'c1c3c2');
    return gmHexToBytes(hex);
}

// SM2 私钥解密任意字节（C1C3C2 裸密文），C3 校验失败抛错
function pk7Sm2DecryptBytes(dHex, cipherBytes) {
    var arr = Array.from(cipherBytes);
    if (arr.length >= 65 && arr[0] === 0x04) arr = arr.slice(1); // 容错：去 04 前缀
    var pc = sk2ParseCipherBytes(arr, 'c1c3c2');
    var P2 = sm2cMul(BigInt('0x' + dHex), pc.c1);
    if (sm2cIsInf(P2)) throw new Error('SM2 解密失败：[d]C1 为无穷远点');
    var rec = sk2RecoverWithPoint(P2, pc.c2bytes);
    if (rec.c3hex !== pc.c3hex) throw new Error('SM2 解密失败：C3 校验不符（私钥不匹配或密文损坏）');
    return rec.plain;
}

// ---------- 封装签名（SignedData） ----------

// IssuerAndSerialNumber ::= SEQ { issuer Name（证书原样拷贝）, serialNumber INTEGER }
function pk7IssuerSerial(cert) {
    return pk7Seq([Array.from(cert.issuerRaw), Array.from(cert.serialRaw)]);
}

// 计算签名：SM2 → SM3+SM2 签名（GM/T 0009：SEQ{r,s} DER）；RSA → RSASSA-PKCS1-v1_5-SHA256
async function pk7MakeSignature(msgBytes, kind, priv) {
    if (kind === 'sm2') {
        var sigHex = smCrypto.sm2.doSignature(Array.from(msgBytes), priv.dHex,
            { der: true, hash: true, userId: PK7_SM2_USERID });
        return { digestOid: PK7_OID.sm3, sigOid: PK7_OID.sm2Sign, sigBytes: gmHexToBytes(sigHex) };
    }
    if (kind === 'rsa') {
        var sig = await rsaSignCore(priv.privPkcs8,
            { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, Array.from(msgBytes));
        return { digestOid: PK7_OID.sha256, sigOid: PK7_OID.sha256Rsa, sigBytes: sig };
    }
    throw new Error('未知签名者类型：' + kind);
}

// 组装 ContentInfo{contentType=signedData, DER}：
//   SignedData ::= SEQ { version=1, digestAlgorithms SET, encapContentInfo,
//                        certificates [0] IMPLICIT SET, signerInfos SET }
//   SignerInfo ::= SEQ { version=1, IssuerAndSerialNumber, digestAlgorithm,
//                        signatureAlgorithm, signature OCTET STRING }
// （无 signedAttrs：签名直接作用于内容，RFC 5652 §5.4 合法形态）
async function pk7BuildSignedData(msgBytes, cert, kind, priv) {
    var sig = await pk7MakeSignature(msgBytes, kind, priv);
    if (sig.digestOid === PK7_OID.sm3 && cert.kind !== 'sm2') {
        throw new Error('摘要算法为 SM3（SM2 签名），但签名证书不是 SM2 证书');
    }
    if (sig.digestOid === PK7_OID.sha256 && cert.kind !== 'rsa') {
        throw new Error('摘要算法为 SHA-256（RSA 签名），但签名证书不是 RSA 证书');
    }
    var signerInfo = pk7Seq([
        pk7IntSmall(1),
        pk7IssuerSerial(cert),
        pk7AlgId(sig.digestOid, sig.digestOid === PK7_OID.sha256),
        pk7AlgId(sig.sigOid, sig.sigOid === PK7_OID.sha256Rsa),
        pk7Octet(sig.sigBytes)
    ]);
    var signedData = pk7Seq([
        pk7IntSmall(1),
        pk7Set([pk7AlgId(sig.digestOid, sig.digestOid === PK7_OID.sha256)]),
        pk7Seq([pk7Oid(PK7_OID.data), pk7Ctx(0, [pk7Octet(Array.from(msgBytes))])]),
        pk7Ctx(0, [Array.from(cert.certDer)]),
        pk7Set([signerInfo])
    ]);
    var contentInfo = pk7Seq([pk7Oid(PK7_OID.signedData), pk7Ctx(0, [signedData])]);
    return { der: contentInfo, sig: sig };
}

// 解析 SignedData ContentInfo → { msgBytes, digestOid, sigOid, sigBytes, cert }
// （复用 asn1.js 解析器逐层提取；内嵌证书自动解析出公钥）
function pk7ParseSignedData(bytes) {
    var arr = Array.from(bytes);
    var root = asn1ParseTlv(arr, 0, arr.length, 0);
    if (root.tagFirst !== 0x30) throw new Error('顶层应为 ContentInfo SEQUENCE');
    var ctDot = asn1DecodeOid(p7Content(root.children[0]));
    if (ctDot !== PK7_OID.signedData) {
        throw new Error('contentType 不是 signedData（' + ctDot + '）');
    }
    if (!root.children[1] || root.children[1].tagFirst !== 0xa0 || !root.children[1].children.length) {
        throw new Error('缺少 content [0]（SignedData）');
    }
    var sd = root.children[1].children[0];
    if (sd.tagFirst !== 0x30) throw new Error('SignedData 应为 SEQUENCE');
    var msgBytes = null, cert = null;
    var digestAlgOid = '', sigOid = '', sigBytes = null;
    var sawDigestSet = false;
    (sd.children || []).forEach(function (node) {
        if (node.tagFirst === 0x02) return; // version
        if (node.tagFirst === 0x31 && !sawDigestSet) { sawDigestSet = true; return; } // digestAlgorithms SET
        if (node.tagFirst === 0x30 && !msgBytes) { // encapContentInfo
            var ek = node.children || [];
            var innerDot = ek[0] ? asn1DecodeOid(p7Content(ek[0])) : '';
            if (innerDot !== PK7_OID.data) throw new Error('encapContentInfo 类型不是 data（' + innerDot + '）');
            if (ek[1] && ek[1].tagFirst === 0xa0 && ek[1].children.length) {
                msgBytes = p7Content(ek[1].children[0]); // eContent [0] EXPLICIT OCTET STRING
            } else {
                throw new Error('detached 形式（内容外置），本页不支持验签');
            }
            return;
        }
        if (node.tagFirst === 0xa0 && !cert) { // certificates [0] IMPLICIT SET
            var firstCert = (node.children || [])[0];
            if (firstCert) cert = pk7ParseCert(firstCert.rawBytes);
            return;
        }
        if (node.tagFirst === 0x31 && sawDigestSet && !sigBytes) { // signerInfos SET
            var signer = (node.children || [])[0];
            if (!signer) throw new Error('signerInfos 为空');
            var sk = signer.children || [];
            for (var i = 0; i < sk.length; i++) {
                var c = sk[i];
                if (c.tagFirst === 0x02) continue; // version
                // 算法段（digestAlgorithm / signatureAlgorithm）：SEQ 且首子节点为 OID；
                // IssuerAndSerialNumber 的首子节点是 Name（SEQ），天然区分
                if (c.tagFirst === 0x30 && c.children && c.children.length >= 1 && c.children[0].tagFirst === 0x06) {
                    var dot = asn1DecodeOid(p7Content(c.children[0]));
                    if (!digestAlgOid) digestAlgOid = dot;
                    else sigOid = dot;
                    continue;
                }
                if (c.tagFirst === 0xa0) continue; // signedAttrs [0]（可选）
                if (c.tagFirst === 0x04) { sigBytes = p7Content(c); } // signature
            }
        }
    });
    if (!msgBytes) throw new Error('未找到内嵌消息（eContent）');
    if (!sigBytes) throw new Error('未找到签名值');
    if (!sigOid) throw new Error('未找到签名算法');
    return { msgBytes: msgBytes, digestAlgOid: digestAlgOid, sigOid: sigOid, sigBytes: sigBytes, cert: cert };
}

// 验签：优先用 SignedData 内嵌证书；pub 为空且无内嵌证书时报错
async function pk7DoVerify(parsed, pub) {
    var cert = parsed.cert;
    if (pub && pub.trim()) {
        cert = pk7PubFromBytes(pk7TextToBytes(pub, moRadio('pk7-vf-pubfmt'), '验签公钥/证书'));
    }
    if (!cert) throw new Error('无内嵌证书且未粘贴验签公钥，请在"公钥来源"选择粘贴输入');
    var ok;
    if (parsed.sigOid === PK7_OID.sm2Sign) {
        if (cert.kind !== 'sm2') throw new Error('签名算法为 SM2，但公钥不是 SM2');
        ok = smCrypto.sm2.doVerifySignature(Array.from(parsed.msgBytes), p7Hex(parsed.sigBytes),
            cert.pub130, { der: true, hash: true, userId: PK7_SM2_USERID });
    } else if (parsed.sigOid === PK7_OID.sha256Rsa) {
        if (cert.kind !== 'rsa') throw new Error('签名算法为 sha256WithRSA，但公钥不是 RSA');
        ok = await rsaVerifyCore(cert.spkiRaw,
            { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
            Array.from(parsed.msgBytes), Array.from(parsed.sigBytes));
    } else {
        throw new Error('不支持的签名算法：' + parsed.sigOid);
    }
    return { ok: ok, cert: cert };
}

// ---------- 数字信封（EnvelopedData） ----------

// 组装 ContentInfo{envelopedData}：
//   EnvelopedData ::= SEQ { version=0, recipientInfos SET, encryptedContentInfo SEQ }
//   RecipientInfo ::= SEQ { version=0, IssuerAndSerialNumber, keyEncryptionAlgorithm,
//                           encryptedKey OCTET STRING }
//   encryptedContentInfo ::= SEQ { contentType=data, contentEncryptionAlgorithm
//                           SEQ{OID, OCTET iv}, encryptedContent [0] IMPLICIT OCTET STRING }
function pk7BuildEnvelopedData(msgBytes, certList, contentAlg) {
    var key = pk7RandBytes(16); // 内容加密会话密钥 16 字节（SM4-128 / AES-128）
    var iv = pk7RandBytes(16);
    var cipher;
    var encAlgId;
    if (contentAlg === 'aes') {
        cipher = gmHexToBytes(aesEncryptCore(Array.from(msgBytes), key,
            { mode: 'cbc', padding: 'Pkcs7', iv: iv }));
        encAlgId = pk7Seq([pk7Oid(PK7_OID.aes128Cbc), pk7Octet(iv)]);
    } else {
        cipher = smCrypto.sm4.encrypt(Array.from(msgBytes), p7Hex(key),
            { padding: 'pkcs#5', mode: 'cbc', iv: p7Hex(iv), output: 'array' });
        encAlgId = pk7Seq([pk7Oid(PK7_OID.sm4Cbc), pk7Octet(iv)]);
    }
    var rcpts = certList.map(function (cert) {
        var kekAlgId, encKey;
        if (cert.kind === 'sm2') {
            encKey = pk7Sm2EncryptKey(cert.pub130, key);
            kekAlgId = pk7AlgId(PK7_OID.sm2Enc, false); // SM2 公钥加密（GM/T 0010）
        } else {
            encKey = rsaPkcs1EncryptCore(cert.rsaParts.n, cert.rsaParts.e, key);
            kekAlgId = pk7AlgId(PK7_OID.rsaEncryption, true); // RSA-PKCS1-v1_5 密钥传输
        }
        return pk7Seq([pk7IntSmall(0), pk7IssuerSerial(cert), kekAlgId, pk7Octet(encKey)]);
    });
    var eci = pk7Seq([pk7Oid(PK7_OID.data), encAlgId, pk7CtxPrim(0, cipher)]);
    var enveloped = pk7Seq([pk7IntSmall(0), pk7Set(rcpts), eci]);
    var der = pk7Seq([pk7Oid(PK7_OID.envelopedData), pk7Ctx(0, [enveloped])]);
    return { der: der, keyHex: p7Hex(key), ivHex: p7Hex(iv) };
}

// 解析 EnvelopedData ContentInfo → { rcpts, contentAlgOid, iv, cipher }
function pk7ParseEnveloped(bytes) {
    var arr = Array.from(bytes);
    var root = asn1ParseTlv(arr, 0, arr.length, 0);
    if (root.tagFirst !== 0x30) throw new Error('顶层应为 ContentInfo SEQUENCE');
    var ctDot = asn1DecodeOid(p7Content(root.children[0]));
    if (ctDot !== PK7_OID.envelopedData) {
        throw new Error('contentType 不是 envelopedData（' + ctDot + '）');
    }
    var ed = root.children[1] && root.children[1].children[0];
    if (!ed || ed.tagFirst !== 0x30) throw new Error('缺少 EnvelopedData SEQUENCE');
    var rcpts = [], contentAlgOid = '', iv = null, cipher = null;
    (ed.children || []).forEach(function (node) {
        if (node.tagFirst === 0x02) return; // version
        if (node.tagFirst === 0x31) { // recipientInfos SET
            (node.children || []).forEach(function (ri) {
                if (ri.tagFirst !== 0x30) return;
                var rk = ri.children || [];
                var j = 0;
                if (rk[j] && rk[j].tagFirst === 0x02) j++; // version
                var ridRaw = rk[j] ? rk[j].rawBytes : null; j++; // IssuerAndSerialNumber
                var kekOid = rk[j] ? asn1DecodeOid(p7Content(rk[j].children[0])) : ''; j++;
                var encKey = rk[j] ? p7Content(rk[j]) : null;
                rcpts.push({ kekOid: kekOid, encKey: encKey, ridRaw: ridRaw });
            });
            return;
        }
        if (node.tagFirst === 0x30 && !cipher) { // encryptedContentInfo
            var ek = node.children || [];
            contentAlgOid = ek[1] ? asn1DecodeOid(p7Content(ek[1].children[0])) : '';
            var params = ek[1] && ek[1].children[1];
            if (params && params.tagFirst === 0x04) iv = p7Content(params);
            var encNode = ek[2];
            if (encNode && encNode.tagFirst === 0x80) cipher = p7Content(encNode);
            else if (encNode && encNode.tagFirst === 0x04) cipher = p7Content(encNode);
            else if (encNode && encNode.tagFirst === 0xa0 && encNode.children.length) cipher = p7Content(encNode.children[0]);
        }
    });
    if (!rcpts.length) throw new Error('未找到接收者信息（RecipientInfos）');
    if (!cipher) throw new Error('未找到密文（encryptedContent）');
    if (!iv || iv.length !== 16) throw new Error('IV 缺失或不是 16 字节');
    return { rcpts: rcpts, contentAlgOid: contentAlgOid, iv: iv, cipher: cipher };
}

// 解封：接收者私钥遍历 RecipientInfos 解出会话密钥 → 解密内容
function pk7OpenEnveloped(bytes, privText, privFmt) {
    var parsed = pk7ParseEnveloped(bytes);
    // 私钥形态自适应解析：hex 64 位按 SM2；否则按 PEM/Base64 DER 识别 SM2/RSA
    var privInfo = null, kind = '';
    var t = (privText || '').trim();
    if (!t) throw new Error('请输入接收者私钥');
    if (privFmt === 'hex' || /^[0-9a-fA-F]{64}$/.test(t.replace(/\s/g, ''))) {
        privInfo = pk7Sm2Priv(t, 'hex');
        kind = 'sm2';
    } else {
        var der = pk7TextToBytes(t, 'pem', '接收者私钥');
        var info = ktParsePrivateKey(der);
        if (info.kind === 'pkcs8' && (info.algOid === PK7_OID.sm2Enc || info.algOid === '1.2.840.10045.2.1' || info.curveOid === PK7_OID.sm2Enc)) {
            privInfo = pk7Sm2Priv(t, 'pem');
            kind = 'sm2';
        } else {
            privInfo = pk7RsaPriv(t);
            kind = 'rsa';
        }
    }
    var key = null, usedKek = '';
    var lastErr = null;
    for (var i = 0; i < parsed.rcpts.length; i++) {
        var rcpt = parsed.rcpts[i];
        try {
            if (kind === 'sm2' && rcpt.kekOid === PK7_OID.sm2Enc) {
                key = pk7Sm2DecryptBytes(privInfo.dHex, rcpt.encKey);
                usedKek = 'SM2 公钥加密';
            } else if (kind === 'rsa' && rcpt.kekOid === PK7_OID.rsaEncryption) {
                key = Array.from(rsaPkcs1DecryptCore(privInfo, rcpt.encKey));
                usedKek = 'RSA PKCS#1 v1.5';
            }
            if (key && key.length === 16) break;
        } catch (e) { lastErr = e; key = null; }
    }
    if (!key) throw new Error('所有接收者均无法用该私钥解出会话密钥' + (lastErr ? '（' + lastErr.message + '）' : ''));
    var plain;
    if (parsed.contentAlgOid === PK7_OID.aes128Cbc) {
        plain = aesDecryptCore(Array.from(parsed.cipher), key,
            { mode: 'cbc', padding: 'Pkcs7', iv: Array.from(parsed.iv) });
        if (!plain.length) throw new Error('AES 解密失败（密钥/IV 不匹配）');
    } else if (parsed.contentAlgOid === PK7_OID.sm4Cbc) {
        plain = smCrypto.sm4.decrypt(Array.from(parsed.cipher), p7Hex(key),
            { padding: 'pkcs#5', mode: 'cbc', iv: p7Hex(Array.from(parsed.iv)), output: 'array' });
    } else {
        throw new Error('不支持的内容加密算法：' + parsed.contentAlgOid);
    }
    return { msgBytes: plain, usedKek: usedKek, keyHex: p7Hex(key), rcptCount: parsed.rcpts.length };
}

// ---------- 加密数据（EncryptedData，口令 PBKDF2 派生密钥） ----------

// 口令派生：PBKDF2-HMAC-SHA256（salt 为随机 hex 字符串按 UTF-8 编码，迭代/长度写入结构）
// 结构（口令基简化形态，自定但 ASN.1 合法）：
//   EncryptedData ::= SEQ { version=0, encryptedContentInfo SEQ {
//       contentType=data,
//       contentEncryptionAlgorithm SEQ { OID, params SEQ {
//           SEQ { OID pbkdf2, SEQ { salt OCTET STRING, iterations INT, keyLen INT } },
//           iv OCTET STRING } },
//       encryptedContent [0] IMPLICIT OCTET STRING } }
async function pk7BuildEncrypted(msgBytes, pass, alg, iters) {
    if (!pass) throw new Error('请输入口令');
    var saltStr = p7Hex(pk7RandBytes(16)); // 32 字符 hex 字符串作盐（UTF-8 32 字节）
    var keyHex = await aesPbkdf2Core(pass, saltStr, iters, 16);
    var key = gmHexToBytes(keyHex);
    var iv = pk7RandBytes(16);
    var cipher;
    var algOid;
    if (alg === 'aes') {
        cipher = gmHexToBytes(aesEncryptCore(Array.from(msgBytes), key, { mode: 'cbc', padding: 'Pkcs7', iv: iv }));
        algOid = PK7_OID.aes128Cbc;
    } else {
        cipher = smCrypto.sm4.encrypt(Array.from(msgBytes), keyHex,
            { padding: 'pkcs#5', mode: 'cbc', iv: p7Hex(iv), output: 'array' });
        algOid = PK7_OID.sm4Cbc;
    }
    var kdfParams = pk7Seq([
        pk7Octet(gmUtf8ToBytes(saltStr)), pk7IntSmall(iters), pk7IntSmall(16)
    ]);
    var algId = pk7Seq([
        pk7Oid(algOid),
        pk7Seq([pk7AlgId(PK7_OID.pbkdf2, false), kdfParams]),
        pk7Octet(iv)
    ]);
    var encryptedData = pk7Seq([
        pk7IntSmall(0),
        pk7Seq([pk7Oid(PK7_OID.data), algId, pk7CtxPrim(0, cipher)])
    ]);
    return { der: pk7Seq([pk7Oid(PK7_OID.encryptedData), pk7Ctx(0, [encryptedData])]), salt: saltStr };
}

// 解密 EncryptedData：从结构读回 KDF 参数与 IV → 派生 → 解密
async function pk7OpenEncrypted(bytes, pass) {
    var arr = Array.from(bytes);
    var root = asn1ParseTlv(arr, 0, arr.length, 0);
    if (root.tagFirst !== 0x30) throw new Error('顶层应为 ContentInfo SEQUENCE');
    var ctDot = asn1DecodeOid(p7Content(root.children[0]));
    if (ctDot !== PK7_OID.encryptedData) {
        throw new Error('contentType 不是 encryptedData（' + ctDot + '）');
    }
    var ed = root.children[1] && root.children[1].children[0];
    var eci = ed && ed.children[1];
    if (!eci) throw new Error('缺少 encryptedContentInfo');
    var algNode = eci.children[1];
    var algOid = asn1DecodeOid(p7Content(algNode.children[0]));
    var params = algNode.children[1];
    if (!params || params.tagFirst !== 0x30 || params.children.length < 2) {
        throw new Error('算法参数缺少 KDF/IV 段');
    }
    var kdfAlg = params.children[0];
    var kdfOid = asn1DecodeOid(p7Content(kdfAlg.children[0]));
    if (kdfOid !== PK7_OID.pbkdf2) throw new Error('KDF 不是 PBKDF2（' + kdfOid + '）');
    var kp = params.children[1].children; // KDF 参数 SEQ{salt, iterations, keyLen}（与 PBKDF2 AlgId 并列）
    var saltBytes = p7Content(kp[0]);
    var iters = 0;
    for (var i = 0; i < p7Content(kp[1]).length; i++) iters = iters * 256 + p7Content(kp[1])[i];
    var saltStr = asn1BytesToLatin1(saltBytes);
    var iv = p7Content(algNode.children[2]); // IV OCTET STRING（KDF 组合段之后）
    var cipherNode = eci.children[2];
    var cipher = cipherNode.tagFirst === 0x80 ? p7Content(cipherNode) : p7Content(cipherNode.children[0]);
    var keyHex = await aesPbkdf2Core(pass, saltStr, iters, 16);
    var key = gmHexToBytes(keyHex);
    var plain;
    if (algOid === PK7_OID.aes128Cbc) {
        plain = aesDecryptCore(Array.from(cipher), key, { mode: 'cbc', padding: 'Pkcs7', iv: Array.from(iv) });
    } else if (algOid === PK7_OID.sm4Cbc) {
        plain = smCrypto.sm4.decrypt(Array.from(cipher), keyHex,
            { padding: 'pkcs#5', mode: 'cbc', iv: p7Hex(Array.from(iv)), output: 'array' });
    } else {
        throw new Error('不支持的内容加密算法：' + algOid);
    }
    if (!plain || !plain.length) throw new Error('解密失败（口令错误？）');
    return { msgBytes: plain, iters: iters, algOid: algOid };
}

// ---------- 页面渲染小工具 ----------

// 键值行渲染到结果区（DOM API + textContent 防注入）
function pk7Rows(id, rows) {
    var el = document.getElementById(id);
    if (!el) return;
    el.innerHTML = '';
    rows.forEach(function (r) {
        var d = document.createElement('div');
        d.style.cssText = 'margin-bottom:6px;word-break:break-all;';
        var b = document.createElement('b');
        b.textContent = r[0] + '：';
        d.appendChild(b);
        d.appendChild(document.createTextNode(r[1]));
        el.appendChild(d);
    });
}

// 错误输出 + 通知
function pk7Fail(id, e) {
    var el = document.getElementById(id);
    if (el) {
        el.innerHTML = '';
        var d = document.createElement('div');
        d.style.cssText = 'color:#d9534f;word-break:break-all;';
        d.textContent = '❌ ' + (e && e.message ? e.message : String(e));
        el.appendChild(d);
    }
    showNotification(e && e.message ? e.message : String(e));
}

// 结果区展示 PEM + Hex
function pk7ShowDer(pemId, hexId, label, derBytes) {
    var arr = pk7Join([derBytes]);
    var pem = kcPem(label, new Uint8Array(arr));
    if (pemId) {
        var el = document.getElementById(pemId);
        el.innerHTML = '';
        var pre = document.createElement('pre');
        pre.style.cssText = 'margin:0;white-space:pre-wrap;word-break:break-all;font-family:Consolas,monospace;';
        pre.textContent = pem;
        el.appendChild(pre);
    }
    if (hexId) {
        var hel = document.getElementById(hexId);
        hel.innerHTML = '';
        var hpre = document.createElement('pre');
        hpre.style.cssText = 'margin:0;white-space:pre-wrap;word-break:break-all;font-family:Consolas,monospace;font-size:12px;color:#666;';
        hpre.textContent = p7Hex(arr);
        hel.appendChild(hpre);
    }
}

// 摘要计算（展示用）：SM3 同步 / SHA-256 走 Web Crypto
async function pk7DigestHex(msgBytes, alg) {
    if (alg === 'sm3') return smCrypto.sm3(Array.from(msgBytes));
    var buf = await crypto.subtle.digest('SHA-256', new Uint8Array(Array.from(msgBytes)));
    return p7Hex(new Uint8Array(buf));
}

// ---------- 接收者行管理（信封 / 签名+信封共用，多接收者） ----------

function pk7AddRecipient(boxId) {
    var box = document.getElementById(boxId);
    var idx = box.querySelectorAll('textarea').length;
    var row = document.createElement('div');
    row.style.cssText = 'display:flex;gap:8px;align-items:flex-start;margin-bottom:8px;';
    var ta = document.createElement('textarea');
    ta.id = boxId + '-rcpt' + idx;
    ta.rows = 3;
    ta.spellcheck = false;
    ta.placeholder = '第 ' + (idx + 1) + ' 个接收者证书（PEM / Base64 / Hex，SM2 或 RSA）';
    ta.style.cssText = 'flex:1 1 auto;';
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary';
    btn.textContent = '删除';
    btn.style.cssText = 'flex:0 0 auto;';
    btn.onclick = function () { box.removeChild(row); };
    row.appendChild(ta);
    row.appendChild(btn);
    box.appendChild(row);
}

// 收集所有非空接收者证书文本
function pk7CollectRcpts(boxId) {
    var vals = [];
    document.getElementById(boxId).querySelectorAll('textarea').forEach(function (ta) {
        var v = ta.value.trim();
        if (v) vals.push(v);
    });
    if (!vals.length) throw new Error('请至少添加一个接收者证书（点击「+ 添加接收者」）');
    return vals;
}

function pk7ClearBox(boxId) {
    var box = document.getElementById(boxId);
    box.innerHTML = '';
    pk7AddRecipient(boxId); // 清空后保留一个空行便于继续输入
}

// ---------- 页面动作：封装签名 ----------

async function pk7SignRun() {
    var outId = 'pk7-sg-out';
    try {
        var msgBytes = pk7MsgToBytes(document.getElementById('pk7-sg-msg').value,
            moRadio('pk7-sg-msgfmt'), '待签消息');
        var cert = pk7ParseCert(pk7TextToBytes(document.getElementById('pk7-sg-cert').value,
            moRadio('pk7-sg-certfmt'), '签名证书'));
        var kind = cert.kind;
        var priv;
        if (kind === 'sm2') priv = pk7Sm2Priv(document.getElementById('pk7-sg-priv').value, moRadio('pk7-sg-privfmt'));
        else priv = pk7RsaPriv(document.getElementById('pk7-sg-priv').value);
        var built = await pk7BuildSignedData(msgBytes, cert, kind, priv);
        pk7ShowDer(outId, 'pk7-sg-outhex', 'SIGNED DATA' + (kind === 'sm2' ? ' (CMS/SM2)' : ''), built.der);
        var digestHex = await pk7DigestHex(msgBytes, kind === 'sm2' ? 'sm3' : 'sha256');
        pk7Rows('pk7-sg-info', [
            ['签名者类型', kind === 'sm2' ? 'SM2（SM3 摘要 + GM/T 0009 SEQ{r,s} 签名）' : 'RSA（RSASSA-PKCS1-v1_5 + SHA-256）'],
            ['消息摘要（' + (kind === 'sm2' ? 'SM3' : 'SHA-256') + '）', digestHex],
            ['消息长度', msgBytes.length + ' 字节'],
            ['签名值长度', built.sig.sigBytes.length + ' 字节'],
            ['结构', 'ContentInfo{signedData} / version=1 / 证书已内嵌 / 无 signedAttrs']
        ]);
        showNotification('SignedData 封装签名完成');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7SignClear() {
    ['pk7-sg-msg', 'pk7-sg-cert', 'pk7-sg-priv'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = '';
    });
    pk7Rows('pk7-sg-info', []);
    document.getElementById('pk7-sg-out').innerHTML = '';
    document.getElementById('pk7-sg-outhex').innerHTML = '';
}

// ---------- 页面动作：解封验签 ----------

async function pk7VerifyRun() {
    var outId = 'pk7-vf-out';
    try {
        var bytes = pk7TextToBytes(document.getElementById('pk7-vf-in').value,
            moRadio('pk7-vf-fmt'), 'SignedData 内容');
        var parsed = pk7ParseSignedData(bytes);
        var pub = document.getElementById('pk7-vf-pub').value;
        var res = await pk7DoVerify(parsed, pub);
        var msgText;
        try { msgText = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(Array.from(parsed.msgBytes))); }
        catch (e2) { msgText = '（非 UTF-8 文本，见 Hex）'; }
        pk7Rows(outId, [
            ['验签结论', res.ok ? '✅ 验签通过（签名与内容一致）' : '❌ 验签失败（签名与内容不一致或密钥不匹配）'],
            ['消息（UTF-8 解码）', msgText],
            ['消息（Hex）', p7Hex(parsed.msgBytes, 256)],
            ['消息长度', parsed.msgBytes.length + ' 字节'],
            ['签名算法', parsed.sigOid + '（' + (parsed.sigOid === PK7_OID.sm2Sign ? 'SM3+SM2' : 'SHA-256+RSA') + '）'],
            ['签名值', p7Hex(parsed.sigBytes, 96)],
            ['验签公钥来源', res.cert.certDer ? 'SignedData 内嵌证书' : '外部输入'],
            ['公钥类型', res.cert.kind === 'sm2' ? 'SM2' : 'RSA ' + (res.cert.rsaParts ? res.cert.rsaParts.bits + ' 位' : '')]
        ]);
        showNotification(res.ok ? '验签通过' : '验签失败');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7VerifyClear() {
    document.getElementById('pk7-vf-in').value = '';
    document.getElementById('pk7-vf-pub').value = '';
    document.getElementById('pk7-vf-out').innerHTML = '';
}

// ---------- 页面动作：数字信封 ----------

async function pk7EnvRun() {
    var outId = 'pk7-env-out';
    try {
        var msgBytes = pk7MsgToBytes(document.getElementById('pk7-env-msg').value,
            moRadio('pk7-env-msgfmt'), '待加密消息');
        var fmt = moRadio('pk7-env-certfmt');
        var certList = pk7CollectRcpts('pk7-env-rcpts').map(function (v) {
            return pk7ParseCert(pk7TextToBytes(v, fmt, '接收者证书'));
        });
        var alg = moRadio('pk7-env-alg');
        var built = pk7BuildEnvelopedData(msgBytes, certList, alg);
        pk7ShowDer(outId, 'pk7-env-outhex', 'ENVELOPED DATA', built.der);
        pk7Rows('pk7-env-info', [
            ['接收者数量', certList.length + ' 个（' + certList.map(function (c) { return c.kind; }).join('、') + '）'],
            ['内容加密算法', alg === 'aes' ? 'AES-128-CBC' : 'SM4-CBC'],
            ['会话密钥（16 字节）', built.keyHex],
            ['IV（16 字节）', built.ivHex],
            ['密文长度', '（见 Hex 输出）'],
            ['密钥加密', certList.map(function (c) { return c.kind === 'sm2' ? 'SM2 公钥加密（1.2.156.10197.1.301）' : 'RSA PKCS#1 v1.5'; }).join('；')]
        ]);
        showNotification('EnvelopedData 生成完成（' + certList.length + ' 个接收者）');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7EnvClear() {
    document.getElementById('pk7-env-msg').value = '';
    pk7ClearBox('pk7-env-rcpts');
    pk7Rows('pk7-env-info', []);
    document.getElementById('pk7-env-out').innerHTML = '';
    document.getElementById('pk7-env-outhex').innerHTML = '';
}

// ---------- 页面动作：解封 ----------

async function pk7OpenRun() {
    var outId = 'pk7-op-out';
    try {
        var bytes = pk7TextToBytes(document.getElementById('pk7-op-in').value,
            moRadio('pk7-op-fmt'), 'EnvelopedData 内容');
        var res = pk7OpenEnveloped(bytes, document.getElementById('pk7-op-priv').value,
            moRadio('pk7-op-privfmt'));
        var msgText;
        try { msgText = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(Array.from(res.msgBytes))); }
        catch (e2) { msgText = '（非 UTF-8 文本，见 Hex）'; }
        pk7Rows(outId, [
            ['解封结论', '✅ 解封成功（' + res.usedKek + ' 解出会话密钥）'],
            ['消息（UTF-8 解码）', msgText],
            ['消息（Hex）', p7Hex(res.msgBytes, 256)],
            ['消息长度', res.msgBytes.length + ' 字节'],
            ['会话密钥', res.keyHex],
            ['信封接收者数', res.rcptCount + ' 个']
        ]);
        showNotification('EnvelopedData 解封成功');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7OpenClear() {
    document.getElementById('pk7-op-in').value = '';
    document.getElementById('pk7-op-priv').value = '';
    document.getElementById('pk7-op-out').innerHTML = '';
}

// ---------- 页面动作：签名 + 信封（先签名后加密） ----------

// 组合输出是 EnvelopedData，其内嵌内容为完整 SignedData ContentInfo DER
async function pk7SeRun() {
    var outId = 'pk7-se-out';
    try {
        var msgBytes = pk7MsgToBytes(document.getElementById('pk7-se-msg').value,
            moRadio('pk7-se-msgfmt'), '待签待加密消息');
        var cert = pk7ParseCert(pk7TextToBytes(document.getElementById('pk7-se-cert').value,
            moRadio('pk7-se-certfmt'), '签名证书'));
        var priv;
        if (cert.kind === 'sm2') priv = pk7Sm2Priv(document.getElementById('pk7-se-priv').value, moRadio('pk7-se-privfmt'));
        else priv = pk7RsaPriv(document.getElementById('pk7-se-priv').value);
        var signed = await pk7BuildSignedData(msgBytes, cert, cert.kind, priv);
        var fmt = moRadio('pk7-se-certfmt');
        var rcptCerts = pk7CollectRcpts('pk7-se-rcpts').map(function (v) {
            return pk7ParseCert(pk7TextToBytes(v, fmt, '接收者证书'));
        });
        var built = pk7BuildEnvelopedData(pk7Join([signed.der]), rcptCerts, moRadio('pk7-se-alg'));
        pk7ShowDer(outId, 'pk7-se-outhex', 'ENVELOPED DATA', built.der);
        pk7Rows('pk7-se-info', [
            ['流程', '消息 → SignedData（' + (cert.kind === 'sm2' ? 'SM2+SM3' : 'RSA+SHA-256') + '）→ 作为信封内容再加密'],
            ['签名者类型', cert.kind],
            ['接收者数量', rcptCerts.length + ' 个'],
            ['内容加密算法', moRadio('pk7-se-alg') === 'aes' ? 'AES-128-CBC' : 'SM4-CBC'],
            ['会话密钥（16 字节）', built.keyHex],
            ['IV（16 字节）', built.ivHex]
        ]);
        showNotification('签名+信封完成（SignedData 已作为信封内容加密）');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7SeClear() {
    ['pk7-se-msg', 'pk7-se-cert', 'pk7-se-priv'].forEach(function (id) {
        document.getElementById(id).value = '';
    });
    pk7ClearBox('pk7-se-rcpts');
    pk7Rows('pk7-se-info', []);
    document.getElementById('pk7-se-out').innerHTML = '';
    document.getElementById('pk7-se-outhex').innerHTML = '';
}

// 解封 + 验签：解出内层 SignedData → 用其内嵌证书验签
async function pk7SeOpenRun() {
    var outId = 'pk7-seo-out';
    try {
        var bytes = pk7TextToBytes(document.getElementById('pk7-seo-in').value,
            moRadio('pk7-seo-fmt'), '签名+信封内容');
        var opened = pk7OpenEnveloped(bytes, document.getElementById('pk7-seo-priv').value,
            moRadio('pk7-seo-privfmt'));
        var signed = pk7ParseSignedData(pk7Join([opened.msgBytes]));
        var res = await pk7DoVerify(signed, ''); // 组合流程优先内嵌证书
        var msgText;
        try { msgText = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(Array.from(signed.msgBytes))); }
        catch (e2) { msgText = '（非 UTF-8 文本，见 Hex）'; }
        pk7Rows(outId, [
            ['解封', '✅ ' + opened.usedKek + ' 解出会话密钥，还原 SignedData（' + opened.msgBytes.length + ' 字节）'],
            ['验签结论', res.ok ? '✅ 验签通过（签名与内容一致）' : '❌ 验签失败'],
            ['消息（UTF-8 解码）', msgText],
            ['消息（Hex）', p7Hex(signed.msgBytes, 256)],
            ['签名算法', signed.sigOid],
            ['会话密钥', opened.keyHex]
        ]);
        showNotification(res.ok ? '解封+验签通过' : '解封成功但验签失败');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7SeOpenClear() {
    document.getElementById('pk7-seo-in').value = '';
    document.getElementById('pk7-seo-priv').value = '';
    document.getElementById('pk7-seo-out').innerHTML = '';
}

// ---------- 页面动作：加密数据（口令） ----------

async function pk7EncRun() {
    var outId = 'pk7-ed-out';
    try {
        var msgBytes = pk7MsgToBytes(document.getElementById('pk7-ed-msg').value,
            moRadio('pk7-ed-msgfmt'), '待加密消息');
        var pass = document.getElementById('pk7-ed-pass').value;
        var iters = parseInt(document.getElementById('pk7-ed-iters').value, 10) || 10000;
        var built = await pk7BuildEncrypted(msgBytes, pass, moRadio('pk7-ed-alg'), iters);
        pk7ShowDer(outId, 'pk7-ed-outhex', 'ENCRYPTED DATA', built.der);
        pk7Rows('pk7-ed-info', [
            ['口令派生', 'PBKDF2-HMAC-SHA256，迭代 ' + iters + ' 次，密钥 16 字节'],
            ['盐（Hex 字符串，已写入结构）', built.salt],
            ['内容加密算法', moRadio('pk7-ed-alg') === 'aes' ? 'AES-128-CBC' : 'SM4-CBC'],
            ['消息长度', msgBytes.length + ' 字节']
        ]);
        showNotification('EncryptedData 生成完成');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7EncClear() {
    document.getElementById('pk7-ed-msg').value = '';
    document.getElementById('pk7-ed-pass').value = '';
    pk7Rows('pk7-ed-info', []);
    document.getElementById('pk7-ed-out').innerHTML = '';
    document.getElementById('pk7-ed-outhex').innerHTML = '';
}

async function pk7EncOpenRun() {
    var outId = 'pk7-edo-out';
    try {
        var bytes = pk7TextToBytes(document.getElementById('pk7-edo-in').value,
            moRadio('pk7-edo-fmt'), 'EncryptedData 内容');
        var pass = document.getElementById('pk7-edo-pass').value;
        var res = await pk7OpenEncrypted(bytes, pass);
        var msgText;
        try { msgText = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(Array.from(res.msgBytes))); }
        catch (e2) { msgText = '（非 UTF-8 文本，见 Hex）'; }
        pk7Rows(outId, [
            ['解密结论', '✅ 解密成功'],
            ['消息（UTF-8 解码）', msgText],
            ['消息（Hex）', p7Hex(res.msgBytes, 256)],
            ['消息长度', res.msgBytes.length + ' 字节'],
            ['PBKDF2 迭代次数（读自结构）', res.iters]
        ]);
        showNotification('EncryptedData 解密成功');
    } catch (e) { pk7Fail(outId, e); }
}

function pk7EncOpenClear() {
    document.getElementById('pk7-edo-in').value = '';
    document.getElementById('pk7-edo-pass').value = '';
    document.getElementById('pk7-edo-out').innerHTML = '';
}
