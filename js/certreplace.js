'use strict';

// ============================================================
// 证书替换攻击演示 —— page-certreplace（「密码分析与攻击」分组）
// 功能定位（密评 / 教学演示，不用于实际伪造）：
//   Tab1 单证书·替换公钥：保留原签名不动，仅重建 tbsCertificate 的
//        subjectPublicKeyInfo → 展示"算法可识别但签名校验失败"的差异；
//   Tab2 单证书·重新签名：攻击者自选私钥（SM2 / RSA）对修改后 TBS 重新
//        签名 → 产出结构合法的新证书（解析完整 + 攻击者公钥验签通过）；
//   Tab3 证书链·替换密钥并签名：根 + 叶子两级全替换，SKI/AKI 支持两种
//        处理方式（自动更新 / 保留原值），对比链校验实现是否检查 SKI/AKI。
// 依赖（均在本文件之前加载，全局函数直接调用）：
//   asn1.js     asn1ParseTlv / asn1DecodeOid / asn1OidName（TLV 解析）
//   cert.js     certParse（证书语义解析，供"新证书可完整解析"锚点）+ certAddTable
//   sm2curve.js sm2cPubFromPriv / sm2cOnCurve（SM2 点运算）
//   keyconvert.js 无直接调用（本文件自带显式格式输入解析，避免自适应猜测）
//   sm-crypto   smCrypto.sm2.doSignature / doVerifySignature（SM2 签验，GM/T 0009 约定
//               ZA userId = '1234567812345678'，签名为 DER SEQUENCE{r,s}）
//   CryptoJS    RSA PKCS#1 v1.5 的摘要计算（MD5/SHA-1/SHA-224/256/384/512）
//   WebCrypto   仅 ECDSA（P-256）验签兜底，Node 对拍环境自动降级为"不支持"
// 页面元素 ID / 函数名统一前缀 certre- / certre（与全站无冲突）。
// 输入格式一律单选显式指定（PEM / Hex），严禁自动猜测（全站去自适应原则）。
// 安全提示：本页仅用于评估验证链实现缺陷（是否校验签名、是否校验 SKI/AKI），
// 产出的"伪造证书"只能在本页自闭环验证，不可用于任何真实环境。
// ============================================================

// ---------- 字节 / 编码基础工具 ----------

// 字节数组 → 小写 Hex
function certreHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
        out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
}

// 清洗 Hex 输入：去空白 / 冒号 / 逗号 / 0x 前缀，统一小写
function certreCleanHex(str) {
    return String(str || '').replace(/0[xX]/g, '').replace(/[\s:,]/g, '').toLowerCase();
}

// Hex → 字节数组；非法抛中文错误
function certreToBytes(hex, what) {
    var s = certreCleanHex(hex);
    if (s.length === 0 || s.length % 2 !== 0 || !/^[0-9a-f]+$/.test(s)) {
        throw new Error(what + '不是合法的 Hex 字符串（长度须为偶数且仅含 0-9 a-f）');
    }
    var bytes = [];
    for (var i = 0; i < s.length; i += 2) {
        bytes.push(parseInt(s.substr(i, 2), 16));
    }
    return bytes;
}

// PEM（BEGIN/END 任意标签）→ 字节数组；无 PEM 头抛中文错误（显式格式，不做猜测）
function certrePemToBytes(raw, what) {
    var m = /-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/.exec(String(raw || ''));
    if (!m) {
        throw new Error(what + '未找到 PEM 结构（应含 -----BEGIN xxx----- 与 -----END xxx-----）');
    }
    var b64 = m[1].replace(/\s+/g, '');
    var bin;
    try {
        bin = atob(b64);
    } catch (e) {
        throw new Error(what + 'PEM Base64 解码失败');
    }
    var bytes = [];
    for (var i = 0; i < bin.length; i++) {
        bytes.push(bin.charCodeAt(i));
    }
    return bytes;
}

// 显式格式输入 → 字节（fmt 仅接受 'pem' | 'hex'，radio 单选结果，不猜测）
function certreInputToBytes(raw, fmt, what) {
    if (!String(raw || '').trim()) {
        throw new Error('请先输入' + what);
    }
    return fmt === 'pem' ? certrePemToBytes(raw, what) : certreToBytes(raw, what);
}

// 字节数组 → PEM 文本
function certrePem(label, bytes) {
    var b64 = btoa(String.fromCharCode.apply(null, bytes));
    var lines = b64.match(/.{1,64}/g) || [];
    return '-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----';
}

// BigInt → 最短无符号整数字节（DER INTEGER 内容，高位为 1 时补 0x00）
function certreBigToBytes(v) {
    if (v === 0n) return [0];
    var hex = v.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    var out = [];
    for (var i = 0; i < hex.length; i += 2) {
        out.push(parseInt(hex.substr(i, 2), 16));
    }
    if (out[0] & 0x80) out.unshift(0); // DER 正整数首位须 < 0x80
    return out;
}

// 字节（无符号大整数）→ BigInt
function certreBytesToBig(bytes) {
    var v = 0n;
    for (var i = 0; i < bytes.length; i++) {
        v = v * 256n + BigInt(bytes[i]);
    }
    return v;
}

// 手写 DER TLV（内容可为任意层嵌套的字节数组，递归展平）；长度 <0x80 短格式，否则长格式
function certreTlv(tag, content) {
    var flat = [];
    function pushAll(arr) {
        for (var i = 0; i < arr.length; i++) {
            if (Array.isArray(arr[i])) {
                pushAll(arr[i]);
            } else {
                flat.push(arr[i]);
            }
        }
    }
    pushAll(content);
    var ln = flat.length;
    if (ln < 0x80) {
        return [tag, ln].concat(flat);
    }
    var lens = [];
    var n = ln;
    while (n > 0) { lens.unshift(n & 0xff); n >>= 8; }
    return [tag, 0x80 | lens.length].concat(lens, flat);
}

// 点分 OID → DER 内容字节（首个子标识 40*x+y 合并编码）
function certreEncodeOid(dot) {
    var parts = String(dot).split('.').map(function (x) { return parseInt(x, 10); });
    if (parts.length < 2 || isNaN(parts[0]) || isNaN(parts[1])) {
        throw new Error('非法 OID：' + dot);
    }
    var out = [parts[0] * 40 + parts[1]];
    for (var i = 2; i < parts.length; i++) {
        var v = parts[i];
        if (v < 128) {
            out.push(v);
        } else {
            var stack = [];
            while (v > 0) { stack.unshift(v & 0x7f); v >>= 7; }
            for (var j = 0; j < stack.length; j++) {
                out.push(j < stack.length - 1 ? (stack[j] | 0x80) : stack[j]);
            }
        }
    }
    return out;
}

// AlgorithmIdentifier TLV：SEQ{OID, NULL}
function certreAlgIdTlv(oidDot) {
    return certreTlv(0x30, certreTlv(0x06, certreEncodeOid(oidDot)).concat(certreTlv(0x05, [])));
}

// 节点内容字节（tag + 长度之后）
function certreContent(node) {
    return node.rawBytes.slice(node.headerLen);
}

// ---------- 常量：OID 与 RSA PKCS#1 v1.5 DigestInfo 前缀（RFC 8017 注 1） ----------

var CERTRE_OID_SM2_CURVE = '1.2.156.10197.1.301';      // SM2 椭圆曲线（GM/T 0006）
var CERTRE_OID_SM2_SIGN = '1.2.156.10197.1.501';       // SM2-1 签名（SM3）
var CERTRE_OID_RSA = '1.2.840.113549.1.1.1';           // rsaEncryption
var CERTRE_OID_RSA_SHA256 = '1.2.840.113549.1.1.11';   // sha256WithRSAEncryption
var CERTRE_OID_ECDSA = '1.2.840.10045.2.1';            // id-ecPublicKey
var CERTRE_OID_SKI = '2.5.29.14';                      // subjectKeyIdentifier
var CERTRE_OID_AKI = '2.5.29.35';                      // authorityKeyIdentifier

// 签名算法 OID → 摘要名 / DigestInfo 前缀 / 摘要字节数（RSA PKCS#1 v1.5 用，RFC 8017 注 1）
var CERTRE_RSA_DIGEST = {
    '1.2.840.113549.1.1.4': { name: 'MD5', prefix: '3020300c06082a864886f70d020505000410', hashLen: 16 },
    '1.2.840.113549.1.1.5': { name: 'SHA-1', prefix: '3021300906052b0e03021a05000414', hashLen: 20 },
    '1.2.840.113549.1.1.11': { name: 'SHA-256', prefix: '3031300d060960864801650304020105000420', hashLen: 32 },
    '1.2.840.113549.1.1.12': { name: 'SHA-384', prefix: '3041300d060960864801650304020205000430', hashLen: 48 },
    '1.2.840.113549.1.1.13': { name: 'SHA-512', prefix: '3051300d060960864801650304020305000440', hashLen: 64 },
    '1.2.840.113549.1.1.14': { name: 'SHA-224', prefix: '302d300d06096086480165030402040500041c', hashLen: 28 }
};

// 按私钥类型取签名算法 AlgId TLV（SM2 → sm3WithSM2；RSA → sha256WithRSAEncryption）
function certreSigAlgTlvFor(priv) {
    return priv.type === 'sm2' ? certreAlgIdTlv(CERTRE_OID_SM2_SIGN) : certreAlgIdTlv(CERTRE_OID_RSA_SHA256);
}

// SM2 签名固定使用的 ZA 用户 ID（GM/T 0009 惯例值）
var CERTRE_SM2_USERID = '1234567812345678';

// ---------- 证书结构解析 ----------

// DER → 证书骨架（只做 TLV 定位，不做语义渲染；语义解析交给 cert.js certParse）
// 返回 { der, root, tbs, kids, iSpki, iSig, sigAlgNode, sigValNode, sigAlgOid,
//        extWrappers, extSeqNode, issuerNode, subjectNode }
// 定位规则与 cert.js certParse 一致：kids[0] 可选 [0] 版本，其后 serial/sigAlg/
// issuer/validity/subject/spki，最后 [3] 扩展。
function certreParseCert(der) {
    var root = asn1ParseTlv(der, 0, der.length, 0);
    if (root.tagFirst !== 0x30 || root.children.length < 3) {
        throw new Error('不是 X.509 证书结构（顶层应为 SEQUENCE{tbsCertificate, signatureAlgorithm, signatureValue}）');
    }
    var tbs = root.children[0];
    if (tbs.tagFirst !== 0x30 || tbs.children.length < 6) {
        throw new Error('tbsCertificate 结构异常（应为至少 6 个字段的 SEQUENCE）');
    }
    var kids = tbs.children;
    var idx = 0;
    if (kids[0].tagFirst === 0xA0) {
        idx = 1; // [0] EXPLICIT version（V2/V3 证书）
    }
    var iSig = idx + 1, iIssuer = idx + 2, iVal = idx + 3, iSubj = idx + 4, iSpki = idx + 5;
    if (!kids[iSig] || !kids[iSpki]) {
        throw new Error('tbsCertificate 字段定位失败（字段数不足）');
    }
    // 外层签名算法 OID
    var algNode = root.children[1];
    var sigAlgOid = null;
    if (algNode.tagFirst === 0x30 && algNode.children.length >= 1) {
        sigAlgOid = asn1DecodeOid(certreContent(algNode.children[0]));
    }
    // 签名值 BIT STRING → 剥掉首字节未用位数
    var sigValNode = root.children[2];
    var sigBytes = [];
    if (sigValNode.tagFirst === 0x03) {
        var sc = certreContent(sigValNode);
        sigBytes = sc.length > 0 ? sc.slice(1) : [];
    }
    // 收集 [3] 扩展包裹（可能多个，罕见但容错）
    var extWrappers = [];
    for (var i = iSpki + 1; i < kids.length; i++) {
        if (kids[i].tagFirst === 0xA3 && kids[i].children.length > 0 && kids[i].children[0].tagFirst === 0x30) {
            extWrappers.push(kids[i]);
        }
    }
    return {
        der: der,
        root: root,
        tbs: tbs,
        kids: kids,
        iSig: iSig,
        iSpki: iSpki,
        sigAlgNode: algNode,
        sigAlgOid: sigAlgOid,
        sigValNode: sigValNode,
        sigBytes: sigBytes,
        extWrappers: extWrappers,
        issuerNode: kids[iIssuer],
        subjectNode: kids[iSubj],
        spkiNode: kids[iSpki]
    };
}

// 在扩展列表中定位 SKI / AKI 扩展
// 返回 { ski: {extNode, valNode, kidNode, kidBytes, absOff} | null, aki: {...} | null }
// absOff 为 keyIdentifier 内容字节在整张证书 DER 中的绝对偏移（差异展示用）
function certreFindSkiAki(st) {
    function findOne(oid) {
        for (var w = 0; w < st.extWrappers.length; w++) {
            var extSeq = st.extWrappers[w].children[0];
            for (var i = 0; i < extSeq.children.length; i++) {
                var ext = extSeq.children[i];
                if (ext.tagFirst !== 0x30 || ext.children.length < 2) continue;
                var dot = asn1DecodeOid(certreContent(ext.children[0]));
                if (dot !== oid) continue;
                // extnValue = 最后一个 OCTET STRING 子项
                var valNode = null;
                for (var k = ext.children.length - 1; k >= 1; k--) {
                    if (ext.children[k].tagFirst === 0x04) { valNode = ext.children[k]; break; }
                }
                if (!valNode) continue;
                var vc = certreContent(valNode);
                var inner = asn1ParseTlv(vc, 0, vc.length, 0);
                var kidNode = null;
                if (oid === CERTRE_OID_SKI && inner.tagFirst === 0x04) {
                    kidNode = inner; // SubjectKeyIdentifier ::= OCTET STRING
                } else if (oid === CERTRE_OID_AKI && inner.tagFirst === 0x30) {
                    for (var m = 0; m < inner.children.length; m++) {
                        if (inner.children[m].tagFirst === 0x80) { kidNode = inner.children[m]; break; } // [0] IMPLICIT
                    }
                }
                if (!kidNode) continue;
                return {
                    extNode: ext,
                    extSeq: extSeq,
                    valNode: valNode,
                    kidNode: kidNode,
                    kidBytes: certreContent(kidNode),
                    absOff: valNode.contentStart + kidNode.contentStart
                };
            }
        }
        return null;
    }
    return { ski: findOne(CERTRE_OID_SKI), aki: findOne(CERTRE_OID_AKI) };
}

// SPKI 节点 → { algOid, kind, keyBytes, keyHex, bits }
// kind: 'rsa' | 'sm2' | 'ec' | 'other'
function certreSpkiInfo(spkiNode) {
    var out = { algOid: null, kind: 'other', keyBytes: [], keyHex: '', bits: 0 };
    if (!spkiNode || spkiNode.tagFirst !== 0x30 || spkiNode.children.length < 2) {
        return out;
    }
    var algNode = spkiNode.children[0];
    if (algNode.tagFirst !== 0x30 || algNode.children.length < 1) {
        return out;
    }
    out.algOid = asn1DecodeOid(certreContent(algNode.children[0]));
    var pubNode = spkiNode.children[1];
    if (pubNode.tagFirst !== 0x03) {
        return out;
    }
    var c = certreContent(pubNode);
    out.keyBytes = c.length > 0 ? c.slice(1) : [];
    out.keyHex = certreHex(out.keyBytes);
    if (out.algOid === CERTRE_OID_RSA) {
        out.kind = 'rsa';
        try {
            var inner = asn1ParseTlv(out.keyBytes, 0, out.keyBytes.length, 0);
            var n = certreBytesToBig(certreContent(inner.children[0]));
            out.bits = n.toString(2).length;
        } catch (e) { /* 结构异常保持 bits=0 */ }
    } else if (out.algOid === CERTRE_OID_SM2_CURVE) {
        out.kind = 'sm2';
    } else if (out.algOid === CERTRE_OID_ECDSA) {
        out.kind = 'ec';
    }
    return out;
}

// 新公钥输入（显式 PEM / Hex）→ 标准 SPKI DER 字节数组
// 支持：SM2 非压缩点（04||x||y 65 字节或 x||y 64 字节 Hex 自动补 04）；
//       X.509 SPKI（PEM "PUBLIC KEY" 系标签或 DER SEQ{AlgId, BIT STRING}）；
//       PKCS#1 RSAPublicKey（SEQ{INTEGER n, INTEGER e}，自动补壳为 SPKI）。
function certreParsePubInput(raw, fmt, what) {
    var bytes = certreInputToBytes(raw, fmt, what);
    // SM2 裸点：65 字节 04 开头，或 64 字节裸坐标（补 04）
    if (bytes.length === 65 && bytes[0] === 0x04) {
        var p65 = { inf: false, x: certreBytesToBig(bytes.slice(1, 33)), y: certreBytesToBig(bytes.slice(33)) };
        if (!sm2cOnCurve(p65)) throw new Error(what + '坐标点不在 SM2 曲线上（y² ≠ x³+ax+b）');
        return certreBuildSm2Spki(bytes);
    }
    if (bytes.length === 64) {
        var p64 = { inf: false, x: certreBytesToBig(bytes.slice(0, 32)), y: certreBytesToBig(bytes.slice(32)) };
        if (!sm2cOnCurve(p64)) throw new Error(what + '坐标点不在 SM2 曲线上（y² ≠ x³+ax+b）');
        return certreBuildSm2Spki([0x04].concat(bytes));
    }
    var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
    if (root.tagFirst !== 0x30) throw new Error(what + '顶层应为 SEQUENCE');
    var kids = root.children || [];
    // PKCS#1 RSAPublicKey：恰好 2 个 INTEGER（n, e）
    if (kids.length === 2 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x02) {
        var nB = certreContent(kids[0]);
        var eB = certreContent(kids[1]);
        return certreBuildRsaSpki(nB, eB);
    }
    // X.509 SPKI：SEQ{AlgId SEQ, BIT STRING}
    if (kids.length >= 2 && kids[0].tagFirst === 0x30 && kids[1].tagFirst === 0x03) {
        return bytes.slice(0);
    }
    throw new Error(what + '未识别的公钥结构（支持 SPKI / PKCS#1 RSAPublicKey / SM2 裸点）');
}

// SM2 非压缩点 → SPKI DER（SEQ{SEQ{OID SM2 曲线, NULL}, BIT STRING 00||point}）
function certreBuildSm2Spki(pointBytes) {
    var spki = certreAlgIdTlv(CERTRE_OID_SM2_CURVE).concat(certreTlv(0x03, [0x00].concat(pointBytes)));
    return certreTlv(0x30, spki);
}

// RSA n / e 字节 → SPKI DER（SEQ{SEQ{rsaEncryption, NULL}, BIT STRING 00||SEQ{INT n, INT e}}）
function certreBuildRsaSpki(nBytes, eBytes) {
    var rsaPub = certreTlv(0x30, certreTlv(0x02, nBytes).concat(certreTlv(0x02, eBytes)));
    var spki = certreAlgIdTlv(CERTRE_OID_RSA).concat(certreTlv(0x03, [0x00].concat(rsaPub)));
    return certreTlv(0x30, spki);
}

// ---------- 私钥解析（攻击者自选私钥：SM2 / RSA） ----------

// 私钥输入（显式 PEM / Hex）→ { type:'sm2', dHex, pubHex } 或 { type:'rsa', n,e,d,kBytes }
// 支持：SM2 裸标量 Hex（32 字节）；SEC1 ECPrivateKey；PKCS#8（SM2 / RSA）；
//       PKCS#1 RSAPrivateKey。EC P-256 私钥仅提示不支持（本页签验只做 SM2/RSA）。
function certreParsePrivInput(raw, fmt, what) {
    var bytes = certreInputToBytes(raw, fmt, what);
    var hex = certreHex(bytes).toLowerCase();
    // SM2 裸标量（32 字节）
    if (bytes.length === 32) {
        return certreMakeSm2Priv(hex, what);
    }
    var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
    if (root.tagFirst !== 0x30) throw new Error(what + '顶层应为 SEQUENCE');
    var kids = root.children || [];
    // PKCS#8 壳：SEQ{INTEGER version, SEQ AlgId, OCTET STRING privateKey}
    if (kids.length >= 3 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x30 && kids[2].tagFirst === 0x04) {
        var oid = asn1DecodeOid(certreContent(kids[1].children[0]));
        var innerBytes = certreContent(kids[2]);
        var inner = asn1ParseTlv(innerBytes, 0, innerBytes.length, 0);
        if (oid === CERTRE_OID_RSA) {
            return certreMakeRsaPriv(inner, what);
        }
        if (oid === CERTRE_OID_SM2_CURVE || oid === CERTRE_OID_ECDSA) {
            // 内层 SEC1：SEQ{INT 1, OCTET d, [0] params, [1] pub}
            if (inner.tagFirst !== 0x30 || !inner.children[1] || inner.children[1].tagFirst !== 0x04) {
                throw new Error(what + 'PKCS#8 内层 EC 私钥结构异常');
            }
            var dHex = certreHex(certreContent(inner.children[1])).toLowerCase();
            if (oid === CERTRE_OID_SM2_CURVE) {
                return certreMakeSm2Priv(dHex, what);
            }
            // ECDSA P-256 裸 SEC1：曲线 OID 在 PKCS#8 AlgId params
            var cDot = kids[1].children[1] ? asn1DecodeOid(certreContent(kids[1].children[1])) : null;
            if (cDot === '1.2.840.10045.3.1.7') {
                throw new Error('攻击者私钥为 ECDSA P-256：本页重签仅支持 SM2 / RSA，请改用 SM2 或 RSA 私钥');
            }
            return certreMakeSm2Priv(dHex, what); // SEC1 私钥形态一致，按 SM2 标量处理（验签时以曲线方程兜底）
        }
        throw new Error(what + 'PKCS#8 内层算法不支持：' + oid);
    }
    // 裸 PKCS#1 RSAPrivateKey：9 个 INTEGER
    if (kids.length === 9 && kids.every(function (k) { return k.tagFirst === 0x02; })) {
        return certreMakeRsaPriv(root, what);
    }
    // 裸 SEC1 ECPrivateKey：SEQ{INTEGER 1, OCTET d, ...}
    if (kids.length >= 2 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x04) {
        return certreMakeSm2Priv(certreHex(certreContent(kids[1])).toLowerCase(), what);
    }
    throw new Error(what + '未识别的私钥格式（支持 SM2 标量 Hex / PKCS#8 / PKCS#1 / SEC1）');
}

// SM2 私钥标量 Hex → 私钥对象（含推导公钥）
function certreMakeSm2Priv(dHex, what) {
    dHex = certreCleanHex(dHex);
    if (!/^[0-9a-f]{1,64}$/.test(dHex)) throw new Error(what + 'SM2 私钥应为不超过 32 字节的 Hex 标量');
    var d = BigInt('0x' + dHex);
    if (d === 0n) throw new Error(what + 'SM2 私钥不能为 0');
    var pub = sm2cPubFromPriv(dHex); // 私钥越界 / 为 0 时此处抛错
    var pubHex = sm2cPointToHex(pub);
    return { type: 'sm2', dHex: dHex.padStart(64, '0'), pubHex: pubHex, pubSpki: certreBuildSm2Spki(certreToBytes(pubHex, 'SM2 公钥')) };
}

// PKCS#1 RSA 私钥节点（9 INTEGER）→ 私钥对象
function certreMakeRsaPriv(node, what) {
    var kids = node.children || [];
    if (node.tagFirst !== 0x30 || kids.length < 9) {
        throw new Error(what + 'RSA 私钥结构异常（RSAPrivateKey 应含 9 个 INTEGER）');
    }
    var n = certreBytesToBig(certreContent(kids[1]));
    var e = certreBytesToBig(certreContent(kids[2]));
    var d = certreBytesToBig(certreContent(kids[3]));
    if (n === 0n || e === 0n || d === 0n) throw new Error(what + 'RSA 私钥字段为空');
    return {
        type: 'rsa',
        n: n, e: e, d: d,
        // 签名输出固定为模数真实字节长（2048 位 → 256 字节；DER INTEGER 的前导 0x00 不计入）
        kBytes: Math.ceil(n.toString(2).length / 8),
        pubSpki: certreBuildRsaSpki(certreBigToBytes(n), certreBigToBytes(e))
    };
}

// ---------- 签名 / 验签 ----------

// BigInt 模幂（平方乘）
function certreModExp(base, exp, mod) {
    var result = 1n;
    var b = ((base % mod) + mod) % mod;
    var e = exp;
    while (e > 0n) {
        if (e & 1n) result = (result * b) % mod;
        b = (b * b) % mod;
        e >>= 1n;
    }
    return result;
}

// SM2 签名（DER SEQ{r,s} 的字节）到 128 位 r||s Hex 的归一化（验签输入统一裸格式）
function certreSm2SigToRaw(sigBytes) {
    if (sigBytes.length === 64) {
        return certreHex(sigBytes); // 已是裸 r||s
    }
    var root = asn1ParseTlv(sigBytes, 0, sigBytes.length, 0);
    if (root.tagFirst !== 0x30 || root.children.length !== 2) {
        throw new Error('SM2 签名结构异常（应为 SEQUENCE{INTEGER r, INTEGER s} 或 64 字节裸值）');
    }
    function pad(node) {
        var h = certreHex(certreContent(node));
        // DER INTEGER 可能带前导 0x00（正数编码），剥到最多 64 个 hex 字符再左补零
        h = h.replace(/^00/, '');
        return h.padStart(64, '0');
    }
    return pad(root.children[0]) + pad(root.children[1]);
}

// 证书签名验证：M = tbsCertificate 完整 TLV，签名值已剥 BIT STRING 未用位
// signerSpki：签名者公钥 SPKI DER 字节数组；sigOid：外层签名算法 OID
// 返回 Promise<{ ok: true|false|null, text }>（null = 当前环境无法验证）
function certreVerifySig(tbsBytes, sigBytes, signerSpki, sigOid) {
    var info = certreSpkiInfo(asn1ParseTlv(signerSpki, 0, signerSpki.length, 0));
    if (info.kind === 'sm2') {
        if (info.keyBytes.length !== 65 || info.keyBytes[0] !== 0x04) {
            return Promise.resolve({ ok: null, text: 'SM2 公钥点格式异常（应为 04||x||y 65 字节）' });
        }
        var raw = certreSm2SigToRaw(sigBytes);
        var ok = smCrypto.sm2.doVerifySignature(tbsBytes, raw, certreHex(info.keyBytes), { hash: true, userId: CERTRE_SM2_USERID });
        return Promise.resolve({ ok: ok, text: ok ? 'SM2 签名验证通过（SM3(ZA‖TBS)，ZA userId=' + CERTRE_SM2_USERID + '）' : 'SM2 签名验证失败' });
    }
    if (info.kind === 'rsa') {
        try {
            var inner = asn1ParseTlv(info.keyBytes, 0, info.keyBytes.length, 0);
            var n = certreBytesToBig(certreContent(inner.children[0]));
            var e = certreBytesToBig(certreContent(inner.children[1]));
            var k = Math.ceil(n.toString(2).length / 8); // 模数真实字节长（不含 DER INTEGER 前导 0x00）
            var s = certreBytesToBig(sigBytes);
            if (s >= n) return Promise.resolve({ ok: false, text: 'RSA 签名值超出模数范围' });
            var emBig = certreModExp(s, e, n);
            // EM 必须还原为模长 k 字节定长（BigInt 会丢前导 0x00，须按 k*2 位 Hex 左补零）
            var emHex = emBig.toString(16);
            while (emHex.length < k * 2) emHex = '0' + emHex;
            var em = [];
            for (var q = 0; q < emHex.length; q += 2) {
                em.push(parseInt(emHex.substr(q, 2), 16));
            }
            // EMSA-PKCS1-v1_5：00 01 FF…FF 00 || DigestInfo || H
            var digest = CERTRE_RSA_DIGEST[sigOid];
            if (!digest) {
                return Promise.resolve({ ok: null, text: 'RSA 签名算法 OID 未收录摘要映射：' + sigOid });
            }
            var prefix = certreToBytes(digest.prefix, 'DigestInfo 前缀');
            if (em[0] !== 0x00 || em[1] !== 0x01) {
                return Promise.resolve({ ok: false, text: 'RSA PKCS#1 v1.5 填充头不匹配（00 01）' });
            }
            var pos = 2;
            while (pos < em.length && em[pos] === 0xff) pos++;
            if (pos < 10 || em[pos] !== 0x00) {
                return Promise.resolve({ ok: false, text: 'RSA PKCS#1 v1.5 填充异常（0xFF 串过短或缺 0x00 分隔）' });
            }
            var rest = em.slice(pos + 1);
            if (rest.length !== prefix.length + digest.hashLen) {
                return Promise.resolve({ ok: false, text: 'DigestInfo 长度不匹配（期望 ' + prefix.length + '+' + digest.hashLen + '，实得 ' + rest.length + '）' });
            }
            for (var i = 0; i < prefix.length; i++) {
                if (rest[i] !== prefix[i]) {
                    return Promise.resolve({ ok: false, text: 'DigestInfo 前缀不匹配（' + digest.name + '）' });
                }
            }
            // 摘要比对（CryptoJS 计算摘要字节）
            var H = rest.slice(prefix.length);
            var wa = CryptoJS.lib.WordArray.create(new Uint8Array(tbsBytes));
            var fnMap = { 'MD5': 'MD5', 'SHA-1': 'SHA1', 'SHA-224': 'SHA224', 'SHA-256': 'SHA256', 'SHA-384': 'SHA384', 'SHA-512': 'SHA512' };
            var calcHex = CryptoJS[fnMap[digest.name]](wa).toString();
            if (calcHex !== certreHex(H)) {
                return Promise.resolve({ ok: false, text: '摘要不匹配（期望 ' + digest.name + ' 摘要=' + calcHex.substr(0, 16) + '…）' });
            }
            return Promise.resolve({ ok: true, text: 'RSA PKCS#1 v1.5（' + digest.name + '）签名验证通过' });
        } catch (err) {
            return Promise.resolve({ ok: null, text: 'RSA 验证异常：' + (err && err.message ? err.message : err) });
        }
    }
    if (info.kind === 'ec') {
        // ECDSA：交 WebCrypto（浏览器）；Node 对拍环境无 crypto.subtle 时明确降级
        var subtle = (typeof crypto !== 'undefined' && crypto.subtle) ? crypto.subtle : null;
        if (!subtle) {
            return Promise.resolve({ ok: null, text: 'ECDSA 验签需 Web Crypto（当前环境不支持，本页锚点用 SM2/RSA 通道）' });
        }
        var hashName = CERTRE_RSA_DIGEST[sigOid] ? CERTRE_RSA_DIGEST[sigOid].name.replace('-', '') : 'SHA256';
        // DER SEQ{r,s} → P1363 定长拼接（P-256 为 32+32）
        var raw2 = certreSm2SigToRaw(sigBytes);
        var half = raw2.length / 2;
        var p1363 = new Uint8Array(half);
        for (var j = 0; j < half; j++) {
            p1363[j] = parseInt(raw2.substr(j * 2, 2), 16);
            p1363[half + j] = parseInt(raw2.substr(half * 2 + j * 2, 2), 16);
        }
        return subtle.importKey('spki', new Uint8Array(signerSpki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
            .then(function (key) {
                return subtle.verify({ name: 'ECDSA', hash: { name: hashName } }, key, p1363, new Uint8Array(tbsBytes));
            })
            .then(function (ok2) {
                return { ok: ok2, text: ok2 ? 'ECDSA（P-256，' + hashName + '）签名验证通过' : 'ECDSA 签名验证失败' };
            })
            .catch(function (err) {
                return { ok: null, text: 'ECDSA 验证异常：' + (err && err.message ? err.message : err) };
            });
    }
    return Promise.resolve({ ok: null, text: '签名者公钥算法不支持自动验签：' + (info.algOid || '未知') });
}

// 用给定私钥对字节（TBS TLV 全量）签名，签名算法 OID 由私钥类型决定
// 返回 { sigAlgOid, sigAlgTlv, sigBytes }
function certreSignBytes(bytes, priv) {
    if (priv.type === 'sm2') {
        var sigHex = smCrypto.sm2.doSignature(bytes, priv.dHex, { hash: true, der: true, userId: CERTRE_SM2_USERID });
        var algTlv = certreAlgIdTlv(CERTRE_OID_SM2_SIGN);
        return { sigAlgOid: CERTRE_OID_SM2_SIGN, sigAlgTlv: algTlv, sigBytes: certreToBytes(sigHex, 'SM2 签名') };
    }
    if (priv.type === 'rsa') {
        var digest = CERTRE_RSA_DIGEST[CERTRE_OID_RSA_SHA256];
        var wa = CryptoJS.lib.WordArray.create(new Uint8Array(bytes));
        var h = CryptoJS.SHA256(wa).toString();
        var prefix = certreToBytes(digest.prefix, 'DigestInfo 前缀');
        var hBytes = certreToBytes(h, 'SHA-256 摘要');
        var em = [0x00, 0x01];
        var padLen = priv.kBytes - prefix.length - hBytes.length - 3;
        if (padLen < 8) throw new Error('RSA 模长过小，无法完成 PKCS#1 v1.5 填充');
        for (var i = 0; i < padLen; i++) em.push(0xff);
        em.push(0x00);
        em = em.concat(prefix, hBytes);
        var s = certreModExp(certreBytesToBig(em), priv.d, priv.n);
        var sig = certreBigToBytes(s);
        // 签名输出必须定长 kBytes：certreBigToBytes 的 DER 正数前导 0x00 须去掉（s < n 保证取尾 k 字节即原值）
        if (sig.length > priv.kBytes) {
            sig = sig.slice(sig.length - priv.kBytes);
        }
        while (sig.length < priv.kBytes) {
            sig.unshift(0);
        }
        var algTlv2 = certreAlgIdTlv(CERTRE_OID_RSA_SHA256);
        return { sigAlgOid: CERTRE_OID_RSA_SHA256, sigAlgTlv: algTlv2, sigBytes: sig };
    }
    throw new Error('不支持的签名私钥类型：' + priv.type);
}

// ---------- 证书重建 ----------

// 重建证书 DER。mods 字段（均可选）：
//   newSpki      新 SPKI 完整 TLV 字节数组（替换 subjectPublicKeyInfo）
//   newSigAlg    新签名算法 AlgId TLV（同时写入 tbs.signature 与外层 signatureAlgorithm）
//   newSig       新签名值字节数组（写入外层 BIT STRING，自动补 00 未用位字节）
//   skiKid       新 SKI keyIdentifier 字节（存在 SKI 扩展则替换；autoSki 为真且原无 SKI 则追加）
//   akiKid       新 AKI keyIdentifier 字节（同上）
//   appendSki    原无 SKI 扩展时是否追加（true=追加新扩展）
//   appendAki    原无 AKI 扩展时是否追加
// 返回 { der, notes[] }；未涉及的字段保持原字节。
function certreRebuildCert(st, mods) {
    var notes = [];
    var skiAki = certreFindSkiAki(st);

    // --- 扩展重建：先在扩展序列内容层替换 / 追加，再重建 [3] 包裹 ---
    var newExtChildren = null; // null = 无需动扩展
    function replaceExt(target, buildValueTlv) {
        // target: certreFindSkiAki 的一项；buildValueTlv 返回新的 extnValue OCTET STRING TLV
        // 返回完整 Extension SEQUENCE TLV（保留 OID / critical，仅替换 extnValue）
        var kids = target.extNode.children;
        var parts = [];
        for (var i = 0; i < kids.length; i++) {
            if (kids[i] === target.valNode) {
                parts.push(buildValueTlv());
            } else {
                parts.push(Array.prototype.slice.call(kids[i].rawBytes));
            }
        }
        return certreTlv(0x30, parts);
    }
    function appendExt(oidDot, buildValueTlv) {
        return certreTlv(0x30, certreTlv(0x06, certreEncodeOid(oidDot)).concat(buildValueTlv()));
    }
    var skiTlv = null, akiTlv = null;
    if (mods.skiKid) {
        skiTlv = function () { return certreTlv(0x04, certreTlv(0x04, mods.skiKid)); };
    }
    if (mods.akiKid) {
        akiTlv = function () {
            return certreTlv(0x04, certreTlv(0x30, certreTlv(0x80, mods.akiKid)));
        };
    }
    if (skiTlv || akiTlv) {
        newExtChildren = [];
        var replacedSki = false, replacedAki = false;
        for (var w = 0; w < st.extWrappers.length; w++) {
            var extSeq = st.extWrappers[w].children[0];
            var seqContent = [];
            for (var i = 0; i < extSeq.children.length; i++) {
                var ext = extSeq.children[i];
                if (skiTlv && skiAki.ski && ext === skiAki.ski.extNode) {
                    seqContent = seqContent.concat(replaceExt(skiAki.ski, skiTlv, 'SKI'));
                    replacedSki = true;
                } else if (akiTlv && skiAki.aki && ext === skiAki.aki.extNode) {
                    seqContent = seqContent.concat(replaceExt(skiAki.aki, akiTlv, 'AKI'));
                    replacedAki = true;
                } else {
                    seqContent = seqContent.concat(Array.prototype.slice.call(ext.rawBytes));
                }
            }
            if (skiTlv && !replacedSki && mods.appendSki) {
                seqContent = seqContent.concat(appendExt(CERTRE_OID_SKI, skiTlv));
                notes.push('原证书无 SKI 扩展：已按新公钥追加 SKI（SHA-1）');
            }
            if (akiTlv && !replacedAki && mods.appendAki) {
                seqContent = seqContent.concat(appendExt(CERTRE_OID_AKI, akiTlv));
                notes.push('原证书无 AKI 扩展：已追加 AKI（keyIdentifier）');
            }
            // 重建 [3] 包裹（可能多个扩展包裹，只有含被改扩展的才变）
            var newWrapper;
            if (extSeq.rawBytes.length !== seqContent.length ||
                !seqContent.every(function (b, k) { return b === extSeq.rawBytes[k]; })) {
                newWrapper = certreTlv(0xA3, certreTlv(0x30, seqContent));
            } else {
                newWrapper = Array.prototype.slice.call(st.extWrappers[w].rawBytes);
            }
            newExtChildren.push({ old: st.extWrappers[w], raw: newWrapper });
        }
    }

    // --- TBS 内容重建 ---
    var tbsContent = [];
    for (var k2 = 0; k2 < st.kids.length; k2++) {
        var kid = st.kids[k2];
        var raw2;
        if (k2 === st.iSpki && mods.newSpki) {
            raw2 = mods.newSpki;
            notes.push('subjectPublicKeyInfo 已替换（原 ' + kid.rawBytes.length + ' 字节 → 新 ' + mods.newSpki.length + ' 字节）');
        } else if (k2 === st.iSig && mods.newSigAlg) {
            raw2 = mods.newSigAlg;
            notes.push('tbs.signature 签名算法已更新');
        } else {
            var wrapper = null;
            if (newExtChildren) {
                for (var w2 = 0; w2 < newExtChildren.length; w2++) {
                    if (newExtChildren[w2].old === kid) { wrapper = newExtChildren[w2]; break; }
                }
            }
            raw2 = wrapper ? wrapper.raw : Array.prototype.slice.call(kid.rawBytes);
        }
        tbsContent = tbsContent.concat(raw2);
    }
    var newTbs = certreTlv(0x30, tbsContent);

    // --- 外层重建 ---
    var sigAlgRaw = mods.newSigAlg ? mods.newSigAlg : Array.prototype.slice.call(st.sigAlgNode.rawBytes);
    var sigValRaw = mods.newSig
        ? certreTlv(0x03, [0x00].concat(mods.newSig))
        : Array.prototype.slice.call(st.sigValNode.rawBytes);
    var der = certreTlv(0x30, newTbs.concat(sigAlgRaw, sigValRaw));
    return { der: der, tbsDer: newTbs, notes: notes };
}

// SKI 自动更新值：RFC 5280 方法一 —— SHA-1(subjectPublicKey BIT STRING 值，不含 tag/长度/未用位字节)
function certreSkiFromKeyBytes(keyBytes) {
    var wa = CryptoJS.lib.WordArray.create(new Uint8Array(keyBytes));
    var hex = CryptoJS.SHA1(wa).toString();
    return certreToBytes(hex, 'SKI SHA-1');
}

// ---------- 字段偏移与差异展示 ----------

// 对证书 DER 计算关键字段绝对偏移（供修改前后对照表）
function certreFieldOffsets(der) {
    var st = certreParseCert(der);
    var skiAki = certreFindSkiAki(st);
    return {
        certLen: der.length,
        tbsOff: st.tbs.offset, tbsLen: st.tbs.totalLen,
        spkiOff: st.spkiNode.offset, spkiLen: st.spkiNode.totalLen,
        sigAlgOff: st.sigAlgNode.offset, sigAlgLen: st.sigAlgNode.totalLen,
        sigValOff: st.sigValNode.offset, sigValLen: st.sigValNode.totalLen,
        skiOff: skiAki.ski ? skiAki.ski.absOff : null,
        skiLen: skiAki.ski ? skiAki.ski.kidBytes.length : null,
        akiOff: skiAki.aki ? skiAki.aki.absOff : null,
        akiLen: skiAki.aki ? skiAki.aki.kidBytes.length : null,
        struct: st
    };
}

// 判断是否自签名（issuer 与 subject 的 DER 字节完全一致）
function certreIsSelfSigned(st) {
    return st.issuerNode.rawBytes.length === st.subjectNode.rawBytes.length &&
        st.issuerNode.rawBytes.every(function (b, i) { return b === st.subjectNode.rawBytes[i]; });
}

// 验签结论对象 → 表格行
function certreVerRow(label, verdict, extra) {
    var cls = verdict.ok === true ? 'jwt-valid' : (verdict.ok === false ? 'jwt-invalid' : '');
    var mark = verdict.ok === true ? '✅' : (verdict.ok === false ? '❌' : '➖');
    return { label: label, value: mark + ' ' + verdict.text + (extra ? '（' + extra + '）' : ''), cls: cls };
}

// ---------- 页面动作：Tab1 单证书·替换公钥 ----------

function certreReplaceRun() {
    var outEl = document.getElementById('certre-r-out');
    var pemEl = document.getElementById('certre-r-pem');
    outEl.textContent = '';
    pemEl.value = '';
    try {
        // 输入（格式显式单选）
        var certBytes = certreInputToBytes(
            document.getElementById('certre-cert-in').value,
            certreGetRadio('certre-certfmt'), '证书');
        var pubBytes = certreParsePubInput(
            document.getElementById('certre-newpub').value,
            certreGetRadio('certre-pubfmt'), '新公钥');
        var st = certreParseCert(certBytes);
        var oldSpki = certreSpkiInfo(st.spkiNode);
        var newSpki = certreSpkiInfo(asn1ParseTlv(pubBytes, 0, pubBytes.length, 0));
        certAddTable(outEl, '输入概览', [
            { label: '原证书公钥', value: certreAlgText(oldSpki) },
            { label: '新公钥', value: certreAlgText(newSpki) },
            { label: '自签名', value: certreIsSelfSigned(st) ? '是（issuer = subject，可用证书自身公钥做基线验签）' : '否' }
        ]);

        // 签名者公钥：优先显式输入；自签证书回退用证书自身 SPKI（原值）
        var signerRaw = document.getElementById('certre-signerpub').value;
        var signerSpki;
        if (signerRaw.trim()) {
            signerSpki = certreParsePubInput(signerRaw, certreGetRadio('certre-signerfmt'), '签名者公钥');
        } else if (certreIsSelfSigned(st)) {
            signerSpki = Array.prototype.slice.call(st.spkiNode.rawBytes);
        } else {
            certAddTable(outEl, '说明', [
                { label: '签名者公钥', value: '未提供且证书非自签名：基线/替换后验签无法执行（替换公钥演示仍有效）', cls: '' }
            ]);
            signerSpki = null;
        }

        // 基线：原证书签名验证（签名者公钥）；重建：只换 SPKI，签名算法与签名值原样保留
        var rebuilt = certreRebuildCert(st, { newSpki: pubBytes });

        // 验证矩阵（异步）
        var pBefore = signerSpki ? certreVerifySig(st.tbs.rawBytes, st.sigBytes, signerSpki, st.sigAlgOid) : Promise.resolve(null);
        var pAfter = signerSpki ? certreVerifySig(rebuilt.der, st.sigBytes, signerSpki, st.sigAlgOid) : Promise.resolve(null);
        Promise.all([pBefore, pAfter]).then(function (rs) {
            var rows = [];
            if (rs[0]) rows.push(certreVerRow('原证书签名校验（原签名者公钥）', rs[0], '基线，应通过'));
            if (rs[1]) rows.push(certreVerRow('替换公钥后签名校验（原签名者公钥）', rs[1], '预期失败'));
            rows.push({
                label: '签名校验结论',
                value: (rs[1] && rs[1].ok === false)
                    ? '签名校验失败 → 严格校验签名的实现会拒绝该证书；不校验签名的实现（仅做格式/链路解析）会放行 —— 这正是攻击面'
                    : (rs[1] && rs[1].ok === true ? '异常：替换 SPKI 后原签名竟然验证通过（不应发生，请检查输入）' : '未执行（缺少签名者公钥）'),
                cls: rs[1] && rs[1].ok === false ? 'jwt-valid' : 'jwt-invalid'
            });
            certAddTable(outEl, '签名校验对照', rows);
        });

        // 结构差异表（同步）
        var oldOff = certreFieldOffsets(certBytes);
        var newOff = certreFieldOffsets(rebuilt.der);
        certAddTable(outEl, 'TBS 差异（字段绝对偏移，0 起始）', [
            certreDiffRow('证书总长', oldOff.certLen, newOff.certLen, ' 字节'),
            certreDiffRow('tbsCertificate 偏移/长度', oldOff.tbsOff + '+' + oldOff.tbsLen, newOff.tbsOff + '+' + newOff.tbsLen, ''),
            certreDiffRow('subjectPublicKeyInfo 偏移/长度', oldOff.spkiOff + '+' + oldOff.spkiLen, newOff.spkiOff + '+' + newOff.spkiLen, ' ⬅ 改动点'),
            certreDiffRow('SKI keyIdentifier 偏移/长度', certreOffText(oldOff.skiOff, oldOff.skiLen), certreOffText(newOff.skiOff, newOff.skiLen), ''),
            certreDiffRow('AKI keyIdentifier 偏移/长度', certreOffText(oldOff.akiOff, oldOff.akiLen), certreOffText(newOff.akiOff, newOff.akiLen), ''),
            certreDiffRow('签名算法偏移', oldOff.sigAlgOff, newOff.sigAlgOff, ''),
            certreDiffRow('签名值偏移/长度', oldOff.sigValOff + '+' + oldOff.sigValLen, newOff.sigValOff + '+' + newOff.sigValLen, '（保持不变）')
        ]);
        certAddTable(outEl, '重建说明', rebuilt.notes.map(function (n) { return { label: '变更', value: n }; }));

        // 语义解析锚点：新证书必须能被 cert.js 完整解析
        try {
            certParse(rebuilt.der);
            certAddTable(outEl, '解析锚点', [{ label: '证书查看解析', value: '✅ 替换后证书可被本页 cert.js 完整解析', cls: 'jwt-valid' }]);
        } catch (e2) {
            certAddTable(outEl, '解析锚点', [{ label: '证书查看解析', value: '❌ 解析失败：' + e2.message, cls: 'jwt-invalid' }]);
        }
        pemEl.value = certrePem('CERTIFICATE', rebuilt.der);
        showNotification('公钥替换完成：签名已失效（签名原样保留），可复制 PEM 到「证书查看」页对照');
    } catch (e) {
        outEl.textContent = '❌ ' + (e && e.message ? e.message : e);
        showNotification(e && e.message ? e.message : String(e));
    }
}

// ---------- 页面动作：Tab2 单证书·重新签名 ----------

function certreResignRun() {
    var outEl = document.getElementById('certre-s-out');
    var pemEl = document.getElementById('certre-s-pem');
    outEl.textContent = '';
    pemEl.value = '';
    try {
        var certBytes = certreInputToBytes(
            document.getElementById('certre-s-cert-in').value,
            certreGetRadio('certre-s-certfmt'), '证书');
        var priv = certreParsePrivInput(
            document.getElementById('certre-s-priv').value,
            certreGetRadio('certre-s-privfmt'), '攻击者私钥');
        // 新公钥可留空 = 直接用攻击者公钥（hint 中已写明该约定）
        var newPubRaw = document.getElementById('certre-s-newpub').value;
        var pubBytes = newPubRaw.trim()
            ? certreParsePubInput(newPubRaw, certreGetRadio('certre-s-pubfmt'), '新公钥')
            : priv.pubSpki;
        var skiMode = certreGetRadio('certre-s-ski'); // auto | keep

        var st = certreParseCert(certBytes);
        var signerSpki = certreIsSelfSigned(st) ? Array.prototype.slice.call(st.spkiNode.rawBytes) : null;
        var skiAki = certreFindSkiAki(st);

        // 组装改动：SPKI + 签名算法（攻击者密钥类型决定）+ SKI（按 radio）
        var newPubInfo = certreSpkiInfo(asn1ParseTlv(pubBytes, 0, pubBytes.length, 0));
        var mods = { newSpki: pubBytes, newSigAlg: certreSigAlgTlvFor(priv) };
        var skiNotes = [];
        if (skiMode === 'auto') {
            mods.skiKid = certreSkiFromKeyBytes(newPubInfo.keyBytes);
            mods.appendSki = true;
            skiNotes.push('SKI 已自动更新为 SHA-1(新公钥 BIT STRING 值)');
        } else {
            if (skiAki.ski) skiNotes.push('SKI 保留原值（0x' + certreHex(skiAki.ski.kidBytes).substr(0, 16) + '…）—— 校验 SKI 与公钥一致性的实现会检出');
            else skiNotes.push('原证书无 SKI 扩展，保持无扩展');
        }
        // 先重建 TBS（含 SPKI/算法/SKI），再对最终 TBS 签名并写回外层
        var rebuilt = certreRebuildCert(st, mods);
        var finalSign = certreSignBytes(rebuilt.tbsDer, priv);
        var der = certreTlv(0x30, Array.prototype.slice.call(rebuilt.tbsDer)
            .concat(finalSign.sigAlgTlv)
            .concat(certreTlv(0x03, [0x00].concat(finalSign.sigBytes))));

        certAddTable(outEl, '攻击输入', [
            { label: '攻击者私钥类型', value: priv.type === 'sm2' ? 'SM2（签名算法已更新为 ' + CERTRE_OID_SM2_SIGN + ' sm3WithSM2）' : 'RSA（签名算法已更新为 ' + CERTRE_OID_RSA_SHA256 + ' sha256WithRSAEncryption）' },
            { label: '新公钥', value: newPubRaw.trim() ? certreAlgText(newPubInfo) + '（单独指定）' : certreAlgText(newPubInfo) + '（取攻击者公钥）' },
            { label: 'SKI 处理', value: skiNotes.join('；') }
        ]);

        // 锚点 1：新证书必须能被本页 cert.js 完整解析
        var parsedOk = true, parsedErr = '';
        try {
            certParse(der);
        } catch (e2) {
            parsedOk = false;
            parsedErr = e2.message;
        }
        // 锚点 2：用攻击者公钥验签必须通过
        var pAttacker = certreVerifySig(
            (function () { return certreParseCert(der).tbs.rawBytes; })(),
            certreParseCert(der).sigBytes,
            priv.pubSpki,
            finalSign.sigAlgOid);
        // 对照：若原证书自签，用原签名者公钥（= 原证书 SPKI）验签必须失败
        var pOld = signerSpki ? certreVerifySig(
            (function () { return certreParseCert(der).tbs.rawBytes; })(),
            certreParseCert(der).sigBytes,
            signerSpki,
            finalSign.sigAlgOid) : Promise.resolve(null);
        var pBaseline = signerSpki ? certreVerifySig(st.tbs.rawBytes, st.sigBytes, signerSpki, st.sigAlgOid) : Promise.resolve(null);

        Promise.all([pAttacker, pOld, pBaseline]).then(function (rs) {
            var rows = [];
            rows.push({
                label: '结构解析锚点',
                value: parsedOk ? '✅ 重签后证书可被本页 cert.js 完整解析' : '❌ 解析失败：' + parsedErr,
                cls: parsedOk ? 'jwt-valid' : 'jwt-invalid'
            });
            if (rs[2]) rows.push(certreVerRow('原证书签名校验（原签名者公钥）', rs[2], '基线'));
            rows.push(certreVerRow('重签证书签名校验（攻击者公钥）', rs[0], '预期通过'));
            if (rs[1]) rows.push(certreVerRow('重签证书签名校验（原签名者公钥）', rs[1], '预期失败'));
            certAddTable(outEl, '校验结果', rows);
            showNotification(parsedOk && rs[0].ok ? '重新签名完成：结构合法且攻击者公钥验签通过' : '重新签名完成，但校验锚点存在异常，请查看结果');
        });

        var newOff = certreFieldOffsets(der);
        var oldOff = certreFieldOffsets(certBytes);
        certAddTable(outEl, 'TBS 差异（字段绝对偏移，0 起始）', [
            certreDiffRow('证书总长', oldOff.certLen, newOff.certLen, ' 字节'),
            certreDiffRow('subjectPublicKeyInfo 偏移/长度', oldOff.spkiOff + '+' + oldOff.spkiLen, newOff.spkiOff + '+' + newOff.spkiLen, ' ⬅ 改动点'),
            certreDiffRow('tbs 签名算法偏移', oldOff.struct.kids[oldOff.struct.iSig].offset, newOff.struct.kids[newOff.struct.iSig].offset, ' ⬅ 改动点'),
            certreDiffRow('SKI keyIdentifier 偏移/长度', certreOffText(oldOff.skiOff, oldOff.skiLen), certreOffText(newOff.skiOff, newOff.skiLen), skiMode === 'auto' ? ' ⬅ 改动点' : ''),
            certreDiffRow('AKI keyIdentifier 偏移/长度', certreOffText(oldOff.akiOff, oldOff.akiLen), certreOffText(newOff.akiOff, newOff.akiLen), ''),
            certreDiffRow('签名值偏移/长度', oldOff.sigValOff + '+' + oldOff.sigValLen, newOff.sigValOff + '+' + newOff.sigValLen, ' ⬅ 已重签')
        ]);
        certAddTable(outEl, '重建说明', rebuilt.notes.concat([{ label: '签名', value: '已用攻击者私钥对修改后 TBS 重新签名（' + (priv.type === 'sm2' ? 'SM2/SM3' : 'RSA/SHA-256 PKCS#1 v1.5') + '）' }]));
        pemEl.value = certrePem('CERTIFICATE', der);
    } catch (e) {
        outEl.textContent = '❌ ' + (e && e.message ? e.message : e);
        showNotification(e && e.message ? e.message : String(e));
    }
}

// ---------- 页面动作：Tab3 证书链·替换密钥并签名 ----------

function certreChainRun() {
    var outEl = document.getElementById('certre-c-out');
    var rootPemEl = document.getElementById('certre-c-rootpem');
    var leafPemEl = document.getElementById('certre-c-leafpem');
    outEl.textContent = '';
    rootPemEl.value = '';
    leafPemEl.value = '';
    try {
        var fmt = certreGetRadio('certre-c-certfmt');
        var rootBytes = certreInputToBytes(document.getElementById('certre-c-root').value, fmt, '根证书');
        var leafBytes = certreInputToBytes(document.getElementById('certre-c-leaf').value, fmt, '叶子证书');
        var priv = certreParsePrivInput(
            document.getElementById('certre-c-priv').value,
            certreGetRadio('certre-c-privfmt'), '攻击者私钥');
        var leafPubRaw = document.getElementById('certre-c-newpub').value;
        var leafPubBytes = leafPubRaw.trim()
            ? certreParsePubInput(leafPubRaw, certreGetRadio('certre-c-pubfmt'), '叶子新公钥')
            : priv.pubSpki;
        var skiMode = certreGetRadio('certre-c-skimode'); // auto | keep

        var rootSt = certreParseCert(rootBytes);
        var leafSt = certreParseCert(leafBytes);
        var rootSkiAki = certreFindSkiAki(rootSt);
        var leafSkiAki = certreFindSkiAki(leafSt);
        var attackerPubInfo = certreSpkiInfo(asn1ParseTlv(priv.pubSpki, 0, priv.pubSpki.length, 0));
        var leafPubInfo = certreSpkiInfo(asn1ParseTlv(leafPubBytes, 0, leafPubBytes.length, 0));

        // --- 伪造根：SPKI → 攻击者公钥，自签 ---
        var rootMods = { newSpki: priv.pubSpki, newSigAlg: certreSigAlgTlvFor(priv) };
        var forgedSkiBytes = null;
        if (skiMode === 'auto') {
            forgedSkiBytes = certreSkiFromKeyBytes(attackerPubInfo.keyBytes);
            rootMods.skiKid = forgedSkiBytes;
            rootMods.appendSki = true;
        }
        var forgedRoot1 = certreRebuildCert(rootSt, rootMods);
        var rootSign = certreSignBytes(forgedRoot1.tbsDer, priv);
        var forgedRootDer = certreTlv(0x30, Array.prototype.slice.call(forgedRoot1.tbsDer)
            .concat(rootSign.sigAlgTlv)
            .concat(certreTlv(0x03, [0x00].concat(rootSign.sigBytes))));

        // --- 伪造叶：SPKI → 叶子新公钥，由攻击者私钥（= 伪造根私钥）签发 ---
        var leafMods = { newSpki: leafPubBytes, newSigAlg: certreSigAlgTlvFor(priv) };
        if (skiMode === 'auto') {
            leafMods.skiKid = certreSkiFromKeyBytes(leafPubInfo.keyBytes);
            leafMods.appendSki = true;
            leafMods.akiKid = forgedSkiBytes; // AKI = 伪造根 SKI（自动模式）
            leafMods.appendAki = true;
        }
        var forgedLeaf1 = certreRebuildCert(leafSt, leafMods);
        var leafSign = certreSignBytes(forgedLeaf1.tbsDer, priv);
        var forgedLeafDer = certreTlv(0x30, Array.prototype.slice.call(forgedLeaf1.tbsDer)
            .concat(leafSign.sigAlgTlv)
            .concat(certreTlv(0x03, [0x00].concat(leafSign.sigBytes))));

        certAddTable(outEl, '攻击输入', [
            { label: '攻击者私钥类型', value: priv.type === 'sm2' ? 'SM2（两级签名均用 sm3WithSM2）' : 'RSA（两级签名均用 sha256WithRSAEncryption）' },
            { label: '根新公钥', value: certreAlgText(attackerPubInfo) + '（= 攻击者公钥，自签）' },
            { label: '叶新公钥', value: certreAlgText(leafPubInfo) + (leafPubRaw.trim() ? '（单独指定）' : '（= 攻击者公钥）') },
            { label: 'SKI/AKI 处理', value: skiMode === 'auto'
                ? '自动更新：根 SKI=SHA-1(攻击者公钥)，叶 SKI=SHA-1(叶新公钥)，叶 AKI=伪造根 SKI —— 链路 SKI/AKI 完全自洽'
                : '保留原值：SKI/AKI 仍指向原密钥 —— 校验 SKI/AKI 链接关系的实现会检出' }
        ]);

        // --- 校验矩阵 ---
        var forgedRootSt = certreParseCert(forgedRootDer);
        var forgedLeafSt = certreParseCert(forgedLeafDer);
        var pRootSelf = certreVerifySig(forgedRootSt.tbs.rawBytes, forgedRootSt.sigBytes, priv.pubSpki, rootSign.sigAlgOid);
        var pLeafForged = certreVerifySig(forgedLeafSt.tbs.rawBytes, forgedLeafSt.sigBytes, priv.pubSpki, leafSign.sigAlgOid);
        var pLeafOrig = certreVerifySig(forgedLeafSt.tbs.rawBytes, forgedLeafSt.sigBytes, Array.prototype.slice.call(rootSt.spkiNode.rawBytes), leafSign.sigAlgOid);
        var pLeafBaseline = certreVerifySig(leafSt.tbs.rawBytes, leafSt.sigBytes, Array.prototype.slice.call(rootSt.spkiNode.rawBytes), leafSt.sigAlgOid);
        Promise.all([pRootSelf, pLeafForged, pLeafOrig, pLeafBaseline]).then(function (rs) {
            var rows = [];
            // 解析锚点
            var parseOk = true, parseErrs = [];
            try { certParse(forgedRootDer); } catch (e2) { parseOk = false; parseErrs.push('根：' + e2.message); }
            try { certParse(forgedLeafDer); } catch (e2) { parseOk = false; parseErrs.push('叶：' + e2.message); }
            rows.push({
                label: '结构解析锚点',
                value: parseOk ? '✅ 伪造根/叶均可被本页 cert.js 完整解析' : '❌ ' + parseErrs.join('；'),
                cls: parseOk ? 'jwt-valid' : 'jwt-invalid'
            });
            if (rs[3]) rows.push(certreVerRow('原叶证书签名校验（原根公钥）', rs[3], '基线'));
            rows.push(certreVerRow('伪造根自签校验（攻击者公钥）', rs[0], '预期通过'));
            rows.push(certreVerRow('伪造叶签名校验（伪造根公钥）', rs[1], '预期通过：链内自洽'));
            rows.push(certreVerRow('伪造叶签名校验（原根公钥）', rs[2], '预期失败：锚定真实信任根的实现会拒绝'));
            rows.push({
                label: 'SKI/AKI 链接检查',
                value: skiMode === 'auto'
                    ? '伪造链 SKI/AKI 相互匹配（叶 AKI = 伪造根 SKI）→ 只查链接关系不锚定根公钥的实现会放行伪造链'
                    : '伪造链 SKI/AKI 与密钥不一致（SKI 仍是原密钥哈希）→ 校验 SKI/AKI 一致性的实现会检出；不校验的实现放行',
                cls: 'jwt-invalid'
            });
            certAddTable(outEl, '伪造链校验矩阵', rows);
            showNotification('伪造链生成完成：' + (rs[1].ok && rs[2].ok === false ? '链内验签通过、原根验签失败（符合预期）' : '请查看校验矩阵'));
        });

        // --- 差异表 ---
        var oldRootOff = certreFieldOffsets(rootBytes);
        var newRootOff = certreFieldOffsets(forgedRootDer);
        var oldLeafOff = certreFieldOffsets(leafBytes);
        var newLeafOff = certreFieldOffsets(forgedLeafDer);
        certAddTable(outEl, '根证书 TBS 差异', [
            certreDiffRow('subjectPublicKeyInfo 偏移/长度', oldRootOff.spkiOff + '+' + oldRootOff.spkiLen, newRootOff.spkiOff + '+' + newRootOff.spkiLen, ' ⬅ 改动点'),
            certreDiffRow('SKI keyIdentifier 偏移/长度', certreOffText(oldRootOff.skiOff, oldRootOff.skiLen), certreOffText(newRootOff.skiOff, newRootOff.skiLen), skiMode === 'auto' ? ' ⬅ 改动点' : ''),
            certreDiffRow('AKI keyIdentifier 偏移/长度', certreOffText(oldRootOff.akiOff, oldRootOff.akiLen), certreOffText(newRootOff.akiOff, newRootOff.akiLen), ''),
            certreDiffRow('证书总长', oldRootOff.certLen, newRootOff.certLen, ' 字节')
        ]);
        certAddTable(outEl, '叶子证书 TBS 差异', [
            certreDiffRow('subjectPublicKeyInfo 偏移/长度', oldLeafOff.spkiOff + '+' + oldLeafOff.spkiLen, newLeafOff.spkiOff + '+' + newLeafOff.spkiLen, ' ⬅ 改动点'),
            certreDiffRow('SKI keyIdentifier 偏移/长度', certreOffText(oldLeafOff.skiOff, oldLeafOff.skiLen), certreOffText(newLeafOff.skiOff, newLeafOff.skiLen), skiMode === 'auto' ? ' ⬅ 改动点' : ''),
            certreDiffRow('AKI keyIdentifier 偏移/长度', certreOffText(oldLeafOff.akiOff, oldLeafOff.akiLen), certreOffText(newLeafOff.akiOff, newLeafOff.akiLen), skiMode === 'auto' ? ' ⬅ 改动点（已指向伪造根）' : ''),
            certreDiffRow('证书总长', oldLeafOff.certLen, newLeafOff.certLen, ' 字节')
        ]);

        rootPemEl.value = certrePem('CERTIFICATE', forgedRootDer);
        leafPemEl.value = certrePem('CERTIFICATE', forgedLeafDer);
    } catch (e) {
        outEl.textContent = '❌ ' + (e && e.message ? e.message : e);
        showNotification(e && e.message ? e.message : String(e));
    }
}

// ---------- 小工具与页面辅助 ----------

// 读取本页单选值（与 gmsm.js gmGetRadio 同思路，前缀独立避免跨页耦合）
function certreGetRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : null;
}

// 公钥信息 → 一行展示文本
function certreAlgText(info) {
    if (info.kind === 'rsa') return 'RSA（' + info.bits + ' 位）';
    if (info.kind === 'sm2') return 'SM2（' + certreHex(info.keyBytes).substr(0, 20) + '…）';
    if (info.kind === 'ec') return 'EC（OID ' + info.algOid + '）';
    return info.algOid ? '其他（OID ' + info.algOid + '）' : '未知';
}

// 差异表行：标签 | 原值 | 新值 | 备注
function certreDiffRow(label, oldV, newV, note) {
    var changed = String(oldV) !== String(newV);
    return {
        label: label,
        value: oldV + '  →  ' + newV + (changed ? '  （已变化）' : '  （不变）') + (note ? ' ' + note : ''),
        cls: changed ? 'jwt-invalid' : ''
    };
}

// 偏移+长度 → 文本（缺失给 —）
function certreOffText(off, len) {
    return off === null || off === undefined ? '—' : off + '+' + len;
}

// 生成 SM2 攻击密钥对并填入指定私钥输入框（tab: 's' 重签 / 'c' 链）
function certreGenKey(tab) {
    var kp = smCrypto.sm2.generateKeyPairHex();
    var el = document.getElementById(tab === 'c' ? 'certre-c-priv' : 'certre-s-priv');
    el.value = kp.privateKey;
    // 同步把对应"新公钥"框留空策略写进提示（不覆盖用户已填内容）
    showNotification('已生成 SM2 密钥对并填入私钥（公钥 ' + kp.publicKey.substr(0, 20) + '…，可在密钥格式转换页查看）');
}

// 清空（三个 Tab 共用一份清理函数，tab: 'r' | 's' | 'c'）
function certreClear(tab) {
    var ids = tab === 'r'
        ? ['certre-cert-in', 'certre-newpub', 'certre-signerpub', 'certre-r-pem']
        : tab === 's'
            ? ['certre-s-cert-in', 'certre-s-priv', 'certre-s-newpub', 'certre-s-pem']
            : ['certre-c-root', 'certre-c-leaf', 'certre-c-priv', 'certre-c-newpub', 'certre-c-rootpem', 'certre-c-leafpem'];
    ids.forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = '';
    });
    var outId = tab === 'r' ? 'certre-r-out' : tab === 's' ? 'certre-s-out' : 'certre-c-out';
    var out = document.getElementById(outId);
    if (out) out.textContent = '已清空';
}

// ---------- Node 对拍导出（浏览器中 module 未定义，此块自动跳过） ----------
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        certreParseCert: certreParseCert,
        certreRebuildCert: certreRebuildCert,
        certreFindSkiAki: certreFindSkiAki,
        certreSpkiInfo: certreSpkiInfo,
        certreSigAlgTlvFor: certreSigAlgTlvFor,
        certreParsePubInput: certreParsePubInput,
        certreParsePrivInput: certreParsePrivInput,
        certreBuildSm2Spki: certreBuildSm2Spki,
        certreBuildRsaSpki: certreBuildRsaSpki,
        certreVerifySig: certreVerifySig,
        certreSignBytes: certreSignBytes,
        certreFieldOffsets: certreFieldOffsets,
        certreIsSelfSigned: certreIsSelfSigned,
        certreSkiFromKeyBytes: certreSkiFromKeyBytes,
        certreSm2SigToRaw: certreSm2SigToRaw,
        certreBytesToBig: certreBytesToBig,
        certreModExp: certreModExp,
        certreEncodeOid: certreEncodeOid,
        certreTlv: certreTlv,
        certreAlgIdTlv: certreAlgIdTlv,
        certreToBytes: certreToBytes,
        certreHex: certreHex,
        certrePem: certrePem,
        certreInputToBytes: certreInputToBytes
    };
}
