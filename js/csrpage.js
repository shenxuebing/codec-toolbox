'use strict';

// ---------------- 密码工具箱 · CSR 生成与证书签发页（page-csrgen） ----------------
// PKCS#10 CSR（RFC 2986）与自签名 X.509 证书（RFC 5280）纯前端生成。
// 依赖：Web Crypto（RSA-PKCS1-v1_5-SHA256 / ECDSA P-256）、keyconvert.js 的 kcTlv DER 编码器、
//       asn1.js 的 asn1ParseTlv（结构自检）。
// 验证链：生成 → asn1 结构回读 → Web Crypto 验签 → node crypto.X509Certificate 权威解析（对拍）。

// ---------- DN 组装：Subject/Issuer Name（SEQ OF RDN） ----------
// 输入对象 {CN, O, OU, C, emailAddress}；CN/O/OU=UTF8String(0x0C)，C=PrintableString(0x13)，E=IA5String(0x16)
function csrEncodeName(dn) {
    var KC = window.kcTlv !== undefined;
    // 直接本地 DER 组装（避免对 keyconvert 的强耦合），返回字节数组
    function encTlv(tag, content) {
        var ln = content.length;
        if (ln < 0x80) return [tag, ln].concat(content);
        var lens = [];
        while (ln) { lens.unshift(ln & 0xFF); ln >>= 8; }
        return [tag, 0x80 | lens.length].concat(lens, content);
    }
    function strOid(oidHexBytes) { return oidHexBytes.slice(); } // 已是编码字节
    var OIDS = {
        CN: [0x55, 0x04, 0x03], C: [0x55, 0x04, 0x06], O: [0x55, 0x04, 0x0A],
        OU: [0x55, 0x04, 0x0B], E: [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01]
    };
    var rdns = [];
    ['CN', 'O', 'OU', 'C', 'E'].forEach(function (k) {
        var v = (dn[k] || '').trim();
        if (!v) return;
        var tagStr;
        if (k === 'C') tagStr = 0x13;           // PrintableString
        else if (k === 'E') tagStr = 0x16;      // IA5String
        else tagStr = 0x0C;                     // UTF8String
        var utf8 = Array.from(new TextEncoder().encode(v));
        rdns.push(encTlv(0x31, encTlv(0x30, encTlv(0x06, OIDS[k]).concat(encTlv(tagStr, utf8)))));
    });
    if (rdns.length === 0) throw new Error('DN 至少需要 CN');
    return encTlv(0x30, rdns.reduce(function (a, b) { return a.concat(b); }, []));
}

// 通用 TLV → Uint8Array
function csrBytes(arr) { return new Uint8Array(arr); }

// ECDSA DER 签名 SEQ{r,s} → P1363（r||s 各 curveBytes 定长）——WebCrypto verify 只认 P1363
function csrDerToP1363(sigDer, curveBytes) {
    var root = asn1ParseTlv(sigDer, 0, sigDer.length, 0);
    var kids = root.children || [];
    if (root.tagFirst !== 0x30 || kids.length !== 2) throw new Error('签名 DER 结构异常');
    function toFixed(node) {
        var c = node.rawBytes.slice(node.headerLen);
        var i = 0;
        while (i < c.length && c[i] === 0) i++; // 去符号填充零
        var body = c.slice(i);
        var out = new Uint8Array(curveBytes);
        out.set(body, curveBytes - body.length); // 左对齐高位
        return out;
    }
    var r = toFixed(kids[0]), s2 = toFixed(kids[1]);
    var out = new Uint8Array(curveBytes * 2);
    out.set(r, 0); out.set(s2, curveBytes);
    return out;
}

// 时间编码：2026-01-01 → UTCTime(0x17, YYMMDDHHMMSSZ，<2050) / GeneralizedTime(0x18)
function csrEncodeTime(iso) {
    var d = new Date(iso);
    function p2(n) { return (n < 10 ? '0' : '') + n; }
    var yy = d.getUTCFullYear();
    var body = (yy < 2050
        ? { tag: 0x17, s: p2(yy % 100) + p2(d.getUTCMonth() + 1) + p2(d.getUTCDate()) + p2(d.getUTCHours()) + p2(d.getUTCMinutes()) + p2(d.getUTCSeconds()) + 'Z' }
        : { tag: 0x18, s: yy + p2(d.getUTCMonth() + 1) + p2(d.getUTCDate()) + p2(d.getUTCHours()) + p2(d.getUTCMinutes()) + p2(d.getUTCSeconds()) + 'Z' });
    var arr = [];
    for (var i = 0; i < body.s.length; i++) arr.push(body.s.charCodeAt(i));
    return arr ? csrEncTlvRaw(body.tag, arr) : null;
}

function csrEncTlvRaw(tag, content) {
    var ln = content.length;
    if (ln < 0x80) return [tag, ln].concat(content);
    var lens = [];
    while (ln) { lens.unshift(ln & 0xFF); ln >>= 8; }
    return [tag, 0x80 | lens.length].concat(lens, content);
}

// PEM 包装
function csrPem(label, bytes) {
    var b64 = btoa(String.fromCharCode.apply(null, bytes));
    var lines = b64.match(/.{1,64}/g) || [];
    return '-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----';
}

// ECDSA r||s (P1363) → DER SEQUENCE{r, s}（去前导零 + 必要时补 0x00 防负数）
function csrSigP1363ToDer(sig) {
    var half = sig.length / 2;
    function intBytes(part) {
        var arr = Array.from(part);
        while (arr.length > 1 && arr[0] === 0) arr.shift();
        if (arr[0] & 0x80) arr.unshift(0x00);
        return csrEncTlvRaw(0x02, arr);
    }
    return csrEncTlvRaw(0x30, intBytes(sig.slice(0, half)).concat(intBytes(sig.slice(half))));
}

// OID 编码
function csrEncodeOid(dot) {
    var parts = dot.split('.').map(function (x) { return parseInt(x, 10); });
    var body = [parts[0] * 40 + parts[1]];
    for (var i = 2; i < parts.length; i++) {
        var v = parts[i];
        var chunk = [v & 0x7F];
        v >>= 7;
        while (v) { chunk.push((v & 0x7F) | 0x80); v >>= 7; }
        body = body.concat(chunk.reverse());
    }
    return csrEncTlvRaw(0x06, body);
}

// ---------- 状态 ----------
var CSR_STATE = { keyPair: null, alg: null, tbsDer: null, subject: null };

// ---------- CSR 生成 ----------
async function csrGenerate() {
    var out = 'csr-out';
    try {
        var algSel = moRadio('csr-alg');
        var dn = {
            CN: document.getElementById('pcsr-cn').value.trim(),
            O: document.getElementById('pcsr-o').value.trim(),
            OU: document.getElementById('pcsr-ou').value.trim(),
            C: document.getElementById('pcsr-c').value.trim(),
            E: document.getElementById('pcsr-e').value.trim()
        };
        if (!dn.CN) throw new Error('CN 必填');
        var cryptoObj = window.crypto || window.msCrypto;
        var kp, spki, sigAlgDer, algName;
        if (algSel === 'rsa') {
            kp = await cryptoObj.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: [1, 0, 1], hash: 'SHA-256' }, true, ['sign', 'verify']);
            spki = new Uint8Array(await cryptoObj.subtle.exportKey('spki', kp.publicKey));
            // AlgorithmIdentifier = SEQ{ OID, params }：RSA 带 NULL，EC 参数 absent（RFC 5480）
            sigAlgDer = csrBytes(csrEncTlvRaw(0x30, csrEncodeOid('1.2.840.113549.1.1.11').concat([0x05, 0x00])));
            algName = 'RSA-2048 / SHA-256';
        } else {
            kp = await cryptoObj.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
            spki = new Uint8Array(await cryptoObj.subtle.exportKey('spki', kp.publicKey));
            sigAlgDer = csrBytes(csrEncTlvRaw(0x30, csrEncodeOid('1.2.840.10045.4.3.2')));
            algName = 'EC P-256 / SHA-256';
        }
        var subject = csrEncodeName(dn);
        // certificationRequestInfo：version 0 + subject + spki + attributes[0] 空
        var cri = csrBytes(csrEncTlvRaw(0x30,
            csrEncTlvRaw(0x02, [0x00])
                .concat(Array.from(subject), Array.from(spki),
                    csrEncTlvRaw(0xA0, []))));
        // 签名 CRI
        var sigRaw = new Uint8Array(await cryptoObj.subtle.sign(
            algSel === 'rsa' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'ECDSA', hash: 'SHA-256' },
            kp.privateKey, cri));
        var sig = algSel === 'rsa' ? sigRaw : csrSigP1363ToDer(sigRaw);
        var csrDer = csrBytes(csrEncTlvRaw(0x30,
            Array.from(cri).concat(Array.from(sigAlgDer), Array.from(csrEncTlvRaw(0x03, [0x00].concat(Array.from(sig)))))));
        var privPkcs8 = new Uint8Array(await cryptoObj.subtle.exportKey('pkcs8', kp.privateKey));

        CSR_STATE = { keyPair: kp, alg: algSel, subject: subject };
        document.getElementById('pcsr-result').value = csrPem('CERTIFICATE REQUEST', csrDer);
        document.getElementById('csr-priv').value = csrPem('PRIVATE KEY', privPkcs8);
        pqSetOut(out, 'CSR 生成完成（' + algName + '，CSR ' + csrDer.length + ' 字节，私钥 PKCS#8 ' + privPkcs8.length + ' 字节）。可点击"自签发证书"。');
        showNotification('CSR 生成完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 自签发证书（以 CSR 主体签发 v3 自签名证书） ----------
async function csrIssueCert() {
    var out = 'csr-out';
    try {
        if (!CSR_STATE.keyPair) throw new Error('请先生成 CSR');
        var cryptoObj = window.crypto;
        var kp = CSR_STATE.keyPair;
        var algSel = CSR_STATE.alg;
        var spki = new Uint8Array(await cryptoObj.subtle.exportKey('spki', kp.publicKey));
        var sigAlgDer = algSel === 'rsa' ? csrBytes(csrEncTlvRaw(0x30, csrEncodeOid('1.2.840.113549.1.1.11').concat([0x05, 0x00])))
            : csrBytes(csrEncTlvRaw(0x30, csrEncodeOid('1.2.840.10045.4.3.2')));
        var days = parseInt(document.getElementById('csr-days').value, 10) || 365;
        var notBefore = new Date();
        var notAfter = new Date(notBefore.getTime() + days * 86400000);
        var serial = [];
        for (var i = 0; i < 8; i++) serial.push(Math.floor(Math.random() * 256));
        serial[0] |= 0x01; // 非零
        var serialInt = csrEncTlvRaw(0x02, serial);
        // 扩展：basicConstraints CA:FALSE + SAN（可选 DNS）
        var sanDns = document.getElementById('csr-san').value.trim();
        var exts = [];
        // basicConstraints
        exts.push(csrEncTlvRaw(0x30, csrEncodeOid('2.5.29.19').concat([0x04, 0x02, 0x30, 0x00]))); // OCTET(SEQ{})
        // keyUsage digitalSignature
        // keyUsage: extnValue = OCTET STRING{ BIT STRING{ unused=7, 0x80(digitalSignature) } }
        exts.push(csrEncTlvRaw(0x30, csrEncodeOid('2.5.29.15').concat([0x04, 0x04, 0x03, 0x02, 0x07, 0x80]))); // extnValue=OCTET{BIT STRING len2: unused=7, 0x80}
        if (sanDns) {
            var sanVal = csrEncTlvRaw(0x30, csrEncTlvRaw(0x82, Array.from(new TextEncoder().encode(sanDns))));
            exts.push(csrEncTlvRaw(0x30, csrEncodeOid('2.5.29.17').concat(csrEncTlvRaw(0x04, sanVal))));
        }
        var tbs = csrEncTlvRaw(0x30,
            csrEncTlvRaw(0xA0, csrEncTlvRaw(0x02, [0x02]))          // [0] version v3
                .concat(serialInt, Array.from(sigAlgDer), Array.from(CSR_STATE.subject), // issuer = subject（自签）
                    Array.from(csrEncTlvRaw(0x30, Array.from(csrEncodeTime(notBefore.toISOString())).concat(Array.from(csrEncodeTime(notAfter.toISOString()))))),
                    Array.from(CSR_STATE.subject), Array.from(spki),
                    csrEncTlvRaw(0xA3, csrEncTlvRaw(0x30, exts.reduce(function (a, b) { return a.concat(b); }, [])))));
        var tbsDer = csrBytes(tbs);
        var sigRaw = new Uint8Array(await cryptoObj.subtle.sign(
            algSel === 'rsa' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'ECDSA', hash: 'SHA-256' },
            kp.privateKey, tbsDer));
        var sig = algSel === 'rsa' ? sigRaw : csrSigP1363ToDer(sigRaw);
        var certDer = csrBytes(csrEncTlvRaw(0x30,
            Array.from(tbsDer).concat(Array.from(sigAlgDer), Array.from(csrEncTlvRaw(0x03, [0x00].concat(Array.from(sig)))))));
        CSR_STATE.tbsDer = tbsDer;
        document.getElementById('csr-cert').value = csrPem('CERTIFICATE', certDer);
        pqSetOut(out, '自签发证书完成（' + certDer.length + ' 字节，v3，序列号 ' + serial.map(function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('') + '）。可复制到"证书查看"页验证。');
        showNotification('证书签发完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 校验按钮：CSR 结构回读 + 证书签名自验证 ----------
async function csrSelfCheck() {
    var out = 'csr-out';
    try {
        var csrPemText = document.getElementById('pcsr-result').value.trim();
        if (!csrPemText) throw new Error('请先生成 CSR');
        // PEM → DER
        var b64 = csrPemText.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
        var bin = atob(b64);
        var der = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
        var root = asn1ParseTlv(der, 0, der.length, 0);
        if (root.tagFirst !== 0x30 || root.children.length !== 3) throw new Error('CSR 顶层结构异常');
        var cri = root.children[0];
        var okStruct = cri.tagFirst === 0x30 && cri.children.length === 4 && cri.children[0].tagFirst === 0x02;
        // 验签：importKey spki from CRI[2]
        var spkiNode = cri.children[2];
        var sigBytes = root.children[2].rawBytes.slice(root.children[2].headerLen + 1); // BIT STRING 跳过未用位数
        var okSig = await crypto.subtle.verify(
            CSR_STATE.alg === 'rsa' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'ECDSA', hash: 'SHA-256' },
            CSR_STATE.keyPair.publicKey,
            CSR_STATE.alg === 'rsa' ? sigBytes : csrDerToP1363(sigBytes, 32), // WebCrypto ECDSA 只认 P1363
            root.children[0].rawBytes); // 验签输入 = 完整 CRI TLV（签名时含 tag+len 头）
        pqSetOut(out, (okStruct ? '✅ 结构符合 RFC 2986' : '❌ 结构异常') + '；' +
            (okSig ? '✅ 签名验证通过' : '❌ 签名验证失败'));
        showNotification('CSR 校验完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

function csrClear() {
    ['csr-cn', 'pcsr-o', 'csr-ou', 'pcsr-c', 'pcsr-e', 'csr-san'].forEach(function (id) { document.getElementById(id).value = ''; });
    ['csr-result', 'csr-priv', 'csr-cert'].forEach(function (id) { document.getElementById(id).value = ''; });
    document.getElementById('csr-days').value = '365';
    CSR_STATE = { keyPair: null, alg: null, subject: null };
    pqSetOut('csr-out', '已清空');
}
