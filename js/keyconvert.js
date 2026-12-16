'use strict';

// ---------------- 密码工具箱 · 密钥格式转换页（page-keyconvert） ----------------
// PKCS#1 / PKCS#8 / SEC1 / X.509 SPKI 的 DER 解析与互转（依赖 asn1.js 全局）。
// 私钥识别：PKCS#8 PrivateKeyInfo（SEQ{INT, AlgId, OCTET}）→ 剥壳得 PKCS#1 RSA
//   或 SEC1 EC；裸 PKCS#1 RSAPrivateKey（9 个 INTEGER）；裸 SEC1 ECPrivateKey。
// 公钥识别：SPKI（SEQ{AlgId, BIT STRING}），RSA 按 PKCS#1 RSAPublicKey 展开 n/e，
//   EC 取 04||X||Y 非压缩点。
// 互转输出：PKCS#8 ↔ PKCS#1（RSA）、SPKI（RSA 由 n/e 重编码；EC 用内嵌公钥）、JWK 导出。

function kcContent(node) { return node.rawBytes.slice(node.headerLen); }

// PEM / Base64 / Hex 自适应 → 字节（纯 hex 优先，避免 4 倍长 hex 被误判 Base64）
function kcInputToBytes(raw) {
    var b64Match = raw.match(/-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/);
    if (!b64Match) {
        var hexTry = raw.replace(/0[xX]/g, '').replace(/[\s:]+/g, '');
        if (/^[0-9a-fA-F]+$/.test(hexTry) && hexTry.length % 2 === 0) {
            var hout = new Uint8Array(hexTry.length / 2);
            for (var hi = 0; hi < hout.length; hi++) hout[hi] = parseInt(hexTry.substr(hi * 2, 2), 16);
            return hout;
        }
        var bin = atob(raw.replace(/\s+/g, ''));
        var bout = new Uint8Array(bin.length);
        for (var bi = 0; bi < bin.length; bi++) bout[bi] = bin.charCodeAt(bi);
        return bout;
    }
    var b64 = b64Match[1];
    var bin2 = atob(b64.replace(/\s+/g, ''));
    var out = new Uint8Array(bin2.length);
    for (var i = 0; i < bin2.length; i++) out[i] = bin2.charCodeAt(i);
    return out;
}

function kcPem(label, bytes) {
    var b64 = btoa(String.fromCharCode.apply(null, bytes));
    var lines = b64.match(/.{1,64}/g) || [];
    return '-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----';
}

function kcBigToBytes(v) {
    if (v === 0n) return new Uint8Array([0]);
    var hex = v.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function kcBytesToBig(c) {
    var v = 0n;
    for (var i = 0; i < c.length; i++) v = v * 256n + BigInt(c[i]);
    return v;
}

function kcHex(bytes) {
    return Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
}

function kcB64u(bytes) {
    var b64 = btoa(String.fromCharCode.apply(null, bytes));
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function kcB64uToBytes(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// 手写 DER 编码（互转输出用）
function kcTlv(tag, content) {
    var ln = content.length;
    if (ln < 0x80) return [tag, ln].concat(Array.prototype.slice.call(content));
    var lens = [];
    while (ln) { lens.unshift(ln & 0xFF); ln >>= 8; }
    return [tag, 0x80 | lens.length].concat(lens, Array.prototype.slice.call(content));
}

function kcBytes(parts) { return new Uint8Array(parts); }

var KC_EC_CURVES = {
    '1.2.840.10045.3.1.7': { name: 'prime256v1 (P-256)', crv: 'P-256', bits: 256 },
    '1.2.840.10045.3.1.1': { name: 'prime192v1 (P-192)', crv: 'P-192', bits: 192 },
    '1.2.840.10045.3.1.34': { name: 'secp256k1', crv: 'secp256k1', bits: 256 },
    '1.2.840.10045.3.1.36': { name: 'secp384r1 (P-384)', crv: 'P-384', bits: 384 },
    '1.2.840.10045.3.1.57': { name: 'secp521r1 (P-521)', crv: 'P-521', bits: 521 },
    '1.2.156.10197.1.301': { name: 'SM2 椭圆曲线', crv: 'SM2', bits: 256 }
};

var KC_RSA_FIELDS = ['版本', 'n (模数)', 'e (公钥指数)', 'd (私钥指数)', 'p', 'q', 'dP', 'dQ', 'qInv'];

// 解析 RSA 私钥 PKCS#1 → 字段数组
function kcParseRsaPriv(node) {
    var kids = node.children || [];
    if (node.tagFirst !== 0x30 || kids.length < 9) throw new Error('RSAPrivateKey 应含 9 个 INTEGER，实得 ' + kids.length);
    var rows = [];
    for (var i = 0; i < 9; i++) {
        var v = kcBytesToBig(kcContent(kids[i]));
        var show = i === 0 ? String(v) : '0x' + kcHex(kcContent(kids[i]));
        rows.push([KC_RSA_FIELDS[i], show]);
    }
    return { alg: 'RSA', rows: rows, ints: kids.map(function (k) { return kcBytesToBig(kcContent(k)); }) };
}

// 解析 SEC1 ECPrivateKey
function kcParseSec1(node, curveOidKnown) {
    var kids = node.children || [];
    if (node.tagFirst !== 0x30 || kids.length < 2) throw new Error('ECPrivateKey 结构异常');
    var curve = curveOidKnown || '（外层未给出，参数缺席）';
    var idx = 1;
    var privHex = kcHex(kcContent(kids[1]));
    var pubHex = '';
    for (var i = 2; i < kids.length; i++) {
        if (kids[i].tagFirst === 0x01 && kids[i].children.length && kids[i].children[0].tagFirst === 0x06) {
            var dot = asn1DecodeOid(kcContent(kids[i].children[0]));
            curve = dot + '（' + (KC_EC_CURVES[dot] ? KC_EC_CURVES[dot].name : '未知曲线') + '）';
        }
        if (kids[i].tagFirst === 0xA1 && kids[i].children.length) {
            var bits = kcContent(kids[i].children[0]);
            pubHex = kcHex(bits[0] === 0 ? bits.slice(1) : bits); // BIT STRING 首字节为未使用位数，必须剥掉
        }
    }
    var rows = [['私钥 d', '0x' + privHex], ['曲线', curve]];
    if (pubHex) rows.push(['公钥 (非压缩)', '04…(' + ((pubHex.length / 2) - 1) + ' 字节) 0x' + pubHex.slice(0, 40) + '…']);
    return { alg: 'EC', rows: rows, privHex: privHex, pubHex: pubHex, curve: curve };
}

// 识别私钥（PKCS#8 剥壳 / 裸 PKCS#1 / 裸 SEC1）
function kcParseAnyPrivate(bytes) {
    var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
    if (root.tagFirst !== 0x30) throw new Error('顶层应为 SEQUENCE');
    var kids = root.children || [];
    // PKCS#8: SEQ { version INT, privateKeyAlgorithm AlgId, privateKey OCTET, attributes [0] OPTIONAL }
    if (kids.length >= 3 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x30 && kids[2].tagFirst === 0x04) {
        var dot = asn1DecodeOid(kcContent(kids[1].children[0]));
        var inner = kcContent(kids[2]);
        var innerRoot = asn1ParseTlv(inner, 0, inner.length, 0);
        if (dot === '1.2.840.113549.1.1.1') {
            var rsa = kcParseRsaPriv(innerRoot);
            rsa.rows.unshift(['外层格式', 'PKCS#8 PrivateKeyInfo']);
            rsa.pk8 = { algNode: kids[1], privDer: inner };
            return rsa;
        }
        if (dot === '1.2.840.10045.2.1') {
            var curveDot = kids[1].children[1] ? asn1DecodeOid(kcContent(kids[1].children[1])) : null;
            var ec = kcParseSec1(innerRoot, curveDot ? curveDot + '（' + (KC_EC_CURVES[curveDot] || {}).name + '）' : null);
            ec.rows.unshift(['外层格式', 'PKCS#8 PrivateKeyInfo']);
            ec.pk8 = { algNode: kids[1], privDer: inner };
            return ec;
        }
        throw new Error('PKCS#8 内层算法未支持：' + dot + '（' + (asn1OidName(dot) || '未知') + '）');
    }
    // 裸 PKCS#1 RSAPrivateKey：9 个 INTEGER 且第 2 个（n）很大、第 3 个（e）常见 65537
    if (kids.length === 9 && kids.every(function (k) { return k.tagFirst === 0x02; })) {
        var rsa1 = kcParseRsaPriv(root);
        rsa1.rows.unshift(['外层格式', 'PKCS#1 RSAPrivateKey']);
        return rsa1;
    }
    // 裸 SEC1 ECPrivateKey：{ INT 1, OCTET d, [0]/[1] … }
    if (kids.length >= 2 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x04) {
        var ec1 = kcParseSec1(root, null);
        ec1.rows.unshift(['外层格式', 'SEC1 ECPrivateKey']);
        return ec1;
    }
    throw new Error('未识别的私钥格式（既非 PKCS#8 / PKCS#1 / SEC1）');
}

// 识别公钥 SPKI
function kcParsePublic(bytes) {
    var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
    if (root.tagFirst !== 0x30 || (root.children || []).length < 2) throw new Error('SPKI 应为 SEQ{AlgId, BIT STRING}');
    var algId = root.children[0];
    var spkiBits = kcContent(root.children[1]);
    var dot = asn1DecodeOid(kcContent(algId.children[0]));
    var rows = [['外层格式', 'X.509 SubjectPublicKeyInfo'], ['算法', dot + '（' + (asn1OidName(dot) || '未知') + '）']];
    if (dot === '1.2.840.113549.1.1.1') {
        // BIT STRING 首字节为未使用位数(0)，其后是 DER RSAPublicKey
        var inner = spkiBits.slice(1);
        var rr = asn1ParseTlv(inner, 0, inner.length, 0);
        var n = kcBytesToBig(kcContent(rr.children[0]));
        var e = kcBytesToBig(kcContent(rr.children[1]));
        rows.push(['n (模数) (' + n.toString(2).length + ' 位)', '0x' + kcHex(kcContent(rr.children[0])).slice(0, 64) + '…']);
        rows.push(['e (公钥指数)', String(e)]);
        return { alg: 'RSA', rows: rows, n: n, e: e };
    }
    if (dot === '1.2.840.10045.2.1') {
        var curveDot = algId.children[1] ? asn1DecodeOid(kcContent(algId.children[1])) : null;
        var info = curveDot && KC_EC_CURVES[curveDot];
        rows.push(['曲线', curveDot + '（' + (info ? info.name : '未知') + '）']);
        var point = spkiBits.slice(1);
        rows.push(['公钥点', point[0] === 0x04 ? '非压缩 04…(' + (point.length - 1) + ' 字节)' : '压缩形式 (前缀 0x' + point[0].toString(16) + ')']);
        rows.push(['坐标 (hex)', '0x' + kcHex(point).slice(0, 64) + '…']);
        return { alg: 'EC', rows: rows, point: point, curveDot: curveDot };
    }
    rows.push(['公钥位串', kcHex(spkiBits).slice(0, 64) + '…']);
    return { alg: dot, rows: rows };
}

// 解析入口
function kcParse() {
    var outEl = document.getElementById('kc-out');
    var raw = document.getElementById('kc-in').value.trim();
    if (!raw) { outEl.textContent = '请粘贴密钥（PEM / Base64 / Hex）'; return; }
    try {
        var bytes = kcInputToBytes(raw);
        var probe = asn1ParseTlv(bytes, 0, bytes.length, 0);
        var kids = probe.children || [];
        var isPriv = (kids.length >= 3 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x30 && kids[2].tagFirst === 0x04) ||
            (kids.length === 9 && kids.every(function (k) { return k.tagFirst === 0x02; })) ||
            (kids.length >= 2 && kids[0].tagFirst === 0x02 && kids[1].tagFirst === 0x04);
        var info = isPriv ? kcParseAnyPrivate(bytes) : kcParsePublic(bytes);
        info.bytes = bytes;
        info.isPriv = isPriv;
        window._kcInfo = info;
        outEl.innerHTML = '';
        info.rows.forEach(function (pair) {
            var d1 = document.createElement('div');
            d1.style.cssText = 'margin-bottom:6px;';
            var b1 = document.createElement('b');
            b1.textContent = pair[0] + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(pair[1]));
            outEl.appendChild(d1);
        });
        showNotification('密钥解析完成（' + info.alg + (isPriv ? ' 私钥' : ' 公钥') + '）');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

// 导出 JWK
function kcExportJwk() {
    var outEl = document.getElementById('kc-out');
    var info = window._kcInfo;
    if (!info) { outEl.textContent = '请先解析密钥'; return; }
    try {
        var jwk;
        if (info.alg === 'RSA' && info.isPriv) {
            var ii = info.ints; // [version,n,e,d,p,q,dp,dq,qinv]
            jwk = { kty: 'RSA', n: kcB64u(kcBigToBytes(ii[1])), e: kcB64u(kcBigToBytes(ii[2])),
                d: kcB64u(kcBigToBytes(ii[3])), p: kcB64u(kcBigToBytes(ii[4])), q: kcB64u(kcBigToBytes(ii[5])),
                dp: kcB64u(kcBigToBytes(ii[6])), dq: kcB64u(kcBigToBytes(ii[7])), qi: kcB64u(kcBigToBytes(ii[8])) };
        } else if (info.alg === 'RSA') {
            jwk = { kty: 'RSA', n: kcB64u(kcBigToBytes(info.n)), e: kcB64u(kcBigToBytes(info.e)) };
        } else if (info.alg === 'EC' && info.isPriv) {
            var crv = (info.curve.match(/P-\d+|SM2|secp256k1|P-\d{3}/) || [null])[0];
            jwk = { kty: 'EC', crv: crv || '(未知)', d: kcB64u(kcHexToBytesLocal(info.privHex)) };
            if (info.pubHex) {
                var pt = kcHexToBytesLocal(info.pubHex);
                var half = (pt.length - 1) / 2;
                jwk.x = kcB64u(pt.slice(1, 1 + half));
                jwk.y = kcB64u(pt.slice(1 + half));
            }
        } else if (info.alg === 'EC') {
            var half2 = (info.point.length - 1) / 2;
            jwk = { kty: 'EC', crv: (KC_EC_CURVES[info.curveDot] || {}).crv || '(未知)',
                x: kcB64u(info.point.slice(1, 1 + half2)), y: kcB64u(info.point.slice(1 + half2)) };
        } else {
            throw new Error('该算法不支持 JWK 导出');
        }
        outEl.textContent = JSON.stringify(jwk, null, 2);
        showNotification('JWK 导出完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

function kcHexToBytesLocal(hex) {
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

// PEM 互转：私钥 PKCS#1 ↔ PKCS#8；公钥 SPKI
function kcConvert(target) {
    var outEl = document.getElementById('kc-out');
    var info = window._kcInfo;
    if (!info) { outEl.textContent = '请先解析密钥'; return; }
    try {
        if (target === 'pkcs8') {
            if (info.alg === 'RSA' && info.isPriv) {
                // PKCS#1 → PKCS#8：包装 PrivateKeyInfo{0, rsaEncryption, OCTET(privDer)}
                var one = kcTlv(0x02, [0x01, 0x00]);
                var rsaOid = kcTlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
                var algId = kcTlv(0x30, rsaOid.concat([0x05, 0x00]));
                var octet = kcTlv(0x04, Array.prototype.slice.call(info.bytes));
                var pk8 = kcBytes(kcTlv(0x30, one.concat(algId, octet)));
                outEl.textContent = kcPem('PRIVATE KEY', pk8);
            } else if (info.isPriv && info.pk8) {
                outEl.textContent = '已是 PKCS#8 格式：\n' + kcPem('PRIVATE KEY', info.bytes);
            } else throw new Error('请先解析 RSA 私钥');
        } else if (target === 'pkcs1') {
            if (info.alg === 'RSA' && info.isPriv) {
                var p1 = info.pk8 ? info.pk8.privDer : info.bytes;
                outEl.textContent = kcPem('RSA PRIVATE KEY', new Uint8Array(p1));
            } else throw new Error('请先解析 RSA 私钥');
        } else if (target === 'spki') {
            if (info.alg === 'RSA' && info.isPriv) {
                var ii2 = info.ints;
                var nB = kcBigToBytes(ii2[1]);
                if (nB[0] & 0x80) { var nb2 = new Uint8Array(nB.length + 1); nb2[0] = 0; nb2.set(nB, 1); nB = nb2; }
                var eB = kcBigToBytes(ii2[2]);
                var rsaPub = kcBytes(kcTlv(0x30, kcTlv(0x02, Array.prototype.slice.call(nB)).concat(Array.prototype.slice.call(kcTlv(0x02, Array.prototype.slice.call(eB))))));
                var bits = new Uint8Array(rsaPub.length + 1);
                bits[0] = 0;
                bits.set(rsaPub, 1);
                var rsaOid2 = kcTlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
                var spki = kcBytes(kcTlv(0x30, kcTlv(0x30, rsaOid2.concat([0x05, 0x00])).concat(Array.prototype.slice.call(kcTlv(0x03, Array.prototype.slice.call(bits))))));
                outEl.textContent = kcPem('PUBLIC KEY', spki);
            } else if (!info.isPriv && info.alg === 'RSA') {
                outEl.textContent = '已是 SPKI 格式，请对原始输入重解析为 PEM（暂不支持重新包装）';
            } else throw new Error('仅支持由 RSA 私钥派生 SPKI');
        }
        showNotification('转换完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

function kcClear() {
    document.getElementById('kc-in').value = '';
    document.getElementById('kc-out').textContent = '粘贴密钥后点击解析';
    window._kcInfo = null;
}
