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

// ---------------- 椭圆曲线点压缩 / 解压（page-keyconvert 新增 Section，前缀 eccp-） ----------------
// 未压缩 65 字节（04||X||Y，04 前缀可省略即 64 字节 X||Y）↔ 压缩 33 字节（02/03||X）。
// 解压利用三条曲线 p ≡ 3 (mod 4)：c = x³+ax+b mod p，y = c^((p+1)/4) mod p 直接开方，
// 再按压缩前缀（02=偶 / 03=奇）选定 ±√ 中的一个；解压结果必须回代曲线方程校验。
// 曲线参数 p/a/b/n/Gx/Gy 为标准常量，页面「参数自检」做程序化对拍：G 在曲线上、
// 解压(Gx) 复原 Gy 常量、随机 k·G 在曲线上、n·G = 无穷远点。

var ECCP_CURVES = {
    sm2: {
        name: 'SM2 (sm2p256v1)',
        p: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFFn,
        a: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFCn,
        b: 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93n,
        n: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123n,
        gx: 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7n,
        gy: 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0n
    },
    p256: {
        name: 'NIST P-256 (secp256r1)',
        p: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn,
        a: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFCn,
        b: 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn,
        n: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n,
        gx: 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296n,
        gy: 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5n
    },
    k1: {
        name: 'secp256k1',
        p: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn,
        a: 0n,
        b: 7n,
        n: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n,
        gx: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
        gy: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n
    }
};

// 读所选曲线
function eccpGetCurve() {
    var v = moRadio('eccp-curve');
    var c = ECCP_CURVES[v];
    if (!c) throw new Error('请先选择曲线');
    return c;
}

// Hex 清洗：容忍 0x 前缀、空格、冒号分隔；校验长度与字符
function eccpHexClean(s, wantLen, what) {
    var t = String(s == null ? '' : s).trim().replace(/^0x/i, '').replace(/[\s:]+/g, '');
    if (!t) throw new Error('请输入' + what);
    if (!/^[0-9a-fA-F]+$/.test(t)) throw new Error(what + '含非十六进制字符');
    if (t.length !== wantLen) throw new Error(what + '长度应为 ' + wantLen + ' 个 Hex 字符（' + (wantLen / 2) + ' 字节），实得 ' + t.length);
    return t;
}

// 曲线方程验证：y² ≡ x³ + ax + b (mod p)
function eccpOnCurve(c, x, y) {
    var left = (y * y) % c.p;
    var right = ((x * x % c.p) * x + c.a * x + c.b) % c.p;
    right = ((right % c.p) + c.p) % c.p;
    return left === right;
}

// 快速模幂（BigInt）
function eccpPowMod(base, exp, mod) {
    var r = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp & 1n) r = r * base % mod;
        base = base * base % mod;
        exp >>= 1n;
    }
    return r;
}

// 无穷远点 / 仿射点加 / 点倍（通用曲线参数版本，Montgomery ladder 标量乘自检用）
function eccpInfinity() { return { inf: true, x: 0n, y: 0n }; }
function eccpIsInf(P) { return !P || P.inf; }
function eccpModInv(a, p) {
    a = ((a % p) + p) % p;
    if (a === 0n) throw new Error('模逆不存在：a ≡ 0');
    var old_r = a, r = p, old_s = 1n, s = 0n;
    while (r !== 0n) {
        var q = old_r / r;
        var t = old_r - q * r; old_r = r; r = t;
        t = old_s - q * s; old_s = s; s = t;
    }
    if (old_r !== 1n) throw new Error('模逆不存在：gcd ≠ 1');
    return ((old_s % p) + p) % p;
}
function eccpAdd(c, P1, P2) {
    if (eccpIsInf(P1)) return P2;
    if (eccpIsInf(P2)) return P1;
    if (P1.x === P2.x) {
        if ((P1.y + P2.y) % c.p === 0n) return eccpInfinity();
        return eccpDouble(c, P1);
    }
    var lam = ((P2.y - P1.y) % c.p + c.p) % c.p * eccpModInv(((P2.x - P1.x) % c.p + c.p) % c.p, c.p) % c.p;
    var x3 = (lam * lam - P1.x - P2.x) % c.p;
    x3 = ((x3 % c.p) + c.p) % c.p;
    var y3 = (lam * (P1.x - x3) - P1.y) % c.p;
    y3 = ((y3 % c.p) + c.p) % c.p;
    return { inf: false, x: x3, y: y3 };
}
function eccpDouble(c, P) {
    if (eccpIsInf(P) || P.y === 0n) return eccpInfinity();
    var lam = (3n * P.x % c.p * P.x + c.a) % c.p * eccpModInv(2n * P.y % c.p, c.p) % c.p;
    var x3 = (lam * lam - 2n * P.x) % c.p;
    x3 = ((x3 % c.p) + c.p) % c.p;
    var y3 = (lam * (P.x - x3) - P.y) % c.p;
    y3 = ((y3 % c.p) + c.p) % c.p;
    return { inf: false, x: x3, y: y3 };
}
function eccpMul(c, k, P) {
    var R0 = eccpInfinity(), R1 = P;
    var bits = k.toString(2);
    for (var i = 0; i < bits.length; i++) {
        if (bits[i] === '0') { R1 = eccpAdd(c, R0, R1); R0 = eccpDouble(c, R0); }
        else { R0 = eccpAdd(c, R0, R1); R1 = eccpDouble(c, R1); }
    }
    return R0;
}

function eccpBigHex(v) { return v.toString(16).padStart(64, '0').toUpperCase(); }

// 压缩：未压缩 65 字节（04||X||Y）或 64 字节（X||Y）→ 33 字节（02/03||X）
function eccpCompress() {
    var out = document.getElementById('eccp-out');
    try {
        var c = eccpGetCurve();
        var t = eccpHexClean(document.getElementById('eccp-in').value, 0, '公钥点');
        // 长度自适应仅限「130 位（04 开头）/ 128 位（裸 X||Y）」两种显式形态，其余报错
        if (t.length === 130) {
            if (t.slice(0, 2).toUpperCase() !== '04') throw new Error('130 位输入应以 04 开头（非压缩）；' + t.slice(0, 2).toUpperCase() + ' 开头是压缩形式，请改用「压缩 → 未压缩」');
            t = t.slice(2);
        } else if (t.length !== 128) {
            throw new Error('输入应为 130 位 Hex（04||X||Y）或 128 位 Hex（X||Y），实得 ' + t.length + ' 位');
        }
        var x = BigInt('0x' + t.slice(0, 64));
        var y = BigInt('0x' + t.slice(64));
        if (x >= c.p || y >= c.p) throw new Error('坐标超出曲线素域范围 [0, p-1]');
        var on = eccpOnCurve(c, x, y);
        if (!on) throw new Error('该点不在所选曲线上（y² ≢ x³+ax+b mod p），请核对曲线选择或输入');
        var prefix = (y % 2n === 0n) ? '02' : '03';
        var comp = prefix + t.slice(0, 64).toUpperCase();
        out.innerHTML = '<b>压缩公钥（33 字节 / 66 位 Hex）：</b>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">' + comp + '</div>' +
            '<div style="color:#2f855a;font-size:12px;">验证曲线方程：✅ y² ≡ x³+ax+b (mod p) 成立（' + c.name + '）；y 为' +
            (y % 2n === 0n ? '偶' : '奇') + '数 → 前缀 ' + prefix + '</div>';
        showNotification('点压缩完成（' + c.name + '）');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// 解压：33 字节（02/03||X）→ 65 字节（04||X||Y）；p ≡ 3 (mod 4) 直接开方 + 方程校验
function eccpDecompress() {
    var out = document.getElementById('eccp-out');
    try {
        var c = eccpGetCurve();
        if (c.p % 4n !== 3n) throw new Error('所选曲线不满足 p ≡ 3 (mod 4)，无法用直接开方法解压');
        var t = eccpHexClean(document.getElementById('eccp-in').value, 66, '压缩公钥');
        var prefix = t.slice(0, 2).toLowerCase();
        if (prefix !== '02' && prefix !== '03') throw new Error('压缩公钥应以 02（y 偶）或 03（y 奇）开头，实得 ' + t.slice(0, 2).toUpperCase());
        var x = BigInt('0x' + t.slice(2));
        if (x >= c.p) throw new Error('x 坐标超出素域范围 [0, p-1]');
        // 右端 c = x³+ax+b mod p；p ≡ 3 (mod 4) ⇒ ±√c = c^((p+1)/4)
        var rhs = ((x * x % c.p) * x + c.a * x + c.b) % c.p;
        rhs = ((rhs % c.p) + c.p) % c.p;
        var y = eccpPowMod(rhs, (c.p + 1n) / 4n, c.p);
        if ((y * y) % c.p !== rhs) throw new Error('x³+ax+b 在 mod p 下无平方根——该 x 不对应曲线上任何点（输入有误）');
        var wantOdd = (prefix === '03');
        if ((y % 2n === 1n) !== wantOdd) y = c.p - y; // 取与压缩前缀奇偶一致的 √
        var P = { inf: false, x: x, y: y };
        var on = eccpOnCurve(c, x, y);
        if (!on) throw new Error('内部错误：解压点未通过曲线方程校验');
        var full = '04' + eccpBigHex(x) + eccpBigHex(y);
        out.innerHTML = '<b>未压缩公钥（65 字节 / 130 位 Hex）：</b>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">' + full + '</div>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;color:#6c757d;font-size:12px;">（省略 04 前缀的 128 位形态：' + full.slice(2) + '）</div>' +
            '<div style="color:#2f855a;font-size:12px;">验证曲线方程：✅ y² ≡ x³+ax+b (mod p) 成立（' + c.name + '）；y = c^((p+1)/4) mod p，按前缀 ' + prefix.toUpperCase() + ' 取' + (wantOdd ? '奇' : '偶') + '根</div>';
        showNotification('点解压完成（' + c.name + '）');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// 参数自检：三条曲线 p/a/b/Gx/Gy 程序化对拍——G 在曲线上、解压(Gx) 复原 Gy、
// 随机 k·G 在曲线上（曲线封闭性）、n·G = 无穷远点（阶正确）
function eccpSelfTest() {
    var out = document.getElementById('eccp-out');
    var lines = [];
    Object.keys(ECCP_CURVES).forEach(function (key) {
        var c = ECCP_CURVES[key];
        var items = [];
        var okAll = true;
        // ① 基点 G 代入曲线方程
        var okG = eccpOnCurve(c, c.gx, c.gy);
        okAll = okAll && okG;
        items.push('G 在曲线上：' + (okG ? '✅' : '❌'));
        // ② p ≡ 3 (mod 4)：解压口径成立
        var okM4 = c.p % 4n === 3n;
        okAll = okAll && okM4;
        items.push('p ≡ 3 (mod 4)：' + (okM4 ? '✅' : '❌'));
        // ③ 解压(02/03||Gx) 复原 Gy 常量（五元组自洽：任一参数写错即失败）
        try {
            var rhs = ((c.gx * c.gx % c.p) * c.gx + c.a * c.gx + c.b) % c.p;
            rhs = ((rhs % c.p) + c.p) % c.p;
            var y = eccpPowMod(rhs, (c.p + 1n) / 4n, c.p);
            if ((y % 2n === 1n) !== (c.gy % 2n === 1n)) y = c.p - y;
            var okY = (y === c.gy) && eccpOnCurve(c, c.gx, y);
            okAll = okAll && okY;
            items.push('解压(Gx) 复原 Gy 常量：' + (okY ? '✅' : '❌'));
        } catch (e2) {
            okAll = false;
            items.push('解压(Gx) 复原 Gy 常量：❌ ' + (e2.message || e2));
        }
        // ④ 随机标量 k·G 代入曲线方程（随机合法点封闭性验证）
        try {
            var kb = crypto.getRandomValues(new Uint8Array(32));
            var k = 0n;
            for (var i = 0; i < 32; i++) k = k * 256n + BigInt(kb[i]);
            k = (k % (c.n - 2n)) + 1n; // k ∈ [1, n-2]，避免 0 与阶本身
            var Q = eccpMul(c, k, { inf: false, x: c.gx, y: c.gy });
            var okQ = !eccpIsInf(Q) && eccpOnCurve(c, Q.x, Q.y);
            okAll = okAll && okQ;
            items.push('随机 k=' + k.toString(16).slice(0, 12) + '…·G 在曲线上：' + (okQ ? '✅' : '❌'));
        } catch (e3) {
            okAll = false;
            items.push('随机 k·G 在曲线上：❌ ' + (e3.message || e3));
        }
        // ⑤ n·G = 无穷远点（基点阶验证）
        try {
            var Gn = eccpMul(c, c.n, { inf: false, x: c.gx, y: c.gy });
            var okN = eccpIsInf(Gn);
            okAll = okAll && okN;
            items.push('n·G = ∞：' + (okN ? '✅' : '❌'));
        } catch (e4) {
            okAll = false;
            items.push('n·G = ∞：❌ ' + (e4.message || e4));
        }
        lines.push('【' + c.name + '】' + (okAll ? '✅ 参数自洽' : '❌ 参数异常'));
        items.forEach(function (s) { lines.push('  ' + s); });
    });
    out.innerHTML = '<div style="font-family:Consolas,monospace;white-space:pre-wrap;">' + lines.join('\n') + '</div>';
    showNotification('曲线参数自检完成');
}

function eccpClear() {
    document.getElementById('eccp-in').value = '';
    document.getElementById('eccp-out').innerHTML = '输入公钥点后点击压缩或解压';
}

// ---------------- 点压缩 / 解压结束 ----------------
