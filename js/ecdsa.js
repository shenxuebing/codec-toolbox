'use strict';

// ---------------- 密码工具箱 · ECDSA 签名验签页（page-ecdsa） ----------------
// Web Crypto 原生 ECDSA：P-256 / P-384 曲线 × SHA-256/384。
// 密钥导出 JWK（d/x/y 十六进制展示）；签名为 IEEE P1363 裸格式（r||s，非 DER）。
// 全部 local（浏览器内）运算，密钥不导出浏览器。

function ecCurve() { return moRadio('ec-curve') === 'p384' ? 'P-384' : 'P-256'; }
function ecHash() {
    var h = moRadio('ec-hash');
    return h === 'sha384' ? 'SHA-384' : (h === 'sha512' ? 'SHA-512' : 'SHA-256');
}
function ecHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}
function ecBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}
// JWK 的 d/x/y 是 base64url → hex
function ecB64uToHex(b64u) {
    var b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    var bin = atob(b64);
    var out = '';
    for (var i = 0; i < bin.length; i++) out += (bin.charCodeAt(i) < 16 ? '0' : '') + bin.charCodeAt(i).toString(16);
    return out;
}

// 生成密钥对：展示 JWK（d/x/y 转 Hex）并存入暂存供签名/验签直接使用
var ECDSA_KEYPAIR = null;
function ecGenPair() {
    var curve = ecCurve();
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify'])
        .then(function (kp) {
            return Promise.all([
                crypto.subtle.exportKey('jwk', kp.privateKey),
                crypto.subtle.exportKey('jwk', kp.publicKey)
            ]).then(function (jwks) { return { kp: kp, priv: jwks[0], pub: jwks[1] }; });
        })
        .then(function (r) {
            ECDSA_KEYPAIR = r.kp;
            document.getElementById('ec-priv-hex').textContent =
                'd（私钥，' + curve + '）:\n' + ecB64uToHex(r.priv.d);
            document.getElementById('ec-pub-hex').textContent =
                'x:\n' + ecB64uToHex(r.pub.x) + '\ny:\n' + ecB64uToHex(r.pub.y);
            showNotification(curve + ' 密钥对已生成');
        })
        .catch(function (e) { showNotification('生成失败：' + (e.message || e)); });
}

// 签名：优先用暂存密钥对；否则按输入 Hex d 导入（曲线/哈希按页面选择）
function ecSign() {
    var msg = new TextEncoder().encode(document.getElementById('ec-msg').value);
    var alg = { name: 'ECDSA', namedCurve: ecCurve() };
    var hash = { name: ecHash() };
    var useKey;
    if (ECDSA_KEYPAIR) {
        useKey = Promise.resolve(ECDSA_KEYPAIR.privateKey);
    } else {
        var dHex = document.getElementById('ec-d-in').value;
        if (!dHex) { showNotification('请先生成密钥对，或在私钥框输入 d'); return Promise.resolve(); }
        var curve = ecCurve();
        // 从 d 反推公钥点需要曲线乘法——这里要求同时提供 x/y（验签用），私钥签名最小集=JWK 三元组
        var d = ecHexToBytes(dHex);
        if (!document.getElementById('ec-x-in').value || !document.getElementById('ec-y-in').value) {
            showNotification('外部私钥签名需同时提供 d 与公钥 x/y');
            return Promise.resolve();
        }
        var jwkPriv = {
            kty: 'EC', crv: curve, d: ecHexToB64u(ecBytesToHex(d)),
            x: ecHexToB64u(ecBytesToHex(ecHexToBytes(document.getElementById('ec-x-in').value))),
            y: ecHexToB64u(ecBytesToHex(ecHexToBytes(document.getElementById('ec-y-in').value))),
            ext: true
        };
        useKey = crypto.subtle.importKey('jwk', jwkPriv, alg, false, ['sign']);
    }
    return useKey.then(function (priv) {
        return crypto.subtle.sign({ name: 'ECDSA', hash: hash }, priv, msg);
    }).then(function (sig) {
        document.getElementById('ec-sig-result').textContent = ecBytesToHex(new Uint8Array(sig));
        showNotification('签名完成（P1363 裸格式 r||s）');
    }).catch(function (e) { document.getElementById('ec-sig-result').textContent = '❌ ' + (e.message || e); });
}

// 验签：暂存公钥或输入 x/y Hex
function ecVerify() {
    var msg = new TextEncoder().encode(document.getElementById('ec-msg').value);
    var sig = ecHexToBytes(document.getElementById('ec-sig-in').value);
    var alg = { name: 'ECDSA', namedCurve: ecCurve() };
    var hash = { name: ecHash() };
    var useKey;
    if (ECDSA_KEYPAIR) {
        useKey = Promise.resolve(ECDSA_KEYPAIR.publicKey);
    } else {
        var x = document.getElementById('ec-x-in').value, y = document.getElementById('ec-y-in').value;
        if (!x || !y) { showNotification('请输入公钥 x/y 或先生成密钥对'); return Promise.resolve(); }
        var jwkPub = {
            kty: 'EC', crv: ecCurve(),
            x: ecHexToB64u(ecBytesToHex(ecHexToBytes(x))),
            y: ecHexToB64u(ecBytesToHex(ecHexToBytes(y))), ext: true
        };
        useKey = crypto.subtle.importKey('jwk', jwkPub, alg, false, ['verify']);
    }
    return useKey.then(function (pub) {
        return crypto.subtle.verify({ name: 'ECDSA', hash: hash }, pub, sig, msg);
    }).then(function (ok) {
        document.getElementById('ec-verify-result').textContent = ok ? '✅ 验签通过' : '❌ 验签失败';
    }).catch(function (e) { document.getElementById('ec-verify-result').textContent = '❌ ' + (e.message || e); });
}

function ecHexToB64u(hex) {
    var bytes = ecHexToBytes(hex);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.ecHexToBytes = ecHexToBytes;
    module.exports.ecBytesToHex = ecBytesToHex;
}
