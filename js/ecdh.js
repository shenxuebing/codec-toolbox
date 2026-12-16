'use strict';

// ---------------- 密码工具箱 · ECDH 密钥协商页（page-ecdh） ----------------
// 双方各生成 P-256/P-384 密钥对 → 互导对方公钥 deriveBits 共享密钥。
// 左右两栏各跑一遍协商，结果一致即证明对称性（前向保密的数学基础演示）。
// 执行顺序必须串行：先双方各自生成（回填 x/y），再各自协商——并行启动时
// 双方在生成完成前互读公钥会读到空值，导致"都只生成不协商"（实测踩坑）。

function ecdhCurve() { return moRadio('ecdh-curve') === 'p384' ? 'P-384' : 'P-256'; }
function ecdhHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}
function ecdhBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}
function ecdhB64uToHex(b64u) {
    var b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    var bin = atob(b64);
    var out = '';
    for (var i = 0; i < bin.length; i++) out += (bin.charCodeAt(i) < 16 ? '0' : '') + bin.charCodeAt(i).toString(16);
    return out;
}

// hex → base64url（JWK 成员入参；之前把 hex 串误喂给 base64url 解码器导致
// JWK 成员长度膨胀（Chrome 报 x member 72 字节），必须走正确的编码方向）
function ecdhHexToB64u(hex) {
    var bytes = ecdhHexToBytes(hex);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function ecdhPeer(side) { return side === 'a' ? 'b' : 'a'; }

// 阶段一：某侧生成密钥对并回填 d/x/y
function ecdhGenSide(side) {
    var curve = ecdhCurve();
    var privEl = document.getElementById('ecdh-' + side + '-d');
    var pubXEl = document.getElementById('ecdh-' + side + '-x');
    var pubYEl = document.getElementById('ecdh-' + side + '-y');
    var resultEl = document.getElementById('ecdh-' + side + '-result');
    return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: curve }, true, ['deriveBits'])
        .then(function (kp) {
            return Promise.all([
                crypto.subtle.exportKey('jwk', kp.privateKey),
                crypto.subtle.exportKey('jwk', kp.publicKey)
            ]).then(function (jwks) { return { kp: kp, priv: jwks[0], pub: jwks[1] }; });
        })
        .then(function (r) {
            privEl.value = ecdhB64uToHex(r.priv.d); // d 是 input：必须写 value（textContent 对 INPUT 无效）
            pubXEl.value = ecdhB64uToHex(r.pub.x);
            pubYEl.value = ecdhB64uToHex(r.pub.y);
            resultEl.textContent = '密钥对已生成';
        })
        .catch(function (e) { resultEl.textContent = '❌ ' + (e.message || e); });
}

// 阶段二：某侧用对侧公钥 x/y 协商，返回共享密钥 Hex（失败/缺公钥返回 null 并显示原因）
function ecdhNegotiate(side) {
    var curve = ecdhCurve();
    var bits = curve === 'P-384' ? 384 : 256;
    var privD = document.getElementById('ecdh-' + side + '-d').value.trim();
    var peerX = document.getElementById('ecdh-' + ecdhPeer(side) + '-x').value.trim();
    var peerY = document.getElementById('ecdh-' + ecdhPeer(side) + '-y').value.trim();
    var resultEl = document.getElementById('ecdh-' + side + '-result');
    if (!privD || !peerX || !peerY) {
        resultEl.textContent = '缺少本侧私钥或对侧公钥（先双方生成）';
        return Promise.resolve(null);
    }
    // JWK 成员均为 base64url 字节串：d/x/y 输入统一按 Hex → bytes → base64url
    var jwkPriv = {
        kty: 'EC', crv: curve,
        d: ecdhHexToB64u(privD),
        x: ecdhHexToB64u(document.getElementById('ecdh-' + side + '-x').value),
        y: ecdhHexToB64u(document.getElementById('ecdh-' + side + '-y').value),
        ext: true
    };
    var jwkPeer = {
        kty: 'EC', crv: curve,
        x: ecdhHexToB64u(peerX),
        y: ecdhHexToB64u(peerY), ext: true
    };
    return Promise.all([
        crypto.subtle.importKey('jwk', jwkPriv, { name: 'ECDH', namedCurve: curve }, false, ['deriveBits']),
        crypto.subtle.importKey('jwk', jwkPeer, { name: 'ECDH', namedCurve: curve }, false, [])
    ]).then(function (keys) {
        return crypto.subtle.deriveBits({ name: 'ECDH', public: keys[1] }, keys[0], bits);
    }).then(function (shared) {
        var hex = ecdhBytesToHex(new Uint8Array(shared));
        resultEl.textContent = '共享密钥（' + bits + ' 位）:\n' + hex;
        return hex;
    }).catch(function (e) {
        resultEl.textContent = '❌ ' + (e.message || e);
        return null;
    });
}

// 一键：串行执行 生成A → 生成B → 协商A → 协商B → 一致性判定
function ecdhRunBoth() {
    document.getElementById('ecdh-consistency').textContent = '⏳ 协商中…';
    return ecdhGenSide('a')
        .then(function () { return ecdhGenSide('b'); })
        .then(function () { return ecdhNegotiate('a'); })
        .then(function (sha) { return ecdhNegotiate('b').then(function (shb) { return [sha, shb]; }); })
        .then(function (rs) {
            var el = document.getElementById('ecdh-consistency');
            if (rs[0] && rs[1]) {
                el.textContent = rs[0] === rs[1]
                    ? '✅ 双方共享密钥一致（' + rs[0].slice(0, 24) + '…）——协商成功'
                    : '❌ 双方共享密钥不一致';
            } else {
                el.textContent = '❌ 协商未完成（见各侧提示）';
            }
        });
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.ecdhHexToBytes = ecdhHexToBytes;
    module.exports.ecdhBytesToHex = ecdhBytesToHex;
}
