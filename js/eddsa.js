'use strict';

// ---------------- 密码工具箱 · EdDSA（Ed25519）签名验签页（page-eddsa） ----------------
// Web Crypto Ed25519（RFC 8032）：签名/验签无哈希参数（内部不可注入随机数，
// 确定性签名）。需 Chrome 113+ / 较新 Edge，页面加载即探测兼容性。
// 全程浏览器内运算，密钥不上传。

var EDDSA_KEYPAIR = null;

function eddsaHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function eddsaBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

function eddsaB64uToHex(b64u) {
    var b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    var bin = atob(b64);
    var out = '';
    for (var i = 0; i < bin.length; i++) out += (bin.charCodeAt(i) < 16 ? '0' : '') + bin.charCodeAt(i).toString(16);
    return out;
}

function eddsaHexToB64u(hex) {
    var bytes = eddsaHexToBytes(hex);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// 兼容性探测：Ed25519 生成一次（页面加载时调用）
function eddsaProbe() {
    var el = document.getElementById('eddsa-support');
    if (!crypto.subtle) { el.textContent = '❌ 当前环境无 Web Crypto'; return; }
    var done = false;
    crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']).then(function () {
        done = true;
        el.textContent = '✅ 当前浏览器支持 Ed25519';
    }).catch(function () {
        done = true;
        el.textContent = '⚠️ 当前浏览器不支持 Ed25519（需 Chrome 113+/Edge 113+ 或新内核），请更换浏览器';
    });
    setTimeout(function () {
        if (!done) el.textContent = '⚠️ 3 秒内未获得探测结果：当前浏览器可能冻结了 Web Crypto（后台标签页/嵌入型浏览器），请改用系统浏览器双击 index.html 打开';
    }, 3000);
}

// 生成密钥对：展示 32 字节种子 d 与公钥 x（Hex）
function eddsaGenPair() {
    var dEl = document.getElementById('eddsa-d');
    var xEl = document.getElementById('eddsa-x');
    crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']).then(function (kp) {
        EDDSA_KEYPAIR = kp;
        return Promise.all([
            crypto.subtle.exportKey('jwk', kp.privateKey),
            crypto.subtle.exportKey('jwk', kp.publicKey)
        ]);
    }).then(function (jwks) {
        dEl.value = eddsaB64uToHex(jwks[0].d);
        xEl.value = eddsaB64uToHex(jwks[1].x);
        showNotification('Ed25519 密钥对已生成');
    }).catch(function (e) {
        showNotification('生成失败：' + (e.message || e) + '（若提示不支持请更换浏览器）');
    });
}

// 签名：暂存密钥对优先，否则按输入 d 导入（Ed25519 JWK 只需 d + x 公钥）
function eddsaSign() {
    var msg = new TextEncoder().encode(document.getElementById('eddsa-msg').value);
    var useKey;
    if (EDDSA_KEYPAIR) {
        useKey = Promise.resolve(EDDSA_KEYPAIR.privateKey);
    } else {
        var dHex = document.getElementById('eddsa-d').value;
        var xHex = document.getElementById('eddsa-x').value;
        if (!dHex || !xHex) { showNotification('请先生成密钥对或同时填入 d 与公钥 x'); return Promise.resolve(); }
        var jwkPriv = { kty: 'OKP', crv: 'Ed25519', d: eddsaHexToB64u(dHex), x: eddsaHexToB64u(xHex), ext: true };
        useKey = crypto.subtle.importKey('jwk', jwkPriv, 'Ed25519', false, ['sign']);
    }
    return useKey.then(function (priv) {
        return crypto.subtle.sign('Ed25519', priv, msg);
    }).then(function (sig) {
        document.getElementById('eddsa-sig-result').textContent = eddsaBytesToHex(new Uint8Array(sig));
        showNotification('签名完成（64 字节确定性签名）');
    }).catch(function (e) {
        document.getElementById('eddsa-sig-result').textContent = '❌ ' + (e.message || e);
    });
}

// 验签：暂存公钥优先，否则输入 x Hex
function eddsaVerify() {
    var msg = new TextEncoder().encode(document.getElementById('eddsa-msg').value);
    var sig = eddsaHexToBytes(document.getElementById('eddsa-sig-in').value);
    var useKey;
    if (EDDSA_KEYPAIR) {
        useKey = Promise.resolve(EDDSA_KEYPAIR.publicKey);
    } else {
        var xHex = document.getElementById('eddsa-x').value;
        if (!xHex) { showNotification('请输入公钥 x'); return Promise.resolve(); }
        var jwkPub = { kty: 'OKP', crv: 'Ed25519', x: eddsaHexToB64u(xHex), ext: true };
        useKey = crypto.subtle.importKey('jwk', jwkPub, 'Ed25519', false, ['verify']);
    }
    return useKey.then(function (pub) {
        return crypto.subtle.verify('Ed25519', pub, sig, msg);
    }).then(function (ok) {
        document.getElementById('eddsa-verify-result').textContent = ok ? '✅ 验签通过' : '❌ 验签失败';
    }).catch(function (e) {
        document.getElementById('eddsa-verify-result').textContent = '❌ ' + (e.message || e);
    });
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.eddsaHexToBytes = eddsaHexToBytes;
    module.exports.eddsaBytesToHex = eddsaBytesToHex;
}

// 页面加载时自动探测 Ed25519 支持
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', eddsaProbe);
    } else {
        eddsaProbe();
    }
}
