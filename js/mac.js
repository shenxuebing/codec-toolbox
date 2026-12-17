'use strict';

// ---------------- 密码工具箱 · MAC 算法页（page-mac） ----------------
// HMAC-SM3（GB/T 15852.2 口径，ipad=0x36/opad=0x5C 各 64 字节，自实现）、
// HMAC-SHA256/384/512/SHA1（Web Crypto）、HMAC-MD5（CryptoJS）、SM4-CBC-MAC（GB/T 15852.1 CBC-MAC）。
// 输入/输出格式手工选择（UTF8/十六进制/Base64 ↔ 十六进制/Base64）。

function macReadMsg() {
    return scDecodeInput(document.getElementById('mac-msg').value, moRadio('mac-infmt'));
}

// HMAC-SM3（自实现）：key/video 均按字节
function macHmacSm3(keyBytes, msgBytes) {
    var sm3 = window.smCrypto.sm3;
    function hexToArr(hex) {
        var out = [];
        for (var i = 0; i < hex.length; i += 2) out.push(parseInt(hex.substr(i, 2), 16));
        return out;
    }
    var block = 64;
    var k = Array.prototype.slice.call(keyBytes); // 转普通数组（Uint8Array 无 push）
    if (k.length > block) k = hexToArr(sm3(k));
    while (k.length < block) k.push(0);
    var ipad = [], opad = [];
    for (var i = 0; i < block; i++) { ipad.push(k[i] ^ 0x36); opad.push(k[i] ^ 0x5C); }
    var inner = sm3(ipad.concat(Array.prototype.slice.call(msgBytes)));
    return hexToArr(sm3(opad.concat(hexToArr(inner)))); // 字节数组
}

// SM4-CBC-MAC：IV=0，无填充，数据须为 16 字节倍数，取最后一块
function macCbcMacSm4(keyHex, dataBytes) {
    if (dataBytes.length === 0 || dataBytes.length % 16 !== 0) {
        throw new Error('SM4-CBC-MAC 数据须为 16 字节的倍数（GB/T 15852.1 口径，必要时先按约定填充）');
    }
    var iv0 = '00000000000000000000000000000000';
    var ct = window.smCrypto.sm4.encrypt(bcToHex(dataBytes), keyHex, { padding: 'none', mode: 'cbc', iv: iv0 });
    return bcHexToBytes(ct).slice(-16);
}

function macRun() {
    var outEl = document.getElementById('mac-out');
    try {
        var alg = moRadio('mac-alg');
        var msg = macReadMsg();
        var keyHex = document.getElementById('mac-key').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var bytes;
        var p = Promise.resolve();
        if (alg === 'hmac_sm3') {
            if (!keyHex) throw new Error('请输入密钥');
            bytes = macHmacSm3(bcHexToBytes(keyHex), msg);
            bytes = Promise.resolve(bytes);
        } else if (alg === 'cbcmac_sm4') {
            if (keyHex.length !== 32) throw new Error('SM4-CBC-MAC 密钥需 16 字节（32 位 hex）');
            bytes = Promise.resolve(macCbcMacSm4(keyHex, msg));
        } else if (alg === 'hmac_md5') {
            var C = window.CryptoJS;
            var wa = C.HmacMD5(bcBytesToWA(msg), C.enc.Hex.parse(keyHex));
            bytes = Promise.resolve(bcWAToBytes(wa));
        } else {
            // HMAC-SHA 系列：Web Crypto
            var map = { hmac_sha256: 'SHA-256', hmac_sha384: 'SHA-384', hmac_sha512: 'SHA-512', hmac_sha1: 'SHA-1' };
            var hash = map[alg];
            if (!hash) throw new Error('未知算法');
            bytes = crypto.subtle.importKey('raw', bcHexToBytes(keyHex), { name: 'HMAC', hash: hash }, false, ['sign'])
                .then(function (key) { return crypto.subtle.sign('HMAC', key, msg); })
                .then(function (buf) { return new Uint8Array(buf); });
        }
        bytes.then(function (b) {
            var fmt = moRadio('mac-outfmt');
            document.getElementById('mac-result').value =
                fmt === 'base64' ? bcBytesToB64(b) : bcToHex(b);
            pqSetOut('mac-out', 'MAC 计算完成（' + b.length + ' 字节）');
            showNotification('MAC 计算完成');
        }).catch(function (e) { pqSetOut('mac-out', '❌ ' + (e.message || e), false); });
    } catch (e) { pqSetOut('mac-out', '❌ ' + (e.message || e), false); }
}

function macGenKey() {
    var alg = moRadio('mac-alg');
    var n = alg === 'cbcmac_sm4' ? 16 : 32;
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    document.getElementById('mac-key').value = bcToHex(b);
    pqSetOut('mac-out', '密钥已生成（' + n + ' 字节）');
}
