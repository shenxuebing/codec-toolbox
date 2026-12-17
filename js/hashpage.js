'use strict';

// ---------------- 密码工具箱 · 哈希算法页（page-hash，参照灵析版式） ----------------
// 算法条（SM3 / SHA-2 系 / SHA3 系 / SHA-1 / MD5）+ 输入消息（UTF8/十六进制/Base64 手工选择）+
// 盐值前置 + 迭代次数 + HMAC（Hex 密钥）+ 结果（十六进制/Base64）。

function hReadMsg() {
    return scDecodeInput(document.getElementById('h-msg').value, moRadio('h-infmt'));
}

// 各算法摘要（字节数组 → Promise<字节数组>）
function hDigest(alg, bytes) {
    var C = window.CryptoJS;
    var sync = null;
    if (alg === 'sm3') return Promise.resolve(bcHexToBytes(window.smCrypto.sm3(Array.prototype.slice.call(bytes))));
    if (alg === 'md5') sync = C.MD5(bcBytesToWA(bytes));
    else if (alg === 'sha1') sync = C.SHA1(bcBytesToWA(bytes));
    else if (alg === 'sha3224' || alg === 'sha3256' || alg === 'sha3384' || alg === 'sha3512') {
        if (!C.SHA3) throw new Error('SHA3 系列待后续批次（当前 CryptoJS 版本未含）');
        var bitsMap = { sha3224: 224, sha3256: 256, sha3384: 384, sha3512: 512 };
        sync = C.SHA3(bcBytesToWA(bytes), { outputLength: bitsMap[alg] });
    }
    if (sync) return Promise.resolve(bcWAToBytes(sync));
    var map = { sha224: 'SHA-224', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
    var name = map[alg];
    if (!name) throw new Error('未知算法（' + alg + '）');
    if (!crypto.subtle.digest || (name === 'SHA-224' && !/SHA-224/.test([]))) { /* 占位 */ }
    return crypto.subtle.digest(name, bytes).then(function (buf) { return new Uint8Array(buf); })
        .catch(function (e) {
            if (String(e.message || e).indexOf('SHA-224') >= 0) {
                throw new Error('当前浏览器 Web Crypto 不支持 SHA-224，待后续批次补实现');
            }
            throw e;
        });
}

// 迭代哈希：盐前置 + n 次迭代（digest_i = H(digest_{i-1})，digest_0 = H(salt‖msg)）
function hHashRun() {
    try {
        var alg = moRadio('h-alg');
        var msg = hReadMsg();
        var saltHex = document.getElementById('h-salt').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var iters = parseInt(document.getElementById('h-iters').value, 10) || 1;
        if (saltHex && !/^[0-9a-fA-F]+$/.test(saltHex)) throw new Error('盐值需为十六进制');
        var cur = saltHex ? bcHexToBytes(saltHex).length ? new Uint8Array(Array.from(bcHexToBytes(saltHex)).concat(Array.from(msg))) : msg : msg;
        var i = 0;
        function step() {
            return hDigest(alg, cur).then(function (d) {
                cur = d;
                i++;
                if (i < iters) return step();
                return d;
            });
        }
        step().then(function (d) {
            var fmt = moRadio('h-outfmt');
            document.getElementById('h-result').value =
                fmt === 'base64' ? bcBytesToB64(d) : bcToHex(d);
            pqSetOut('bc-out', '哈希完成（' + alg + '，' + iters + ' 次迭代，' + d.length + ' 字节）');
            showNotification('哈希计算完成');
        }).catch(function (e) { pqSetOut('bc-out', '❌ ' + (e.message || e), false); });
    } catch (e) { pqSetOut('bc-out', '❌ ' + (e.message || e), false); }
}

// HMAC：算法条选择密钥 Hex
function hHmacRun() {
    var alg = moRadio('h-alg');
    var out = 'bc-out';
    try {
        var msg = hReadMsg();
        var keyHex = document.getElementById('h-hmackey').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        if (!keyHex) throw new Error('请输入 HMAC 密钥');
        var p;
        if (alg === 'sm3') {
            p = Promise.resolve(macHmacSm3(bcHexToBytes(keyHex), msg));
        } else {
            var map = { sha224: 'SHA-224', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512', sha1: 'SHA-1', sha3224: null, sha3256: null, sha3384: null, sha3512: null, md5: 'MD5' };
            var name = map[alg];
            if (!name) throw new Error('该算法暂不支持 HMAC');
            if (name === 'MD5') {
                var C = window.CryptoJS;
                p = Promise.resolve(bcWAToBytes(C.HmacMD5(bcBytesToWA(msg), C.enc.Hex.parse(keyHex))));
            } else {
                p = crypto.subtle.importKey('raw', bcHexToBytes(keyHex), { name: 'HMAC', hash: name }, false, ['sign'])
                    .then(function (key) { return crypto.subtle.sign('HMAC', key, msg); })
                    .then(function (buf) { return new Uint8Array(buf); });
            }
        }
        p.then(function (b) {
            var fmt = moRadio('h-outfmt');
            document.getElementById('h-result').value =
                fmt === 'base64' ? bcBytesToB64(b) : bcToHex(b);
            pqSetOut(out, 'HMAC 完成（' + b.length + ' 字节）');
            showNotification('HMAC 计算完成');
        }).catch(function (e) { pqSetOut(out, '❌ ' + (e.message || e), false); });
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

function hClear() {
    ['h-msg', 'h-salt', 'h-hmackey', 'h-result'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = '';
    });
    document.getElementById('h-iters').value = '1';
    pqSetOut('bc-out', '已清空');
}
