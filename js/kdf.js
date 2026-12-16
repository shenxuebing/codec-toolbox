'use strict';

// ---------------- 密码工具箱 · 密钥派生页（page-kdf） ----------------
// 四种派生：PBKDF2（Web Crypto）/ HKDF（Web Crypto）/ SM3-KDF（GB/T 32918 口径，
// 依赖 sm-crypto 的 sm3）/ TLS 1.2 PRF（HMAC 口径，RFC 5246）。
// 输入输出统一 Hex（口令类字段按 UTF-8 解释）。

function kdfHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function kdfBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

function kdfShow(elId, hex, extra) {
    document.getElementById(elId).textContent = hex + (extra ? '\n' + extra : '');
    showNotification('派生完成');
}

// 通用：Web Crypto 摘要名归一
function kdfAlg(name) {
    return name === 'sha384' ? 'SHA-384' : (name === 'sha512' ? 'SHA-512' : 'SHA-256');
}

// ---------- ① PBKDF2：口令（UTF-8）+ 盐（Hex）→ 派生位 ----------
function kdfPbkdf2Run() {
    var pass = document.getElementById('kdf-pb-pass').value;
    if (pass === '') throw new Error('请输入口令');
    var salt = kdfHexToBytes(document.getElementById('kdf-pb-salt').value);
    if (salt.length === 0) throw new Error('盐不能为空');
    var iters = parseInt(document.getElementById('kdf-pb-iters').value, 10);
    if (!iters || iters < 1 || iters > 10000000) throw new Error('迭代次数需在 1 ~ 10,000,000 之间');
    var bits = parseInt(document.getElementById('kdf-pb-bits').value, 10);
    var alg = kdfAlg(moRadio('kdf-pb-alg'));
    crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits'])
        .then(function (key) {
            return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: salt, iterations: iters, hash: alg }, key, bits);
        })
        .then(function (derived) {
            kdfShow('kdf-pb-result', kdfBytesToHex(new Uint8Array(derived)),
                alg + ' / ' + iters + ' 次 / ' + bits + ' 位');
        })
        .catch(function (e) { document.getElementById('kdf-pb-result').textContent = '❌ ' + (e.message || e); });
}

// ---------- ② HKDF：IKM（Hex）+ 盐（Hex）+ info（Hex）→ 输出位 ----------
function kdfHkdfRun() {
    var ikm = kdfHexToBytes(document.getElementById('kdf-hk-ikm').value);
    if (ikm.length === 0) throw new Error('IKM 不能为空');
    var salt = kdfHexToBytes(document.getElementById('kdf-hk-salt').value);
    var info = kdfHexToBytes(document.getElementById('kdf-hk-info').value);
    var bits = parseInt(document.getElementById('kdf-hk-bits').value, 10);
    var alg = kdfAlg(moRadio('kdf-hk-alg'));
    crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
        .then(function (key) {
            return crypto.subtle.deriveBits({ name: 'HKDF', hash: alg, salt: salt, info: info }, key, bits);
        })
        .then(function (derived) {
            kdfShow('kdf-hk-result', kdfBytesToHex(new Uint8Array(derived)),
                alg + ' / ' + bits + ' 位');
        })
        .catch(function (e) { document.getElementById('kdf-hk-result').textContent = '❌ ' + (e.message || e); });
}

// ---------- ③ SM3-KDF：GB/T 32918 密钥派生（Z || ct 计数器迭代，ct 从 1 起大端 4 字节） ----------
function kdfSm3Run() {
    var zHex = document.getElementById('kdf-sm-z').value;
    var z = kdfHexToBytes(zHex);
    if (z.length === 0) throw new Error('共享密钥 Z 不能为空');
    var klen = parseInt(document.getElementById('kdf-sm-bits').value, 10);
    if (!klen || klen < 8 || klen % 8 !== 0) throw new Error('派生位数必须是 8 的倍数');
    var ct = 1;
    var chunks = [];
    var need = Math.ceil(klen / 8 / 32); // 每轮 SM3 输出 32 字节
    for (var i = 0; i < need; i++) {
        var input = new Uint8Array(z.length + 4);
        input.set(z, 0);
        input[z.length] = (ct >>> 24) & 0xff;
        input[z.length + 1] = (ct >>> 16) & 0xff;
        input[z.length + 2] = (ct >>> 8) & 0xff;
        input[z.length + 3] = ct & 0xff;
        var hex = smCrypto.sm3(Array.prototype.slice.call(input));
        chunks.push(kdfHexToBytes(hex));
        ct++;
    }
    var all = new Uint8Array(chunks.length * 32);
    chunks.forEach(function (c, idx) { all.set(c, idx * 32); });
    var out = all.slice(0, klen / 8);
    kdfShow('kdf-sm-result', kdfBytesToHex(out), 'GB/T 32918 KDF / ' + klen + ' 位 / ' + need + ' 轮');
}

// ---------- ④ TLS 1.2 PRF：secret + label + seed → HMAC-P_* 迭代输出 ----------
// RFC 5246：P_hash(secret, seed) = HMAC(secret, A(1)+seed) || HMAC(secret, A(2)+seed) || ...
// A(0)=seed；A(i)=HMAC(secret, A(i-1))
function kdfPrfRun() {
    var secret = kdfHexToBytes(document.getElementById('kdf-prf-secret').value);
    if (secret.length === 0) throw new Error('secret 不能为空');
    var label = new TextEncoder().encode(document.getElementById('kdf-prf-label').value);
    var seed = kdfHexToBytes(document.getElementById('kdf-prf-seed').value);
    var bits = parseInt(document.getElementById('kdf-prf-bits').value, 10);
    var alg = kdfAlg(moRadio('kdf-prf-alg'));
    var seedAll = new Uint8Array(label.length + seed.length);
    seedAll.set(label, 0);
    seedAll.set(seed, label.length);
    crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: alg }, false, ['sign'])
        .then(function (key) {
            var need = Math.ceil(bits / 8);
            var chunks = [];
            var a = seedAll;
            function step() {
                return crypto.subtle.sign('HMAC', key, a).then(function (ai) {
                    a = new Uint8Array(ai);
                    var input = new Uint8Array(a.length + seedAll.length);
                    input.set(a, 0);
                    input.set(seedAll, a.length);
                    return crypto.subtle.sign('HMAC', key, input).then(function (blk) {
                        chunks.push(new Uint8Array(blk));
                    });
                });
            }
            var p = Promise.resolve();
            var rounds = Math.ceil(need / 32); // SHA-256 系每轮 32 字节（384/512 为 48/64，多出的会被截断，安全）
            for (var i = 0; i < rounds; i++) p = p.then(step);
            return p.then(function () {
                var all = new Uint8Array(chunks.length * 64);
                var off = 0;
                chunks.forEach(function (c) { all.set(c, off); off += c.length; });
                kdfShow('kdf-prf-result', kdfBytesToHex(all.slice(0, need / 8)),
                    'TLS 1.2 PRF / ' + alg + ' / ' + need / 8 + ' 字节');
            });
        })
        .catch(function (e) { document.getElementById('kdf-prf-result').textContent = '❌ ' + (e.message || e); });
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.kdfHexToBytes = kdfHexToBytes;
    module.exports.kdfBytesToHex = kdfBytesToHex;
}
