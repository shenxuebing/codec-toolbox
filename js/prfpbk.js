'use strict';

// ---------------- 密码工具箱 · PRF / PBKDF2 独立入口页（page-prf / page-pbkdf2） ----------------
// 算法逻辑与密钥派生页（kdf.js）同源：TLS 1.2 PRF（RFC 5246）、PBKDF2（RFC 8018）。
// 本文件仅提供独立页自己的元素 ID（prf-* / pb-*），避免与 kdf 页的 kdf-prf-* / kdf-pb-* 重复 ID 冲突
// （document.getElementById 只取首个匹配，重复 ID 会让独立页按钮把结果写到 KDF 页）。
// 复用 kdf.js 全局助手：kdfHexToBytes / kdfBytesToHex / kdfAlg / kdfShow。

// ---------- TLS 1.2 PRF（独立页版） ----------
function prfPageRun() {
    var outId = 'prf-result';
    try {
        var secret = kdfHexToBytes(document.getElementById('prf-secret').value);
        if (secret.length === 0) throw new Error('secret 不能为空');
        var label = new TextEncoder().encode(document.getElementById('prf-label').value);
        var seed = kdfHexToBytes(document.getElementById('prf-seed').value);
        var bits = parseInt(document.getElementById('prf-bits').value, 10);
        if (!bits || bits < 8 || bits % 8 !== 0) throw new Error('输出位数必须是 8 的倍数');
        var alg = kdfAlg(moRadio('prf-alg'));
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
                        a = new Uint8Array(ai); // A(i) = HMAC(secret, A(i-1))
                        var input = new Uint8Array(a.length + seedAll.length);
                        input.set(a, 0);
                        input.set(seedAll, a.length);
                        return crypto.subtle.sign('HMAC', key, input).then(function (blk) {
                            chunks.push(new Uint8Array(blk));
                        });
                    });
                }
                var rounds = Math.ceil(need / 64); // SHA-256 每轮 32 字节、384/512 为 48/64，按 64 留余
                var p = Promise.resolve();
                for (var i = 0; i < rounds; i++) p = p.then(step);
                return p.then(function () {
                    var all = new Uint8Array(chunks.length * 64);
                    var off = 0;
                    chunks.forEach(function (c) { all.set(c, off); off += c.length; });
                    kdfShow(outId, kdfBytesToHex(all.slice(0, need)),
                        'TLS 1.2 PRF / ' + alg + ' / ' + need + ' 字节');
                });
            })
            .catch(function (e) { document.getElementById(outId).textContent = '❌ ' + (e.message || e); });
    } catch (e) {
        document.getElementById(outId).textContent = '❌ ' + (e.message || e);
    }
}

// ---------- PBKDF2（独立页版） ----------
function pbkdf2PageRun() {
    var outId = 'pb-result';
    try {
        var pass = document.getElementById('pb-pass').value;
        if (pass === '') throw new Error('请输入口令');
        var salt = kdfHexToBytes(document.getElementById('pb-salt').value);
        if (salt.length === 0) throw new Error('盐不能为空');
        var iters = parseInt(document.getElementById('pb-iters').value, 10);
        if (!iters || iters < 1 || iters > 10000000) throw new Error('迭代次数需在 1 ~ 10,000,000 之间');
        var bits = parseInt(document.getElementById('pb-bits').value, 10);
        if (!bits || bits < 8 || bits % 8 !== 0) throw new Error('输出位数必须是 8 的倍数');
        var alg = kdfAlg(moRadio('pb-alg'));
        crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits'])
            .then(function (key) {
                return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: salt, iterations: iters, hash: alg }, key, bits);
            })
            .then(function (derived) {
                kdfShow(outId, kdfBytesToHex(new Uint8Array(derived)),
                    alg + ' / ' + iters + ' 次 / ' + bits + ' 位');
            })
            .catch(function (e) { document.getElementById(outId).textContent = '❌ ' + (e.message || e); });
    } catch (e) {
        document.getElementById(outId).textContent = '❌ ' + (e.message || e);
    }
}
