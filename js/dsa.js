'use strict';

// ---------------- 密码工具箱 · DSA 签名验签页（page-dsa） ----------------
// FIPS 186 纯 BigInt 实现（Chrome Web Crypto 不支持 DSA，本地算术复用 mathops.js：
// moPowMod 模幂 / moModInverse 扩展欧几里得模逆 / moHexToBytes）。
// 签名 r = (g^k mod p) mod q，s = k^-1·(H(m) + x·r) mod q
// 验签 w = s^-1 mod q，u1 = H·w，u2 = r·w，v = (g^u1·y^u2 mod p) mod q，v == r 才通过。
// RFC 6979 A.2.1（DSA-1024 / SHA-256 / "sample"）作为权威对拍向量。

var DSA_RFC6979 = {
    p: '86F5CA03DCFEB225063FF830A0C769B9DD9D6153AD91D7CE27F787C43278B447' +
       'E6533B86B18BED6E8A48B784A14C252C5BE0DBF60B86D6385BD2F12FB763ED88' +
       '73ABFD3F5BA2E0A8C0A59082EAC056935E529DAF7C610467899C77ADEDFC846C' +
       '881870B7B19B2B58F9BE0521A17002E3BDD6B86685EE90B3D9A1B02B782B1779',
    q: '996F967F6C8E388D9E28D01E205FBA957A5698B1',
    g: '07B0F92546150B62514BB771E2A0C0CE387F03BDA6C56B505209FF25FD3C133D' +
       '89BBCD97E904E09114D9A7DEFDEADFC9078EA544D2E401AEECC40BB9FBBF78FD' +
       '87995A10A1C27CB7789B594BA7EFB5C4326A9FE59A070E136DB77175464ADCA4' +
       '17BE5DCE2F40D10A46A3A3943F26AB7FD9C0398FF8C76EE0A56826A8A88F1DBD',
    x: '411602CB19A6CCC34494D79D98EF1E7ED5AF25F7',
    k: '519BA0546D0C39202A7D34D7DFA5E760B318BCFB',
    r: '81F2F5850BE5BC123C43F71A3033E9384611C545',
    s: '4CDD914B65EB6C66A8AAAD27299BEE6B035F5E89'
};

// 读取输入框 Hex 为 BigInt
function dsaBig(id) {
    var s = document.getElementById(id).value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(s) || s.length === 0) throw new Error(id + ' 需为合法 Hex');
    return BigInt('0x' + s);
}

// 填入 RFC 6979 A.2.1 权威向量参数
function dsaFillRfc() {
    document.getElementById('dsa-p').value = DSA_RFC6979.p;
    document.getElementById('dsa-q').value = DSA_RFC6979.q;
    document.getElementById('dsa-g').value = DSA_RFC6979.g;
    document.getElementById('dsa-x').value = DSA_RFC6979.x;
    document.getElementById('dsa-y').value = '';
    document.getElementById('dsa-msg').value = 'sample';
    showNotification('已填入 RFC 6979 A.2.1 参数');
}

// 随机数：[1, max-1] 内取值（getRandomValues + 重试）
function dsaRandBelow(max) {
    var bytes = new Uint8Array(32);
    while (true) {
        crypto.getRandomValues(bytes);
        var v = 0n;
        for (var i = 0; i < bytes.length; i++) v = v * 256n + BigInt(bytes[i]);
        if (v >= 1n && v < max) return v;
    }
}

// 计算 SHA-256 并按 FIPS 186 取 H 左侧 min(256, q 位) 比特为整数 e
function dsaHashMsg(msgStr, q) {
    return crypto.subtle.digest('SHA-256', new TextEncoder().encode(msgStr)).then(function (buf) {
        var h = new Uint8Array(buf);
        var hv = 0n;
        for (var i = 0; i < h.length; i++) hv = hv * 256n + BigInt(h[i]);
        var qBits = q.toString(2).length;
        var shift = 256 > qBits ? 256 - qBits : 0;
        return { e: hv >> BigInt(shift), hHex: Array.prototype.map.call(h, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('') };
    });
}

// 由私钥推公钥 y = g^x mod p
function dsaGenKeys() {
    var out = document.getElementById('dsa-out');
    try {
        var p = dsaBig('dsa-p'), q = dsaBig('dsa-q'), g = dsaBig('dsa-g');
        var x = dsaBig('dsa-x');
        if (x <= 0n || x >= q) throw new Error('私钥 x 需在 (0, q) 内');
        var y = moPowMod(g, x, p);
        document.getElementById('dsa-y').value = y.toString(16).toUpperCase();
        out.textContent = '公钥 y = g^x mod p 已算出并填入';
        showNotification('公钥计算完成');
    } catch (e) { out.textContent = '❌ ' + (e.message || e); }
}

// 随机生成密钥对：x 随机，y = g^x mod p
function dsaGenRandom() {
    var out = document.getElementById('dsa-out');
    try {
        var p = dsaBig('dsa-p'), q = dsaBig('dsa-q'), g = dsaBig('dsa-g');
        var x = dsaRandBelow(q);
        document.getElementById('dsa-x').value = x.toString(16).toUpperCase();
        document.getElementById('dsa-y').value = moPowMod(g, x, p).toString(16).toUpperCase();
        out.textContent = '已随机生成密钥对 x / y';
        showNotification('密钥对生成完成');
    } catch (e) { out.textContent = '❌ ' + (e.message || e); }
}

// 签名（k 可指定用于 RFC 对拍，留空则随机）
function dsaSign() {
    var out = document.getElementById('dsa-out');
    try {
        var p = dsaBig('dsa-p'), q = dsaBig('dsa-q'), g = dsaBig('dsa-g');
        var x = dsaBig('dsa-x');
        if (x <= 0n || x >= q) throw new Error('私钥 x 需在 (0, q) 内');
        return dsaHashMsg(document.getElementById('dsa-msg').value, q).then(function (hm) {
            var kHex = document.getElementById('dsa-k').value.trim().replace(/^0[xX]/i, '');
            var work = kHex === '' ? Promise.resolve(null) : Promise.resolve(BigInt('0x' + kHex));
            return work.then(function (k) {
                var usedRandom = false;
                if (k === null || k === undefined) { k = dsaRandBelow(q); usedRandom = true; }
                if (k <= 0n || k >= q) throw new Error('k 需在 (0, q) 内');
                var r = moPowMod(g, k, p) % q;
                if (r === 0n) throw new Error('r 为 0，请重试');
                var s = (moModInverse(k, q) * ((hm.e + x * r) % q)) % q;
                if (s === 0n) throw new Error('s 为 0，请重试');
                var ru = r.toString(16).toUpperCase(), su = s.toString(16).toUpperCase();
                document.getElementById('dsa-r').value = ru;
                document.getElementById('dsa-s').value = su;
                out.textContent = '签名完成' + (usedRandom ? '（随机 k）' : '（指定 k）') +
                    '\nH(SHA-256) = ' + hm.hHex;
                showNotification('DSA 签名完成');
            });
        }).catch(function (e) { out.textContent = '❌ ' + (e.message || e); });
    } catch (e) { out.textContent = '❌ ' + (e.message || e); }
}

// 验签：v = (g^u1 · y^u2 mod p) mod q 与 r 相等判定
function dsaVerify() {
    var out = document.getElementById('dsa-out');
    try {
        var p = dsaBig('dsa-p'), q = dsaBig('dsa-q'), g = dsaBig('dsa-g');
        var y = dsaBig('dsa-y');
        var r = dsaBig('dsa-r'), s = dsaBig('dsa-s');
        if (r <= 0n || r >= q || s <= 0n || s >= q) throw new Error('r、s 需在 (0, q) 内');
        return dsaHashMsg(document.getElementById('dsa-msg').value, q).then(function (hm) {
            var w = moModInverse(s, q);
            var u1 = (hm.e * w) % q;
            var u2 = (r * w) % q;
            var v = (moPowMod(g, u1, p) * moPowMod(y, u2, p)) % p % q;
            var ok = v === r;
            out.textContent = 'v = ' + v.toString(16).toUpperCase() +
                (ok ? '\n✅ 验签通过（v == r）' : '\n❌ 验签失败（v ≠ r，消息或签名被篡改）');
            showNotification(ok ? 'DSA 验签通过' : 'DSA 验签失败');
        }).catch(function (e) { out.textContent = '❌ ' + (e.message || e); });
    } catch (e) { out.textContent = '❌ ' + (e.message || e); }
}
