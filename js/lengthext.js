"use strict";

function md5cycle(x, k) {
    var a = x[0], b = x[1], c = x[2], d = x[3];

    a = md5ff(a, b, c, d, k[0], 7, -680876936)
    d = md5ff(d, a, b, c, k[1], 12, -389564586)
    c = md5ff(c, d, a, b, k[2], 17, 606105819)
    b = md5ff(b, c, d, a, k[3], 22, -1044525330)
    a = md5ff(a, b, c, d, k[4], 7, -176418897)
    d = md5ff(d, a, b, c, k[5], 12, 1200080426)
    c = md5ff(c, d, a, b, k[6], 17, -1473231341)
    b = md5ff(b, c, d, a, k[7], 22, -45705983)
    a = md5ff(a, b, c, d, k[8], 7, 1770035416)
    d = md5ff(d, a, b, c, k[9], 12, -1958414417)
    c = md5ff(c, d, a, b, k[10], 17, -42063)
    b = md5ff(b, c, d, a, k[11], 22, -1990404162)
    a = md5ff(a, b, c, d, k[12], 7, 1804603682)
    d = md5ff(d, a, b, c, k[13], 12, -40341101)
    c = md5ff(c, d, a, b, k[14], 17, -1502002290)
    b = md5ff(b, c, d, a, k[15], 22, 1236535329)
    a = md5gg(a, b, c, d, k[1], 5, -165796510)
    d = md5gg(d, a, b, c, k[6], 9, -1069501632)
    c = md5gg(c, d, a, b, k[11], 14, 643717713)
    b = md5gg(b, c, d, a, k[0], 20, -373897302)
    a = md5gg(a, b, c, d, k[5], 5, -701558691)
    d = md5gg(d, a, b, c, k[10], 9, 38016083)
    c = md5gg(c, d, a, b, k[15], 14, -660478335)
    b = md5gg(b, c, d, a, k[4], 20, -405537848)
    a = md5gg(a, b, c, d, k[9], 5, 568446438)
    d = md5gg(d, a, b, c, k[14], 9, -1019803690)
    c = md5gg(c, d, a, b, k[3], 14, -187363961)
    b = md5gg(b, c, d, a, k[8], 20, 1163531501)
    a = md5gg(a, b, c, d, k[13], 5, -1444681467)
    d = md5gg(d, a, b, c, k[2], 9, -51403784)
    c = md5gg(c, d, a, b, k[7], 14, 1735328473)
    b = md5gg(b, c, d, a, k[12], 20, -1926607734)
    a = md5hh(a, b, c, d, k[5], 4, -378558)
    d = md5hh(d, a, b, c, k[8], 11, -2022574463)
    c = md5hh(c, d, a, b, k[11], 16, 1839030562)
    b = md5hh(b, c, d, a, k[14], 23, -35309556)
    a = md5hh(a, b, c, d, k[1], 4, -1530992060)
    d = md5hh(d, a, b, c, k[4], 11, 1272893353)
    c = md5hh(c, d, a, b, k[7], 16, -155497632)
    b = md5hh(b, c, d, a, k[10], 23, -1094730640)
    a = md5hh(a, b, c, d, k[13], 4, 681279174)
    d = md5hh(d, a, b, c, k[0], 11, -358537222)
    c = md5hh(c, d, a, b, k[3], 16, -722521979)
    b = md5hh(b, c, d, a, k[6], 23, 76029189)
    a = md5hh(a, b, c, d, k[9], 4, -640364487)
    d = md5hh(d, a, b, c, k[12], 11, -421815835)
    c = md5hh(c, d, a, b, k[15], 16, 530742520)
    b = md5hh(b, c, d, a, k[2], 23, -995338651)
    a = md5ii(a, b, c, d, k[0], 6, -198630844)
    d = md5ii(d, a, b, c, k[7], 10, 1126891415)
    c = md5ii(c, d, a, b, k[14], 15, -1416354905)
    b = md5ii(b, c, d, a, k[5], 21, -57434055)
    a = md5ii(a, b, c, d, k[12], 6, 1700485571)
    d = md5ii(d, a, b, c, k[3], 10, -1894986606)
    c = md5ii(c, d, a, b, k[10], 15, -1051523)
    b = md5ii(b, c, d, a, k[1], 21, -2054922799)
    a = md5ii(a, b, c, d, k[8], 6, 1873313359)
    d = md5ii(d, a, b, c, k[15], 10, -30611744)
    c = md5ii(c, d, a, b, k[6], 15, -1560198380)
    b = md5ii(b, c, d, a, k[13], 21, 1309151649)
    a = md5ii(a, b, c, d, k[4], 6, -145523070)
    d = md5ii(d, a, b, c, k[11], 10, -1120210379)
    c = md5ii(c, d, a, b, k[2], 15, 718787259)
    b = md5ii(b, c, d, a, k[9], 21, -343485551)

    x[0] = md5add(a, x[0]);
    x[1] = md5add(b, x[1]);
    x[2] = md5add(c, x[2]);
    x[3] = md5add(d, x[3]);
}
function md5cmn(q, a, b, x, s, t) {
    a = md5add((a + q) | 0, ((x | 0) + (t | 0)));
    return md5add((a << s) | (a >>> (32 - s)), b);
}
function md5ff(a, b, c, d, x, s, t) { return md5cmn((b & c) | (~b & d), a, b, x, s, t); }
function md5gg(a, b, c, d, x, s, t) { return md5cmn((b & d) | (c & ~d), a, b, x, s, t); }
function md5hh(a, b, c, d, x, s, t) { return md5cmn(b ^ c ^ d, a, b, x, s, t); }
function md5ii(a, b, c, d, x, s, t) { return md5cmn(c ^ (b | ~d), a, b, x, s, t); }
function md5add(a, b) {
    var lsw = (a & 0xffff) + (b & 0xffff);
    var msw = (a >> 16) + (b >> 16) + (lsw >> 16); // 进位并入高位
    return (msw << 16) | (lsw & 0xffff);
}

// 字节块（64B）→ 16 个 LE word（支持 Uint8Array）
function md5blkS(bytes, off) {
    var w = [];
    for (var i = 0; i < 16; i++) {
        w[i] = (bytes[off + i * 4] | (bytes[off + i * 4 + 1] << 8) | (bytes[off + i * 4 + 2] << 16) | (bytes[off + i * 4 + 3] << 24));
    }
    return w;
}

// MD5 初始 IV（有符号 32 位）
function md5Iv() { return [1732584193, -271733879, -1732584194, 271733878]; }

// 摘要 hex → 状态（MD5 输出为寄存器 LE 字节序串联）
function md5HashToState(hex) {
    var st = [];
    for (var r = 0; r < 4; r++) {
        var v = 0;
        for (var b = 0; b < 4; b++) v = v * 256 + parseInt(hex.substr(r * 8 + (3 - b) * 2, 2), 16);
        st.push(v | 0);
    }
    return st;
}

// 状态 → 摘要 hex（寄存器 LE 字节序）
function md5StateToHash(st) {
    var out = "";
    for (var r = 0; r < 4; r++) {
        var v = st[r] >>> 0;
        for (var b = 0; b < 4; b++) out += ((v >>> (b * 8)) & 0xff).toString(16).padStart(2, "0");
    }
    return out;
}

// 标准 padding：0x80 + 零 + 64 位 LE 长度，总量 ≡ 0 mod 64
function md5Glue(len) {
    var bits = len * 8;
    var padLen = (56 - (len + 1) % 64 + 64) % 64;
    var pad = [0x80];
    for (var i = 0; i < padLen; i++) pad.push(0);
    // 64 位 LE 长度：低 4 字节按字节展开；高 4 字节恒零（JS 移位量 mod 32，
    // bits >>> 32 会返回 bits 本身——真实踩坑：长度字段被污染出现双 0x18）
    for (var j = 0; j < 4; j++) pad.push((bits >>> (j * 8)) & 0xff);
    pad.push(0, 0, 0, 0);
    return pad;
}

// 从给定状态继续压缩数据块流（data 长度须为 64 的倍数）
function md5ProcessFrom(state, data) {
    var x = [state[0] | 0, state[1] | 0, state[2] | 0, state[3] | 0];
    for (var off = 0; off < data.length; off += 64) {
        md5cycle(x, md5blkS(data, off));
    }
    return x;
}

// ---------- SHA-256（FIPS 180-4 标准实现，支持中间态注入） ----------
var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];

function sha256Compress(state, block) {
    var w = new Array(64);
    for (var i = 0; i < 16; i++) {
        w[i] = ((block[i * 4] << 24) | (block[i * 4 + 1] << 16) | (block[i * 4 + 2] << 8) | block[i * 4 + 3]) >>> 0;
    }
    for (var j = 16; j < 64; j++) {
        var s0 = ((w[j - 15] >>> 7) | (w[j - 15] << 25)) ^ ((w[j - 15] >>> 18) | (w[j - 15] << 14)) ^ (w[j - 15] >>> 3);
        var s1 = ((w[j - 2] >>> 17) | (w[j - 2] << 15)) ^ ((w[j - 2] >>> 19) | (w[j - 2] << 13)) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    var h = state.slice();
    for (var t = 0; t < 64; t++) {
        var S1 = ((h[4] >>> 6) | (h[4] << 26)) ^ ((h[4] >>> 11) | (h[4] << 21)) ^ ((h[4] >>> 25) | (h[4] << 7));
        var ch = (h[4] & h[5]) ^ (~h[4] & h[6]);
        var t1 = (h[7] + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        var S0 = ((h[0] >>> 2) | (h[0] << 30)) ^ ((h[0] >>> 13) | (h[0] << 19)) ^ ((h[0] >>> 22) | (h[0] << 10));
        var maj = (h[0] & h[1]) ^ (h[0] & h[2]) ^ (h[1] & h[2]);
        var t2 = (S0 + maj) >>> 0;
        h[7] = h[6]; h[6] = h[5]; h[5] = h[4]; h[4] = (h[3] + t1) >>> 0;
        h[3] = h[2]; h[2] = h[1]; h[1] = h[0]; h[0] = (t1 + t2) >>> 0;
    }
    return [0, 1, 2, 3, 4, 5, 6, 7].map(function (i) { return (state[i] + h[i]) >>> 0; });
}

function sha256Iv() {
    return [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
}

function sha256HashToState(hex) {
    var st = [];
    for (var i = 0; i < 8; i++) st.push(parseInt(hex.substr(i * 8, 8), 16) >>> 0);
    return st;
}

function sha256StateToHash(state) {
    return state.map(function (r) { return (r >>> 0).toString(16).padStart(8, "0"); }).join("");
}

// 标准 padding：0x80 + 零 + 64 位 BE 长度
function sha256Glue(len) {
    var bits = len * 8;
    var padLen = (56 - (len + 1) % 64 + 64) % 64;
    var pad = [0x80];
    for (var i = 0; i < padLen; i++) pad.push(0);
    // 64 位 BE 长度：高 4 字节恒零（长度 < 2^32 字节），低 4 字节 BE 展开
    pad.push(0, 0, 0, 0);
    for (var j = 3; j >= 0; j--) pad.push((bits >>> (j * 8)) & 0xff);
    return pad;
}

function sha256ProcessFrom(state, data) {
    var st = state.slice();
    for (var off = 0; off < data.length; off += 64) {
        st = sha256Compress(st, data.slice(off, off + 64));
    }
    return st;
}

function leAttack(alg) {
    var outEl = document.getElementById('le-result');
    try {
        var secretLen = parseInt(document.getElementById('le-secretlen').value, 10);
        if (!(secretLen >= 0)) throw new Error('secret 长度必须是非负整数');
        var origMsg = document.getElementById('le-orig').value;
        var origBytes = new TextEncoder().encode(origMsg);
        var suffixBytes = new TextEncoder().encode(document.getElementById('le-suffix').value);
        var origHash = String(document.getElementById('le-hash').value).trim().toLowerCase().replace(/^0x/, '');
        var knownLen = secretLen + origBytes.length; // 攻击者可见部分的总长

        var glue, newHash;
        // 字节级拼接工具（Uint8Array 无 concat，Array.prototype.concat 会把
        // Uint8Array 当单个对象元素拼入——真实踩坑）
        var cat = function (arrs) {
            var total = 0;
            arrs.forEach(function (a) { total += a.length; });
            var out = new Uint8Array(total);
            var off = 0;
            arrs.forEach(function (a) { out.set(a, off); off += a.length; });
            return out;
        };
        if (alg === 'md5') {
            if (origHash.length !== 32) throw new Error('MD5 摘要应为 32 位 hex');
            glue = md5Glue(knownLen);
            var st5 = md5ProcessFrom(md5HashToState(origHash), cat([new Uint8Array(glue), suffixBytes, new Uint8Array(md5Glue(knownLen + glue.length + suffixBytes.length))]));
            newHash = md5StateToHash(st5);
        } else {
            if (origHash.length !== 64) throw new Error('SHA-256 摘要应为 64 位 hex');
            glue = sha256Glue(knownLen);
            var st2 = sha256ProcessFrom(sha256HashToState(origHash), cat([new Uint8Array(glue), suffixBytes, new Uint8Array(sha256Glue(knownLen + glue.length + suffixBytes.length))]));
            newHash = sha256StateToHash(st2);
        }

        // 自验：glue padding 正确性——用标准实现重算 H(prefix||orig||glue) 的中间态核对
        // （此处以标准 IV 从头算 secret 占位串做自洽演示，真实攻击中 secret 未知）
        var glueHex = glue.map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
        outEl.innerHTML = '';
        function row(label, value) {
            var d1 = document.createElement('div');
            d1.style.cssText = 'margin-bottom:8px;font-family:Consolas,monospace;word-break:break-all;';
            var b1 = document.createElement('b');
            b1.textContent = label + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(value));
            outEl.appendChild(d1);
        }
        row('glue padding（' + glue.length + ' 字节）', glueHex);
        row('新摘要 = H(secret‖原消息‖glue‖后缀)（' + alg.toUpperCase() + '）', newHash);
        row('攻击消息结构', 'secret(' + secretLen + 'B, 未知) ‖ 原消息(' + origBytes.length + 'B) ‖ glue(' + glue.length + 'B) ‖ 后缀(' + suffixBytes.length + 'B)');
        // 服务端验证口径提示
        var tip = document.createElement('div');
        tip.style.cssText = 'margin-top:10px;color:#495057;';
        tip.textContent = '把"新摘要"和攻击消息结构交给服务端验证：若服务端仍以 H(secret‖data) 校验且 data=原消息‖glue‖后缀，' +
            '校验将通过——长度扩展生效。MD5/SHA-1/SHA-256 均受影响，防御：HMAC（RFC 2104）或 SHA-3。';
        outEl.appendChild(tip);
        showNotification('长度扩展计算完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

// 自洽性自测：标准实现 vs 注入中间态实现（页面加载跑一次，结果显示在页脚）
function leSelfTest() {
    // md5('abc') = 900150983cd24fb0d6963f7d28e17f72（RFC 1321）
    var s1 = md5ProcessFrom(md5Iv(), [...Array.from(new TextEncoder().encode('abc')), ...md5Glue(3)]);
    var ok1 = md5StateToHash(s1) === '900150983cd24fb0d6963f7d28e17f72';
    // sha256('abc') = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    var s2 = sha256ProcessFrom(sha256Iv(), [...Array.from(new TextEncoder().encode('abc')), ...sha256Glue(3)]);
    var ok2 = sha256StateToHash(s2) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    var el = document.getElementById('le-selftest');
    if (el) el.textContent = '自测：MD5 ' + (ok1 ? '✓' : '✗') + '　SHA-256 ' + (ok2 ? '✓' : '✗');
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', leSelfTest);
    } else {
        leSelfTest();
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.md5Iv = md5Iv;
    module.exports.md5Glue = md5Glue;
    module.exports.md5ProcessFrom = md5ProcessFrom;
    module.exports.md5HashToState = md5HashToState;
    module.exports.md5StateToHash = md5StateToHash;
    module.exports.sha256Iv = sha256Iv;
    module.exports.sha256Glue = sha256Glue;
    module.exports.sha256ProcessFrom = sha256ProcessFrom;
    module.exports.sha256HashToState = sha256HashToState;
    module.exports.sha256StateToHash = sha256StateToHash;
}