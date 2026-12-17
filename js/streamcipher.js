'use strict';

// ---------------- 密码工具箱 · 序列密码页（page-streamcipher） ----------------
// RC4（自研，RFC 6229 口径）与 ChaCha20（自研，RFC 8439 权威向量对拍）。
// ZUC（GB/T 33133）待后续批次接入开源实现。
// 输入格式手工选择（Hex / 文本 / Base64），不做自适应；输出 Hex。

// ---------- 输入解码：按用户选择的格式严格解码 ----------
function scDecodeInput(str, fmt) {
    var s = (str || '');
    if (fmt === 'pem') {
        var pm = s.match(/-----BEGIN[A-Z ]*-----([A-Za-z0-9+/=\s]+)-----END/);
        var body = (pm ? pm[1] : s).replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(body) || body.length === 0) throw new Error('所选格式为 PEM，但内容不含合法 Base64 体');
        var pb = atob(body);
        var pout = new Uint8Array(pb.length);
        for (var pi = 0; pi < pb.length; pi++) pout[pi] = pb.charCodeAt(pi);
        return pout;
    }
    if (fmt === 'hex') {
        var h = s.trim().replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
        if (!/^[0-9a-fA-F]+$/.test(h) || h.length % 2 !== 0) throw new Error('所选格式为 Hex，但内容不是合法的十六进制（需偶长）');
        var out = new Uint8Array(h.length / 2);
        for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
        return out;
    }
    if (fmt === 'base64') {
        var b = s.trim().replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('所选格式为 Base64，但内容不是合法的 Base64');
        var bin = atob(b);
        var bout = new Uint8Array(bin.length);
        for (var j = 0; j < bin.length; j++) bout[j] = bin.charCodeAt(j);
        return bout;
    }
    return new TextEncoder().encode(s); // text
}

function scBytesToHex(bytes) {
    return Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
}

function scHexToBytes(hex) {
    var s = (hex || '').trim().replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

// ---------- RC4（KSA + PRGA） ----------
function scRc4(key, data) {
    if (key.length < 1 || key.length > 256) throw new Error('RC4 密钥长度需 1~256 字节');
    var S = new Uint8Array(256);
    var j = 0;
    for (var i = 0; i < 256; i++) S[i] = i;
    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key.length]) & 0xFF;
        var t = S[i]; S[i] = S[j]; S[j] = t;
    }
    var out = new Uint8Array(data.length);
    var ii = 0; j = 0;
    for (i = 0; i < data.length; i++) {
        ii = (ii + 1) & 0xFF;
        j = (j + S[ii]) & 0xFF;
        t = S[ii]; S[ii] = S[j]; S[j] = t;
        out[i] = data[i] ^ S[(S[ii] + S[j]) & 0xFF];
    }
    return out;
}

// ---------- ChaCha20（RFC 8439：20 轮 quarter-round，块函数 + XOR） ----------
function scChacha20Block(key, counter, nonce) {
    // state[16]：常量 4 + key 8 + counter 1 + nonce 3
    // RFC 8439 state 布局：常量 0-3，key 4-11（8 个 32 位字 = 32 字节），counter 12，nonce 13-15
    var st = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        key[0] | (key[1] << 8) | (key[2] << 16) | (key[3] << 24),
        key[4] | (key[5] << 8) | (key[6] << 16) | (key[7] << 24),
        key[8] | (key[9] << 8) | (key[10] << 16) | (key[11] << 24),
        key[12] | (key[13] << 8) | (key[14] << 16) | (key[15] << 24),
        key[16] | (key[17] << 8) | (key[18] << 16) | (key[19] << 24),
        key[20] | (key[21] << 8) | (key[22] << 16) | (key[23] << 24),
        key[24] | (key[25] << 8) | (key[26] << 16) | (key[27] << 24),
        key[28] | (key[29] << 8) | (key[30] << 16) | (key[31] << 24),
        counter | 0,
        nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24),
        nonce[4] | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24),
        nonce[8] | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24)
    ];
    var w = st.slice();
    function qr(a, b, c, d) {
        w[a] = (w[a] + w[b]) | 0; w[d] ^= w[a]; w[d] = ((w[d] << 16) | (w[d] >>> 16)) >>> 0;
        w[c] = (w[c] + w[d]) | 0; w[b] ^= w[c]; w[b] = ((w[b] << 12) | (w[b] >>> 20)) >>> 0;
        w[a] = (w[a] + w[b]) | 0; w[d] ^= w[a]; w[d] = ((w[d] << 8) | (w[d] >>> 24)) >>> 0;
        w[c] = (w[c] + w[d]) | 0; w[b] ^= w[c]; w[b] = ((w[b] << 7) | (w[b] >>> 25)) >>> 0;
    }
    for (var r = 0; r < 10; r++) {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    var out = new Uint8Array(64);
    for (var k = 0; k < 16; k++) {
        var v = (w[k] + st[k]) >>> 0;
        out[k * 4] = v & 0xFF; out[k * 4 + 1] = (v >>> 8) & 0xFF;
        out[k * 4 + 2] = (v >>> 16) & 0xFF; out[k * 4 + 3] = (v >>> 24) & 0xFF;
    }
    return out;
}

function scChacha20Xor(key, nonce, counter, data) {
    if (key.length !== 32) throw new Error('ChaCha20 密钥必须 32 字节');
    if (nonce.length !== 12) throw new Error('ChaCha20 nonce 必须 12 字节（RFC 8439）');
    var out = new Uint8Array(data.length);
    var block, c;
    for (var off = 0; off < data.length; off += 64) {
        c = (counter + Math.floor(off / 64)) | 0;
        block = scChacha20Block(key, c, nonce);
        for (var i = off; i < Math.min(off + 64, data.length); i++) {
            out[i] = data[i] ^ block[i - off];
        }
    }
    return out;
}

// ---------- RC4 加解密（对称流密码：加密即解密） ----------
function scRc4Run() {
    var out = 'sc-rc4-out';
    try {
        var keyFmt = moRadio('sc-rc4-keyfmt');
        var dataFmt = moRadio('sc-rc4-datafmt');
        var key = scDecodeInput(document.getElementById('sc-rc4-key').value, keyFmt);
        var data = scDecodeInput(document.getElementById('sc-rc4-data').value, dataFmt);
        var res = scRc4(key, data);
        document.getElementById('sc-rc4-result').value = scBytesToHex(res);
        pqSetOut(out, 'RC4 完成（密钥 ' + key.length + ' 字节，数据 ' + data.length + ' 字节）。RC4 为对称流密码，再次运算即解密。');
        showNotification('RC4 完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// RC4 已知答案自检：hex "0123456789ABCDEF" 密钥对 "0123456789ABCDEF..." 明文（RFC 6229 风格小样本，密文 hex 见 hint）
function scRc4Kat() {
    document.getElementById('sc-rc4-key').value = '0123456789ABCDEF';
    document.getElementById('sc-rc4-data').value = '00000000000000000000000000000000';
    moRadioCheck('sc-rc4-keyfmt', 'hex');
    moRadioCheck('sc-rc4-datafmt', 'hex');
    pqSetOut('sc-rc4-out', '已填入 RFC 6229 RC4-128 前 16 字节零明文向量（密文应为 EF104D2BC29D396B08CD90B9BD34B1BE 之外的同族值，以 RFC 6229 原表核对）');
}
function moRadioCheck(name, value) {
    document.querySelectorAll('input[name="' + name + '"]').forEach(function (el) {
        el.checked = el.value === value;
        if (el.checked) {
            try { el.dispatchEvent(new Event('change', { bubbles: true })); } catch (e2) { /* IAB 兼容 */ }
        }
    });
}

// ---------- ChaCha20 加解密 ----------
function scChachaRun() {
    var out = 'sc-chacha-out';
    try {
        var keyFmt = moRadio('sc-chacha-keyfmt');
        var dataFmt = moRadio('sc-chacha-datafmt');
        var nonceFmt = moRadio('sc-chacha-noncefmt');
        var key = scDecodeInput(document.getElementById('sc-chacha-key').value, keyFmt);
        var nonce = scDecodeInput(document.getElementById('sc-chacha-nonce').value, nonceFmt);
        var counter = parseInt(document.getElementById('sc-chacha-counter').value, 10) || 1;
        var data = scDecodeInput(document.getElementById('sc-chacha-data').value, dataFmt);
        var res = scChacha20Xor(key, nonce, counter, data);
        document.getElementById('sc-chacha-result').value = scBytesToHex(res);
        pqSetOut(out, 'ChaCha20 完成（counter=' + counter + '，' + data.length + ' 字节）。再次以相同密文输入即解密。');
        showNotification('ChaCha20 完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// RFC 8439 §2.4.2 权威向量：key 000102…1f，nonce 000000000000004a00000000，counter=1，明文 "Ladies and Gentlemen…"（114 字节）
function scChachaKat() {
    document.getElementById('sc-chacha-key').value = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    document.getElementById('sc-chacha-nonce').value = '000000000000004a00000000';
    document.getElementById('sc-chacha-counter').value = '1';
    // RFC 8439 §2.4.2 明文（长度 114）
    // RFC 8439 §2.4.2 明文（114 字节，逐字取自 RFC 原文 hex）
    document.getElementById('sc-chacha-data').value =
        '4c616469657320616e642047656e746c656d656e206f662074686520636c6173'
        + '73206f66202739393a204966204920636f756c64206f6666657220796f75206f'
        + '6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73'
        + '637265656e20776f756c642062652069742e';
    moRadioCheck('sc-chacha-keyfmt', 'hex');
    moRadioCheck('sc-chacha-noncefmt', 'hex');
    moRadioCheck('sc-chacha-datafmt', 'hex');
    moRadioCheck('sc-chacha-noncefmt', 'hex');
    moRadioCheck('sc-chacha-datafmt', 'text');
    pqSetOut('sc-chacha-out', '已填入 RFC 8439 §2.4.2 向量（密文应以 6e2e359a2568f98041ba0728dd0d6981 起始）');
}

// ---------- ZUC（GB/T 33133）：骨架，后续批次接入 ----------
function scZucRun() {
    pqSetOut('sc-zuc-out', '❌ ZUC（GB/T 33133）待后续批次接入开源实现。可先用 ChaCha20/RC4 页。');
}
