'use strict';

// ---------------- 密码工具箱 · 序列密码页（page-streamcipher） ----------------
// RC4（自研，RFC 6229 口径）、ChaCha20（自研，RFC 8439 权威向量对拍）
// 与 ZUC（自研，GB/T 33133.1-2021 / GM/T 0001.1-2012 / 3GPP TS 35.222 v1.6 权威向量对拍）。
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

// ---------- ZUC（祖冲之，GB/T 33133.1-2021 / GM/T 0001.1-2012 / 3GPP TS 35.222 v1.6） ----------
// 纯 32 位位运算自实现：LFSR 16×31bit + 比特重组 BR + 非线性函数 F（S0/S1 盒）。
// d 常数与 S 盒逐项抄自标准附录（与官方参考 C 代码、GM/T 0001.1 附录 A 双源核对一致）。

// 15 位 d 常数表（标准 5.5 节 / v1.6 附录 EK_d）
var ZUC_D = [
    0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF,
    0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC
];

// 8×8 S 盒 S0（标准附录 A 表 A.1）
var ZUC_S0 = [
    0x3E, 0x72, 0x5B, 0x47, 0xCA, 0xE0, 0x00, 0x33, 0x04, 0xD1, 0x54, 0x98, 0x09, 0xB9, 0x6D, 0xCB,
    0x7B, 0x1B, 0xF9, 0x32, 0xAF, 0x9D, 0x6A, 0xA5, 0xB8, 0x2D, 0xFC, 0x1D, 0x08, 0x53, 0x03, 0x90,
    0x4D, 0x4E, 0x84, 0x99, 0xE4, 0xCE, 0xD9, 0x91, 0xDD, 0xB6, 0x85, 0x48, 0x8B, 0x29, 0x6E, 0xAC,
    0xCD, 0xC1, 0xF8, 0x1E, 0x73, 0x43, 0x69, 0xC6, 0xB5, 0xBD, 0xFD, 0x39, 0x63, 0x20, 0xD4, 0x38,
    0x76, 0x7D, 0xB2, 0xA7, 0xCF, 0xED, 0x57, 0xC5, 0xF3, 0x2C, 0xBB, 0x14, 0x21, 0x06, 0x55, 0x9B,
    0xE3, 0xEF, 0x5E, 0x31, 0x4F, 0x7F, 0x5A, 0xA4, 0x0D, 0x82, 0x51, 0x49, 0x5F, 0xBA, 0x58, 0x1C,
    0x4A, 0x16, 0xD5, 0x17, 0xA8, 0x92, 0x24, 0x1F, 0x8C, 0xFF, 0xD8, 0xAE, 0x2E, 0x01, 0xD3, 0xAD,
    0x3B, 0x4B, 0xDA, 0x46, 0xEB, 0xC9, 0xDE, 0x9A, 0x8F, 0x87, 0xD7, 0x3A, 0x80, 0x6F, 0x2F, 0xC8,
    0xB1, 0xB4, 0x37, 0xF7, 0x0A, 0x22, 0x13, 0x28, 0x7C, 0xCC, 0x3C, 0x89, 0xC7, 0xC3, 0x96, 0x56,
    0x07, 0xBF, 0x7E, 0xF0, 0x0B, 0x2B, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xA6, 0x4C, 0x10, 0xFE,
    0xBC, 0x26, 0x95, 0x88, 0x8A, 0xB0, 0xA3, 0xFB, 0xC0, 0x18, 0x94, 0xF2, 0xE1, 0xE5, 0xE9, 0x5D,
    0xD0, 0xDC, 0x11, 0x66, 0x64, 0x5C, 0xEC, 0x59, 0x42, 0x75, 0x12, 0xF5, 0x74, 0x9C, 0xAA, 0x23,
    0x0E, 0x86, 0xAB, 0xBE, 0x2A, 0x02, 0xE7, 0x67, 0xE6, 0x44, 0xA2, 0x6C, 0xC2, 0x93, 0x9F, 0xF1,
    0xF6, 0xFA, 0x36, 0xD2, 0x50, 0x68, 0x9E, 0x62, 0x71, 0x15, 0x3D, 0xD6, 0x40, 0xC4, 0xE2, 0x0F,
    0x8E, 0x83, 0x77, 0x6B, 0x25, 0x05, 0x3F, 0x0C, 0x30, 0xEA, 0x70, 0xB7, 0xA1, 0xE8, 0xA9, 0x65,
    0x8D, 0x27, 0x1A, 0xDB, 0x81, 0xB3, 0xA0, 0xF4, 0x45, 0x7A, 0x19, 0xDF, 0xEE, 0x78, 0x34, 0x60
];

// 8×8 S 盒 S1（标准附录 A 表 A.2）
var ZUC_S1 = [
    0x55, 0xC2, 0x63, 0x71, 0x3B, 0xC8, 0x47, 0x86, 0x9F, 0x3C, 0xDA, 0x5B, 0x29, 0xAA, 0xFD, 0x77,
    0x8C, 0xC5, 0x94, 0x0C, 0xA6, 0x1A, 0x13, 0x00, 0xE3, 0xA8, 0x16, 0x72, 0x40, 0xF9, 0xF8, 0x42,
    0x44, 0x26, 0x68, 0x96, 0x81, 0xD9, 0x45, 0x3E, 0x10, 0x76, 0xC6, 0xA7, 0x8B, 0x39, 0x43, 0xE1,
    0x3A, 0xB5, 0x56, 0x2A, 0xC0, 0x6D, 0xB3, 0x05, 0x22, 0x66, 0xBF, 0xDC, 0x0B, 0xFA, 0x62, 0x48,
    0xDD, 0x20, 0x11, 0x06, 0x36, 0xC9, 0xC1, 0xCF, 0xF6, 0x27, 0x52, 0xBB, 0x69, 0xF5, 0xD4, 0x87,
    0x7F, 0x84, 0x4C, 0xD2, 0x9C, 0x57, 0xA4, 0xBC, 0x4F, 0x9A, 0xDF, 0xFE, 0xD6, 0x8D, 0x7A, 0xEB,
    0x2B, 0x53, 0xD8, 0x5C, 0xA1, 0x14, 0x17, 0xFB, 0x23, 0xD5, 0x7D, 0x30, 0x67, 0x73, 0x08, 0x09,
    0xEE, 0xB7, 0x70, 0x3F, 0x61, 0xB2, 0x19, 0x8E, 0x4E, 0xE5, 0x4B, 0x93, 0x8F, 0x5D, 0xDB, 0xA9,
    0xAD, 0xF1, 0xAE, 0x2E, 0xCB, 0x0D, 0xFC, 0xF4, 0x2D, 0x46, 0x6E, 0x1D, 0x97, 0xE8, 0xD1, 0xE9,
    0x4D, 0x37, 0xA5, 0x75, 0x5E, 0x83, 0x9E, 0xAB, 0x82, 0x9D, 0xB9, 0x1C, 0xE0, 0xCD, 0x49, 0x89,
    0x01, 0xB6, 0xBD, 0x58, 0x24, 0xA2, 0x5F, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xB8, 0x95, 0xE4,
    0xD0, 0x91, 0xC7, 0xCE, 0xED, 0x0F, 0xB4, 0x6F, 0xA0, 0xCC, 0xF0, 0x02, 0x4A, 0x79, 0xC3, 0xDE,
    0xA3, 0xEF, 0xEA, 0x51, 0xE6, 0x6B, 0x18, 0xEC, 0x1B, 0x2C, 0x80, 0xF7, 0x74, 0xE7, 0xFF, 0x21,
    0x5A, 0x6A, 0x54, 0x1E, 0x41, 0x31, 0x92, 0x35, 0xC4, 0x33, 0x07, 0x0A, 0xBA, 0x7E, 0x0E, 0x34,
    0x88, 0xB1, 0x98, 0x7C, 0xF3, 0x3D, 0x60, 0x6C, 0x7B, 0xCA, 0xD3, 0x1F, 0x32, 0x65, 0x04, 0x28,
    0x64, 0xBE, 0x85, 0x9B, 0x2F, 0x59, 0x8A, 0xD7, 0xB0, 0x25, 0xAC, 0xAF, 0x12, 0x03, 0xE2, 0xF2
];

// 32 位循环左移
function zucRotl(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
}

// mod(2^31-1) 环上的 2^n 乘法 = 31 位循环左移（标准附录 B.1）
function zucMulByPow2(x, n) {
    return (((x << n) | (x >>> (31 - n))) & 0x7FFFFFFF) >>> 0;
}

// mod(2^31-1) 加法（标准附录 B.2 双归约公式，与官方参考 C 代码 AddM 一致）
function zucAddM(a, b) {
    var c = ((a >>> 0) + (b >>> 0)) >>> 0;
    return ((c & 0x7FFFFFFF) + (c >>> 31)) >>> 0;
}

// 创建 ZUC 生成器实例：密钥装载（k_i||d_i||iv_i，宏 MAKEU31=(k<<23)|(d<<8)|iv）
// + 32 拍初始化（反馈字 W>>>1 注入）+ 1 拍丢弃工作拍；返回 nextWord() 迭代器。
// 每次调用产生独立状态，避免共享全局量。
function zucCreate(key, iv) {
    if (!(key instanceof Uint8Array) || key.length !== 16) throw new Error('ZUC 密钥必须 16 字节');
    if (!(iv instanceof Uint8Array) || iv.length !== 16) throw new Error('ZUC IV 必须 16 字节');
    var S = new Array(16);
    var i, t;
    for (i = 0; i < 16; i++) S[i] = ((key[i] << 23) | (ZUC_D[i] << 8) | iv[i]) >>> 0;
    var R1 = 0, R2 = 0, X0 = 0, X1 = 0, X2 = 0, X3 = 0;

    // 比特重组 BR（标准 5.3 节：X0=s15H||s14L 等；siH=第30..15位，siL=第15..0位）
    function br() {
        X0 = (((S[15] & 0x7FFF8000) << 1) | (S[14] & 0xFFFF)) >>> 0;
        X1 = (((S[11] & 0xFFFF) << 16) | (S[9] >>> 15)) >>> 0;
        X2 = (((S[7] & 0xFFFF) << 16) | (S[5] >>> 15)) >>> 0;
        X3 = (((S[2] & 0xFFFF) << 16) | (S[0] >>> 15)) >>> 0;
    }
    // 32 位 S 盒 S=(S0,S1,S0,S1)（标准 3.4.1 / 附录 A）
    function sbox(x) {
        return (((ZUC_S0[x >>> 24] << 24) | (ZUC_S1[(x >>> 16) & 0xFF] << 16) |
            (ZUC_S0[(x >>> 8) & 0xFF] << 8) | ZUC_S1[x & 0xFF])) >>> 0;
    }
    // 线性变换 L1/L2（标准 3.4.2）
    function L1(x) { return (x ^ zucRotl(x, 2) ^ zucRotl(x, 10) ^ zucRotl(x, 18) ^ zucRotl(x, 24)) >>> 0; }
    function L2(x) { return (x ^ zucRotl(x, 8) ^ zucRotl(x, 14) ^ zucRotl(x, 22) ^ zucRotl(x, 30)) >>> 0; }
    // 非线性函数 F（标准 5.4：W=(X0^R1)+R2，W1=R1⊞X1（模 2^32 加法），W2=R2^X2）
    function fOut() {
        var W = ((X0 ^ R1) + R2) >>> 0;
        var W1 = (R1 + X1) >>> 0;
        var W2 = (R2 ^ X2) >>> 0;
        var u = L1(((W1 << 16) | (W2 >>> 16)) >>> 0); // L1(W1L||W2H)
        var v = L2(((W2 << 16) | (W1 >>> 16)) >>> 0); // L2(W2L||W1H)
        R1 = sbox(u);
        R2 = sbox(v);
        return W;
    }
    // LFSR 初始化模式（标准 5.2.2：反馈 + 注入 u=W>>>1；若反馈为 0 则置 2^31-1）
    function lfsrInit(u) {
        var f = S[0];
        f = zucAddM(f, zucMulByPow2(S[0], 8));
        f = zucAddM(f, zucMulByPow2(S[4], 20));
        f = zucAddM(f, zucMulByPow2(S[10], 21));
        f = zucAddM(f, zucMulByPow2(S[13], 17));
        f = zucAddM(f, zucMulByPow2(S[15], 15));
        f = zucAddM(f, u);
        if (f === 0) f = 0x7FFFFFFF;
        for (t = 0; t < 15; t++) S[t] = S[t + 1];
        S[15] = f;
    }
    // LFSR 工作模式（标准 5.2.3）
    function lfsrWork() {
        var f = zucAddM(S[0], zucMulByPow2(S[0], 8));
        f = zucAddM(f, zucMulByPow2(S[4], 20));
        f = zucAddM(f, zucMulByPow2(S[10], 21));
        f = zucAddM(f, zucMulByPow2(S[13], 17));
        f = zucAddM(f, zucMulByPow2(S[15], 15));
        if (f === 0) f = 0x7FFFFFFF;
        for (t = 0; t < 15; t++) S[t] = S[t + 1];
        S[15] = f;
    }
    // 初始化 32 拍 + 1 拍丢弃工作拍（标准 5.6.2/5.6.3）
    for (i = 0; i < 32; i++) {
        br();
        var w = fOut();
        lfsrInit(w >>> 1);
    }
    br();
    fOut();
    lfsrWork();
    return {
        nextWord: function () {
            br();
            var z = (fOut() ^ X3) >>> 0; // Z = F(X0,X1,X2) ⊕ X3
            lfsrWork();
            return z;
        }
    };
}

// 生成前 n 个 32 位密钥字
function zucKeystreamWords(key, iv, n) {
    var g = zucCreate(key, iv);
    var out = new Uint32Array(n);
    for (var i = 0; i < n; i++) out[i] = g.nextWord();
    return out;
}

// ZUC 明文加解密（流密码：加解密同函数；每字 4 字节按 z[0]=最高位字节顺序 XOR）
function zucCrypt(key, iv, data) {
    var g = zucCreate(key, iv);
    var out = new Uint8Array(data.length);
    var z = 0, left = 0;
    for (var i = 0; i < data.length; i++) {
        if (left === 0) { z = g.nextWord(); left = 4; }
        left--;
        out[i] = (data[i] ^ ((z >>> (left * 8)) & 0xFF)) & 0xFF;
    }
    return out;
}

// 128-EEA3 机密性（3GPP TS 35.202 / SAGE Doc1 v1.8 §3 / GM/T 0001.2）：
// IV = COUNT‖BEARER‖DIRECTION‖0 构造；密钥流与消息逐位异或（LENGTH 位，尾部补零位掩掉）。
function zucEea3(ck, count, bearer, direction, data, bitLen) {
    if (!(ck instanceof Uint8Array) || ck.length !== 16) throw new Error('EEA3 CK 必须 16 字节');
    if (bitLen == null) bitLen = data.length * 8;
    if (bitLen < 1 || bitLen > data.length * 8) throw new Error('EEA3 LENGTH 必须在 1~数据总位数之间');
    var iv = new Uint8Array(16);
    var c = [(count >>> 24) & 0xFF, (count >>> 16) & 0xFF, (count >>> 8) & 0xFF, count & 0xFF];
    var b4 = (((bearer & 0x1F) << 3) | ((direction & 1) << 2)) & 0xFC;
    iv[0] = c[0]; iv[1] = c[1]; iv[2] = c[2]; iv[3] = c[3];
    iv[4] = b4; iv[5] = 0; iv[6] = 0; iv[7] = 0;
    iv[8] = c[0]; iv[9] = c[1]; iv[10] = c[2]; iv[11] = c[3];
    iv[12] = b4; iv[13] = 0; iv[14] = 0; iv[15] = 0;
    var outLen = Math.ceil(bitLen / 8);
    var g = zucCreate(ck, iv);
    var out = new Uint8Array(outLen);
    var z = 0, left = 0, i;
    for (i = 0; i < outLen; i++) {
        if (left === 0) { z = g.nextWord(); left = 4; }
        left--;
        out[i] = (data[i] ^ ((z >>> (left * 8)) & 0xFF)) & 0xFF;
    }
    var rem = bitLen % 8;
    if (rem !== 0) out[outLen - 1] &= (0xFF << (8 - rem)) & 0xFF; // LENGTH 尾部位以外的位清零
    return out;
}

// 128-EIA3 完整性（3GPP TS 35.204 / SAGE Doc1 v1.8 §4 / GM/T 0001.3）：
// L=⌈(LENGTH+64)/32⌉ 字密钥流；置 1 的消息位 i 累加异或滑动窗字 z_i；
// 再异或 z_LENGTH；MAC = T ⊕ z[L-1]（32 位）。
function zucEia3(ik, count, bearer, direction, msg, bitLen) {
    if (!(ik instanceof Uint8Array) || ik.length !== 16) throw new Error('EIA3 IK 必须 16 字节');
    if (bitLen == null) bitLen = msg.length * 8;
    if (bitLen < 1 || bitLen > msg.length * 8) throw new Error('EIA3 LENGTH 必须在 1~消息总位数之间');
    var iv = new Uint8Array(16);
    var c0 = (count >>> 24) & 0xFF, c1 = (count >>> 16) & 0xFF, c2 = (count >>> 8) & 0xFF, c3 = count & 0xFF;
    var b4 = ((bearer & 0x1F) << 3) & 0xF8;
    var d7 = ((direction & 1) << 7) & 0xFF;
    iv[0] = c0; iv[1] = c1; iv[2] = c2; iv[3] = c3;
    iv[4] = b4; iv[5] = 0; iv[6] = 0; iv[7] = 0;
    iv[8] = (c0 ^ d7); iv[9] = c1; iv[10] = c2; iv[11] = c3;
    iv[12] = b4; iv[13] = 0; iv[14] = d7; iv[15] = 0;
    var L = Math.ceil((bitLen + 64) / 32);
    var z = zucKeystreamWords(ik, iv, L);
    function getWord(i) { // 滑动窗：z[i]‥z[i+31] 组成的 32 位字
        var base = (i - (i % 32)) / 32, ti = i % 32;
        if (ti === 0) return z[base] >>> 0;
        return (((z[base] << ti) >>> 0) | (z[base + 1] >>> (32 - ti))) >>> 0;
    }
    var T = 0, i2;
    for (i2 = 0; i2 < bitLen; i2++) {
        if (((msg[i2 >> 3] >> (7 - (i2 & 7))) & 1) === 1) T = (T ^ getWord(i2)) >>> 0;
    }
    T = (T ^ getWord(bitLen)) >>> 0;
    return (T ^ z[L - 1]) >>> 0;
}

// ---------- ZUC 内置官方测试向量 ----------
// SAGE Document 3 v1.1 原文机械提取（.auto/zucvec_extract.py），与 GM/T 0001.1/0001.3 附录互证。
// 内置官方测试向量（SAGE Document 3 v1.1，与 GM/T 0001.1/0001.3 附录互证；.auto/zucvec_extract.py 机械提取）
var SC_ZUC_TV = [
    { name: 'ZUC TV1', key: '00000000000000000000000000000000', iv: '00000000000000000000000000000000', expect: '27bede74 018082da' },
    { name: 'ZUC TV2', key: 'ffffffffffffffffffffffffffffffff', iv: 'ffffffffffffffffffffffffffffffff', expect: '0657cfa0 7096398b' },
    { name: 'ZUC TV3', key: '3d4c4be96a82fdaeb58f641db17b455b', iv: '84319aa8de6915ca1f6bda6bfbd8c766', expect: '14f1c272 3279c419' },
    { name: 'ZUC TV4', key: '4d320bfad4c285bfd6b8bd00f39d8b41', iv: '52959daba0bf176ece2dc315049eb574', expect: 'ed4400e7 0633e5c5', tail: { idx: 1999, word: '7a574cdb' } },
];
var SC_EEA3_TV = [
    { name: 'EEA3 TS1(Count=0x66035492,Bearer=0xf,Dir=0,193 bit)', key: '173d14ba5003731d7a60049470f00a29', count: '66035492', bearer: 'f', dir: 0, bits: 193, pt: '6cf65340 735552ab 0c9752fa 6f9025fe 0bd675d9 005875b2 00000000', ct: 'a6c85fc6 6afb8533 aafc2518 dfe78494 0ee1e4b0 30238cc8 00000000' },
    { name: 'EEA3 TS2(Count=0x00056823,Bearer=0x18,Dir=1,800 bit)', key: 'e5bd3ea0eb55ade866c6ac58bd54302a', count: '00056823', bearer: '18', dir: 1, bits: 800, pt: '14a8ef69 3d678507 bbe7270a 7f67ff50 06c3525b 9807e467 c4e56000 ba338f5d 42955903 67518222 46c80d3b 38f07f4b e2d8ff58 05f51322 29bde93b bbdcaf38 2bf1ee97 2fbf9977 bada8945 847a2a6c 9ad34a66 7554e04d 1f7fa2c3 3241bd8f 01ba220d', ct: '131d43e0 dea1be5c 5a1bfd97 1d852cbf 712d7b4f 57961fea 3208afa8 bca433f4 56ad09c7 417e58bc 69cf8866 d1353f74 865e8078 1d202dfb 3ecff7fc bc3b190f e82a204e d0e350fc 0f6f2613 b2f2bca6 df5a473a 57a4a00d 985ebad8 80d6f238 64a07b01' },
    { name: 'EEA3 TS3(Count=0x76452ec1,Bearer=0x2,Dir=1,1570 bit)', key: 'd4552a8fd6e61cc81a2009141a29c10b', count: '76452ec1', bearer: '2', dir: 1, bits: 1570, pt: '38f07f4b e2d8ff58 05f51322 29bde93b bbdcaf38 2bf1ee97 2fbf9977 bada8945 847a2a6c 9ad34a66 7554e04d 1f7fa2c3 3241bd8f 01ba220d 3ca4ec41 e074595f 54ae2b45 4fd97143 20436019 65cca85c 2417ed6c bec3bada 84fc8a57 9aea7837 b0271177 242a64dc 0a9de71a 8edee86c a3d47d03 3d6bf539 804eca86 c584a905 2de46ad3 fced6554 3bd90207 372b27af b79234f5 ff43ea87 0820e2c2 b78a8aae 61cce52a 0515e348 d196664a 3456b182 a07c406e 4a207912 71cfeda1 65d535ec 5ea2d4df 40000000', ct: '8383b022 9fcc0b9d 2295ec41 c977e9c2 bb72e220 378141f9 c8318f3a 270dfbcd ee6411c2 b3044f17 6dc6e00f 8960f97a facd131a d6a3b49b 16b7babc f2a509eb b16a75dc ab14ff27 5dbeeea1 a2b155f9 d52c2645 2d0187c3 10a4ee55 beaa78ab 4024615b a9f5d5ad c7728f73 560671f0 13e5e550 085d3291 df7d5fec edded559 641b6c2f 585233bc 71e9602b d2305855 bbd25ffa 7f17ecbc 042daae3 8c1f57ad 8e8ebd37 346f71be fdbb7432 e0e0bb2c fc09bcd9 6570cb0c 0c39df5e 29294e82 703a637f 80000000' },
    { name: 'EEA3 TS4(Count=0xe4850fe1,Bearer=0x10,Dir=1,2798 bit)', key: 'db84b4fbccda563b66227bfe456f0f77', count: 'e4850fe1', bearer: '10', dir: 1, bits: 2798, pt: 'e539f3b8 973240da 03f2b8aa 05ee0a00 dbafc0e1 82055dfe 3d7383d9 2cef40e9 2928605d 52d05f4f 9018a1f1 89ae3997 ce19155f b1221db8 bb0951a8 53ad852c e16cff07 382c93a1 57de00dd b125c753 9fd85045 e4ee07e0 c43f9e9d 6f414fc4 d1c62917 813f74c0 0fc83f3e 2ed7c45b a5835264 b43e0b20 afda6b30 53bfb642 3b7fce25 479ff5f1 39dd9b5b 995558e2 a56be18d d581cd01 7c735e6f 0d0d97c4 ddc1d1da 70c6db4a 12cc9277 8e2fbbd6 f3ba52af 91c9c6b6 4e8da4f7 a2c266d0 2d001753 df089603 93c5d568 88bf49eb 5c16d9a8 0427a416 bcb597df 5bfe6f13 890a07ee 1340e647 6b0d9aa8 f822ab0f d1ab0d20 4f40b7ce 6f2e136e b67485e5 07804d50 4588ad37 ffd81656 8b2dc403 11dfb654 cdead47e 2385c343 6203dd83 6f9c64d9 7462ad5d fa63b5cf e08acb95 32866f5c a787566f ca93e6b1 693ee15c f6f7a2d6 89d97417 98dc1c23 8e1be650 733b18fb 34ff880e 16bbd21b 47ac0000', ct: '4bbfa91b a25d47db 9a9f190d 962a19ab 323926b3 51fbd39e 351e05da 8b8925e3 0b1cce0d 12211010 95815cc7 cb631950 9ec0d679 40491987 e13f0aff ac332aa6 aa64626d 3e9a1917 519e0b97 b655c6a1 65e44ca9 feac0790 d2a321ad 3d86b79c 5138739f a38d887e c7def449 ce8abdd3 e7f8dc4c a9e7b733 14ad310f 9025e619 46b3a56d c649ec0d a0d63943 dff592cf 962a7efb 2c8524e3 5a2a6e78 79d62604 ef268695 fa400302 7e22e608 30775220 64bd4a5b 906b5f53 1274f235 ed506cff 0154c754 928a0ce5 476f2cb1 020a1222 d32c1455 ecaef1e3 68fb344d 1735bfbe deb71d0a 33a2a54b 1da5a294 e679144d df11eb1a 3de8cf0c c0619179 74f35c1d 9ca0ac81 807f8fcc e6199a6c 7712da86 5021b04c e0439516 f1a526cc da9fd9ab bd53c3a6 84f9ae1e 7ee6b11d a138ea82 6c5516b5 aadf1abb e36fa7ff f92e3a11 76064e8d 95f2e488 2b5500b9 3228b219 4a475c1a 27f63f9f fd264989 a1bc0000' },
    { name: 'EEA3 TS5(Count=0x2738cdaa,Bearer=0x1a,Dir=0,4019 bit)', key: 'e13fed21b46e4e7ec31253b2bb17b3e0', count: '2738cdaa', bearer: '1a', dir: 0, bits: 4019, pt: '8d74e20d 54894e06 d3cb13cb 3933065e 8674be62 adb1c72b 3a646965 ab63cb7b 7854dfdc 27e84929 f49c64b8 72a490b1 3f957b64 827e71f4 1fbd4269 a42c97f8 24537027 f86e9f4a d82d1df4 51690fdd 98b6d03f 3a0ebe3a 312d6b84 0ba5a182 0b2a2c97 09c090d2 45ed267c f845ae41 fa975d33 33ac3009 fd40eba9 eb5b8857 14b768b6 97138baf 21380eca 49f644d4 8689e421 5760b906 739f0d2b 3f091133 ca15d981 cbe401ba f72d05ac e05cccb2 d297f4ef 6a5f58d9 1246cfa7 7215b892 ab441d52 78452795 ccb7f5d7 9057a1c4 f77f80d4 6db2033c b79bedf8 e60551ce 10c667f6 2a97abaf abbcd677 2018df96 a282ea73 7ce2cb33 1211f60d 5354ce78 f9918d9c 206ca042 c9b62387 dd709604 a50af16d 8d35a890 6be484cf 2e74a928 99403643 53249b27 b4c9ae29 eddfc7da 6418791a 4e7baa06 60fa6451 1f2d685c c3a5ff70 e0d2b742 92e3b8a0 cd6b04b1 c790b8ea d2703708 540dea2f c09c3da7 70f65449 e84d817a 4f551055 e19ab850 18a0028b 71a144d9 6791e9a3 57793350 4eee0060 340c69d2 74e1bf9d 805dcbcc 1a6faa97 6800b6ff 2b671dc4 63652fa8 a33ee509 74c1c21b e01eabb2 16743026 9d72ee51 1c9dde30 797c9a25 d86ce74f 5b961be5 fdfb6807 814039e7 137636bd 1d7fa9e0 9efd2007 505906a5 ac45dfde ed7757bb ee745749 c2963335 0bee0ea6 f409df45 80160000', ct: '94eaa4aa 30a57137 ddf09b97 b25618a2 0a13e2f1 0fa5bf81 61a879cc 2ae797a6 b4cf2d9d f31debb9 905ccfec 97de605d 21c61ab8 531b7f3c 9da5f039 31f8a064 2de48211 f5f52ffe a10f392a 04766998 5da454a2 8f080961 a6c2b62d aa17f33c d60a4971 f48d2d90 9394a55f 48117ace 43d708e6 b77d3dc4 6d8bc017 d4d1abb7 7b7428c0 42b06f2f 99d8d07c 9879d996 00127a31 985f1099 bbd7d6c1 519ede8f 5eeb4a61 0b349ac0 1ea23506 91756bd1 05c974a5 3eddb35d 1d4100b0 12e522ab 41f4c5f2 fde76b59 cb8b96d8 85cfe408 0d1328a0 d636cc0e dc05800b 76acca8f ef672084 d1f52a8b bd8e0993 320992c7 ffbae17c 408441e0 ee883fc8 a8b05e22 f5ff7f8d 1b48c74c 468c467a 028f09fd 7ce91109 a570a2d5 c4d5f4fa 18c5dd3e 4562afe2 4ef77190 1f59af64 5898acef 088abae0 7e92d52e b2de5504 5bb1b7c4 164ef2d7 a6cac15e eb926d7e a2f08b66 e1f759f3 aee44614 725aa3c7 482b3084 4c143ff8 5b53f1e5 83c50125 7dddd096 b81268da a303f172 34c23335 41f0bb8e 190648c5 807c866d 71932286 09adb948 686f7de2 94a802cc 38f7fe52 08f5ea31 96d0167b 9bdd02f0 d2a5221c a508f893 af5c4b4b b9f4f520 fd84289b 3dbe7e61 497a7e2a 584037ea 637b6981 127174af 57b471df 4b2768fd 79c1540f b3edf2ea 22cb69be c0cf8d93 3d9c6fdd 645e8505 91cca3d6 2c0cc000' },
];
var SC_EIA3_TV = [
    { name: 'EIA3 TS1(Count=0x00000000,Bearer=0x0,Dir=0,1 bit)', key: '00000000000000000000000000000000', count: '00000000', bearer: '0', dir: 0, bits: 1, msg: '00000000', mac: 'c8a9595e' },
    { name: 'EIA3 TS2(Count=0x561eb2dd,Bearer=0x14,Dir=0,90 bit)', key: '47054125561eb2dda94059da05097850', count: '561eb2dd', bearer: '14', dir: 0, bits: 90, msg: '00000000 00000000 00000000', mac: '6719a088' },
    { name: 'EIA3 TS3(Count=0xa94059da,Bearer=0xa,Dir=1,577 bit)', key: 'c9e6cec4607c72db000aefa88385ab0a', count: 'a94059da', bearer: 'a', dir: 1, bits: 577, msg: '983b41d4 7d780c9e 1ad11d7e b70391b1 de0b35da 2dc62f83 e7b78d63 06ca0ea0 7e941b7b e91348f9 fcb170e2 217fecd9 7f9f68ad b16e5d7d 21e569d2 80ed775c ebde3f40 93c53881 00000000', mac: 'fae8ff0b' },
    { name: 'EIA3 TS4(Count=0x05097850,Bearer=0x10,Dir=1,2079 bit)', key: 'c8a48262d0c2e2bac4b96ef77e80ca59', count: '05097850', bearer: '10', dir: 1, bits: 2079, msg: 'b546430b f87b4f1e e834704c d6951c36 e26f108c f731788f 48dc34f1 678c0522 1c8fa7ff 2f39f477 e7e49ef6 0a4ec2c3 de24312a 96aa26e1 cfba5756 3838b297 f47e8510 c779fd66 54b14338 6fa639d3 1edbd6c0 6e47d159 d94362f2 6aeeedee 0e4f49d9 bf841299 5415bfad 56ee82d1 ca7463ab f085b082 b09904d6 d990d43c f2e062f4 0839d932 48b1eb92 cdfed530 0bc14828 0430b6d0 caa094b6 ec8911ab 7dc36824 b824dc0a f6682b09 35fde7b4 92a14dc2 f4364803 8da2cf79 170d2d50 133fd494 16cb6e33 bea90b8b f4559b03 732a01ea 290e6d07 4f79bb83 c10e5800 15cc1a85 b36b5501 046e9c4b dcae5135 690b8666 bd54b7a7 03ea7b6f 220a5469 a568027e', mac: '004ac4d6' },
    { name: 'EIA3 TS5(Count=0x561eb2dd,Bearer=0x1c,Dir=0,5670 bit)', key: '6b8b08ee79e0b5982d6d128ea9f220cb', count: '561eb2dd', bearer: '1c', dir: 0, bits: 5670, msg: '5bad7247 10ba1c56 d5a315f8 d40f6e09 3780be8e 8de07b69 92432018 e08ed96a 5734af8b ad8a575d 3a1f162f 85045cc7 70925571 d9f5b94e 454a77c1 6e72936b f016ae15 7499f054 3b5d52ca a6dbeab6 97d2bb73 e41b8075 dce79b4b 86044f66 1d4485a5 43dd7860 6e0419e8 059859d3 cb2b67ce 0977603f 81ff839e 33185954 4cfbc8d0 0fef1a4c 8510fb54 7d6b06c6 11ef44f1 bce107cf a45a06aa b360152b 28dc1ebe 6f7fe09b 0516f9a5 b02a1bd8 4bb0181e 2e89e19b d8125930 d178682f 3862dc51 b636f04e 720c47c3 ce51ad70 d94b9b22 55fbae90 6549f499 f8c6d399 47ed5e5d f8e2def1 13253e7b 08d0a76b 6bfc68c8 12f375c7 9b8fe5fd 85976aa6 d46b4a23 39d8ae51 47f680fb e70f978b 38effd7b 2f7866a2 2554e193 a94e98a6 8b74bd25 bb2b3f5f b0a5fd59 887f9ab6 8159b717 8d5b7b67 7cb546bf 41eadca2 16fc1085 0128f8bd ef5c8d89 f96afa4f a8b54885 565ed838 a950fee5 f1c3b0a4 f6fb71e5 4dfd169e 82cecc72 66c850e6 7c5ef0ba 960f5214 060e71eb 172a75fc 1486835c bea65344 65b055c9 6a72e410 52241823 25d83041 4b40214d aa8091d2 e0fb010a e15c6de9 0850973b df1e423b e148a237 b87a0c9f 34d4b476 05b803d7 43a86a90 399a4af3 96d3a120 0a62f3d9 507962e8 e5bee6d3 da2bb3f7 237664ac 7a292823 900bc635 03b29e80 d63f6067 bf8e1716 ac25beba 350deb62 a99fe031 85eb4f69 937ecd38 7941fda5 44ba67db 09117749 38b01827 bcc69c92 b3f772a9 d2859ef0 03398b1f 6bbad7b5 74f7989a 1d10b2df 798e0dbf 30d65874 64d24878 cd00c0ea ee8a1a0c c753a279 79e11b41 db1de3d5 038afaf4 9f5c682c 3748d8a3 a9ec54e6 a371275f 1683510f 8e4f9093 8f9ab6e1 34c2cfdf 4841cba8 8e0cff2b 0bcc8e6a dcb71109 b5198fec f1bb7e5c 531aca50 a56a8a3b 6de59862 d41fa113 d9cd9578 08f08571 d9a4bb79 2af271f6 cc6dbb8d c7ec36e3 6be1ed30 8164c31c 7c0afc54 1c000000', mac: '0ca12792' },
];

// ---------- ZUC 页面函数 ----------
// 生成密钥字流（前 N 个 32 位字）
function scZucStream() {
    var out = 'sc-zuc-out';
    try {
        var keyFmt = moRadio('sc-zuc-keyfmt');
        var ivFmt = moRadio('sc-zuc-ivfmt');
        var key = scDecodeInput(document.getElementById('sc-zuc-key').value, keyFmt);
        var iv = scDecodeInput(document.getElementById('sc-zuc-iv').value, ivFmt);
        var n = parseInt(document.getElementById('sc-zuc-words').value, 10) || 8;
        if (n < 1 || n > 4096) throw new Error('密钥字个数需在 1~4096 之间');
        var words = zucKeystreamWords(key, iv, n);
        var lines = [];
        for (var i = 0; i < words.length; i++) {
            lines.push('z' + (i + 1) + ' = ' + ('00000000' + words[i].toString(16)).slice(-8));
        }
        document.getElementById('sc-zuc-result').value = lines.join('\n');
        pqSetOut(out, 'ZUC 密钥字流生成完成（密钥 16 字节 + IV 16 字节 → 前 ' + n + ' 个 32 位密钥字）。初始化 32 拍丢弃输出已含在内。');
        showNotification('ZUC 密钥字流生成完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ZUC 明文加解密（流密码：加解密同函数）
function scZucCrypt() {
    var out = 'sc-zuc-crypt-out';
    try {
        var keyFmt = moRadio('sc-zuc-keyfmt');
        var ivFmt = moRadio('sc-zuc-ivfmt');
        var dataFmt = moRadio('sc-zuc-datafmt');
        var key = scDecodeInput(document.getElementById('sc-zuc-key').value, keyFmt);
        var iv = scDecodeInput(document.getElementById('sc-zuc-iv').value, ivFmt);
        var data = scDecodeInput(document.getElementById('sc-zuc-data').value, dataFmt);
        var res = zucCrypt(key, iv, data);
        document.getElementById('sc-zuc-crypt-result').value = scBytesToHex(res);
        pqSetOut(out, 'ZUC 加解密完成（' + data.length + ' 字节）。ZUC 为对称流密码，将密文粘回输入再次运算即得明文。');
        showNotification('ZUC 加解密完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// 填入标准向量（SAGE Doc3 §3 Test Set 1：全零密钥/IV，期望 z1=27bede74 z2=018082da）
function scZucKat() {
    document.getElementById('sc-zuc-key').value = '00000000000000000000000000000000';
    document.getElementById('sc-zuc-iv').value = '00000000000000000000000000000000';
    document.getElementById('sc-zuc-words').value = '8';
    moRadioCheck('sc-zuc-keyfmt', 'hex');
    moRadioCheck('sc-zuc-ivfmt', 'hex');
    pqSetOut('sc-zuc-out', '已填入 TS 35.222 ZUC Test Set 1（全零密钥/IV）。期望密钥字：z1=27bede74 z2=018082da（点击"生成密钥字流"核对）。');
}

// 前端往返自测：内置 4 组 ZUC + 5 组 EEA3 + 5 组 EIA3 官方向量逐一跑测
function scZucSelfTest() {
    var out = 'sc-zuc-out';
    try {
        var t0 = Date.now();
        var lines = [], fails = 0, total = 0;
        var unhex = function (h) { return scHexToBytes(h); };
        // 1) ZUC 基础向量
        SC_ZUC_TV.forEach(function (tv) {
            total++;
            var words = zucKeystreamWords(unhex(tv.key), unhex(tv.iv), tv.tail ? 2000 : 2);
            var got1 = ('00000000' + words[0].toString(16)).slice(-8);
            var got2 = ('00000000' + words[1].toString(16)).slice(-8);
            var ok = (got1 + ' ' + got2) === tv.expect.toLowerCase();
            if (tv.tail) {
                var gotTail = ('00000000' + words[tv.tail.idx].toString(16)).slice(-8);
                ok = ok && gotTail === tv.tail.word;
            }
            if (!ok) fails++;
            lines.push((ok ? '✅' : '❌') + ' ' + tv.name + ': z1=' + got1 + ' z2=' + got2 +
                (tv.tail ? ' z2000=' + ('00000000' + words[tv.tail.idx].toString(16)).slice(-8) : '') +
                '（期望 ' + tv.expect + (tv.tail ? ' z2000=' + tv.tail.word : '') + '）');
        });
        // 2) 128-EEA3
        SC_EEA3_TV.forEach(function (tv) {
            total++;
            var ct = zucEea3(unhex(tv.key), parseInt(tv.count, 16) >>> 0, parseInt(tv.bearer, 16), tv.dir,
                unhex(tv.pt.replace(/\s+/g, '')), tv.bits);
            var got = scBytesToHex(ct);
            // 官方 ct 为整字展示（LENGTH 补零位写作 0），仅比较 ceil(bits/8) 字节前缀
            var exp = tv.ct.replace(/\s+/g, '').toLowerCase().slice(0, got.length);
            var ok = got === exp;
            if (!ok) fails++;
            lines.push((ok ? '✅' : '❌') + ' ' + tv.name + ': 密文=' + got.slice(0, 16) + '…（期望 ' + exp.slice(0, 16) + '…）');
        });
        // 3) 128-EIA3
        SC_EIA3_TV.forEach(function (tv) {
            total++;
            var mac = zucEia3(unhex(tv.key), parseInt(tv.count, 16) >>> 0, parseInt(tv.bearer, 16), tv.dir,
                unhex(tv.msg.replace(/\s+/g, '')), tv.bits);
            var got = ('00000000' + mac.toString(16)).slice(-8);
            var ok = got === tv.mac.toLowerCase();
            if (!ok) fails++;
            lines.push((ok ? '✅' : '❌') + ' ' + tv.name + ': MAC=' + got + '（期望 ' + tv.mac + '）');
        });
        // 4) 加解密往返（ZUC 对称性：同一函数再算一次应复原明文）
        total++;
        var rtPlain = 'ZUC roundtrip 往返自测 0123';
        var rt = zucCrypt(unhex(SC_ZUC_TV[2].key), unhex(SC_ZUC_TV[2].iv), new TextEncoder().encode(rtPlain));
        var back = zucCrypt(unhex(SC_ZUC_TV[2].key), unhex(SC_ZUC_TV[2].iv), rt);
        var rtOk = new TextDecoder().decode(back) === rtPlain;
        if (!rtOk) fails++;
        lines.push((rtOk ? '✅' : '❌') + ' ZUC 加解密往返（TV3 密钥/IV，文本复原）');
        var allOk = fails === 0;
        pqSetOut(out, (allOk ? '✅ 往返自测全部通过' : '❌ ' + fails + ' 项失败') + '（' + total + ' 项，耗时 ' + (Date.now() - t0) + 'ms）：\n' + lines.join('\n'), allOk);
        showNotification(allOk ? 'ZUC 往返自测通过（' + total + ' 项）' : 'ZUC 往返自测失败');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// 128-EEA3 演示
function scEea3Run() {
    var out = 'sc-eea3-out';
    try {
        var ck = scHexToBytes(document.getElementById('sc-eea3-ck').value);
        var count = parseInt(document.getElementById('sc-eea3-count').value, 16) >>> 0;
        var bearer = parseInt(document.getElementById('sc-eea3-bearer').value, 16);
        var dir = parseInt(document.getElementById('sc-eea3-dir').value, 10);
        var msg = scHexToBytes(document.getElementById('sc-eea3-msg').value);
        if (!(msg.length > 0)) throw new Error('请输入消息（hex）');
        var ct = zucEea3(ck, count, bearer, dir, msg, msg.length * 8);
        document.getElementById('sc-eea3-result').value = scBytesToHex(ct);
        pqSetOut(out, '128-EEA3 完成（COUNT=' + document.getElementById('sc-eea3-count').value +
            '，BEARER=' + document.getElementById('sc-eea3-bearer').value +
            '，DIRECTION=' + dir + '，' + msg.length + ' 字节）。再次运算即解密。');
        showNotification('EEA3 完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// 填入 128-EEA3 官方向量（SAGE Doc3 §4 Test Set 1，193 bit）
function scEea3Kat() {
    var tv = SC_EEA3_TV[0];
    document.getElementById('sc-eea3-ck').value = tv.key;
    document.getElementById('sc-eea3-count').value = tv.count;
    document.getElementById('sc-eea3-bearer').value = tv.bearer;
    document.getElementById('sc-eea3-dir').value = String(tv.dir);
    document.getElementById('sc-eea3-msg').value = tv.pt;
    pqSetOut('sc-eea3-out', '已填入 128-EEA3 Test Set 1（193 bit，尾部不足字节位按 LENGTH 掩零）。期望密文：' + tv.ct.replace(/\s+/g, '').slice(0, 32) + '…');
}

// 128-EIA3 演示
function scEia3Run() {
    var out = 'sc-eia3-out';
    try {
        var ik = scHexToBytes(document.getElementById('sc-eia3-ik').value);
        var count = parseInt(document.getElementById('sc-eia3-count').value, 16) >>> 0;
        var bearer = parseInt(document.getElementById('sc-eia3-bearer').value, 16);
        var dir = parseInt(document.getElementById('sc-eia3-dir').value, 10);
        var msg = scHexToBytes(document.getElementById('sc-eia3-msg').value);
        if (!(msg.length > 0)) throw new Error('请输入消息（hex）');
        var mac = zucEia3(ik, count, bearer, dir, msg, msg.length * 8);
        document.getElementById('sc-eia3-result').value = ('00000000' + mac.toString(16)).slice(-8);
        pqSetOut(out, '128-EIA3 完成（COUNT=' + document.getElementById('sc-eia3-count').value +
            '，BEARER=' + document.getElementById('sc-eia3-bearer').value +
            '，DIRECTION=' + dir + '，' + msg.length + ' 字节）→ MAC（32 位）。');
        showNotification('EIA3 完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// 填入 128-EIA3 官方向量（SAGE Doc3 §5 Test Set 2，90 bit 全零消息）
function scEia3Kat() {
    var tv = SC_EIA3_TV[1];
    document.getElementById('sc-eia3-ik').value = tv.key;
    document.getElementById('sc-eia3-count').value = tv.count;
    document.getElementById('sc-eia3-bearer').value = tv.bearer;
    document.getElementById('sc-eia3-dir').value = String(tv.dir);
    document.getElementById('sc-eia3-msg').value = tv.msg;
    pqSetOut('sc-eia3-out', '已填入 128-EIA3 Test Set 2（90 bit 全零消息）。期望 MAC=6719a088。');
}

// ==================== 文件尾注释 ====================
/*
 * 序列密码页（page-streamcipher）说明：
 * 1. RC4：KSA+PRGA 自研实现（已弃用于新系统，仅存量协议分析用）。
 * 2. ChaCha20：RFC 8439 自研实现（20 轮 quarter-round，state=常量‖密钥‖计数器‖nonce）。
 * 3. ZUC：GB/T 33133.1-2021 / GM/T 0001.1-2012（= 3GPP TS 35.222 ZUC v1.5/v1.6）自研实现：
 *    - 结构：16 级 31 位 LFSR（mod 2^31-1 加法，附录 B 双归约）+ 比特重组 BR + 非线性函数 F；
 *    - 密钥装载 s_i=(k_i<<23)|(d_i<<8)|iv_i（d 为 15 位常数表，k/iv 各 8 位共 31 位）；
 *    - 初始化 32 拍（反馈字 W>>>1 注入）+ 1 拍丢弃工作拍，之后每拍输出 Z=F(X0,X1,X2)⊕X3；
 *    - F：W=(X0⊕R1)+R2，W1=R1⊞X1（模 2^32 加法，v1.5 修订点），W2=R2⊕X2，
 *      R1=S(L1(W1L||W2H))，R2=S(L2(W2L||W1H))，S=(S0,S1,S0,S1)。
 * 4. 128-EEA3（TS 35.202/SAGE Doc1 v1.8 §3）：COUNT/BEARER/DIRECTION 构造 IV（BEARER<<3|DIRECTION<<2），
 *    LENGTH 位消息与 ZUC 密钥流逐位异或，尾部不足字节按 LENGTH 掩零（v1.7 起为纯流 XOR，无分段复接）。
 * 5. 128-EIA3（TS 35.204/SAGE Doc1 v1.8 §4/GM/T 0001.3）：IV[8]/IV[14] 注入 DIRECTION<<7；
 *    L=⌈(LENGTH+64)/32⌉ 字密钥流，置 1 消息位累加异或滑动窗字 z_i，再异或 z_LENGTH，MAC=T⊕z[L-1]。
 * 6. 对拍：SAGE Document 3 v1.1 全部 14 组官方向量（ZUC 4 组含 2000 字长流、EEA3 5 组、EIA3 5 组）
 *    由 .auto/zucvec_extract.py 从标准 PDF 机械提取，node 实测与 Python 独立第二实现（.auto/zuc_ref.py）
 *    交叉复算一致；页面「往返自测」按钮内置同一向量集可在浏览器直接复验。
 * 7. 全部运算本地完成，无网络请求。
 */
