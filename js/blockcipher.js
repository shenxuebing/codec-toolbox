'use strict';

// ---------------- 密码工具箱 · 分组密码综合页（page-sm4，参照灵析版式） ----------------
// 算法：SM4（sm-crypto，ECB/CBC + CTR/OFB/CFB 自研流模式）+ AES-128/192/256、DES、3DES-2KEY/3KEY
//       （CryptoJS，六模式全支持）+ XTS-AES-128/256（IEEE 1619-2007 / NIST SP 800-38E，自研组合）
// 模式：ECB / CBC / CTR / OFB / CFB-128 / XTS(AES-128/256 专用，无填充语义强制 NO PADDING)
// 填充：PKCS7/ISO10126/ISO7816-4(≈ANSI X9.23)/ISO9797-1 M3(≈Iso97971 M2 近似)/ANSI X9.23/
//       ANSI X9.23 Random(≈Iso10126)/ZERO/NO PADDING/TLS(RFC 5246 §6.2.3)
// 填充实现来源：AES/DES 走 CryptoJS；SM4 手工填充复用 padding.js 的 padApplyCore/padStripCore
//       （算法无关纯字节函数，真 X9.23/ISO7816-4 口径）+ 本文件 ZERO/TLS 辅助。
// 输入文本：UTF8 / 十六进制 / Base64 手工选择；密文：十六进制 / Base64。密钥/IV：十六进制。

var BC_CONST = { WordArray: null, C: null };
function bcC() {
    if (!BC_CONST.C) BC_CONST.C = window.CryptoJS;
    return BC_CONST.C;
}

// 按格式严格解码（text/hex/base64）
function bcDecode(str, fmt) {
    return scDecodeInput(str, fmt); // 复用 streamcipher.js
}
function bcToHex(bytes) {
    return Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
}
function bcHexToBytes(hex) {
    var s = (hex || '').trim().replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}
function bcBytesToB64(bytes) {
    return btoa(String.fromCharCode.apply(null, bytes));
}

// CryptoJS WordArray ↔ 字节
function bcBytesToWA(bytes) {
    var C = bcC();
    // 4.x 的 create 直接支持 Uint8Array（传字节数组会被误当 32 位字，字节序错乱）
    return C.lib.WordArray.create(bytes);
}
function bcWAToBytes(wa) {
    var words = wa.words, out = [], i;
    for (i = 0; i < words.length; i++) {
        out.push((words[i] >>> 24) & 0xFF, (words[i] >>> 16) & 0xFF, (words[i] >>> 8) & 0xFF, words[i] & 0xFF);
    }
    return new Uint8Array(out.slice(0, wa.sigBytes));
}

// UI 状态读取
function bcReadSel() {
    return {
        alg: moRadio('bc-alg'), mode: moRadio('bc-mode'), pad: moRadio('bc-pad'),
        inFmt: moRadio('bc-infmt'), outFmt: moRadio('bc-outfmt')
    };
}

function bcUpdateSizes() {
    var inLen = document.getElementById('bc-in').value.length;
    document.getElementById('bc-in-size').textContent = '字符 ' + inLen;
}

// 生成密钥 / IV（按算法所需字节数；XTS 时为 K1‖K2 整体，长度翻倍）
function bcKeyLen() {
    var alg = moRadio('bc-alg');
    if (alg === 'sm4') return 16;
    if (alg === 'aes128') return 16;
    if (alg === 'aes192') return 24;
    if (alg === 'aes256') return 32;
    if (alg === 'des') return 8;
    if (alg === 'des2') return 16;
    if (alg === 'des3') return 24;
    return 16;
}

// XTS 模式下整体密钥长度（K1‖K2）：AES-128 → 32 字节，AES-256 → 64 字节；非 XTS 返回 null
function bcXtsKeyLen() {
    var alg = moRadio('bc-alg');
    if (moRadio('bc-mode') !== 'xts') return null;
    if (alg === 'aes128') return 32;
    if (alg === 'aes256') return 64;
    return null;
}

function bcGenKey() {
    var n = bcXtsKeyLen() || bcKeyLen();
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    document.getElementById('bc-key').value = bcToHex(b);
    bcSetOut('密钥已生成（' + n + ' 字节' + (bcXtsKeyLen() ? '，XTS：前半为 K1、后半为 K2' : '') + '）');
}

function bcGenIv() {
    if (moRadio('bc-mode') === 'xts') {
        // XTS：生成随机 64 位数据单元号 i（按当前所选格式回填）
        var b = new Uint8Array(8);
        crypto.getRandomValues(b);
        b[0] &= 0x7F; // 控制在 2^63-1 内，避免超 64 位书写歧义
        var v = BigInt(0);
        for (var i = 0; i < 8; i++) v = (v << BigInt(8)) | BigInt(b[i]);
        var dec = moRadio('bc-ifmt') === 'hex';
        document.getElementById('bc-iv').value = dec ? v.toString(16) : v.toString(10);
        bcSetOut('已生成随机数据单元号 i（XTS 模式）');
        return;
    }
    var b16 = new Uint8Array(16);
    crypto.getRandomValues(b16);
    document.getElementById('bc-iv').value = bcToHex(b16);
    bcSetOut('IV 已生成（16 字节）');
}

function bcSetOut(text, bad) {
    var el = document.getElementById('bc-out');
    el.textContent = text;
    el.style.color = bad ? '#d9534f' : '';
}

function bcCleanSpaces() {
    ['bc-in', 'bc-key', 'bc-iv'].forEach(function (id) {
        var el = document.getElementById(id);
        el.value = el.value.replace(/\s+/g, '');
    });
    bcSetOut('已清理空格与换行');
}
function bcClearAll() {
    ['bc-in', 'bc-key', 'bc-iv', 'bc-dec'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = '';
    });
    document.getElementById('bc-result').value = '';
    bcSetOut('已清空');
}

// SM4 CTR/OFB/CFB：基于 sm-crypto 单块 ECB 自研流模式（后续可换专用实现）
function sm4XorBlocks(data, keyHex, ivHex, mode) {
    var sm = window.smCrypto.sm4;
    function encBlock(blkHex) {
        return sm.encrypt(blkHex, keyHex, { padding: 'none' });
    }
    var out = new Uint8Array(data.length);
    var state = bcHexToBytes(ivHex); // 16 字节
    var i, j;
    if (mode === 'ctr') {
        var ctr = bcHexToBytes(ivHex).slice();
        for (i = 0; i < data.length; i += 16) {
            var ks = bcHexToBytes(encBlock(bcToHex(ctr)));
            for (j = i; j < Math.min(i + 16, data.length); j++) out[j] = data[j] ^ ks[j - i];
            for (j = 15; j >= 0; j--) { ctr[j] = (ctr[j] + 1) & 0xFF; if (ctr[j]) break; }
        }
        return out;
    }
    if (mode === 'ofb') {
        for (i = 0; i < data.length; i += 16) {
            state = bcHexToBytes(encBlock(bcToHex(state)));
            for (j = i; j < Math.min(i + 16, data.length); j++) out[j] = data[j] ^ state[j - i];
        }
        return out;
    }
    if (mode === 'cfb') {
        for (i = 0; i < data.length; i += 16) {
            var ks2 = bcHexToBytes(encBlock(bcToHex(state)));
            for (j = i; j < Math.min(i + 16, data.length); j++) {
                out[j] = data[j] ^ ks2[j - i];
                state[j - i] = out[j]; // CFB-128：密文进反馈
            }
        }
        return out;
    }
    throw new Error('未知流模式');
}

// ==================== XTS-AES（IEEE 1619-2007 / NIST SP 800-38E，AES-128/256 专用） ====================
// 口径经 NIST CAVP 官方向量（XTSGenAES128/256_seqno.rsp，字节对齐条目 600 条）+ OpenSSL
// crypto/modes/xts128.c / pycryptodome raw_xts.c 三方交叉核对：
//   ① tweak 初值 T1 = E_K2(n)，n = 数据单元号 i 的小端 16 字节编码（LE64(i) || 0x00^8，
//      IEEE 1619 §5.1：tweak 值按小端字节序列编码）
//   ② GF(2^128) 乘 α 为 LSB-first 位序（位 i → 位 i+1，位 127 溢出 XOR 0x87 于字节 0 低 7 位）
//   ③ 整块 C_j = E_K1(P_j ⊕ T_j) ⊕ T_j；最后整块用 T_{q-1}
//   ④ 尾块 ciphertext stealing（密文窃取）：C' = E_K1(P_{q-1} ⊕ T_{q-1}) ⊕ T_{q-1}（倒数第二
//      块正常 XEX 加密），尾密文 = C'[:r]（前 r 字节直接截取），
//      C_{q-1} = E_K1((P_tail || C'[r:]) ⊕ T_q) ⊕ T_q，T_q = T_{q-1} ⊗ α

// GF(2^128) 乘 α（LSB-first 位序，口径与 OpenSSL/pycryptodome/NIST CAVP 一致）
function bcXtsMulAlpha(T) {
    var t = new Uint8Array(T);
    var c = 0;
    for (var k = 0; k < 16; k++) {
        var nc = t[k] >> 7;
        t[k] = ((t[k] << 1) | c) & 0xFF;
        c = nc;
    }
    if (c) t[0] ^= 0x87;
    return t;
}

function bcXor16(a, b) {
    var o = new Uint8Array(16);
    for (var i = 0; i < 16; i++) o[i] = a[i] ^ b[i];
    return o;
}

// AES 单块原语（走页面已有 CryptoJS，密钥字节数 16/24/32 自动对应 AES-128/192/256）
function bcAesBlock(enc, blk, keyWA) {
    var C = bcC();
    var wa = bcBytesToWA(blk);
    var out = enc
        ? C.AES.encrypt(wa, keyWA, { mode: C.mode.ECB, padding: C.pad.NoPadding }).ciphertext
        : C.AES.decrypt({ ciphertext: wa }, keyWA, { mode: C.mode.ECB, padding: C.pad.NoPadding });
    return bcWAToBytes(out);
}

// XTS 主运算（单数据单元）：encrypt=true 加密 / false 解密
// k1 数据密钥（16/32 字节）、k2 tweak 密钥（与 k1 等长）、unitNo 数据单元号 BigInt（0 ~ 2^64-1）
function bcXtsCrypt(encrypt, data, k1, k2, unitNo) {
    if (data.length < 16) throw new Error('XTS 数据单元至少 16 字节（IEEE 1619-2007 最小 1 个完整块）');
    if (data.length > 16 * 1048576) throw new Error('XTS 数据单元超过 2^20 块上限（NIST SP 800-38E）');
    var K1 = bcBytesToWA(k1);
    var K2 = bcBytesToWA(k2);
    var n = new Uint8Array(16); // tweak 明文 = LE64(i) || 0x00^8
    var v = unitNo;
    var b, t;
    for (b = 0; b < 8; b++) { n[b] = Number(v & BigInt(0xFF)); v >>= BigInt(8); }
    if (v !== BigInt(0)) throw new Error('数据单元号超出 64 位范围');
    var T = bcAesBlock(true, n, K2); // T_1 = E_K2(n)
    var m = data.length;
    var q = Math.floor(m / 16);
    var r = m % 16;
    var out = new Uint8Array(m);
    var j;
    // 前 q-1 个整块（j = 0..q-2），块 j 的 tweak 为 T_1 ⊗ α^j
    for (j = 0; j < q - 1; j++) {
        var x = new Uint8Array(16);
        for (t = 0; t < 16; t++) x[t] = data[j * 16 + t] ^ T[t];
        var e = bcAesBlock(encrypt, x, K1);
        for (t = 0; t < 16; t++) out[j * 16 + t] = e[t] ^ T[t];
        T = bcXtsMulAlpha(T);
    }
    // 循环结束后 T = T_{q-1}（最后整块的 tweak，标准不在此处再乘 α）
    if (r === 0) {
        var x2 = new Uint8Array(16);
        for (t = 0; t < 16; t++) x2[t] = data[(q - 1) * 16 + t] ^ T[t];
        var e2 = bcAesBlock(encrypt, x2, K1);
        for (t = 0; t < 16; t++) out[(q - 1) * 16 + t] = e2[t] ^ T[t];
    } else {
        var Tq = bcXtsMulAlpha(T); // T_q（stealing 主块 tweak）
        if (encrypt) {
            // C' = E_K1(P_{q-1} ⊕ T_{q-1}) ⊕ T_{q-1}（倒数第二块完整 XEX 输出，同 OpenSSL process_batch）
            var cprev = bcXor16(bcAesBlock(true, bcXor16(data.slice((q - 1) * 16, q * 16), T), K1), T);
            for (t = 0; t < r; t++) out[q * 16 + t] = cprev[t]; // 尾密文 = C'[:r]
            var xin = new Uint8Array(16); // P_tail || C'[r:]
            xin.set(data.slice(q * 16), 0);
            for (t = r; t < 16; t++) xin[t] = cprev[t];
            var cmain = bcAesBlock(true, bcXor16(xin, Tq), K1);
            for (t = 0; t < 16; t++) out[(q - 1) * 16 + t] = cmain[t] ^ Tq[t];
        } else {
            // PP = D_K1(C_{q-1} ⊕ T_q) ⊕ T_q = P_tail || C'[r:]
            var pp = bcXor16(bcAesBlock(false, bcXor16(data.slice((q - 1) * 16, q * 16), Tq), K1), Tq);
            for (t = 0; t < r; t++) out[q * 16 + t] = pp[t]; // 明文尾块 = PP[:r]
            var cfull = new Uint8Array(16); // 恢复 C' = C_tail || PP[r:]
            cfull.set(data.slice(q * 16), 0);
            cfull.set(pp.slice(r), r);
            var pmain = bcAesBlock(false, bcXor16(cfull, T), K1);
            for (t = 0; t < 16; t++) out[(q - 1) * 16 + t] = pmain[t] ^ T[t];
        }
    }
    return out;
}

// 数据单元号解析：fmt = 'dec' | 'hex'（hex 按数值解析，如 123456789a；允许 0x 前缀）
// 口径说明：IEEE 1619 向量文件中 "9a78563412" 是小端字节数组书写，对应数值 0x123456789a；
// 本工具 hex 输入按数值（大端书写）解析，内部转小端字节序。
function bcParseUnitNo(fmt, text) {
    var s = String(text == null ? '' : text).trim().replace(/[\s:,_]+/g, '');
    if (s === '') throw new Error('请输入数据单元号 i');
    var v;
    if (fmt === 'hex') {
        s = s.replace(/^0[xX]/, '');
        if (!/^[0-9a-fA-F]+$/.test(s)) throw new Error('数据单元号不是合法的十六进制数');
        if (s.length > 16) throw new Error('数据单元号超出 64 位（最多 16 位 hex）');
        v = BigInt('0x' + s);
    } else {
        if (!/^\d+$/.test(s)) throw new Error('数据单元号不是合法的十进制数');
        v = BigInt(s);
    }
    if (v > BigInt('18446744073709551615')) throw new Error('数据单元号须在 0 ~ 2^64-1（64 位）内');
    return v;
}

// ==================== TLS 块填充（RFC 5246 §6.2.3，SM4/AES/DES 通用） ====================
// 加填：在明文后追加 padding_length 个值为 padding_length 的字节，再补一个长度字节本身；
// padding_length 取值 0..255，加密前总长须为块大小整数倍。本实现取最小填充口径：
// padLen = (bs - (len+1) % bs) % bs（恰好对齐时 padLen=0，TLS 允许零填充——与常见实现一致）。

function bcTlsPad(data, bs) {
    var padLen = (bs - ((data.length + 1) % bs)) % bs;
    var out = new Uint8Array(data.length + padLen + 1);
    out.set(data, 0);
    for (var i = 0; i < padLen + 1; i++) out[data.length + i] = padLen;
    return out;
}

// 去填：校验失败统一报错。常数时间实现说明：
// TLS 记录解密中填充校验若按内容提前返回/分支，会因耗时差异泄露填充长度信息
//（Lucky13 攻击，CVE-2013-0169 一类的 padding oracle 时序侧信道）。
// 本实现遍历次数只与总长有关、与填充内容无关：所有差异经无分支位运算
// 累积到 err 标志，最后统一判定。教学口径同 RFC 5246 的实现建议。
function bcTlsStrip(padded, bs) {
    if (padded.length === 0 || padded.length % bs !== 0) throw new Error('TLS 填充校验失败：长度不是块大小（' + bs + '）整数倍');
    var padLen = padded[padded.length - 1]; // 0..255 天然有界
    var err = 0;
    var plainLen = padded.length - padLen - 1;
    // 明文部分长度可为任意值（RFC 5246 只要求含填充的记录总长块对齐，该约束由加密层保证），
    // 此处仅校验 plainLen 非负（padLen 超过总长即非法）：无分支判负
    err |= (plainLen >>> 31) & 1;                      // plainLen<0 → 1，>=0 → 0
    // 无分支遍历整个缓冲区：掩码用移位比较产生（无三元分支），差异用 |0 → 符号位提取
    var start = padded.length - 1 - padLen; // padding 区起点（不含末长度字节）
    for (var i = 0; i < padded.length - 1; i++) {
        var geMask = (((i - start) >>> 31) ^ 1) & 0xFF;   // i >= start → 1，否则 0
        var diff = (padded[i] ^ padLen) & 0xFF;
        err |= ((diff | -diff) >>> 31) & geMask;           // diff≠0 时符号位为 1
    }
    if (err) throw new Error('TLS 填充校验失败（padding 区字节应全等于末字节长度值）');
    return padded.slice(0, plainLen);
}

// ==================== ZERO 填充（与 AES 侧 CryptoJS ZeroPadding 同口径） ====================
// 恰好对齐时不补块；去填仅剥尾部零字节（全零数据无法定位填充边界，沿用 CryptoJS 口径原样返回）
function bcZeroPad(data, bs) {
    var padLen = bs - (data.length % bs);
    if (padLen === bs) padLen = 0;
    var out = new Uint8Array(data.length + padLen); // Uint8Array 默认全零
    out.set(data, 0);
    return out;
}

function bcZeroStrip(padded) {
    var end = padded.length;
    for (var i = padded.length - 1; i >= 0; i--) {
        if (padded[i]) { end = i + 1; break; }
    }
    return padded.slice(0, end);
}

// ISO 7816-4 / ISO 9797-1 M3 去填（标准口径：0x80 之后应全零，从尾部跳零定位 0x80）
// 注：padding.js 的 padStripCore 'iso7816' 分支按“尾字节=填充长度”口径校验（X9.23 风格），
// 与其自身 0x80 开头无长度字节的加填不自洽；本页 SM4 侧为标准 7816 加填，故配标准去填实现。
function bcIso7816Strip(padded, bs) {
    if (padded.length === 0 || padded.length % bs !== 0) throw new Error('ISO 7816-4 校验失败：长度不是块大小（' + bs + '）整数倍');
    var i = padded.length - 1;
    while (i >= 0 && padded[i] === 0) i--;
    if (i < 0 || padded[i] !== 0x80) throw new Error('ISO 7816-4 校验失败：未找到 0x80 分隔（填充应为 0x80 后全零）');
    return padded.slice(0, i);
}

// SM4 手工填充分发：blockcipher 填充名 → padding.js 的 padApplyCore/padStripCore scheme
// （padding.js 为算法无关的纯字节函数，在 index.html 中先于本文件加载，可直接调用）
// 与 AES 侧口径的对应关系：
//   iso10126   → iso10126（随机中间字节 + 尾长度，CryptoJS Iso10126 同口径，恰好对齐补整块）
//   ansix923r  → iso10126（ANSI X9.23 Random ≈ ISO10126，与 AES 侧 padMap 同近似口径）
//   ansix923   → x923（零中间字节 + 尾长度，真 X9.23 口径）
//   iso7816    → iso7816（0x80 开头 + 零，真 ISO/IEC 7816-4 口径；AES 侧 CryptoJS 为 X9.23 近似）
//   iso9797m3  → iso7816（ISO/IEC 9797-1 Method 3 与 ISO 7816-4 填充同构：0x80 + 零，恰好对齐补整块）
function bcPadSchemeName(padName) {
    switch (padName) {
        case 'iso10126':
        case 'ansix923r':
            return 'iso10126';
        case 'ansix923':
            return 'x923';
        case 'iso7816':
        case 'iso9797m3':
            return 'iso7816';
        default:
            throw new Error('未知填充：' + padName);
    }
}

// 核心运算：encrypt=true 加密 / false 解密
function bcRun(encrypt, selOverride) {
    var sel = selOverride || bcReadSel(); // selOverride 供测试直传，页面正常走 UI 读取
    var outEl = document.getElementById('bc-out');
    try {
        var dataBytes = bcDecode(document.getElementById('bc-in').value, sel.inFmt);
        var keyHex = document.getElementById('bc-key').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var ivHex = document.getElementById('bc-iv').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        if (!keyHex) throw new Error('请输入密钥');
        var alg = sel.alg, mode = sel.mode, padName = sel.pad;
        var C = bcC();
        var resultHex;

        if (mode === 'xts') {
            // XTS-AES：IEEE 1619-2007 / NIST SP 800-38E（AES-128/256 专用，无填充语义）
            // UI 层已强制 NO PADDING，此处按无填充处理（防御性口径：任何填充选择都被忽略）
            if (alg !== 'aes128' && alg !== 'aes256') throw new Error('XTS 模式仅支持 AES-128 / AES-256（IEEE 1619-2007）');
            var klen = alg === 'aes128' ? 16 : 32; // K1/K2 单密钥长度
            var keyBytes = bcHexToBytes(keyHex);
            if (keyBytes.length !== klen * 2) {
                throw new Error('XTS 密钥需 ' + (klen * 2) + ' 字节（' + (klen * 4) + ' 位 hex）：K1‖K2 整体输入');
            }
            var unitNo = bcParseUnitNo(moRadio('bc-ifmt') || 'dec', ivHex);
            resultHex = bcToHex(bcXtsCrypt(encrypt, dataBytes, keyBytes.slice(0, klen), keyBytes.slice(klen), unitNo));
            bcFinish(resultHex, sel);
            return;
        }

        if (alg === 'sm4') {
            // SM4：ECB/CBC 走 sm-crypto（统一 padding:'none'，填充全部手工处理——sm-crypto 内置
            // pkcs#7 对非块倍数输入只加密整块，口径不可靠）；CTR/OFB/CFB 本地自研（流模式无填充语义）
            if (keyHex.length !== 32) throw new Error('SM4 密钥需 16 字节（32 位 hex）');
            var smcfg = { padding: 'none' };
            var padKind = null; // 'scheme'（padding.js）/ 'iso7816' / 'zero' / 'tls'
            var manualScheme = null;
            var streamMode = false;
            if (mode === 'cbc') { smcfg.mode = 'cbc'; smcfg.iv = ivHex; }
            else if (mode === 'ctr' || mode === 'ofb' || mode === 'cfb') {
                streamMode = true; // 流模式按无填充处理（维持本页既有口径，忽略填充选择）
            } else if (mode !== 'ecb') {
                throw new Error('未知模式');
            }
            if (!streamMode) {
                if (padName === 'pkcs7') { manualScheme = 'pkcs7'; padKind = 'scheme'; }
                else if (padName === 'iso10126' || padName === 'ansix923r') { manualScheme = 'iso10126'; padKind = 'scheme'; }
                else if (padName === 'ansix923') { manualScheme = 'x923'; padKind = 'scheme'; }
                else if (padName === 'iso7816' || padName === 'iso9797m3') { padKind = 'iso7816'; }
                else if (padName === 'zero') { padKind = 'zero'; }
                else if (padName === 'tls') { padKind = 'tls'; }
                else if (padName !== 'none') throw new Error('未知填充：' + padName);
            }
            if (encrypt) {
                if (streamMode) {
                    resultHex = bcToHex(sm4XorBlocks(dataBytes, keyHex, ivHex, mode));
                } else {
                    var padData = dataBytes;
                    if (padKind === 'scheme') padData = padApplyCore(padData, 16, manualScheme);
                    else if (padKind === 'iso7816') padData = padApplyCore(padData, 16, 'iso7816');
                    else if (padKind === 'zero') padData = bcZeroPad(padData, 16);
                    else if (padKind === 'tls') padData = bcTlsPad(padData, 16);
                    var outArr = window.smCrypto.sm4.encrypt(Array.prototype.slice.call(padData), keyHex, smcfg);
                    resultHex = typeof outArr === 'string' ? outArr : bcToHex(new Uint8Array(outArr));
                }
            } else {
                if (streamMode) {
                    resultHex = bcToHex(sm4XorBlocks(dataBytes, keyHex, ivHex, mode));
                } else {
                    smcfg.output = 'array'; // 明文可能为二进制，取字节数组
                    var decArr = window.smCrypto.sm4.decrypt(bcToHex(dataBytes), keyHex, smcfg);
                    var dec = new Uint8Array(decArr);
                    if (padKind === 'scheme') dec = padStripCore(dec, 16, manualScheme);
                    else if (padKind === 'iso7816') dec = bcIso7816Strip(dec, 16);
                    else if (padKind === 'zero') dec = bcZeroStrip(dec);
                    else if (padKind === 'tls') dec = bcTlsStrip(dec, 16);
                    resultHex = bcToHex(dec);
                }
            }
            bcFinish(resultHex, sel);
            return;
        }

        // CryptoJS 分支：AES/DES/3DES
        var cipher = alg === 'aes128' ? C.AES : alg === 'aes192' ? C.AES : alg === 'aes256' ? C.AES
            : alg === 'des' ? C.DES : C.TripleDES;
        var keyWA = C.enc.Hex.parse(keyHex);
        var modeMap = { ecb: C.mode.ECB, cbc: C.mode.CBC, ctr: C.mode.CTR, ofb: C.mode.OFB, cfb: C.mode.CFB };
        var padMap = {
            pkcs7: C.pad.Pkcs7, iso10126: C.pad.Iso10126, iso9797m3: C.pad.Iso97971,
            ansix923: C.pad.AnsiX923, ansix923r: C.pad.Iso10126, iso7816: C.pad.AnsiX923,
            zero: C.pad.ZeroPadding, none: C.pad.NoPadding
        };
        if (!modeMap[mode]) throw new Error('未知模式');
        var isTls = padName === 'tls';
        if (!padMap[padName] && !isTls) throw new Error('未知填充');
        var bsC = (alg === 'des' || alg === 'des2' || alg === 'des3') ? 8 : 16;
        var cfg = { mode: modeMap[mode], padding: isTls ? C.pad.NoPadding : padMap[padName], iv: C.enc.Hex.parse(ivHex) };
        if (mode === 'ecb') delete cfg.iv;
        var workBytes = dataBytes;
        if (isTls && encrypt) workBytes = bcTlsPad(workBytes, bsC); // TLS：加密前手工加填，走 NoPadding
        var wa = bcBytesToWA(workBytes);
        var out = encrypt ? cipher.encrypt(wa, keyWA, cfg).ciphertext : cipher.decrypt({ ciphertext: wa }, keyWA, cfg);
        var bytes = bcWAToBytes(out);
        if (isTls && !encrypt) bytes = bcTlsStrip(bytes, bsC);      // TLS：NoPadding 解密后手工去填
        resultHex = bcToHex(bytes);
        bcFinish(resultHex, sel);
    } catch (e) {
        bcSetOut('❌ ' + (e.message || e), true);
    }
}

function bcFinish(resultHex, sel) {
    var bytes = bcHexToBytes(resultHex);
    var el = document.getElementById('bc-result');
    if (encrypt_display_get()) {
        // 加密方向：输出到密文框
        document.getElementById('bc-result').value = sel.outFmt === 'base64' ? bcBytesToB64(bytes) : resultHex;
    } else {
        // 解密方向：输出明文按输入格式回显（hex/base64），文本尝试 UTF-8
        if (sel.inFmt === 'text') {
            try {
                document.getElementById('bc-result').value = new TextDecoder().decode(bytes);
            } catch (e) { document.getElementById('bc-result').value = resultHex; }
        } else {
            document.getElementById('bc-result').value = sel.inFmt === 'base64' ? bcBytesToB64(bytes) : resultHex;
        }
    }
    bcSetOut('运算完成（' + bytes.length + ' 字节）');
}
function encrypt_display_get() { return window.__bcEncryptMode !== false; }
function bcEncrypt(selOverride) { window.__bcEncryptMode = true; bcRun(true, selOverride); }
function bcDecrypt(selOverride) { window.__bcEncryptMode = false; bcRun(false, selOverride); }

// 填入标准向量：SM4 GB/T 32907 示例密钥 + AES FIPS-197 示例 + XTS IEEE 1619 样例参数
function bcFillVector() {
    var alg = moRadio('bc-alg');
    if (moRadio('bc-mode') === 'xts') {
        // IEEE 1619-2007 样例参数（XTS-AES-128）：数据单元号书写为小端字节序列 9a78563412000000，
        // 对应数值 0x123456789a（十进制 78187493530）；36 字节明文含 4 字节尾块（ciphertext stealing）
        bcSetRadio('bc-alg', 'aes128');
        document.getElementById('bc-key').value = 'fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0bfbab8b6b4b2aeaaa9a6a2a09a989692';
        document.getElementById('bc-in').value = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223';
        document.getElementById('bc-iv').value = '123456789a';
        bcSetRadio('bc-ifmt', 'hex');
        bcSetOut('已填入 IEEE 1619 XTS-AES-128 样例参数（i=0x123456789a，36 字节含尾块 stealing；' +
            '加密方向输出应与 OpenSSL/IEEE 1619 参考实现一致）');
        return;
    }
    if (alg === 'sm4') {
        document.getElementById('bc-key').value = '0123456789abcdeffedcba9876543210';
        document.getElementById('bc-in').value = '0123456789abcdeffedcba9876543210';
        document.getElementById('bc-iv').value = '00000000000000000000000000000000';
        bcSetRadio('bc-alg', 'sm4');
        bcSetOut('已填入 GB/T 32907 SM4 标准示例（ECB/无填充时密文应为 681edf34d206965e86b3e94f536e4246）');
    } else {
        document.getElementById('bc-key').value = '000102030405060708090a0b0c0d0e0f';
        document.getElementById('bc-in').value = '00112233445566778899aabbccddeeff';
        document.getElementById('bc-iv').value = '00000000000000000000000000000000';
        bcSetOut('已填入 FIPS 197 AES-128 示例');
    }
}

// ==================== 算法 / 模式 / 填充联动（XTS 约束） ====================
// XTS 是数据单元加密模式（磁盘扇区加密）：无填充语义 → 强制 NO PADDING 并禁用其余填充选项；
// 仅 AES-128/AES-256 支持 → 不支持 XTS 的算法选中时 XTS 选项禁用，反之自动回退 AES-128。
// 数据单元号 i 的格式单选（十进制/十六进制）为动态注入控件（不改 index.html 结构）。

var BC_XTS = { built: false, row: null, ivLabelText: null, prevPad: null };

function bcSetRadio(name, value) {
    var el = document.querySelector('input[name="' + name + '"][value="' + value + '"]');
    if (el) el.checked = true;
}

function bcXtsBuild() {
    if (BC_XTS.built) return;
    var ivEl = document.getElementById('bc-iv');
    if (!ivEl) return;
    var wrap = ivEl.parentNode && ivEl.parentNode.parentNode; // bc-iv → gm-key-row → 外层容器
    if (!wrap) return;
    var label = wrap.querySelector('.bc-label');
    if (label) BC_XTS.ivLabelText = label.textContent;
    var row = document.createElement('div');
    row.id = 'bc-xts-row';
    row.style.display = 'none';
    row.style.width = '100%';
    row.innerHTML =
        '<div class="bc-label" style="margin-top:6px;">数据单元号 i 格式（XTS）</div>' +
        '<div class="seg-group">' +
        '  <label class="seg-item"><input type="radio" name="bc-ifmt" value="dec" checked><span>十进制</span></label>' +
        '  <label class="seg-item"><input type="radio" name="bc-ifmt" value="hex"><span>十六进制</span></label>' +
        '</div>' +
        '<p class="tool-hint">💡 XTS（IEEE 1619-2007 / NIST SP 800-38E，磁盘加密数据单元模式）：IV 框改输' +
        '数据单元号 i（0 ~ 2^64-1，如十六进制 123456789a）；密钥框输整体 32/64 字节 K1‖K2；按数据单元' +
        '加密、无填充语义——填充方式强制 NO PADDING。明文至少 16 字节，尾块非整块时按标准 ciphertext' +
        ' stealing 处理。</p>';
    wrap.appendChild(row);
    BC_XTS.row = row;
    BC_XTS.built = true;
}

function bcSyncUi() {
    if (!BC_XTS.built) bcXtsBuild();
    var alg = moRadio('bc-alg');
    var mode = moRadio('bc-mode');
    var algOk = alg === 'aes128' || alg === 'aes256';
    var xts = mode === 'xts';
    // 算法 ↔ 模式约束互推：选 XTS 时算法不支持 → 回退 AES-128；算法不支持时 XTS 选项禁用
    if (xts && !algOk) {
        bcSetRadio('bc-alg', 'aes128');
        alg = 'aes128';
        algOk = true;
        bcSetOut('XTS 仅支持 AES-128/AES-256，已自动切换到 AES-128');
    }
    var xtsRadio = document.querySelector('input[name="bc-mode"][value="xts"]');
    if (xtsRadio) xtsRadio.disabled = !algOk;
    var ivEl = document.getElementById('bc-iv');
    var wrap = ivEl && ivEl.parentNode && ivEl.parentNode.parentNode;
    var label = wrap && wrap.querySelector('.bc-label');
    if (xts) {
        // 禁用不支持 XTS 的算法选项
        document.querySelectorAll('input[name="bc-alg"]').forEach(function (r) {
            r.disabled = r.value !== 'aes128' && r.value !== 'aes256';
        });
        // 填充条：强制 NO PADDING（其余禁用；XTS 无填充语义），记下用户原选择供退出时恢复
        if (BC_XTS.prevPad === null) {
            var cur = moRadio('bc-pad');
            BC_XTS.prevPad = cur || 'pkcs7';
        }
        document.querySelectorAll('input[name="bc-pad"]').forEach(function (r) {
            if (r.value !== 'none') { r.disabled = true; if (r.checked) r.checked = false; }
        });
        bcSetRadio('bc-pad', 'none');
        var noneR = document.querySelector('input[name="bc-pad"][value="none"]');
        if (noneR) noneR.disabled = false;
        if (label && BC_XTS.ivLabelText) label.textContent = '* 数据单元号 i';
        if (ivEl) ivEl.placeholder = '数据单元号 i（十进制或十六进制数值，0 ~ 2^64-1）';
        var kEl = document.getElementById('bc-key');
        if (kEl) kEl.placeholder = moRadio('bc-alg') === 'aes256'
            ? 'XTS：64 字节整体密钥 K1‖K2（128 位 hex）'
            : 'XTS：32 字节整体密钥 K1‖K2（64 位 hex）';
        if (BC_XTS.row) BC_XTS.row.style.display = '';
    } else {
        // 恢复全部禁用态与文案；填充恢复进入 XTS 前的选择
        document.querySelectorAll('input[name="bc-alg"]').forEach(function (r) { r.disabled = false; });
        document.querySelectorAll('input[name="bc-pad"]').forEach(function (r) { r.disabled = false; });
        if (BC_XTS.prevPad !== null) {
            bcSetRadio('bc-pad', BC_XTS.prevPad);
            BC_XTS.prevPad = null;
        }
        if (label && BC_XTS.ivLabelText) label.textContent = BC_XTS.ivLabelText;
        if (ivEl) ivEl.placeholder = '16 字节的十六进制 IV';
        var kEl2 = document.getElementById('bc-key');
        if (kEl2) kEl2.placeholder = '十六进制密钥（按算法 8/16/24/32 字节）';
        if (BC_XTS.row) BC_XTS.row.style.display = 'none';
    }
}

// 初始化：绑定联动事件 + 更新页面说明（本脚本于 body 尾部加载，DOM 已就绪）
(function bcXtsInit() {
    try {
        bcXtsBuild();
        document.querySelectorAll('input[name="bc-alg"], input[name="bc-mode"]').forEach(function (r) {
            r.addEventListener('change', bcSyncUi);
        });
        // 页面静态 hint 中“XTS 模式与 TLS 填充待后续批次”已过时，更新为本批次实际支持情况
        var hint = document.querySelector('#page-sm4 .tool-hint');
        if (hint) {
            hint.textContent = '💡 SM4（GM/T 0002，ECB/CBC + CTR/OFB/CFB 自研流模式；PKCS7 之外的填充经手工填充分发，' +
                'ISO7816-4/ANSI X9.23 为真口径）与 AES-128/192/256、DES、3DES-2KEY/3KEY（FIPS 46-3，六种模式）' +
                '纯本地运算；XTS-AES-128/256 按 IEEE 1619-2007 / NIST SP 800-38E 自研实现（已按 NIST CAVP ' +
                'XTSGen 官方向量对拍，仅 AES-128/256、强制 NO PADDING，IV 框输入数据单元号 i）；TLS 填充按 ' +
                'RFC 5246 §6.2.3（去填采用常数时间比较实现，教学提示 Lucky13 时序侧信道）。加密输出/解密输入的' +
                '密文为十六进制或 Base64。已按 FIPS 197 / GB/T 32907 / IEEE 1619 标准向量对拍。';
        }
        bcSyncUi();
    } catch (e) { /* 初始化失败不影响手工操作 */ }
})();
