'use strict';

// ---------------- 密码工具箱 · 分组密码综合页（page-sm4，参照灵析版式） ----------------
// 算法：SM4（sm-crypto，ECB/CBC）+ AES-128/192/256、DES、3DES-2KEY/3KEY（CryptoJS，六模式全支持）
// 模式：ECB / CBC / CTR / OFB / CFB-128 / XTS(待后续)；填充：PKCS7/ISO10126/ISO7816-4(≈ANSI X9.23)/
//       ISO9797-1 M3(≈Iso97971 M2 近似)/ANSI X9.23/ANSI X9.23 Random(≈Iso10126)/ZERO/NO PADDING/TLS(待后续)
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

// 生成密钥 / IV（按算法所需字节数）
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

function bcGenKey() {
    var n = bcKeyLen();
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    document.getElementById('bc-key').value = bcToHex(b);
    bcSetOut('密钥已生成（' + n + ' 字节）');
}

function bcGenIv() {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    document.getElementById('bc-iv').value = bcToHex(b);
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

        if (alg === 'sm4') {
            // SM4：sm-crypto 支持 ECB/CBC（pkcs#7/none）；CTR/OFB/CFB 本地自研
            var needLen = 16;
            if (keyHex.length !== needLen * 2) throw new Error('SM4 密钥需 16 字节（32 位 hex）');
            var smcfg = { padding: 'pkcs#7' };
            if (mode === 'cbc') { smcfg.mode = 'cbc'; smcfg.iv = ivHex; }
            else if (mode !== 'ecb') {
                // 自研流模式：数据需按所选填充处理后再流加密？标准上流模式无填充——按无填充处理
                if (!encrypt && mode !== 'ctr' && mode !== 'ofb' && mode !== 'cfb') throw new Error('未知模式');
                var res = encrypt ? sm4XorBlocks(dataBytes, keyHex, ivHex, mode)
                    : sm4XorBlocks(dataBytes, keyHex, ivHex, mode);
                resultHex = bcToHex(res);
                bcFinish(resultHex, sel);
                return;
            }
            if (padName !== 'pkcs7' && padName !== 'none' && mode === 'ecb' || padName !== 'pkcs7' && padName !== 'none' && mode === 'cbc') {
                // sm-crypto 只内置 pkcs#7/none，其余填充先手工处理再 none——简化：非 PKCS7/无填充标后续
                if (padName !== 'pkcs7' && padName !== 'none') {
                    bcSetOut('❌ SM4 的 ' + padName + ' 填充待后续批次（当前支持 PKCS7 / NO PADDING）', true);
                    return;
                }
            }
            if (padName === 'none') smcfg.padding = 'none';
            // sm-crypto：encrypt 输入须传字节数组（传 hex 字符串会被当 UTF8 文本）；decrypt 用 output:'array' 拿字节数组
            if (encrypt) {
                var outArr = window.smCrypto.sm4.encrypt(Array.prototype.slice.call(dataBytes), keyHex, smcfg);
                resultHex = typeof outArr === 'string' ? outArr : bcToHex(new Uint8Array(outArr));
            } else {
                smcfg.output = 'array'; // 明文可能为二进制，取字节数组
                var decArr = window.smCrypto.sm4.decrypt(bcToHex(dataBytes), keyHex, smcfg);
                resultHex = typeof decArr === 'string' ? decArr : bcToHex(new Uint8Array(decArr));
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
        if (!modeMap[mode]) throw new Error(mode === 'xts' ? 'XTS 模式待后续批次' : '未知模式');
        if (!padMap[padName]) throw new Error(padName === 'tls' ? 'TLS 填充待后续批次' : '未知填充');
        var cfg = { mode: modeMap[mode], padding: padMap[padName], iv: C.enc.Hex.parse(ivHex) };
        if (mode === 'ecb') delete cfg.iv;
        var wa = bcBytesToWA(dataBytes);
        var out = encrypt ? cipher.encrypt(wa, keyWA, cfg).ciphertext : cipher.decrypt({ ciphertext: wa }, keyWA, cfg);
        var bytes = bcWAToBytes(out);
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

// 填入标准向量：SM4 GB/T 32907 示例密钥 + AES FIPS-197 示例
function bcFillVector() {
    var alg = moRadio('bc-alg');
    if (alg === 'sm4') {
        document.getElementById('bc-key').value = '0123456789abcdeffedcba9876543210';
        document.getElementById('bc-in').value = '0123456789abcdeffedcba9876543210';
        document.getElementById('bc-iv').value = '00000000000000000000000000000000';
        document.querySelectorAll('input[name="bc-alg"]').forEach(function (r) { r.checked = r.value === 'sm4'; });
        bcSetOut('已填入 GB/T 32907 SM4 标准示例（ECB/无填充时密文应为 681edf34d206965e86b3e94f536e4246）');
    } else {
        document.getElementById('bc-key').value = '000102030405060708090a0b0c0d0e0f';
        document.getElementById('bc-in').value = '00112233445566778899aabbccddeeff';
        document.getElementById('bc-iv').value = '00000000000000000000000000000000';
        bcSetOut('已填入 FIPS 197 AES-128 示例');
    }
}
