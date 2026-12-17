'use strict';

// ---------------- 密码工具箱 · 哈希算法猜测页（page-hashguess） ----------------
// 输入消息与目标摘要，本地枚举常见算法逐一计算比对，命中即报告算法名。
// 覆盖：MD5 / SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 / SM3 / CRC32。
// 摘要与消息均可按 Hex 或文本解释（消息口径与摘要计算口径必须一致）。

// CRC32（IEEE 802.3 多项式 0xEDB88320 反射表）
var HG_CRC_TABLE = null;
function hgCrc32(bytes) {
    if (!HG_CRC_TABLE) {
        HG_CRC_TABLE = new Uint32Array(256);
        for (var n = 0; n < 256; n++) {
            var c = n;
            for (var k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
            HG_CRC_TABLE[n] = c;
        }
    }
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) crc = HG_CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xFFFFFFFF) >>> 0;
}

function hgHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function hgBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

// 消息 → 字节（text=按 UTF-8；hex=按十六进制）
function hgMessageBytes() {
    var enc = moRadio('hg-msg-enc');
    var raw = document.getElementById('hg-msg').value;
    if (enc === 'hex') return hgHexToBytes(raw);
    if (enc === 'base64') {
        var b = String(raw == null ? '' : raw).trim().replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('所选格式为 Base64，但内容不合法（需 4 倍长）');
        var bin = atob(b);
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    return new TextEncoder().encode(String(raw == null ? '' : raw));
}

// 同步哈希集合（CryptoJS + sm-crypto + 自写 CRC32）
function hgSyncHashes(bytes) {
    var list = [];
    var w = window;
    try { list.push({ name: 'MD5', hex: w.CryptoJS.MD5(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* 库未加载 */ }
    try { list.push({ name: 'SHA-1', hex: w.CryptoJS.SHA1(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* */ }
    try { list.push({ name: 'SHA-224', hex: w.CryptoJS.SHA224(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* */ }
    try { list.push({ name: 'SHA-256', hex: w.CryptoJS.SHA256(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* */ }
    try { list.push({ name: 'SHA-384', hex: w.CryptoJS.SHA384(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* */ }
    try { list.push({ name: 'SHA-512', hex: w.CryptoJS.SHA512(w.CryptoJS.lib.WordArray.create(new Uint8Array(bytes))).toString() }); } catch (e) { /* */ }
    try { list.push({ name: 'SM3', hex: w.smCrypto.sm3(Array.prototype.slice.call(bytes)) }); } catch (e) { /* */ }
    list.push({ name: 'CRC32', hex: hgCrc32(bytes).toString(16).padStart(8, '0') });
    return list;
}

// 异步补齐 Web Crypto 系（SHA 家族兜底——CryptoJS 未加载时仍可工作）
function hgAsyncHashes(bytes) {
    var algos = [['SHA-256', 256], ['SHA-384', 384], ['SHA-512', 512], ['SHA-1', 160]];
    return Promise.all(algos.map(function (pair) {
        return crypto.subtle.digest(pair[0], bytes).then(function (d) {
            return { name: pair[0], hex: hgBytesToHex(new Uint8Array(d)) };
        }).catch(function () { return null; });
    }));
}

// 主流程
function hgGuess() {
    var outEl = document.getElementById('hg-out');
    var target = String(document.getElementById('hg-target').value || '').trim().toLowerCase().replace(/[\s:]+/g, '');
    var bytes;
    try { bytes = hgMessageBytes(); } catch (e) { outEl.textContent = '❌ ' + e.message; return; }
    if (!bytes.length) { outEl.textContent = '❌ 请输入消息'; return; }
    if (!target) { outEl.textContent = '❌ 请输入待猜测的摘要'; return; }

    var results = hgSyncHashes(bytes);
    hgAsyncHashes(bytes).then(function (asyncList) {
        asyncList.forEach(function (r) {
            if (r && !results.some(function (x) { return x.name === r.name; })) results.push(r);
        });
        outEl.innerHTML = '';
        var hit = null;
        var table = document.createElement('div');
        results.forEach(function (r) {
            var eq = r.hex.toLowerCase() === target;
            if (eq) hit = r.name;
            var row = document.createElement('div');
            row.style.cssText = 'margin-bottom:4px;font-family:Consolas,monospace;word-break:break-all;' +
                (eq ? 'color:#2f855a;font-weight:bold;' : 'color:#495057;');
            row.textContent = (eq ? '✅ 命中 ' : '') + r.name + '（' + (r.hex.length * 4) + ' 位）：' + r.hex;
            table.appendChild(row);
        });
        var head = document.createElement('div');
        head.style.cssText = 'margin-bottom:10px;font-size:15px;font-weight:bold;color:' +
            (hit ? '#2f855a' : '#b7791f') + ';';
        head.textContent = hit ? '✅ 命中算法：' + hit : '⚠️ 常见算法均未命中（摘要与消息口径不一致，或为非常见算法）';
        outEl.appendChild(head);
        outEl.appendChild(table);
        showNotification(hit ? '命中：' + hit : '未命中');
    });
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.hgCrc32 = hgCrc32;
    module.exports.hgSyncHashes = hgSyncHashes;
}
