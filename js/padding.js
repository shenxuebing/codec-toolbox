'use strict';

// ---------------- 密码工具箱 · 数据填充页（page-padding） ----------------
// 四种块填充的加填与去填（块大小 8/16 可选）：
// PKCS#7：N 个值为 N 的字节（常用，AES/SM4 块 16）
// ANSI X9.23：中间补零，最后一字节 = 填充长度
// ISO 10126：中间补随机字节，最后一字节 = 填充长度
// ISO 7816-4：先 0x80 再补零（智能卡报文口径；整块 0x80+0 表示恰好对齐）

function padHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function padBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

function padBlockSize() { return parseInt(moRadio('pad-bs'), 10) || 16; }
function padScheme() { return moRadio('pad-scheme'); }

// 加填：bytes → padded
function padApplyCore(bytes, bs, scheme) {
    var rem = bytes.length % bs;
    var padLen = bs - rem; // PKCS#7 口径：恰好对齐时补一整块（去填有歧义场景的最常见约定）
    var out = new Uint8Array(bytes.length + padLen);
    out.set(bytes, 0);
    for (var i = 0; i < padLen; i++) {
        var idx = bytes.length + i;
        if (scheme === 'pkcs7') out[idx] = padLen;
        else if (scheme === 'x923') out[idx] = (i === padLen - 1) ? padLen : 0;
        else if (scheme === 'iso10126') out[idx] = (i === padLen - 1) ? padLen : crypto.getRandomValues(new Uint8Array(1))[0];
        else out[idx] = (i === 0) ? 0x80 : 0; // iso7816
    }
    return out;
}

// 去填：padded → bytes（PKCS#7/X9.23/ISO10126 按尾字节长度校验；ISO7816-4 无长度字节，从尾部向前扫描定位 0x80）
function padStripCore(padded, bs, scheme) {
    if (padded.length === 0 || padded.length % bs !== 0) throw new Error('长度必须为块大小（' + bs + '）的整数倍');
    if (scheme === 'iso7816') {
        // ISO 7816-4 填充无长度字节（0x80 + 全零）：从尾部向前找首个非零字节，须为 0x80；
        // 此前误把尾字节当长度定位（数据尾恰为 0x00 时尾字节=0 报错；恰为非零值时可能误裁），与 padApplyCore 口径不一致
        var start = -1;
        for (var t = padded.length - 1; t >= padded.length - bs; t--) {
            if (padded[t] !== 0) { start = t; break; }
        }
        if (start < 0 || padded[start] !== 0x80) throw new Error('ISO 7816-4 校验失败：填充区应为 0x80 + 全零');
        return padded.slice(0, start);
    }
    var padLen = padded[padded.length - 1];
    if (padLen < 1 || padLen > bs) throw new Error('尾字节 ' + padLen + ' 不是合法填充长度（1~' + bs + '）');
    if (scheme === 'pkcs7') {
        for (var i = padded.length - padLen; i < padded.length; i++) {
            if (padded[i] !== padLen) throw new Error('PKCS#7 校验失败：填充区存在非 ' + padLen + ' 的字节');
        }
    } else if (scheme === 'x923') {
        for (var j = padded.length - padLen; j < padded.length - 1; j++) {
            if (padded[j] !== 0) throw new Error('X9.23 校验失败：填充区应全零（尾字节除外）');
        }
    } else if (scheme === 'iso10126') {
        // 中间为随机字节无结构约束，仅校验尾字节
    }
    return padded.slice(0, padded.length - padLen);
}

function padRun() {
    var bs = padBlockSize();
    var scheme = padScheme();
    var mode = moRadio('pad-mode');
    var outEl = document.getElementById('pad-result');
    try {
        if (mode === 'add') {
            var bytes = padHexToBytes(document.getElementById('pad-input').value);
            if (bytes.length === 0) throw new Error('请输入数据');
            var padded = padApplyCore(bytes, bs, scheme);
            outEl.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">填充后 Hex：' +
                padBytesToHex(padded) + '</div><div style="color:#6c757d;font-size:12px;">填充 ' +
                (padded.length - bytes.length) + ' 字节，总长 ' + padded.length + '（' + (padded.length / bs) + ' 块）</div>';
        } else {
            var paddedIn = padHexToBytes(document.getElementById('pad-input').value);
            var stripped = padStripCore(paddedIn, bs, scheme);
            outEl.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">去填后 Hex：' +
                padBytesToHex(stripped) + '</div><div style="color:#6c757d;font-size:12px;">移除 ' +
                (paddedIn.length - stripped.length) + ' 字节填充</div>';
        }
        showNotification('完成');
    } catch (e) {
        outEl.innerHTML = '<div style="color:#d9534f;">❌ ' + (e.message || e) + '</div>';
    }
}

// 示例一键回填
function padFillExample() {
    document.getElementById('pad-input').value = '11 22 33 44 55 66 77 88 99';
    document.getElementById('pad-input').value = '112233445566778899';
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.padApplyCore = padApplyCore;
    module.exports.padStripCore = padStripCore;
    module.exports.padHexToBytes = padHexToBytes;
    module.exports.padBytesToHex = padBytesToHex;
}
