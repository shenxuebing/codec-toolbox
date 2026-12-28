'use strict';

// ---------------- 密码工具箱 · HAR 文件本地解析页（page-har） ----------------
// 解析浏览器导出的 HAR（HTTP Archive，HAR 1.2 规范）JSON：
//   log.pages（页面）+ log.entries（请求条目）
// 每条 entry 提取：startedDateTime / time / request（method、url、httpVersion、
// headers、queryString、cookies、postData）/ response（status、statusText、
// httpVersion、headers、content）/ serverIPAddress / timings。
// 安全增强：headers 中筛选安全相关字段（Authorization / Cookie / Set-Cookie /
// Strict-Transport-Security / Content-Security-Policy / X-Frame-Options 等）单独归类，
// 便于排查凭据暴露与安全响应头缺失。
// 纯本地解析：FileReader 读文本 + JSON.parse，不上传任何数据。
// 解析核心为纯函数（Node 可对拍），DOM 渲染全部经 harEsc 转义防注入。

// 20MB 以上提示性能风险（仍允许解析）
var HAR_SIZE_LIMIT = 20 * 1024 * 1024;

// 单条明细里 body 预览的截断长度：JSON 美化 20000 字符，普通文本 4000 字符
var HAR_JSON_PREVIEW_LEN = 20000;
var HAR_TEXT_PREVIEW_LEN = 4000;
// 二进制 body 的十六进制预览字节数
var HAR_HEX_PREVIEW_BYTES = 256;

// 页面全局状态：解析结果缓存（排序、明细共用）
var harState = { entries: [], pageCount: 0, sortKey: '', sortDir: 1, fileName: '' };

// 安全相关响应/请求头分类表（键为小写头名）。分类顺序即展示顺序。
var HAR_SEC_CATEGORIES = ['认证凭据', '会话凭据', '传输安全', '内容安全策略', '来源信息'];
var HAR_SEC_HEADERS = {
    'authorization': '认证凭据',
    'proxy-authorization': '认证凭据',
    'www-authenticate': '认证凭据',
    'cookie': '会话凭据',
    'set-cookie': '会话凭据',
    'strict-transport-security': '传输安全',
    'public-key-pins': '传输安全',
    'public-key-pins-report-only': '传输安全',
    'content-security-policy': '内容安全策略',
    'content-security-policy-report-only': '内容安全策略',
    'x-frame-options': '内容安全策略',
    'x-content-type-options': '内容安全策略',
    'x-xss-protection': '内容安全策略',
    'referrer-policy': '内容安全策略',
    'permissions-policy': '内容安全策略',
    'feature-policy': '内容安全策略',
    'cross-origin-opener-policy': '内容安全策略',
    'cross-origin-embedder-policy': '内容安全策略',
    'cross-origin-resource-policy': '内容安全策略',
    'origin': '来源信息',
    'referer': '来源信息',
    'sec-fetch-site': '来源信息',
    'sec-fetch-mode': '来源信息',
    'sec-fetch-dest': '来源信息',
    'sec-fetch-user': '来源信息'
};

// ---------------- 纯函数区（Node 可对拍，不碰 DOM） ----------------

// HTML 转义：HAR 内容是外部输入，进 innerHTML 前必须转义
function harEsc(s) {
    return String(s === null || s === undefined ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

// 字节数格式化：-1/undefined 视为"未知"（HAR 中 size 常以 -1 表示未记录）
function harFormatBytes(n) {
    if (typeof n !== 'number' || !isFinite(n) || n < 0) return '未知';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(2) + ' MB';
}

// 耗时格式化：毫秒 <1000 显示 ms，否则显示秒
function harFormatMs(t) {
    if (typeof t !== 'number' || !isFinite(t) || t < 0) return '—';
    if (t < 1000) return Math.round(t) + ' ms';
    return (t / 1000).toFixed(2) + ' s';
}

// 校验并解析 HAR 文本：非法 JSON / 缺 log.entries 均抛出带明确原因的错误
function harParseText(text) {
    var obj;
    try {
        obj = JSON.parse(text);
    } catch (e) {
        throw new Error('非法 JSON：' + (e.message || e));
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('不是有效的 HAR 结构：顶层应为 JSON 对象');
    }
    if (!obj.log || typeof obj.log !== 'object') {
        throw new Error('不是有效的 HAR 结构：缺少 log 对象（HAR 1.2 要求 log.version/log.creator/log.entries）');
    }
    if (!Array.isArray(obj.log.entries)) {
        throw new Error('不是有效的 HAR 结构：缺少 log.entries 数组（无请求条目）');
    }
    return obj;
}

// 从 headers 数组筛选安全相关头，按分类归类（分类顺序按 HAR_SEC_CATEGORIES）
function harSecHeadersOf(headers) {
    var list = Array.isArray(headers) ? headers : [];
    var byCategory = {};
    for (var i = 0; i < list.length; i++) {
        var h = list[i] || {};
        var name = String(h.name || '').trim();
        var cat = HAR_SEC_HEADERS[name.toLowerCase()];
        if (!cat) continue;
        if (!byCategory[cat]) byCategory[cat] = [];
        byCategory[cat].push({ name: name, value: String(h.value === undefined || h.value === null ? '' : h.value) });
    }
    var out = [];
    for (var c = 0; c < HAR_SEC_CATEGORIES.length; c++) {
        var k = HAR_SEC_CATEGORIES[c];
        if (byCategory[k] && byCategory[k].length) out.push({ category: k, items: byCategory[k] });
    }
    return out;
}

// 单条 entry 归一化：统一字段命名并做缺省兜底，渲染与统计共用
function harNormalizeEntry(entry, idx) {
    var req = entry.request || {};
    var res = entry.response || {};
    var resHeaders = Array.isArray(res.headers) ? res.headers : [];
    var reqHeaders = Array.isArray(req.headers) ? req.headers : [];
    var content = res.content || {};
    var bodySize = typeof req.bodySize === 'number' && req.bodySize >= 0 ? req.bodySize
        : (req.postData && typeof req.postData.text === 'string' ? req.postData.text.length : 0);
    var headersSize = typeof req.headersSize === 'number' && req.headersSize >= 0 ? req.headersSize : 0;
    var postDataMime = req.postData && req.postData.mimeType ? String(req.postData.mimeType) : '';
    var timings = entry.timings || entry._timings || null;
    return {
        idx: idx,
        startedDateTime: entry.startedDateTime ? String(entry.startedDateTime) : '—',
        time: typeof entry.time === 'number' ? entry.time : -1,
        method: req.method ? String(req.method) : '—',
        url: req.url ? String(req.url) : '—',
        reqVersion: req.httpVersion ? String(req.httpVersion) : '—',
        respVersion: res.httpVersion ? String(res.httpVersion) : '—',
        status: typeof res.status === 'number' ? res.status : 0,
        statusText: res.statusText ? String(res.statusText) : '',
        reqHeaders: reqHeaders,
        reqHeaderCount: reqHeaders.length,
        queryStringCount: Array.isArray(req.queryString) ? req.queryString.length : 0,
        cookieCount: (Array.isArray(req.cookies) ? req.cookies.length : 0) +
            (Array.isArray(res.cookies) ? res.cookies.length : 0),
        postDataMime: postDataMime,
        reqBodySize: bodySize,
        reqTotalSize: headersSize + bodySize,
        resHeaders: resHeaders,
        content: {
            mimeType: content.mimeType ? String(content.mimeType) : '',
            size: typeof content.size === 'number' ? content.size : -1,
            text: typeof content.text === 'string' ? content.text : '',
            encoding: content.encoding ? String(content.encoding) : ''
        },
        serverIPAddress: entry.serverIPAddress ? String(entry.serverIPAddress) : '',
        timings: timings,
        resourceType: entry._resourceType ? String(entry._resourceType) : ''
    };
}

// 概览统计：页面数 / 条目数 / 总时长 / 总请求大小 / 状态码分布
function harBuildStats(har, entries) {
    var totalTime = 0;
    var totalReqSize = 0;
    var statusDist = {};
    for (var i = 0; i < entries.length; i++) {
        var e = entries[i];
        if (e.time >= 0) totalTime += e.time;
        totalReqSize += e.reqTotalSize;
        var code = e.status > 0 ? String(e.status) : '无状态';
        statusDist[code] = (statusDist[code] || 0) + 1;
    }
    return {
        pageCount: Array.isArray(har.log.pages) ? har.log.pages.length : 0,
        entryCount: entries.length,
        totalTime: totalTime,
        totalReqSize: totalReqSize,
        statusDist: statusDist
    };
}

// 排序：status 数值升/降序、time 数值升/降序；同值保持文件原始顺序（idx 兜底）
function harSortEntries(entries, key, dir) {
    var copy = entries.slice();
    copy.sort(function (a, b) {
        var va = key === 'status' ? a.status : a.time;
        var vb = key === 'status' ? b.status : b.time;
        if (va !== vb) return (va - vb) * dir;
        return a.idx - b.idx;
    });
    return copy;
}

// UTF-8 编码：字符串 → 字节数组（hex 转储与二进制判定共用；不依赖浏览器 API）
function harStrToUtf8Bytes(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i);
        if (c < 0x80) {
            out.push(c);
        } else if (c < 0x800) {
            out.push(0xC0 | (c >> 6), 0x80 | (c & 63));
        } else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
            var c2 = s.charCodeAt(i + 1);
            if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
                // 代理对：合并为一个码点再按 4 字节 UTF-8 编码
                var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
                i++;
            } else {
                out.push(0xEF, 0xBF, 0xBD); // 孤立高位代理 → U+FFFD
            }
        } else {
            out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        }
    }
    return out;
}

// 纯 JS Base64 解码（不依赖 atob，浏览器与 Node 行为一致）
var HAR_B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function harBase64ToBytes(s) {
    var clean = String(s).replace(/[^A-Za-z0-9+/=]/g, '');
    var out = [];
    var buf = 0;
    var bits = 0;
    for (var i = 0; i < clean.length; i++) {
        var ch = clean.charAt(i);
        if (ch === '=') break;
        var v = HAR_B64_ALPHABET.indexOf(ch);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push((buf >> bits) & 0xFF);
        }
    }
    return out;
}

// 字节数组 → UTF-8 解码文本（非法序列以 U+FFFD 兜底）
function harBytesToUtf8(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
        var b = bytes[i];
        var cp;
        if (b < 0x80) {
            cp = b;
        } else if ((b & 0xE0) === 0xC0 && i + 1 < bytes.length && (bytes[i + 1] & 0xC0) === 0x80) {
            cp = ((b & 0x1F) << 6) | (bytes[i + 1] & 0x3F);
            i += 1;
        } else if ((b & 0xF0) === 0xE0 && i + 2 < bytes.length &&
            (bytes[i + 1] & 0xC0) === 0x80 && (bytes[i + 2] & 0xC0) === 0x80) {
            cp = ((b & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F);
            i += 2;
        } else if ((b & 0xF8) === 0xF0 && i + 3 < bytes.length &&
            (bytes[i + 1] & 0xC0) === 0x80 && (bytes[i + 2] & 0xC0) === 0x80 && (bytes[i + 3] & 0xC0) === 0x80) {
            cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3F) << 12) | ((bytes[i + 2] & 0x3F) << 6) | (bytes[i + 3] & 0x3F);
            i += 3;
        } else {
            cp = 0xFFFD;
        }
        if (cp > 0xFFFF) {
            cp -= 0x10000;
            out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
        } else {
            out += String.fromCharCode(cp);
        }
    }
    return out;
}

// 二进制嗅探：前 1024 字符中出现除 \t \n \r 外的控制字符即判定二进制
function harLooksBinary(text) {
    var n = Math.min(text.length, 1024);
    for (var i = 0; i < n; i++) {
        var c = text.charCodeAt(i);
        if (c < 32 && c !== 9 && c !== 10 && c !== 13) return true;
        if (c === 0xFFFD) return true; // 已出现的替换符说明解码损坏
    }
    return false;
}

// body 判定与预览准备：按 content.mimeType + encoding 分为 json / text / binary / empty
// 返回 { kind, mime, size, text, pretty, bytes, note }（bytes 仅 binary 时给出）
function harClassifyBody(content) {
    var mime = content && content.mimeType ? String(content.mimeType).toLowerCase() : '';
    var encoding = content && content.encoding ? String(content.encoding).toLowerCase() : '';
    var raw = content && typeof content.text === 'string' ? content.text : '';
    if (!raw) return { kind: 'empty', mime: mime, size: content ? content.size : -1, text: '' };

    var text;
    if (encoding.indexOf('base64') >= 0) {
        // base64 编码的 body：解码后嗅探，打印字符占比高仍按文本处理
        var bytes = harBase64ToBytes(raw);
        text = harBytesToUtf8(bytes);
        if (harLooksBinary(text)) {
            return { kind: 'binary', mime: mime, size: content.size, bytes: bytes, text: '' };
        }
    } else {
        text = raw;
        if (harLooksBinary(text)) {
            return { kind: 'binary', mime: mime, size: content.size, bytes: harStrToUtf8Bytes(text), text: '' };
        }
    }

    if (mime.indexOf('json') >= 0) {
        try {
            var pretty = JSON.stringify(JSON.parse(text), null, 2);
            return { kind: 'json', mime: mime, size: content.size, text: text, pretty: pretty };
        } catch (e) {
            return { kind: 'text', mime: mime, size: content.size, text: text, note: '声明为 JSON 但解析失败（' + (e.message || e) + '），按文本展示' };
        }
    }
    return { kind: 'text', mime: mime, size: content.size, text: text };
}

// 经典 hexdump：偏移 + 十六进制 + ASCII，供二进制 body 预览与下载
function harHexDump(bytes, maxBytes) {
    var n = Math.min(bytes.length, maxBytes === undefined ? bytes.length : maxBytes);
    var lines = [];
    for (var off = 0; off < n; off += 16) {
        var hexCells = [];
        var chars = '';
        var end = Math.min(off + 16, n);
        for (var i = off; i < end; i++) {
            var b = bytes[i];
            hexCells.push((b < 16 ? '0' : '') + b.toString(16));
            chars += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
        }
        while (hexCells.length < 16) hexCells.push('  ');
        var hexLine = '';
        for (var g = 0; g < 16; g += 8) {
            if (g > 0) hexLine += '  ';
            hexLine += hexCells.slice(g, g + 8).join(' ');
        }
        var offHex = off.toString(16);
        while (offHex.length < 8) offHex = '0' + offHex;
        lines.push(offHex + '  ' + hexLine + '  |' + chars + '|');
    }
    return lines.join('\n');
}

// ---------------- UI 交互区 ----------------

// 读文件：FileReader 读文本（Promise 封装，与全站异步习惯一致）
function harReadFileText(file) {
    return new Promise(function (resolve, reject) {
        var reader = new FileReader();
        reader.onload = function () { resolve(String(reader.result)); };
        reader.onerror = function () { reject(new Error('读取文件失败（' + (file.name || '未知文件') + '）')); };
        reader.readAsText(file);
    });
}

// 主入口：优先解析已选文件，否则解析粘贴文本
function harRun() {
    var statsEl = document.getElementById('har-stats');
    var warnEl = document.getElementById('har-warn');
    var fileInput = document.getElementById('har-file');
    var file = fileInput.files && fileInput.files[0];
    var pasted = document.getElementById('har-text').value;

    if (!file && !pasted.trim()) {
        statsEl.innerHTML = harEsc('请先选择 HAR 文件或在文本框粘贴 HAR JSON');
        return;
    }

    var readPromise = file ? harReadFileText(file) : Promise.resolve(pasted);
    var sizeBytes = file ? file.size : harStrToUtf8Bytes(pasted).length;

    readPromise.then(function (text) {
        // 大文件性能提示：>20MB 仍继续解析
        if (sizeBytes > HAR_SIZE_LIMIT) {
            warnEl.style.display = '';
            warnEl.innerHTML = '⚠️ 输入约 ' + harEsc(harFormatBytes(sizeBytes)) +
                '（超过 20MB），解析与渲染可能明显变慢甚至卡顿，请耐心等待。';
        } else {
            warnEl.style.display = 'none';
        }

        var har = harParseText(text);
        var entries = har.log.entries.map(harNormalizeEntry);
        var stats = harBuildStats(har, entries);

        harState.entries = entries;
        harState.pageCount = stats.pageCount;
        harState.sortKey = '';
        harState.sortDir = 1;
        harState.fileName = file ? file.name : '（粘贴文本）';

        harRenderStats(stats);
        harRenderTable();
        document.getElementById('har-detail').textContent = '尚未选择条目：点击上方表格任意一行查看明细';
        showNotification('HAR 解析完成：' + stats.entryCount + ' 条请求');
    }).catch(function (e) {
        warnEl.style.display = 'none';
        statsEl.innerHTML = '<span style="color:#c92a2a;">❌ ' + harEsc(e.message || e) + '</span>';
        harState.entries = [];
        document.getElementById('har-table-wrap').innerHTML = '';
        document.getElementById('har-detail').textContent = '解析失败，无明细';
    });
}

// 概览统计条渲染
function harRenderStats(stats) {
    var parts = [];
    var codes = Object.keys(stats.statusDist);
    for (var i = 0; i < codes.length; i++) {
        parts.push(harEsc(codes[i]) + '×' + stats.statusDist[codes[i]]);
    }
    var chip = function (label, value) {
        return '<span style="border:1px solid #ccd;border-radius:4px;padding:4px 10px;font-size:13px;background:#f8f9fa;">' +
            label + '：<b>' + value + '</b></span>';
    };
    var html = '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">' +
        chip('📄 页面数', String(stats.pageCount)) +
        chip('🔗 条目数', String(stats.entryCount)) +
        chip('⏱ 总时长', harEsc(harFormatMs(stats.totalTime))) +
        chip('📦 总请求大小', harEsc(harFormatBytes(stats.totalReqSize))) +
        '<span style="border:1px solid #ccd;border-radius:4px;padding:4px 10px;font-size:13px;background:#f8f9fa;">' +
        '📊 状态码分布：<b>' + (parts.join(' · ') || '—') + '</b></span>' +
        '</div>' +
        '<div style="color:#868e96;font-size:12px;margin-top:4px;">来源：' + harEsc(harState.fileName) + '</div>';
    document.getElementById('har-stats').innerHTML = html;
}

// 表头排序入口：同列再点反转方向；耗时默认降序（最慢在前）
function harSortBy(key) {
    if (harState.sortKey === key) {
        harState.sortDir = -harState.sortDir;
    } else {
        harState.sortKey = key;
        harState.sortDir = key === 'status' ? 1 : -1;
    }
    harRenderTable();
}

// 条目表格渲染（状态 / 耗时表头可点击排序）
function harRenderTable() {
    var wrap = document.getElementById('har-table-wrap');
    if (!harState.entries.length) {
        wrap.innerHTML = '<div style="color:#868e96;font-size:13px;padding:6px;">（无条目）</div>';
        return;
    }
    var rows = harState.sortKey
        ? harSortEntries(harState.entries, harState.sortKey, harState.sortDir)
        : harState.entries;

    var arrow = function (key) {
        if (harState.sortKey !== key) return '';
        return harState.sortDir > 0 ? ' ▲' : ' ▼';
    };

    var html = '<table style="border-collapse:collapse;width:100%;font-size:12px;">' +
        '<thead><tr>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:44px;">序号</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:150px;">开始时间</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:70px;">方法</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;">URL</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:70px;cursor:pointer;" onclick="harSortBy(\'status\')" title="点击按状态码排序">状态' + arrow('status') + '</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:130px;">类型</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:90px;cursor:pointer;" onclick="harSortBy(\'time\')" title="点击按耗时排序">耗时' + arrow('time') + '</th>' +
        '<th style="border:1px solid #ccd;padding:5px 6px;background:#eef1f4;width:60px;" title="安全相关头数量">🔒头</th>' +
        '</tr></thead><tbody>';

    for (var r = 0; r < rows.length; r++) {
        var e = rows[r];
        var secCount = harSecHeaderCount(e);
        var urlShort = e.url.length > 90 ? e.url.slice(0, 90) + '…' : e.url;
        var typeText = e.content.mimeType || e.resourceType || '—';
        var statusColor = e.status >= 500 ? '#c92a2a' : (e.status >= 400 ? '#e8590c' : (e.status >= 300 ? '#1864ab' : '#2b8a3e'));
        html += '<tr style="cursor:pointer;" onclick="harShowDetail(' + e.idx + ')">' +
            '<td style="border:1px solid #ccd;padding:4px 6px;text-align:center;">' + (e.idx + 1) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;">' + harEsc(e.startedDateTime) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;font-weight:bold;">' + harEsc(e.method) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;" title="' + harEsc(e.url) + '">' + harEsc(urlShort) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;text-align:center;color:' + statusColor + ';font-weight:bold;">' +
            (e.status > 0 ? e.status : '—') + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;" title="' + harEsc(typeText) + '">' + harEsc(typeText.length > 22 ? typeText.slice(0, 22) + '…' : typeText) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;text-align:right;">' + harEsc(harFormatMs(e.time)) + '</td>' +
            '<td style="border:1px solid #ccd;padding:4px 6px;text-align:center;">' + (secCount > 0 ? '🔒' + secCount : '—') + '</td>' +
            '</tr>';
    }
    html += '</tbody></table>';
    wrap.innerHTML = html;
}

// 单条 entry 的安全头总数（请求 + 响应），表格徽标用
function harSecHeaderCount(e) {
    var reqSec = harSecHeadersOf(e.reqHeaders);
    var resSec = harSecHeadersOf(e.resHeaders);
    var n = 0;
    for (var i = 0; i < reqSec.length; i++) n += reqSec[i].items.length;
    for (var j = 0; j < resSec.length; j++) n += resSec[j].items.length;
    return n;
}

// 单条明细渲染：基本信息 / 请求 / 响应 / 安全头归类 / body 预览 / 耗时分解
function harShowDetail(idx) {
    var e = harState.entries[idx];
    if (!e) return;
    var el = document.getElementById('har-detail');

    var sectionTitle = function (t) {
        return '<div style="font-weight:bold;margin:10px 0 4px;color:#1c3d5a;">' + t + '</div>';
    };
    var kvTable = function (rows) {
        var html = '<table style="border-collapse:collapse;width:100%;font-size:12px;">';
        for (var i = 0; i < rows.length; i++) {
            html += '<tr><th style="border:1px solid #ccd;padding:4px 8px;background:#f4f6f8;width:170px;text-align:left;white-space:nowrap;">' + rows[i][0] +
                '</th><td style="border:1px solid #ccd;padding:4px 8px;word-break:break-all;">' + rows[i][1] + '</td></tr>';
        }
        return html + '</table>';
    };
    var headersTable = function (headers) {
        var list = Array.isArray(headers) ? headers : [];
        if (!list.length) return '<div style="color:#868e96;font-size:12px;">（无）</div>';
        var html = '<table style="border-collapse:collapse;width:100%;font-size:12px;">' +
            '<thead><tr><th style="border:1px solid #ccd;padding:4px 8px;background:#eef1f4;width:260px;">头名</th>' +
            '<th style="border:1px solid #ccd;padding:4px 8px;background:#eef1f4;">值</th></tr></thead><tbody>';
        for (var i = 0; i < list.length; i++) {
            var h = list[i] || {};
            html += '<tr><td style="border:1px solid #ccd;padding:4px 8px;word-break:break-all;">' + harEsc(h.name || '') +
                '</td><td style="border:1px solid #ccd;padding:4px 8px;word-break:break-all;">' + harEsc(h.value === undefined || h.value === null ? '' : h.value) + '</td></tr>';
        }
        return html + '</tbody></table>';
    };
    var secTable = function (secGroups) {
        if (!secGroups.length) return '<div style="color:#868e96;font-size:12px;">（该方向未出现安全相关头）</div>';
        var html = '<table style="border-collapse:collapse;width:100%;font-size:12px;">' +
            '<thead><tr><th style="border:1px solid #ccd;padding:4px 8px;background:#eef1f4;width:120px;">分类</th>' +
            '<th style="border:1px solid #ccd;padding:4px 8px;background:#eef1f4;width:260px;">头名</th>' +
            '<th style="border:1px solid #ccd;padding:4px 8px;background:#eef1f4;">值</th></tr></thead><tbody>';
        for (var g = 0; g < secGroups.length; g++) {
            var items = secGroups[g].items;
            for (var i = 0; i < items.length; i++) {
                html += '<tr><td style="border:1px solid #ccd;padding:4px 8px;">🔒 ' + harEsc(secGroups[g].category) +
                    '</td><td style="border:1px solid #ccd;padding:4px 8px;word-break:break-all;">' + harEsc(items[i].name) +
                    '</td><td style="border:1px solid #ccd;padding:4px 8px;word-break:break-all;">' + harEsc(items[i].value) + '</td></tr>';
            }
        }
        return html + '</tbody></table>';
    };
    var timingChips = function (timings) {
        if (!timings || typeof timings !== 'object') return '<div style="color:#868e96;font-size:12px;">（未记录）</div>';
        var keys = ['blocked', 'dns', 'connect', 'send', 'wait', 'receive', 'ssl'];
        var html = '';
        for (var i = 0; i < keys.length; i++) {
            var k = keys[i];
            if (typeof timings[k] !== 'number') continue;
            html += '<span style="display:inline-block;border:1px solid #ccd;border-radius:4px;padding:2px 8px;font-size:12px;margin:2px 4px 2px 0;background:#f8f9fa;">' +
                k + '：' + harEsc(harFormatMs(timings[k])) + '</span>';
        }
        return html || '<div style="color:#868e96;font-size:12px;">（未记录）</div>';
    };

    var body = harClassifyBody(e.content);
    var bodyHtml = '';
    if (body.kind === 'empty') {
        bodyHtml = '<div style="color:#868e96;font-size:12px;">（无 body 或未记录）</div>';
    } else if (body.kind === 'binary') {
        bodyHtml = '<div style="color:#868e96;font-size:12px;margin-bottom:4px;">二进制内容（' + harEsc(body.mime || '未知类型') +
            '，' + harEsc(harFormatBytes(body.bytes.length)) + '），下方为前 ' + HAR_HEX_PREVIEW_BYTES + ' 字节 hexdump：</div>' +
            '<pre style="background:#f4f6f8;border:1px solid #ccd;padding:8px;font-size:11px;overflow:auto;max-height:260px;margin:0;">' +
            harEsc(harHexDump(body.bytes, HAR_HEX_PREVIEW_BYTES)) + '</pre>' +
            '<button type="button" class="btn btn-secondary" style="margin-top:6px;" onclick="harDownloadHex(' + e.idx + ')">⬇️ 下载完整 HEX 转储（.txt）</button>';
    } else if (body.kind === 'json') {
        var pretty = body.pretty;
        var truncated = '';
        if (pretty.length > HAR_JSON_PREVIEW_LEN) {
            pretty = pretty.slice(0, HAR_JSON_PREVIEW_LEN);
            truncated = '\n…（已截断，完整长度 ' + body.pretty.length + ' 字符）';
        }
        bodyHtml = '<div style="color:#868e96;font-size:12px;margin-bottom:4px;">JSON 已美化（' + harEsc(body.mime || 'application/json') + '）：</div>' +
            '<pre style="background:#f4f6f8;border:1px solid #ccd;padding:8px;font-size:12px;overflow:auto;max-height:320px;margin:0;">' +
            harEsc(pretty) + harEsc(truncated) + '</pre>';
    } else {
        var t = body.text;
        var note = body.note ? '<div style="color:#e8590c;font-size:12px;margin-bottom:4px;">⚠️ ' + harEsc(body.note) + '</div>' : '';
        var cut = '';
        if (t.length > HAR_TEXT_PREVIEW_LEN) {
            cut = '\n…（已截断，完整长度 ' + t.length + ' 字符）';
            t = t.slice(0, HAR_TEXT_PREVIEW_LEN);
        }
        bodyHtml = note +
            '<div style="color:#868e96;font-size:12px;margin-bottom:4px;">文本预览（' + harEsc(body.mime || 'text') + '）：</div>' +
            '<pre style="background:#f4f6f8;border:1px solid #ccd;padding:8px;font-size:12px;overflow:auto;max-height:320px;margin:0;white-space:pre-wrap;word-break:break-all;">' +
            harEsc(t) + harEsc(cut) + '</pre>';
    }

    var html =
        sectionTitle('📌 基本信息') +
        kvTable([
            ['开始时间', harEsc(e.startedDateTime)],
            ['总耗时', harEsc(harFormatMs(e.time))],
            ['服务器 IP', e.serverIPAddress ? harEsc(e.serverIPAddress) : '<span style="color:#868e96;">未记录</span>'],
            ['HTTP 版本（请求 / 响应）', harEsc(e.reqVersion + ' / ' + e.respVersion)],
            ['请求数量统计', 'headers ' + e.reqHeaderCount + ' 条 · queryString ' + e.queryStringCount + ' 条 · cookies ' + e.cookieCount + ' 条']
        ]) +
        sectionTitle('➡️ 请求（' + harEsc(e.method) + '）') +
        kvTable([
            ['URL', '<span style="word-break:break-all;">' + harEsc(e.url) + '</span>'],
            ['请求大小（headers + body）', harEsc(harFormatBytes(e.reqTotalSize))],
            ['postData MIME', e.postDataMime ? harEsc(e.postDataMime) : '<span style="color:#868e96;">无请求体</span>']
        ]) +
        '<div style="margin-top:6px;">' + headersTable(e.reqHeaders) + '</div>' +
        sectionTitle('⬅️ 响应（' + (e.status > 0 ? e.status : '—') + ' ' + harEsc(e.statusText) + '）') +
        kvTable([
            ['状态码 / 短语', (e.status > 0 ? e.status : '—') + (e.statusText ? ' ' + harEsc(e.statusText) : '')],
            ['content MIME / 大小', (e.content.mimeType ? harEsc(e.content.mimeType) : '未知') + ' / ' + harEsc(harFormatBytes(e.content.size))]
        ]) +
        '<div style="margin-top:6px;">' + headersTable(e.resHeaders) + '</div>' +
        sectionTitle('🔒 安全相关头（归类）') +
        '<div style="font-size:12px;margin-bottom:2px;">请求方向：</div>' + secTable(harSecHeadersOf(e.reqHeaders)) +
        '<div style="font-size:12px;margin:8px 0 2px;">响应方向：</div>' + secTable(harSecHeadersOf(e.resHeaders)) +
        sectionTitle('🕐 耗时分解（timings）') +
        '<div>' + timingChips(e.timings) + '</div>' +
        sectionTitle('📄 Body 预览') +
        bodyHtml;

    el.innerHTML = html;
    showNotification('已加载条目 #' + (idx + 1));
}

// 二进制 body 下载完整 hexdump 文本文件（Blob + a.download，file:// 下可用）
function harDownloadHex(idx) {
    var e = harState.entries[idx];
    if (!e) return;
    var body = harClassifyBody(e.content);
    var bytes = body.kind === 'binary' ? body.bytes : harStrToUtf8Bytes(body.text || body.pretty || '');
    var blob = new Blob([harHexDump(bytes)], { type: 'text/plain;charset=utf-8' });
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'har-entry-' + (idx + 1) + '-hexdump.txt';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
    showNotification('HEX 转储已保存到本地');
}

// 内置示例：最小合法 HAR（3 条 entry，覆盖 200 JSON / 404 / 302 与安全头）
function harFillExample() {
    document.getElementById('har-text').value = JSON.stringify({
        log: {
            version: '1.2',
            creator: { name: '本地示例', version: '1.0' },
            pages: [{ startedDateTime: '2026-01-01T00:00:00.000Z', id: 'page_1', title: '示例页面', pageTimings: {} }],
            entries: [
                {
                    startedDateTime: '2026-01-01T00:00:00.000Z',
                    time: 120,
                    request: {
                        method: 'GET', url: 'https://example.com/api/user?id=1',
                        httpVersion: 'HTTP/1.1', headers: [
                            { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.example' },
                            { name: 'Accept', value: 'application/json' }
                        ],
                        queryString: [{ name: 'id', value: '1' }], cookies: [], headersSize: 180, bodySize: 0
                    },
                    response: {
                        status: 200, statusText: 'OK', httpVersion: 'HTTP/1.1', headers: [
                            { name: 'Content-Type', value: 'application/json; charset=utf-8' },
                            { name: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' }
                        ],
                        cookies: [],
                        content: { size: 28, mimeType: 'application/json', text: '{"id":1,"name":"alice"}' },
                        headersSize: 160, bodySize: 23, redirectURL: ''
                    },
                    serverIPAddress: '93.184.216.34', timings: { blocked: 1, dns: 12, connect: 30, send: 2, wait: 70, receive: 5, ssl: 25 }
                },
                {
                    startedDateTime: '2026-01-01T00:00:00.200Z',
                    time: 45,
                    request: {
                        method: 'GET', url: 'https://example.com/api/missing', httpVersion: 'HTTP/1.1',
                        headers: [{ name: 'Accept', value: 'text/html' }], queryString: [], cookies: [], headersSize: 120, bodySize: 0
                    },
                    response: {
                        status: 404, statusText: 'Not Found', httpVersion: 'HTTP/1.1',
                        headers: [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }, { name: 'X-Frame-Options', value: 'DENY' }],
                        cookies: [],
                        content: { size: 21, mimeType: 'text/html', text: '<h1>404 Not Found</h1>' },
                        headersSize: 130, bodySize: 21, redirectURL: ''
                    },
                    serverIPAddress: '93.184.216.34', timings: { blocked: 0, dns: -1, connect: -1, send: 1, wait: 40, receive: 4, ssl: -1 }
                },
                {
                    startedDateTime: '2026-01-01T00:00:00.300Z',
                    time: 80,
                    request: {
                        method: 'POST', url: 'https://example.com/login', httpVersion: 'HTTP/1.1',
                        headers: [
                            { name: 'Content-Type', value: 'application/x-www-form-urlencoded' },
                            { name: 'Origin', value: 'https://evil.example' }
                        ],
                        queryString: [], cookies: [{ name: 'sid', value: 'abc' }],
                        postData: { mimeType: 'application/x-www-form-urlencoded', text: 'user=bob&pwd=123' },
                        headersSize: 200, bodySize: 16
                    },
                    response: {
                        status: 302, statusText: 'Found', httpVersion: 'HTTP/1.1',
                        headers: [
                            { name: 'Location', value: 'https://example.com/home' },
                            { name: 'Set-Cookie', value: 'sid=xyz123; Path=/; HttpOnly; Secure' }
                        ],
                        cookies: [{ name: 'sid', value: 'xyz123' }],
                        content: { size: 0, mimeType: 'text/html', text: '' },
                        headersSize: 140, bodySize: 0, redirectURL: 'https://example.com/home'
                    },
                    serverIPAddress: '93.184.216.34', timings: { blocked: 2, dns: 10, connect: 20, send: 3, wait: 43, receive: 2, ssl: 18 }
                }
            ]
        }
    }, null, 2);
    document.getElementById('har-file').value = '';
    showNotification('示例已填入，点击"解析"查看');
}

// 清空全部输入与结果
function harClear() {
    document.getElementById('har-file').value = '';
    document.getElementById('har-text').value = '';
    document.getElementById('har-warn').style.display = 'none';
    document.getElementById('har-stats').textContent = '选择文件或粘贴 JSON 后点击"解析"';
    document.getElementById('har-table-wrap').innerHTML = '';
    document.getElementById('har-detail').textContent = '尚未选择条目';
    harState = { entries: [], pageCount: 0, sortKey: '', sortDir: 1, fileName: '' };
}

// ---------------- Node 对拍导出（浏览器中 module 未定义，此块自动跳过） ----------------
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        harParseText: harParseText,
        harNormalizeEntry: harNormalizeEntry,
        harBuildStats: harBuildStats,
        harSortEntries: harSortEntries,
        harSecHeadersOf: harSecHeadersOf,
        harClassifyBody: harClassifyBody,
        harHexDump: harHexDump,
        harFormatBytes: harFormatBytes,
        harFormatMs: harFormatMs,
        harStrToUtf8Bytes: harStrToUtf8Bytes,
        harBase64ToBytes: harBase64ToBytes,
        harBytesToUtf8: harBytesToUtf8,
        harLooksBinary: harLooksBinary
    };
}
