// ============================================================
// 增强版编解码工具 - 文本翻译页（page-translate）
// 功能：文本翻译，支持 MyMemory（免 Key）与微软 Azure Translator（需 Key）切换
// 依赖（须先于本文件加载）：
//   js/app.js → showNotification / copyTextToClipboard
// 数据口径：
//   本页为联网功能：仅用户点击"翻译"时发起请求，输入文本会发送到所选第三方服务。
//   默认 MyMemory：匿名约 5000 字符/天，填写有效邮箱（de 参数）可提升到约 50000 字符/天；
//   单次 q 最大 500 字节（UTF-8），本页自动分段。
//   微软 Azure Translator：需自备 Key，F0 免费层每月 200 万字符；Key/Region/Endpoint
//   仅保存在本机浏览器 localStorage，不写入项目文件。
// 安全约束：
//   请求地址固定为常量/用户配置的官方端点（HTTPS），不请求 localhost/内网；
//   用户输入仅作为请求参数/正文并编码；响应使用 value/textContent 渲染，不拼接 HTML。
// ============================================================

var TRANS_MYMEMORY_BASE = 'https://api.mymemory.translated.net/get';
var TRANS_MS_DEFAULT_ENDPOINT = 'https://api.cognitive.microsofttranslator.com';
var TRANS_MYMEMORY_MAX_BYTES = 480; // 略低于官方 500 字节限制
var TRANS_MYMEMORY_MAX_INPUT = 5000;
var TRANS_MS_MAX_INPUT = 50000; // 单次提交字符上限（前端保护）；微软单请求有更高限制
var TRANS_MS_MAX_CHARS_PER_REQ = 4500; // 保守分段，避免接近请求限制
var TRANS_STORAGE_KEY = 'codec_translate_settings_v1';

// 常用语言列表：[code, 显示名, msCode]
// msCode 为 Azure Translator 语言代码（与常见 BCP47 基本一致）
var TRANS_LANGS = [
    ['auto', '自动检测（Auto）', ''],
    ['zh-CN', '中文（简体）', 'zh-Hans'],
    ['zh-TW', '中文（繁体）', 'zh-Hant'],
    ['en', '英语（English）', 'en'],
    ['ja', '日语（Japanese）', 'ja'],
    ['ko', '韩语（Korean）', 'ko'],
    ['fr', '法语（French）', 'fr'],
    ['de', '德语（German）', 'de'],
    ['es', '西班牙语（Spanish）', 'es'],
    ['ru', '俄语（Russian）', 'ru'],
    ['pt', '葡萄牙语（Portuguese）', 'pt'],
    ['it', '意大利语（Italian）', 'it'],
    ['ar', '阿拉伯语（Arabic）', 'ar'],
    ['th', '泰语（Thai）', 'th'],
    ['vi', '越南语（Vietnamese）', 'vi'],
    ['id', '印尼语（Indonesian）', 'id'],
    ['nl', '荷兰语（Dutch）', 'nl'],
    ['pl', '波兰语（Polish）', 'pl'],
    ['tr', '土耳其语（Turkish）', 'tr'],
    ['uk', '乌克兰语（Ukrainian）', 'uk'],
    ['hi', '印地语（Hindi）', 'hi'],
    ['ms', '马来语（Malay）', 'ms']
];

function transGetProvider() {
    var el = document.querySelector('input[name="trans-provider"]:checked');
    return el ? el.value : 'mymemory';
}

function transShowStatus(text, isError) {
    var el = document.getElementById('trans-status');
    if (!el) return;
    el.textContent = text || '';
    el.classList.toggle('gh-status-error', !!isError);
    el.style.display = text ? 'block' : 'none';
}

function transSetLoading(loading) {
    var btn = document.getElementById('trans-run-btn');
    if (btn) {
        btn.disabled = !!loading;
        btn.textContent = loading ? '翻译中...' : '翻译';
    }
}

function transGetSelect(id) {
    var el = document.getElementById(id);
    return el ? el.value : '';
}

function transFillLangSelects() {
    var src = document.getElementById('trans-source-lang');
    var tgt = document.getElementById('trans-target-lang');
    if (!src || !tgt) return;
    var prevSrc = src.value || 'auto';
    var prevTgt = tgt.value || 'en';
    src.innerHTML = '';
    tgt.innerHTML = '';
    for (var i = 0; i < TRANS_LANGS.length; i++) {
        var code = TRANS_LANGS[i][0];
        var name = TRANS_LANGS[i][1];
        var opt1 = document.createElement('option');
        opt1.value = code;
        opt1.textContent = name;
        src.appendChild(opt1);
        if (code !== 'auto') {
            var opt2 = document.createElement('option');
            opt2.value = code;
            opt2.textContent = name;
            tgt.appendChild(opt2);
        }
    }
    src.value = transHasOption(src, prevSrc) ? prevSrc : 'auto';
    tgt.value = transHasOption(tgt, prevTgt) ? prevTgt : 'en';
}

function transHasOption(select, value) {
    if (!select) return false;
    for (var i = 0; i < select.options.length; i++) {
        if (select.options[i].value === value) return true;
    }
    return false;
}

function transUpdateProviderUI() {
    var provider = transGetProvider();
    var mm = document.getElementById('trans-mymemory-config');
    var ms = document.getElementById('trans-microsoft-config');
    if (mm) mm.style.display = provider === 'mymemory' ? '' : 'none';
    if (ms) ms.style.display = provider === 'microsoft' ? '' : 'none';
    transShowStatus('');
    transSaveSettings();
}

function transSaveSettings() {
    try {
        var settings = {
            provider: transGetProvider(),
            email: (document.getElementById('trans-email') || {}).value || '',
            msKey: (document.getElementById('trans-ms-key') || {}).value || '',
            msRegion: (document.getElementById('trans-ms-region') || {}).value || '',
            msEndpoint: (document.getElementById('trans-ms-endpoint') || {}).value || '',
            sourceLang: transGetSelect('trans-source-lang') || 'auto',
            targetLang: transGetSelect('trans-target-lang') || 'en'
        };
        localStorage.setItem(TRANS_STORAGE_KEY, JSON.stringify(settings));
    } catch (e) {
        // localStorage 不可用时忽略（隐私模式/策略限制）
    }
}

function transLoadSettings() {
    try {
        var raw = localStorage.getItem(TRANS_STORAGE_KEY);
        if (!raw) return;
        var s = JSON.parse(raw);
        if (!s || typeof s !== 'object') return;
        if (s.provider === 'microsoft' || s.provider === 'mymemory') {
            var radio = document.querySelector('input[name="trans-provider"][value="' + s.provider + '"]');
            if (radio) radio.checked = true;
        }
        var email = document.getElementById('trans-email');
        var msKey = document.getElementById('trans-ms-key');
        var msRegion = document.getElementById('trans-ms-region');
        var msEndpoint = document.getElementById('trans-ms-endpoint');
        if (email && typeof s.email === 'string') email.value = s.email;
        if (msKey && typeof s.msKey === 'string') msKey.value = s.msKey;
        if (msRegion && typeof s.msRegion === 'string') msRegion.value = s.msRegion;
        if (msEndpoint && typeof s.msEndpoint === 'string') msEndpoint.value = s.msEndpoint;
        // 语言在填充选项后设置
        transLoadSettings._lang = s;
    } catch (e) {
        // 忽略损坏的本地配置
    }
}

function transApplySavedLangs() {
    var s = transLoadSettings._lang;
    if (!s) return;
    var src = document.getElementById('trans-source-lang');
    var tgt = document.getElementById('trans-target-lang');
    if (src && typeof s.sourceLang === 'string' && transHasOption(src, s.sourceLang)) src.value = s.sourceLang;
    if (tgt && typeof s.targetLang === 'string' && transHasOption(tgt, s.targetLang)) tgt.value = s.targetLang;
}

// UTF-8 字节长度
function transUtf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
        return new TextEncoder().encode(str).length;
    }
    return encodeURIComponent(str).replace(/%[A-F\d]{2}/g, 'X').length;
}

// 按 UTF-8 字节上限分块（MyMemory）
function transSplitTextByBytes(text, maxBytes) {
    var chunks = [];
    var remaining = String(text || '');
    if (!remaining) return chunks;
    var separators = ['\n\n', '\n', '。', '！', '？', '；', '.', '!', '?', ';', '，', ',', ' '];
    while (remaining.length > 0) {
        if (transUtf8Bytes(remaining) <= maxBytes) {
            chunks.push(remaining);
            break;
        }
        var low = 1, high = remaining.length, fit = 1;
        while (low <= high) {
            var mid = (low + high) >> 1;
            if (transUtf8Bytes(remaining.slice(0, mid)) <= maxBytes) { fit = mid; low = mid + 1; }
            else { high = mid - 1; }
        }
        var cut = fit;
        var candidate = remaining.slice(0, fit);
        for (var si = 0; si < separators.length; si++) {
            var sep = separators[si];
            var idx = candidate.lastIndexOf(sep);
            if (idx >= Math.floor(fit * 0.3)) { cut = idx + sep.length; break; }
        }
        var piece = remaining.slice(0, cut);
        if (!piece) { piece = remaining.slice(0, fit); cut = fit; }
        chunks.push(piece);
        remaining = remaining.slice(cut);
    }
    return chunks;
}

// 按字符数分块（微软），优先在边界处切分
function transSplitTextByChars(text, maxChars) {
    var chunks = [];
    var remaining = String(text || '');
    if (!remaining) return chunks;
    var separators = ['\n\n', '\n', '。', '！', '？', '；', '.', '!', '?', ';', '，', ',', ' '];
    while (remaining.length > 0) {
        if (remaining.length <= maxChars) { chunks.push(remaining); break; }
        var cut = maxChars;
        var candidate = remaining.slice(0, maxChars);
        for (var si = 0; si < separators.length; si++) {
            var sep = separators[si];
            var idx = candidate.lastIndexOf(sep);
            if (idx >= Math.floor(maxChars * 0.3)) { cut = idx + sep.length; break; }
        }
        if (cut <= 0) cut = maxChars;
        chunks.push(remaining.slice(0, cut));
        remaining = remaining.slice(cut);
    }
    return chunks;
}

function transNormalizeEmail(email) {
    return String(email || '').trim();
}

function transIsValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function transLangToMs(code) {
    if (!code || code === 'auto') return '';
    for (var i = 0; i < TRANS_LANGS.length; i++) {
        if (TRANS_LANGS[i][0] === code) return TRANS_LANGS[i][2] || code;
    }
    return code;
}

function transLangToMyMemory(code) {
    if (!code || code === 'auto') return 'autodetect';
    // MyMemory 使用 zh-CN/zh-TW，其他直接用常见代码
    return code;
}

// ---------- MyMemory ----------
function transBuildMyMemoryUrl(q, langpair, email) {
    var url = TRANS_MYMEMORY_BASE + '?q=' + encodeURIComponent(q) + '&langpair=' + encodeURIComponent(langpair);
    if (email) url += '&de=' + encodeURIComponent(email);
    return url;
}

async function transRequestMyMemoryChunk(q, langpair, email) {
    var url = transBuildMyMemoryUrl(q, langpair, email);
    var resp = await fetch(url, { headers: { 'Accept': 'application/json' } });
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    var data = await resp.json();
    if (!data || !data.responseData) throw new Error('接口返回格式异常');
    if (typeof data.responseStatus === 'number' && data.responseStatus !== 200) {
        var detail = data.responseDetails || data.responseData.translatedText || '翻译失败';
        throw new Error(String(detail));
    }
    var translated = data.responseData.translatedText;
    if (typeof translated !== 'string') throw new Error('未获取到翻译结果');
    return translated;
}

async function transTranslateMyMemory(text, src, tgt) {
    var email = transNormalizeEmail((document.getElementById('trans-email') || {}).value || '');
    if (email && !transIsValidEmail(email)) {
        throw new Error('联系邮箱格式看起来不正确，请检查或留空。');
    }
    if (text.length > TRANS_MYMEMORY_MAX_INPUT) {
        throw new Error('MyMemory 模式下输入过长（' + text.length + ' 字符），请控制在 ' + TRANS_MYMEMORY_MAX_INPUT + ' 字符以内，或切换到微软翻译。');
    }
    var langpair = transLangToMyMemory(src) + '|' + transLangToMyMemory(tgt);
    var chunks = transSplitTextByBytes(text, TRANS_MYMEMORY_MAX_BYTES);
    var out = [];
    for (var i = 0; i < chunks.length; i++) {
        if (chunks.length > 1) transShowStatus('MyMemory 正在翻译第 ' + (i + 1) + '/' + chunks.length + ' 段...');
        out.push(await transRequestMyMemoryChunk(chunks[i], langpair, email));
    }
    return { text: out.join(''), chunks: chunks.length, providerName: 'MyMemory' };
}

// ---------- Microsoft Azure Translator ----------
function transGetMsEndpoint() {
    var ep = String((document.getElementById('trans-ms-endpoint') || {}).value || '').trim();
    if (!ep) ep = TRANS_MS_DEFAULT_ENDPOINT;
    // 只允许 https 官方端点形态，避免被误填为奇怪地址
    ep = ep.replace(/\/+$/, '');
    if (!/^https:\/\/[a-zA-Z0-9.-]+(:\d+)?(\/[^\s]*)?$/.test(ep)) {
        throw new Error('Endpoint 格式无效，请使用 https:// 开头的 Azure Translator 端点。');
    }
    return ep;
}

async function transRequestMicrosoftChunk(text, src, tgt, key, region, endpoint) {
    var msFrom = transLangToMs(src);
    var msTo = transLangToMs(tgt);
    if (!msTo) throw new Error('目标语言无效');
    var url = endpoint + '/translate?api-version=3.0&to=' + encodeURIComponent(msTo);
    if (msFrom) url += '&from=' + encodeURIComponent(msFrom);

    var headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'Accept': 'application/json',
        'Ocp-Apim-Subscription-Key': key
    };
    if (region) headers['Ocp-Apim-Subscription-Region'] = region;

    var resp = await fetch(url, {
        method: 'POST',
        headers: headers,
        body: JSON.stringify([{ Text: text }])
    });

    var data = null;
    var rawText = '';
    try { rawText = await resp.text(); } catch (e) { rawText = ''; }
    try { data = rawText ? JSON.parse(rawText) : null; } catch (e) { data = null; }

    if (!resp.ok) {
        var errMsg = '';
        if (data && data.error) {
            errMsg = data.error.message || data.error.code || '';
        }
        if (!errMsg) errMsg = rawText || ('HTTP ' + resp.status);
        throw new Error('HTTP ' + resp.status + (errMsg ? '：' + errMsg : ''));
    }

    if (!Array.isArray(data) || !data[0] || !Array.isArray(data[0].translations) || !data[0].translations[0]) {
        throw new Error('微软翻译接口返回格式异常');
    }
    return String(data[0].translations[0].text || '');
}

async function transTranslateMicrosoft(text, src, tgt) {
    var key = String((document.getElementById('trans-ms-key') || {}).value || '').trim();
    var region = String((document.getElementById('trans-ms-region') || {}).value || '').trim();
    var endpoint = transGetMsEndpoint();
    if (!key) throw new Error('请先填写 Azure Translator Key。');
    if (text.length > TRANS_MS_MAX_INPUT) {
        throw new Error('输入过长（' + text.length + ' 字符），请控制在 ' + TRANS_MS_MAX_INPUT + ' 字符以内后重试。');
    }
    var chunks = transSplitTextByChars(text, TRANS_MS_MAX_CHARS_PER_REQ);
    var out = [];
    for (var i = 0; i < chunks.length; i++) {
        if (chunks.length > 1) transShowStatus('微软翻译正在处理第 ' + (i + 1) + '/' + chunks.length + ' 段...');
        out.push(await transRequestMicrosoftChunk(chunks[i], src, tgt, key, region, endpoint));
    }
    return { text: out.join(''), chunks: chunks.length, providerName: '微软 Azure Translator' };
}

// ---------- Main ----------
async function transTranslate() {
    var inputEl = document.getElementById('trans-input');
    var outputEl = document.getElementById('trans-output');
    if (!inputEl || !outputEl) return;

    var text = inputEl.value;
    if (!text || !text.trim()) {
        showNotification('请先输入要翻译的内容');
        inputEl.focus();
        return;
    }

    var src = transGetSelect('trans-source-lang') || 'auto';
    var tgt = transGetSelect('trans-target-lang') || 'en';
    if (src !== 'auto' && src === tgt) {
        transShowStatus('源语言和目标语言相同，请调整后重试。', true);
        return;
    }

    var provider = transGetProvider();
    transSetLoading(true);
    transShowStatus('正在翻译...');
    outputEl.value = '';

    try {
        var result;
        if (provider === 'microsoft') {
            result = await transTranslateMicrosoft(text, src, tgt);
        } else {
            result = await transTranslateMyMemory(text, src, tgt);
        }
        outputEl.value = result.text;
        transShowStatus('翻译完成' + (result.chunks > 1 ? ('（共 ' + result.chunks + ' 段）') : '') + '。结果来自 ' + result.providerName + '。');
        transSaveSettings();
    } catch (err) {
        var msg = err && err.message ? err.message : String(err);
        if (/quota|limit|MYMEMORY WARNING|YOU USED ALL/i.test(msg)) {
            transShowStatus('翻译失败：可能已达到 MyMemory 免费额度限制。可稍后重试，填写有效邮箱提升额度，或切换到微软翻译。', true);
        } else if (/HTTP 401|401000|Unauthorized/i.test(msg)) {
            transShowStatus('翻译失败：微软 Key 无效或未授权（401）。请检查 Key、Region/Endpoint 是否与 Azure 资源匹配。', true);
        } else if (/HTTP 403|403000/i.test(msg)) {
            transShowStatus('翻译失败：微软服务拒绝请求（403）。请检查订阅/额度/区域配置。', true);
        } else if (/HTTP 429|429000|rate|too many/i.test(msg)) {
            transShowStatus('翻译失败：请求过于频繁或超出额度（429），请稍后重试。', true);
        } else if (/Failed to fetch|NetworkError|Load failed/i.test(msg)) {
            transShowStatus('翻译失败：无法连接翻译服务，请检查网络。本页为联网功能，其余大部分工具可离线使用。', true);
        } else {
            transShowStatus('翻译失败：' + msg, true);
        }
    } finally {
        transSetLoading(false);
    }
}

function transSwapLang() {
    var src = document.getElementById('trans-source-lang');
    var tgt = document.getElementById('trans-target-lang');
    if (!src || !tgt) return;
    var s = src.value;
    var t = tgt.value;
    if (s === 'auto') {
        showNotification('源语言为自动检测时无法直接交换，请手动选择源语言');
        return;
    }
    src.value = transHasOption(src, t) ? t : src.value;
    tgt.value = transHasOption(tgt, s) ? s : tgt.value;
    transSaveSettings();
}

function transSwapText() {
    var inputEl = document.getElementById('trans-input');
    var outputEl = document.getElementById('trans-output');
    if (!inputEl || !outputEl) return;
    var a = inputEl.value;
    inputEl.value = outputEl.value;
    outputEl.value = a;
}

function transClear() {
    var inputEl = document.getElementById('trans-input');
    var outputEl = document.getElementById('trans-output');
    if (inputEl) inputEl.value = '';
    if (outputEl) outputEl.value = '';
    transShowStatus('');
    transUpdateCharCount();
    if (inputEl) inputEl.focus();
}

function transCopyResult() {
    var outputEl = document.getElementById('trans-output');
    if (!outputEl) return;
    var text = outputEl.value;
    if (!text) {
        showNotification('没有可复制的翻译结果');
        return;
    }
    if (typeof copyTextToClipboard === 'function') {
        copyTextToClipboard(text);
    } else if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { showNotification('已复制到剪贴板'); });
    } else {
        showNotification('复制失败，请手动复制');
    }
}

function transUpdateCharCount() {
    var inputEl = document.getElementById('trans-input');
    var countEl = document.getElementById('trans-char-count');
    if (!inputEl || !countEl) return;
    countEl.textContent = inputEl.value.length + ' 字符';
}

function transBindEvents() {
    var radios = document.querySelectorAll('input[name="trans-provider"]');
    for (var i = 0; i < radios.length; i++) {
        radios[i].addEventListener('change', transUpdateProviderUI);
    }
    var inputEl = document.getElementById('trans-input');
    if (inputEl) inputEl.addEventListener('input', transUpdateCharCount);

    // 保存配置（不保存原文/译文）
    var watchIds = ['trans-email', 'trans-ms-key', 'trans-ms-region', 'trans-ms-endpoint', 'trans-source-lang', 'trans-target-lang'];
    for (var j = 0; j < watchIds.length; j++) {
        var el = document.getElementById(watchIds[j]);
        if (!el) continue;
        el.addEventListener('change', transSaveSettings);
        if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
            el.addEventListener('input', transSaveSettings);
        }
    }
}

function transInit() {
    transFillLangSelects();
    transLoadSettings();
    transApplySavedLangs();
    transBindEvents();
    transUpdateProviderUI();
    transUpdateCharCount();
    transShowStatus('');
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', transInit);
    } else {
        transInit();
    }
}
