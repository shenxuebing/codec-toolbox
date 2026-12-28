'use strict';

// ---------------- 密码工具箱 · 算法批量校验页（page-validate） ----------------
// 向量格式：CSV（algorithm,params,input_hex,expected_hex）或 JSON（对象数组），模板可下载
// 执行器全部复用现有库：sm-crypto（SM3/SM4/SM2）、CryptoJS（AES/SHA/MD5）、
//   mac.js 的 macHmacSm3（HMAC-SM3）、vendor sm9lib（SM9 签名/验签，异步）
// 内置标准向量库：GB/T 32907 SM4、GB/T 32905 SM3、FIPS 197 AES-128、
//   FIPS 180-4 SHA、RFC 1321 MD5、HMAC-SM3 双实现交叉向量、SM2/SM9 验签向量
// 输出：逐条结果表（失败红色高亮可展开）+ 统计条 + 导出 JSON/CSV + 内存态校验记录
// 大批量（>1000 条）分片渲染防卡死；核心执行器与 DOM 解耦供 node 对拍。

// ---------- 工具 ----------
function vdHexToBytes(hex) {
    if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) {
        throw new Error('不是合法的 Hex（长度须为偶数且仅含 0-9 a-f）');
    }
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function vdBytesToHex(b) {
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] >> 4).toString(16) + (b[i] & 15).toString(16);
    return s;
}

// params 解析：支持 "key=xx;iv=yy" 字符串或 {key:'xx'} 对象；键名统一小写
function vdParseParams(params) {
    var p = {};
    if (params === null || params === undefined || params === '') return p;
    if (typeof params === 'object') {
        Object.keys(params).forEach(function (k) { p[String(k).toLowerCase()] = String(params[k]).trim(); });
        return p;
    }
    String(params).split(';').forEach(function (seg) {
        seg = seg.trim();
        if (!seg) return;
        var eq = seg.indexOf('=');
        if (eq <= 0) return;
        p[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
    });
    return p;
}

// ---------- 执行器（全部复用现有库） ----------
// 约定：row = {algorithm, params, input_hex, expected_hex}（hex 统一小写）
// 返回 { actual, pass } 或抛错；verify 类算法 actual 为判定文本

function vdSm3Exec(row) {
    var actual = window.smCrypto.sm3(vdHexToBytes(row.input_hex));
    return { actual: actual, pass: actual === row.expected_hex };
}

function vdSm4Exec(row, mode) {
    var p = vdParseParams(row.params);
    var key = p.key;
    if (!key || key.length !== 32 || !/^[0-9a-f]+$/.test(key)) throw new Error('params 需带 key=<32 位 hex>');
    var cfg = { padding: p.padding || 'none', mode: mode };
    if (mode === 'cbc') {
        if (!p.iv || p.iv.length !== 32) throw new Error('SM4-CBC 的 params 需带 iv=<32 位 hex>');
        cfg.iv = p.iv;
    }
    var dir = p.direction || 'encrypt';
    if (dir === 'encrypt') {
        var inBytes = vdHexToBytes(row.input_hex);
        if ((p.padding || 'none') === 'none' && inBytes.length % 16 !== 0) {
            throw new Error('padding=none 时输入须为 16 字节的倍数（当前 ' + inBytes.length + ' 字节）');
        }
        var actual = window.smCrypto.sm4.encrypt(inBytes, key, cfg);
        return { actual: actual, pass: actual === row.expected_hex };
    }
    if ((p.padding || 'none') === 'none' && row.input_hex.length % 32 !== 0) {
        throw new Error('padding=none 解密时密文须为 16 字节的倍数');
    }
    // sm-crypto 0.3.2 解密默认按 UTF-8 文本输出，二进制向量必须 output:'array' 再转 hex
    var cfgDec = {};
    for (var k in cfg) cfgDec[k] = cfg[k];
    cfgDec.output = 'array';
    var dec = window.smCrypto.sm4.decrypt(row.input_hex, key, cfgDec);
    var actualDec = vdBytesToHex(dec);
    return { actual: actualDec, pass: actualDec === row.expected_hex };
}

function vdSm4EcbExec(row) { return vdSm4Exec(row, 'ecb'); }
function vdSm4CbcExec(row) { return vdSm4Exec(row, 'cbc'); }

function vdHmacSm3Exec(row) {
    if (!window.macHmacSm3) throw new Error('macHmacSm3 未加载（js/mac.js）');
    var p = vdParseParams(row.params);
    if (!p.key) throw new Error('params 需带 key=<hex>');
    var out = macHmacSm3(vdHexToBytes(p.key), vdHexToBytes(row.input_hex));
    var actual = vdBytesToHex(out);
    return { actual: actual, pass: actual === row.expected_hex };
}

function vdCryptoHashExec(algName) {
    return function (row) {
        var actual = CryptoJS[algName](CryptoJS.lib.WordArray.create(vdHexToBytes(row.input_hex))).toString();
        return { actual: actual, pass: actual === row.expected_hex };
    };
}

function vdAesEcbExec(row) {
    var p = vdParseParams(row.params);
    var key = p.key;
    if (!key || key.length !== 32 || !/^[0-9a-f]+$/.test(key)) throw new Error('params 需带 key=<32 位 hex（AES-128）>');
    var dir = p.direction || 'encrypt';
    var kwa = CryptoJS.enc.Hex.parse(key);
    if (dir === 'encrypt') {
        var inBytes = vdHexToBytes(row.input_hex);
        if (inBytes.length % 16 !== 0) throw new Error('padding=NoPadding 时输入须为 16 字节的倍数（当前 ' + inBytes.length + ' 字节）');
        var enc = CryptoJS.AES.encrypt(CryptoJS.lib.WordArray.create(inBytes), kwa,
            { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding });
        var actual = enc.ciphertext.toString(CryptoJS.enc.Hex);
        return { actual: actual, pass: actual === row.expected_hex };
    }
    if (row.input_hex.length % 32 !== 0) throw new Error('解密时密文须为 16 字节的倍数');
    var dec = CryptoJS.AES.decrypt({ ciphertext: CryptoJS.enc.Hex.parse(row.input_hex) }, kwa,
        { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding });
    var actualDec = dec.toString(CryptoJS.enc.Hex);
    return { actual: actualDec, pass: actualDec === row.expected_hex };
}

function vdBase64Exec(row) {
    var p = vdParseParams(row.params);
    var dir = p.direction || 'encode';
    if (dir === 'encode') {
        // 编码：输入字节 → Base64 文本 → 期望按 Base64 文本的 ASCII hex 比较
        var bytes = vdHexToBytes(row.input_hex);
        var bin = '';
        for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        var actual = vdAsciiToHex(btoa(bin));
        return { actual: actual, pass: actual === row.expected_hex };
    }
    // 解码：input_hex 按 Base64 文本解释（向量中 expected_hex 为解码后字节的 hex）
    var dec = atob(row.input_hex);
    var bytesDec = [];
    for (var j = 0; j < dec.length; j++) bytesDec.push(dec.charCodeAt(j));
    var actualDec = vdBytesToHex(bytesDec);
    return { actual: actualDec, pass: actualDec === row.expected_hex };
}

// Base64 输出转 ASCII 字节 hex 的中间步骤（避免误走 UTF-8）
function vdAsciiToHex(str) {
    var s = '';
    for (var i = 0; i < str.length; i++) {
        var c = str.charCodeAt(i);
        s += (c >> 4).toString(16) + (c & 15).toString(16);
    }
    return s;
}

function vdSm2VerifyExec(row) {
    var p = vdParseParams(row.params);
    var pub = p.pub;
    if (!pub || !/^[0-9a-f]+$/.test(pub) || (pub.length !== 130 && pub.length !== 128)) {
        throw new Error('params 需带 pub=<SM2 公钥 hex（04 开头 130 位或裸点 128 位）>');
    }
    if (pub.length === 128) pub = '04' + pub;
    var opts = { hash: p.hash === 'true', der: p.der !== 'false' ? (p.der === 'true') : false };
    if (opts.hash && p.userid) opts.userId = p.userid;
    var ok = window.smCrypto.sm2.doVerifySignature(vdHexToBytes(row.input_hex), row.expected_hex, pub, opts) === true;
    return { actual: ok ? '签名有效' : '签名无效', pass: ok };
}

// SM9 需要异步（WASM 库）
async function vdSm9Ensure() {
    if (!window.sm9lib) throw new Error('SM9 库未加载（js/vendor/sm9lib.bundle.js）');
    await window.sm9lib.ensureLoaded();
}

async function vdSm9SignExec(row) {
    await vdSm9Ensure();
    var p = vdParseParams(row.params);
    if (!p.ks || !p.id) throw new Error('params 需带 ks=<主密钥 hex>;id=<标识>');
    var sig = await window.sm9lib.sign(p.ks.replace(/^0[xX]/i, ''), p.id, vdHexToBytes(row.input_hex), p.r ? p.r.replace(/^0[xX]/i, '') : undefined);
    return { actual: sig, pass: sig === row.expected_hex };
}

async function vdSm9VerifyExec(row) {
    await vdSm9Ensure();
    var p = vdParseParams(row.params);
    if (!p.ppub || !p.id) throw new Error('params 需带 ppub=<签名主公钥 hex>;id=<标识>');
    var ok = await window.sm9lib.verify(p.ppub.replace(/^0[xX]/i, ''), p.id, vdHexToBytes(row.input_hex), row.expected_hex);
    return { actual: ok ? '验签通过' : '验签不通过', pass: ok === true };
}

var VD_ALGS = {
    'SM3': { name: 'SM3 摘要', exec: vdSm3Exec },
    'SM4-ECB': { name: 'SM4-ECB 加解密', exec: vdSm4EcbExec },
    'SM4-CBC': { name: 'SM4-CBC 加解密', exec: vdSm4CbcExec },
    'SM3-HMAC': { name: 'HMAC-SM3', exec: vdHmacSm3Exec },
    'SHA-256': { name: 'SHA-256', exec: vdCryptoHashExec('SHA256') },
    'SHA-1': { name: 'SHA-1', exec: vdCryptoHashExec('SHA1') },
    'MD5': { name: 'MD5', exec: vdCryptoHashExec('MD5') },
    'AES-128-ECB': { name: 'AES-128-ECB', exec: vdAesEcbExec },
    'BASE64': { name: 'Base64 编解码', exec: vdBase64Exec },
    'SM2-VERIFY': { name: 'SM2 验签', exec: vdSm2VerifyExec },
    'SM9-SIGN': { name: 'SM9 签名（异步）', exec: vdSm9SignExec },
    'SM9-VERIFY': { name: 'SM9 验签（异步）', exec: vdSm9VerifyExec }
};

// ---------- 内置标准向量库 ----------
// 期望值来源：GB/T 32907 / GB/T 32905 / FIPS 197 / FIPS 180-4 / RFC 1321 公开标准值；
// HMAC-SM3 为 sm-crypto 与 vendor/sm3.js 双实现交叉一致结果；SM2/SM9 为 GM/T 口径
// 库（sm-crypto / sm9lib GM/T 0044.5 附录 A）算得的固定向量，工具自洽口径注明。
function vdStdlibVectors() {
    return [
        { tag: 'gb32907', algorithm: 'SM4-ECB', params: 'key=0123456789abcdeffedcba9876543210', input_hex: '0123456789abcdeffedcba9876543210', expected_hex: '681edf34d206965e86b3e94f536e4246', note: 'GB/T 32907-2016 附录 A 单组示例' },
        { tag: 'gb32907', algorithm: 'SM4-CBC', params: 'key=0123456789abcdeffedcba9876543210;iv=0123456789abcdeffedcba9876543210', input_hex: '0123456789abcdeffedcba9876543210', expected_hex: '2677f46b09c122cc975533105bd4a22a', note: '工具自洽向量（sm-crypto CBC，IV=KEY）' },
        { tag: 'gb32905', algorithm: 'SM3', params: '', input_hex: '616263', expected_hex: '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0', note: 'GB/T 32905-2016 SM3("abc")' },
        { tag: 'fips197', algorithm: 'AES-128-ECB', params: 'key=000102030405060708090a0b0c0d0e0f', input_hex: '00112233445566778899aabbccddeeff', expected_hex: '69c4e0d86a7b0430d8cdb78070b4c55a', note: 'FIPS 197 附录 C.1' },
        { tag: 'fips180', algorithm: 'SHA-256', params: '', input_hex: '616263', expected_hex: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', note: 'FIPS 180-4 SHA-256("abc")' },
        { tag: 'fips180', algorithm: 'SHA-1', params: '', input_hex: '616263', expected_hex: 'a9993e364706816aba3e25717850c26c9cd0d89d', note: 'FIPS 180-4 SHA-1("abc")' },
        { tag: 'fips180', algorithm: 'MD5', params: '', input_hex: '616263', expected_hex: '900150983cd24fb0d6963f7d28e17f72', note: 'RFC 1321 MD5("abc")' },
        { tag: 'misc', algorithm: 'SM3-HMAC', params: 'key=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', input_hex: '616263', expected_hex: 'bc66c2faf16250fd3e0cf83c90edc1cb513fa90febf80d55fd05180c5576c87a', note: 'GB/T 15852.2 口径，双 SM3 实现交叉一致' },
        { tag: 'misc', algorithm: 'BASE64', params: 'direction=encode', input_hex: '616263', expected_hex: '59574a6a', note: '"abc" → "YWJj"（期望为 Base64 文本的 ASCII hex）' },
        { tag: 'misc', algorithm: 'SM2-VERIFY', params: 'pub=049db04895567a69a8664980c9c292db908a50bb624db3ff08bbdaadb1382b1403135a3c00bbbcbc60dfbb930fa5037dbb26aa5d49ad90860e82359441e4e9b4c1;hash=false;der=false', input_hex: '616263', expected_hex: 'b710f1ff37c2aae527bf619759369c79f6d24be5b1d718e82b2d71cc4e39a6bf03f809e1b4a240588d579e0e0457db5884cee09bf1cb662dcf61d691668e3272', note: 'sm-crypto 自洽向量（对原始消息 616263 签名）' },
        { tag: 'misc', algorithm: 'SM9-VERIFY', params: 'ppub=9f64080b3084f733e48aff4b41b565011ce0711c5e392cfb0ab1b6791b94c40829dba116152d1f786ce843ed24a3b573414d2177386a92dd8f14d65696ea5e3269850938abea0112b57329f447e3a0cbad3e2fdb1a77f335e89e1408d0ef1c2541e00a53dda532da1a7ce027b7a46f741006e85f5cdff0730e75c05fb4e3216d;id=Alice', input_hex: '4368696e65736520494253207374616e64617264', expected_hex: 'a6060daa6491c735225778c25885779d8ef506c7fdba4c93743c9b32c4a8c69d2d2fca8bc27d2e524b8caadba02b69e604d21e594fedf991902e6f993f2340f62922450248b81c07f59ca01cfd3c67a5b0eb9d549b0666dd649e0e42b8d7dcda', note: 'GM/T 0044.5 附录 A（Alice / Chinese IBS standard / 定 r）' }
    ];
}

// 按下拉选项取向量子集（all=全部）
function vdStdlibByTag(tag) {
    var all = vdStdlibVectors();
    if (!tag || tag === 'all') return all;
    return all.filter(function (v) { return v.tag === tag; });
}

// 标准向量库 → CSV 文本（载入后可继续编辑）
function vdStdlibCsv(tag) {
    var lines = ['algorithm,params,input_hex,expected_hex'];
    vdStdlibByTag(tag).forEach(function (v) { lines.push(v.algorithm + ',' + v.params + ',' + v.input_hex + ',' + v.expected_hex); });
    return lines.join('\n');
}

// ---------- 向量解析（CSV / JSON） ----------
// 显式选择格式（全站去自适应原则），不自动猜测
function vdParseCsv(text) {
    var lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
    var rows = [], headerSeen = false;
    for (var i = 0; i < lines.length; i++) {
        var line = lines[i].trim();
        if (!line) continue;
        var cols = line.split(',');
        if (!headerSeen) {
            var head = cols.map(function (c) { return c.trim().toLowerCase(); });
            if (head[0] === 'algorithm') {
                headerSeen = true;
                continue;
            }
            headerSeen = true; // 无表头：按模板 4 列顺序解释
        }
        if (cols.length < 4) {
            rows.push({ algorithm: cols[0] || '', params: cols[1] || '', input_hex: cols[2] || '', expected_hex: '', _err: '列数不足 4（CSV 模板：algorithm,params,input_hex,expected_hex）' });
            continue;
        }
        rows.push({ algorithm: cols[0].trim(), params: cols[1].trim(), input_hex: cols[2].trim().toLowerCase(), expected_hex: cols.slice(3).join(',').trim().toLowerCase() });
    }
    return rows;
}

function vdParseVectors(text, fmt) {
    if (fmt === 'json') {
        var arr;
        try {
            arr = JSON.parse(text);
        } catch (e) {
            throw new Error('JSON 解析失败：' + e.message);
        }
        if (!Array.isArray(arr)) throw new Error('JSON 须为对象数组 [{algorithm, params, input_hex, expected_hex}, …]');
        return arr.map(function (o, i) {
            return {
                algorithm: String(o.algorithm || '').trim(),
                params: o.params === undefined || o.params === null ? '' : (typeof o.params === 'object' ? JSON.stringify(o.params) : String(o.params).trim()),
                input_hex: String(o.input_hex || '').trim().toLowerCase(),
                expected_hex: String(o.expected_hex || '').trim().toLowerCase(),
                _err: o.algorithm ? '' : '第 ' + (i + 1) + ' 条缺 algorithm 字段'
            };
        });
    }
    return vdParseCsv(text);
}

// ---------- 单条执行（与 DOM 解耦，node 对拍走这里） ----------
async function vdExecRow(row) {
    var t0 = Date.now();
    if (row._err) return { pass: false, actual: '', error: row._err, ms: 0 };
    var alg = VD_ALGS[row.algorithm];
    if (!alg) {
        var keys = Object.keys(VD_ALGS).join(' / ');
        return { pass: false, actual: '', error: '未知算法标识 "' + row.algorithm + '"（支持：' + keys + '）', ms: 0 };
    }
    if (!row.input_hex) return { pass: false, actual: '', error: 'input_hex 为空', ms: 0 };
    if (!row.expected_hex) return { pass: false, actual: '', error: 'expected_hex 为空', ms: 0 };
    try {
        var r = await alg.exec(row);
        return { pass: !!r.pass, actual: r.actual, error: r.pass ? '' : '实际值与期望值不一致', ms: Date.now() - t0 };
    } catch (e) {
        return { pass: false, actual: '', error: e.message || String(e), ms: Date.now() - t0 };
    }
}

// ---------- 页面交互 ----------
var vdLastResults = null; // 本次执行结果（含向量与判定），供导出
var vdHistory = [];       // 校验记录（内存态）

function vdGetRadio(name, fallback) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : fallback;
}

async function vdRun() {
    var outEl = document.getElementById('vd-out');
    var text = document.getElementById('vd-in').value;
    if (!text.trim()) {
        outEl.innerHTML = '<div style="color:#6c757d;">粘贴向量（或先载入标准向量库）后点击"批量执行"</div>';
        return;
    }
    var rows;
    try {
        rows = vdParseVectors(text, vdGetRadio('vd-fmt', 'csv'));
    } catch (e) {
        outEl.innerHTML = '<div style="color:#d9534f;">❌ ' + (e.message || e) + '</div>';
        return;
    }
    if (!rows.length) {
        outEl.innerHTML = '<div style="color:#d9534f;">❌ 未解析到任何向量行</div>';
        return;
    }
    document.getElementById('vd-stat').innerHTML = '执行中（' + rows.length + ' 条）…';
    var t0 = Date.now();
    var results = [];
    for (var i = 0; i < rows.length; i++) {
        var r = await vdExecRow(rows[i]);
        r.row = rows[i];
        results.push(r);
    }
    var ms = Date.now() - t0;
    vdLastResults = { rows: results, ms: ms, time: new Date() };
    var nPass = results.filter(function (x) { return x.pass; }).length;
    var nFail = results.length - nPass;
    vdHistory.unshift({ time: vdLastResults.time.toLocaleTimeString(), total: results.length, pass: nPass, fail: nFail, ms: ms });
    if (vdHistory.length > 20) vdHistory.pop();
    vdRenderHistory();

    var statHtml = '<span style="color:#2b8a3e;">✅ 通过 ' + nPass + '</span>　' +
        '<span style="color:#d9534f;">❌ 失败 ' + nFail + '</span>　' +
        '<span style="color:#495057;">总数 ' + results.length + '</span>　' +
        '<span style="color:#495057;">耗时 ' + ms + ' ms</span>' +
        (nFail === 0 && results.length > 0 ? '　<b style="color:#2b8a3e;">全部通过</b>' : '');
    document.getElementById('vd-stat').innerHTML = statHtml;

    // 分片渲染（每片 300 行，防大批量卡死）
    outEl.innerHTML = '<div id="vd-table-holder"></div>';
    vdRenderChunk(results, 0, 300);
    showNotification('批量执行完成：' + nPass + '/' + results.length + ' 通过');
}

function vdEsc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function vdRenderChunk(results, start, size) {
    var holder = document.getElementById('vd-table-holder');
    if (!holder) return;
    var end = Math.min(results.length, start + size);
    var html = start === 0 ? '<table class="query-table"><thead><tr><th>#</th><th>算法</th><th>参数</th><th>输入</th><th>期望</th><th>实际</th><th>结果</th></tr></thead><tbody>' : '';
    for (var i = start; i < end; i++) {
        var r = results[i];
        var row = r.row;
        var cut = function (s) { s = String(s); return s.length > 64 ? s.slice(0, 64) + '…' : s; };
        var detId = 'vd-det-' + i;
        html += '<tr style="' + (r.pass ? '' : 'background:#fff3f3;') + '">' +
            '<td>' + (i + 1) + '</td>' +
            '<td>' + vdEsc(row.algorithm) + '</td>' +
            '<td style="font-size:11px;">' + vdEsc(cut(row.params) || '—') + '</td>' +
            '<td style="font-family:Consolas,monospace;">' + vdEsc(cut(row.input_hex)) + '</td>' +
            '<td style="font-family:Consolas,monospace;">' + vdEsc(cut(row.expected_hex)) + '</td>' +
            '<td style="font-family:Consolas,monospace;">' + vdEsc(cut(r.actual)) + '</td>' +
            '<td>' + (r.pass ? '<span style="color:#2b8a3e;">✅</span>' : '<span style="color:#d9534f;font-weight:bold;">❌</span>') + '</td></tr>';
        if (!r.pass) {
            html += '<tr id="' + detId + '" style="display:none;background:#fff3f3;"><td></td><td colspan="6" style="font-size:12px;color:#c92a2a;">' +
                '失败原因：' + vdEsc(r.error || '实际值与期望值不一致') +
                '<br>完整期望：' + vdEsc(row.expected_hex) +
                '<br>完整实际：' + vdEsc(r.actual || '（执行出错，无输出）') + '</td></tr>';
        }
    }
    html += '</tbody></table>';
    // 失败行展开要贴在结果表行后面：改为把详情并到同一张表里（上表已含详情行）
    if (start === 0) holder.innerHTML = html;
    else {
        var tmp = document.createElement('div');
        tmp.innerHTML = html;
        var tbl = tmp.querySelector('table');
        var srcTb = tbl.querySelector('tbody');
        var dstTb = holder.querySelector('tbody');
        while (srcTb.firstChild) dstTb.appendChild(srcTb.firstChild);
    }
    if (end < results.length) {
        setTimeout(function () { vdRenderChunk(results, end, size); }, 0);
    } else {
        // 渲染完挂失败行点击展开（事件委托）：失败结果行的下一行即详情行
        holder.querySelector('table').addEventListener('click', function (ev) {
            var tr = ev.target.closest('tr');
            if (!tr) return;
            var det = tr.nextElementSibling;
            if (det && det.id && det.id.indexOf('vd-det-') === 0) {
                det.style.display = det.style.display === 'none' ? '' : 'none';
            }
        });
    }
}

function vdToggleDetail(i) {
    var el = document.getElementById('vd-det-' + i);
    if (el) el.style.display = el.style.display === 'none' ? '' : 'none';
}

function vdLoadStdlib() {
    var sel = document.getElementById('vd-stdlib');
    var tag = sel ? sel.value : 'all';
    var vecs = vdStdlibByTag(tag);
    if (!vecs.length) { showNotification('该分组暂无向量'); return; }
    document.querySelector('input[name="vd-fmt"][value="csv"]').checked = true;
    document.getElementById('vd-in').value = vdStdlibCsv(tag);
    showNotification('已载入标准向量（' + vecs.length + ' 条）');
}

function vdClear() {
    document.getElementById('vd-in').value = '';
    document.getElementById('vd-out').innerHTML = '';
    document.getElementById('vd-stat').innerHTML = '';
    vdLastResults = null;
}

// ---------- 模板下载 ----------
function vdDownloadText(name, text) {
    var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { window.URL.revokeObjectURL(url); }, 1000);
}

function vdTplCsv() {
    vdDownloadText('向量模板.csv', vdStdlibCsv());
}

function vdTplJson() {
    var tpl = [];
    vdStdlibVectors().forEach(function (v) {
        // 模板保持 params 为字符串口径，与 CSV 完全一致，避免键名歧义
        tpl.push({ algorithm: v.algorithm, params: v.params, input_hex: v.input_hex, expected_hex: v.expected_hex });
    });
    vdDownloadText('向量模板.json', JSON.stringify(tpl, null, 2));
}

// ---------- 结果导出 ----------
function vdExportCsv() {
    if (!vdLastResults) { showNotification('请先执行一次校验'); return; }
    var lines = ['序号,算法,参数,输入hex,期望hex,实际hex,结果'];
    vdLastResults.rows.forEach(function (r, i) {
        var row = r.row;
        function esc(v) { return '"' + String(v).replace(/"/g, '""') + '"'; }
        lines.push([(i + 1), row.algorithm, esc(row.params), row.input_hex, row.expected_hex, r.actual, r.pass ? '通过' : '失败'].join(','));
    });
    vdDownloadText('校验结果.csv', lines.join('\n'));
}

function vdExportJson() {
    if (!vdLastResults) { showNotification('请先执行一次校验'); return; }
    var out = {
        time: vdLastResults.time.toISOString(),
        total: vdLastResults.rows.length,
        pass: vdLastResults.rows.filter(function (r) { return r.pass; }).length,
        ms: vdLastResults.ms,
        results: vdLastResults.rows.map(function (r) {
            return { algorithm: r.row.algorithm, params: r.row.params, input_hex: r.row.input_hex, expected_hex: r.row.expected_hex, actual: r.actual, pass: r.pass, error: r.error };
        })
    };
    vdDownloadText('校验结果.json', JSON.stringify(out, null, 2));
}

function vdRenderHistory() {
    var el = document.getElementById('vd-hist');
    if (!vdHistory.length) { el.innerHTML = '<div style="color:#868e96;">暂无记录（内存态，刷新后清空）</div>'; return; }
    var html = '<table class="query-table"><thead><tr><th>#</th><th>时间</th><th>总数</th><th>通过</th><th>失败</th><th>耗时</th></tr></thead><tbody>';
    vdHistory.forEach(function (h, i) {
        html += '<tr><td>' + (vdHistory.length - i) + '</td><td>' + h.time + '</td><td>' + h.total + '</td><td style="color:#2b8a3e;">' + h.pass +
            '</td><td style="color:' + (h.fail ? '#d9534f' : '#2b8a3e') + ';">' + h.fail + '</td><td>' + h.ms + ' ms</td></tr>';
    });
    html += '</tbody></table>';
    el.innerHTML = html;
}

// Node 对拍出口（页面内不生效）
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        VD_ALGS: VD_ALGS,
        vdParseParams: vdParseParams,
        vdParseCsv: vdParseCsv,
        vdParseVectors: vdParseVectors,
        vdExecRow: vdExecRow,
        vdStdlibVectors: vdStdlibVectors,
        vdStdlibCsv: vdStdlibCsv,
        vdHexToBytes: vdHexToBytes,
        vdBytesToHex: vdBytesToHex
    };
}
