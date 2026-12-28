'use strict';

// ============================================================
// 增强版编解码工具 - TLS / TLCP 密钥生成页（page-tlskey）
// 功能：
//   Section 1 主密钥：标准模式 master secret（RFC 5246 §8.1）与
//             EMS 扩展模式 extended master secret（RFC 7627）；
//   Section 2 会话密钥：key_block = PRF(master_secret, "key expansion", seed, L)
//             并按 RFC 5246 §6.3 顺序切分六段（TLCP GB/T 38636 沿用同一结构）。
// 依赖（须先于本文件加载）：
//   js/vendor/sm-crypto.js → window.smCrypto.sm3（字符串按 UTF-8、数组按字节，返回 64 位 hex）
//   js/app.js     → showNotification
//   js/mathops.js → moRadio（取单选组选中值）
// 算法口径（与任务描述的差异已按官方文档修正，见报告）：
//   1. PRF：TLS 1.2 PRF（RFC 5246 §5）P_hash(secret, seed) = HMAC(secret, A(1)+seed)‖HMAC(secret, A(2)+seed)‖…，
//      A(0)=seed，A(i)=HMAC(secret, A(i-1))；SM3 作为摘要时同结构（ipad 0x36 / opad 0x5c，块长 64 字节）。
//      仅做单摘要模式（TLS 1.0-1.1 的 MD5+SHA1 双摘要 PRF 不实现）。
//   2. 主密钥固定 48 字节（TLS 1.2 与 TLCP 均为 48）：
//      标准模式 MS = PRF(pre_master, "master secret", ClientRandom‖ServerRandom, 48)；
//      EMS 模式   MS = PRF(pre_master, "extended master secret", session_hash, 48)。
//   3. 会话密钥 seed 顺序：key_block = PRF(master_secret, "key expansion",
//      ServerRandom‖ClientRandom, L)——RFC 2246/4346/5246 三代规范均为 server 在前，
//      任务描述中的 Client 在前与规范不符，页面提供顺序切换单选（默认规范顺序，另设"反转"便于对照）。
//   4. 切分顺序（RFC 5246 §6.3）：client_write_MAC_key‖server_write_MAC_key‖
//      client_write_key‖server_write_key‖client_write_IV‖server_write_IV。
//   5. SHA-1/256/384 走浏览器 WebCrypto；SM3 与 HMAC-SM3 自实现（HMAC 结构参考 js/hmac.js 的
//      RFC 2104 口径，散列本体用 sm-crypto 的 sm3，块长 64 字节）。
// ============================================================

// ---------- 常量表 ----------

// 摘要算法元信息：WebCrypto 算法名 / 输出长度（字节）
var TLSK_ALG_META = {
    sm3:    { web: null,     len: 32, name: 'SM3' },
    sha1:   { web: 'SHA-1',  len: 20, name: 'SHA-1' },
    sha256: { web: 'SHA-256', len: 32, name: 'SHA-256' },
    sha384: { web: 'SHA-384', len: 48, name: 'SHA-384' }
};

// 预设套件 →（PRF 摘要, MAC 密钥长, 加密密钥长, IV 长），总长 = 2×(MAC+KEY+IV) = 128 字节
// （2×32 MAC + 2×16 密钥 + 2×16 IV；任务描述中的"96 字节"为其自身算式 2×16+2×16+2×32 的笔误）
var TLSK_SUITES = {
    sm4cbcsm3:    { alg: 'sm3',    mac: 32, key: 16, iv: 16, name: 'ECC_SM4_CBC_SM3（TLCP，MAC 32/密钥 16/IV 16）' },
    aes128sha256: { alg: 'sha256', mac: 32, key: 16, iv: 16, name: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256（MAC 32/密钥 16/IV 16）' }
};

// Section 1 最近一次算出的主密钥 hex（供"带入 Section 2"按钮使用）
var TLSK_LAST_MASTER = null;

// ---------- 纯函数区（浏览器 / Node 双端可跑，node 对拍用） ----------

// 清洗 Hex：去空白与常见分隔符，统一小写
function tlskCleanHex(str) {
    return String(str == null ? '' : str).replace(/[\s:,]/g, '').toLowerCase();
}

// Hex → Uint8Array；非法输入抛中文错误（显式声明 Hex 的字段不走自动猜测）
function tlskHexToBytes(hex) {
    var s = tlskCleanHex(hex);
    if (s === '') {
        throw new Error('Hex 输入为空');
    }
    if (!/^[0-9a-f]+$/.test(s) || s.length % 2 !== 0) {
        throw new Error('不是合法的 Hex（长度须为偶数且仅含 0-9 a-f，当前 ' + s.length + ' 位）');
    }
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) {
        out[i] = parseInt(s.substr(i * 2, 2), 16);
    }
    return out;
}

// Uint8Array → 小写 Hex
function tlskBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
        out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
}

// 拼接两段字节
function tlskConcat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

// SM3（Uint8Array 进出）：sm-crypto 的 sm3 对数组按字节处理、返回 64 位 hex；
// 传普通 Array（slice 拷贝）以对齐库的既有调用形态（参照 js/gmsm.js 用法）
function tlskSm3Bytes(bytes) {
    var digestHex = smCrypto.sm3(Array.prototype.slice.call(bytes));
    return tlskHexToBytes(digestHex);
}

// 统一摘要入口：sm3 走 sm-crypto，SHA 系列走 WebCrypto
async function tlskHash(alg, bytes) {
    if (alg === 'sm3') {
        return tlskSm3Bytes(bytes);
    }
    var meta = TLSK_ALG_META[alg];
    if (!meta || !meta.web) {
        throw new Error('不支持的摘要算法：' + alg);
    }
    return new Uint8Array(await crypto.subtle.digest(meta.web, bytes));
}

// HMAC-SM3 手工实现（RFC 2104 结构，SM3 块长 64 字节，ipad 0x36 / opad 0x5c）
function tlskHmacSm3(key, msg) {
    var k = Array.prototype.slice.call(key);
    if (k.length > 64) {
        // 密钥长于块长时先做一次 SM3 摘要（RFC 2104）
        k = Array.prototype.slice.call(tlskSm3Bytes(k));
    }
    var ipad = [];
    var opad = [];
    for (var i = 0; i < 64; i++) {
        var kb = i < k.length ? k[i] : 0;
        ipad.push(kb ^ 0x36);
        opad.push(kb ^ 0x5c);
    }
    var inner = tlskSm3Bytes(ipad.concat(Array.prototype.slice.call(msg)));
    return tlskSm3Bytes(opad.concat(Array.prototype.slice.call(inner)));
}

// 统一 HMAC 入口：sm3 自实现，SHA 系列 WebCrypto（importKey + sign，参考 js/hmac.js 口径）
async function tlskHmac(alg, key, msg) {
    if (alg === 'sm3') {
        return tlskHmacSm3(key, msg);
    }
    var meta = TLSK_ALG_META[alg];
    if (!meta || !meta.web) {
        throw new Error('不支持的摘要算法：' + alg);
    }
    var cryptoKey = await crypto.subtle.importKey(
        'raw', key, { name: 'HMAC', hash: { name: meta.web } }, false, ['sign']
    );
    return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, msg));
}

// TLS 1.2 PRF（RFC 5246 §5）：P_hash(secret, seed) = HMAC(secret, A(1)||seed)‖HMAC(secret, A(2)||seed)‖…
// A(0) = seed，A(i) = HMAC(secret, A(i-1))；secret/seed 均为字节数组，输出 len 字节
async function tlskPrf(alg, secret, seed, len) {
    if (!len || len < 1 || len > 1024) {
        throw new Error('输出长度需在 1 ~ 1024 字节之间');
    }
    var out = [];
    var a = seed; // A(0) = seed
    while (out.length < len) {
        a = await tlskHmac(alg, secret, a);          // A(i) = HMAC(secret, A(i-1))
        var input = tlskConcat(a, seed);
        var block = await tlskHmac(alg, secret, input); // T(i) = HMAC(secret, A(i)||seed)
        for (var j = 0; j < block.length; j++) {
            out.push(block[j]);
        }
    }
    return new Uint8Array(out.slice(0, len));
}

// label 字符串 → UTF-8 字节（"master secret" / "extended master secret" / "key expansion"）
function tlskLabelBytes(text) {
    return new TextEncoder().encode(text);
}

// 计算主密钥（固定 48 字节）。RFC 5246 §5：PRF(secret, label, seed) = P_hash(secret, label+seed)，
// label 必须拼在 seed 前面（UTF-8 字节）。
//   标准模式 seed = label("master secret") ‖ ClientRandom‖ServerRandom（RFC 5246 §8.1，client 在前）
//   EMS 模式   seed = label("extended master secret") ‖ session_hash（RFC 7627 §4）
async function tlskMasterBytes(prm, alg, mode, sessionHash, cr, sr) {
    if (mode === 'ems') {
        var emsSeed = tlskConcat(tlskLabelBytes('extended master secret'), sessionHash);
        return tlskPrf(alg, prm, emsSeed, 48);
    }
    var seed = tlskConcat(tlskLabelBytes('master secret'), tlskConcat(cr, sr));
    return tlskPrf(alg, prm, seed, 48);
}

// 计算会话密钥 key_block：seed = label("key expansion") ‖ Randoms。
// 顺序 sc=ServerRandom‖ClientRandom（RFC 2246/4346/5246 与 TLCP 口径，默认），
// cs=ClientRandom‖ServerRandom（SSL3 旧口径 / 便于与手工实现对照）
async function tlskKeyBlockBytes(master, alg, cr, sr, len, seedOrder) {
    var label = tlskLabelBytes('key expansion');
    var seed = seedOrder === 'cs' ? tlskConcat(cr, sr) : tlskConcat(sr, cr);
    return tlskPrf(alg, master, tlskConcat(label, seed), len);
}

// key_block 切分（RFC 5246 §6.3 顺序）：返回六段明细行
//   client_write_MAC_key‖server_write_MAC_key‖client_write_key‖server_write_key‖client_write_IV‖server_write_IV
function tlskSplitKeyBlock(block, macLen, keyLen, ivLen) {
    var plan = [
        { name: 'client_write_MAC_key', cn: '客户端 MAC 密钥', len: macLen },
        { name: 'server_write_MAC_key', cn: '服务端 MAC 密钥', len: macLen },
        { name: 'client_write_key', cn: '客户端加密密钥', len: keyLen },
        { name: 'server_write_key', cn: '服务端加密密钥', len: keyLen },
        { name: 'client_write_IV', cn: '客户端 IV', len: ivLen },
        { name: 'server_write_IV', cn: '服务端 IV', len: ivLen }
    ];
    var rows = [];
    var start = 0;
    for (var i = 0; i < plan.length; i++) {
        var len = plan[i].len;
        var hex = len > 0
            ? tlskBytesToHex(block.slice(start, start + len))
            : '';
        rows.push({
            name: plan[i].name,
            cn: plan[i].cn,
            start: start,
            len: len,
            hex: hex
        });
        start += len;
    }
    return rows;
}

// ---------- 页面函数区 ----------

// 统一错误出口：结果区显示 ❌ 消息 + 弹通知
function tlskShowError(resultId, err) {
    var msg = err && err.message ? err.message : String(err);
    var el = document.getElementById(resultId);
    if (el) {
        el.textContent = '❌ ' + msg;
    }
    showNotification(msg);
}

// 读取 Hex 输入框并解析为字节（what 用于错误提示定位字段）
function tlskHexField(id, what) {
    var raw = document.getElementById(id).value;
    if (tlskCleanHex(raw) === '') {
        throw new Error('请输入' + what);
    }
    return tlskHexToBytes(raw);
}

// 校验随机数必须恰好 32 字节（TLS 1.2 与 TLCP 的 random 均为 32 字节）
function tlskRequireRandom32(id, what) {
    var bytes = tlskHexField(id, what);
    if (bytes.length !== 32) {
        throw new Error(what + ' 必须是 32 字节（64 位 Hex），当前 ' + bytes.length + ' 字节');
    }
    return bytes;
}

// Section 1：计算主密钥（标准 / EMS）
async function tlskMsRun() {
    var outId = 'tlsk-ms-result';
    try {
        var prm = tlskHexField('tlsk-premaster', '预主密钥');
        var cr = tlskRequireRandom32('tlsk-cr1', 'Client Random');
        var sr = tlskRequireRandom32('tlsk-sr1', 'Server Random');
        var alg = moRadio('tlsk-ms-alg') || 'sha256';
        var mode = moRadio('tlsk-ms-mode') || 'std';
        var meta = TLSK_ALG_META[alg];

        var seed;
        var seedDesc;
        if (mode === 'ems') {
            seed = tlskHexField('tlsk-session-hash', 'session_hash');
            if (seed.length !== meta.len) {
                throw new Error('session_hash 长度须等于摘要输出长度（' + meta.name + ' 为 ' + meta.len + ' 字节），当前 ' + seed.length + ' 字节');
            }
            seedDesc = 'session_hash（' + seed.length + ' 字节，握手 transcript 至 ClientKeyExchange 的摘要）';
        } else {
            seed = tlskConcat(cr, sr);
            seedDesc = 'ClientRandom‖ServerRandom（64 字节）';
        }

        var ms = await tlskMasterBytes(prm, alg, mode, seed, cr, sr);
        var msHex = tlskBytesToHex(ms);
        TLSK_LAST_MASTER = msHex;

        document.getElementById(outId).textContent =
            msHex + '\n——\n模式：' + (mode === 'ems' ? 'EMS（extended master secret，RFC 7627）' : '标准（master secret，RFC 5246 §8.1）')
            + ' / 摘要：' + meta.name + ' / 输出：48 字节\nseed：' + seedDesc;
        showNotification('主密钥计算完成（48 字节，已可带入下方会话密钥区）');
    } catch (e) {
        tlskShowError(outId, e);
    }
}

// Section 1 模式切换：仅 EMS 显示 session_hash 输入行
function tlskMsModeChanged() {
    var isEms = moRadio('tlsk-ms-mode') === 'ems';
    document.getElementById('tlsk-session-row').style.display = isEms ? '' : 'none';
}

// 把 Section 1 算出的主密钥带入 Section 2 输入框
function tlskCarryMaster() {
    if (!TLSK_LAST_MASTER) {
        showNotification('请先在上方"主密钥"区完成一次计算');
        return;
    }
    document.getElementById('tlsk-master').value = TLSK_LAST_MASTER;
    showNotification('已带入 Section 1 主密钥');
}

// Section 2：套件预设切换 → 同步摘要单选与三段长度（自定义套件不覆盖用户数值）
function tlskSuiteChanged() {
    var suite = moRadio('tlsk-suite') || 'sm4cbcsm3';
    if (!TLSK_SUITES[suite]) {
        return; // 自定义：摘要与长度均由用户手填
    }
    var cfg = TLSK_SUITES[suite];
    document.getElementById('tlsk-mac-len').value = cfg.mac;
    document.getElementById('tlsk-key-len').value = cfg.key;
    document.getElementById('tlsk-iv-len').value = cfg.iv;
    var radio = document.querySelector('input[name="tlsk-kb-alg"][value="' + cfg.alg + '"]');
    if (radio) {
        radio.checked = true;
    }
    tlskUpdateTotal();
}

// 三段长度联动刷新总长度提示
function tlskUpdateTotal() {
    var mac = parseInt(document.getElementById('tlsk-mac-len').value, 10) || 0;
    var key = parseInt(document.getElementById('tlsk-key-len').value, 10) || 0;
    var iv = parseInt(document.getElementById('tlsk-iv-len').value, 10) || 0;
    var total = 2 * (mac + key + iv);
    var el = document.getElementById('tlsk-kb-total');
    if (el) {
        el.textContent = '本次将派生 key_block = 2×(' + mac + '+' + key + '+' + iv + ') = ' + total + ' 字节';
    }
}

// 读取三段长度输入（正整数上限 128，防止误填出天文数字）
function tlskLenField(id, what) {
    var v = parseInt(document.getElementById(id).value, 10);
    if (isNaN(v) || v < 0 || v > 128) {
        throw new Error(what + ' 需为 0 ~ 128 之间的整数');
    }
    return v;
}

// Section 2：计算会话密钥 key_block 并切分
async function tlskKbRun() {
    var outId = 'tlsk-kb-result';
    var tableId = 'tlsk-kb-split';
    try {
        var master = tlskHexField('tlsk-master', '主密钥');
        if (master.length !== 48) {
            throw new Error('主密钥（master_secret）必须是 48 字节（96 位 Hex），当前 ' + master.length + ' 字节');
        }
        var cr = tlskRequireRandom32('tlsk-cr2', 'Client Random');
        var sr = tlskRequireRandom32('tlsk-sr2', 'Server Random');
        var alg = moRadio('tlsk-kb-alg') || 'sm3';
        var seedOrder = moRadio('tlsk-kb-order') || 'sc';
        var macLen = tlskLenField('tlsk-mac-len', 'MAC 密钥长');
        var keyLen = tlskLenField('tlsk-key-len', '加密密钥长');
        var ivLen = tlskLenField('tlsk-iv-len', 'IV 长');
        var total = 2 * (macLen + keyLen + ivLen);
        if (total < 1 || total > 1024) {
            throw new Error('key_block 总长需在 1 ~ 1024 字节之间（当前 ' + total + ' 字节）');
        }

        var block = await tlskKeyBlockBytes(master, alg, cr, sr, total, seedOrder);
        var rows = tlskSplitKeyBlock(block, macLen, keyLen, ivLen);

        document.getElementById(outId).textContent =
            tlskBytesToHex(block) + '\n——\nkey_block = PRF(master_secret, "key expansion", seed, ' + total + ' 字节)\n'
            + '摘要：' + TLSK_ALG_META[alg].name
            + ' / seed：' + (seedOrder === 'cs' ? 'ClientRandom‖ServerRandom（反转顺序，仅对照用）' : 'ServerRandom‖ClientRandom（RFC 5246 §6.3）');
        showNotification('会话密钥派生完成（key_block ' + total + ' 字节）');

        // 切分明细表（cron 页同款 query-table，动态 innerHTML 生成）
        var html = '<thead><tr><th style="width:44px;">序号</th><th style="width:190px;">字段</th>'
            + '<th style="width:120px;">字节范围</th><th style="width:70px;">长度</th><th>Hex</th></tr></thead><tbody>';
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            html += '<tr><th>' + (i + 1) + '</th>'
                + '<td>' + r.name + '（' + r.cn + '）</td>'
                + '<td>' + r.start + ' ~ ' + (r.start + r.len - 1) + '</td>'
                + '<td>' + r.len + ' 字节</td>'
                + '<td>' + (r.len > 0 ? r.hex : '—（本套件无此段）') + '</td></tr>';
        }
        html += '</tbody>';
        document.getElementById(tableId).innerHTML = html;
    } catch (e) {
        tlskShowError(outId, e);
        document.getElementById(tableId).innerHTML = '';
    }
}

// 清空两节全部输入与结果
function tlskClearAll() {
    var ids = ['tlsk-premaster', 'tlsk-cr1', 'tlsk-sr1', 'tlsk-session-hash', 'tlsk-ms-result',
        'tlsk-master', 'tlsk-cr2', 'tlsk-sr2', 'tlsk-kb-result'];
    for (var i = 0; i < ids.length; i++) {
        var el = document.getElementById(ids[i]);
        if (el) {
            el.value = '';
        }
    }
    TLSK_LAST_MASTER = null;
    document.getElementById('tlsk-kb-split').innerHTML = '';
    tlskUpdateTotal();
    showNotification('已清空 TLS/TLCP 密钥页');
}

// Node 环境导出纯函数（浏览器中 module 未定义，此块自动跳过，便于对拍自测）
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        TLSK_ALG_META: TLSK_ALG_META,
        TLSK_SUITES: TLSK_SUITES,
        tlskCleanHex: tlskCleanHex,
        tlskHexToBytes: tlskHexToBytes,
        tlskBytesToHex: tlskBytesToHex,
        tlskConcat: tlskConcat,
        tlskSm3Bytes: tlskSm3Bytes,
        tlskHash: tlskHash,
        tlskHmacSm3: tlskHmacSm3,
        tlskHmac: tlskHmac,
        tlskPrf: tlskPrf,
        tlskLabelBytes: tlskLabelBytes,
        tlskMasterBytes: tlskMasterBytes,
        tlskKeyBlockBytes: tlskKeyBlockBytes,
        tlskSplitKeyBlock: tlskSplitKeyBlock
    };
}
