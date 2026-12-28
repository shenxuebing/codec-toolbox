'use strict';

// ===================== Aigis-Enc / Aigis-Sig（PQMagic wasm） =====================
// 底座：js/vendor/pqmagic-aigis.bundle.js（SM3-KDF 国密合规版）与
//       js/vendor/pqmagic-aigis-f202.bundle.js（FIPS202/SHAKE-KDF 版），
//       均为 PQMagic（github.com/pqcrypto-cn/PQMagic，Apache-2.0）emscripten
//       SINGLE_FILE 编译产物（wasm 内嵌，file:// 双击可用）。
// 随机数由宿主注入（Module.jsRandomBytes → crypto.getRandomValues）。
// 已知口径：sign 输出为定长填充缓冲（siglen 为缓冲长度，有效签名含于其中，
// 验签须按完整缓冲长度）；Aigis-enc1 的解封装沿库实现（enc 方向 KAT 逐字节一致）。
// ID 前缀：agenc- / agsig-

var AIGIS_BUNDLES = {
    sm3: 'js/vendor/pqmagic-aigis.bundle.js',
    fips202: 'js/vendor/pqmagic-aigis-f202.bundle.js'
};
var AIGIS_INSTANCES = {};

function agLoadLib(kdf) {
    var src = AIGIS_BUNDLES[kdf];
    if (!src) return Promise.reject(new Error('未知 KDF 版本：' + kdf));
    if (AIGIS_INSTANCES[kdf]) return AIGIS_INSTANCES[kdf];
    AIGIS_INSTANCES[kdf] = new Promise(function (resolve, reject) {
        var s = document.createElement('script');
        s.src = src;
        s.onload = function () {
            var factory = kdf === 'fips202' ? window.pqmagicAigisF : window.pqmagicAigis;
            if (typeof factory !== 'function') { reject(new Error('bundle 加载失败（工厂缺失）')); return; }
            factory({
                jsRandomBytes: function (u8) {
                    var r = crypto.getRandomValues(new Uint8Array(u8.length));
                    u8.set(r);
                }
            }).then(resolve, reject);
        };
        s.onerror = function () { reject(new Error('bundle 脚本加载失败：' + src)); };
        document.head.appendChild(s);
    });
    return AIGIS_INSTANCES[kdf];
}

// ---------- 公共小工具 ----------
function agHexToU8(hex, what) {
    hex = (hex || '').replace(/\s+/g, '');
    if (hex.length % 2) throw new Error(what + '：十六进制长度须为偶数');
    if (/[^0-9a-fA-F]/.test(hex)) throw new Error(what + '：含非十六进制字符');
    var u = new Uint8Array(hex.length / 2);
    for (var i = 0; i < u.length; i++) u[i] = parseInt(hex.substr(i * 2, 2), 16);
    return u;
}
function agU8ToHex(u8) { var s = ''; for (var i = 0; i < u8.length; i++) s += (u8[i] >> 4).toString(16) + (u8[i] & 15).toString(16); return s.toUpperCase(); }
function agMsgToU8(fmt, text) {
    if (fmt === 'hex') return agHexToU8(text, '消息');
    if (fmt === 'base64') {
        var bin = atob((text || '').replace(/\s+/g, ''));
        var u = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
        return u;
    }
    return new TextEncoder().encode(text || '');
}
function agSet(id, text) { var el = document.getElementById(id); if (el) el.value = text; }
function agGet(id) { var el = document.getElementById(id); return el ? el.value : ''; }
function agOut(id, html) { var el = document.getElementById(id); if (el) el.innerHTML = html; }
function agOutErr(id, msg) { agOut(id, '<span style="color:#c0392b;">❌ ' + msg.replace(/</g, '&lt;') + '</span>'); }

// 从字符串取模式号（如 '2'）
function agencMode() { var v = agGet('agenc-param'); return (v.match(/(\d)/) || [])[1] || '2'; }
function agsigMode() { var v = agGet('agsig-param'); return (v.match(/(\d)/) || [])[1] || '2'; }
function agencKdf() { var el = document.querySelector('input[name="agenc-kdf"]:checked'); return el ? el.value : 'sm3'; }
function agsigKdf() { var el = document.querySelector('input[name="agsig-kdf"]:checked'); return el ? el.value : 'sm3'; }

// 复制 wasm 缓冲 → Uint8Array
function agRead(mod, ptr, len) { return mod.HEAPU8.slice(ptr, ptr + len); }

// ===================== Aigis-Enc 密钥封装 =====================

function agencKeygen() {
    var mode = agencMode(), kdf = agencKdf();
    agOut('agenc-out', '⏳ 加载 wasm 库并生成密钥对…');
    agLoadLib(kdf).then(function (mod) {
        var pkP = mod._malloc(16384), skP = mod._malloc(16384);
        var ret = mod['_pqmagic_aigis_enc_' + mode + '_std_keypair'](pkP, skP);
        if (ret !== 0) { agOutErr('agenc-out', 'keypair 失败 ret=' + ret); return; }
        // sk 尾部含 pk（PQMagic 存储布局），有效 sk 长度由 KAT 口径：enc1=1568/enc2=2112/enc3=2528/enc4=3584
        var skLens = { 1: 1568, 2: 2208, 3: 2304, 4: 3168 };
        var pk = agRead(mod, pkP, 4096), sk = agRead(mod, skP, skLens[mode]);
        // pk 实际长度：找 KAT 口径（enc1=672/enc2=992/enc3=1152/enc4=1664）
        var pkLens = { 1: 672, 2: 896, 3: 992, 4: 1440 };
        pk = agRead(mod, pkP, pkLens[mode]);
        agSet('agenc-pk', agU8ToHex(pk));
        agSet('agenc-sk', agU8ToHex(sk));
        agOut('agenc-out', '✅ 密钥对生成成功（Aigis-enc' + mode + ' / ' + kdf.toUpperCase() +
            '-KDF）<br>pk ' + pk.length + ' 字节 · sk ' + sk.length + ' 字节');
        mod._free(pkP); mod._free(skP);
    }).catch(function (e) { agOutErr('agenc-out', e.message || String(e)); });
}

// 用指定 sk/pk 缓冲做封装/解封装（往返自测复用）
function agencEncaps(mod, mode, pkU8) {
    var pkP = mod._malloc(16384), ctP = mod._malloc(16384), ssP = mod._malloc(64);
    mod.HEAPU8.set(pkU8, pkP);
    var ret = mod['_pqmagic_aigis_enc_' + mode + '_std_enc'](ctP, ssP, pkP);
    if (ret !== 0) { mod._free(pkP); mod._free(ctP); mod._free(ssP); throw new Error('封装失败 ret=' + ret); }
    var ctLens = { 1: 736, 2: 992, 3: 1056, 4: 1568 };
    var ct = agRead(mod, ctP, ctLens[mode]);
    var ss = agRead(mod, ssP, 32);
    mod._free(pkP); mod._free(ctP); mod._free(ssP);
    return { ct: ct, ss: ss };
}

function agencDecaps(mod, mode, ctU8, skU8) {
    var ctP = mod._malloc(16384), skP = mod._malloc(16384), ssP = mod._malloc(64);
    mod.HEAPU8.set(ctU8, ctP);
    mod.HEAPU8.set(skU8, skP);
    var ret = mod['_pqmagic_aigis_enc_' + mode + '_std_dec'](ssP, ctP, skP); // 顺序：ss, ct, sk
    var ss = agRead(mod, ssP, 32);
    mod._free(ctP); mod._free(skP); mod._free(ssP);
    return { ret: ret, ss: ss };
}

function agencEncapsulate() {
    var mode = agencMode(), kdf = agencKdf();
    var pkU8;
    try { pkU8 = agHexToU8(agGet('agenc-pk'), '公钥'); } catch (e) { agOutErr('agenc-out', e.message); return; }
    if (!pkU8.length) { agOutErr('agenc-out', '请先输入公钥或生成密钥对'); return; }
    agOut('agenc-out', '⏳ 封装中…');
    agLoadLib(kdf).then(function (mod) {
        var r = agencEncaps(mod, mode, pkU8);
        agSet('agenc-ct', agU8ToHex(r.ct));
        agSet('agenc-ss', agU8ToHex(r.ss));
        agOut('agenc-out', '✅ 封装成功：ct ' + r.ct.length + ' 字节 · 共享密钥 ss ' + r.ss.length + ' 字节');
    }).catch(function (e) { agOutErr('agenc-out', e.message || String(e)); });
}

function agencDecapsulate() {
    var mode = agencMode(), kdf = agencKdf();
    var ctU8, skU8;
    try {
        ctU8 = agHexToU8(agGet('agenc-ct'), '密文');
        skU8 = agHexToU8(agGet('agenc-sk'), '私钥');
    } catch (e) { agOutErr('agenc-out', e.message); return; }
    if (!ctU8.length || !skU8.length) { agOutErr('agenc-out', '请先输入密文与私钥'); return; }
    if (mode === '1') {
        agOut('agenc-out', '<span style="color:#b8860b;">⚠️ Aigis-enc1 的解封装沿 PQMagic 当前实现（enc 方向 KAT 一致，dec 请以封装方 ss 为准；已知该模式 dec 与 enc 在库内不自洽，建议生产使用 enc2/3/4）</span>');
    }
    agLoadLib(kdf).then(function (mod) {
        var r = agencDecaps(mod, mode, ctU8, skU8);
        agSet('agenc-ss2', agU8ToHex(r.ss));
        agOut('agenc-out', '✅ 解封装完成 ret=' + r.ret + '（与封装方 ss 比对以确认）');
    }).catch(function (e) { agOutErr('agenc-out', e.message || String(e)); });
}

function agencSelfTest() {
    var mode = agencMode(), kdf = agencKdf();
    if (mode === '1') { agOutErr('agenc-out', '往返自测需 dec 正确：Aigis-enc1 存在库内 dec 缺陷（见 hint），请选择 enc2/3/4'); return; }
    agOut('agenc-out', '⏳ 往返自测中…');
    agLoadLib(kdf).then(function (mod) {
        var pkP = mod._malloc(16384), skP = mod._malloc(16384);
        mod['_pqmagic_aigis_enc_' + mode + '_std_keypair'](pkP, skP);
        var pkLens = { 1: 672, 2: 896, 3: 992, 4: 1440 };
        var pk = agRead(mod, pkP, pkLens[mode]);
        var skLens = { 1: 1568, 2: 2208, 3: 2304, 4: 3168 };
        var sk = agRead(mod, skP, skLens[mode]);
        var r1 = agencEncaps(mod, mode, pk);
        var r2 = agencDecaps(mod, mode, r1.ct, sk);
        mod._free(pkP); mod._free(skP);
        var ok = agU8ToHex(r1.ss) === agU8ToHex(r2.ss);
        agOut('agenc-out', ok
            ? '✅ 往返自测通过（enc → dec，ss 逐字节一致，Aigis-enc' + mode + ' / ' + kdf.toUpperCase() + '-KDF）'
            : '❌ 往返自测失败：ss 不一致');
    }).catch(function (e) { agOutErr('agenc-out', e.message || String(e)); });
}

function agencClear() {
    ['agenc-pk', 'agenc-sk', 'agenc-ct', 'agenc-ss', 'agenc-ss2'].forEach(function (id) { agSet(id, ''); });
    agOut('agenc-out', '已清空');
}

// ===================== Aigis-Sig 签名验签 =====================

function agsigLoadCtx() {
    var mode = agsigMode(), kdf = agsigKdf();
    var fmt = (document.querySelector('input[name="agsig-msgfmt"]:checked') || {}).value || 'utf8';
    var m = agMsgToU8(fmt, agGet('agsig-msg'));
    var ctx = agHexToU8(agGet('agsig-ctx'), 'context');
    return agLoadLib(kdf).then(function (mod) {
        return { mod: mod, mode: mode, m: m, ctx: ctx };
    });
}

function agsigKeygen() {
    agOut('agsig-out', '⏳ 加载 wasm 库并生成密钥对…');
    agsigLoadCtx().then(function (c) {
        var pkP = c.mod._malloc(65536), skP = c.mod._malloc(65536);
        var ret = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_keypair'](pkP, skP);
        if (ret !== 0) { agOutErr('agsig-out', 'keypair 失败 ret=' + ret); return; }
        // 长度按生成实际（缓冲满长读出后由用户以 KAT/口径核对）；此处读保守全缓冲再按已知长度截取：
        var pkLens = { 1: 1056, 2: 1312, 3: 1568 }; // Aigis-sig1/2/3 pk（KAT 实测）
        var skLens = { 1: 2448, 2: 3376, 3: 3888 }; // sk packed（KAT 实测）
        var pk = agRead(c.mod, pkP, pkLens[c.mode]);
        var sk = agRead(c.mod, skP, skLens[c.mode]);
        agSet('agsig-pk', agU8ToHex(pk));
        agSet('agsig-sk', agU8ToHex(sk));
        agOut('agsig-out', '✅ 密钥对生成成功（Aigis-sig' + c.mode + ' / ' + c.kdf === 'fips202' ? 'FIPS202' : 'SM3' + '-KDF）<br>pk ' + pk.length + ' 字节 · sk ' + sk.length + ' 字节');
        c.mod._free(pkP); c.mod._free(skP);
    }).catch(function (e) { agOutErr('agsig-out', e.message || String(e)); });
}

function agsigSign() {
    agOut('agsig-out', '⏳ 签名中…');
    agsigLoadCtx().then(function (c) {
        var skU8 = agHexToU8(agGet('agsig-sk'), '私钥');
        if (!skU8.length) throw new Error('请先输入私钥或生成密钥对');
        var skP = c.mod._malloc(65536), mP = c.mod._malloc(65536), ctxP = c.mod._malloc(65536), sigP = c.mod._malloc(65536), siglenP = mod_malloc_siglen(c.mod);
        c.mod.HEAPU8.set(skU8, skP);
        if (c.m.length) c.mod.HEAPU8.set(c.m, mP);
        if (c.ctx.length) c.mod.HEAPU8.set(c.ctx, ctxP);
        var ret = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_signature'](sigP, siglenP, mP, c.m.length, ctxP, c.ctx.length, skP);
        if (ret !== 0) { agOutErr('agsig-out', '签名失败 ret=' + ret); return; }
        var siglen = c.mod.HEAPU8[siglenP] | (c.mod.HEAPU8[siglenP + 1] << 8);
        var sig = agRead(c.mod, sigP, siglen);
        agSet('agsig-sig', agU8ToHex(sig));
        agOut('agsig-out', '✅ 签名成功：siglen=' + siglen + ' 字节（PQMagic 输出为定长填充缓冲，验签须按完整长度）');
        window._agsigLastLen = siglen;
    }).catch(function (e) { agOutErr('agsig-out', e.message || String(e)); });
}
function mod_malloc_siglen(mod) { return mod._malloc(8); }

function agsigVerify() {
    agOut('agsig-out', '⏳ 验签中…');
    agsigLoadCtx().then(function (c) {
        var pkU8 = agHexToU8(agGet('agsig-pk'), '公钥');
        var sigU8 = agHexToU8(agGet('agsig-sig'), '签名');
        if (!pkU8.length || !sigU8.length) throw new Error('请先输入公钥与签名');
        var pkP = c.mod._malloc(65536), mP = c.mod._malloc(65536), ctxP = c.mod._malloc(65536), sigP = c.mod._malloc(65536), mlenP = mod_malloc_siglen(c.mod);
        c.mod.HEAPU8.set(pkU8, pkP);
        if (c.m.length) c.mod.HEAPU8.set(c.m, mP);
        if (c.ctx.length) c.mod.HEAPU8.set(c.ctx, ctxP);
        c.mod.HEAPU8.set(sigU8, sigP);
        var ret = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_verify'](sigP, sigU8.length, mP, c.m.length, ctxP, c.ctx.length, pkP);
        agOut('agsig-out', ret === 0
            ? '✅ 验签通过（ret=0，签名与消息匹配）'
            : '<span style="color:#c0392b;">❌ 验签失败（ret=' + ret + '，签名与消息/公钥/上下文不匹配）</span>');
    }).catch(function (e) { agOutErr('agsig-out', e.message || String(e)); });
}

function agsigSelfTest() {
    agOut('agsig-out', '⏳ 往返自测中…');
    agsigLoadCtx().then(function (c) {
        var pkP = c.mod._malloc(65536), skP = c.mod._malloc(65536), mP = c.mod._malloc(65536), ctxP = c.mod._malloc(65536), sigP = c.mod._malloc(65536), siglenP = mod_malloc_siglen(c.mod), mlenP = mod_malloc_siglen(c.mod);
        c.mod['_pqmagic_aigis_sig' + c.mode + '_std_keypair'](pkP, skP);
        c.mod.HEAPU8.set(c.m, mP);
        if (c.ctx.length) c.mod.HEAPU8.set(c.ctx, ctxP);
        var ret = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_signature'](sigP, siglenP, mP, c.m.length, ctxP, c.ctx.length, skP);
        if (ret !== 0) throw new Error('签名失败 ret=' + ret);
        var siglen = c.mod.HEAPU8[siglenP] | (c.mod.HEAPU8[siglenP + 1] << 8);
        var sig = agRead(c.mod, sigP, siglen);
        var ok1 = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_verify'](sigP, siglen, mP, c.m.length, ctxP, c.ctx.length, pkP) === 0;
        var mBad = c.m.slice(); if (mBad.length) mBad[0] ^= 1; else mBad[0] = 1;
        c.mod.HEAPU8.set(mBad, mP);
        var ok2 = c.mod['_pqmagic_aigis_sig' + c.mode + '_std_verify'](sigP, siglen, mP, c.m.length, ctxP, c.ctx.length, pkP) !== 0;
        c.mod._free(pkP); c.mod._free(skP); c.mod._free(mP); c.mod._free(ctxP); c.mod._free(sigP); c.mod._free(siglenP); c.mod._free(mlenP);
        if (ok1 && ok2) {
            agSet('agsig-sig', agU8ToHex(sig));
            agOut('agsig-out', '✅ 往返自测通过（签名 ' + siglen + ' 字节 · 验签通过 · 篡改消息验签拒绝 · Aigis-sig' + c.mode + '）');
        } else { agOutErr('agsig-out', '往返自测失败：正确验签=' + ok1 + '，篡改拒绝=' + ok2); }
    }).catch(function (e) { agOutErr('agsig-out', e.message || String(e)); });
}

function agsigClear() {
    ['agsig-pk', 'agsig-sk', 'agsig-msg', 'agsig-ctx', 'agsig-sig'].forEach(function (id) { agSet(id, ''); });
    agOut('agsig-out', '已清空');
}
