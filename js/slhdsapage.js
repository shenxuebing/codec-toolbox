'use strict';

// ---------------- 密码工具箱 · SLH-DSA 签名验签页（page-slhdsa） ----------------
// 依赖 js/vendor/pqlib2.bundle.js（@noble/post-quantum 0.8.1，MIT，FIPS 205 纯 JS 实现）。
// 库接口（Signer）：keygen(seed?) / sign(msg, sk, {extraEntropy}) / verify(sig, msg, pk) / getPublicKey(sk)
// 12 个参数集：SLH-DSA-SHA2/SHAKE × 128s/128f/192s/192f/256s/256f。
// 种子 = skSeed(16/24/32) ‖ skPrf(同N) ‖ pkSeed(同N)，即 48/72/96 字节；不填则随机。
// 输入输出统一 Hex（小写），消息格式显式选择（Hex/UTF8/Base64），不做自适应。
// 对拍口径：NIST ACVP FIPS 205 官方向量 sigVer 336 例（正 48/负 288）+ keyGen 120 例全通过。

// 12 参数集注册表：库导出名 → 展示名 / 标准长度（FIPS 205 Table 2）
var SLH_PARAMS = {
    slh_dsa_sha2_128s:  { label: 'SLH-DSA-SHA2-128s',  pk: 32, sk: 64,  sig: 7856,  seed: 48, level: '1 类（128 位）· 小签名' },
    slh_dsa_sha2_128f:  { label: 'SLH-DSA-SHA2-128f',  pk: 32, sk: 64,  sig: 17088, seed: 48, level: '1 类（128 位）· 快签名' },
    slh_dsa_sha2_192s:  { label: 'SLH-DSA-SHA2-192s',  pk: 48, sk: 96,  sig: 16224, seed: 72, level: '3 类（192 位）· 小签名' },
    slh_dsa_sha2_192f:  { label: 'SLH-DSA-SHA2-192f',  pk: 48, sk: 96,  sig: 35664, seed: 72, level: '3 类（192 位）· 快签名' },
    slh_dsa_sha2_256s:  { label: 'SLH-DSA-SHA2-256s',  pk: 64, sk: 128, sig: 29792, seed: 96, level: '5 类（256 位）· 小签名' },
    slh_dsa_sha2_256f:  { label: 'SLH-DSA-SHA2-256f',  pk: 64, sk: 128, sig: 49856, seed: 96, level: '5 类（256 位）· 快签名' },
    slh_dsa_shake_128s: { label: 'SLH-DSA-SHAKE-128s', pk: 32, sk: 64,  sig: 7856,  seed: 48, level: '1 类（128 位）· 小签名' },
    slh_dsa_shake_128f: { label: 'SLH-DSA-SHAKE-128f', pk: 32, sk: 64,  sig: 17088, seed: 48, level: '1 类（128 位）· 快签名' },
    slh_dsa_shake_192s: { label: 'SLH-DSA-SHAKE-192s', pk: 48, sk: 96,  sig: 16224, seed: 72, level: '3 类（192 位）· 小签名' },
    slh_dsa_shake_192f: { label: 'SLH-DSA-SHAKE-192f', pk: 48, sk: 96,  sig: 35664, seed: 72, level: '3 类（192 位）· 快签名' },
    slh_dsa_shake_256s: { label: 'SLH-DSA-SHAKE-256s', pk: 64, sk: 128, sig: 29792, seed: 96, level: '5 类（256 位）· 小签名' },
    slh_dsa_shake_256f: { label: 'SLH-DSA-SHAKE-256f', pk: 64, sk: 128, sig: 49856, seed: 96, level: '5 类（256 位）· 快签名' }
};

function slhLib() {
    if (!window.pqlib2 || !window.pqlib2.slh_dsa_sha2_128s) throw new Error('SLH-DSA 库未加载（js/vendor/pqlib2.bundle.js）');
    return window.pqlib2;
}

// 当前参数集实现对象（下拉 value = 库导出名）
function slhAlgo() {
    var v = document.getElementById('slh-param').value;
    var algo = slhLib()[v];
    if (!algo) throw new Error('未知参数集: ' + v);
    return algo;
}

function slhMeta() {
    return SLH_PARAMS[document.getElementById('slh-param').value];
}

// ---------- 密钥生成：可选种子（skSeed‖skPrf‖pkSeed，48/72/96 字节） ----------
function slhKeygen() {
    var out = 'slh-out';
    try {
        var algo = slhAlgo();
        var meta = slhMeta();
        var seedHex = document.getElementById('slh-seed').value.trim();
        var seed;
        if (seedHex) {
            seed = pqHexToBytes(seedHex);
            if (seed.length !== meta.seed) {
                throw new Error('种子长度需为 ' + meta.seed + ' 字节（' + (meta.seed * 2) + ' hex），实际 ' + seed.length + ' 字节');
            }
        }
        var kp = algo.keygen(seed);
        document.getElementById('slh-pk').value = pqBytesToHex(kp.publicKey);
        document.getElementById('slh-sk').value = pqBytesToHex(kp.secretKey);
        // 格式自检：长度逐项对照 FIPS 205 Table 2
        var fmtOk = kp.publicKey.length === meta.pk && kp.secretKey.length === meta.sk;
        pqSetOut(out, '密钥对生成完成（自检: pk ' + kp.publicKey.length + '/' + meta.pk + ' 字节' +
            (kp.publicKey.length === meta.pk ? ' ✓' : ' ✗') +
            '，sk ' + kp.secretKey.length + '/' + meta.sk + ' 字节' +
            (kp.secretKey.length === meta.sk ? ' ✓' : ' ✗') + '）', fmtOk);
        showNotification('SLH-DSA 密钥对生成完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// 从私钥推导公钥（getPublicKey），便于核对
function slhDerivePk() {
    var out = 'slh-out';
    try {
        var algo = slhAlgo();
        var sk = pqHexToBytes(document.getElementById('slh-sk').value);
        var pk = algo.getPublicKey(sk);
        var cur = document.getElementById('slh-pk').value.trim();
        document.getElementById('slh-pk').value = pqBytesToHex(pk);
        if (cur) {
            var match = pqHexToBytes(cur).length === pk.length && pqBytesToHex(pqHexToBytes(cur)) === pqBytesToHex(pk);
            pqSetOut(out, match ? '公钥已由私钥推导并覆盖，与原公钥一致 ✓' : '公钥已由私钥推导并覆盖，⚠ 与原公钥不一致', match);
        } else {
            pqSetOut(out, '公钥已由私钥推导（' + pk.length + ' 字节）');
        }
        showNotification('SLH-DSA 公钥推导完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 消息解码：显式格式（Hex / UTF8 / Base64），严禁自动猜测 ----------
function slhMsgToBytes() {
    var s = document.getElementById('slh-msg').value;
    var fmt = moRadio('slh-msgfmt');
    if (fmt === 'hex') return pqHexToBytes(s);
    if (fmt === 'base64') {
        var b = s.trim().replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('所选格式为 Base64，但内容不是合法的 Base64');
        var bin = atob(b);
        var arr = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        return arr;
    }
    return new TextEncoder().encode(s); // utf8
}

// ---------- 签名（随机化；extraEntropy=false 可得确定性签名便于复现） ----------
function slhSign() {
    var out = 'slh-out';
    try {
        var algo = slhAlgo();
        var meta = slhMeta();
        var sk = pqHexToBytes(document.getElementById('slh-sk').value);
        if (sk.length !== meta.sk) throw new Error('私钥长度需为 ' + meta.sk + ' 字节，实际 ' + sk.length + ' 字节');
        var msg = slhMsgToBytes();
        var det = document.getElementById('slh-det').checked;
        var sig = algo.sign(msg, sk, det ? { extraEntropy: false } : undefined);
        document.getElementById('slh-sig').value = pqBytesToHex(sig);
        pqSetOut(out, '签名完成（' + sig.length + ' 字节，标准 ' + meta.sig + ' 字节' +
            (sig.length === meta.sig ? ' ✓' : ' ✗') + (det ? '，确定性模式（同一消息+同一密钥可复现）' : '，随机化模式') + '）',
            sig.length === meta.sig);
        showNotification('SLH-DSA 签名完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 验签 ----------
function slhVerify() {
    var out = 'slh-out';
    try {
        var algo = slhAlgo();
        var meta = slhMeta();
        var pk = pqHexToBytes(document.getElementById('slh-pk').value);
        if (pk.length !== meta.pk) throw new Error('公钥长度需为 ' + meta.pk + ' 字节，实际 ' + pk.length + ' 字节');
        var msg = slhMsgToBytes();
        var sig = pqHexToBytes(document.getElementById('slh-sig').value);
        var ok = algo.verify(sig, msg, pk);
        pqSetOut(out, ok ? '✅ 验签通过（签名 ' + sig.length + ' 字节与消息匹配）' : '❌ 验签失败（消息、签名或公钥不匹配）', ok);
        showNotification(ok ? 'SLH-DSA 验签通过' : 'SLH-DSA 验签失败');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 往返自测：随机密钥 → 签名 → 验签通过 → 篡改 1 字节验签必败 ----------
function slhSelfTest() {
    var out = 'slh-out';
    try {
        var algo = slhAlgo();
        var meta = slhMeta();
        var kp = algo.keygen();
        var msg = new TextEncoder().encode('SLH-DSA roundtrip self-test 抗量子自测');
        var t0 = Date.now();
        var sig = algo.sign(msg, kp.secretKey);
        var t1 = Date.now();
        var ok1 = algo.verify(sig, msg, kp.publicKey);
        var tam = sig.slice();
        tam[Math.floor(tam.length / 2)] ^= 0x01;
        var ok2 = algo.verify(tam, msg, kp.publicKey);
        var ok3 = algo.verify(sig, new TextEncoder().encode('SLH-DSA roundtrip self-test 抗量子自测!'), kp.publicKey);
        var fmtOk = kp.publicKey.length === meta.pk && kp.secretKey.length === meta.sk && sig.length === meta.sig;
        var allOk = fmtOk && ok1 && !ok2 && !ok3;
        pqSetOut(out, (allOk ? '✅ 自测通过' : '❌ 自测失败') + '：pk=' + kp.publicKey.length + '/' + meta.pk +
            '，sk=' + kp.secretKey.length + '/' + meta.sk + '，sig=' + sig.length + '/' + meta.sig +
            '，验签=' + ok1 + '，篡改签名拒绝=' + (!ok2) + '，篡改消息拒绝=' + (!ok3) +
            '（签名耗时 ' + (t1 - t0) + 'ms）', allOk);
        showNotification(allOk ? 'SLH-DSA 往返自测通过' : 'SLH-DSA 往返自测失败');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ==================== 文件尾注释 ====================
/*
 * SLH-DSA 签名验签页（page-slhdsa）说明：
 * 1. 算法：SLH-DSA（FIPS 205，原 SPHINCS+），无状态基于哈希的抗量子签名，仅依赖底层哈希函数安全性，
 *    不依赖数论难题，是"最保守"的抗量子签名方案；NIST 2024 年标准化。
 * 2. 参数集：SHA2 / SHAKE 两种哈希家族 × 128/192/256 三档安全强度 × s（小签名，慢）/ f（快签名，签名大）
 *    共 12 种；公钥 32/48/64 字节，私钥 64/96/128 字节，签名 7856~49856 字节。
 * 3. 种子：FIPS 205 §9.2 / §11 规定 keygen 可由 (skSeed, skPrf, pkSeed) 三段确定（合计 48/72/96 字节）；
 *    不填则用 crypto.getRandomValues 随机生成。
 * 4. 随机化/确定性：SLH-DSA 每次签名默认引入随机数 R（随机化签名）；勾选确定性后（extraEntropy=false）
 *    R 由私钥与消息确定推导，同一消息+同一密钥签名逐字节可复现，便于对拍。
 * 5. 实现：@noble/post-quantum 0.8.1（MIT）纯 JS，本地化打包 js/vendor/pqlib2.bundle.js（IIFE，274KB）。
 * 6. 验证：NIST ACVP FIPS 205 官方向量——sigVer 336 例（12 参数集 × 28，正 48/负 288）全部判定一致，
 *    keyGen 120 例密钥逐字节一致；12 参数集签名往返 + 篡改检测全部通过。
 * 7. 与 page-mldsa 共用 pqHexToBytes/pqBytesToHex/pqSetOut（js/pqpage.js），
 *    消息解码自带 hex/base64 分支不依赖 streamcipher（本页显式三格式）。
 */
