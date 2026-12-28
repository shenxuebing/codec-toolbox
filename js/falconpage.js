'use strict';

// ---------------- 密码工具箱 · Falcon 签名验签页（page-falcon） ----------------
// 依赖 js/vendor/pqlib2.bundle.js（@noble/post-quantum 0.8.1，MIT，Falcon round3 纯 JS 实现）。
// 库接口（FalconSigner）：keygen(seed48?) / sign(msg, sk) / verify(sig, msg, pk)。
//   verify 返回布尔值（篡改签名/错密钥判 false 不抛异常）；签名含随机盐，同一消息两次签名不同。
// 4 个导出参数集：falcon512 / falcon512padded / falcon1024 / falcon1024padded。
// 种子 = 48 字节（库 lengths.seed），同一种子 keygen 结果逐字节可复现；不填则随机。
// 签名长度：非 padded 为紧凑编码（约 666/1280 字节上下浮动），padded 为定长 666/1280 字节。
// 对拍口径：Falcon round3 官方 KAT（falcon512/1024 各 100 例，密钥/签名/开签逐字节一致，200/200）。

// 4 参数集注册表：库导出名 → 展示名 / 标准长度（pk/sk 为定长；sigNominal 为签名标称值）
var FALCON_PARAMS = {
    falcon512:        { label: 'Falcon-512',         pk: 897,  sk: 1281, sigNominal: 666,  sigFixed: 0,    level: 'NIST 1 类（128 位）' },
    falcon512padded:  { label: 'Falcon-512 padded',  pk: 897,  sk: 1281, sigNominal: 666,  sigFixed: 666,  level: 'NIST 1 类（128 位）· 定长签名' },
    falcon1024:       { label: 'Falcon-1024',        pk: 1793, sk: 2305, sigNominal: 1280, sigFixed: 0,    level: 'NIST 5 类（256 位）' },
    falcon1024padded: { label: 'Falcon-1024 padded', pk: 1793, sk: 2305, sigNominal: 1280, sigFixed: 1280, level: 'NIST 5 类（256 位）· 定长签名' }
};

function falconLib() {
    if (!window.pqlib2 || !window.pqlib2.falcon512) throw new Error('Falcon 库未加载（js/vendor/pqlib2.bundle.js）');
    return window.pqlib2;
}

// 当前参数集实现对象（下拉 value = 库导出名）
function falconAlgo() {
    var v = document.getElementById('falcon-param').value;
    var algo = falconLib()[v];
    if (!algo) throw new Error('未知参数集: ' + v);
    return algo;
}

function falconMeta() {
    return FALCON_PARAMS[document.getElementById('falcon-param').value];
}

// 签名长度合理性：padded 必须精确等于定长；非 padded 为紧凑编码，允许在标称值附近浮动
function falconSigLenOk(meta, sigLen) {
    if (meta.sigFixed) return sigLen === meta.sigFixed;
    return sigLen >= 300 && sigLen <= meta.sigNominal + 200;
}

// ---------- 密钥生成：可选种子（48 字节，同一种子复现同一密钥对） ----------
function falconKeygen() {
    var out = 'falcon-out';
    try {
        var algo = falconAlgo();
        var meta = falconMeta();
        var seedHex = document.getElementById('falcon-seed').value.trim();
        var seed;
        if (seedHex) {
            seed = pqHexToBytes(seedHex);
            if (seed.length !== 48) {
                throw new Error('种子长度需为 48 字节（96 hex），实际 ' + seed.length + ' 字节');
            }
        }
        var kp = algo.keygen(seed);
        document.getElementById('falcon-pk').value = pqBytesToHex(kp.publicKey);
        document.getElementById('falcon-sk').value = pqBytesToHex(kp.secretKey);
        // 格式自检：pk/sk 为定长，逐项对照 Falcon 参数规范
        var fmtOk = kp.publicKey.length === meta.pk && kp.secretKey.length === meta.sk;
        pqSetOut(out, '密钥对生成完成（自检: pk ' + kp.publicKey.length + '/' + meta.pk + ' 字节' +
            (kp.publicKey.length === meta.pk ? ' ✓' : ' ✗') +
            '，sk ' + kp.secretKey.length + '/' + meta.sk + ' 字节' +
            (kp.secretKey.length === meta.sk ? ' ✓' : ' ✗') +
            (seedHex ? '，固定种子（同一种子可复现同一密钥对）' : '，随机种子') + '）', fmtOk);
        showNotification('Falcon 密钥对生成完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 消息解码：显式格式（UTF8 / Hex / Base64），严禁自动猜测 ----------
function falconMsgToBytes() {
    var s = document.getElementById('falcon-msg').value;
    var fmt = moRadio('falcon-msgfmt');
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

// ---------- 签名（随机盐：同一消息两次签名逐字节不同；padded 变体定长输出） ----------
function falconSign() {
    var out = 'falcon-out';
    try {
        var algo = falconAlgo();
        var meta = falconMeta();
        var sk = pqHexToBytes(document.getElementById('falcon-sk').value);
        if (sk.length !== meta.sk) throw new Error('私钥长度需为 ' + meta.sk + ' 字节，实际 ' + sk.length + ' 字节');
        var msg = falconMsgToBytes();
        var sig = algo.sign(msg, sk);
        document.getElementById('falcon-sig').value = pqBytesToHex(sig);
        var lenOk = falconSigLenOk(meta, sig.length);
        pqSetOut(out, '签名完成（' + sig.length + ' 字节' +
            (meta.sigFixed
                ? '，padded 定长 ' + meta.sigFixed + ' 字节' + (sig.length === meta.sigFixed ? ' ✓' : ' ✗')
                : '，非 padded 紧凑编码（标称约 ' + meta.sigNominal + ' 字节，长度上下浮动属正常）') +
            (lenOk ? ' ✓' : ' ✗') + '）', lenOk);
        showNotification('Falcon 签名完成');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 验签（库 verify 返回布尔：篡改签名/换消息/错密钥均判 false） ----------
function falconVerify() {
    var out = 'falcon-out';
    try {
        var algo = falconAlgo();
        var meta = falconMeta();
        var pk = pqHexToBytes(document.getElementById('falcon-pk').value);
        if (pk.length !== meta.pk) throw new Error('公钥长度需为 ' + meta.pk + ' 字节，实际 ' + pk.length + ' 字节');
        var msg = falconMsgToBytes();
        var sig = pqHexToBytes(document.getElementById('falcon-sig').value);
        var ok = algo.verify(sig, msg, pk);
        pqSetOut(out, ok ? '✅ 验签通过（签名 ' + sig.length + ' 字节与消息匹配）' : '❌ 验签失败（消息、签名或公钥不匹配）', ok);
        showNotification(ok ? 'Falcon 验签通过' : 'Falcon 验签失败');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- 往返自测：随机密钥 → 签名 → 验签通过 → 篡改签名/消息验签必败 ----------
function falconSelfTest() {
    var out = 'falcon-out';
    try {
        var algo = falconAlgo();
        var meta = falconMeta();
        var kp = algo.keygen();
        var msg = new TextEncoder().encode('Falcon roundtrip self-test 抗量子自测');
        var t0 = Date.now();
        var sig = algo.sign(msg, kp.secretKey);
        var t1 = Date.now();
        var ok1 = algo.verify(sig, msg, kp.publicKey);
        var tam = sig.slice();
        tam[Math.floor(tam.length / 2)] ^= 0x01;
        var ok2 = algo.verify(tam, msg, kp.publicKey);
        var ok3 = algo.verify(sig, new TextEncoder().encode('Falcon roundtrip self-test 抗量子自测!'), kp.publicKey);
        var lenOk = falconSigLenOk(meta, sig.length);
        var fmtOk = kp.publicKey.length === meta.pk && kp.secretKey.length === meta.sk && lenOk;
        var allOk = fmtOk && ok1 && !ok2 && !ok3;
        pqSetOut(out, (allOk ? '✅ 自测通过' : '❌ 自测失败') + '：pk=' + kp.publicKey.length + '/' + meta.pk +
            '，sk=' + kp.secretKey.length + '/' + meta.sk + '，sig=' + sig.length + '（标称约 ' + meta.sigNominal +
            '）' + '，验签=' + ok1 + '，篡改签名拒绝=' + (!ok2) + '，篡改消息拒绝=' + (!ok3) +
            '（签名耗时 ' + (t1 - t0) + 'ms）', allOk);
        showNotification(allOk ? 'Falcon 往返自测通过' : 'Falcon 往返自测失败');
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

// ==================== 文件尾注释 ====================
/*
 * Falcon 签名验签页（page-falcon）说明：
 * 1. 算法：Falcon（NIST 第 3 轮入选签名算法，FIPS 206 草案中标准化为 FN-DSA-512/FN-DSA-1024），
 *    基于 NTRU 格上最短向量问题（SVP）与 FFT 高斯采样构造的紧凑抗量子签名；
 *    抗 Shor/Grover 攻击，密钥+签名总尺寸是现有抗量子方案中最小的组合之一。
 * 2. 参数集与标准长度：Falcon-512 公钥 897 字节 / 私钥 1281 字节 / 签名标称约 666 字节（NIST 1 类）；
 *    Falcon-1024 公钥 1793 字节 / 私钥 2305 字节 / 签名标称约 1280 字节（NIST 5 类）。
 *    非 padded 签名经压缩编码后长度浮动（实测 512 约 656~658、1024 约 1266~1267 字节）；
 *    padded 变体补零到定长 666/1280 字节，便于按帧传输与协议封装。
 * 3. 种子：库 keygen(seed) 接受 48 字节种子（lengths.seed=48），同一种子逐字节复现同一密钥对
 *    （DRBG 种子语义，noble 官方 KAT 同源用法）；不填则用 crypto.getRandomValues 随机生成。
 * 4. 随机盐：Falcon 签名包含随机盐（salt），同一消息+同一密钥两次签名逐字节不同属正常现象，
 *    不影响验签；验签只要求签名与消息、公钥一一对应。
 * 5. 实现：@noble/post-quantum 0.8.1（MIT）纯 JS，本地化打包 js/vendor/pqlib2.bundle.js（IIFE）。
 * 6. 验证：Falcon round3 官方 KAT（falcon-sign.info 提交包，与 noble-post-quantum 仓库同源）——
 *    falcon512/1024 各 100 例：密钥生成、签名（attached seal）、开签（attached open）逐字节一致，
 *    跨密钥负例全部拒绝，200/200 全通过（复验脚本 .auto/falcon_kat_test.js）。
 * 7. 与 page-slhdsa 同构：共用 pqHexToBytes/pqBytesToHex/pqSetOut（js/pqpage.js）与
 *    moRadio（js/mathops.js），元素 ID 统一 falcon- 前缀，消息格式显式三选不做自适应。
 */
