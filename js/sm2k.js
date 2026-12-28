'use strict';

// ---------------- 密码分析与攻击 · SM2 加密-K 分析（page-sm2k） ----------------
// SM2 加密随机数 k 泄漏 / 可枚举时的明文恢复演示：
//   模式 A 已知 k 解密：t = SM3-KDF(x2‖y2, klen)，x2/y2 为 [k]·Pub 的仿射坐标，
//     M = C2 ⊕ t，并以 C3 = SM3(x2‖M‖y2) 校验命中；输入仅 C1 时退化为校验 C1 ≡ [k]·G。
//   模式 B k 枚举：在起止范围内逐候选试解，以 C3 匹配为命中判据（≤4096 个候选防卡死，
//     候选点用 [k+1]·Pub = [k]·Pub + Pub 增量推进，避免逐个做标量乘）。
//   演示页：注入指定 k 的 SM2 加密（C1=[k]G），生成含弱点密文供前两页解回。
// 依赖（均先于本文件加载）：js/sm2curve.js（点运算/SM2_N 等常量）、js/vendor/sm-crypto.js
//   （smCrypto.sm3 做 SM3；自测时用 sm2.doDecrypt / generateKeyPairHex 交叉对拍）、
//   js/app.js（showNotification）。
// KDF / C3 / 密文排布与 sm-crypto 0.3.2 字节级一致（C1 为 64 字节 x‖y 不含 04 前缀），
// .auto/test-sk2.js 用真实 doEncrypt/doDecrypt 三组数据对拍验证。

// ---------------- 通用小工具 ----------------

// 取单选组当前选中值（无选中返回 null）
function sk2GetRadio(name) {
    var checked = document.querySelector('input[name="' + name + '"]:checked');
    return checked ? checked.value : null;
}

// 清洗 Hex：去空白与常见分隔符，统一小写
function sk2CleanHex(str) {
    return String(str == null ? '' : str).replace(/[\s:,]/g, '').replace(/^0x/i, '').toLowerCase();
}

// Hex → 字节数组；非法则抛中文错误
function sk2HexToBytes(hex) {
    if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) {
        throw new Error('不是合法的 Hex 字符串（长度须为偶数且仅含 0-9 a-f）');
    }
    var bytes = [];
    for (var i = 0; i < hex.length; i += 2) {
        bytes.push(parseInt(hex.substr(i, 2), 16));
    }
    return bytes;
}

// 字节数组 → Hex（小写）
function sk2BytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
        out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
}

// Base64 → 字节数组（兼容 base64url 变体 -_ → +/）
function sk2Base64ToBytes(b64) {
    var cleaned = String(b64 == null ? '' : b64).replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
    var binary;
    try {
        binary = atob(cleaned);
    } catch (e) {
        throw new Error('不是合法的 Base64 字符串');
    }
    var bytes = [];
    for (var i = 0; i < binary.length; i++) {
        bytes.push(binary.charCodeAt(i));
    }
    return bytes;
}

// 字节数组 → Base64
function sk2BytesToBase64(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
}

// 文本 → UTF-8 字节数组
function sk2Utf8ToBytes(text) {
    return Array.prototype.slice.call(new TextEncoder().encode(String(text == null ? '' : text)));
}

// SM3（入参字节数组，返回 64 位小写 hex）；依赖 smCrypto
function sk2Sm3Hex(bytes) {
    if (typeof smCrypto === 'undefined' || !smCrypto.sm3) throw new Error('sm-crypto 未加载（js/vendor/sm-crypto.js）');
    return smCrypto.sm3(bytes.slice());
}

// ---------------- 算法核心（纯函数，Node 可对拍） ----------------

// SM3-KDF（GB/T 32918.4，与 sm-crypto 0.3.2 字节级一致）：
// t = SM3(x2‖y2‖ct₁) ‖ SM3(x2‖y2‖ct₂) ‖ …，ct 为 32 位大端计数器，从 1 递增；截取前 klen 字节
function sk2Kdf(x2hex, y2hex, klen) {
    var z = sk2HexToBytes(x2hex).concat(sk2HexToBytes(y2hex));
    var out = [];
    var ct = 1;
    while (out.length < klen) {
        var blockHex = sk2Sm3Hex(z.concat([(ct >> 24) & 0xff, (ct >> 16) & 0xff, (ct >> 8) & 0xff, ct & 0xff]));
        out = out.concat(sk2HexToBytes(blockHex));
        ct++;
    }
    return out.slice(0, klen);
}

// 已知派生点 P2=(x2,y2)（即 [k]·Pub 或 [d]·C1）时恢复明文：
// M = C2 ⊕ KDF(x2‖y2, klen)，并计算 C3' = SM3(x2‖M‖y2) 供调用方比对
function sk2RecoverWithPoint(P2, c2bytes) {
    var x2hex = P2.x.toString(16).padStart(64, '0');
    var y2hex = P2.y.toString(16).padStart(64, '0');
    var t = sk2Kdf(x2hex, y2hex, c2bytes.length);
    var plain = [];
    for (var i = 0; i < c2bytes.length; i++) {
        plain.push(c2bytes[i] ^ t[i]);
    }
    var c3hex = sk2Sm3Hex(sk2HexToBytes(x2hex).concat(plain, sk2HexToBytes(y2hex)));
    return { plain: plain, c3hex: c3hex, x2hex: x2hex, y2hex: y2hex };
}

// 已知 k 解密核心：P2 = [k]·Pub → 复推密钥流异或恢复明文
function sk2DecryptByK(kBig, pubPoint, c2bytes) {
    var P2 = sm2cMul(kBig, pubPoint);
    if (sm2cIsInf(P2)) throw new Error('[k]·Pub 为无穷远点，k 或公钥无效');
    return sk2RecoverWithPoint(P2, c2bytes);
}

// 注入指定 k 的 SM2 加密（演示页 / 测试锚点）：
// C1 = [k]·G（64 字节 x‖y，不含 04 前缀），C2 = M ⊕ KDF([k]·Pub)，C3 = SM3(x2‖M‖y2)
// layout：'c1c3c2'（新国标，默认）| 'c1c2c3'（旧标准）
function sk2EncryptWithK(pubPoint, kBig, msgBytes, layout) {
    var G = { inf: false, x: SM2_GX, y: SM2_GY };
    var c1 = sm2cMul(kBig, G);
    if (sm2cIsInf(c1)) throw new Error('[k]·G 为无穷远点，k 无效（须在 [1, n-1]）');
    var P2 = sm2cMul(kBig, pubPoint);
    if (sm2cIsInf(P2)) throw new Error('[k]·Pub 为无穷远点，公钥点阶异常');
    var x2hex = P2.x.toString(16).padStart(64, '0');
    var y2hex = P2.y.toString(16).padStart(64, '0');
    var t = sk2Kdf(x2hex, y2hex, msgBytes.length);
    var c2 = [];
    for (var i = 0; i < msgBytes.length; i++) {
        c2.push(msgBytes[i] ^ t[i]);
    }
    var c1hex = c1.x.toString(16).padStart(64, '0') + c1.y.toString(16).padStart(64, '0'); // 64 字节 x‖y，不含 04 前缀
    var c2hex = sk2BytesToHex(c2);
    var c3hex = sk2Sm3Hex(sk2HexToBytes(x2hex).concat(msgBytes, sk2HexToBytes(y2hex)));
    return layout === 'c1c2c3' ? c1hex + c2hex + c3hex : c1hex + c3hex + c2hex;
}

// 解析密文字节数组：C1(64B) + C3(32B) + C2 / C1 + C2 + C3，返回点对象与分段
function sk2ParseCipherBytes(bytes, layout) {
    if (bytes.length < 64 + 32 + 1) {
        throw new Error('完整密文至少为 C1(64 字节)+C3(32 字节)+C2(≥1 字节) = 97 字节，当前 ' + bytes.length + ' 字节');
    }
    var c1xy = bytes.slice(0, 64);
    var x = BigInt('0x' + sk2BytesToHex(c1xy.slice(0, 32)));
    var y = BigInt('0x' + sk2BytesToHex(c1xy.slice(32)));
    var c1 = { inf: false, x: x, y: y };
    if (!sm2cOnCurve(c1)) throw new Error('C1 点不在 SM2 曲线上（y² ≠ x³+ax+b），密文可能损坏');
    var c2bytes, c3hex;
    if (layout === 'c1c2c3') {
        c2bytes = bytes.slice(64, bytes.length - 32);
        c3hex = sk2BytesToHex(bytes.slice(bytes.length - 32));
    } else {
        c3hex = sk2BytesToHex(bytes.slice(64, 96));
        c2bytes = bytes.slice(96);
    }
    return { c1: c1, c2bytes: c2bytes, c3hex: c3hex };
}

// 解析加密公钥：04 开头 130 位 Hex 或 128 位 x‖y；复用 sm2curve.js（含曲线方程校验）
function sk2ParsePub(text) {
    return sm2cHexToPoint(String(text == null ? '' : text).trim());
}

// 解析随机数 k：Hex，须在 [1, n-1]
function sk2ParseKHex(text) {
    var s = sk2CleanHex(text);
    if (!s) throw new Error('请输入随机数 k（Hex）');
    if (!/^[0-9a-f]+$/.test(s)) throw new Error('k 不是合法的 Hex 字符串');
    var k = BigInt('0x' + s);
    if (k < 1n || k >= SM2_N) throw new Error('k 须在 [1, n-1] 范围内');
    return k;
}

// 明文按所选格式输出（显式单选，不做自动猜测；文本按 UTF-8 解码）
function sk2FormatPlain(bytes, fmt) {
    if (fmt === 'text') {
        return new TextDecoder('utf-8').decode(new Uint8Array(bytes));
    }
    if (fmt === 'base64') {
        return sk2BytesToBase64(bytes);
    }
    return sk2BytesToHex(bytes);
}

// 输入格式（Hex/Base64 显式单选）→ 字节数组
function sk2InputToBytes(text, fmt, what) {
    if (!text || !text.trim()) throw new Error('请输入' + what);
    return fmt === 'base64' ? sk2Base64ToBytes(text) : sk2HexToBytes(sk2CleanHex(text));
}

// 结果区渲染小助手
function sk2Out(id, html) {
    document.getElementById(id).innerHTML = html;
}
function sk2Fail(id, msg) {
    sk2Out(id, '<div style="color:#d9534f;">❌ ' + msg + '</div>');
    showNotification(msg);
}

// ---------------- 模式 A · 已知 k 解密 ----------------

function sk2DecryptRun() {
    var out = 'sk2-out';
    try {
        var k = sk2ParseKHex(document.getElementById('sk2-k').value);
        var fmt = sk2GetRadio('sk2-ct-fmt');
        var layout = sk2GetRadio('sk2-ct-layout');
        var content = sk2GetRadio('sk2-ct-content');
        var outFmt = sk2GetRadio('sk2-out-fmt');
        var bytes = sk2InputToBytes(document.getElementById('sk2-ct').value, fmt, '密文');
        var G = { inf: false, x: SM2_GX, y: SM2_GY };
        var html = '<div style="font-family:Consolas,monospace;font-size:13px;word-break:break-all;">';

        if (content === 'c1') {
            // 仅 C1：校验 C1 ≡ [k]·G（证明该密文确用此 k 生成；无需公钥）
            if (bytes.length !== 64) throw new Error('仅 C1 模式输入须为 64 字节（128 位 Hex x‖y），当前 ' + bytes.length + ' 字节');
            var c1 = { inf: false, x: BigInt('0x' + sk2BytesToHex(bytes.slice(0, 32))), y: BigInt('0x' + sk2BytesToHex(bytes.slice(32))) };
            if (!sm2cOnCurve(c1)) throw new Error('C1 点不在 SM2 曲线上，密文可能损坏');
            var kg = sm2cMul(k, G);
            var match = !sm2cIsInf(kg) && kg.x === c1.x && kg.y === c1.y;
            html += '<b>C1 ≡ [k]·G 校验：</b><span style="color:' + (match ? '#2f855a;font-weight:bold;' : '#d9534f;font-weight:bold;') + '">'
                + (match ? '匹配 ✓（密文确由该 k 生成）' : '不匹配 ✗（该密文不是用此 k 加密的）') + '</span>';
            if (!match) {
                html += '<br><b>该 k 对应的 C1 = [k]·G：</b>' + sk2BytesToHex(sk2HexToBytes(kg.x.toString(16).padStart(64, '0')).concat(sk2HexToBytes(kg.y.toString(16).padStart(64, '0'))));
            }
            html += '</div>';
            sk2Out(out, html);
            showNotification(match ? 'C1 与 [k]·G 匹配' : 'C1 与 [k]·G 不匹配');
            return;
        }

        // 完整密文：公钥必填 → [k]·Pub → 密钥流恢复明文 + C3 校验
        var pubText = document.getElementById('sk2-pub').value;
        if (!pubText || !pubText.trim()) throw new Error('完整密文模式必须输入加密公钥（04 开头 130 位 Hex）');
        var pub = sk2ParsePub(pubText);
        var parsed = sk2ParseCipherBytes(bytes, layout);
        var kgInfo = sm2cMul(k, G);
        var c1match = !sm2cIsInf(kgInfo) && kgInfo.x === parsed.c1.x && kgInfo.y === parsed.c1.y;
        var rec = sk2DecryptByK(k, pub, parsed.c2bytes);
        var c3ok = rec.c3hex === parsed.c3hex;
        html += '<b>派生点 [k]·Pub：</b> x2=' + rec.x2hex + '<br>　y2=' + rec.y2hex + '<br>';
        html += '<b>C1 与 [k]·G：</b><span style="color:' + (c1match ? '#2f855a;' : '#b7791f;') + '">'
            + (c1match ? '一致（k 与密文自洽）' : '不一致（k 可能不属于该密文）') + '</span><br>';
        if (c3ok) {
            html += '<b style="color:#2f855a;">C3 校验通过 ✓（SM3(x2‖M‖y2) 与密文 C3 一致，恢复结果可信）</b><br>';
            html += '<b>恢复明文（' + rec.plain.length + ' 字节）：</b><br>' + sk2FormatPlain(rec.plain, outFmt);
        } else {
            html += '<b style="color:#d9534f;">C3 校验未通过 ✗（k 错误 / 密文被篡改 / 排布选错），以下异或结果仅供参考：</b><br>'
                + sk2FormatPlain(rec.plain, outFmt === 'text' ? 'hex' : outFmt);
        }
        html += '</div>';
        sk2Out(out, html);
        showNotification(c3ok ? '明文恢复成功，C3 校验通过' : 'C3 校验未通过');
    } catch (e) {
        sk2Fail(out, e.message || e);
    }
}

function sk2Clear() {
    document.getElementById('sk2-ct').value = '';
    document.getElementById('sk2-pub').value = '';
    document.getElementById('sk2-k').value = '';
    sk2Out('sk2-out', '输入后点击解密');
    sk2Out('sk2-selftest', '—');
}

// 填入演示数据：随机密钥对 + 指定 k 生成一段 C1C3C2 密文
function sk2FillDemo() {
    try {
        if (typeof smCrypto === 'undefined' || !smCrypto.sm2) throw new Error('sm-crypto 未加载');
        var kp = smCrypto.sm2.generateKeyPairHex();
        var kHex = sk2BytesToHex(Array.prototype.slice.call(crypto.getRandomValues(new Uint8Array(32))));
        var msg = 'SM2-K 演示：随机数 k 一旦泄漏，密文形同虚设。';
        var pub = sm2cHexToPoint(kp.publicKey);
        var ct = sk2EncryptWithK(pub, BigInt('0x' + kHex) % SM2_N || 1n, sk2Utf8ToBytes(msg), 'c1c3c2');
        document.getElementById('sk2-ct').value = ct;
        document.getElementById('sk2-pub').value = kp.publicKey;
        document.getElementById('sk2-k').value = kHex;
        sk2Out('sk2-out', '已填入演示密文（C1C3C2）与对应 k、公钥，点击「解密」查看恢复过程');
    } catch (e) {
        sk2Fail('sk2-out', e.message || e);
    }
}

// 实现自测：注入 k 加密 → 本页算法解回 + sm-crypto doDecrypt 独立对拍（双排布 × 3 轮）
function sk2SelfTest() {
    var out = 'sk2-selftest';
    try {
        if (typeof smCrypto === 'undefined' || !smCrypto.sm2) throw new Error('sm-crypto 未加载');
        var lines = [];
        var allOk = true;
        var layouts = [['c1c3c2', 1, 'C1C3C2 新国标'], ['c1c2c3', 0, 'C1C2C3 旧标准']];
        for (var round = 1; round <= 3; round++) {
            var kp = smCrypto.sm2.generateKeyPairHex();
            var pub = sm2cHexToPoint(kp.publicKey);
            var raw = Array.prototype.slice.call(crypto.getRandomValues(new Uint8Array(32)));
            var k = BigInt('0x' + sk2BytesToHex(raw)) % SM2_N;
            if (k === 0n) k = 1n;
            var msg = 'SM2-K 自测第 ' + round + ' 轮：k 泄漏明文恢复 ✓';
            var msgBytes = sk2Utf8ToBytes(msg);
            layouts.forEach(function (item) {
                var layout = item[0], mode = item[1], label = item[2];
                var ct = sk2EncryptWithK(pub, k, msgBytes, layout);
                var parsed = sk2ParseCipherBytes(sk2HexToBytes(ct), layout);
                var rec = sk2DecryptByK(k, pub, parsed.c2bytes);
                var roundtrip = sk2BytesToHex(rec.plain) === sk2BytesToHex(msgBytes);
                var c3ok = rec.c3hex === parsed.c3hex;
                var libPlain = smCrypto.sm2.doDecrypt(ct, kp.privateKey, mode);
                var libOk = libPlain === msg;
                var ok = roundtrip && c3ok && libOk;
                allOk = allOk && ok;
                lines.push('<div style="color:' + (ok ? '#2f855a;' : '#d9534f;') + '">'
                    + (ok ? '✅' : '❌') + ' 第 ' + round + ' 轮 [' + label + ']：往返' + (roundtrip ? '一致' : '不一致')
                    + ' · C3' + (c3ok ? '通过' : '未通过') + ' · sm-crypto 独立解密' + (libOk ? '一致' : '不一致') + '</div>');
            });
        }
        sk2Out(out, lines.join('') + (allOk
            ? '<div style="color:#6c757d;font-size:12px;">锚点说明：加密侧为本页注入 k 的实现，解密侧为本页 KDF 异或算法与 sm-crypto doDecrypt 双通道对拍，期望值均来自实算。</div>'
            : ''));
        showNotification(allOk ? '自测全部通过' : '自测存在失败项');
    } catch (e) {
        sk2Fail(out, e.message || e);
    }
}

// ---------------- 模式 B · k 枚举 ----------------

// 枚举上限：防止卡死
var SK2_ENUM_MAX = 4096;

function sk2EnumRun() {
    var out = 'sk2e-out';
    try {
        var fmt = sk2GetRadio('sk2e-ct-fmt');
        var layout = sk2GetRadio('sk2e-ct-layout');
        var outFmt = sk2GetRadio('sk2e-out-fmt');
        var bytes = sk2InputToBytes(document.getElementById('sk2e-ct').value, fmt, '完整密文');
        var pubText = document.getElementById('sk2e-pub').value;
        if (!pubText || !pubText.trim()) throw new Error('请输入加密公钥（04 开头 130 位 Hex）');
        var pub = sk2ParsePub(pubText);
        var parsed = sk2ParseCipherBytes(bytes, layout);
        var startHex = sk2CleanHex(document.getElementById('sk2e-start').value);
        var endHex = sk2CleanHex(document.getElementById('sk2e-end').value);
        if (!startHex || !endHex) throw new Error('请输入起始 k 与结束 k（Hex，含结束值）');
        if (!/^[0-9a-f]+$/.test(startHex) || !/^[0-9a-f]+$/.test(endHex)) throw new Error('起止 k 不是合法的 Hex 字符串');
        var start = BigInt('0x' + startHex);
        var end = BigInt('0x' + endHex);
        if (start < 1n || end >= SM2_N) throw new Error('k 范围须落在 [1, n-1] 内');
        if (start > end) throw new Error('起始 k 不得大于结束 k');
        var countBig = end - start + 1n;
        if (countBig > BigInt(SK2_ENUM_MAX)) {
            throw new Error('候选共 ' + countBig.toString() + ' 个，超过上限 ' + SK2_ENUM_MAX + ' 个（防止页面卡死），请缩小范围');
        }
        var total = Number(countBig);
        sk2Out(out, '<div style="color:#6c757d;">枚举中：共 ' + total + ' 个候选，判据 C3 = SM3(x2‖M‖y2)…</div>');
        var Pcur = sm2cMul(start, pub); // [start]·Pub，之后逐候选 +Pub 增量推进
        var kcur = start;
        var tried = 0;
        var found = null;
        var CHUNK = 256;
        (function step() {
            var budget = CHUNK;
            while (budget-- > 0 && tried < total && !found) {
                if (!sm2cIsInf(Pcur)) {
                    var rec = sk2RecoverWithPoint(Pcur, parsed.c2bytes);
                    if (rec.c3hex === parsed.c3hex) {
                        found = { k: kcur, plain: rec.plain };
                        break;
                    }
                }
                tried++;
                if (tried < total) {
                    kcur += 1n;
                    Pcur = sm2cAdd(Pcur, pub);
                }
            }
            if (found) {
                sk2Out(out, '<div style="font-family:Consolas,monospace;font-size:13px;word-break:break-all;">'
                    + '<b style="color:#2f855a;">✅ 第 ' + (tried + 1) + ' 个候选命中（C3 校验通过）</b><br>'
                    + '<b>k = 0x' + found.k.toString(16).padStart(64, '0') + '</b><br>'
                    + '<b>恢复明文（' + found.plain.length + ' 字节）：</b><br>' + sk2FormatPlain(found.plain, outFmt)
                    + '</div>');
                showNotification('枚举命中：k 已找到');
            } else if (tried >= total) {
                sk2Out(out, '<div style="color:#b7791f;">未命中：已尝试全部 ' + total + ' 个候选（' + startHex + ' ~ ' + endHex
                    + '），无一通过 C3 校验。可扩大范围重试，或确认密文 / 公钥 / 排布是否正确。</div>');
                showNotification('枚举完成：未命中');
            } else {
                sk2Out(out, '<div style="color:#6c757d;">枚举中：已尝试 ' + tried + ' / ' + total + ' 个候选…</div>');
                setTimeout(step, 0);
            }
        })();
    } catch (e) {
        sk2Fail(out, e.message || e);
    }
}

function sk2EnumClear() {
    document.getElementById('sk2e-ct').value = '';
    document.getElementById('sk2e-pub').value = '';
    document.getElementById('sk2e-start').value = '';
    document.getElementById('sk2e-end').value = '';
    sk2Out('sk2e-out', '输入完整密文、公钥与 k 范围后点击「枚举 k」');
}

function sk2EnumFill() {
    try {
        if (typeof smCrypto === 'undefined' || !smCrypto.sm2) throw new Error('sm-crypto 未加载');
        var kp = smCrypto.sm2.generateKeyPairHex();
        var pub = sm2cHexToPoint(kp.publicKey);
        // 在 [0xA000, 0xA100] 小范围内选一个真实 k，让枚举页可直接演示命中
        var base = 0xA000n + BigInt(Math.floor(Math.random() * 0x80)) + 1n;
        var msg = 'SM2-K 枚举演示：弱随机数在小范围内可被穷举。';
        var ct = sk2EncryptWithK(pub, base, sk2Utf8ToBytes(msg), 'c1c3c2');
        document.getElementById('sk2e-ct').value = ct;
        document.getElementById('sk2e-pub').value = kp.publicKey;
        document.getElementById('sk2e-start').value = 'a000';
        document.getElementById('sk2e-end').value = 'a100';
        sk2Out('sk2e-out', '已填入演示密文（真实 k 在 A000~A100 内），点击「枚举 k」演示穷举命中');
    } catch (e) {
        sk2Fail('sk2e-out', e.message || e);
    }
}

// ---------------- 演示 · 注入指定 k 的 SM2 加密 ----------------

function sk2DemoKeyGen() {
    try {
        if (typeof smCrypto === 'undefined' || !smCrypto.sm2) throw new Error('sm-crypto 未加载');
        var kp = smCrypto.sm2.generateKeyPairHex();
        document.getElementById('sk2d-priv').value = kp.privateKey;
        document.getElementById('sk2d-pub').value = kp.publicKey;
        showNotification('密钥对已生成');
    } catch (e) {
        sk2Fail('sk2d-out', e.message || e);
    }
}

function sk2DemoRun() {
    var out = 'sk2d-out';
    try {
        var pubText = document.getElementById('sk2d-pub').value;
        if (!pubText || !pubText.trim()) throw new Error('请先生成或输入加密公钥');
        var pub = sk2ParsePub(pubText);
        var k = sk2ParseKHex(document.getElementById('sk2d-k').value);
        var fmt = sk2GetRadio('sk2d-fmt');
        var layout = sk2GetRadio('sk2d-layout');
        var msgText = document.getElementById('sk2d-msg').value;
        if (!msgText) throw new Error('请输入明文');
        var msgBytes = fmt === 'base64' ? sk2Base64ToBytes(msgText)
            : (fmt === 'hex' ? sk2HexToBytes(sk2CleanHex(msgText)) : sk2Utf8ToBytes(msgText));
        var ct = sk2EncryptWithK(pub, k, msgBytes, layout);
        document.getElementById('sk2d-ct').value = ct;
        var c1hex = ct.substr(0, 128);
        var c3hex = layout === 'c1c2c3' ? ct.substr(ct.length - 64) : ct.substr(128, 64);
        sk2Out(out, '<div style="font-family:Consolas,monospace;font-size:13px;word-break:break-all;">'
            + '<b>已注入 k 生成密文（' + (layout === 'c1c2c3' ? 'C1C2C3' : 'C1C3C2') + '，共 ' + (ct.length / 2) + ' 字节）</b><br>'
            + 'C1 = ' + c1hex + '<br>C3 = ' + c3hex + '<br>'
            + '可到「模式 A」填入相同 k 与公钥解回验证，或在「SM2 算法」页用私钥 ' + document.getElementById('sk2d-priv').value + ' 独立解密交叉验证。</div>');
        showNotification('注入 k 加密完成');
    } catch (e) {
        sk2Fail(out, e.message || e);
    }
}

function sk2DemoFill() {
    try {
        if (typeof smCrypto === 'undefined' || !smCrypto.sm2) throw new Error('sm-crypto 未加载');
        var kp = smCrypto.sm2.generateKeyPairHex();
        var raw = Array.prototype.slice.call(crypto.getRandomValues(new Uint8Array(32)));
        var k = BigInt('0x' + sk2BytesToHex(raw)) % SM2_N;
        if (k === 0n) k = 1n;
        document.getElementById('sk2d-priv').value = kp.privateKey;
        document.getElementById('sk2d-pub').value = kp.publicKey;
        document.getElementById('sk2d-k').value = k.toString(16).padStart(64, '0');
        document.getElementById('sk2d-msg').value = 'SM2-K 演示：该密文由指定 k 加密生成，可解回验证。';
        document.querySelector('input[name="sk2d-fmt"][value="text"]').checked = true;
        document.querySelector('input[name="sk2d-layout"][value="c1c3c2"]').checked = true;
        sk2Out('sk2d-out', '已填入随机密钥对、随机 k 与示例明文，点击「注入 k 加密」');
    } catch (e) {
        sk2Fail('sk2d-out', e.message || e);
    }
}

function sk2DemoClear() {
    document.getElementById('sk2d-priv').value = '';
    document.getElementById('sk2d-pub').value = '';
    document.getElementById('sk2d-k').value = '';
    document.getElementById('sk2d-msg').value = '';
    document.getElementById('sk2d-ct').value = '';
    sk2Out('sk2d-out', '输入后点击「注入 k 加密」');
}
