"use strict";

// ---------------- 密码分析与攻击 · 密钥流复用分析（page-keystream） ----------------
// 流密码（RC4 / ChaCha20 / AES-CTR / ZUC 等）在两段消息中复用同一密钥流时：
//   KS = C1 ⊕ P1（已知明文恢复密钥流前缀）→ C2 ⊕ KS 直接还原 P2 的同位前缀；
//   替换攻击：C' = C ⊕ P ⊕ P'（原密文 ⊕ 原明文 ⊕ 替换明文）可把明文 P 整段替换为 P'
//   而不破坏密钥流对齐——解密方收到的就是 P'。
// 高级模式（多密文分析）：多组 (密文, 已知/猜测明文) 逐字节对齐交叉验证——
//   同一位置不同组异或出的密钥流字节不一致，即说明该组明文假设错误；
//   按提示修正假设（支持逐字节假设迭代）后重跑，直到全组一致。

// ---------- 编码小工具（本页自含，Node 对拍可直接 require） ----------

// hex（容忍空格/冒号、奇数位补 0）→ 字节序列
function skHexToBytes(hex) {
    var s = String(hex == null ? "" : hex).trim().replace(/[\s:]+/g, "");
    if (s.length % 2 === 1) s = "0" + s;
    if (s !== "" && !/^[0-9a-fA-F]+$/.test(s)) throw new Error("不是合法的十六进制");
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

// 字节序列 → hex（小写）
function skBytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    return out;
}

function skBase64ToBytes(b64) {
    var s = String(b64 == null ? "" : b64).trim().replace(/\s+/g, "");
    if (s === "") return new Uint8Array(0);
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// 输入编码统一入口（hex/text/base64 显式单选，不自动猜测）
function skDecodeInput(str, enc) {
    if (enc === "text") return new TextEncoder().encode(String(str == null ? "" : str));
    if (enc === "base64") return skBase64ToBytes(str);
    return skHexToBytes(str);
}

function skRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : "";
}

function skVal(id) {
    var el = document.getElementById(id);
    return el ? el.value : "";
}

// 异或取较短者长度
function skXorMin(a, b) {
    var n = Math.min(a.length, b.length);
    var out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = a[i] ^ b[i];
    return out;
}

// ---------- 核心纯函数（Node 对拍入口） ----------

// 已知明文恢复密钥流前缀：KS = C ⊕ P（长度 = len(P)，须 ≤ len(C)）
function skRecover(c, p) {
    if (p.length > c.length) throw new Error("已知明文（" + p.length + " 字节）长于密文（" + c.length + " 字节），无法对齐恢复密钥流");
    return skXorMin(c, p);
}

// 用密钥流前缀解密：只解到 min(len(C), len(KS))，超长部分提示不足
function skApplyKeystream(c, ks) {
    var n = Math.min(c.length, ks.length);
    var out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = c[i] ^ ks[i];
    return { bytes: out, covered: n, uncovered: c.length - n };
}

// 篡改构造：C' = C ⊕ P ⊕ P'（替换明文长度不得超过原明文，超出部分无密钥流可用）
function skTamper(c, p, p2) {
    if (p.length > c.length) throw new Error("原明文（" + p.length + " 字节）长于密文（" + c.length + " 字节）");
    if (p2.length > p.length) throw new Error("替换明文（" + p2.length + " 字节）长于原明文（" + p.length + " 字节），超出密钥流覆盖范围");
    var ks = skXorMin(c, p);
    return skXorMin(ks.slice(0, p2.length), p2);
}

// 多组对齐交叉验证：返回各组密钥流、公共无冲突前缀与冲突明细
// groups: [{c: Uint8Array, p: Uint8Array}, ...]
function skAlignAll(groups) {
    if (groups.length === 0) throw new Error("请至少添加一组（密文 + 明文假设）");
    var streams = [];
    for (var i = 0; i < groups.length; i++) {
        var ks = skRecover(groups[i].c, groups[i].p); // 长度不合规会在内部抛错
        streams.push(ks);
    }
    var commonLen = streams[0].length;
    for (var j = 1; j < streams.length; j++) {
        if (streams[j].length < commonLen) commonLen = streams[j].length;
    }
    var conflicts = [];
    var agreeLen = commonLen;
    for (var pos = 0; pos < commonLen; pos++) {
        var base = streams[0][pos];
        var bad = [];
        for (var g = 1; g < streams.length; g++) {
            if (streams[g][pos] !== base) bad.push(g + 1);
        }
        if (bad.length > 0) {
            conflicts.push({ pos: pos, base: base, groups: bad, bytes: streams.map(function (s) { return s[pos]; }) });
            if (pos < agreeLen) agreeLen = pos; // 公共可信前缀止于首个冲突位
        }
    }
    var prefix = new Uint8Array(agreeLen);
    for (var t = 0; t < agreeLen; t++) prefix[t] = streams[0][t];
    return { streams: streams, commonLen: commonLen, agreeLen: agreeLen, prefix: prefix, conflicts: conflicts };
}

// 字节 → 可打印预览（不可打印字节用 · 占位）
function skToPrintable(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
        var b = bytes[i];
        out += (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : "·";
    }
    return out;
}

// ---------- 基础模式页面交互 ----------

// 从 C1+P1 恢复密钥流前缀
function skRecoverRun() {
    var out = document.getElementById("sk-ks-out");
    try {
        var c1 = skDecodeInput(skVal("sk-c1"), skRadio("sk-c1-enc"));
        var p1 = skDecodeInput(skVal("sk-p1"), skRadio("sk-p1-enc"));
        if (c1.length === 0) throw new Error("请输入含已知明文的那段密文 C1");
        if (p1.length === 0) throw new Error("请输入已知明文 P1");
        var ks = skRecover(c1, p1);
        document.getElementById("sk-ks-out").textContent = "";
        skRows(out, [
            ["恢复的密钥流前缀（Hex）", skBytesToHex(ks)],
            ["长度", ks.length + " 字节（等于已知明文长度；密文共 " + c1.length + " 字节）"]
        ]);
        showNotification("密钥流恢复完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// 用恢复的密钥流解密待解密密文 C2
function skDecryptRun() {
    var out = document.getElementById("sk-dec-out");
    try {
        var c1 = skDecodeInput(skVal("sk-c1"), skRadio("sk-c1-enc"));
        var p1 = skDecodeInput(skVal("sk-p1"), skRadio("sk-p1-enc"));
        if (c1.length === 0) throw new Error("请先在上方输入密文 C1 与已知明文 P1");
        if (p1.length === 0) throw new Error("请先在上方输入已知明文 P1");
        var ks = skRecover(c1, p1);
        var c2 = skDecodeInput(skVal("sk-c2"), skRadio("sk-c2-enc"));
        if (c2.length === 0) throw new Error("请输入待解密密文 C2");
        var r = skApplyKeystream(c2, ks);
        var rows = [
            ["解密结果（Hex，已恢复前缀部分）", skBytesToHex(r.bytes)],
            ["可打印预览", skToPrintable(r.bytes)],
            ["覆盖情况", "已解出前 " + r.covered + " 字节" +
                (r.uncovered > 0 ? "；第 " + (r.covered + 1) + " 字节起共 " + r.uncovered +
                    " 字节超出已恢复密钥流长度（密钥流仅 " + ks.length + " 字节），无法解出——需要更长的已知明文" : "（整段覆盖）")]
        ];
        skRows(out, rows);
        showNotification("密钥流解密完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// 篡改构造：C' = C ⊕ P ⊕ P'
function skTamperRun() {
    var out = document.getElementById("sk-t-out");
    try {
        var c = skDecodeInput(skVal("sk-t-c"), skRadio("sk-t-c-enc"));
        var p = skDecodeInput(skVal("sk-t-p"), skRadio("sk-t-p-enc"));
        var p2 = skDecodeInput(skVal("sk-t-p2"), skRadio("sk-t-p2-enc"));
        if (c.length === 0) throw new Error("请输入原密文 C");
        if (p.length === 0) throw new Error("请输入原密文对应的明文 P");
        if (p2.length === 0) throw new Error("请输入替换明文 P'");
        var c2 = skTamper(c, p, p2);
        // 自洽回读：C' ⊕ (C⊕P) 应等于 P'
        var ks = skXorMin(c, p);
        var back = skXorMin(c2, ks.slice(0, p2.length));
        var ok = true;
        for (var i = 0; i < p2.length; i++) if (back[i] !== p2[i]) { ok = false; break; }
        skRows(out, [
            ["篡改密文 C' = C ⊕ P ⊕ P'（Hex）", skBytesToHex(c2)],
            ["可打印预览", skToPrintable(c2)],
            ["自洽回读 C' ⊕ (C⊕P)", ok ? "✓ 等于替换明文 P'" : "✗ 回读不一致（内部错误）"],
            ["效果说明", "接收方按原密钥流解密 C' 将得到替换明文 P'（前 " + p2.length + " 字节），无需知道密钥。"]
        ]);
        showNotification("篡改密文构造完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// ---------- 高级模式（多密文分析）页面交互 ----------

var SK_ADV_SEQ = 0;

// 动态添加一组（密文 + 明文假设，各自带显式编码单选）
function skAdvAdd() {
    SK_ADV_SEQ++;
    var seq = SK_ADV_SEQ;
    var div = document.createElement("div");
    div.className = "sk-adv-row";
    div.id = "sk-adv-row-" + seq;
    div.style.cssText = "border:1px solid #dde;padding:8px 10px;margin-bottom:8px;border-radius:6px;";
    div.innerHTML =
        '<div class="pdf-param-row" style="margin-bottom:6px;">' +
        '<label class="param">第 ' + seq + ' 组</label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-c-enc-' + seq + '" value="hex" checked><span>密文 Hex</span></label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-c-enc-' + seq + '" value="text"><span>文本</span></label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-c-enc-' + seq + '" value="base64"><span>Base64</span></label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-p-enc-' + seq + '" value="hex" checked><span>明文 Hex</span></label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-p-enc-' + seq + '" value="text"><span>文本</span></label>' +
        '<label class="encoding-selector-inline"><input type="radio" name="sk-adv-p-enc-' + seq + '" value="base64"><span>Base64</span></label>' +
        '<button type="button" class="btn" style="margin-left:auto;" onclick="skAdvDel(' + seq + ')">删除本组</button>' +
        "</div>" +
        '<div class="input-group" style="margin-bottom:6px;"><label>密文 C（可只填与明文假设等长的前缀）</label>' +
        '<textarea id="sk-adv-c-' + seq + '" rows="2" placeholder="按上方所选编码输入" spellcheck="false"></textarea></div>' +
        '<div class="input-group"><label>已知/猜测明文 P（支持逐字节假设，不确定的字节先留空长度）</label>' +
        '<textarea id="sk-adv-p-' + seq + '" rows="2" placeholder="按上方所选编码输入" spellcheck="false"></textarea></div>';
    document.getElementById("sk-adv-rows").appendChild(div);
}

function skAdvDel(seq) {
    var el = document.getElementById("sk-adv-row-" + seq);
    if (el && el.parentNode) el.parentNode.removeChild(el);
}

function skAdvClear() {
    document.getElementById("sk-adv-rows").innerHTML = "";
    skAdvAdd();
    skAdvAdd();
}

// 多组对齐分析入口
function skAdvRun() {
    var out = document.getElementById("sk-adv-out");
    try {
        var groups = [];
        var rows = document.querySelectorAll(".sk-adv-row");
        for (var i = 0; i < rows.length; i++) {
            var m = rows[i].id.match(/^sk-adv-row-(\d+)$/);
            if (!m) continue;
            var seq = m[1];
            var c = skDecodeInput(skVal("sk-adv-c-" + seq), skRadio("sk-adv-c-enc-" + seq));
            var p = skDecodeInput(skVal("sk-adv-p-" + seq), skRadio("sk-adv-p-enc-" + seq));
            if (c.length === 0 && p.length === 0) continue; // 空行跳过
            if (c.length === 0 || p.length === 0) throw new Error("第 " + (groups.length + 1) + " 组：密文与明文假设须成对填写");
            groups.push({ c: c, p: p });
        }
        if (groups.length < 2) throw new Error("多密文分析至少需要两组（密文 + 明文假设）；单组请用基础模式");
        var r = skAlignAll(groups);
        var lines = [];
        for (var g = 0; g < r.streams.length; g++) {
            lines.push(["第 " + (g + 1) + " 组恢复的密钥流（Hex，" + r.streams[g].length + " 字节）", skBytesToHex(r.streams[g])]);
        }
        lines.push(["公共无冲突密钥流前缀（Hex，" + r.agreeLen + " 字节）", r.agreeLen > 0 ? skBytesToHex(r.prefix) : "（第 0 字节即冲突，无公共可信前缀）"]);
        if (r.conflicts.length === 0) {
            lines.push(["交叉验证", "✅ " + groups.length + " 组在同一位置异或出的密钥流字节全部一致（对齐长度 " +
                r.commonLen + " 字节）——密钥流确为同一前缀且各组明文假设相互印证"]);
        } else {
            var shown = r.conflicts.slice(0, 32);
            var conflictText = "⚠️ 存在 " + r.conflicts.length + " 个冲突位（" +
                (r.conflicts.length > 32 ? "仅列前 32 个；" : "") +
                "不同组明文假设在同一位置异或出的密钥流不一致，说明相应组的假设错误）：\n";
            shown.forEach(function (cf) {
                var per = cf.bytes.map(function (b, gi) {
                    return "第" + (gi + 1) + "组=" + (b < 16 ? "0" : "") + b.toString(16);
                }).join("，");
                conflictText += "位置 " + cf.pos + "（0 起）：" + per + "；以第 1 组为基准，第 " + cf.groups.join("、") + " 组假设在该位置错误\n";
            });
            conflictText += "修正提示：冲突组从冲突位置起的明文假设需要逐字节重新猜测（保持已有可信前缀不动），改完重跑即可。";
            lines.push(["冲突报告", conflictText]);
        }
        skRows(out, lines);
        showNotification("多密文对齐分析完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// 结果区多行渲染（label + 值；值内含 \n 时按多行展示）
function skRows(outEl, rows) {
    outEl.innerHTML = "";
    rows.forEach(function (r) {
        var d1 = document.createElement("div");
        d1.style.cssText = "margin-bottom:8px;font-family:Consolas,monospace;word-break:break-all;white-space:pre-wrap;";
        var b1 = document.createElement("b");
        b1.textContent = r[0] + "：";
        d1.appendChild(b1);
        d1.appendChild(document.createTextNode(r[1]));
        outEl.appendChild(d1);
    });
}

// ---------- 页面加载自测（构造自洽数据回环） ----------
// 用构造性数据（非手写期望值）：取固定密钥流 KS，构造 C1 = P1⊕KS、C2 = P2⊕KS，
// 验证"恢复 → 解密 → 篡改回读"三步与构造值一致（等价于一次最小闭环回归）
function skSelfTest() {
    var el = document.getElementById("sk-selftest");
    if (!el) return;
    try {
        var ks = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]);
        var p1 = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c, 0x20, 0x6f]); // "Hello, o"
        var p2 = new Uint8Array([0x57, 0x6f, 0x72, 0x6c, 0x64, 0x21, 0x0a, 0x09]); // "World!\n\t"
        var c1 = skXorMin(p1, ks);
        var c2 = skXorMin(p2, ks);
        var gotKs = skRecover(c1, p1);
        var dec = skApplyKeystream(c2, gotKs);
        var p2t = new Uint8Array([0x41, 0x64, 0x6d, 0x69, 0x6e, 0x21, 0x00, 0x01]); // "Admin!\x00\x01"
        var ct = skTamper(c2, dec.bytes, p2t);
        var back = skApplyKeystream(ct, gotKs);
        var eq = function (a, b) {
            if (a.length !== b.length) return false;
            for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
            return true;
        };
        el.textContent = "自测：恢复密钥流 " + (eq(gotKs, ks) ? "✓" : "✗") +
            "　解密第二段 " + (dec.uncovered === 0 && eq(dec.bytes, p2) ? "✓" : "✗") +
            "　篡改回读 " + (eq(back.bytes, p2t) ? "✓" : "✗");
    } catch (e) {
        el.textContent = "自测不可用：" + (e.message || e);
    }
}

if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", skSelfTest);
    } else {
        skSelfTest();
    }
}

// ---------------- 文件尾注释块 ----------------
// js/keystream.js —— 密钥流复用分析（page-keystream，菜单：密码分析与攻击）
// 核心函数：skRecover（已知明文恢复密钥流前缀）、skApplyKeystream（前缀解密 + 覆盖统计）、
//   skTamper（C' = C⊕P⊕P' 替换攻击）、skAlignAll（多组逐字节对齐交叉验证 + 冲突定位）、
//   skRecoverRun / skDecryptRun / skTamperRun / skAdvRun（页面入口）。
// Node 对拍：.auto/sk_test.js 用 crypto.randomBytes 随机密钥流做还原/篡改锚点。
if (typeof module !== "undefined" && module.exports) {
    module.exports.skHexToBytes = skHexToBytes;
    module.exports.skBytesToHex = skBytesToHex;
    module.exports.skDecodeInput = skDecodeInput;
    module.exports.skXorMin = skXorMin;
    module.exports.skRecover = skRecover;
    module.exports.skApplyKeystream = skApplyKeystream;
    module.exports.skTamper = skTamper;
    module.exports.skAlignAll = skAlignAll;
    module.exports.skToPrintable = skToPrintable;
}
