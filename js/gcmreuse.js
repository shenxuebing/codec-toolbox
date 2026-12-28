"use strict";

// ---------------- 密码分析与攻击 · GCM nonce 重用攻击演示（page-gcmreuse） ----------------
// 数学原理（NIST SP 800-38D）：
//   每组观测满足 T_i = GHASH_H(A_i ‖ C_i ‖ len块) ⊕ E_K(J0)，其中 H = E_K(0^128)，
//   J0 由 Nonce 派生（12 字节 IV → IV ‖ 00000001，其余长度经 GHASH 派生）。
//   同一 Key+Nonce 下：S1 = GHASH1 ⊕ T1 与 S2 = GHASH2 ⊕ T2 都等于掩码 E_K(J0)，
//   故 S1 ⊕ S2 = 0（密钥被屏蔽），等价地 T1 ⊕ T2 = GHASH1 ⊕ GHASH2。
//   两组标签都能在同一 (Key, Nonce) 下通过验证，即「确认重用」。
// 伪造：已知/猜测第一组明文 P1 → CTR 密钥流前缀 KS = C1 ⊕ P1（同 Nonce 各组共用同一
//   密钥流）→ 目标明文 P2' 构造第二组密文 C2' = P2' ⊕ KS。再由密钥计算掩码 S = E_K(J0)，
//   伪造标签 T2' = GHASH(A2', C2') ⊕ S = T1 ⊕ (GHASH1 ⊕ GHASH2')（Δ 的逆即 GF(2^128) 加法，
//   与乘法一样按异或自逆）。P1 猜错只影响 C2' 解出来的"明文"，不影响 T2' 的可验证性。
// 实现：GF(2^128) 乘法自实现（右移积 + 0xE1 约化，多项式 x^128+x^7+x^6+x^4+x^2+x+1）；
//   AES 单块加密页面内走 WebCrypto（AES-CBC 零 IV 的首密文块等价于 ECB 单块），
//   Node 测试走 node crypto 的 *-ecb，双通道口径一致。

// ---------- 编码小工具（本页自含，Node 对拍可直接 require） ----------

// hex（容忍空格/冒号、奇数位补 0）→ 字节序列
function gcmrHexToBytes(hex) {
    var s = String(hex == null ? "" : hex).trim().replace(/[\s:]+/g, "");
    if (s.length % 2 === 1) s = "0" + s;
    if (s !== "" && !/^[0-9a-fA-F]+$/.test(s)) throw new Error("不是合法的十六进制");
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

// 字节序列 → hex（小写）
function gcmrBytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    return out;
}

function gcmrBase64ToBytes(b64) {
    var s = String(b64 == null ? "" : b64).trim().replace(/\s+/g, "");
    if (s === "") return new Uint8Array(0);
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// 输入编码统一入口（hex/text/base64 显式单选，不自动猜测）
function gcmrDecodeInput(str, enc) {
    if (enc === "text") return new TextEncoder().encode(String(str == null ? "" : str));
    if (enc === "base64") return gcmrBase64ToBytes(str);
    return gcmrHexToBytes(str);
}

function gcmrRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : "";
}

// 任意长度字节异或（取较短者长度）
function gcmrXorBytes(a, b) {
    var n = Math.min(a.length, b.length);
    var out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = a[i] ^ b[i];
    return out;
}

// 16 字节块异或
function gcmrXor16(a, b) {
    var out = new Uint8Array(16);
    for (var i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
    return out;
}

// 常数时间字节组相等比较（长度相等时逐字节异或归零）
function gcmrConstEq(a, b) {
    if (a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
}

// ---------- GF(2^128) 与 GHASH（自实现） ----------

// GF(2^128) 乘法 X•Y：NIST SP 800-38D 算法 1（右移积），
// 约化多项式 R = 0xE1 ‖ 0^120 对应 x^128 + x^7 + x^6 + x^4 + x^2 + x + 1
function gcmrGfMul(X, Y) {
    var Z = new Uint8Array(16);
    var V = new Uint8Array(Y);
    for (var i = 0; i < 16; i++) {
        var b = X[i];
        for (var j = 7; j >= 0; j--) {
            if ((b >> j) & 1) {
                for (var k = 0; k < 16; k++) Z[k] ^= V[k];
            }
            var lsb = V[15] & 1;
            // V 整体右移 1 位（首字节最高位为多项式最高次系数，MSB-first 位序）
            for (var k2 = 15; k2 > 0; k2--) {
                V[k2] = ((V[k2] >>> 1) | ((V[k2 - 1] & 1) << 7)) & 0xff;
            }
            V[0] = (V[0] >>> 1) & 0xff;
            if (lsb) V[0] ^= 0xE1; // 移出的 LSB 为 1 时约化
        }
    }
    return Z;
}

// 输入补零到 16 字节倍数（GHASH 块对齐规则）
function gcmrPadToBlock(bytes) {
    var rem = bytes.length % 16;
    if (rem === 0) return bytes;
    var out = new Uint8Array(bytes.length + (16 - rem));
    out.set(bytes, 0);
    return out;
}

// 64 位比特长度写入 len 块（JS 数值安全域内拆高低 32 位）
function gcmrLen64(blk, off, bitLen) {
    var hi = Math.floor(bitLen / 4294967296);
    var lo = bitLen % 4294967296;
    blk[off] = (hi >>> 24) & 0xff;
    blk[off + 1] = (hi >>> 16) & 0xff;
    blk[off + 2] = (hi >>> 8) & 0xff;
    blk[off + 3] = hi & 0xff;
    blk[off + 4] = (lo >>> 24) & 0xff;
    blk[off + 5] = (lo >>> 16) & 0xff;
    blk[off + 6] = (lo >>> 8) & 0xff;
    blk[off + 7] = lo & 0xff;
}

// GHASH 输入块序列：pad(A) ‖ pad(C) ‖ [len(A)_64 ‖ len(C)_64]（比特长度，大端）
function gcmrBuildBlocks(aad, ct) {
    var blocks = [];
    var pa = gcmrPadToBlock(aad);
    for (var i = 0; i < pa.length; i += 16) blocks.push(pa.slice(i, i + 16));
    var pc = gcmrPadToBlock(ct);
    for (var j = 0; j < pc.length; j += 16) blocks.push(pc.slice(j, j + 16));
    var lenBlk = new Uint8Array(16);
    gcmrLen64(lenBlk, 0, aad.length * 8);
    gcmrLen64(lenBlk, 8, ct.length * 8);
    blocks.push(lenBlk);
    return blocks;
}

// GHASH_H(blocks)：Y 从 0 起，Y = (Y ⊕ 块) • H 逐块累积
function gcmrGhashBlocks(H, blocks) {
    var Y = new Uint8Array(16);
    for (var i = 0; i < blocks.length; i++) {
        Y = gcmrGfMul(gcmrXor16(Y, blocks[i]), H);
    }
    return Y;
}

function gcmrGhash(H, aad, ct) {
    return gcmrGhashBlocks(H, gcmrBuildBlocks(aad, ct));
}

// J0 派生：12 字节 IV → IV ‖ 00000001；其余长度 → GHASH_H(IV‖填充 ‖ 0^64 ‖ [len(IV)]_64)
function gcmrJ0(nonce, H) {
    if (nonce.length === 12) {
        var j0 = new Uint8Array(16);
        j0.set(nonce, 0);
        j0[15] = 1;
        return j0;
    }
    var blocks = [];
    var pn = gcmrPadToBlock(nonce);
    for (var i = 0; i < pn.length; i += 16) blocks.push(pn.slice(i, i + 16));
    var tail = new Uint8Array(16); // 64 个零比特（0^(s+64) 的尾部）+ 64 位 IV 比特长
    gcmrLen64(tail, 8, nonce.length * 8);
    blocks.push(tail);
    return gcmrGhashBlocks(H, blocks);
}

// CTR 计数器递增（低 32 位 +1 回绕）
function gcmrInc32(block) {
    var out = new Uint8Array(block);
    for (var i = 15; i >= 12; i--) {
        out[i] = (out[i] + 1) & 0xff;
        if (out[i] !== 0) break;
    }
    return out;
}

// ---------- AES 单块加密（双通道） ----------

// AES 单块加密（等价 ECB 单块）：
//   浏览器/Node18+ 走 WebCrypto —— AES-CBC 零 IV 下首密文块 = E_K(P1)，取前 16 字节；
//   无 subtle 的 Node 环境回退 node crypto 的 aes-*-ecb（测试对拍通道）
async function gcmrEcbBlock(keyBytes, block) {
    if (typeof crypto !== "undefined" && crypto.subtle && crypto.subtle.importKey) {
        var key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
        var out = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, block));
        return out.slice(0, 16);
    }
    if (typeof require === "function") {
        var nodeCrypto = require("crypto");
        var cipher = nodeCrypto.createCipheriv("aes-" + (keyBytes.length * 8) + "-ecb", Buffer.from(keyBytes), null);
        cipher.setAutoPadding(false); // 单块 ECB：关闭 PKCS 填充，保证输出恰为 16 字节
        var enc = Buffer.concat([cipher.update(Buffer.from(block)), cipher.final()]);
        return new Uint8Array(enc.buffer, enc.byteOffset, enc.byteLength);
    }
    throw new Error("当前环境不支持 WebCrypto（请在浏览器或 Node 18+ 下使用）");
}

// WebCrypto AES-GCM 验签（密文‖标签整体送验；无 WebCrypto 返回 null 交由调用方提示）
async function gcmrWebVerify(keyBytes, nonce, aad, ct, tag) {
    if (!(typeof crypto !== "undefined" && crypto.subtle && crypto.subtle.importKey)) return null;
    var key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    var data = new Uint8Array(ct.length + tag.length);
    data.set(ct, 0);
    data.set(tag, ct.length);
    var params = { name: "AES-GCM", iv: nonce, tagLength: 128 };
    if (aad.length > 0) params.additionalData = aad;
    try {
        await crypto.subtle.decrypt(params, key, data);
        return true;
    } catch (e) {
        return false;
    }
}

// ---------- 攻击核心（纯计算，Node 对拍入口） ----------

// 重用检测：H/S/GHASH/S1⊕S2/两口径差值 + 双标签验签结论
async function gcmrAnalyze(keyBytes, nonce, a1, c1, t1, a2, c2, t2) {
    var H = await gcmrEcbBlock(keyBytes, new Uint8Array(16)); // E_K(0^128)
    var J0 = gcmrJ0(nonce, H);
    var S = await gcmrEcbBlock(keyBytes, J0); // 认证掩码 E_K(J0)
    var G1 = gcmrGhash(H, a1, c1);
    var G2 = gcmrGhash(H, a2, c2);
    var S1 = gcmrXor16(G1, t1); // 还原出的掩码候选 1
    var S2 = gcmrXor16(G2, t2); // 还原出的掩码候选 2
    var ok1 = gcmrConstEq(S1, S);
    var ok2 = gcmrConstEq(S2, S);
    return {
        H: H, J0: J0, S: S, G1: G1, G2: G2, S1: S1, S2: S2,
        sDiff: gcmrXor16(S1, S2),          // S1⊕S2（重用时恒为 0，密钥被屏蔽）
        tDiff: gcmrXor16(t1, t2),          // T1⊕T2
        gDiff: gcmrXor16(G1, G2),          // GHASH1⊕GHASH2
        ok1: ok1, ok2: ok2,
        reuse: ok1 && ok2
    };
}

// 伪造：KS = C1⊕P1 前缀；C2' = P2'⊕KS；Δ = GHASH1 ⊕ GHASH2'；
// T2' 同时按两条等价路径导出（GHASH2'⊕S 与 T1⊕Δ）并要求一致（自洽防线）
async function gcmrForgeCore(keyBytes, nonce, a1, c1, t1, p1, p2, a2t) {
    if (p1.length > c1.length) throw new Error("已知明文长于第一组密文（密钥流只能恢复到密文长度）");
    var ks = gcmrXorBytes(c1, p1); // CTR 密钥流前缀（长度 = len(P1)）
    if (p2.length > ks.length) {
        throw new Error("目标明文 " + p2.length + " 字节超出已恢复密钥流 " + ks.length + " 字节（已知明文不足，先补齐 P1）");
    }
    var c2n = gcmrXorBytes(p2, ks.slice(0, p2.length));
    var H = await gcmrEcbBlock(keyBytes, new Uint8Array(16));
    var S = await gcmrEcbBlock(keyBytes, gcmrJ0(nonce, H));
    var G1 = gcmrGhash(H, a1, c1);
    var G2n = gcmrGhash(H, a2t, c2n);
    var delta = gcmrXor16(G1, G2n);
    var t2n = gcmrXor16(G2n, S);          // 路径一：GHASH2' ⊕ E_K(J0)
    var t2nAlt = gcmrXor16(t1, delta);    // 路径二：T1 ⊕ Δ（GF(2^128) 上异或即逆运算）
    if (!gcmrConstEq(t2n, t2nAlt)) throw new Error("内部一致性校验失败（两条标签推导路径不一致）");
    return {
        ks: ks, c2n: c2n, H: H, S: S,
        G1: G1, G2n: G2n, delta: delta, t2n: t2n,
        t1Valid: gcmrConstEq(gcmrXor16(G1, t1), S),
        roundtrip: gcmrConstEq(gcmrXorBytes(c2n, ks.slice(0, p2.length)), p2)
    };
}

// ---------- 页面交互 ----------

// 结果区多行渲染（label + 等宽值）
function gcmrRows(outEl, rows) {
    outEl.innerHTML = "";
    rows.forEach(function (r) {
        var d1 = document.createElement("div");
        d1.style.cssText = "margin-bottom:8px;font-family:Consolas,monospace;word-break:break-all;";
        var b1 = document.createElement("b");
        b1.textContent = r[0] + "：";
        d1.appendChild(b1);
        d1.appendChild(document.createTextNode(r[1]));
        outEl.appendChild(d1);
    });
}

function gcmrVal(id) {
    var el = document.getElementById(id);
    return el ? el.value : "";
}

function gcmrFail(outId, msg) {
    document.getElementById(outId).textContent = "❌ " + msg;
}

// ① 重用检测
async function gcmrDetect() {
    var out = document.getElementById("gcmr-detect-out");
    try {
        var key = gcmrHexToBytes(gcmrVal("gcmr-key"));
        if ([16, 24, 32].indexOf(key.length) < 0) throw new Error("AES 密钥须为 16/24/32 字节的 hex");
        var nonce = gcmrHexToBytes(gcmrVal("gcmr-nonce"));
        if (nonce.length === 0) throw new Error("请输入公共 Nonce（常规 12 字节 hex）");
        var c1 = gcmrHexToBytes(gcmrVal("gcmr-c1"));
        var t1 = gcmrHexToBytes(gcmrVal("gcmr-t1"));
        if (t1.length !== 16) throw new Error("第一组标签须为 16 字节（32 位 hex）");
        var c2 = gcmrHexToBytes(gcmrVal("gcmr-c2"));
        var t2 = gcmrHexToBytes(gcmrVal("gcmr-t2"));
        if (t2.length !== 16) throw new Error("第二组标签须为 16 字节（32 位 hex）");
        var a1 = gcmrDecodeInput(gcmrVal("gcmr-a1"), gcmrRadio("gcmr-a1-enc"));
        var a2 = gcmrDecodeInput(gcmrVal("gcmr-a2"), gcmrRadio("gcmr-a2-enc"));
        if (c1.length === 0 && a1.length === 0) throw new Error("第一组密文与 AAD 不能同时为空");
        if (c2.length === 0 && a2.length === 0) throw new Error("第二组密文与 AAD 不能同时为空");

        var r = await gcmrAnalyze(key, nonce, a1, c1, t1, a2, c2, t2);
        var verdict;
        if (r.reuse) {
            verdict = "✅ 确认重用：两组标签均可在同一 Key+Nonce 下通过验证。" +
                "S1 = S2 = E_K(J0)，S1⊕S2 = 0（密钥被屏蔽）；且 T1⊕T2 = GHASH1⊕GHASH2（掩码相互抵消）。" +
                "同一 Nonce 之下两段密文共用同一 CTR 密钥流，可直接进入伪造标签页签。";
        } else if (r.ok1 || r.ok2) {
            verdict = "⚠️ 仅第 " + (r.ok1 ? "一" : "二") + "组标签与该 (Key, Nonce) 匹配，另一组不匹配（S" +
                (r.ok1 ? "2" : "1") + " ≠ E_K(J0)）：两组并非同一 Key+Nonce 所出，或输入有误。";
        } else {
            verdict = "❌ 未确认重用：两组标签与该 (Key, Nonce) 均不匹配（S1、S2 都不等于 E_K(J0)），" +
                "请核对密钥、Nonce、密文、标签与 AAD 的输入。";
        }
        gcmrRows(out, [
            ["H = E_K(0^128)", gcmrBytesToHex(r.H)],
            ["J0", gcmrBytesToHex(r.J0)],
            ["掩码 S = E_K(J0)", gcmrBytesToHex(r.S)],
            ["GHASH1 = GHASH_H(A1,C1)", gcmrBytesToHex(r.G1)],
            ["GHASH2 = GHASH_H(A2,C2)", gcmrBytesToHex(r.G2)],
            ["S1 = GHASH1 ⊕ T1", gcmrBytesToHex(r.S1)],
            ["S2 = GHASH2 ⊕ T2", gcmrBytesToHex(r.S2)],
            ["S1 ⊕ S2", gcmrBytesToHex(r.sDiff) + (gcmrConstEq(r.sDiff, new Uint8Array(16)) ? "　← 全零（同一 Key+Nonce）" : "　← 非零（非同一 Key+Nonce）")],
            ["T1 ⊕ T2", gcmrBytesToHex(r.tDiff)],
            ["GHASH1 ⊕ GHASH2", gcmrBytesToHex(r.gDiff)],
            ["标签校验", "第一组 " + (r.ok1 ? "✓" : "✗") + "　第二组 " + (r.ok2 ? "✓" : "✗")],
            ["判定", verdict]
        ]);
        showNotification("GCM 重用检测完成");
    } catch (e) {
        gcmrFail("gcmr-detect-out", e.message || e);
    }
}

// ② 伪造标签
async function gcmrForge() {
    try {
        var key = gcmrHexToBytes(gcmrVal("gcmr-key"));
        if ([16, 24, 32].indexOf(key.length) < 0) throw new Error("AES 密钥须为 16/24/32 字节的 hex");
        var nonce = gcmrHexToBytes(gcmrVal("gcmr-nonce"));
        if (nonce.length === 0) throw new Error("请输入公共 Nonce（常规 12 字节 hex）");
        var c1 = gcmrHexToBytes(gcmrVal("gcmr-c1"));
        var t1 = gcmrHexToBytes(gcmrVal("gcmr-t1"));
        if (t1.length !== 16) throw new Error("第一组标签须为 16 字节（32 位 hex）");
        var a1 = gcmrDecodeInput(gcmrVal("gcmr-a1"), gcmrRadio("gcmr-a1-enc"));
        var p1 = gcmrDecodeInput(gcmrVal("gcmr-p1"), gcmrRadio("gcmr-p1-enc"));
        var p2 = gcmrDecodeInput(gcmrVal("gcmr-p2"), gcmrRadio("gcmr-p2-enc"));
        var a2t = gcmrDecodeInput(gcmrVal("gcmr-a2t"), gcmrRadio("gcmr-a2t-enc"));
        if (p1.length === 0) throw new Error("请输入第一组已知/猜测明文 P1");
        if (p2.length === 0) throw new Error("请输入目标明文 P2'");

        var r = await gcmrForgeCore(key, nonce, a1, c1, t1, p1, p2, a2t);
        var verify = await gcmrWebVerify(key, nonce, a2t, r.c2n, r.t2n);
        var rows = [
            ["密钥流 KS = C1 ⊕ P1（前缀）", gcmrBytesToHex(r.ks) + "　（" + r.ks.length + " 字节）"],
            ["目标密文 C2' = P2' ⊕ KS", gcmrBytesToHex(r.c2n) + "　（" + r.c2n.length + " 字节）"],
            ["H = E_K(0^128)", gcmrBytesToHex(r.H)],
            ["掩码 S = E_K(J0)", gcmrBytesToHex(r.S)],
            ["GHASH1（原第一组）", gcmrBytesToHex(r.G1)],
            ["GHASH2' = GHASH_H(A2',C2')", gcmrBytesToHex(r.G2n)],
            ["Δ = GHASH1 ⊕ GHASH2'", gcmrBytesToHex(r.delta)],
            ["伪造标签 T2' = GHASH2' ⊕ S = T1 ⊕ Δ", gcmrBytesToHex(r.t2n)],
            ["源标签 T1 与 (Key,Nonce) 匹配", r.t1Valid ? "✓（T1 = GHASH1 ⊕ S）" : "✗（第一组标签本身对不上该 Key+Nonce，伪造出的 T2' 验证方也过不了）"],
            ["C2' 按密钥流回读", r.roundtrip ? "✓ 等于目标明文 P2'" : "✗ 回读不一致（内部错误）"]
        ];
        if (verify === true) {
            rows.push(["WebCrypto AES-GCM 验证", "✅ 伪造标签通过验证（密文+AAD+T2' 在同一 Key+Nonce 下为合法记录）"]);
        } else if (verify === false) {
            rows.push(["WebCrypto AES-GCM 验证", "❌ 未通过（请检查输入）"]);
        } else {
            rows.push(["WebCrypto AES-GCM 验证", "当前环境无 WebCrypto，以手工 GHASH 推导为准（Node 对拍双通道已验证）"]);
        }
        rows.push(["效果说明", "接收方用同一 Key+Nonce 解密验证 (A2', C2', T2') 将得到明文 P2' 且验签通过。" +
            "若 P1 只是猜测值，T2' 依旧有效，只是解出的明文会随猜测偏差整体漂移。"]);
        gcmrRows(document.getElementById("gcmr-forge-out"), rows);
        showNotification("伪造标签计算完成");
    } catch (e) {
        gcmrFail("gcmr-forge-out", e.message || e);
    }
}

// ---------- 页面加载自测（NIST SP 800-38D 附录 B Test Case 2） ----------
// K = 0^128、IV = 0^96、P = 单块 0：期望 C = 0388dace60b6a392f328c2b971b2fe78，
// T = ab6e47d42cec13bdf53a67b21257bddf（同时覆盖 ECB 单块、J0、CTR 首块与 GHASH 全链路）
async function gcmrSelfTest() {
    var el = document.getElementById("gcmr-selftest");
    if (!el) return;
    try {
        var key = new Uint8Array(16), iv = new Uint8Array(12), pt = new Uint8Array(16);
        var H = await gcmrEcbBlock(key, new Uint8Array(16));
        var J0 = gcmrJ0(iv, H);
        var ks1 = await gcmrEcbBlock(key, gcmrInc32(J0)); // CTR 数据首块
        var c = gcmrXorBytes(pt, ks1);
        var S = await gcmrEcbBlock(key, J0);
        var t = gcmrXor16(gcmrGhash(H, new Uint8Array(0), c), S);
        var okC = gcmrBytesToHex(c) === "0388dace60b6a392f328c2b971b2fe78";
        var okT = gcmrBytesToHex(t) === "ab6e47d42cec13bdf53a67b21257bddf";
        el.textContent = "自测（NIST SP 800-38D 附录 B Test Case 2）：C " + (okC ? "✓" : "✗") +
            "　T " + (okT ? "✓" : "✗");
    } catch (e) {
        el.textContent = "自测不可用：" + (e.message || e);
    }
}

if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", gcmrSelfTest);
    } else {
        gcmrSelfTest();
    }
}

// ---------------- 文件尾注释块 ----------------
// js/gcmreuse.js —— GCM nonce 重用攻击演示（page-gcmreuse，菜单：密码分析与攻击）
// 核心函数：gcmrGfMul（GF(2^128) 右移积乘法）、gcmrGhash（GHASH）、gcmrJ0（掩码输入派生）、
//   gcmrEcbBlock（AES 单块：WebCrypto 主通道 / node crypto 回退）、
//   gcmrAnalyze（重用检测纯计算）、gcmrForgeCore（密钥流恢复 + Δ 伪造标签纯计算）、
//   gcmrDetect / gcmrForge（页面入口）。
// Node 对拍：.auto/gcmr_test.js 用 node crypto AES-GCM/ECB 做独立锚点（重用判定、伪造标签验签）。
if (typeof module !== "undefined" && module.exports) {
    module.exports.gcmrHexToBytes = gcmrHexToBytes;
    module.exports.gcmrBytesToHex = gcmrBytesToHex;
    module.exports.gcmrDecodeInput = gcmrDecodeInput;
    module.exports.gcmrXorBytes = gcmrXorBytes;
    module.exports.gcmrXor16 = gcmrXor16;
    module.exports.gcmrConstEq = gcmrConstEq;
    module.exports.gcmrGfMul = gcmrGfMul;
    module.exports.gcmrBuildBlocks = gcmrBuildBlocks;
    module.exports.gcmrGhashBlocks = gcmrGhashBlocks;
    module.exports.gcmrGhash = gcmrGhash;
    module.exports.gcmrJ0 = gcmrJ0;
    module.exports.gcmrInc32 = gcmrInc32;
    module.exports.gcmrEcbBlock = gcmrEcbBlock;
    module.exports.gcmrWebVerify = gcmrWebVerify;
    module.exports.gcmrAnalyze = gcmrAnalyze;
    module.exports.gcmrForgeCore = gcmrForgeCore;
}
