'use strict';

// ============================================================
// SM2 / SM4 密文结构与模式分析 —— page-cipanalysis（「密码分析与攻击」分组）
// 功能定位（密评 / 教学分析，纯本地计算）：
//   Tab1 SM2 密文结构分析：多组样本（Hex/Base64 显式选择）→ 定位 C1（椭圆曲线
//        点校验：65 字节 04||x||y 或 64 字节 x||y 裸坐标，用 sm2curve.js 曲线方程
//        验证定位边界）→ 判定 C1C2C3 / C1C3C2 排列；提供私钥时以 SM3 重算 C3
//        精确判定（GM/T 0003 KDF 解出明文后复核 SM3(x2‖M‖y2)）；另识别
//        GM/T 0009 SM2Cipher 的 ASN.1/DER 封装形态（x/y/hash/cipher 四元组）。
//   Tab2 分组算法密文分析：16/8 字节对齐检查、相同密文块重复检测（ECB 特征）、
//        块数统计与香农熵提示，多组样本对比。
// 依赖（均在本文件之前加载）：asn1.js（asn1ParseTlv，DER 封装识别）、
//   sm2curve.js（SM2 曲线常量与点运算）、sm-crypto（smCrypto.sm3，SM3/KDF）。
//   字节/编码小工具本地自备（cip- 前缀），不依赖 gmsm.js，保证 Node 可独立对拍。
// 页面元素 ID / 函数名统一前缀 cip- / cip（与全站无冲突）。
// 核心纯函数（cipAnalyzeSm2Core / cipKdf / cipAnalyzeBlockCore）不触碰 DOM，
// Node 下加载依赖后可直接对拍（文件尾导出）。
// ============================================================

// ---------- 基础工具 ----------

// 清洗 Hex：去空白 / 冒号 / 逗号 / 0x 前缀，统一小写
function cipCleanHex(str) {
    return String(str || '').replace(/0[xX]/g, '').replace(/[\s:,]/g, '').toLowerCase();
}

// Hex → 字节数组（严格校验，非法抛中文错误）
function cipHexToBytes(hex, what) {
    var s = cipCleanHex(hex);
    if (s.length === 0 || s.length % 2 !== 0 || !/^[0-9a-f]+$/.test(s)) {
        throw new Error((what || '输入') + '不是合法的 Hex 字符串（长度须为偶数且仅含 0-9 a-f）');
    }
    var bytes = [];
    for (var i = 0; i < s.length; i += 2) {
        bytes.push(parseInt(s.substr(i, 2), 16));
    }
    return bytes;
}

// Base64 / base64url → 字节数组
function cipBase64ToBytes(raw, what) {
    var cleaned = String(raw || '').replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
    var bin;
    try {
        bin = atob(cleaned);
    } catch (e) {
        throw new Error((what || '输入') + '不是合法的 Base64 字符串');
    }
    var bytes = [];
    for (var i = 0; i < bin.length; i++) {
        bytes.push(bin.charCodeAt(i));
    }
    return bytes;
}

// 本页输入字节解析：格式显式单选（'hex' | 'base64'），严禁自动猜测
function cipInputToBytes(raw, fmt, what) {
    if (!String(raw || '').trim()) {
        throw new Error('请先输入' + what);
    }
    return fmt === 'base64' ? cipBase64ToBytes(raw, what) : cipHexToBytes(raw, what);
}

// BigInt → 定长（32 字节）字节数组
function cipBigTo32(v) {
    var hex = v.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    if (hex.length > 64) throw new Error('坐标超出 32 字节（非 SM2 曲线点）');
    while (hex.length < 64) hex = '0' + hex;
    var out = [];
    for (var i = 0; i < 64; i += 2) {
        out.push(parseInt(hex.substr(i, 2), 16));
    }
    return out;
}

// 字节数组 → BigInt（无符号）
function cipBytesToBig(bytes) {
    var v = 0n;
    for (var i = 0; i < bytes.length; i++) {
        v = v * 256n + BigInt(bytes[i]);
    }
    return v;
}

// SM3（输入字节数组 → 返回 Hex）；sm-crypto 未加载时抛错
function cipSm3(bytes) {
    if (typeof smCrypto === 'undefined' || !smCrypto.sm3) {
        throw new Error('sm-crypto 未加载（SM3 计算不可用）');
    }
    return smCrypto.sm3(bytes);
}

// GM/T 0003 KDF：Ha_i = SM3(x2‖y2‖ct)，ct 从 1 起的 32 位大端计数器，拼接后截取 klen 字节
function cipKdf(x2, y2, klen) {
    var need = Math.ceil(klen / 32); // 所需 SM3 输出组数
    var out = [];
    for (var ct = 1; ct <= need; ct++) {
        var seed = x2.concat(y2, [(ct >> 24) & 0xff, (ct >> 16) & 0xff, (ct >> 8) & 0xff, ct & 0xff]);
        var h = cipSm3(seed);
        for (var i = 0; i < 64; i += 2) {
            out.push(parseInt(h.substr(i, 2), 16));
        }
    }
    return out.slice(0, klen);
}

// ---------- SM2 密文结构分析（核心纯函数） ----------

// bytes：密文字节数组；privHex：SM2 私钥 Hex（可空；提供时以 SM3 校验精确判定排列）
// 返回分析结果对象（纯数据，渲染与它分离）：
//   { der: {...}|null, c1: {...}|null, layouts:[...], final, plaintext, errors:[...] }
function cipAnalyzeSm2Core(bytes, privHex) {
    var res = { len: bytes.length, der: null, c1: null, layouts: [], final: null, plaintext: null, notes: [], privProvided: !!privHex };
    if (bytes.length < 65 + 32) {
        res.errors = ['长度 ' + bytes.length + ' 字节过短：SM2 裸密文至少应含 C1(64/65) + C3(32)'];
        return res;
    }

    // --- 形态一：GM/T 0009 SM2Cipher 的 ASN.1/DER 封装 ---
    // SM2Cipher ::= SEQUENCE { XCoordinate INTEGER, YCoordinate INTEGER,
    //                          HASH OCTET STRING, CipherData OCTET STRING }
    if (bytes[0] === 0x30) {
        try {
            var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
            if (root.totalLen === bytes.length && root.children.length === 4 &&
                root.children[0].tagFirst === 0x02 && root.children[1].tagFirst === 0x02 &&
                root.children[2].tagFirst === 0x04 && root.children[3].tagFirst === 0x04) {
                var content = function (n) { return n.rawBytes.slice(n.headerLen); };
                var xB = content(root.children[0]);
                var yB = content(root.children[1]);
                res.der = {
                    xOff: root.children[0].contentStart, xLen: xB.length,
                    yOff: root.children[1].contentStart, yLen: yB.length,
                    hashOff: root.children[2].contentStart, hashLen: content(root.children[2]).length,
                    dataOff: root.children[3].contentStart, dataLen: content(root.children[3]).length
                };
                res.notes.push('识别为 GM/T 0009 SM2Cipher 的 ASN.1/DER 封装（非裸密文）：x‖y 即 C1 点坐标，HASH 即 C3，CipherData 即 C2');
                // DER 形态同时给出裸等价分解，供后续布局判定（合成 04||x||y 起始）
                var pt = { inf: false, x: cipBytesToBig(xB), y: cipBytesToBig(yB) };
                if (!sm2cOnCurve(pt)) {
                    res.notes.push('警告：DER 内 x/y 坐标不满足 SM2 曲线方程，疑似非 SM2 密文');
                }
                var flat = [0x04].concat(cipBigTo32(pt.x), cipBigTo32(pt.y))
                    .concat(content(root.children[2]), content(root.children[3])); // C1||C3||C2 等价
                var sub = cipAnalyzeSm2Core(flat, privHex);
                sub.der = res.der; // 保留 DER 偏移展示
                sub.notes = res.notes.concat(sub.notes);
                sub.notes.push('DER 已展开为裸密文（04‖x‖y‖hash‖cipher）再行排列判定');
                return sub;
            }
        } catch (e) { /* 非 DER，继续裸密文判定 */ }
    }

    // --- 定位 C1：曲线方程校验（65 字节 04||x||y 优先，其次 64 字节裸坐标） ---
    var c1Len = 0;
    var c1Point = null;
    if (bytes[0] === 0x04 && bytes.length >= 65) {
        var p65 = { inf: false, x: cipBytesToBig(bytes.slice(1, 33)), y: cipBytesToBig(bytes.slice(33, 65)) };
        if (sm2cOnCurve(p65)) {
            c1Len = 65;
            c1Point = p65;
            res.notes.push('C1 为 65 字节非压缩点（04‖x‖y），x/y 满足 SM2 曲线方程');
        }
    }
    if (!c1Len) {
        var p64 = { inf: false, x: cipBytesToBig(bytes.slice(0, 32)), y: cipBytesToBig(bytes.slice(32, 64)) };
        if (sm2cOnCurve(p64)) {
            c1Len = 64;
            c1Point = p64;
            res.notes.push('C1 为 64 字节裸坐标（x‖y，无 04 前缀，sm-crypto 风格），满足 SM2 曲线方程');
        }
    }
    if (!c1Len) {
        // 起始位置均不是合法点：扫描 04 前缀的合法点（非常规封装）
        for (var o = 1; o + 65 <= bytes.length; o++) {
            if (bytes[o] === 0x04) {
                var pO = { inf: false, x: cipBytesToBig(bytes.slice(o + 1, o + 33)), y: cipBytesToBig(bytes.slice(o + 33, o + 65)) };
                if (sm2cOnCurve(pO)) {
                    res.errors = ['起始位置不是合法 SM2 曲线点；在偏移 ' + o + ' 处发现合法点 04‖x‖y —— C1 不在密文头部，属非标准封装，已中止自动分解'];
                    return res;
                }
            }
        }
        res.errors = ['起始 64/65 字节均不满足 SM2 曲线方程，且未扫描到合法曲线点：不是可识别的 SM2 裸密文'];
        return res;
    }
    res.c1 = { off: 0, len: c1Len, x: cipBigTo32(c1Point.x), y: cipBigTo32(c1Point.y) };

    var tail = bytes.length - c1Len;
    if (tail < 32) {
        res.errors = ['C1 之后仅剩 ' + tail + ' 字节，不足容纳 C3（32 字节）'];
        return res;
    }
    var c2Len = tail - 32;

    // --- 两种候选布局 ---
    function layout(name, c3Off, c2Off) {
        var c3 = bytes.slice(c3Off, c3Off + 32);
        var c2 = bytes.slice(c2Off, c2Off + c2Len);
        return { name: name, c2Off: c2Off, c2Len: c2Len, c2: c2, c3Off: c3Off, c3Len: 32, c3: c3, verified: null };
    }
    var layouts = [
        layout('C1C3C2', c1Len, c1Len + 32),
        layout('C1C2C3', bytes.length - 32, c1Len)
    ];
    res.layouts = layouts;

    // --- 私钥可用：KDF 解密 + SM3 复核 C3，精确判定（GM/T 0003 第 6 部分） ---
    if (privHex) {
        var dHex = String(privHex).replace(/^0x/i, '').replace(/\s/g, '').toLowerCase();
        if (!/^[0-9a-f]{1,64}$/.test(dHex)) {
            res.notes.push('私钥不是合法 Hex 标量，SM3 精确校验跳过');
            return res;
        }
        var d = BigInt('0x' + dHex);
        if (d === 0n) {
            res.notes.push('私钥为 0，SM3 精确校验跳过');
            return res;
        }
        // (x2,y2) = [d]C1（解密方向：d·C1 = d·k·G = k·P_B）
        var p2 = sm2cMul(d, c1Point);
        if (p2.inf) {
            res.notes.push('[d]C1 为无穷远点（私钥与 C1 不匹配），SM3 精确校验跳过');
            return res;
        }
        var x2 = cipBigTo32(p2.x);
        var y2 = cipBigTo32(p2.y);
        for (var li = 0; li < layouts.length; li++) {
            var lay = layouts[li];
            try {
                var ks = cipKdf(x2, y2, lay.c2Len);
                var m = [];
                for (var bi = 0; bi < lay.c2Len; bi++) {
                    m.push(lay.c2[bi] ^ ks[bi]);
                }
                // 复核 C3：SM3(x2‖M‖y2) 应等于该布局中 C3 候选值（GM/T 0003 第 6 部分）
                var expect = cipSm3(x2.concat(m, y2));
                lay.plaintext = m;
                lay.expectC3 = expect;
                lay.c3Ok = (expect === cipHex(lay.c3));
            } catch (e) {
                lay.c3Ok = null;
            }
        }
        var hit = layouts.filter(function (l) { return l.c3Ok === true; });
        if (hit.length === 1) {
            res.final = hit[0].name;
            var mp = hit[0].plaintext;
            var printable = true;
            for (var mi = 0; mi < mp.length; mi++) {
                if (mp[mi] < 0x09 || (mp[mi] < 0x20 && mp[mi] !== 0x0a && mp[mi] !== 0x0d) || mp[mi] > 0x7e) { printable = false; break; }
            }
            res.plaintext = printable
                ? '【文本】' + mp.map(function (b) { return String.fromCharCode(b); }).join('')
                : '【Hex】' + cipHex(mp);
            res.notes.push('提供私钥：' + hit[0].name + ' 布局的 C3 经 SM3(x2‖M‖y2) 重算完全一致，判定唯一且精确');
            var other = layouts.filter(function (l) { return l !== hit[0]; })[0];
            res.notes.push('另一布局 ' + other.name + ' 的 C3 校验不通过（' + (other.c3Ok === false ? 'SM3 不一致' : '计算异常') + '）');
        } else if (hit.length === 0) {
            res.notes.push('提供私钥但两种布局的 C3 校验均不通过：私钥可能不是本密文的加密私钥，或数据被截断/篡改');
        } else {
            res.notes.push('两种布局 C3 同时通过（理论上不应出现，C3 恰为对称位置重合），请人工复核');
        }
    } else {
        res.notes.push('未提供私钥：仅能按标准布局给出两种候选分解（C3 位置无法用 SM3 证实），sm-crypto 密文（C1 无 04 前缀）默认输出 C1C3C2 供参考');
    }
    return res;
}

// 字节数组 → Hex（本地小工具，避免与 gmsm 命名耦合）
function cipHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
        out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
}

// ---------- 分组算法密文分析（核心纯函数） ----------

// bytes：密文字节数组 → { len, aligned16, aligned8, blockLen, blocks, dupCount, entropy, hint }
function cipAnalyzeBlockCore(bytes) {
    var res = {
        len: bytes.length,
        aligned16: bytes.length % 16 === 0,
        aligned8: bytes.length % 8 === 0,
        blockLen: 16,
        blocks: [],
        dupCount: 0,
        entropy: 0,
        hint: ''
    };
    if (bytes.length === 0) {
        res.hint = '空输入';
        return res;
    }
    // 主分析按 16 字节块（AES/SM4）；长度仅 8 对齐时降级为 8 字节块（DES/3DES）
    var blockLen = res.aligned16 ? 16 : (res.aligned8 && bytes.length >= 8 ? 8 : 16);
    res.blockLen = blockLen;
    var nBlocks = Math.floor(bytes.length / blockLen);
    var seen = {};
    for (var i = 0; i < nBlocks; i++) {
        var hex = cipHex(bytes.slice(i * blockLen, (i + 1) * blockLen));
        var idxs = seen[hex];
        if (idxs) {
            idxs.push(i);
            res.dupCount++;
        } else {
            seen[hex] = [i];
        }
        res.blocks.push({ idx: i, hex: hex, dupOf: idxs ? idxs[0] : null });
    }
    // 香农熵（全样本字节分布，上限 8 bit）
    var freq = {};
    for (var bi = 0; bi < bytes.length; bi++) {
        freq[bytes[bi]] = (freq[bytes[bi]] || 0) + 1;
    }
    var ent = 0;
    for (var k in freq) {
        var p = freq[k] / bytes.length;
        ent -= p * Math.log2(p);
    }
    res.entropy = ent;
    res.uniqueBlocks = Object.keys(seen).length;
    // 结论提示
    var hints = [];
    if (!res.aligned16 && !res.aligned8) {
        hints.push('长度非 16/8 字节对齐 → 流密码（RC4/ZUC/ChaCha20）或分组密码的流模式（CTR/OFB/CFB）更可能');
    } else if (res.aligned16) {
        hints.push('长度 16 字节对齐（' + nBlocks + ' 块）→ 符合 AES/SM4 分组密文（ECB/CBC 带 PKCS 填充）特征');
    }
    if (res.dupCount > 0) {
        hints.push('检测到 ' + res.dupCount + ' 个重复密文块 → ECB 模式典型特征（相同明文块 → 相同密文块）；CBC 固定 IV 且首块明文相同时仅首块重复，不会成片重复');
    } else {
        hints.push('无重复密文块 → 不支持 ECB 判断（CBC/CTR/流密码在随机化 IV/nonce 下均无重复）');
    }
    if (res.entropy < 6.5) {
        hints.push('熵 ' + ent.toFixed(2) + ' bit/字节偏低（<6.5）→ 明文冗余度高或密钥流复用，值得进一步分析');
    } else {
        hints.push('熵 ' + ent.toFixed(2) + ' bit/字节，接近随机（8 为理论上限）');
    }
    res.hint = hints.join('；');
    return res;
}

// ---------- 页面动作：Tab1 SM2 密文分析 ----------

function cipSm2Run() {
    var outEl = document.getElementById('cip-sm2-out');
    outEl.textContent = '';
    try {
        var fmt = cipGetRadio('cip-sm2-fmt');
        var privHex = document.getElementById('cip-sm2-priv').value.trim();
        var lines = document.getElementById('cip-sm2-in').value.split(/\r?\n/).filter(function (l) { return l.trim(); });
        if (lines.length === 0) {
            throw new Error('请先输入至少一组密文样本（每行一组）');
        }
        outEl.textContent = '';
        for (var i = 0; i < lines.length; i++) {
            var sample = lines[i];
            try {
                var bytes = cipInputToBytes(sample, fmt, '第 ' + (i + 1) + ' 组样本');
                var r = cipAnalyzeSm2Core(bytes, privHex);
                cipRenderSm2(outEl, i + 1, bytes, r);
            } catch (e) {
                cipAddNote(outEl, '第 ' + (i + 1) + ' 组样本解析失败：' + (e && e.message ? e.message : e), true);
            }
        }
        showNotification('SM2 密文分析完成（' + lines.length + ' 组）');
    } catch (e) {
        outEl.textContent = '❌ ' + (e && e.message ? e.message : e);
        showNotification(e && e.message ? e.message : String(e));
    }
}

// 单组 SM2 结果渲染（cert.js certAddTable 全局复用）
function cipRenderSm2(outEl, no, bytes, r) {
    if (r.errors && r.errors.length) {
        cipAddNote(outEl, '样本 ' + no + '（' + bytes.length + ' 字节）：' + r.errors.join('；'), true);
        return;
    }
    var rows = [
        { label: '密文长度', value: bytes.length + ' 字节（' + (bytes.length * 2) + ' 位 Hex）' }
    ];
    if (r.der) {
        rows.push({ label: '封装形态', value: 'ASN.1/DER（GM/T 0009 SM2Cipher 四元组）', cls: 'jwt-valid' });
        rows.push({ label: 'x 坐标（C1.x）', value: '偏移 ' + r.der.xOff + '，' + r.der.xLen + ' 字节' });
        rows.push({ label: 'y 坐标（C1.y）', value: '偏移 ' + r.der.yOff + '，' + r.der.yLen + ' 字节' });
        rows.push({ label: 'HASH（C3）', value: '偏移 ' + r.der.hashOff + '，' + r.der.hashLen + ' 字节' });
        rows.push({ label: 'CipherData（C2）', value: '偏移 ' + r.der.dataOff + '，' + r.der.dataLen + ' 字节' });
    }
    if (r.c1) {
        rows.push({
            label: 'C1（椭圆曲线点）',
            value: '偏移 ' + r.c1.off + '，' + r.c1.len + ' 字节，' + (r.c1.len === 65 ? '04‖x‖y' : 'x‖y 裸坐标（无 04 前缀）') +
                '，x=' + cipHex(r.c1.x).substr(0, 16) + '…，曲线方程校验通过',
            cls: 'jwt-valid'
        });
    }
    if (r.final) {
        rows.push({ label: '排列判定', value: '✅ ' + r.final + '（C3 SM3 校验通过）', cls: 'jwt-valid' });
    } else if (r.layouts.length) {
        var hit = r.layouts.filter(function (l) { return l.c3Ok === true; });
        rows.push({
            label: '排列判定',
            value: (hit.length === 0 && r.privProvided) ? '两种布局 SM3 校验均未通过（私钥不匹配或数据异常）' : '未能唯一确定（见下方候选分解）',
            cls: 'jwt-invalid'
        });
    }
    for (var i = 0; i < r.layouts.length; i++) {
        var l = r.layouts[i];
        var mark = l.c3Ok === true ? '✅（SM3 一致）' : (l.c3Ok === false ? '❌（SM3 不一致）' : '（未校验）');
        rows.push({
            label: '候选 ' + l.name,
            value: 'C2：偏移 ' + l.c2Off + '，' + l.c2Len + ' 字节｜C3：偏移 ' + l.c3Off + '，32 字节 ' + mark
        });
    }
    if (r.plaintext) {
        rows.push({ label: '私钥解密明文', value: r.plaintext, cls: 'jwt-valid' });
    }
    for (var ni = 0; ni < r.notes.length; ni++) {
        rows.push({ label: '说明', value: r.notes[ni] });
    }
    certAddTable(outEl, '样本 ' + no + '：SM2 密文结构分解', rows);
}

function cipSm2Clear() {
    document.getElementById('cip-sm2-in').value = '';
    document.getElementById('cip-sm2-priv').value = '';
    document.getElementById('cip-sm2-out').textContent = '已清空';
}

// ---------- 页面动作：Tab2 分组密文分析 ----------

function cipBlockRun() {
    var outEl = document.getElementById('cip-blk-out');
    outEl.textContent = '';
    try {
        var fmt = cipGetRadio('cip-blk-fmt');
        var lines = document.getElementById('cip-blk-in').value.split(/\r?\n/).filter(function (l) { return l.trim(); });
        if (lines.length === 0) {
            throw new Error('请先输入至少一组密文样本（每行一组）');
        }
        var samples = [];
        for (var i = 0; i < lines.length; i++) {
            samples.push(cipInputToBytes(lines[i], fmt, '第 ' + (i + 1) + ' 组样本'));
        }
        // 跨样本块重复对比（相同密钥 ECB 加密相同明文时跨样本也重复）
        var across = {};
        for (var s = 0; s < samples.length; s++) {
            var r = cipAnalyzeBlockCore(samples[s]);
            for (var b = 0; b < r.blocks.length; b++) {
                var hex = r.blocks[b].hex;
                if (!across[hex]) across[hex] = [];
                across[hex].push('样本' + (s + 1) + '#块' + (b + 1));
            }
        }
        var dupAcross = Object.keys(across).filter(function (k) { return across[k].length > 1; });
        for (var s2 = 0; s2 < samples.length; s2++) {
            cipRenderBlock(outEl, s2 + 1, samples[s2], cipAnalyzeBlockCore(samples[s2]));
        }
        if (samples.length > 1) {
            var rows = [];
            if (dupAcross.length) {
                rows.push({ label: '跨样本重复块', value: dupAcross.length + ' 个块 Hex 在多组样本中出现：' + dupAcross.slice(0, 3).map(function (k) { return k + ' ← ' + across[k].join('、'); }).join('；') + (dupAcross.length > 3 ? ' …' : ''), cls: 'jwt-invalid' });
                rows.push({ label: '跨样本结论', value: '多组样本存在相同密文块 → 极可能同密钥 ECB（或确定性 nonce），相同块即相同明文', cls: 'jwt-invalid' });
            } else {
                rows.push({ label: '跨样本重复块', value: '各组样本之间无相同密文块', cls: 'jwt-valid' });
            }
            certAddTable(outEl, '跨样本对比', rows);
        }
        showNotification('分组密文分析完成（' + samples.length + ' 组）');
    } catch (e) {
        outEl.textContent = '❌ ' + (e && e.message ? e.message : e);
        showNotification(e && e.message ? e.message : String(e));
    }
}

// 单组分组密文结果渲染
function cipRenderBlock(outEl, no, bytes, r) {
    var rows = [
        { label: '长度', value: r.len + ' 字节｜16 字节对齐：' + (r.aligned16 ? '是' : '否') + '｜8 字节对齐：' + (r.aligned8 ? '是' : '否') },
        { label: '块统计', value: '按 ' + r.blockLen + ' 字节分块共 ' + r.blocks.length + ' 块，唯一块 ' + r.uniqueBlocks + ' 个，重复块 ' + r.dupCount + ' 个' },
        { label: '香农熵', value: r.entropy.toFixed(3) + ' bit/字节（上限 8）', cls: r.entropy < 6.5 ? 'jwt-invalid' : '' }
    ];
    if (r.dupCount > 0) {
        var dups = r.blocks.filter(function (b) { return b.dupOf !== null; });
        rows.push({
            label: '重复块明细',
            value: dups.map(function (b) { return '块' + (b.idx + 1) + ' = 块' + (b.dupOf + 1) + '（' + b.hex + '）'; }).join('；'),
            cls: 'jwt-invalid'
        });
        rows.push({ label: 'ECB 特征', value: '✅ 存在重复密文块 → 强 ECB 指示：相同密文块必然来自相同明文块', cls: 'jwt-invalid' });
    }
    rows.push({ label: '综合提示', value: r.hint });
    certAddTable(outEl, '样本 ' + no + '：分组密文分析', rows);
    // 块明细表（块多时截断展示前 32 块，完整值可从样本自查）
    if (r.blocks.length > 0) {
        var shown = r.blocks.slice(0, 32);
        var blkRows = shown.map(function (b) {
            return {
                label: '块 ' + (b.idx + 1),
                value: b.hex + (b.dupOf !== null ? '  ← 与块 ' + (b.dupOf + 1) + ' 相同' : ''),
                cls: b.dupOf !== null ? 'jwt-invalid' : '',
                title: b.hex
            };
        });
        if (r.blocks.length > 32) {
            blkRows.push({ label: '…', value: '其余 ' + (r.blocks.length - 32) + ' 块省略显示' });
        }
        certAddTable(outEl, '样本 ' + no + '：块明细（' + r.blockLen + ' 字节/块）', blkRows);
    }
}

function cipBlockClear() {
    document.getElementById('cip-blk-in').value = '';
    document.getElementById('cip-blk-out').textContent = '已清空';
}

// ---------- 页面辅助 ----------

// 读取本页单选值
function cipGetRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : null;
}

// 向结果区追加一条错误 / 提示行
function cipAddNote(outEl, text, isErr) {
    var div = document.createElement('div');
    div.className = 'result-area';
    div.style.minHeight = '20px';
    div.style.marginBottom = '8px';
    if (isErr) div.classList.add('jwt-invalid');
    div.textContent = (isErr ? '❌ ' : 'ℹ️ ') + text;
    outEl.appendChild(div);
}

// ---------- Node 对拍导出（浏览器中 module 未定义，此块自动跳过） ----------
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        cipAnalyzeSm2Core: cipAnalyzeSm2Core,
        cipAnalyzeBlockCore: cipAnalyzeBlockCore,
        cipKdf: cipKdf,
        cipSm3: cipSm3,
        cipInputToBytes: cipInputToBytes,
        cipHexToBytes: cipHexToBytes,
        cipBase64ToBytes: cipBase64ToBytes,
        cipHex: cipHex
    };
}
