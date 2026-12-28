'use strict';

// ---------------- 密码工具箱 · UKey 通信包解析页（page-ukey） ----------------
// 输入：① pcap/pcapng 上传（js/pcaplib.js 解析；USB 链路 189/220/228 尽力提取 bulk 数据块）
//       ② hex/文本流直接粘贴（主推路径）：USB 通信 hex 串或连续 APDU 序列
// 解析：状态机扫描字节流中的命令/响应 APDU → 逐字段解析 + SW 译码 + 常见 UKey 应用语义提示
//       （SELECT AID 译名、MSE/PSO 签名流程、厂商私有指令仅供参考）
// 可选：证书 PEM/hex、公钥 hex → 在流量数据中搜索匹配字节序列并标注命中偏移
// 核心解析函数与 DOM 解耦，node 对拍走 module.exports（见文件尾注释块）。

// ---------- SW 状态字译码表（常见集，与 page-apdu 口径一致） ----------
var UK_SW = {
    '9000': '正常处理完成（SW1SW2=9000）',
    '6100': '响应数据未取完：应发 GET RESPONSE 取剩余',
    '61XX': '有更多响应数据：发 GET RESPONSE（Le=SW2）',
    '6CXX': 'Le 错误：用 SW2 作为 Le 重发原命令',
    '6282': '文件生命周期终止 / 校验失败警告',
    '6310': '认证失败，剩余尝试次数由 SW2 低 4 位指示',
    '63C1': '验证失败，剩余 1 次尝试',
    '63C2': '验证失败，剩余 2 次尝试',
    '63C3': '验证失败，剩余 3 次尝试',
    '6400': '执行错误（状态标志非易失性存储未改变）',
    '6581': '写入/更新失败（EEPROM 损坏）',
    '6700': 'Lc 与实际数据长度不一致',
    '6800': '卡不支持命令中的参数',
    '6881': '逻辑通道或安全报文不支持',
    '6882': '安全报文不被支持',
    '6982': '安全状态不满足（未通过认证/未选中应用等）',
    '6983': '认证方法锁定（如 PIN 连续错误被锁）',
    '6984': '引用数据无效（文件未建立或已失效）',
    '6985': '使用条件不满足（COS 拒绝）',
    '6986': '当前未选中任何文件/应用，命令无法执行',
    '6A80': 'Data 字段参数错误',
    '6A81': '功能不支持（卡/应用未实现）',
    '6A82': '文件未找到',
    '6A83': '记录未找到',
    '6A84': '文件空间不足',
    '6A86': 'P1/P2 参数不正确',
    '6A87': 'Lc 与 P1-P2 隐含长度不一致',
    '6D00': 'INS 不支持（命令未实现）',
    '6E00': 'CLA 不支持（类别字节不符）',
    '6F00': '未知错误（COS 内部异常）'
};

// ---------- 常见 AID 译名表（前缀匹配，未命中显示原文） ----------
// 厂商私有指令/应用仅供参考，密评现场以被测设备说明书为准
var UK_AIDS = [
    { p: 'D15600010101', n: '社保卡应用（人社部 AID）' },
    { p: 'D1560001', n: '社保卡应用（人社部 RID D156）' },
    { p: 'A000000333', n: 'PBOC 金融 IC 卡应用（人民银行 RID）' },
    { p: 'A000000334', n: 'PBOC 电子钱包/存折类应用' },
    { p: 'A0000000041010', n: 'MasterCard 应用' },
    { p: 'A0000000030000', n: 'VISA 应用' },
    { p: 'A0000006472F0001', n: 'Windows 智能卡 CSP 应用（微软 Base CSP）' },
    { p: 'A0000003080000100000', n: 'PIV 应用（NIST SP 800-73）' },
    { p: 'A000000151000000', n: 'GlobalPlatform ISD（卡管理应用）' },
    { p: '3F00', n: 'MF 主控文件（文件 ID 选择形态，非严格 AID）' }
];

function ukAidName(aidHex) {
    var up = aidHex.toUpperCase();
    for (var i = 0; i < UK_AIDS.length; i++) {
        if (up.indexOf(UK_AIDS[i].p) === 0) return UK_AIDS[i].n;
    }
    return '';
}

function ukSwNote(sw) {
    var up = sw.toUpperCase();
    if (UK_SW[up]) return UK_SW[up];
    if (UK_SW[up.slice(0, 2) + 'XX']) return UK_SW[up.slice(0, 2) + 'XX'];
    return '';
}

// ---------- Hex 清洗 ----------
// 去掉 0x 前缀、空白、冒号、逗号等分隔符；返回 {hex}，非法抛中文错误
function ukCleanHex(str) {
    var s = String(str || '').replace(/0[xX]/g, '').replace(/[\s:,;\-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(s)) throw new Error('含非十六进制字符（已自动去除空白/冒号/0x，其余非法字符请检查）');
    if (s.length % 2 !== 0) throw new Error('Hex 长度为奇数（' + s.length + ' 位），请检查是否缺半字节');
    return { hex: s.toLowerCase() };
}

function ukHexToBytes(hex) {
    var b = new Uint8Array(hex.length / 2);
    for (var i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
    return b;
}

function ukBytesToHex(b, maxLen) {
    var n = maxLen ? Math.min(b.length, maxLen) : b.length;
    var s = '';
    for (var i = 0; i < n; i++) s += (b[i] >> 4).toString(16) + (b[i] & 15).toString(16);
    if (maxLen && b.length > maxLen) s += '…(' + b.length + ' 字节)';
    return s;
}

// SW1 合法性：SW1 ∈ {90, 61, 6C, 62..6F} 视为响应结尾
function ukIsSwPair(x, y) {
    return x === 0x90 || x === 0x61 || x === 0x6C || (x >= 0x62 && x <= 0x6F);
}

// 命令头可信度：CLA 限定常见集 + INS 奇偶位（ISO 7816 T=0 要求 INS 最低位为 0）
var UK_CLA_OK = { 0x00: 1, 0x01: 1, 0x02: 1, 0x03: 1, 0x04: 1, 0x80: 1, 0x81: 1, 0x84: 1, 0x88: 1, 0x90: 0, 0xA0: 1, 0xB0: 1, 0xC0: 1, 0xD0: 1, 0xE0: 1, 0xF0: 1 };
function ukPlausibleCmd(b, pos) {
    if (pos + 4 > b.length) return false;
    if (!UK_CLA_OK[b[pos]]) return false;
    if ((b[pos + 1] & 1) !== 0) return false;
    return true;
}

// 在 pos 处按结构解析一条命令 APDU（尽力口径）：
//   [CLA INS P1 P2] + { 4 字节截止 | Le(1B) | Lc(1B) Data [Le(1B)] | 00 扩展 Lc(2B) Data [Le(2B)] }
// 特例：GET RESPONSE(C0)/GET CHALLENGE(84) 的第 5 字节按 Le 解释（T=0 惯例）
// 返回 { ok, end, cla, ins, p1, p2, lc, dataOff, dataLen, le, truncated } 或 null
function ukParseCmdAt(b, pos) {
    var len = b.length;
    if (pos + 4 > len) return null;
    var r = {
        cla: b[pos], ins: b[pos + 1], p1: b[pos + 2], p2: b[pos + 3],
        lc: null, dataOff: -1, dataLen: 0, le: null, truncated: false
    };
    if (pos + 4 === len) { r.end = len; return r; }
    var b4 = b[pos + 4];
    if (b4 === 0x00) {
        // 00：可能是 Le=0（无 Lc）或扩展 Lc（00 XX XX）
        if (pos + 7 <= len) {
            var extLc = (b[pos + 5] << 8) | b[pos + 6];
            if (extLc > 0 && pos + 7 + extLc <= len) {
                r.lc = extLc; r.ext = true;
                r.dataOff = pos + 7; r.dataLen = extLc;
                r.end = pos + 7 + extLc;
                return r;
            }
        }
        if (pos + 5 <= len) { r.le = 0; r.end = pos + 5; return r; }
        return null;
    }
    if (r.ins === 0xC0 || r.ins === 0x84) {
        if (pos + 5 > len) return null;
        r.le = b4; r.end = pos + 5;
        return r;
    }
    // 常规：b4 按 Lc 解释（流式解析主流形态）
    r.lc = b4;
    r.dataOff = pos + 5;
    r.dataLen = Math.min(b4, len - r.dataOff);
    if (r.dataLen < b4) { r.truncated = true; r.end = len; return r; }
    r.end = r.dataOff + b4;
    return r;
}

// 命令 INS 语义注解（ISO 7816-4 标准集 + 国密 UKey 常见形态；厂商私有仅供参考）
function ukInsNote(rec) {
    var ins = rec.ins, p1 = rec.p1, p2 = rec.p2, n = '';
    switch (ins) {
        case 0xA4: n = (p1 === 0x04) ? 'SELECT：按 AID 选择应用' : (p1 === 0x00 ? 'SELECT：按文件 ID 选择' : 'SELECT：选择文件/应用'); break;
        case 0xC0: n = 'GET RESPONSE：取响应数据（61XX 后续取）'; break;
        case 0x84: n = 'GET CHALLENGE：取随机数'; break;
        case 0x82: n = 'EXTERNAL AUTHENTICATE：外部认证'; break;
        case 0x88: n = 'INTERNAL AUTHENTICATE：内部认证（设备对卡鉴别）'; break;
        case 0x20: n = 'VERIFY：PIN 校验'; break;
        case 0x22:
            n = 'MANAGE SE：管理安全环境';
            if (p2 === 0xB6) n += '（P2=B6 签名密钥：SM2 签名流程常见前置指令）';
            else if (p2 === 0xB8) n += '（P2=B8 解密密钥）';
            else if (p2 === 0xA4) n += '（P2=A4 认证密钥）';
            break;
        case 0x2A:
            if (p1 === 0x9E && p2 === 0x9A) n = 'PSO：计算数字签名';
            else if (p1 === 0x80 && p2 === 0x86) n = 'PSO：解密（密码校验/解出数据）';
            else n = 'PERFORM SECURITY OPERATION';
            break;
        case 0x46: n = 'GENERATE ASYMMETRIC KEY PAIR：生成非对称密钥对（SM2 密钥生成的厂商通用形态，厂商私有指令仅供参考）'; break;
        case 0xCA: n = 'GET DATA：读数据对象'; break;
        case 0xDA: n = 'PUT DATA：写数据对象'; break;
        case 0xB0: n = 'READ BINARY：读二进制文件'; break;
        case 0xD6: n = 'UPDATE BINARY：写二进制文件'; break;
        case 0xB2: n = 'READ RECORD：读记录文件'; break;
        case 0xD2: n = 'UPDATE RECORD：写记录文件'; break;
        case 0xE0: n = 'CREATE FILE：建立文件'; break;
        case 0x44: n = 'DELETE FILE：删除文件'; break;
        default:
            if ((rec.cla & 0x80) !== 0) n = '厂商自定义指令（INS=' + ins.toString(16) + '，厂商私有指令仅供参考）';
    }
    if (rec.cla === 0x80 || rec.cla === 0x84) n += '［CLA=80/84：国密/厂商自定义类别常见］';
    return n;
}

// 应用语义流程提示：SELECT AID 译名 + SM2 密钥生成/签名形态识别
function ukSemantic(rec, all) {
    var notes = [];
    if (rec.type === 'cmd') {
        var n = ukInsNote(rec);
        if (n) notes.push(n);
        if (rec.ins === 0xA4 && rec.p1 === 0x04 && rec.dataLen > 0) {
            var aid = ukBytesToHex(all.subarray(rec.dataOff, rec.dataOff + rec.dataLen));
            var nm = ukAidName(aid);
            rec.aid = aid;
            notes.push(nm ? 'AID=' + aid.toUpperCase() + ' → ' + nm : 'AID=' + aid.toUpperCase() + '（未收录译名，厂商私有仅供参考）');
        }
        if (rec.ins === 0x2A && rec.p1 === 0x9E && rec.p2 === 0x9A && rec.dataLen === 32) {
            notes.push('数据 32 字节：对摘要签名的通用形态（SM2 签名常见，厂商私有指令仅供参考）');
        }
        if (rec.ins === 0x46) {
            notes.push('疑似 SM2 密钥生成指令形态（厂商通用，厂商私有指令仅供参考）');
        }
    } else if (rec.type === 'rsp') {
        var sw = rec.sw;
        var note = ukSwNote(sw);
        if (note) notes.push('SW=' + sw.toUpperCase() + ' → ' + note);
        else notes.push('SW=' + sw.toUpperCase() + '（未收录译码）');
    }
    rec.notes = notes;
}

// ---------- 核心：字节流 APDU 状态机提取 ----------
// 交替识别 命令→响应 对：命令按结构解析；其后到下一条可信命令之间的字节为
// 响应段（末 2 字节须为合法 SW1），找不到可信命令时按尾部 SW 收尾。
// 返回记录数组：{type:'cmd'|'rsp'|'raw', off, end, ...}
function ukExtractApdus(b) {
    var recs = [];
    var pos = 0;
    var len = b.length;
    function isCmdAt(q) {
        if (!ukPlausibleCmd(b, q)) return false;
        var c = ukParseCmdAt(b, q);
        return c !== null && !c.truncated;
    }
    while (pos < len) {
        if (ukPlausibleCmd(b, pos)) {
            var cmd = ukParseCmdAt(b, pos);
            if (cmd && !cmd.truncated) {
                cmd.type = 'cmd'; cmd.off = pos;
                recs.push(cmd);
                pos = cmd.end;
                continue;
            }
        }
        // 不是命令开头：向后找下一条可信命令候选（要求响应段 ≥2 字节且末 2 字节为合法 SW）
        var q = -1;
        for (var t = pos + 1; t + 4 <= len; t++) {
            if (!isCmdAt(t)) continue;
            var gap = t - pos;
            if (gap >= 2 && ukIsSwPair(b[pos + gap - 2], b[pos + gap - 1])) { q = t; break; }
        }
        if (q >= 0) {
            var g = q - pos;
            recs.push({
                type: 'rsp', off: pos, end: q,
                dataOff: pos, dataLen: g - 2,
                sw1: b[pos + g - 2], sw2: b[pos + g - 1],
                sw: ((b[pos + g - 2] >> 4).toString(16) + (b[pos + g - 2] & 15).toString(16) +
                     (b[pos + g - 1] >> 4).toString(16) + (b[pos + g - 1] & 15).toString(16))
            });
            pos = q;
            continue;
        }
        // 尾部收尾：剩余 ≥2 字节且末 2 字节为合法 SW → 响应；否则记 raw
        var rest = len - pos;
        if (rest >= 2 && ukIsSwPair(b[pos + rest - 2], b[pos + rest - 1])) {
            recs.push({
                type: 'rsp', off: pos, end: len,
                dataOff: pos, dataLen: rest - 2,
                sw1: b[pos + rest - 2], sw2: b[pos + rest - 1],
                sw: ((b[pos + rest - 2] >> 4).toString(16) + (b[pos + rest - 2] & 15).toString(16) +
                     (b[pos + rest - 1] >> 4).toString(16) + (b[pos + rest - 1] & 15).toString(16))
            });
        } else {
            recs.push({ type: 'raw', off: pos, end: len });
        }
        pos = len;
    }
    // 语义注解
    var mseSeen = false;
    for (var i = 0; i < recs.length; i++) {
        var rec = recs[i];
        if (rec.type === 'cmd') {
            rec.hexLen = rec.end - rec.off;
            if (rec.ins === 0x22 && (rec.p2 === 0xB6 || rec.p2 === 0xB8)) mseSeen = true;
            if (rec.ins === 0x2A && rec.p1 === 0x9E && rec.p2 === 0x9A && mseSeen) {
                rec.mseChain = true;
            }
        }
        ukSemantic(rec, b);
        if (rec.mseChain) rec.notes.push('前置 MSE 已设置签名密钥环境：判定为签名运算流程');
    }
    return recs;
}

// ---------- 字节序列搜索（证书/公钥定位） ----------
function ukSearchBytes(stream, pattern) {
    var hits = [];
    if (pattern.length === 0 || pattern.length > stream.length) return hits;
    for (var i = 0; i + pattern.length <= stream.length; i++) {
        var ok = true;
        for (var j = 0; j < pattern.length; j++) {
            if (stream[i + j] !== pattern[j]) { ok = false; break; }
        }
        if (ok) hits.push(i);
        if (hits.length >= 50) break; // 防极端重复
    }
    return hits;
}

// PEM 证书 → DER 字节；hex 字符串 → 字节
function ukCertToBytes(str) {
    var s = String(str || '').trim();
    if (!s) return null;
    if (s.indexOf('-----BEGIN') >= 0) {
        var m = s.match(/-----BEGIN[A-Z ]*-----([A-Za-z0-9+/=\s]+)-----END[A-Z ]*-----/);
        if (!m) throw new Error('PEM 格式无法识别（缺少 BEGIN/END 行）');
        var b64 = m[1].replace(/\s+/g, '');
        var bin = atob(b64);
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    return ukHexToBytes(ukCleanHex(s).hex);
}

// ---------- USB pcap 包 → bulk 数据块尽力提取 ----------
// linkType 189（Linux usbmon，64 字节 URB 头）/ 220（usbmon mmap，同样 64 字节头）
// / 228（USBPCAP，头长度在偏移 0 的 LE u16）。数据块从包头之后尽力截取。
function ukUsbPayload(raw, linkType) {
    if (!raw || raw.length <= 8) return null;
    if (linkType === 189 || linkType === 220) {
        if (raw.length <= 64) return null;
        var flagData = raw[13]; // usbmon flag_data：0 表示附带数据
        var capLen = raw.length - 64;
        if (flagData === 0 && raw.length >= 40) {
            var lenCap = (raw[36] | (raw[37] << 8) | (raw[38] << 16) | (raw[39] << 24)) >>> 0;
            if (lenCap > 0 && lenCap <= capLen) capLen = lenCap;
        }
        if (capLen <= 0) return null;
        return raw.subarray(64, 64 + capLen);
    }
    if (linkType === 228) {
        var hdr = raw[0] | (raw[1] << 8); // USBPCAP HeaderLen（LE u16）
        if (hdr <= 0 || hdr >= raw.length) return null;
        return raw.subarray(hdr);
    }
    return null;
}

// ---------- 页面交互 ----------
var ukLastChunks = null; // [{ts, bytes}]：文件路径解析出的数据块序列

function ukGetRadio(name, fallback) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : fallback;
}

// 输入来源切换：hex 粘贴（主推）/ pcap 文件上传
function ukSrcChanged() {
    var src = ukGetRadio('uk-src', 'text');
    document.getElementById('uk-text-row').style.display = src === 'text' ? '' : 'none';
    document.getElementById('uk-file-row').style.display = src === 'file' ? '' : 'none';
}

function ukReadFile(file) {
    var info = document.getElementById('uk-file-info');
    if (!file) { info.textContent = '未选择文件'; ukLastChunks = null; return; }
    info.textContent = '读取中：' + file.name;
    file.arrayBuffer().then(function (buf) {
        var res = window.pcaplib ? pcaplib.parse(buf) : { error: 'pcaplib.js 未加载' };
        if (res.error) { info.textContent = '❌ ' + res.error; ukLastChunks = null; return; }
        var chunks = [];
        res.packets.forEach(function (p, i) {
            var data = null;
            if (p.usb) {
                data = ukUsbPayload(p.raw, res.linkType);
            } else if (p.payload && p.payload.length) {
                data = p.payload; // 非 USB 链路退化为应用层负载（尽力口径）
            }
            if (data && data.length) chunks.push({ ts: p.ts, bytes: data, idx: i + 1 });
        });
        if (!chunks.length) {
            info.textContent = '❌ ' + res.format + '（linktype=' + res.linkType + '，' + res.packets.length + ' 包）中未提取到可用数据块';
            ukLastChunks = null;
            return;
        }
        ukLastChunks = chunks;
        info.textContent = '✅ ' + res.format + ' / linktype=' + res.linkType + ' / 共 ' + res.packets.length +
            ' 包，提取数据块 ' + chunks.length + ' 个（USB 头按 URB 结构尽力剥离）';
    }).catch(function (e) {
        info.textContent = '❌ 读取失败：' + (e.message || e);
        ukLastChunks = null;
    });
}

function ukOnFileChange(el) {
    ukReadFile(el.files && el.files[0]);
}

function ukConcatChunks(chunks) {
    var total = 0;
    chunks.forEach(function (c) { total += c.bytes.length; });
    var all = new Uint8Array(total);
    var bounds = [];
    var off = 0;
    chunks.forEach(function (c) {
        all.set(c.bytes, off);
        bounds.push({ start: off, end: off + c.bytes.length, ts: c.ts, idx: c.idx });
        off += c.bytes.length;
    });
    return { all: all, bounds: bounds };
}

function ukRun() {
    var outEl = document.getElementById('uk-out');
    var stream = null, bounds = [];
    var src = ukGetRadio('uk-src', 'text');
    try {
        if (src === 'file') {
            if (!ukLastChunks || !ukLastChunks.length) {
                outEl.innerHTML = '<div style="color:#d9534f;">❌ 尚未成功读取 pcap/pcapng 文件，请先选择并等待"读取中"变为完成提示</div>';
                return;
            }
            var cat = ukConcatChunks(ukLastChunks);
            stream = cat.all; bounds = cat.bounds;
        } else {
            var cleaned = ukCleanHex(document.getElementById('uk-in').value);
            if (!cleaned.hex) {
                outEl.innerHTML = '<div style="color:#6c757d;">粘贴 hex 流（主推）或上传 pcap 后点击解析</div>';
                return;
            }
            stream = ukHexToBytes(cleaned.hex);
            if (stream.length > 2 * 1024 * 1024) throw new Error('字节流超过 2 MB，请分段解析');
            bounds = [{ start: 0, end: stream.length, ts: 0, idx: 0 }];
        }
    } catch (e) {
        outEl.innerHTML = '<div style="color:#d9534f;">❌ ' + (e.message || e) + '</div>';
        return;
    }

    var recs = ukExtractApdus(stream);

    // 证书/公钥搜索（可选输入）
    var searchHtml = '';
    try {
        var certBytes = ukCertToBytes(document.getElementById('uk-cert').value);
        var pubBytes = document.getElementById('uk-pubkey').value ? ukHexToBytes(ukCleanHex(document.getElementById('uk-pubkey').value).hex) : null;
        var searched = false;
        [['证书', certBytes], ['公钥', pubBytes]].forEach(function (pair) {
            var name = pair[0], pat = pair[1];
            if (!pat) return;
            searched = true;
            var hits = ukSearchBytes(stream, pat);
            if (!hits.length) {
                searchHtml += '<div style="color:#d9534f;">🔍 ' + name + '（' + pat.length + ' 字节）未在流量中命中</div>';
                return;
            }
            searchHtml += '<div style="color:#2b8a3e;margin-bottom:4px;">🔍 ' + name + '（' + pat.length + ' 字节）命中 ' + hits.length +
                ' 处：字节偏移 ' + hits.map(function (h) { return '0x' + h.toString(16); }).join('、');
            hits.forEach(function (h) {
                for (var i = 0; i < recs.length; i++) {
                    var r = recs[i];
                    if (r.type === 'cmd' && h >= r.dataOff && h < r.dataOff + r.dataLen) {
                        searchHtml += '（位于 #' + (i + 1) + ' 命令 Data 内）';
                        break;
                    }
                    if (r.type === 'rsp' && h >= r.dataOff && h < r.dataOff + r.dataLen) {
                        searchHtml += '（位于 #' + (i + 1) + ' 响应 Data 内）';
                        break;
                    }
                }
            });
            searchHtml += '</div>';
        });
        if (searched) searchHtml = '<div style="margin:8px 0;">' + searchHtml + '</div>';
    } catch (e) {
        searchHtml = '<div style="color:#d9534f;">❌ 证书/公钥输入错误：' + (e.message || e) + '</div>';
    }

    // 统计
    var nCmd = 0, nRsp = 0, nRaw = 0, swCount = {};
    recs.forEach(function (r) {
        if (r.type === 'cmd') nCmd++;
        else if (r.type === 'rsp') { nRsp++; swCount[r.sw.toUpperCase()] = (swCount[r.sw.toUpperCase()] || 0) + 1; }
        else nRaw++;
    });
    var swPairs = Object.keys(swCount).sort(function (a, b) { return swCount[b] - swCount[a]; });
    var covered = 0;
    recs.forEach(function (r) { if (r.type !== 'raw') covered += r.end - r.off; });
    var covPct = stream.length ? Math.round(covered / stream.length * 100) : 0;

    function pktInfo(off) {
        for (var i = 0; i < bounds.length; i++) {
            if (off >= bounds[i].start && off < bounds[i].end) {
                var t = bounds[i].ts;
                return '包#' + bounds[i].idx + (t ? ' @' + t.toFixed(6) + 's' : '');
            }
        }
        return '';
    }

    var html = '<div style="margin-bottom:8px;">' +
        '<b>统计</b>：APDU ' + recs.length + ' 条（命令 ' + nCmd + ' / 响应 ' + nRsp + ' / 未识别 ' + nRaw + ' 段），' +
        '字节覆盖率 ' + covPct + '%，流总长 ' + stream.length + ' 字节';
    if (swPairs.length) {
        html += '<br><b>SW 译码统计</b>：' + swPairs.map(function (k) {
            var note = ukSwNote(k);
            return k + '×' + swCount[k] + (note ? '（' + note.split('：')[0].split('（')[0] + '）' : '');
        }).join('、');
    }
    html += '</div>';
    html += searchHtml;

    if (!recs.length) {
        outEl.innerHTML = html + '<div style="color:#6c757d;">未识别到任何 APDU</div>';
        return;
    }

    html += '<table class="query-table"><thead><tr><th>#</th><th>类型</th><th>偏移</th><th>原始 Hex</th><th>字段解析</th><th>语义提示</th></tr></thead><tbody>';
    recs.forEach(function (r, i) {
        var typeTxt = r.type === 'cmd' ? '命令' : r.type === 'rsp' ? '响应' : '未识别';
        var color = r.type === 'cmd' ? '#1971c2' : r.type === 'rsp' ? '#2b8a3e' : '#adb5bd';
        var hexTxt = ukBytesToHex(stream.subarray(r.off, r.end), 48);
        var fields = [], sems = r.notes || [];
        if (r.type === 'cmd') {
            fields.push('CLA=' + r.cla.toString(16) + ' INS=' + r.ins.toString(16) + ' P1=' + r.p1.toString(16) + ' P2=' + r.p2.toString(16));
            if (r.lc !== null) fields.push('Lc=' + r.lc + (r.ext ? '（扩展）' : '') + '，Data ' + r.dataLen + ' 字节');
            else fields.push('无 Lc/Data');
            if (r.le !== null) fields.push('Le=' + r.le + '（期望响应 ' + (r.le === 0 ? 256 : r.le) + ' 字节）');
            if (r.dataLen > 0 && r.dataLen <= 32) fields.push('Data=' + ukBytesToHex(stream.subarray(r.dataOff, r.dataOff + r.dataLen)));
            else if (r.dataLen > 32) fields.push('Data=' + ukBytesToHex(stream.subarray(r.dataOff, r.dataOff + 24)) + '…');
        } else if (r.type === 'rsp') {
            if (r.dataLen > 0) fields.push('Data ' + r.dataLen + ' 字节：' + ukBytesToHex(stream.subarray(r.dataOff, r.dataOff + r.dataLen), 24));
            fields.push('SW1SW2=' + r.sw.toUpperCase());
        } else {
            fields.push('无法归属为 APDU（' + (r.end - r.off) + ' 字节）');
        }
        var pkt = pktInfo(r.off);
        html += '<tr><td>' + (i + 1) + '</td><td style="color:' + color + ';font-weight:bold;">' + typeTxt +
            '</td><td>0x' + r.off.toString(16) + (pkt ? '<br><span style="color:#868e96;font-size:11px;">' + pkt + '</span>' : '') +
            '</td><td style="font-family:Consolas,monospace;">' + hexTxt +
            '</td><td style="font-family:Consolas,monospace;">' + fields.join('<br>') +
            '</td><td style="font-size:12px;color:#495057;">' + sems.join('<br>') + '</td></tr>';
    });
    html += '</tbody></table>';
    outEl.innerHTML = html;
    showNotification('解析完成：' + recs.length + ' 条记录');
}

function ukClear() {
    document.getElementById('uk-in').value = '';
    document.getElementById('uk-cert').value = '';
    document.getElementById('uk-pubkey').value = '';
    document.getElementById('uk-file-info').textContent = '未选择文件';
    document.getElementById('uk-file').value = '';
    ukLastChunks = null;
    document.getElementById('uk-out').innerHTML = '';
}

// 教学演示流：SELECT 社保卡 AID → MSE 签名环境 → SM2 摘要签名形态 → GET RESPONSE
function ukFillDemo() {
    var dig = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';
    var s = '00A4040006D15600010101' + '9000' +
        '002241B6038301F8' + '9000' +
        '002A9E9A20' + dig + '6A82' +
        '00C0000008' + '1122334455667788' + '9000';
    document.querySelector('input[name="uk-src"][value="text"]').checked = true;
    document.getElementById('uk-in').value = s;
    ukRun();
}

// Node 对拍出口（页面内不生效）
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        UK_SW: UK_SW,
        UK_AIDS: UK_AIDS,
        ukAidName: ukAidName,
        ukSwNote: ukSwNote,
        ukCleanHex: ukCleanHex,
        ukHexToBytes: ukHexToBytes,
        ukBytesToHex: ukBytesToHex,
        ukIsSwPair: ukIsSwPair,
        ukPlausibleCmd: ukPlausibleCmd,
        ukParseCmdAt: ukParseCmdAt,
        ukInsNote: ukInsNote,
        ukExtractApdus: ukExtractApdus,
        ukSearchBytes: ukSearchBytes,
        ukUsbPayload: ukUsbPayload,
        ukCertToBytes: null // 依赖 atob，node 环境另行注入
    };
}
