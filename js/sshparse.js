'use strict';

// ---------------- 协议解析组 · SSH 协议包解析页（page-sshparse） ----------------
// 依赖 pcaplib.js（window.pcaplib：pcap/pcapng 解析 + 五元组会话 + TCP 段按序重组）。
// 功能设计参照 tools.huijusa.cn/tools/parse/ssh（不复制其代码与文案，界面按本地风格实现）：
//   1. pcap/pcapng 上传 → 端口过滤（默认 22）→ TCP 流重组 → SSH BPP 逐帧解析
//   2. banner 版本交换识别（RFC 4253 §4.2，服务端可先发前导行）
//   3. 消息类型译名（RFC 4250/4252/4253/4254 + 常见扩展，msgcode 1..100）
//   4. KEXINIT cookie / 算法 name-list 解析（RFC 4251 §6 / RFC 4253 §7.1）
//   5. 算法协商结论：按客户端列表顺序取服务端首个共同项（RFC 4253 §7.1）
//   6. hex 单包调试模式：粘贴原始字节；可粘贴 客户端流‖服务端流 两段演示协商
// 协议口径：SSH Binary Packet Protocol（RFC 4253 §6）：
//   uint32 packet_length + byte padding_length + payload + padding [+ MAC]
//   packet_length 不含自身 4 字节与 MAC；NEWKEYS 之后该方向为密文，明文分帧自动停止。
// 纯解析函数与 DOM 解耦；文件尾 module.exports 供 node 对拍。

// ---------- 字节工具（本页自带，避免与其他页面全局名冲突） ----------
function sshHexToBytes(text) {
    var hex = String(text || '').replace(/0[xX]/g, '').replace(/[^0-9a-fA-F]/g, '');
    if (!hex) throw new Error('输入为空或不含 Hex 字符');
    if (hex.length % 2 === 1) throw new Error('Hex 半字节个数为奇数（' + hex.length + '），请检查输入');
    var n = hex.length / 2, out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function sshBytesToHex(u8, maxLen) {
    var n = u8.length;
    if (maxLen && n > maxLen) n = maxLen;
    var s = '';
    for (var i = 0; i < n; i++) s += (u8[i] >> 4).toString(16) + (u8[i] & 15).toString(16);
    if (maxLen && u8.length > maxLen) s += '…(共 ' + u8.length + ' 字节)';
    return s;
}

function sshU16be(b, o) { return (b[o] << 8) | b[o + 1]; }
function sshU32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

function sshAscii(u8, maxLen) {
    var n = u8.length;
    if (maxLen && n > maxLen) n = maxLen;
    var s = '';
    for (var i = 0; i < n; i++) {
        var c = u8[i];
        s += (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
    }
    return s;
}

// ---------- SSH 消息类型译名表（RFC 4250/4252/4253/4254、RFC 4419、RFC 5656/8308） ----------
var SSH_MSG_NAMES = {
    1:   'SSH_MSG_DISCONNECT（断开连接）',
    2:   'SSH_MSG_IGNORE（忽略）',
    3:   'SSH_MSG_UNIMPLIMENTED（未实现）',
    4:   'SSH_MSG_DEBUG（调试）',
    5:   'SSH_MSG_SERVICE_REQUEST（服务请求）',
    6:   'SSH_MSG_SERVICE_ACCEPT（服务接受）',
    7:   'SSH_MSG_EXT_INFO（扩展信息）',
    8:   'SSH_MSG_NEWCOMPRESS（压缩协商确认）',
    20:  'SSH_MSG_KEXINIT（密钥算法协商）',
    21:  'SSH_MSG_NEWKEYS（新密钥生效）',
    30:  'KEXDH_INIT / DH_GEX_REQUEST（密钥交换首包，依 kex 算法族）',
    31:  'KEXDH_REPLY / DH_GEX_GROUP（密钥交换应答，依 kex 算法族）',
    32:  'DH_GEX_INIT（GEX 密钥交换发起）',
    33:  'DH_GEX_REPLY（GEX 密钥交换应答）',
    34:  'DH_GEX_REQUEST（GEX 组请求，旧草案编号）',
    50:  'SSH_MSG_USERAUTH_REQUEST（用户认证请求）',
    51:  'SSH_MSG_USERAUTH_FAILURE（认证失败）',
    52:  'SSH_MSG_USERAUTH_SUCCESS（认证成功）',
    53:  'SSH_MSG_USERAUTH_BANNER（认证公告）',
    60:  'SSH_MSG_USERAUTH_PASSWD / INFO_REQUEST（密码认证 / 键盘交互提问）',
    61:  'SSH_MSG_USERAUTH_PK_OK / INFO_RESPONSE（公钥接受 / 键盘交互应答）',
    80:  'SSH_MSG_GLOBAL_REQUEST（全局请求）',
    81:  'SSH_MSG_REQUEST_SUCCESS（请求成功）',
    82:  'SSH_MSG_REQUEST_FAILURE（请求失败）',
    90:  'SSH_MSG_CHANNEL_OPEN（打开通道）',
    91:  'SSH_MSG_CHANNEL_OPEN_CONFIRMATION（通道打开确认）',
    92:  'SSH_MSG_CHANNEL_OPEN_FAILURE（通道打开失败）',
    93:  'SSH_MSG_CHANNEL_WINDOW_ADJUST（通道窗口调整）',
    94:  'SSH_MSG_CHANNEL_DATA（通道数据）',
    95:  'SSH_MSG_CHANNEL_EXTENDED_DATA（通道扩展数据）',
    96:  'SSH_MSG_CHANNEL_EOF（通道 EOF）',
    97:  'SSH_MSG_CHANNEL_CLOSE（通道关闭）',
    98:  'SSH_MSG_CHANNEL_REQUEST（通道请求）',
    99:  'SSH_MSG_CHANNEL_SUCCESS（通道请求成功）',
    100: 'SSH_MSG_CHANNEL_FAILURE（通道请求失败）'
};

function sshMsgName(code) {
    return SSH_MSG_NAMES[code] || ('MSG_' + code + '（未收录译名）');
}

// ---------- banner 版本交换（RFC 4253 §4.2） ----------
// 版本行以 “SSH-” 开头、以 \n 结束；服务端可先发若干前导行（如 TCP wrappers 提示），逐行跳过直到命中
function sshParseBanner(data, from) {
    var off = from || 0, preLines = [], banner = null;
    while (off < data.length) {
        var nl = data.indexOf(0x0A, off);
        if (nl < 0) break; // 无完整行
        var lineBytes = data.subarray(off, nl);
        var hasCR = lineBytes.length > 0 && lineBytes[lineBytes.length - 1] === 0x0D;
        var line = sshAscii(lineBytes);
        if (hasCR) line = line.slice(0, -1); // 去 \r（ascii 输出中的占位符“.”）
        var m = line.match(/^SSH-(1\.[0-9]+|2\.0)-(.*)$/);
        if (m) {
            banner = { text: line, proto: 'SSH-' + m[1], software: m[2] };
            off = nl + 1;
            break;
        }
        preLines.push(line);
        off = nl + 1;
        if (preLines.length >= 16) break; // 防御：前导行异常过多
    }
    return { banner: banner, preLines: preLines, end: off };
}

// ---------- name-list / KEXINIT（RFC 4251 §6 / RFC 4253 §7.1） ----------
// name-list：uint32 长度 + 逗号分隔 ASCII 名单
function sshParseNameList(b, off) {
    if (off + 4 > b.length) throw new Error('name-list 长度字段越界（偏移 ' + off + '）');
    var len = sshU32be(b, off);
    if (off + 4 + len > b.length) throw new Error('name-list 内容越界（声明 ' + len + ' 字节 @ 偏移 ' + off + '）');
    var s = sshAscii(b.subarray(off + 4, off + 4 + len));
    return { names: len ? s.split(',') : [], next: off + 4 + len };
}

// KEXINIT：msgcode + cookie(16) + 10 个 name-list + first_kex_packet_follows + uint32 保留
var SSH_KEX_SLOTS = [
    { key: 'kex',     zh: '密钥交换算法 kex_algorithms' },
    { key: 'hostkey', zh: '主机密钥算法 server_host_key_algorithms' },
    { key: 'encC2s',  zh: '加密算法 encryption_algorithms_c2s' },
    { key: 'encS2c',  zh: '加密算法 encryption_algorithms_s2c' },
    { key: 'macC2s',  zh: 'MAC 算法 mac_algorithms_c2s' },
    { key: 'macS2c',  zh: 'MAC 算法 mac_algorithms_s2c' },
    { key: 'compC2s', zh: '压缩算法 compression_algorithms_c2s' },
    { key: 'compS2c', zh: '压缩算法 compression_algorithms_s2c' },
    { key: 'langC2s', zh: '语言 languages_c2s' },
    { key: 'langS2c', zh: '语言 languages_s2c' }
];

function sshParseKexinit(payload) {
    if (payload.length < 17) throw new Error('KEXINIT 载荷过短（' + payload.length + ' 字节，至少 17：msgcode+cookie）');
    var kex = { cookie: sshBytesToHex(payload.subarray(1, 17)), lists: {} };
    var o = 17;
    for (var i = 0; i < SSH_KEX_SLOTS.length; i++) {
        var nl = sshParseNameList(payload, o);
        kex.lists[SSH_KEX_SLOTS[i].key] = { zh: SSH_KEX_SLOTS[i].zh, names: nl.names };
        o = nl.next;
    }
    if (o < payload.length) {
        kex.firstKexFollows = payload[o] !== 0;
        kex.reserved = sshU32be(payload, o + 1);
    }
    return kex;
}

// 协商结论（RFC 4253 §7.1）：按客户端列表顺序，取首个同时出现在服务端列表中的算法
function sshNegotiate(clientKex, serverKex) {
    return SSH_KEX_SLOTS.slice(0, 8).map(function (slot) {
        var c = (clientKex.lists[slot.key] || {}).names || [];
        var s = (serverKex.lists[slot.key] || {}).names || [];
        var chosen = null;
        for (var i = 0; i < c.length; i++) {
            if (s.indexOf(c[i]) >= 0) { chosen = c[i]; break; }
        }
        return { key: slot.key, zh: slot.zh, client: c, server: s, chosen: chosen, ok: !!chosen };
    });
}

// ---------- 字符串 / 载荷要点解析 ----------
// uint32 长度前缀字符串（SSH_STRING，RFC 4251 §5）
function sshReadString(b, off) {
    if (off + 4 > b.length) throw new Error('字符串长度字段越界（偏移 ' + off + '，剩余 ' + (b.length - off) + ' 字节）');
    var len = sshU32be(b, off);
    if (off + 4 + len > b.length) throw new Error('字符串内容越界（声明 ' + len + ' 字节 @ 偏移 ' + off + '）');
    return { text: sshAscii(b.subarray(off + 4, off + 4 + len)), len: len, next: off + 4 + len };
}

// 按消息类型提取要点字段（失败降级为长度描述，不抛出）
function sshSummarizePayload(payload) {
    var res = { detail: '' };
    if (!payload.length) { res.detail = '空载荷'; return res; }
    var code = payload[0];
    try {
        switch (code) {
            case 1: { // DISCONNECT：uint32 原因码 + string 描述
                var d1 = sshReadString(payload, 5);
                res.detail = '原因码 ' + sshU32be(payload, 1) + '，描述“' + d1.text + '”';
                break;
            }
            case 4: { // DEBUG：boolean always_display + string
                var d4 = sshReadString(payload, 2);
                res.detail = 'always_display=' + (payload[1] !== 0) + '，“' + d4.text + '”';
                break;
            }
            case 5: case 6: { // SERVICE_REQUEST / ACCEPT：string 服务名
                var s6 = sshReadString(payload, 1);
                res.detail = '服务名“' + s6.text + '”';
                break;
            }
            case 20: {
                res.kex = sshParseKexinit(payload);
                res.detail = 'cookie=' + res.kex.cookie + '（算法列表见下方 KEXINIT 明细）';
                break;
            }
            case 21:
                res.detail = '本方向自此切换为新协商密钥（后续为密文）';
                break;
            case 30: { // KEXDH_INIT：DH 为 mpint e、ECDH/curve25519 为 string Q_C，均为 uint32 长度前缀
                var e30 = sshReadString(payload, 1);
                res.detail = 'e/Q_C：' + e30.len + ' 字节，前 16 字节 ' + sshBytesToHex(payload.subarray(5, Math.min(5 + 16, 5 + e30.len)));
                break;
            }
            case 31: { // KEXDH_REPLY：string K_S + string f/Q_S + string 签名
                var ks31 = sshReadString(payload, 1);
                var f31 = sshReadString(payload, ks31.next);
                var sig31 = sshReadString(payload, f31.next);
                res.detail = 'K_S 主机公钥 ' + ks31.len + ' 字节，f/Q_S ' + f31.len + ' 字节，签名 ' + sig31.len + ' 字节';
                break;
            }
            case 34: { // DH_GEX_REQUEST：uint32 min / n / max
                if (payload.length >= 13) res.detail = '请求组长度 min=' + sshU32be(payload, 1) + ' / n=' + sshU32be(payload, 5) + ' / max=' + sshU32be(payload, 9);
                break;
            }
            case 50: { // USERAUTH_REQUEST：string user + string service + string method
                var u50 = sshReadString(payload, 1);
                var sv50 = sshReadString(payload, u50.next);
                var m50 = sshReadString(payload, sv50.next);
                res.detail = '用户“' + u50.text + '”→ 服务“' + sv50.text + '”，方法“' + m50.text + '”';
                break;
            }
            case 51: { // USERAUTH_FAILURE：string 方法列表 + boolean partial_success
                var l51 = sshReadString(payload, 1);
                res.detail = '可用方法“' + l51.text + '”' + (payload[l51.next] ? '（部分成功，可继续尝试）' : '');
                break;
            }
            case 53: {
                var b53 = sshReadString(payload, 1);
                res.detail = '公告“' + b53.text + '”';
                break;
            }
            case 80: { // GLOBAL_REQUEST：string name + boolean want_reply
                var n80 = sshReadString(payload, 1);
                res.detail = '请求“' + n80.text + '”，want_reply=' + (payload[n80.next] !== 0);
                break;
            }
            case 90: { // CHANNEL_OPEN：string 通道类型 + uint32 发送方通道/初始窗口/最大包
                var t90 = sshReadString(payload, 1);
                if (payload.length >= t90.next + 12) {
                    res.detail = '通道类型“' + t90.text + '”，发送方通道号 ' + sshU32be(payload, t90.next) +
                        '，初始窗口 ' + sshU32be(payload, t90.next + 4) + '，最大包 ' + sshU32be(payload, t90.next + 8);
                } else res.detail = '通道类型“' + t90.text + '”';
                break;
            }
            case 91: { // CHANNEL_OPEN_CONFIRMATION：uint32 本地通道/对端通道/初始窗口/最大包
                if (payload.length >= 17) {
                    res.detail = '本地通道号 ' + sshU32be(payload, 1) + '，对端通道号 ' + sshU32be(payload, 5) +
                        '，初始窗口 ' + sshU32be(payload, 9) + '，最大包 ' + sshU32be(payload, 13);
                }
                break;
            }
            case 93: case 96: case 97: case 99: case 100: { // 仅 uint32 接收方通道号
                if (payload.length >= 5) res.detail = '接收方通道号 ' + sshU32be(payload, 1);
                break;
            }
            case 94: case 95: { // CHANNEL_DATA / EXTENDED：uint32 通道号 + string 数据
                var d94 = sshReadString(payload, 5);
                res.detail = '通道号 ' + sshU32be(payload, 1) + '，数据 ' + d94.len + ' 字节：“' + d94.text.substr(0, 64) + (d94.len > 64 ? '…' : '') + '”';
                break;
            }
            case 98: { // CHANNEL_REQUEST：uint32 通道号 + string 请求名 + boolean want_reply
                var n98 = sshReadString(payload, 5);
                res.detail = '通道号 ' + sshU32be(payload, 1) + '，请求“' + n98.text + '”，want_reply=' + (payload[n98.next] !== 0);
                break;
            }
            default:
                res.detail = '载荷 ' + payload.length + ' 字节';
        }
    } catch (e) {
        res.detail = '（字段解析失败：' + e.message + '）';
    }
    return res;
}

// ---------- Binary Packet Protocol 分帧（RFC 4253 §6） ----------
function sshFrameStream(data, start) {
    var frames = [], off = start;
    while (off + 4 <= data.length) {
        var pktLen = sshU32be(data, off);
        if (pktLen < 1 || pktLen > 0x40000) {
            frames.push({ off: off, note: '此处 packet_length=' + pktLen + ' 非法（应位于 1..262144）' });
            return { frames: frames, error: 'packet_length 非法（' + pktLen + ' @ 偏移 ' + off + '）：不是合法的明文 BPP 流', stopOff: off };
        }
        if (4 + pktLen > data.length - off) {
            frames.push({ off: off, note: '帧声明 ' + (4 + pktLen) + ' 字节，实际仅剩 ' + (data.length - off) + ' 字节' });
            return { frames: frames, error: '报文截断：偏移 ' + off + ' 处帧需要 ' + (4 + pktLen) + ' 字节，流中仅剩 ' + (data.length - off) + ' 字节', stopOff: off };
        }
        var padLen = data[off + 4];
        if (padLen + 1 > pktLen) {
            frames.push({ off: off, note: 'padding_length=' + padLen + ' 超过 packet_length=' + pktLen });
            return { frames: frames, error: 'padding_length 非法（' + padLen + ' ≥ packet_length ' + pktLen + ' @ 偏移 ' + off + '）', stopOff: off };
        }
        var payloadLen = pktLen - padLen - 1;
        var payload = data.subarray(off + 5, off + 5 + payloadLen);
        var code = payload.length ? payload[0] : -1;
        var sum = sshSummarizePayload(payload);
        frames.push({
            off: off, pktLen: pktLen, padLen: padLen, payloadLen: payloadLen,
            msgcode: code,
            name: payload.length ? sshMsgName(code) : '空载荷（padding 占满）',
            detail: sum.detail,
            kex: sum.kex || null
        });
        off += 4 + pktLen;
        if (code === 21) { // NEWKEYS：其后本方向载荷加密
            frames.push({ off: off, encrypted: true, note: 'NEWKEYS 之后该方向载荷已加密，无法按明文分帧（剩余 ' + (data.length - off) + ' 字节）' });
            return { frames: frames, stopOff: off, encryptedStop: true };
        }
    }
    if (off < data.length) frames.push({ off: off, note: '尾部剩余 ' + (data.length - off) + ' 字节不足完整一帧（可能截断）' });
    return { frames: frames, stopOff: off };
}

// 单方向流：banner + BPP 分帧
function sshParseStream(data) {
    var b = sshParseBanner(data, 0);
    var fr = sshFrameStream(data, b.banner ? b.end : 0);
    return { banner: b.banner, preLines: b.preLines, frames: fr.frames, error: fr.error || null, encryptedStop: !!fr.encryptedStop };
}

// 调试输入可能拼接多段流（客户端流‖服务端流）：后续段必须以 banner 起始才分段
function sshParseStreams(data) {
    var streams = [], off = 0, guard = 0;
    while (off < data.length && guard++ < 8) {
        var peek = sshParseBanner(data, off);
        if (!peek.banner) {
            if (streams.length === 0) break; // 首段无 banner：整体按单流解析
            streams[streams.length - 1].frames.push({ off: off, note: '尾部剩余 ' + (data.length - off) + ' 字节非 banner 起始，已忽略' });
            break;
        }
        var fr = sshFrameStream(data, peek.end);
        streams.push({
            banner: peek.banner, preLines: peek.preLines,
            frames: fr.frames, error: fr.error || null, encryptedStop: !!fr.encryptedStop,
            range: [off, fr.stopOff]
        });
        off = fr.stopOff;
        if (off >= data.length) break;
    }
    if (!streams.length) {
        var b = sshParseBanner(data, 0);
        var fr2 = sshFrameStream(data, 0);
        streams.push({
            banner: b.banner, preLines: b.preLines,
            frames: fr2.frames, error: fr2.error || (!b.banner && !fr2.frames.length ? '未识别到 SSH banner（SSH-2.0-xxx）且无法按 BPP 分帧' : null),
            encryptedStop: !!fr2.encryptedStop, range: [0, data.length]
        });
    }
    return streams;
}

// ---------- pcap 模式分析 ----------
function sshAnalyzePcap(buf, port) {
    var lib = (typeof pcaplib !== 'undefined') ? pcaplib : window.pcaplib;
    var parsed = lib.parse(buf);
    if (parsed.error) return { error: parsed.error };
    var sessList = lib.sessions(parsed.packets, { port: port || 0 });
    if (!sessList.length) return { error: '未匹配到端口 ' + (port || '任意') + ' 的会话（文件含 ' + parsed.packets.length + ' 个报文）', format: parsed.format };
    var out = { format: parsed.format, linkType: parsed.linkType, totalPackets: parsed.packets.length, sessions: [] };
    sessList.forEach(function (sess) {
        var s = {
            key: sess.key, client: sess.client, server: sess.server,
            packets: sess.packets.length,
            holes: (sess.c2sData[0] && sess.c2sData[0].holes || 0) + (sess.s2cData[0] && sess.s2cData[0].holes || 0),
            c2s: null, s2c: null
        };
        if (sess.c2sData.length && sess.c2sData[0].data.length) s.c2s = sshParseStream(sess.c2sData[0].data);
        if (sess.s2cData.length && sess.s2cData[0].data.length) s.s2c = sshParseStream(sess.s2cData[0].data);
        out.sessions.push(s);
    });
    return out;
}

// ---------- 演示流构造（示例按钮 + node 对拍锚点的构造基线，字段值全部显式传入） ----------
function sshWriteU32(buf, off, v) {
    buf[off] = (v >>> 24) & 255; buf[off + 1] = (v >>> 16) & 255;
    buf[off + 2] = (v >>> 8) & 255; buf[off + 3] = v & 255;
}

function sshNameList(names) {
    var s = names.join(','), b = new Uint8Array(4 + s.length);
    sshWriteU32(b, 0, s.length);
    for (var i = 0; i < s.length; i++) b[4 + i] = s.charCodeAt(i);
    return b;
}

function sshBin(bytes) { return new Uint8Array(bytes); }

function sshConcat(parts) {
    var total = 0, i;
    for (i = 0; i < parts.length; i++) total += parts[i].length;
    var out = new Uint8Array(total), o = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], o); o += parts[i].length; }
    return out;
}

// BPP 封帧：padding_length ≥ 4 且总长（4 + packet_length）为 8 的倍数（RFC 4253 §6 最低要求）
function sshBuildPacket(payload) {
    var base = 1 + payload.length; // padding_length 字节 + payload
    var padLen = (8 - ((4 + base) % 8)) % 8;
    while (padLen < 4) padLen += 8;
    var pktLen = base + padLen;
    var buf = new Uint8Array(4 + pktLen);
    sshWriteU32(buf, 0, pktLen);
    buf[4] = padLen;
    buf.set(payload, 5);
    return buf;
}

// KEXINIT 载荷构造：lists 为 {kex,hostkey,encC2s,encS2c,macC2s,macS2c,compC2s,compS2c,langC2s,langS2c} 名单数组
function sshBuildKexinitPayload(lists, cookie) {
    var parts = [sshBin([20]), cookie];
    SSH_KEX_SLOTS.forEach(function (slot) {
        parts.push(sshNameList(lists[slot.key] || ['']));
    });
    parts.push(sshBin([0])); // first_kex_packet_follows = false
    parts.push(sshBin([0, 0, 0, 0])); // 保留字段
    return sshConcat(parts);
}

// 演示流：direction=1 客户端（banner + KEXINIT + KEXDH_INIT + NEWKEYS）；direction=2 服务端（banner + KEXINIT + KEXDH_REPLY + NEWKEYS）
function sshBuildDemoStream(direction) {
    var banner = direction === 1 ? 'SSH-2.0-OpenSSH_9.6\r\n' : 'SSH-2.0-OpenSSH_8.9p1\r\n';
    var bArr = new Uint8Array(banner.length);
    for (var i = 0; i < banner.length; i++) bArr[i] = banner.charCodeAt(i);
    var cookie = direction === 1
        ? sshBin([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10])
        : sshBin([0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0]);
    var parts = [bArr];
    if (direction === 1) {
        parts.push(sshBuildPacket(sshBuildKexinitPayload({
            kex: ['curve25519-sha256', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256', 'diffie-hellman-group1-sha1'],
            hostkey: ['ssh-ed25519', 'rsa-sha2-512', 'ssh-rsa'],
            encC2s: ['chacha20-poly1305@openssh.com', 'aes128-ctr', 'aes256-ctr'],
            encS2c: ['chacha20-poly1305@openssh.com', 'aes128-ctr', 'aes256-ctr'],
            macC2s: ['umac-64-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha1'],
            macS2c: ['umac-64-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha1'],
            compC2s: ['none', 'zlib@openssh.com', 'zlib'],
            compS2c: ['none', 'zlib@openssh.com', 'zlib']
        }, cookie)));
        // KEXDH_INIT：string e（curve25519 的 Q_C，32 字节，C0/C1 交替填充便于肉眼核对）
        var e = new Uint8Array(32);
        for (var j = 0; j < 32; j++) e[j] = (j % 2 === 0) ? 0xC0 + j : 0xC1 + j - 1;
        parts.push(sshBuildPacket(sshConcat([sshBin([30]), sshNameListBytes(e)])));
    } else {
        parts.push(sshBuildPacket(sshBuildKexinitPayload({
            kex: ['diffie-hellman-group14-sha256', 'curve25519-sha256', 'ecdh-sha2-nistp256'],
            hostkey: ['rsa-sha2-512', 'ssh-ed25519'],
            encC2s: ['aes128-ctr', 'aes256-ctr'],
            encS2c: ['aes128-ctr', 'aes256-ctr'],
            macC2s: ['hmac-sha2-256-etm@openssh.com', 'hmac-sha1'],
            macS2c: ['hmac-sha2-256-etm@openssh.com', 'hmac-sha1'],
            compC2s: ['none'],
            compS2c: ['none']
        }, cookie)));
        // KEXDH_REPLY：string K_S + string f + string 签名（内容用标记字节填充）
        var ksp = new Uint8Array(51); for (var k = 0; k < 51; k++) ksp[k] = 0x50 + (k % 16);
        var f = new Uint8Array(32); for (var m = 0; m < 32; m++) f[m] = 0xF0 + (m % 16);
        var sig = new Uint8Array(64); for (var n = 0; n < 64; n++) sig[n] = 0x5A + (n % 10);
        parts.push(sshBuildPacket(sshConcat([sshBin([31]), sshNameListBytes(ksp), sshNameListBytes(f), sshNameListBytes(sig)])));
    }
    parts.push(sshBuildPacket(sshBin([21]))); // NEWKEYS
    return sshConcat(parts);
}

// uint32 长度前缀字节块（SSH_STRING 二进制形态；与 sshNameList 区分语义）
function sshNameListBytes(bytes) {
    var b = new Uint8Array(4 + bytes.length);
    sshWriteU32(b, 0, bytes.length);
    b.set(bytes, 4);
    return b;
}

// ---------- DOM 渲染 ----------
function sshEl(id) { return document.getElementById(id); }

function sshAppendLine(el, text, extra) {
    var d = document.createElement('div');
    d.style.cssText = 'font-family:Consolas,monospace;' + (extra || '');
    d.textContent = text;
    el.appendChild(d);
}

// 流数组 → 时间线 + KEXINIT 明细（pcap 会话与 hex 调试共用）
function sshRenderFlow(flows, outEl, kexEl) {
    // flows: [{label, stream:{banner,preLines,frames,error}}]
    var seq = 0;
    flows.forEach(function (flow) {
        var st = flow.stream;
        if (st.banner) sshAppendLine(outEl, '—— [' + flow.label + '] banner：' + st.banner.text + '（协议 ' + st.banner.proto + '，软件 ' + st.banner.software + '）', 'color:#1a7f37;font-weight:bold;');
        else sshAppendLine(outEl, '—— [' + flow.label + '] 未识别到 banner（可能为中途抓包）——', 'color:#b58900;');
        if (st.preLines.length) sshAppendLine(outEl, '   前导行：' + st.preLines.join(' / '), 'color:#868e96;');
        if (st.error) sshAppendLine(outEl, '   ❌ ' + st.error, 'color:#c0392b;');
        st.frames.forEach(function (f) {
            seq++;
            if (f.note) {
                sshAppendLine(outEl, '   #' + String(seq).padStart(2, '0') + '  ' + (f.encrypted ? '🔒 ' : '⚠️ ') + f.note, 'color:#b58900;');
                return;
            }
            sshAppendLine(outEl, '   #' + String(seq).padStart(2, '0') + '  ' + flow.label + '  ' + f.name +
                '  载荷 ' + f.payloadLen + 'B（帧 ' + f.pktLen + 'B + 填充 ' + f.padLen + 'B）  ' + f.detail);
        });
    });

    // KEXINIT 明细与协商结论
    var kexes = [];
    flows.forEach(function (flow) {
        for (var i = 0; i < flow.stream.frames.length; i++) {
            if (flow.stream.frames[i].kex) { kexes.push({ label: flow.label, kex: flow.stream.frames[i].kex }); break; }
        }
    });
    if (!kexes.length) {
        sshAppendLine(kexEl, '未发现 SSH_MSG_KEXINIT（可能已越过协商阶段或为密文）。', 'color:#868e96;');
        return;
    }
    kexes.forEach(function (k) {
        sshAppendLine(kexEl, '■ ' + k.label + ' KEXINIT：cookie=' + k.kex.cookie, 'font-weight:bold;color:#1a7f37;');
        SSH_KEX_SLOTS.forEach(function (slot) {
            var it = k.kex.lists[slot.key];
            if (!it || !it.names.length) return;
            sshAppendLine(kexEl, '   ' + slot.zh + '：' + it.names.join(', '));
        });
        if (k.kex.firstKexFollows) sshAppendLine(kexEl, '   first_kex_packet_follows=true（推测算法猜测，可能触发重协商）');
    });
    if (kexes.length >= 2) {
        var neg = sshNegotiate(kexes[0].kex, kexes[1].kex);
        sshAppendLine(kexEl, '', '');
        sshAppendLine(kexEl, '===== 算法协商结论（客户端顺序 × 服务端列表，RFC 4253 §7.1） =====', 'font-weight:bold;');
        var allOk = true;
        neg.forEach(function (slot) {
            if (!slot.ok) {
                allOk = false;
                sshAppendLine(kexEl, '✗ ' + slot.zh + '：无共同算法（客户端 [' + slot.client.join(', ') + '] / 服务端 [' + slot.server.join(', ') + ']）', 'color:#c0392b;');
            } else {
                sshAppendLine(kexEl, '✓ ' + slot.zh + '：' + slot.chosen, 'color:#1a7f37;');
            }
        });
        sshAppendLine(kexEl, allOk ? '8 个算法槽位全部协商成功。' : '存在无共同算法的槽位，该会话将协商失败。', 'font-weight:bold;');
    } else {
        sshAppendLine(kexEl, '仅发现 ' + kexes.length + ' 个 KEXINIT，无法推演协商结论（需要客户端与服务端各一个）。', 'color:#868e96;');
    }
}

function sshRenderPcap(res, outEl, kexEl) {
    sshAppendLine(outEl, '文件格式：' + res.format + '（共 ' + res.totalPackets + ' 个报文，匹配 ' + res.sessions.length + ' 个会话）', 'font-weight:bold;');
    var flows = [];
    res.sessions.forEach(function (s, i) {
        sshAppendLine(outEl, '');
        sshAppendLine(outEl, '===== 会话 ' + (i + 1) + '/' + res.sessions.length + '：' + s.client + ' ⇒ ' + s.server +
            '（' + s.packets + ' 个报文，重组空洞 ' + s.holes + '）=====', 'font-weight:bold;color:#1c7ed6;');
        if (s.c2s) flows.push({ label: 'C→S', stream: s.c2s });
        if (s.s2c) flows.push({ label: 'S→C', stream: s.s2c });
    });
    if (!flows.length) {
        sshAppendLine(outEl, '两个方向均无 TCP 数据载荷（可能仅握手包）。', 'color:#868e96;');
        return;
    }
    sshAppendLine(outEl, '—— 会话时间线（每帧：方向 / 消息类型 / 长度 / 要点）——', 'font-weight:bold;');
    sshRenderFlow(flows, outEl, kexEl);
}

function sshRenderHex(data, outEl, kexEl) {
    var streams = sshParseStreams(data);
    var flows;
    if (streams.length === 2) {
        flows = [{ label: 'C→S', stream: streams[0] }, { label: 'S→C', stream: streams[1] }];
        sshAppendLine(outEl, '调试输入：识别到两段流（客户端流‖服务端流），演示算法协商。', 'font-weight:bold;color:#1c7ed6;');
    } else {
        flows = [{ label: '调试', stream: streams[0] }];
        sshAppendLine(outEl, '调试输入：按单段 SSH 流解析。', 'font-weight:bold;color:#1c7ed6;');
    }
    sshRenderFlow(flows, outEl, kexEl);
}

// ---------- DOM 入口 ----------
function sshToggleSrc() {
    var hex = (document.querySelector('input[name="ssh-src-mode"]:checked') || {}).value === 'hex';
    sshEl('ssh-src-pcap').style.display = hex ? 'none' : '';
    sshEl('ssh-src-hex').style.display = hex ? '' : 'none';
}

function sshRun() {
    var outEl = sshEl('ssh-out'), kexEl = sshEl('ssh-kex-out');
    outEl.innerHTML = '';
    kexEl.innerHTML = '';
    var mode = (document.querySelector('input[name="ssh-src-mode"]:checked') || {}).value || 'pcap';
    if (mode === 'hex') {
        try {
            var bytes = sshHexToBytes(sshEl('ssh-hex').value);
            sshRenderHex(bytes, outEl, kexEl);
            showNotification('SSH Hex 解析完成');
        } catch (e) {
            outEl.textContent = '❌ ' + e.message;
        }
        return;
    }
    var f = sshEl('ssh-file').files[0];
    if (!f) { outEl.textContent = '❌ 请选择 pcap / pcapng 文件，或切换到 Hex 单包调试模式'; return; }
    f.arrayBuffer().then(function (buf) {
        var res = sshAnalyzePcap(buf, parseInt(sshEl('ssh-port').value, 10) || 0);
        if (res.error) { outEl.textContent = '❌ ' + res.error; return; }
        sshRenderPcap(res, outEl, kexEl);
        showNotification('SSH 解析完成：' + res.sessions.length + ' 个会话');
    }).catch(function (e) { outEl.textContent = '❌ 文件读取失败：' + (e.message || e); });
}

function sshFillExample(kind) {
    document.querySelector('input[name="ssh-src-mode"][value="hex"]').checked = true;
    sshToggleSrc();
    var data = kind === 2
        ? sshConcat([sshBuildDemoStream(1), sshBuildDemoStream(2)])
        : sshBuildDemoStream(1);
    sshEl('ssh-hex').value = sshBytesToHex(data);
    sshRun();
}

function sshClear() {
    sshEl('ssh-file').value = '';
    sshEl('ssh-port').value = '22';
    sshEl('ssh-hex').value = '';
    var outEl = sshEl('ssh-out'), kexEl = sshEl('ssh-kex-out');
    outEl.innerHTML = '';
    kexEl.innerHTML = '';
    outEl.textContent = '上传抓包文件或粘贴 Hex 后点击「开始解析」';
    kexEl.textContent = '解析出 SSH_MSG_KEXINIT 后展示';
}

// ---------- node 对拍导出 ----------
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        sshHexToBytes: sshHexToBytes,
        sshBytesToHex: sshBytesToHex,
        sshU16be: sshU16be,
        sshU32be: sshU32be,
        sshMsgName: sshMsgName,
        sshParseBanner: sshParseBanner,
        sshParseNameList: sshParseNameList,
        sshParseKexinit: sshParseKexinit,
        sshNegotiate: sshNegotiate,
        sshFrameStream: sshFrameStream,
        sshParseStream: sshParseStream,
        sshParseStreams: sshParseStreams,
        sshAnalyzePcap: sshAnalyzePcap,
        sshBuildDemoStream: sshBuildDemoStream,
        sshBuildKexinitPayload: sshBuildKexinitPayload,
        sshBuildPacket: sshBuildPacket,
        SSH_KEX_SLOTS: SSH_KEX_SLOTS,
        SSH_MSG_NAMES: SSH_MSG_NAMES
    };
}

// 页面：协议解析组 · SSH 协议包解析（page-sshparse / js/sshparse.js）
// 分帧口径 RFC 4253 §6；banner RFC 4253 §4.2；KEXINIT 与协商 RFC 4253 §7.1；name-list RFC 4251 §6。
