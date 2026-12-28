'use strict';

// ---------------- pcap / pcapng 公共解析底座（协议解析组页面共享） ----------------
// 能力：pcap(微秒/纳秒) 与 pcapng(SBEI/IDB/EPB/SPB) 文件解析、以太网/VLAN 剥离、
//       IPv4/IPv6 分层、TCP/UDP 头解析、五元组会话聚合与 TCP 段按序重组。
// 输出均为纯 JS 对象 + Uint8Array，供 TLS/SSH/IPSEC/UKEY 等解析页二次分层。
// 对外接口：
//   pcaplib.parse(ArrayBuffer|Uint8Array) -> { format, linkType, packets[], error? }
//   pcaplib.sessions(packets, opts) -> 会话数组（opts.port 过滤；TCP 按 SYN 定客户端方向）
//   pcaplib.bytesToHex(u8) / pcaplib.ascii(u8)

(function () {
    function u16be(b, o) { return (b[o] << 8) | b[o + 1]; }
    function u32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
    function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

    function bytesToHex(u8, maxLen) {
        var n = u8.length;
        if (maxLen && n > maxLen) n = maxLen;
        var s = '';
        for (var i = 0; i < n; i++) s += (u8[i] >> 4).toString(16) + (u8[i] & 15).toString(16);
        if (maxLen && u8.length > maxLen) s += '…(' + u8.length + ' 字节)';
        return s;
    }

    function ascii(u8, maxLen) {
        var n = u8.length;
        if (maxLen && n > maxLen) n = maxLen;
        var s = '';
        for (var i = 0; i < n; i++) {
            var c = u8[i];
            s += (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
        }
        return s;
    }

    // ---------- pcap 经典格式 ----------
    function parsePcap(b) {
        var magic32 = u32be(b, 0);
        var magicLE = u32le(b, 0);
        var nano = false, little = false;
        if (magic32 === 0xA1B2C3D4) { little = false; }
        else if (magic32 === 0xD4C3B2A1) { little = true; }
        else if (magic32 === 0xA1B23C4D) { little = false; nano = true; }
        else if (magic32 === 0x4D3CB2A1) { little = true; nano = true; }
        else return null;
        var rd32 = little ? u32le : u32be;
        var linkType = rd32(b, 20);
        var packets = [];
        var off = 24;
        while (off + 16 <= b.length) {
            var tsSec = rd32(b, off), tsFrac = rd32(b, off + 4);
            var incl = rd32(b, off + 8), orig = rd32(b, off + 12);
            if (incl > b.length - off - 16 || incl > 0x400000) break; // 防御异常长度
            var ts = tsSec + (nano ? tsFrac / 1e9 : tsFrac / 1e6);
            packets.push({ ts: ts, raw: b.slice(off + 16, off + 16 + incl), origLen: orig });
            off += 16 + incl;
        }
        return { format: 'pcap', linkType: linkType, packets: packets };
    }

    // ---------- pcapng 格式 ----------
    function parsePcapng(b) {
        if (u32be(b, 0) !== 0x0A0D0D0A) return null;
        var little = (b[8] === 0x4D); // Byte-Order magic 4D3C2B1A 小端
        var rd32 = little ? u32le : u32be;
        var linkType = 1; // 默认以太网，读 IDB 覆盖
        var packets = [];
        var off = 0, ifaces = [];
        while (off + 12 <= b.length) {
            var total = rd32(b, off + 4);
            if (total < 12 || total > b.length - off || total % 4 !== 0 && total % 4 !== 0) break;
            var type = rd32(b, off);
            if (type === 0x00000001) { // IDB
                var lt = little ? (b[off + 8] | (b[off + 9] << 8)) : u16be(b, off + 8);
                // if_tsresol（option code=9）：高 4 位为 0 时基数 10，否则为该值；低 4 位为指数。默认 6 = 10^-6 微秒
                var tsresol = 6;
                var po = off + 16, pend = off + total - 4; // IDB 固定区 8 字节（linktype2+reserved2+snaplen4）后为 options
                while (po + 4 <= pend) {
                    var ocode = little ? (b[po] | (b[po + 1] << 8)) : u16be(b, po);
                    var olen = little ? (b[po + 2] | (b[po + 3] << 8)) : u16be(b, po + 2);
                    if (ocode === 0) break;
                    if (ocode === 9 && olen === 1) { tsresol = b[po + 4]; break; }
                    po += 4 + Math.ceil(olen / 4) * 4;
                }
                ifaces.push({ linkType: lt, tsresol: tsresol });
            } else if (type === 0x00000006) { // EPB
                var iface = rd32(b, off + 8);
                var tsHi = rd32(b, off + 12), tsLo = rd32(b, off + 16);
                var capLen = rd32(b, off + 20), origLen = rd32(b, off + 24);
                var cfg = ifaces[iface] || { tsresol: 6 };
                var div = Math.pow((cfg.tsresol & 0xF0) ? (cfg.tsresol >> 4) : 10, cfg.tsresol & 0x0F);
                var ts = (tsHi * 4294967296 + tsLo) / div;
                if (capLen > b.length - off - 28 || capLen > 0x400000) break;
                packets.push({ ts: ts, raw: b.slice(off + 28, off + 28 + capLen), origLen: origLen });
            } else if (type === 0x00000003) { // SPB
                var oLen = rd32(b, off + 8);
                if (oLen > b.length - off - 16) break;
                packets.push({ ts: 0, raw: b.slice(off + 16, off + 16 + oLen), origLen: oLen });
            }
            off += total;
        }
        if (ifaces.length) linkType = (typeof ifaces[0] === 'object') ? ifaces[0].linkType : ifaces[0];
        return { format: 'pcapng', linkType: linkType, packets: packets };
    }

    // ---------- 链路层剥离：以太网 / Linux cooked / 原始 IP ----------
    function stripLink(raw, linkType) {
        var r = { srcMAC: '', dstMAC: '', ethType: 0, vlan: 0, offset: -1, rawIpV4: false };
        if (linkType === 1) { // EN10MB
            if (raw.length < 14) return r;
            r.dstMAC = bytesToHex(raw.slice(0, 6), 6);
            r.srcMAC = bytesToHex(raw.slice(6, 12), 6);
            var t = u16be(raw, 12), p = 14;
            while (t === 0x8100 || t === 0x88A8) { // VLAN tag
                r.vlan = u16be(raw, p) & 0xFFF;
                t = u16be(raw, p + 2);
                p += 4;
            }
            r.ethType = t; r.offset = p;
        } else if (linkType === 101 || linkType === 113) { // LINUX_SLL / SLL2
            var hdr = linkType === 101 ? 16 : 20;
            if (raw.length < hdr) return r;
            var protoOff = linkType === 101 ? 14 : 0;
            r.ethType = linkType === 101 ? u16be(raw, 14) : u32be(raw, 0);
            r.offset = hdr;
        } else if (linkType === 12 || linkType === 101) {
            // RAW / loopback：可能是 4 字节族前缀或直接 IP
            if (raw.length >= 20 && (raw[0] >> 4) === 4) { r.offset = 0; }
            else if (raw.length >= 24 && (raw[4] >> 4) === 4) { r.offset = 4; }
            else if (raw.length >= 20 && (raw[0] >> 4) === 6) { r.offset = 0; }
        } else if (linkType === 189 || linkType === 220 || linkType === 228) {
            // USB 类链路（LINUX_USB 189 / USBPCAP 228 / USB with pseudo header 220）：
            // 不做通用剥离，由 UKey 页按 USB 头自行处理（标记出来）
            r.offset = -1; r.usb = true;
        }
        return r;
    }

    // ---------- IP / TCP / UDP 分层 ----------
    function parseLayers(raw, linkType) {
        var pkt = {
            ts: 0, link: null, srcIP: '', dstIP: '', ipVersion: 0, ipProto: 0,
            srcPort: 0, dstPort: 0, tcpSeq: 0, tcpAck: 0, tcpFlags: 0,
            udpLen: 0, payload: new Uint8Array(0), usb: false
        };
        var L = stripLink(raw, linkType);
        pkt.link = L;
        if (L.usb) { pkt.usb = true; return pkt; }
        if (L.offset < 0 || L.offset >= raw.length) return pkt;
        var b = raw, o = L.offset;
        var v = b[o] >> 4;
        if (v === 4) {
            if (b.length < o + 20) return pkt;
            pkt.ipVersion = 4;
            var ihl = (b[o] & 15) * 4;
            pkt.ipProto = b[o + 9];
            pkt.srcIP = [b[o + 12], b[o + 13], b[o + 14], b[o + 15]].join('.');
            pkt.dstIP = [b[o + 16], b[o + 17], b[o + 18], b[o + 19]].join('.');
            o += ihl;
        } else if (v === 6) {
            if (b.length < o + 40) return pkt;
            pkt.ipVersion = 6;
            pkt.ipProto = b[o + 6];
            var ip6 = '';
            for (var i = 0; i < 16; i += 2) ip6 += (i ? ':' : '') + bytesToHex(b.slice(o + 8 + i, o + 10 + i), 2);
            pkt.srcIP = ip6;
            var ip6d = '';
            for (var j = 0; j < 16; j += 2) ip6d += (j ? ':' : '') + bytesToHex(b.slice(o + 24 + j, o + 26 + j), 2);
            pkt.dstIP = ip6d;
            o += 40;
        } else {
            return pkt; // ARP 等，不处理
        }
        try {
            if (pkt.ipProto === 6 && b.length >= o + 20) { // TCP
                pkt.srcPort = u16be(b, o); pkt.dstPort = u16be(b, o + 2);
                pkt.tcpSeq = u32be(b, o + 4); pkt.tcpAck = u32be(b, o + 8);
                var doff = (b[o + 12] >> 4) * 4;
                pkt.tcpFlags = b[o + 13];
                pkt.payload = b.slice(o + doff);
            } else if (pkt.ipProto === 17 && b.length >= o + 8) { // UDP
                pkt.srcPort = u16be(b, o); pkt.dstPort = u16be(b, o + 2);
                pkt.udpLen = u16be(b, o + 4);
                pkt.payload = b.slice(o + 8);
            } else {
                pkt.payload = b.slice(o);
            }
        } catch (e) { /* 截断包容忍 */ }
        return pkt;
    }

    // ---------- 对外：parse ----------
    function parse(input) {
        var b = input instanceof Uint8Array ? input : new Uint8Array(input);
        var r = parsePcap(b) || parsePcapng(b);
        if (!r) return { error: '不是可识别的 pcap / pcapng 文件（magic 不匹配）' };
        r.packets = r.packets.map(function (p) {
            var pkt = parseLayers(p.raw, r.linkType);
            pkt.ts = p.ts;
            return pkt;
        });
        r.bytesToHex = bytesToHex;
        r.ascii = ascii;
        return r;
    }

    // ---------- 对外：会话聚合 + TCP 段按序重组 ----------
    function sessions(packets, opts) {
        opts = opts || {};
        var map = {};
        var order = [];
        packets.forEach(function (p) {
            if (opts.port && p.srcPort !== opts.port && p.dstPort !== opts.port) return;
            if (!p.srcIP && !p.usb) return;
            var a = p.srcIP + ':' + p.srcPort, z = p.dstIP + ':' + p.dstPort;
            var key;
            if (p.tcpFlags & 0x02) key = a + '=>' + z;        // SYN 方向：客户端->服务端
            else if (map[z + '=>' + a]) key = z + '=>' + a;
            else if (map[a + '=>' + z]) key = a + '=>' + z;
            else key = (a < z ? a + '=>' + z : z + '=>' + a);
            if (!map[key]) { map[key] = { key: key, client: a, server: z, packets: [], c2s: [], s2c: [] }; order.push(key); }
            var sess = map[key];
            sess.packets.push(p);
            var dir = (a === sess.client) ? sess.c2s : sess.s2c;
            if (p.payload && p.payload.length) dir.push({ seq: p.tcpSeq, data: p.payload, ts: p.ts });
        });
        // TCP 段按序重组：按 seq 排序，吸收重叠（教学演示级，不做丢包重传请求）
        order.forEach(function (k) {
            var s = map[k];
            [s.c2s, s.s2c].forEach(function (dir, di) {
                dir.sort(function (x, y) { return x.seq - y.seq; });
                var merged = [], cur = null;
                dir.forEach(function (seg) {
                    if (!cur) { cur = { start: seg.seq, data: new Uint8Array(seg.data), ts: seg.ts }; merged.push(cur); return; }
                    var rel = seg.seq - cur.start;
                    if (rel <= cur.data.length) {
                        var end = rel + seg.data.length;
                        if (end > cur.data.length) { // 部分重叠：扩展
                            var nd = new Uint8Array(end);
                            nd.set(cur.data); nd.set(seg.data, rel);
                            cur.data = nd;
                        }
                    } else { // 有空洞：直接追加（空洞以 0 填充并记录）
                        var gap = rel - cur.data.length;
                        var nd2 = new Uint8Array(cur.data.length + gap + seg.data.length);
                        nd2.set(cur.data);
                        cur.holes = (cur.holes || 0) + 1;
                        nd2.set(seg.data, cur.data.length + gap);
                        cur.data = nd2;
                    }
                });
                s[di === 0 ? 'c2sData' : 's2cData'] = merged;
            });
            s.c2sData = s.c2sData || []; s.s2cData = s.s2cData || [];
        });
        return order.map(function (k) { return map[k]; });
    }

    window.pcaplib = {
        parse: parse,
        sessions: sessions,
        bytesToHex: bytesToHex,
        ascii: ascii,
        u16be: u16be,
        u32be: u32be
    };
})();
