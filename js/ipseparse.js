'use strict';

// ---------------- 协议解析组 · IPsec / IKE 报文解析页（page-ipseparse） ----------------
// 依赖 pcaplib.js（window.pcaplib：pcap/pcapng 解析 + IPv4/IPv6 + TCP/UDP 分层）。
// 功能设计参照 tools.huijusa.cn/tools/parse/ipsec（不复制其代码与文案，界面按本地风格实现）：
//   1. pcap/pcapng 上传，无端口过滤，按协议号与端口综合识别：
//      IP proto 50=ESP、51=AH；UDP 500=IKEv1/IKEv2（按头版本字节）；UDP 4500=IKEv2(NAT-T)/ESP-in-UDP
//   2. ESP（RFC 4303 §2）：SPI(4)+Seq(4)+IV(变长)+密文+填充+PadLen(1)+NextHeader(1)+ICV；
//      无密钥不解密，展示头字段与长度结构。AH（RFC 4302 §2）：NextHeader(1)+PayloadLen(1)+
//      Reserved(2)+SPI(4)+Seq(4)+ICV（总长=(PayloadLen+2)*4，固定头 12 字节）。
//   3. IKEv2（RFC 7296）：28 字节头 + 通用载荷 TLV 链（§3.2：next(1)/flags(1)/len(2)），
//      解析 SA/KE/IDi/CERT/CERTREQ/AUTH/Nonce/Notify/Delete/VendorID/TSi/TSr 等要点字段。
//   4. IKEv1 / ISAKMP（RFC 2408 §3.1，同 28 字节头；载荷头 next(1)/reserved(1)/len(2)）基础解析。
//   5. hex 单包调试模式：显式选择报文类型（ESP/AH/IKEv2/IKEv1），可选剥离 NAT-T 非 ESP 标记。
// 纯解析函数与 DOM 解耦；文件尾 module.exports 供 node 对拍。

// ---------- 字节工具（本页自带，避免与其他页面全局名冲突） ----------
function ipseHexToBytes(text) {
    var hex = String(text || '').replace(/0[xX]/g, '').replace(/[^0-9a-fA-F]/g, '');
    if (!hex) throw new Error('输入为空或不含 Hex 字符');
    if (hex.length % 2 === 1) throw new Error('Hex 半字节个数为奇数（' + hex.length + '），请检查输入');
    var n = hex.length / 2, out = new Uint8Array(n);
    for (var i = 0; i < n; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function ipseBytesToHex(u8, maxLen) {
    var n = u8.length;
    if (maxLen && n > maxLen) n = maxLen;
    var s = '';
    for (var i = 0; i < n; i++) s += (u8[i] >> 4).toString(16) + (u8[i] & 15).toString(16);
    if (maxLen && u8.length > maxLen) s += '…(共 ' + u8.length + ' 字节)';
    return s;
}

function ipseU16be(b, o) { return (b[o] << 8) | b[o + 1]; }
function ipseU32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

function ipseAscii(u8, maxLen) {
    var n = u8.length;
    if (maxLen && n > maxLen) n = maxLen;
    var s = '';
    for (var i = 0; i < n; i++) {
        var c = u8[i];
        s += (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
    }
    return s;
}

function ipseHex32(v) {
    var s = (v >>> 0).toString(16);
    while (s.length < 8) s = '0' + s;
    return s;
}

function ipseIpStr(d) {
    if (d.length === 4) return d.join('.');
    var s = '';
    for (var i = 0; i < d.length; i += 2) s += (i ? ':' : '') + ipseBytesToHex(d.subarray(i, i + 2));
    return s;
}

// ---------- 译名表 ----------
var IPSE_IPPROTO_NAMES = { 1: 'ICMP', 6: 'TCP', 11: 'NVP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'IPv6-ICMP' };

// IKEv2 交换类型（RFC 7296 §3.1）
var IPSE_IKE2_EXCH = {
    34: 'IKE_SA_INIT（IKE SA 初始协商）',
    35: 'IKE_AUTH（身份认证与首个子 SA）',
    36: 'CREATE_CHILD_SA（创建/重协商子 SA）',
    37: 'INFORMATIONAL（信息交换 / DPD / 删除）'
};

// IKEv1 交换类型（RFC 2408 §3.1 / RFC 2409）
var IPSE_IKE1_EXCH = {
    1:  'Base（基本交换）',
    2:  'Identity Protection（身份保护，阶段 1 主模式）',
    3:  'Authentication Only（仅认证）',
    4:  'Aggressive（积极模式，阶段 1）',
    5:  'Informational（信息交换）',
    6:  'Transaction（Mode-Config 事务）',
    32: 'Quick Mode（快速模式，阶段 2）',
    33: 'New Group（新组协商）'
};

// IKEv2 载荷类型（RFC 7296 §3.2）
var IPSE_IKE2_PAYLOADS = {
    33: 'SA（安全联盟提议）', 34: 'KE（密钥交换）', 35: 'IDi（发起方身份）', 36: 'CERT（证书）',
    37: 'CERTREQ（证书请求）', 38: 'AUTH（认证）', 39: 'Nonce（随机数）', 40: 'Notify（通知）',
    41: 'Delete（删除）', 42: 'VendorID（厂商 ID）', 43: 'TSi（发起方流量选择器）', 44: 'TSr（响应方流量选择器）',
    45: 'Encrypted（加密载荷 SK）', 46: 'Configuration（配置载荷）', 47: 'EAP（可扩展认证）'
};

// IKEv1 载荷类型（RFC 2408 §3.2 + 常见 NAT 扩展）
var IPSE_IKE1_PAYLOADS = {
    0: 'None（链尾）', 1: 'SA（安全联盟）', 2: 'Proposal（提议）', 3: 'Transform（变换）',
    4: 'KE（密钥交换）', 5: 'ID（身份）', 6: 'CERT（证书）', 7: 'CERTREQ（证书请求）',
    8: 'Hash（哈希）', 9: 'Signature（签名）', 10: 'Nonce（随机数）', 11: 'Notify（通知）',
    12: 'Delete（删除）', 13: 'VendorID（厂商 ID）', 14: 'NAT-D（NAT 探测）', 130: 'NAT-OA（NAT 地址）'
};

// DH 组号（IANA + RFC 8031；国密 SM 组暂不列）
var IPSE_DH_GROUPS = {
    1: 'MODP-768', 2: 'MODP-1024', 5: 'MODP-1536', 14: 'MODP-2048', 15: 'MODP-3072',
    16: 'MODP-4096', 17: 'MODP-6144', 18: 'MODP-8192', 19: 'ECP-256（P-256）', 20: 'ECP-384（P-384）',
    21: 'ECP-521（P-521）', 25: 'ECP-192', 26: 'ECP-224', 31: 'Curve25519', 32: 'Curve448'
};

var IPSE_ENCR = {
    3: '3DES-CBC', 12: 'AES-CBC', 13: 'AES-CTR', 18: 'AES-GCM-8', 19: 'AES-GCM-12',
    20: 'AES-GCM-16', 21: 'AES-GMAC', 28: 'ChaCha20-Poly1305'
};
var IPSE_PRF = { 1: 'HMAC-MD5', 2: 'HMAC-SHA1', 4: 'AES128-XCBC', 5: 'HMAC-SHA2-256', 6: 'HMAC-SHA2-384', 7: 'HMAC-SHA2-512' };
var IPSE_INTEG = { 0: 'NONE', 1: 'HMAC-MD5-96', 2: 'HMAC-SHA1-96', 5: 'AES-XCBC-96', 12: 'HMAC-SHA2-256-128', 13: 'HMAC-SHA2-384-192', 14: 'HMAC-SHA2-512-256' };

// 认证方法（IANA；10/14 附国密口径提示）
var IPSE_AUTH_METHOD = {
    1: 'RSA 数字签名', 2: '共享密钥 MIC（PSK）', 9: 'ECDSA-SHA256/P-256',
    10: 'ECDSA-SHA384/P-384（国密扩展同号：SM2 数字签名）',
    11: 'ECDSA-SHA512/P-521', 12: 'NULL 认证（RFC 8019）',
    14: '数字签名（RFC 7427，内含算法指示，可承载 SM2-SM3）'
};

var IPSE_ID_TYPES = { 1: 'IPv4 地址', 2: 'FQDN 域名', 3: 'RFC822 邮箱', 5: 'IPv6 地址', 11: 'KEY_ID' };
var IPSE_CERT_ENC = { 4: 'X.509v3 证书（签名）' };
var IPSE_TS_TYPES = { 7: 'IPv4 地址段', 8: 'IPv6 地址段' };

// Notify 消息类型（RFC 7296 §3.10.1 + RFC 7383 MOBIKE）
var IPSE_NOTIFY = {
    1: 'UNSUPPORTED_CRITICAL_PAYLOAD', 4: 'COOKIE', 7: 'INVALID_SYNTAX', 9: 'INVALID_MESSAGE_ID',
    11: 'INVALID_SPI', 14: 'NO_PROPOSAL_CHOSEN', 16: 'INVALID_KE_PAYLOAD', 17: 'AUTHENTICATION_FAILED',
    24: 'TS_UNACCEPTABLE', 25: 'CHILD_SA_NOT_FOUND', 16384: 'INITIAL_CONTACT', 16385: 'SET_WINSIZE',
    16386: 'NAT_DETECTION_SOURCE_IP', 16387: 'NAT_DETECTION_DESTINATION_IP', 16388: 'COOKIE(2)',
    16389: 'USE_TRANSPORT_MODE', 16390: 'HTTP_CERT_LOOKUP_SUPPORTED', 16391: 'REKEY_SA',
    16392: 'ESP_TFC_PADDING_NOT_SUPPORTED', 16393: 'NON_FIRST_FRAGMENTS_ALSO',
    16401: 'UPDATE_SA_ADDRESSES', 16402: 'COOKIE2', 16403: 'NO_NATS_ALLOWED'
};

// ---------- ESP（RFC 4303 §2） ----------
// SPI(4)+Seq(4)+IV(变长，AES-CBC 常见 16B / GCM 8B / CTR 4B 盐+8B)+密文+填充+PadLen+NextHeader+ICV
function ipseParseEsp(u8, ivLen) {
    if (!(ivLen > 0)) ivLen = 16; // 默认按 CBC/GCM 常见 16 字节提示
    if (u8.length < 8) return { error: 'ESP 头截断：SPI(4)+Seq(4) 需 8 字节，实际 ' + u8.length + ' 字节' };
    var ivHave = Math.min(ivLen, u8.length - 8);
    var res = {
        spi: ipseU32be(u8, 0), seq: ipseU32be(u8, 4),
        ivDeclared: ivLen, ivHave: ivHave,
        iv: ipseBytesToHex(u8.subarray(8, 8 + ivHave)),
        rest: u8.length - 8 - ivHave,
        total: u8.length
    };
    if (ivHave < ivLen) res.note = 'IV 声明 ' + ivLen + ' 字节但载荷仅剩 ' + ivHave + ' 字节（截断）';
    else res.note = '无密钥不解密：剩余 ' + res.rest + ' 字节 = 密文 + 填充(Padding) + PadLen(1) + NextHeader(1) + ICV（长度随算法）';
    return res;
}

// ---------- AH（RFC 4302 §2） ----------
function ipseParseAh(u8) {
    if (u8.length < 12) return { error: 'AH 头截断：固定头 12 字节（NextHeader/PayloadLen/Reserved/SPI/Seq），实际 ' + u8.length + ' 字节' };
    var payloadLen = u8[1];
    var total = (payloadLen + 2) * 4; // RFC 4302：总长以 32 位字计，含固定头
    var icvLen = total - 12;
    var res = {
        next: u8[0], nextName: IPSE_IPPROTO_NAMES[u8[0]] || ('协议号 ' + u8[0]),
        payloadLen: payloadLen, total: total, icvLen: icvLen,
        spi: ipseU32be(u8, 4), seq: ipseU32be(u8, 8),
        icv: ipseBytesToHex(u8.subarray(12, Math.min(total, u8.length)))
    };
    if (payloadLen < 1) res.error = 'PayloadLen=' + payloadLen + ' 非法（AH 最小 12 字节固定头对应 PayloadLen=1）';
    else if (total > u8.length) res.note = 'AH 声明总长 ' + total + ' 字节超出实际 ' + u8.length + ' 字节（截断 / ICV 不完整）';
    return res;
}

// ---------- IKEv2 载荷体要点（RFC 7296 §3.3..§3.16） ----------
// SA 载荷：Proposal{last(1)/num(1)/spiSize(1)/numTransforms(1)/SPI} × n
//   Transform{last(1)/type(1)/reserved(2)/id(2)} + 属性（AF=1 TV：4 字节；AF=0 TLV：4+len）
function ipseIke2Sa(body) {
    var off = 0, lines = [], guard = 0;
    while (off + 4 <= body.length && guard++ < 16) {
        var last = body[off], num = body[off + 1], spiSize = body[off + 2], tCount = body[off + 3];
        var head = '提议 #' + num;
        off += 4;
        if (spiSize) {
            head += ' SPI(' + spiSize + ')=' + ipseBytesToHex(body.subarray(off, off + spiSize));
            off += spiSize;
        }
        var tlines = [];
        for (var t = 0; t < tCount; t++) {
            if (off + 6 > body.length) { tlines.push('（transform 越界 @' + off + '）'); off = body.length; break; }
            var tType = body[off + 1], tId = ipseU16be(body, off + 4);
            off += 6;
            var attrs = [];
            // 属性扫描：非最后一组 transform 前需预判下一个 transform 头 / 提议头，避免把结构字节误读为属性
            var isFinalTransform = (t === tCount - 1) && (last !== 3 || off >= body.length);
            while (off + 2 <= body.length && (isFinalTransform || !ipseLooksLikeTransform(body, off))) {
                if (!isFinalTransform && ipseLooksLikeProposal(body, off, num)) break;
                var w = ipseU16be(body, off);
                var at = w & 0x7FFF;
                if (w & 0x8000) { // TV：属性值在随后 2 字节
                    if (off + 4 > body.length) break;
                    attrs.push({ type: at, value: ipseU16be(body, off + 2) });
                    off += 4;
                } else {          // TLV：长度 2 字节 + 值
                    if (off + 4 > body.length) break;
                    var l = ipseU16be(body, off + 2);
                    if (off + 4 + l > body.length) { off = body.length; break; }
                    attrs.push({ type: at, value: l, tlv: true });
                    off += 4 + l;
                }
            }
            var typeTag = tType === 1 ? 'ENCR' : tType === 2 ? 'PRF' : tType === 3 ? 'INTEG' : tType === 4 ? 'DH' : ('类型' + tType);
            var idMap = tType === 1 ? IPSE_ENCR : tType === 2 ? IPSE_PRF : tType === 3 ? IPSE_INTEG : tType === 4 ? IPSE_DH_GROUPS : null;
            var idName = (idMap ? (idMap[tId] || ('ID' + tId)) : String(tId)) + '(' + tId + ')';
            var attrText = '';
            for (var a = 0; a < attrs.length; a++) {
                if (attrs[a].type === 14) attrText += ' [Key Length=' + attrs[a].value + ']';
                else attrText += ' [Attr ' + attrs[a].type + (attrs[a].tlv ? ' TLV ' + attrs[a].value + 'B' : '=' + attrs[a].value) + ']';
            }
            tlines.push(typeTag + '=' + idName + attrText);
        }
        lines.push(head + '：' + tlines.join(', '));
        if (last === 0) break; // 0=最后一个提议（RFC 7296 §3.3.1）
    }
    return lines.join(' ｜ ');
}

// 预判：偏移处是否形似下一个 transform 头（last∈{0,3}、type 1..4、保留为 0）
function ipseLooksLikeTransform(b, off) {
    if (off + 6 > b.length) return false;
    return (b[off] === 0 || b[off] === 3) && b[off + 1] >= 1 && b[off + 1] <= 4 &&
        b[off + 2] === 0 && b[off + 3] === 0;
}

// 预判：偏移处是否形似下一个 proposal 头（last=2、提议号递增、spiSize≤8）
function ipseLooksLikeProposal(b, off, curNum) {
    if (off + 4 > b.length) return false;
    return b[off] === 2 && b[off + 1] === curNum + 1 && b[off + 2] <= 8;
}

function ipseIke2Ke(body) {
    if (body.length < 4) return '（KE 载荷过短）';
    var g = ipseU16be(body, 0);
    return 'DH 组 ' + g + '（' + (IPSE_DH_GROUPS[g] || '未知组') + '），公钥数据 ' + (body.length - 4) + ' 字节：' +
        ipseBytesToHex(body.subarray(4, Math.min(20, body.length)));
}

function ipseIke2Id(body) {
    if (body.length < 4) return '（ID 载荷过短）';
    var t = body[0], d = body.subarray(4);
    var base = 'ID 类型 ' + t + '（' + (IPSE_ID_TYPES[t] || '未知') + '）';
    if (t === 1 && d.length === 4) return base + '：' + ipseIpStr(d);
    if (t === 5 && d.length === 16) return base + '：' + ipseIpStr(d);
    if (t === 2 || t === 3) return base + '：“' + ipseAscii(d, 64) + '”';
    return base + '，数据 ' + d.length + ' 字节';
}

function ipseIke2Notify(body) {
    if (body.length < 4) return '（Notify 载荷过短）';
    var proto = body[0], spiSize = body[1], ntype = ipseU16be(body, 2);
    var s = '协议 ' + (proto === 1 ? 'IKE' : proto === 2 ? 'AH' : proto === 3 ? 'ESP' : proto) +
        '，通知类型 ' + ntype + '（' + (IPSE_NOTIFY[ntype] || '未收录') + '）';
    if (spiSize) s += '，SPI=' + ipseBytesToHex(body.subarray(4, 4 + spiSize));
    var d = body.subarray(4 + spiSize);
    if (d.length) {
        var hint = ntype === 16386 || ntype === 16387 ? '（NAT 探测哈希）'
            : ntype === 16 ? '（提示合法 DH 组号，需换组重新 IKE_SA_INIT）'
            : ntype === 4 ? '（Cookie 反 DoS 挑战）' : '';
        s += '，数据 ' + d.length + ' 字节' + hint;
    }
    return s;
}

function ipseIke2Delete(body) {
    if (body.length < 4) return '（Delete 载荷过短）';
    var proto = body[0], spiSize = body[1], cnt = ipseU16be(body, 2);
    return '协议 ' + (proto === 1 ? 'IKE' : proto === 2 ? 'AH' : proto === 3 ? 'ESP' : proto) +
        '，删除 SPI 数 ' + cnt + '（每条 ' + spiSize + ' 字节）';
}

function ipseIke2Ts(body) {
    if (body.length < 4) return '（TS 载荷过短）';
    var cnt = body[0], off = 4, lines = [];
    for (var i = 0; i < cnt && off + 12 <= body.length; i++) {
        var t = body[off], proto = body[off + 1], port = ipseU16be(body, off + 2);
        var label = IPSE_TS_TYPES[t] || ('类型 ' + t);
        lines.push('[' + label + ' ' + ipseIpStr(body.subarray(off + 4, off + 8)) + ' ~ ' + ipseIpStr(body.subarray(off + 8, off + 12)) +
            '，协议 ' + proto + '，端口 ' + port + ']');
        off += 12;
    }
    return cnt + ' 个选择器：' + lines.join(' ');
}

function ipseIke2Body(type, body) {
    try {
        switch (type) {
            case 33: return ipseIke2Sa(body);
            case 34: return ipseIke2Ke(body);
            case 35: return ipseIke2Id(body);
            case 36: return body.length ? '证书编码 ' + body[0] + '（' + (IPSE_CERT_ENC[body[0]] || '未知') + '），数据 ' + (body.length - 1) + ' 字节' : '（空）';
            case 37: return body.length ? '证书编码 ' + body[0] + '（' + (IPSE_CERT_ENC[body[0]] || '未知') + '），受信 CA DN ' + (body.length - 1) + ' 字节' : '（空）';
            case 38: {
                if (body.length < 4) return '（AUTH 载荷过短）';
                var m = body[0];
                return '认证方法 ' + m + '（' + (IPSE_AUTH_METHOD[m] || '未知') + '），认证数据 ' + (body.length - 4) + ' 字节';
            }
            case 39: return '随机数 ' + body.length + ' 字节：' + ipseBytesToHex(body, 16);
            case 40: return ipseIke2Notify(body);
            case 41: return ipseIke2Delete(body);
            case 42: return '厂商串：' + ipseAscii(body, 48);
            case 43: case 44: return ipseIke2Ts(body);
            case 45: return '加密载荷（SK）：NEWKEYS 后内容已加密，需会话密钥才能解析';
            default: return body.length + ' 字节';
        }
    } catch (e) {
        return '（字段解析失败：' + e.message + '）';
    }
}

// ---------- IKEv2 报文（RFC 7296 §3.1 头 28 字节 + §3.2 载荷链） ----------
function ipseParseIke2(u8) {
    if (u8.length < 28) return { error: 'IKE 头截断：固定头 28 字节，实际 ' + u8.length + ' 字节' };
    var fl = u8[19];
    var res = {
        iSpi: ipseBytesToHex(u8.subarray(0, 8)),
        rSpi: ipseBytesToHex(u8.subarray(8, 16)),
        version: u8[17], versionText: (u8[17] >> 4) + '.' + (u8[17] & 15),
        exch: u8[18],
        exchName: IPSE_IKE2_EXCH[u8[18]] || ('类型 ' + u8[18] + '（未收录）'),
        flags: fl,
        flagsText: (((fl & 0x08) ? 'I(发起方) ' : '') + ((fl & 0x04) ? 'V(版本指示) ' : '') + ((fl & 0x02) ? 'R(响应) ' : '')).trim() || '—',
        msgId: ipseU32be(u8, 20),
        length: ipseU32be(u8, 24),
        payloads: []
    };
    if (res.length !== u8.length) res.note = '头声明长度 ' + res.length + ' 与实际 ' + u8.length + ' 字节不一致';
    var off = 28, cur = u8[16], guard = 0;
    while (cur !== 0 && off < u8.length) {
        if (++guard > 128) { res.chainError = '载荷链超过 128 个，疑似结构损坏已中断'; break; }
        if (off + 4 > u8.length) { res.chainError = '载荷链越界：偏移 ' + off + ' 处通用载荷头（4 字节）不完整'; break; }
        var ncur = u8[off], flg = u8[off + 1], plen = ipseU16be(u8, off + 2);
        if (plen < 4 || off + plen > u8.length) {
            res.chainError = '载荷长度非法：类型 ' + cur + ' 声明 ' + plen + ' 字节 @ 偏移 ' + off + '（报文仅剩 ' + (u8.length - off) + ' 字节）';
            break;
        }
        var body = u8.subarray(off + 4, off + plen);
        res.payloads.push({
            type: cur,
            name: IPSE_IKE2_PAYLOADS[cur] || ('类型 ' + cur + '（未收录）'),
            critical: !!(flg & 0x80),
            len: plen,
            detail: ipseIke2Body(cur, body)
        });
        off += plen;
        cur = ncur;
    }
    if (cur !== 0 && !res.chainError) res.chainError = '载荷链在报文尾终止，但下一载荷类型 ' + cur + ' 非 0（链不完整）';
    return res;
}

// ---------- IKEv1 / ISAKMP（RFC 2408 §3.1 头 28 字节，载荷头 next(1)/reserved(1)/len(2)） ----------
function ipseIke1Body(type, body) {
    try {
        switch (type) {
            case 1: return body.length >= 4 ? 'DOI ' + ipseU32be(body, 0) + (ipseU32be(body, 0) === 1 ? '（IPSEC）' : '') : '（过短）';
            case 4: {
                if (body.length < 4) return '（KE 载荷过短）';
                var g = ipseU16be(body, 0);
                return 'DH 组 ' + g + '（' + (IPSE_DH_GROUPS[g] || '未知组') + '），公钥数据 ' + (body.length - 4) + ' 字节';
            }
            case 5: {
                if (body.length < 8) return '（ID 载荷过短）';
                var t = body[0], d = body.subarray(8);
                return 'ID 类型 ' + t + '（' + (IPSE_ID_TYPES[t] || '未知') + '），数据 ' + d.length + ' 字节' +
                    (t === 1 && d.length === 4 ? '：' + ipseIpStr(d) : '');
            }
            case 8: case 9: case 10: return '数据 ' + body.length + ' 字节：' + ipseBytesToHex(body, 16);
            case 11: return body.length >= 8
                ? 'DOI ' + ipseU32be(body, 0) + '，协议 ' + body[4] + '，SPI(' + body[5] + 'B)，通知类型 ' + ipseU16be(body, 6)
                : '（过短）';
            case 12: return body.length >= 4 ? 'DOI ' + ipseU32be(body, 0) + '，协议 ' + body[4] + '，SPI(' + body[5] + 'B)，条目数 ' + ipseU16be(body, 6) : '（过短）';
            case 13: return '厂商串：' + ipseAscii(body, 48);
            case 14: return 'NAT 探测哈希 ' + body.length + ' 字节';
            default: return body.length + ' 字节';
        }
    } catch (e) {
        return '（字段解析失败：' + e.message + '）';
    }
}

function ipseParseIke1(u8) {
    if (u8.length < 28) return { error: 'ISAKMP 头截断：固定头 28 字节，实际 ' + u8.length + ' 字节' };
    var fl = u8[19];
    var res = {
        iCookie: ipseBytesToHex(u8.subarray(0, 8)),
        rCookie: ipseBytesToHex(u8.subarray(8, 16)),
        version: u8[17], versionText: (u8[17] >> 4) + '.' + (u8[17] & 15),
        exch: u8[18],
        exchName: IPSE_IKE1_EXCH[u8[18]] || ('类型 ' + u8[18] + '（未收录）'),
        flags: fl,
        flagsText: (((fl & 0x01) ? 'E(加密) ' : '') + ((fl & 0x02) ? 'A(认证) ' : '') + ((fl & 0x04) ? 'C(提交) ' : '')).trim() || '—',
        msgId: ipseU32be(u8, 20),
        length: ipseU32be(u8, 24),
        payloads: []
    };
    if (res.length !== u8.length) res.note = '头声明长度 ' + res.length + ' 与实际 ' + u8.length + ' 字节不一致';
    var off = 28, cur = u8[16], guard = 0;
    while (cur !== 0 && off < u8.length) {
        if (++guard > 128) { res.chainError = '载荷链超过 128 个，疑似结构损坏已中断'; break; }
        if (off + 4 > u8.length) { res.chainError = '载荷链越界：偏移 ' + off + ' 处载荷头（4 字节）不完整'; break; }
        var ncur = u8[off], plen = ipseU16be(u8, off + 2);
        if (plen < 4 || off + plen > u8.length) {
            res.chainError = '载荷长度非法：类型 ' + cur + ' 声明 ' + plen + ' 字节 @ 偏移 ' + off + '（报文仅剩 ' + (u8.length - off) + ' 字节）';
            break;
        }
        var body = u8.subarray(off + 4, off + plen);
        res.payloads.push({
            type: cur,
            name: IPSE_IKE1_PAYLOADS[cur] || ('类型 ' + cur + '（未收录）'),
            len: plen,
            detail: ipseIke1Body(cur, body)
        });
        off += plen;
        cur = ncur;
    }
    if (cur !== 0 && !res.chainError) res.chainError = '载荷链在报文尾终止，但下一载荷类型 ' + cur + ' 非 0（链不完整）';
    return res;
}

// ---------- 协议识别（无端口过滤，协议号与端口综合判定） ----------
// UDP 4500：前 4 字节全 0 为非 ESP 标记（RFC 3948 §2.1），剥掉后按 IKE 解析；否则为 ESP-in-UDP
function ipseClassify(pkt) {
    if (pkt.ipProto === 50) return { tag: 'ESP', data: pkt.payload };
    if (pkt.ipProto === 51) return { tag: 'AH', data: pkt.payload };
    if (pkt.ipProto === 17) {
        var p = pkt.payload;
        var is500 = pkt.srcPort === 500 || pkt.dstPort === 500;
        var is4500 = pkt.srcPort === 4500 || pkt.dstPort === 4500;
        if (is500 && p.length >= 18 && (p[17] >> 4) === 2) return { tag: 'IKEv2', data: p };
        if (is500 && p.length >= 18 && (p[17] >> 4) === 1) return { tag: 'IKEv1', data: p };
        if (is500) return { tag: 'IKE', data: p, note: 'UDP 500 端口但头版本字节异常（' + (p.length > 17 ? '0x' + p[17].toString(16) : '报文过短') + '）' };
        if (is4500 && p.length >= 4 && p[0] === 0 && p[1] === 0 && p[2] === 0 && p[3] === 0) {
            var inner = p.subarray(4);
            if (inner.length >= 18 && (inner[17] >> 4) === 2) return { tag: 'IKEv2(NAT-T)', data: inner, note: '已剥离 NAT-T 非 ESP 标记（4 字节 00）' };
            if (inner.length >= 18 && (inner[17] >> 4) === 1) return { tag: 'IKEv1(NAT-T)', data: inner, note: '已剥离 NAT-T 非 ESP 标记（4 字节 00）' };
            return { tag: 'IKE(NAT-T)', data: inner, note: '已剥离非 ESP 标记，但头版本字节异常' };
        }
        if (is4500) return { tag: 'ESP(NAT-T)', data: p, note: 'UDP 4500 且首 4 字节非 0：ESP-in-UDP（RFC 3948）' };
    }
    return null;
}

// ---------- pcap 模式分析 ----------
function ipseAnalyzePcap(buf) {
    var lib = (typeof pcaplib !== 'undefined') ? pcaplib : window.pcaplib;
    var parsed = lib.parse(buf);
    if (parsed.error) return { error: parsed.error };
    var res = { format: parsed.format, linkType: parsed.linkType, totalPackets: parsed.packets.length, items: [] };
    parsed.packets.forEach(function (pkt, idx) {
        var c = ipseClassify(pkt);
        if (!c) return;
        res.items.push({
            idx: idx, ts: pkt.ts,
            src: pkt.srcIP + (pkt.ipProto === 17 ? ':' + pkt.srcPort : ''),
            dst: pkt.dstIP + (pkt.ipProto === 17 ? ':' + pkt.dstPort : ''),
            tag: c.tag, note: c.note || '', data: c.data
        });
    });
    return res;
}

// ---------- 单包字段行表（rows: [[名称, 值], …]） ----------
function ipsePacketRows(item) {
    var rows = [], data = item.data;
    if (item.tag === 'ESP' || item.tag === 'ESP(NAT-T)') {
        var e = ipseParseEsp(data, 16);
        if (e.error) { rows.push(['❌ 解析失败', e.error]); return { title: 'ESP（解析失败）', rows: rows }; }
        rows.push(['SPI', '0x' + ipseHex32(e.spi)]);
        rows.push(['Sequence Number', e.seq]);
        rows.push(['IV（' + e.ivHave + 'B；AES-CBC 常见 16B，GCM 8B）', e.iv]);
        rows.push(['长度结构', '总长 ' + e.total + ' − 头 8 − IV ' + e.ivHave + ' = ' + e.rest + ' 字节（密文 + Padding + PadLen(1) + NextHeader(1) + ICV）']);
        if (e.note) rows.push(['说明', e.note]);
        return { title: 'ESP', rows: rows };
    }
    if (item.tag === 'AH') {
        var a = ipseParseAh(data);
        if (a.error) { rows.push(['❌ 解析失败', a.error]); return { title: 'AH（解析失败）', rows: rows }; }
        rows.push(['NextHeader', a.next + '（' + a.nextName + '）']);
        rows.push(['PayloadLen', a.payloadLen + '（AH 总长 ' + a.total + ' 字节 = (n+2)×4）']);
        rows.push(['Reserved', '0（必须为 0）']);
        rows.push(['SPI', '0x' + ipseHex32(a.spi)]);
        rows.push(['Sequence Number', a.seq]);
        rows.push(['ICV（' + a.icvLen + 'B）', a.icv]);
        if (a.note) rows.push(['说明', a.note]);
        return { title: 'AH', rows: rows };
    }
    var isV2 = item.tag.indexOf('IKEv2') === 0;
    var r = isV2 ? ipseParseIke2(data) : ipseParseIke1(data);
    if (r.error) { rows.push(['❌ 解析失败', r.error]); return { title: item.tag + '（解析失败）', rows: rows }; }
    if (isV2) {
        rows.push(['发起方 SPI', '0x' + r.iSpi]);
        rows.push(['响应方 SPI', r.rSpi === '0000000000000000' ? '0x0（未分配，IKE_SA_INIT 请求）' : '0x' + r.rSpi]);
    } else {
        rows.push(['发起方 Cookie（ICookie）', '0x' + r.iCookie]);
        rows.push(['响应方 Cookie（RCookie）', r.rCookie === '0000000000000000' ? '0x0（未分配）' : '0x' + r.rCookie]);
    }
    rows.push(['版本', 'v' + r.versionText + (r.version === 0x20 ? '（IKEv2）' : r.version === 0x10 ? '（IKEv1）' : '')]);
    rows.push(['Exchange Type', r.exch + '（' + r.exchName + '）']);
    rows.push(['Flags', '0x' + r.flags.toString(16) + '：' + r.flagsText]);
    rows.push(['Message ID', r.msgId]);
    rows.push(['Length', r.length + ' 字节']);
    r.payloads.forEach(function (p, i) {
        rows.push(['载荷[' + i + '] ' + p.name + '，' + p.len + 'B' + (isV2 && p.critical ? '（critical 置位）' : ''), p.detail]);
    });
    if (r.chainError) rows.push(['❌ 载荷链错误', r.chainError]);
    if (r.note) rows.push(['说明', r.note]);
    return { title: item.tag + ' · ' + r.exchName, rows: rows };
}

// 时间线要点串
function ipsePacketSummary(item) {
    var data = item.data;
    if (item.tag === 'ESP' || item.tag === 'ESP(NAT-T)') {
        var e = ipseParseEsp(data, 16);
        return e.error ? '❌ ' + e.error : 'SPI 0x' + ipseHex32(e.spi) + '，Seq ' + e.seq;
    }
    if (item.tag === 'AH') {
        var a = ipseParseAh(data);
        return a.error ? '❌ ' + a.error : '→ ' + a.nextName + '，SPI 0x' + ipseHex32(a.spi) + '，Seq ' + a.seq + '，ICV ' + a.icvLen + 'B';
    }
    var isV2 = item.tag.indexOf('IKEv2') === 0;
    var r = isV2 ? ipseParseIke2(data) : ipseParseIke1(data);
    if (r.error) return '❌ ' + r.error;
    return r.exchName + ' [' + r.payloads.map(function (p) { return p.name.split('（')[0]; }).join(',') + ']' +
        (r.chainError ? ' ⚠ ' + r.chainError : '');
}

// ---------- 演示报文构造（示例按钮 + node 对拍锚点的构造基线，字段值全部显式传入） ----------
function ipseWriteU32(buf, off, v) {
    buf[off] = (v >>> 24) & 255; buf[off + 1] = (v >>> 16) & 255;
    buf[off + 2] = (v >>> 8) & 255; buf[off + 3] = v & 255;
}

function ipseWriteU16(buf, off, v) {
    buf[off] = (v >> 8) & 255; buf[off + 1] = v & 255;
}

function ipseFillBytes(buf, off, len, fill) {
    for (var i = 0; i < len; i++) buf[off + i] = typeof fill === 'function' ? fill(i) : fill;
}

function ipseConcat(parts) {
    var total = 0, i;
    for (i = 0; i < parts.length; i++) total += parts[i].length;
    var out = new Uint8Array(total), o = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], o); o += parts[i].length; }
    return out;
}

// ESP 演示报文：SPI=0xD00D5EED、Seq=7、IV 16B（0xA5 填充）、密文 32B（0x3C 填充）、尾 4B（填充 2B + PadLen=2 + NextHeader=6/TCP）
function ipseBuildDemoEsp() {
    var buf = new Uint8Array(8 + 16 + 32 + 4);
    ipseWriteU32(buf, 0, 0xD00D5EED);
    ipseWriteU32(buf, 4, 7);
    ipseFillBytes(buf, 8, 16, 0xA5);
    ipseFillBytes(buf, 24, 32, 0x3C);
    buf[56] = 0; buf[57] = 0;
    buf[58] = 2;  // Pad Length
    buf[59] = 6;  // Next Header = TCP
    return buf;
}

// IKEv2 IKE_SA_INIT 演示报文：ISPI=0102…08、RSPI=0、v2.0、exch=34、flags=0x08(I)、msgid=0
// 载荷链 SA(33)→KE(34)→Nonce(39)→0；SA 单提议 2 变换（ENCR AES-CBC[KeyLen=256]、DH Curve25519）
function ipseBuildDemoIke2() {
    var saBody = ipseConcat([
        new Uint8Array([2, 1, 0, 2]),                              // 提议 #1：last=2(尾)、spiSize=0、2 个 transform
        new Uint8Array([3, 1, 0, 0]), new Uint8Array([0, 12]),      // ENCR=AES-CBC(12)，last=3 还有下一个
        new Uint8Array([0x80, 0x0E, 0x01, 0x00]),                   // TV 属性 Key Length=256
        new Uint8Array([0, 4, 0, 0]), new Uint8Array([0, 31])       // DH=Curve25519(31)，last=0
    ]);
    var keBody = new Uint8Array(4 + 32);
    ipseWriteU16(keBody, 0, 31); ipseWriteU16(keBody, 2, 0);        // DH 组 31 + 保留
    ipseFillBytes(keBody, 4, 32, function (i) { return 0xE0 + i; });
    var noBody = new Uint8Array(32);
    ipseFillBytes(noBody, 0, 32, function (i) { return 0x90 + i; });
    var pSA = ipseConcat([new Uint8Array([34, 0]), (function () { var b = new Uint8Array(2); ipseWriteU16(b, 0, saBody.length + 4); return b; })(), saBody]);
    var pKE = ipseConcat([new Uint8Array([39, 0]), (function () { var b = new Uint8Array(2); ipseWriteU16(b, 0, keBody.length + 4); return b; })(), keBody]);
    var pNO = ipseConcat([new Uint8Array([0, 0]), (function () { var b = new Uint8Array(2); ipseWriteU16(b, 0, noBody.length + 4); return b; })(), noBody]);
    var total = 28 + pSA.length + pKE.length + pNO.length;
    var head = new Uint8Array(28);
    ipseFillBytes(head, 0, 8, function (i) { return i + 1; });      // ISPI = 0102030405060708
    ipseFillBytes(head, 8, 8, 0);                                   // RSPI = 0
    head[16] = 33;      // next payload = SA
    head[17] = 0x20;    // version 2.0
    head[18] = 34;      // IKE_SA_INIT
    head[19] = 0x08;    // flags：I(发起方)
    ipseWriteU32(head, 20, 0);      // Message ID
    ipseWriteU32(head, 24, total);  // Length
    return ipseConcat([head, pSA, pKE, pNO]);
}

// ---------- DOM 渲染 ----------
function ipseEl(id) { return document.getElementById(id); }

function ipseFmtTime(ts) {
    if (!ts) return '--:--:--.---';
    var d = new Date(ts * 1000);
    function p2(n) { return (n < 10 ? '0' : '') + n; }
    var ms = d.getMilliseconds();
    return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()) + '.' + (ms < 100 ? '0' : '') + (ms < 10 ? '0' : '') + ms;
}

function ipseAppendLine(el, text, extra) {
    var d = document.createElement('div');
    d.style.cssText = 'font-family:Consolas,monospace;' + (extra || '');
    d.textContent = text;
    el.appendChild(d);
}

function ipseRenderPcap(res, outEl) {
    ipseAppendLine(outEl, '文件格式：' + res.format + '（共 ' + res.totalPackets + ' 个报文，识别出 IPsec/IKE ' + res.items.length + ' 个）', 'font-weight:bold;');
    if (!res.items.length) {
        ipseAppendLine(outEl, '未识别到 ESP/AH/IKE 报文（IP proto 50/51 或 UDP 500/4500）。', 'color:#868e96;');
        return;
    }
    ipseAppendLine(outEl, '');
    ipseAppendLine(outEl, '—— 报文时间线（时间 / 五元组 / 协议 / 要点）——', 'font-weight:bold;');
    res.items.forEach(function (item, i) {
        ipseAppendLine(outEl, '   #' + String(i + 1).padStart(2, '0') + '  ' + ipseFmtTime(item.ts) + '  ' + item.src + ' ⇒ ' + item.dst +
            '  [' + item.tag + ']  ' + ipsePacketSummary(item), item.tag.indexOf('IKE') === 0 ? '' : 'color:#7048e8;');
        if (item.note) ipseAppendLine(outEl, '        ℹ ' + item.note, 'color:#868e96;');
    });
    ipseAppendLine(outEl, '');
    ipseAppendLine(outEl, '—— 逐字段明细 ——', 'font-weight:bold;');
    res.items.forEach(function (item, i) {
        var det = ipsePacketRows(item);
        ipseAppendLine(outEl, '【#' + (i + 1) + ' ' + det.title + '】', 'font-weight:bold;color:#1c7ed6;');
        det.rows.forEach(function (row) {
            ipseAppendLine(outEl, '   ' + row[0] + '：' + row[1]);
        });
        ipseAppendLine(outEl, '');
    });
}

// ---------- DOM 入口 ----------
function ipseToggleSrc() {
    var hex = (document.querySelector('input[name="ipse-src-mode"]:checked') || {}).value === 'hex';
    ipseEl('ipse-src-pcap').style.display = hex ? 'none' : '';
    ipseEl('ipse-src-hex').style.display = hex ? '' : 'none';
}

function ipseRunHex(outEl) {
    var bytes = ipseHexToBytes(ipseEl('ipse-hex').value);
    var type = (document.querySelector('input[name="ipse-hex-type"]:checked') || {}).value || 'ikev2';
    if (ipseEl('ipse-hex-natt').checked) {
        if (bytes.length < 4) throw new Error('NAT-T 剥离需要至少 4 字节');
        for (var i = 0; i < 4; i++) {
            if (bytes[i] !== 0) throw new Error('NAT-T 非 ESP 标记应为 4 字节 00，实际首 4 字节 ' + ipseBytesToHex(bytes.subarray(0, 4)));
        }
        bytes = bytes.subarray(4);
    }
    var item;
    if (type === 'esp') item = { tag: 'ESP', data: bytes };
    else if (type === 'ah') item = { tag: 'AH', data: bytes };
    else if (type === 'ikev2') item = { tag: 'IKEv2', data: bytes };
    else item = { tag: 'IKEv1', data: bytes };
    ipseAppendLine(outEl, '调试输入：按 ' + item.tag + ' 解析（' + bytes.length + ' 字节）。', 'font-weight:bold;color:#1c7ed6;');
    var det = ipsePacketRows(item);
    ipseAppendLine(outEl, '【' + det.title + '】', 'font-weight:bold;color:#1c7ed6;');
    det.rows.forEach(function (row) {
        ipseAppendLine(outEl, '   ' + row[0] + '：' + row[1]);
    });
    ipseAppendLine(outEl, '');
    ipseAppendLine(outEl, '时间线要点：' + ipsePacketSummary(item), 'color:#7048e8;');
}

function ipseRun() {
    var outEl = ipseEl('ipse-out');
    outEl.innerHTML = '';
    var mode = (document.querySelector('input[name="ipse-src-mode"]:checked') || {}).value || 'pcap';
    if (mode === 'hex') {
        try {
            ipseRunHex(outEl);
            showNotification('IPsec Hex 解析完成');
        } catch (e) {
            outEl.textContent = '❌ ' + e.message;
        }
        return;
    }
    var f = ipseEl('ipse-file').files[0];
    if (!f) { outEl.textContent = '❌ 请选择 pcap / pcapng 文件，或切换到 Hex 单包调试模式'; return; }
    f.arrayBuffer().then(function (buf) {
        var res = ipseAnalyzePcap(buf);
        if (res.error) { outEl.textContent = '❌ ' + res.error; return; }
        ipseRenderPcap(res, outEl);
        showNotification('IPsec 解析完成：识别 ' + res.items.length + ' 个报文');
    }).catch(function (e) { outEl.textContent = '❌ 文件读取失败：' + (e.message || e); });
}

function ipseFillExample(kind) {
    document.querySelector('input[name="ipse-src-mode"][value="hex"]').checked = true;
    if (kind === 'ikev2') {
        document.querySelector('input[name="ipse-hex-type"][value="ikev2"]').checked = true;
        ipseEl('ipse-hex-natt').checked = false;
        ipseEl('ipse-hex').value = ipseBytesToHex(ipseBuildDemoIke2());
    } else {
        document.querySelector('input[name="ipse-hex-type"][value="esp"]').checked = true;
        ipseEl('ipse-hex-natt').checked = false;
        ipseEl('ipse-hex').value = ipseBytesToHex(ipseBuildDemoEsp());
    }
    ipseToggleSrc();
    ipseRun();
}

function ipseClear() {
    ipseEl('ipse-file').value = '';
    ipseEl('ipse-hex').value = '';
    ipseEl('ipse-hex-natt').checked = false;
    var outEl = ipseEl('ipse-out');
    outEl.innerHTML = '';
    outEl.textContent = '上传抓包文件或粘贴 Hex 后点击「开始解析」';
}

// ---------- node 对拍导出 ----------
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        ipseHexToBytes: ipseHexToBytes,
        ipseBytesToHex: ipseBytesToHex,
        ipseU16be: ipseU16be,
        ipseU32be: ipseU32be,
        ipseParseEsp: ipseParseEsp,
        ipseParseAh: ipseParseAh,
        ipseParseIke2: ipseParseIke2,
        ipseParseIke1: ipseParseIke1,
        ipseClassify: ipseClassify,
        ipseAnalyzePcap: ipseAnalyzePcap,
        ipsePacketRows: ipsePacketRows,
        ipsePacketSummary: ipsePacketSummary,
        ipseBuildDemoEsp: ipseBuildDemoEsp,
        ipseBuildDemoIke2: ipseBuildDemoIke2
    };
}

// 页面：协议解析组 · IPsec / IKE 报文解析（page-ipseparse / js/ipseparse.js）
// ESP RFC 4303；AH RFC 4302；IKEv2 RFC 7296；IKEv1/ISAKMP RFC 2408/2409；NAT-T RFC 3948。
