'use strict';

// ---------------- 协议解析 · TLS / TLCP 抓包解析页（page-tlsparse） ----------------
// 分层：pcap/pcapng 文件 → pcaplib.js（IP/TCP 分层 + 五元组会话聚合 + TCP 段按序重组）
//       → 本页 TLS record 分帧（RFC 5246 record 头 5B：type(1)/version(2)/length(2)）
//       → Handshake 消息分帧（msgType(1)/len(3)）→ ClientHello/ServerHello/Certificate 等
//       → Certificate 证书链复用 cert.js 的 certParse（需先加载 asn1.js/cert.js）。
// TLCP 口径：GM/T 0024 的 record version 实际为 0x0101；若包中为 0x0303 且套件落在
//       0xE0xx（TLCP 套件区）则按 TLCP 标注。套件名内置 GM/T 0024 / RFC 8998 / 常见 RFC 表。
// 变量前缀 tlsp- / 函数前缀 tlsp：全站唯一（动手前已 grep 确认无冲突）。

// =========================== 常量译名表 ===========================

// record 类型（RFC 5246 §6.2.1）
var TLSP_RECORD_TYPE = {
    20: 'ChangeCipherSpec（切换密码规范）',
    21: 'Alert（告警）',
    22: 'Handshake（握手）',
    23: 'ApplicationData（应用数据）'
};

// record / hello 版本
var TLSP_VERSIONS = {
    0x0101: 'TLCP (GM/T 0024)',
    0x0300: 'SSL 3.0',
    0x0301: 'TLS 1.0',
    0x0302: 'TLS 1.1',
    0x0303: 'TLS 1.2',
    0x0304: 'TLS 1.3'
};

// Handshake 消息类型
var TLSP_HANDSHAKE_TYPE = {
    0: 'HelloRequest', 1: 'ClientHello', 2: 'ServerHello',
    4: 'NewSessionTicket', 8: 'EncryptedExtensions',
    11: 'Certificate', 12: 'ServerKeyExchange', 13: 'CertificateRequest',
    14: 'ServerHelloDone', 15: 'CertificateVerify', 16: 'ClientKeyExchange',
    20: 'Finished', 24: 'KeyUpdate'
};

// 密码套件名：key 为 4 位大写 Hex；[名称, 协议族]
// 族：tlcp-ecc / tlcp-ecdhe / tlcp-ib / tlcp-rsa / tls13 / ecdhe-ecdsa / ecdhe-rsa / rsa / dhe / psk
var TLSP_CIPHER_SUITES = {
    // GM/T 0024 TLCP 套件
    'E011': ['ECDHE-SM4-CBC-SM3', 'tlcp-ecdhe'],
    'E013': ['ECC-SM4-CBC-SM3', 'tlcp-ecc'],
    'E015': ['IBSDH-SM4-CBC-SM3', 'tlcp-ib'],
    'E017': ['IBC-SM4-CBC-SM3', 'tlcp-ib'],
    'E019': ['RSA-SM4-CBC-SM3', 'tlcp-rsa'],
    'E051': ['ECDHE-SM4-GCM-SM3', 'tlcp-ecdhe'],
    'E053': ['ECC-SM4-GCM-SM3', 'tlcp-ecc'],
    'E055': ['IBSDH-SM4-GCM-SM3', 'tlcp-ib'],
    'E057': ['IBC-SM4-GCM-SM3', 'tlcp-ib'],
    'E059': ['RSA-SM4-GCM-SM3', 'tlcp-rsa'],
    // RFC 8998（TLS 1.3 国密套件）
    '00C6': ['TLS_SM4_GCM_SM3 (RFC 8998)', 'tls13'],
    '00C7': ['TLS_SM4_CCM_SM3 (RFC 8998)', 'tls13'],
    // TLS 1.3
    '1301': ['TLS_AES_128_GCM_SHA256', 'tls13'],
    '1302': ['TLS_AES_256_GCM_SHA384', 'tls13'],
    '1303': ['TLS_CHACHA20_POLY1305_SHA256', 'tls13'],
    '1304': ['TLS_AES_128_CCM_SHA256', 'tls13'],
    '1305': ['TLS_AES_128_CCM_8_SHA256', 'tls13'],
    // ECDHE/ECDSA（TLS 1.2 及以下）
    'C009': ['ECDHE-ECDSA-AES128-CBC-SHA', 'ecdhe-ecdsa'],
    'C00A': ['ECDHE-ECDSA-AES256-CBC-SHA', 'ecdhe-ecdsa'],
    'C013': ['ECDHE-RSA-AES128-CBC-SHA', 'ecdhe-rsa'],
    'C014': ['ECDHE-RSA-AES256-CBC-SHA', 'ecdhe-rsa'],
    'C023': ['ECDHE-RSA-AES128-CBC-SHA256', 'ecdhe-rsa'],
    'C024': ['ECDHE-RSA-AES256-CBC-SHA384', 'ecdhe-rsa'],
    'C027': ['ECDHE-RSA-AES128-GCM-SHA256', 'ecdhe-rsa'],
    'C028': ['ECDHE-RSA-AES256-GCM-SHA384', 'ecdhe-rsa'],
    'C02B': ['ECDHE-ECDSA-AES128-GCM-SHA256', 'ecdhe-ecdsa'],
    'C02C': ['ECDHE-ECDSA-AES256-GCM-SHA384', 'ecdhe-ecdsa'],
    'C02F': ['ECDHE-RSA-AES128-GCM-SHA256', 'ecdhe-rsa'],
    'C030': ['ECDHE-RSA-AES256-GCM-SHA384', 'ecdhe-rsa'],
    // 静态 RSA / DHE
    '002F': ['RSA-AES128-CBC-SHA', 'rsa'],
    '0035': ['RSA-AES256-CBC-SHA', 'rsa'],
    '003C': ['RSA-AES128-CBC-SHA256', 'rsa'],
    '003D': ['RSA-AES256-CBC-SHA256', 'rsa'],
    '009C': ['RSA-AES128-GCM-SHA256', 'rsa'],
    '009D': ['RSA-AES256-GCM-SHA384', 'rsa'],
    '000A': ['RSA-3DES-EDE-CBC-SHA', 'rsa'],
    '0004': ['RSA-RC4-128-MD5', 'rsa'],
    '0005': ['RSA-RC4-128-SHA', 'rsa'],
    '0033': ['DHE-RSA-AES128-CBC-SHA', 'dhe'],
    '0039': ['DHE-RSA-AES256-CBC-SHA', 'rsa'],
    // PSK
    '008C': ['PSK-AES128-CBC-SHA', 'psk'],
    '008D': ['PSK-AES256-CBC-SHA', 'psk'],
    '00A8': ['PSK-AES128-GCM-SHA256', 'psk'],
    '00A9': ['PSK-AES256-GCM-SHA384', 'psk'],
    // 特殊登记值
    '00FF': ['TLS_EMPTY_RENEGOTIATION_INFO_SCSV', 'csv'],
    '5600': ['TLS_FALLBACK_SCSV', 'csv']
};

// 套件名（未登记时给 Hex 兜底 + 按首字节粗判族）
function tlspSuiteName(code) {
    var k = (('000' + code.toString(16).toUpperCase()).slice(-4));
    var e = TLSP_CIPHER_SUITES[k];
    return e ? e[0] : '未知套件 0x' + k;
}

function tlspSuiteFamily(code) {
    var k = (('000' + code.toString(16).toUpperCase()).slice(-4));
    var e = TLSP_CIPHER_SUITES[k];
    if (e) return e[1];
    var hi = code >> 8;
    if (hi === 0xC0 || hi === 0xC1) return 'ecdhe-rsa'; // C0/C1 区按 ECDHE 族粗判
    if (hi === 0xE0) return 'tlcp-ecc';
    return 'unknown';
}

// 族 → 密钥交换家族（决定 SKE/CKE 的解析形状）
function tlspFamilyKeyEx(family) {
    if (family === 'tlcp-ecdhe' || family === 'ecdhe-rsa' || family === 'ecdhe-ecdsa') return 'ecc';
    if (family === 'tlcp-ecc' || family === 'tlcp-ib') return 'ecc'; // ECC 套件 CKE 也是 1B 长度 + 公钥点
    if (family === 'tlcp-rsa' || family === 'rsa') return 'rsa';
    if (family === 'dhe') return 'dhe';
    if (family === 'psk') return 'psk';
    return 'unknown';
}

// 命名曲线（RFC 8422 / RFC 8998 / ffdhe）
var TLSP_NAMED_GROUPS = {
    0x0016: 'secp256r1(旧写法)', 0x0017: 'secp256r1(P-256)', 0x0018: 'secp384r1(P-384)',
    0x0019: 'secp521r1(P-521)', 0x001A: 'secp256k1', 0x001B: 'brainpoolP256r1',
    0x001C: 'brainpoolP384r1', 0x001D: 'x25519', 0x001E: 'x448',
    0x0029: 'curveSM2 (RFC 8998)',
    0x0100: 'ffdhe2048', 0x0101: 'ffdhe3072', 0x0102: 'ffdhe4096',
    0x0103: 'ffdhe6144', 0x0104: 'ffdhe8192'
};

// 签名算法（RFC 5246 §7.4.1.4.1 / RFC 8446 §4.2.3 / RFC 8998）
var TLSP_SIG_ALGS = {
    0x0201: 'rsa_pkcs1_sha1（旧）', 0x0203: 'ecdsa_sha1（旧）',
    0x0401: 'rsa_pkcs1_sha256', 0x0403: 'ecdsa_secp256r1_sha256',
    0x0501: 'rsa_pkcs1_sha384', 0x0503: 'ecdsa_secp384r1_sha384',
    0x0601: 'rsa_pkcs1_sha512', 0x0603: 'ecdsa_secp521r1_sha512',
    0x0707: 'sm2sig_sm3 (RFC 8998)',
    0x0804: 'rsa_pss_rsae_sha256', 0x0805: 'rsa_pss_rsae_sha384', 0x0806: 'rsa_pss_rsae_sha512',
    0x0807: 'ed25519', 0x0808: 'ed448',
    0x0809: 'rsa_pss_pss_sha256', 0x080A: 'rsa_pss_pss_sha384', 0x080B: 'rsa_pss_pss_sha512'
};

// Hello 扩展名（IANA TLS ExtensionType）
var TLSP_EXTENSIONS = {
    0: 'server_name', 1: 'max_fragment_length', 2: 'client_certificate_url',
    3: 'trusted_ca_keys', 4: 'truncated_hmac', 5: 'status_request',
    6: 'user_mapping', 7: 'client_authz', 8: 'server_authz', 9: 'cert_type',
    10: 'supported_groups', 11: 'ec_point_formats', 12: 'srp',
    13: 'signature_algorithms', 14: 'use_srtp', 15: 'heartbeat',
    16: 'application_layer_protocol_negotiation (ALPN)', 17: 'status_request_v2',
    18: 'signed_certificate_timestamp', 19: 'client_certificate_type',
    20: 'server_certificate_type', 21: 'padding', 22: 'encrypt_then_mac',
    23: 'extended_master_secret', 24: 'session_ticket',
    41: 'preshared_key', 42: 'early_data', 43: 'supported_versions',
    45: 'psk_key_exchange_modes', 47: 'certificate_authorities',
    48: 'oid_filters', 49: 'post_handshake_auth', 50: 'signature_algorithms_cert',
    51: 'key_share'
};

// Alert 级别与描述（RFC 5246 §7.2）
var TLSP_ALERT_LEVEL = { 1: 'warning（警告）', 2: 'fatal（致命）' };
var TLSP_ALERT_DESC = {
    0: 'close_notify（关闭通知）', 10: 'unexpected_message（意外消息）',
    20: 'bad_record_mac（记录 MAC 校验失败）', 21: 'decryption_failed（解密失败）',
    22: 'record_overflow（记录溢出）', 40: 'handshake_failure（握手失败）',
    42: 'bad_certificate（证书异常）', 43: 'unsupported_certificate（不支持的证书）',
    44: 'certificate_revoked（证书已吊销）', 45: 'certificate_expired（证书过期）',
    46: 'certificate_unknown（未知证书）', 47: 'illegal_parameter（非法参数）',
    48: 'unknown_ca（未知 CA）', 49: 'access_denied（拒绝访问）',
    50: 'decode_error（解码错误）', 51: 'decrypt_error（解密错误）',
    60: 'export_restriction（出口限制）', 70: 'protocol_version（协议版本）',
    71: 'insufficient_security（安全性不足）', 80: 'internal_error（内部错误）',
    86: 'inappropriate_fallback（不当降级）', 90: 'user_canceled（用户取消）',
    100: 'no_renegotiation（禁止重协商）', 109: 'missing_extension（缺少扩展）',
    112: 'unrecognized_name（未知名称/SNI 未命中）',
    113: 'bad_certificate_status_response', 115: 'unknown_psk_identity（未知 PSK 身份）',
    116: 'certificate_required（需要客户端证书）', 120: 'no_application_protocol（无匹配 ALPN）'
};

// =========================== 纯解析函数（可在 Node 中加载测试） ===========================

// Hex 字符串（容忍空格/冒号/0x/换行）→ Uint8Array；非法字符报错（不猜测输入格式）
function tlspHexToBytes(s) {
    var clean = String(s || '').replace(/0[xX]/g, '').replace(/[^0-9a-fA-F]/g, '');
    if (clean.length === 0) throw new Error('Hex 内容为空');
    if (clean.length % 2 !== 0) throw new Error('Hex 长度为奇数（' + clean.length + ' 位），请检查输入');
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
        out[i] = parseInt(clean.substr(i * 2, 2), 16);
        if (isNaN(out[i])) throw new Error('第 ' + (i + 1) + ' 字节 Hex 解析失败');
    }
    return out;
}

function tlspHex(b, maxLen) {
    var n = b.length;
    if (maxLen && n > maxLen) n = maxLen;
    var s = '';
    for (var i = 0; i < n; i++) s += (b[i] >> 4).toString(16) + (b[i] & 15).toString(16);
    if (maxLen && b.length > maxLen) s += '…（共 ' + b.length + ' 字节）';
    return s;
}

// 版本号 → 文本
function tlspVersionText(ver) {
    if (TLSP_VERSIONS[ver]) return TLSP_VERSIONS[ver];
    var hi = ver >> 8;
    if (ver !== 0 && (ver & 0x0F0F) === 0x0A0A) return 'GREASE';
    if (hi === 0x7F) return 'Draft TLS（草案版本）';
    return '未知版本';
}

// ---------- record 流分帧：type(1) version(2) length(2)，声明长度超出剩余 → 报错停止 ----------
function tlspParseRecords(bytes) {
    var out = { records: [], errors: [] };
    var off = 0;
    while (off + 5 <= bytes.length) {
        var type = bytes[off];
        var ver = (bytes[off + 1] << 8) | bytes[off + 2];
        var len = (bytes[off + 3] << 8) | bytes[off + 4];
        if (off + 5 + len > bytes.length) {
            out.errors.push('偏移 0x' + off.toString(16) + '：record 声明长度 ' + len +
                ' 字节，但剩余仅 ' + (bytes.length - off - 5) +
                ' 字节（流被截断或重组不完整），该 record 放弃、后续停止');
            break;
        }
        out.records.push({
            offset: off, type: type, ver: ver, len: len,
            content: bytes.slice(off + 5, off + 5 + len)
        });
        off += 5 + len;
    }
    if (out.records.length === 0 && out.errors.length === 0 && bytes.length > 0) {
        out.errors.push('数据不足一条 record 头（5 字节），现有 ' + bytes.length + ' 字节');
    }
    return out;
}

// ---------- Alert 内容译码 ----------
function tlspAlertText(content) {
    if (content.length < 2) return { text: 'Alert 内容不足 2 字节（level+description），异常', level: '—', desc: '—' };
    var level = content[0], desc = content[1];
    return {
        level: level + ' ' + (TLSP_ALERT_LEVEL[level] || '未知级别'),
        desc: desc + ' ' + (TLSP_ALERT_DESC[desc] || '未知告警'),
        text: (TLSP_ALERT_LEVEL[level] ? TLSP_ALERT_LEVEL[level] : '未知级别') +
              ' / ' + (TLSP_ALERT_DESC[desc] || '未知告警')
    };
}

// ---------- Hello 扩展区解析（ClientHello/ServerHello 共用） ----------
// 返回 { count, sni, groups, sigAlgs, versions, brief:[{code,name,brief}] }
function tlspParseExtensions(body, off, end) {
    var res = { count: 0, sni: '', groups: [], sigAlgs: [], versions: [], keyShares: [], brief: [] };
    if (off + 2 > end) return res;
    var total = (body[off] << 8) | body[off + 1];
    off += 2;
    var extEnd = off + total;
    if (extEnd > end) extEnd = end;
    while (off + 4 <= extEnd) {
        var code = (body[off] << 8) | body[off + 1];
        var len = (body[off + 2] << 8) | body[off + 3];
        var name = TLSP_EXTENSIONS[code] || ('扩展 0x' + ('000' + code.toString(16)).slice(-4));
        var val = body.slice(off + 4, Math.min(off + 4 + len, extEnd));
        var brief = '';
        if (code === 0 && val.length >= 5) { // server_name：list(2) type(1) len(2) host
            var listLen = (val[0] << 8) | val[1];
            if (val[2] === 0 && val.length >= 5) {
                var hl = (val[3] << 8) | val[4];
                var host = '';
                for (var i = 5; i < 5 + hl && i < val.length; i++) {
                    host += (val[i] >= 32 && val[i] < 127) ? String.fromCharCode(val[i]) : '.';
                }
                res.sni = host;
                brief = 'SNI: ' + host;
            } else {
                brief = 'listLen=' + listLen;
            }
        } else if (code === 10 && val.length >= 2) { // supported_groups
            var gl = (val[0] << 8) | val[1];
            var gs = [];
            for (var g = 2; g + 1 < 2 + gl && g + 1 < val.length; g += 2) {
                var gv = (val[g] << 8) | val[g + 1];
                gs.push('0x' + ('000' + gv.toString(16)).slice(-4) + ' ' +
                    (TLSP_NAMED_GROUPS[gv] || '未知曲线'));
            }
            res.groups = gs;
            brief = '[' + gs.join(', ') + ']';
        } else if (code === 13 && val.length >= 2) { // signature_algorithms
            var sl = (val[0] << 8) | val[1];
            var ss = [];
            for (var s = 2; s + 1 < 2 + sl && s + 1 < val.length; s += 2) {
                var sv = (val[s] << 8) | val[s + 1];
                ss.push('0x' + ('000' + sv.toString(16)).slice(-4) + ' ' +
                    (TLSP_SIG_ALGS[sv] || '未知签名算法'));
            }
            res.sigAlgs = ss;
            brief = '[' + ss.join(', ') + ']';
        } else if (code === 43 && val.length >= 1) { // supported_versions
            var vs = [];
            if (val.length >= 2) {
                var vl = val[0]; // client：1 字节列表长度；server：直接 2 字节单值
                if (vl > 0 && 1 + vl <= val.length && vl % 2 === 0) {
                    for (var v = 1; v + 1 < 1 + vl; v += 2) {
                        var vv = (val[v] << 8) | val[v + 1];
                        vs.push('0x' + ('000' + vv.toString(16)).slice(-4) + ' ' + tlspVersionText(vv));
                    }
                } else if (val.length >= 2) {
                    var vs2 = (val[0] << 8) | val[1];
                    vs.push('0x' + ('000' + vs2.toString(16)).slice(-4) + ' ' + tlspVersionText(vs2));
                }
            }
            res.versions = vs;
            brief = '[' + vs.join(', ') + ']';
        } else if (code === 51 && val.length >= 4) { // key_share
            var ks = [];
            var ko = 0;
            if (val.length >= 2 && ((val[0] << 8) | val[1]) === val.length - 2) ko = 2; // client 列表
            while (ko + 4 <= val.length) {
                var kg = (val[ko] << 8) | val[ko + 1];
                var kl = (val[ko + 2] << 8) | val[ko + 3];
                ks.push((TLSP_NAMED_GROUPS[kg] || '曲线0x' + ('000' + kg.toString(16)).slice(-4)) +
                    '(' + kl + 'B)');
                ko += 4 + kl;
            }
            res.keyShares = ks;
            brief = '[' + ks.join(', ') + ']';
        } else if (code === 16 && val.length >= 2) { // ALPN
            var as = [];
            var al = (val[0] << 8) | val[1];
            var ao = 2;
            while (ao + 1 < 2 + al && ao + 1 < val.length) {
                var il = val[ao];
                var nm = '';
                for (var x = ao + 1; x < ao + 1 + il && x < val.length; x++) {
                    nm += (val[x] >= 32 && val[x] < 127) ? String.fromCharCode(val[x]) : '.';
                }
                as.push(nm);
                ao += 1 + il;
            }
            brief = '协议: [' + as.join(', ') + ']';
        } else if (code === 23 && len === 0) {
            brief = '（支持扩展主密钥）';
        } else if (code === 22 && len === 0) {
            brief = '（支持 Encrypt-then-MAC）';
        } else {
            brief = len + ' 字节';
        }
        res.brief.push({ code: code, name: name, len: len, brief: brief });
        res.count++;
        off += 4 + len;
    }
    return res;
}

// ---------- ClientHello / ServerHello 内容解析 ----------
// 返回 { lines:[], ver, suites:[{code,family,name}], sessionLen, sni, extBrief, extCount }
function tlspParseHello(body, isServer) {
    var res = { lines: [], ver: 0, suites: [], sessionLen: 0, sni: '', extCount: 0, extBrief: [] };
    var push = function (s) { res.lines.push(s); };
    if (body.length < 34 + 2) {
        push('⚠ 内容不足（需 ≥36 字节），实际 ' + body.length + ' 字节，按原始 Hex 展示');
        push('  Raw: ' + tlspHex(body, 96));
        return res;
    }
    var o = 0;
    res.ver = (body[0] << 8) | body[1];
    push('  版本: 0x' + ('000' + res.ver.toString(16)).slice(-4) + '（' + tlspVersionText(res.ver) + '）');
    var random = body.slice(2, 34);
    push('  Random(32B): ' + tlspHex(random, 32) + (random.length > 16 ? '…' : ''));
    o = 34;
    var sl = body[o]; o += 1;
    res.sessionLen = sl;
    var sid = body.slice(o, o + sl); o += sl;
    push('  SessionID(' + sl + 'B): ' + (sl ? tlspHex(sid, 32) + (sl > 16 ? '…' : '') : '—（空）'));
    var suites = [];
    if (isServer) {
        if (o + 2 > body.length) { push('⚠ ServerHello 套件字段缺失'); return res; }
        var scode = (body[o] << 8) | body[o + 1]; o += 2;
        suites.push({ code: scode, family: tlspSuiteFamily(scode), name: tlspSuiteName(scode) });
        push('  选定套件: 0x' + ('000' + scode.toString(16)).slice(-4) + ' → ' + tlspSuiteName(scode) +
            '（族 ' + suites[0].family + '）');
    } else {
        if (o + 2 > body.length) { push('⚠ ClientHello 套件列表字段缺失'); return res; }
        var cl = (body[o] << 8) | body[o + 1]; o += 2;
        var cnt = 0;
        // o 此时指向第一个套件码；列表长度恒为偶数（RFC 要求），防御性按偶数推进
        for (var i = 0; i + 1 < cl && o + i + 1 < body.length; i += 2, cnt++) {
            var code = (body[o + i] << 8) | body[o + i + 1];
            suites.push({ code: code, family: tlspSuiteFamily(code), name: tlspSuiteName(code) });
        }
        o += (cl % 2 ? cl + 1 : cl);
        push('  套件列表（' + cnt + ' 项，' + cl + ' 字节）:');
        for (var j = 0; j < suites.length; j++) {
            var s1 = suites[j];
            push('    [' + j + '] 0x' + ('000' + s1.code.toString(16)).slice(-4) + ' → ' + s1.name +
                (s1.family.indexOf('tlcp') === 0 ? '〔TLCP 套件〕' : ''));
        }
    }
    if (o < body.length) { // 压缩方法
        var cm = body[o]; o += 1;
        var cms = body.slice(o, o + cm); o += cm;
        var cmNames = [];
        for (var c = 0; c < cms.length; c++) cmNames.push(cms[c] === 0 ? 'null' : ('方法' + cms[c]));
        push('  压缩方法(' + cm + '): [' + cmNames.join(', ') + ']');
    }
    if (o < body.length) { // 扩展
        var ext = tlspParseExtensions(body, o, body.length);
        res.extCount = ext.count;
        res.extBrief = ext.brief;
        if (ext.sni) res.sni = ext.sni;
        push('  扩展（' + ext.count + ' 个）:');
        for (var e = 0; e < ext.brief.length; e++) {
            var eb = ext.brief[e];
            push('    ' + eb.name + '（' + eb.len + 'B）: ' + eb.brief);
        }
    } else {
        push('  扩展: 无');
    }
    res.suites = suites;
    return res;
}

// ---------- Certificate 消息（证书链）解析，复用 cert.js 的 certParse ----------
// 返回 { lines:[], certs:[{der, ok, summary}] }
function tlspParseCertChain(body) {
    var res = { lines: [], certs: [] };
    var push = function (s) { res.lines.push(s); };
    if (body.length < 3) {
        push('⚠ Certificate 内容不足 3 字节（证书链总长字段），实际 ' + body.length + ' 字节');
        return res;
    }
    var total = (body[0] << 16) | (body[1] << 8) | body[2];
    push('  证书链总长: ' + total + ' 字节');
    var o = 3;
    var idx = 0;
    while (o + 3 <= body.length) {
        var cl = (body[o] << 16) | (body[o + 1] << 8) | body[o + 2];
        o += 3;
        if (cl === 0) break;
        if (o + cl > body.length) {
            push('  ⚠ 证书[' + (idx + 1) + '] 声明 ' + cl + ' 字节超出剩余 ' + (body.length - o) + '，截断');
            break;
        }
        var der = body.slice(o, o + cl);
        o += cl;
        idx++;
        push('  证书[' + idx + ']（' + cl + ' 字节 DER）:');
        var summary = null;
        try {
            summary = certParse(der); // 复用 js/cert.js（依赖 asn1.js 已加载）
            push('    版本: ' + summary.version + '   序列号: ' + summary.serialText);
            push('    签名算法: ' + summary.sigAlgText);
            push('    使用者: ' + summary.subjectDn);
            push('    颁发者: ' + summary.issuerDn);
            push('    有效期: ' + (summary.notBefore || '—') + ' 至 ' + (summary.notAfter || '—') +
                (summary.validity ? '（' + summary.validity.text + '）' : ''));
            if (summary.spki) {
                push('    公钥: ' + summary.spki.algoText +
                    (summary.spki.curveText && summary.spki.curveText !== '—' ? '（' + summary.spki.curveText + '）' : ''));
            }
        } catch (e) {
            push('    ⚠ cert.js 解析失败：' + (e.message || e));
            push('    DER 前 32 字节: ' + tlspHex(der, 32));
        }
        res.certs.push({ der: der, ok: !!summary, summary: summary });
        if (o >= body.length) break;
    }
    return res;
}

// ---------- ServerKeyExchange（按密钥交换族解析） ----------
function tlspParseSke(body, family) {
    var res = { lines: [] };
    var push = function (s) { res.lines.push(s); };
    var kind = tlspFamilyKeyEx(family);
    push('  密钥交换族: ' + family + '（' + kind + '）');
    if (kind === 'ecc') { // curve_type(1)=3 named_curve → curve(2) → pubkey_len(1) → 点
        if (body.length >= 4 && body[0] === 3) {
            var gv = (body[1] << 8) | body[2];
            var kl = body[3];
            push('  曲线类型: named_curve(3) → ' +
                (TLSP_NAMED_GROUPS[gv] || '曲线 0x' + ('000' + gv.toString(16)).slice(-4)));
            push('  服务端公钥点: ' + kl + ' 字节: ' + tlspHex(body.slice(4, 4 + Math.min(kl, 32)), 32) +
                (kl > 32 ? '…' : ''));
            if (kl === 65) push('  （65 字节为 0x04 开头的非压缩点，符合 ECC/SM2 规范）');
        } else if (body.length >= 1) {
            push('  曲线类型: ' + body[0] + '（非 named_curve），按原始 Hex 简析');
            push('  Raw: ' + tlspHex(body, 64));
        } else {
            push('  ⚠ 内容为空');
        }
    } else if (kind === 'rsa') {
        if (body.length >= 2) {
            var ml = (body[0] << 8) | body[1];
            push('  RSA 模数长度: ' + ml + ' 字节');
            if (body.length >= 4 + ml) {
                var el = (body[2 + ml] << 8) | body[3 + ml];
                push('  RSA 指数长度: ' + el + ' 字节');
            }
            push('  （RSA_EXPORT 旧式密钥交换，现代实现已弃用）');
        } else {
            push('  ⚠ 内容不足');
        }
    } else if (kind === 'psk') {
        if (body.length >= 2) {
            var pl = (body[0] << 8) | body[1];
            var hint = '';
            for (var i = 2; i < 2 + pl && i < body.length; i++) {
                hint += (body[i] >= 32 && body[i] < 127) ? String.fromCharCode(body[i]) : '.';
            }
            push('  PSK 身份提示(' + pl + 'B): ' + (hint || '—'));
        } else {
            push('  ⚠ 内容不足');
        }
    } else if (kind === 'dhe') {
        if (body.length >= 6) {
            push('  DHE 参数: p_len=' + ((body[0] << 8) | body[1]) +
                ', g_len=' + ((body[2] << 8) | body[3]) +
                ', Ys_len=' + ((body[4] << 8) | body[5]) + '（简析）');
        } else {
            push('  ⚠ 内容不足');
        }
    } else {
        push('  密钥交换族未知（' + family + '），原始 Hex 简析:');
        push('  Raw: ' + tlspHex(body, 64));
    }
    return res;
}

// ---------- ClientKeyExchange（按密钥交换族解析） ----------
function tlspParseCke(body, family) {
    var res = { lines: [] };
    var push = function (s) { res.lines.push(s); };
    var kind = tlspFamilyKeyEx(family);
    push('  密钥交换族: ' + family + '（' + kind + '）');
    if (kind === 'ecc') { // pubkey_len(1) + 公钥点
        if (body.length >= 1) {
            var kl = body[0];
            var pub = body.slice(1, 1 + kl);
            push('  客户端公钥点: ' + kl + ' 字节: ' + tlspHex(pub, 32) + (kl > 32 ? '…' : ''));
            if (kl === 65 && pub[0] === 0x04) push('  （非压缩点 0x04 开头，符合 ECC/SM2 规范）');
            if (kl === 32 && family.indexOf('tlcp') !== 0) push('  （32 字节通常为 x25519 公钥）');
        } else {
            push('  ⚠ 内容为空');
        }
    } else if (kind === 'rsa') {
        if (body.length >= 2) {
            var el = (body[0] << 8) | body[1];
            push('  加密 pre_master_secret: ' + el + ' 字节: ' + tlspHex(body.slice(2, 2 + Math.min(el, 16)), 16) +
                (el > 16 ? '…' : ''));
            push('  （用服务端公钥加密的 48 字节随机数，无服务端私钥不可还原）');
        } else {
            push('  ⚠ 内容不足');
        }
    } else if (kind === 'psk') {
        if (body.length >= 2) {
            var pl = (body[0] << 8) | body[1];
            push('  PSK 身份(' + pl + 'B)');
        } else {
            push('  ⚠ 内容不足');
        }
    } else {
        push('  长度前缀简析: ' + tlspHex(body, 64));
    }
    return res;
}

// ---------- Handshake record 内容 → 消息序列（msgType(1) len(3) 连续分帧） ----------
// 返回 { messages:[{type,name,len,body,lines}], errors }
function tlspParseHandshake(content) {
    var out = { messages: [], errors: [] };
    var off = 0;
    while (off + 4 <= content.length) {
        var mt = content[off];
        var ml = (content[off + 1] << 16) | (content[off + 2] << 8) | content[off + 3];
        if (off + 4 + ml > content.length) {
            out.errors.push('握手消息（type=' + mt + '）声明长度 ' + ml +
                ' 字节超出 record 剩余 ' + (content.length - off - 4) + '，跨 record 分段或流不完整');
            break;
        }
        out.messages.push({
            type: mt, len: ml,
            name: TLSP_HANDSHAKE_TYPE[mt] || ('未知消息 ' + mt),
            body: content.slice(off + 4, off + 4 + ml)
        });
        off += 4 + ml;
    }
    if (out.messages.length === 0 && content.length > 0 && out.errors.length === 0) {
        out.errors.push('Handshake record 内容不足 4 字节消息头，无法分帧');
    }
    return out;
}

// ---------- 单条握手消息 → 明细行 ----------
// suiteHint：ServerHello 已解析出的套件族（供 SKE/CKE 形状判断），可为 null
// 返回 { lines:[], certs:[], suiteSelected:{code,family,name}|null }
function tlspHandshakeLines(msg, suiteHint) {
    var lines = [];
    var certs = [];
    var selected = null;
    var push = function (s) { lines.push(s); };
    push('├─ ' + msg.name + '（消息长度 ' + msg.len + 'B）');
    var body = msg.body;
    if (msg.type === 1) {
        var h = tlspParseHello(body, false);
        h.lines.forEach(function (s) { push('│   ' + s); });
        if (h.sni) push('│   ⇒ SNI（访问域名）: ' + h.sni);
    } else if (msg.type === 2) {
        var h2 = tlspParseHello(body, true);
        h2.lines.forEach(function (s) { push('│   ' + s); });
        if (h2.suites.length) {
            selected = h2.suites[0];
            if (selected.family.indexOf('tlcp') === 0 && h2.ver !== 0x0101) {
                push('│   ⇒ 套件为 TLCP 区（0xE0xx）且版本 0x0303：按 TLCP 标注（GM/T 0024 over TLS record 版本写法）');
            }
            if (h2.ver === 0x0101) {
                push('│   ⇒ record/hello 版本 0x0101：TLCP（GM/T 0024）国密 TLS');
            }
        }
    } else if (msg.type === 11) {
        var cc = tlspParseCertChain(body);
        cc.lines.forEach(function (s) { push('│   ' + s); });
        certs = cc.certs;
    } else if (msg.type === 12) {
        var sk = tlspParseSke(body, suiteHint ? suiteHint.family : null);
        sk.lines.forEach(function (s) { push('│   ' + s); });
    } else if (msg.type === 16) {
        var ck = tlspParseCke(body, suiteHint ? suiteHint.family : null);
        ck.lines.forEach(function (s) { push('│   ' + s); });
    } else if (msg.type === 15) {
        if (body.length >= 4) {
            var sa = (body[0] << 8) | body[1];
            var sl2 = (body[2] << 8) | body[3];
            push('│   签名算法: ' + (TLSP_SIG_ALGS[sa] || '0x' + ('000' + sa.toString(16)).slice(-4)));
            push('│   签名值: ' + sl2 + ' 字节: ' + tlspHex(body.slice(4, 4 + Math.min(sl2, 16)), 16) + (sl2 > 16 ? '…' : ''));
        } else {
            push('│   Raw: ' + tlspHex(body, 64));
        }
    } else if (msg.type === 20) {
        push('│   verify_data: ' + body.length + ' 字节: ' + tlspHex(body, 24) + (body.length > 24 ? '…' : ''));
        push('│   （握手完成校验，证明双方密钥一致）');
    } else if (msg.type === 0 || msg.type === 14) {
        push('│   （无消息体）');
    } else if (msg.type === 4) {
        if (body.length >= 4) {
            var life = ((body[0] << 24) | (body[1] << 16) | (body[2] << 8) | body[3]) >>> 0;
            push('│   Ticket 有效期: ' + life + ' 秒（简析）');
        }
    } else if (msg.type === 24) {
        push('│   更新类型: ' + (body.length >= 1 ? (body[0] === 0 ? 'update_not_requested' : 'update_requested') : '—'));
    } else {
        push('│   （未逐字段解析）Raw: ' + tlspHex(body, 64));
    }
    return { lines: lines, certs: certs, selected: selected };
}

// ---------- 单条 record → 明细行 ----------
// state：跨 record 上下文 { suiteSelected, sni, certs, offered, verSeen, tlcp }
function tlspRecordLines(rec, state) {
    var lines = [];
    var typeName = TLSP_RECORD_TYPE[rec.type] || ('未知类型 ' + rec.type);
    lines.push('[0x' + rec.offset.toString(16).padStart(4, '0') + '] type=' + rec.type + ' ' + typeName +
        '  ver=0x' + ('000' + rec.ver.toString(16)).slice(-4) + '（' + tlspVersionText(rec.ver) + '）' +
        '  len=' + rec.len);
    if (rec.type === 22) { // Handshake
        var hs = tlspParseHandshake(rec.content);
        if (hs.messages.length === 0) {
            lines.push('  └─ ⚠ ' + (hs.errors[0] || '无消息'));
        } else {
            hs.messages.forEach(function (m) {
                if (m.type === 1) state.offered = [];
                var det = tlspHandshakeLines(m, state.suiteSelected);
                det.lines.forEach(function (s) { lines.push(s); });
                if (m.type === 1 && state) { // 记录 ClientHello 请求套件与 SNI
                    var h = tlspParseHello(m.body, false);
                    state.offered = h.suites;
                    if (h.sni) state.sni = h.sni;
                }
                if (m.type === 2 && det.selected) {
                    state.suiteSelected = det.selected;
                }
                det.certs.forEach(function (c) { state.certs.push(c); });
                if (det.selected && (det.selected.family.indexOf('tlcp') === 0)) state.tlcp = true;
            });
            hs.errors.forEach(function (e) { lines.push('  └─ ⚠ ' + e); });
        }
    } else if (rec.type === 21) { // Alert
        var al = tlspAlertText(rec.content);
        lines.push('  └─ level: ' + al.level + '   description: ' + al.desc);
    } else if (rec.type === 20) { // ChangeCipherSpec
        var v = rec.content.length >= 1 ? rec.content[0] : -1;
        lines.push('  └─ value=' + v + (v === 1 ? ' → 双方后续消息切换为加密（协商结束）' : '（异常值，RFC 规定应为 1）'));
    } else if (rec.type === 23) { // ApplicationData
        lines.push('  └─ 加密应用数据（无主密钥不可解密），密文 ' + rec.len + ' 字节: ' +
            tlspHex(rec.content, 24) + (rec.len > 24 ? '…' : ''));
        if (state.suiteSelected && state.suiteSelected.family === 'tls13') {
            lines.push('      （TLS 1.3：握手后的 NewSessionTicket/Finished 等也封装在此类加密记录内，不逐条解析）');
        }
    } else {
        lines.push('  └─ 原始 Hex: ' + tlspHex(rec.content, 48));
    }
    if (rec.ver === 0x0101) state.tlcp = true;
    return lines;
}

// ---------- 方向流 → record 明细（合并各段后顺序分帧） ----------
function tlspAnalyzeStream(segs, state) {
    var lines = [];
    var data = [];
    var total = 0;
    var holes = 0;
    for (var i = 0; i < segs.length; i++) {
        var s = segs[i];
        total += s.data.length;
        if (s.holes) holes += s.holes;
        data.push(s.data);
    }
    if (total === 0) {
        lines.push('（该方向无数据载荷，仅控制包）');
        return { lines: lines, total: 0, holes: 0, records: [] };
    }
    // 拼接为完整方向流（pcaplib 已按序重组；空洞处为 0x00 填充）
    var merged = new Uint8Array(total);
    var pos = 0;
    for (var k = 0; k < data.length; k++) { merged.set(data[k], pos); pos += data[k].length; }
    var pr = tlspParseRecords(merged);
    if (pr.records.length === 0 && pr.errors.length === 0) {
        lines.push('（' + total + ' 字节，不足以构成 TLS record）');
        lines.push('  前 32 字节: ' + tlspHex(merged.slice(0, Math.min(32, merged.length)), 32));
        return { lines: lines, total: total, holes: holes, records: [] };
    }
    pr.records.forEach(function (rec) {
        tlspRecordLines(rec, state).forEach(function (s) { lines.push(s); });
    });
    pr.errors.forEach(function (e) { lines.push('  ⚠ ' + e); });
    // 非法 record 类型且首记录即可疑 → 提示该方向可能不是 TLS
    if (pr.records.length && [20, 21, 22, 23].indexOf(pr.records[0].type) < 0) {
        lines.push('  ⚠ 首条 record 类型异常（' + pr.records[0].type + '），该方向数据可能不是 TLS/TLCP 流量');
    }
    return { lines: lines, total: total, holes: holes, records: pr.records };
}

// ---------- 会话 → 报告文本 ----------
function tlspSessionReport(sess, idx) {
    var lines = [];
    var state = { suiteSelected: null, sni: '', certs: [], offered: [], tlcp: false, verdict: '' };
    var c2sPkts = 0, s2cPkts = 0;
    var tmin = Infinity, tmax = -Infinity;
    for (var i = 0; i < sess.packets.length; i++) {
        var p = sess.packets[i];
        if (p.srcIP + ':' + p.srcPort === sess.client) c2sPkts++; else s2cPkts++;
        if (p.ts && p.ts > 0) {
            if (p.ts < tmin) tmin = p.ts;
            if (p.ts > tmax) tmax = p.ts;
        }
    }
    var dur = (tmax > -Infinity && tmin < Infinity) ? (tmax - tmin) : 0;
    lines.push('════════ 会话 ' + idx + '：' + sess.client + ' ⇄ ' + sess.server + ' ════════');
    lines.push('  包数 ' + sess.packets.length + '（客户端→服务端 ' + c2sPkts + ' / 服务端→客户端 ' + s2cPkts +
        '）  时长 ' + dur.toFixed(3) + 's');
    var cFirst = sess.c2sData.length ? sess.c2sData[0].start : null;
    var sFirst = sess.s2cData.length ? sess.s2cData[0].start : null;
    if (cFirst !== null || sFirst !== null) {
        lines.push('  TCP 首包绝对序号：clientSeq=' + (cFirst === null ? '—' : cFirst) +
            ' / serverSeq=' + (sFirst === null ? '—' : sFirst) + '（下方流内偏移已归零显示）');
    }
    var a = tlspAnalyzeStream(sess.c2sData, state);
    var b = tlspAnalyzeStream(sess.s2cData, state);
    // 协议判定与协商结论
    var sel = state.suiteSelected;
    var verdict;
    if (state.tlcp || (sel && sel.family.indexOf('tlcp') === 0)) verdict = 'TLCP（GM/T 0024 国密 TLS）';
    else if (sel && sel.family === 'tls13') verdict = 'TLS 1.3';
    else if (sel) verdict = 'TLS（' + tlspVersionText(0x0303) + ' 及以下，按握手确定）';
    else verdict = '未观察到 ServerHello（无法确定协商结果）';
    lines.push('  协议判定: ' + verdict);
    if (state.sni) lines.push('  客户端请求域名（SNI）: ' + state.sni);
    if (sel) {
        lines.push('  协商套件: 0x' + ('000' + sel.code.toString(16)).slice(-4) + ' → ' + sel.name +
            '（族 ' + sel.family + '）');
    } else if (state.offered && state.offered.length) {
        lines.push('  客户端提供套件（' + state.offered.length + ' 项，未见服务端选定）');
    }
    if (state.certs.length) lines.push('  证书链: ' + state.certs.length + ' 张（可用"导出证书链 PEM"保存）');
    if (a.holes || b.holes) {
        lines.push('  ⚠ TCP 重组存在空洞（缺失段以 0x00 填充，解析可能失真）：c2s ' + a.holes + ' / s2c ' + b.holes);
    }
    lines.push('  ── 客户端 → 服务端 流（' + a.total + 'B）──');
    a.lines.forEach(function (s) { lines.push('  ' + s); });
    lines.push('  ── 服务端 → 客户端 流（' + b.total + 'B）──');
    b.lines.forEach(function (s) { lines.push('  ' + s); });
    lines.push('');
    return { lines: lines, certs: state.certs, suite: sel, verdict: verdict };
}

// 全部会话 → 报告全文（同时收集证书）
function tlspSessionsToText(sessions) {
    var lines = [];
    var allCerts = [];
    lines.push('TLS / TLCP 抓包解析报告（本地编解码工具箱 · page-tlsparse）');
    lines.push('会话数: ' + sessions.length + '    生成时间: ' + new Date().toLocaleString());
    lines.push('');
    for (var i = 0; i < sessions.length; i++) {
        var r = tlspSessionReport(sessions[i], i + 1);
        r.lines.forEach(function (s) { lines.push(s); });
        allCerts = allCerts.concat(r.certs);
    }
    return { text: lines.join('\n'), certs: allCerts };
}

// ---------- DER → PEM（证书链导出用） ----------
function tlspDerToPem(der) {
    var bin = '';
    for (var i = 0; i < der.length; i++) bin += String.fromCharCode(der[i]);
    var b64 = window.btoa(bin);
    var lines = ['-----BEGIN CERTIFICATE-----'];
    for (var j = 0; j < b64.length; j += 64) lines.push(b64.substr(j, 64));
    lines.push('-----END CERTIFICATE-----');
    return lines.join('\n');
}

// =========================== 页面逻辑（依赖 DOM，Node 中不执行） ===========================

var tlspState = { text: '', certs: [], sessions: [] };

// 输入模式切换（显式单选，不做自动猜测）
function tlspToggleMode() {
    var fileMode = document.querySelector('input[name="tlsp-mode"][value="file"]').checked;
    document.getElementById('tlsp-file-block').style.display = fileMode ? '' : 'none';
    document.getElementById('tlsp-hex-block').style.display = fileMode ? 'none' : '';
}

// 读取 pcap / pcapng 文件（ArrayBuffer 交给 pcaplib）
function tlspOnFile(input) {
    var f = input.files && input.files[0];
    if (!f) return;
    if (f.size > 20 * 1024 * 1024) {
        showNotification('文件过大（超过 20MB），请裁剪后再上传');
        input.value = '';
        return;
    }
    document.getElementById('tlsp-file-name').textContent = f.name + '（' + f.size + ' 字节）';
    var reader = new FileReader();
    reader.onload = function () { tlspPcapBuf = reader.result; };
    reader.onerror = function () { showNotification('文件读取失败'); };
    reader.readAsArrayBuffer(f);
}
var tlspPcapBuf = null;

// 端口过滤串解析（"443,8443" → [443,8443]；空 = 不过滤）
function tlspParsePorts() {
    var raw = document.getElementById('tlsp-port').value.trim();
    if (!raw) return [];
    var ports = [];
    raw.split(/[,，\s]+/).forEach(function (x) {
        var n = parseInt(x, 10);
        if (!isNaN(n) && n > 0 && n < 65536 && ports.indexOf(n) < 0) ports.push(n);
    });
    return ports;
}

// 主入口：按模式解析
function tlspRun() {
    var mode = document.querySelector('input[name="tlsp-mode"]:checked').value;
    try {
        if (mode === 'hex') {
            tlspRunHexInner();
        } else {
            tlspRunPcapInner();
        }
    } catch (e) {
        var outEl = document.getElementById('tlsp-out');
        outEl.textContent = '❌ ' + (e.message || e);
        showNotification('解析失败：' + (e.message || e));
    }
}

// 抓包文件模式：pcaplib.parse → sessions（端口过滤）→ 逐 record 解析
function tlspRunPcapInner() {
    var outEl = document.getElementById('tlsp-out');
    var sessEl = document.getElementById('tlsp-sessions');
    if (!tlspPcapBuf) throw new Error('请先选择抓包文件（.pcap / .pcapng / .cap）');
    var ports = tlspParsePorts();
    var res = window.pcaplib.parse(tlspPcapBuf);
    if (res.error) throw new Error(res.error);
    var pkts = res.packets;
    if (ports.length) {
        pkts = pkts.filter(function (p) { return ports.indexOf(p.srcPort) >= 0 || ports.indexOf(p.dstPort) >= 0; });
    }
    var sessList = window.pcaplib.sessions(pkts, {});
    // 只保留有 TCP 载荷的会话
    sessList = sessList.filter(function (s) { return (s.c2sData.length + s.s2cData.length) > 0; });
    if (sessList.length === 0) {
        sessEl.textContent = '文件 ' + res.format.toUpperCase() + '（linkType=' + res.linkType +
            '）共 ' + res.packets.length + ' 包，端口过滤后未找到含 TCP 载荷的会话';
        outEl.textContent = '';
        tlspState = { text: '', certs: [], sessions: [] };
        showNotification('未找到 TLS 会话');
        return;
    }
    tlspState.sessions = sessList;
    var report = tlspSessionsToText(sessList);
    tlspState.text = report.text;
    tlspState.certs = report.certs;
    // 会话摘要列表
    var html = '<div style="line-height:1.9;">';
    for (var i = 0; i < sessList.length; i++) {
        var s = sessList[i];
        html += '<div>' + (i + 1) + '. ' + tlspEsc(s.key) +
            '　包数 ' + s.packets.length +
            '　流数据 c2s ' + tlspSegBytes(s.c2sData) + 'B / s2c ' + tlspSegBytes(s.s2cData) + 'B</div>';
    }
    html += '</div>';
    sessEl.innerHTML = html;
    outEl.textContent = report.text;
    showNotification('解析完成：' + sessList.length + ' 个会话，' + report.certs.length + ' 张证书');
}

function tlspEsc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function tlspSegBytes(segs) {
    var n = 0;
    segs.forEach(function (x) { n += x.data.length; });
    return n;
}

// Hex 调试模式：单条（或多条拼接）record 直接解析
function tlspRunHexInner() {
    var outEl = document.getElementById('tlsp-out');
    var sessEl = document.getElementById('tlsp-sessions');
    var bytes = tlspHexToBytes(document.getElementById('tlsp-hex').value);
    var state = { suiteSelected: null, sni: '', certs: [], offered: [], tlcp: false };
    var pr = tlspParseRecords(bytes);
    var lines = ['════════ Hex 调试模式（直接解析 record 流，共 ' + bytes.length + ' 字节）════════'];
    if (pr.records.length === 0) {
        lines.push('未解析出任何 record：');
        pr.errors.forEach(function (e) { lines.push('  ⚠ ' + e); });
        lines.push('前 32 字节: ' + tlspHex(bytes.slice(0, Math.min(32, bytes.length)), 32));
    } else {
        pr.records.forEach(function (rec) {
            tlspRecordLines(rec, state).forEach(function (s) { lines.push(s); });
        });
        pr.errors.forEach(function (e) { lines.push('  ⚠ ' + e); });
        if (state.suiteSelected) {
            lines.push('  ⇒ 选定套件: ' + state.suiteSelected.name + '（0x' +
                ('000' + state.suiteSelected.code.toString(16)).slice(-4) + '）');
        }
    }
    var text = lines.join('\n');
    tlspState.text = text;
    tlspState.certs = state.certs;
    tlspState.sessions = [];
    sessEl.textContent = 'Hex 调试模式：直接解析 record，不经 pcap 会话重组（证书 ' + state.certs.length + ' 张）';
    outEl.textContent = text;
    showNotification('Hex 解析完成：' + pr.records.length + ' 条 record');
}

// 示例填充（RFC 构造的 ClientHello，含 3 个套件：TLCP E013 / ECDHE C02F / RSA 002F）
function tlspFillHexDemo() {
    document.getElementById('tlsp-hex').value = TLSP_DEMO_CLIENTHELLO_HEX;
    document.querySelector('input[name="tlsp-mode"][value="hex"]').checked = true;
    tlspToggleMode();
    tlspRun();
}

// 示例：Alert(1,0) close_notify
function tlspFillAlertDemo() {
    document.getElementById('tlsp-hex').value = '150301020100';
    document.querySelector('input[name="tlsp-mode"][value="hex"]').checked = true;
    tlspToggleMode();
    tlspRun();
}

// 清空
function tlspClear() {
    document.getElementById('tlsp-hex').value = '';
    document.getElementById('tlsp-port').value = '443';
    document.getElementById('tlsp-file').value = '';
    document.getElementById('tlsp-file-name').textContent = '未选择文件';
    document.getElementById('tlsp-sessions').textContent = '选择抓包文件或粘贴 Hex 后点击「解析」';
    document.getElementById('tlsp-out').textContent = '';
    tlspPcapBuf = null;
    tlspState = { text: '', certs: [], sessions: [] };
}

// 导出解析文本
function tlspExportText() {
    if (!tlspState.text) {
        showNotification('没有可导出的解析结果，请先解析');
        return;
    }
    tlspDownload(tlspState.text, 'tls-parse-report.txt', 'text/plain;charset=utf-8');
}

// 导出证书链 PEM（一键保存全部 Certificate 消息中的证书）
function tlspExportCerts() {
    if (!tlspState.certs.length) {
        showNotification('解析结果中没有证书（未见 Certificate 握手消息）');
        return;
    }
    var pem = [];
    for (var i = 0; i < tlspState.certs.length; i++) {
        pem.push(tlspDerToPem(tlspState.certs[i].der));
    }
    tlspDownload(pem.join('\n') + '\n', 'tls-cert-chain.pem', 'application/x-pem-file');
}

function tlspDownload(content, name, mime) {
    var blob = new Blob([content], { type: mime });
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
    showNotification('已开始下载 ' + name);
}

// RFC 构造的 ClientHello record Hex（Node 验证锚点① 同源，勿改两处）
// record: 16 0301 len; handshake: 01 len(3); version 0303; random 32B;
// session 00; suites 0006 E013 C02F 002F; compression 01 00
var TLSP_DEMO_CLIENTHELLO_HEX = (function () {
    var random = '';
    for (var i = 0; i < 32; i++) random += (('0' + ((i * 7 + 3) % 256).toString(16)).slice(-2));
    var body = '0303' + random + '00' + '0006' + 'E013' + 'C02F' + '002F' + '0100';
    var hs = '01' + (('000000' + (body.length / 2).toString(16)).slice(-6)) + body;
    var rec = '16' + '0301' + (('0000' + (hs.length / 2).toString(16)).slice(-4)) + hs;
    return rec;
})();

if (typeof module !== 'undefined' && module.exports) {
    // Node 对拍导出：纯解析函数与常量表（页面 DOM 函数不导出）
    module.exports = {
        TLSP_RECORD_TYPE: TLSP_RECORD_TYPE,
        TLSP_HANDSHAKE_TYPE: TLSP_HANDSHAKE_TYPE,
        TLSP_CIPHER_SUITES: TLSP_CIPHER_SUITES,
        TLSP_SUITE_NAME: tlspSuiteName,
        TLSP_SUITE_FAMILY: tlspSuiteFamily,
        TLSP_VERSION_TEXT: tlspVersionText,
        TLSP_HEX_TO_BYTES: tlspHexToBytes,
        TLSP_PARSE_RECORDS: tlspParseRecords,
        TLSP_ALERT_TEXT: tlspAlertText,
        TLSP_PARSE_EXTENSIONS: tlspParseExtensions,
        TLSP_PARSE_HELLO: tlspParseHello,
        TLSP_PARSE_CERT_CHAIN: tlspParseCertChain,
        TLSP_PARSE_SKE: tlspParseSke,
        TLSP_PARSE_CKE: tlspParseCke,
        TLSP_PARSE_HANDSHAKE: tlspParseHandshake,
        TLSP_HANDSHAKE_LINES: tlspHandshakeLines,
        TLSP_SESSIONS_TO_TEXT: tlspSessionsToText,
        TLSP_DEMO_CLIENTHELLO_HEX: TLSP_DEMO_CLIENTHELLO_HEX
    };
}

// =========================== 依赖与加载顺序说明 ===========================
// index.html 加载顺序：js/asn1.js → js/cert.js → js/pcaplib.js → js/tlsparse.js
// （证书链解析依赖 asn1ParseTlv/certParse 全局；抓包分层依赖 window.pcaplib）
