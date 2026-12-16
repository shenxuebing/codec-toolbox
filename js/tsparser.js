'use strict';

// ---------------- 密码工具箱 · 时间戳解析页（page-tsparser） ----------------
// RFC 3161 TimeStampResp / TimeStampReq 的 ASN.1 解析（依赖 asn1.js 全局 asn1ParseTlv / asn1FormatTime）。
// TimeStampResp ::= SEQUENCE { status PKIStatusInfo, token TimeStampToken OPTIONAL }
// PKIStatusInfo ::= SEQUENCE { status INTEGER, statusString [0] IMPLICIT SEQ OPTIONAL,
//                              failInfo [1] IMPLICIT BIT STRING OPTIONAL }
// TimeStampToken ::= ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
// SignedData → encapContentInfo.eContent → TSTInfo
// TimeStampReq ::= SEQUENCE { version INTEGER, messageImprint SEQ{alg,hashedMessage},
//                             reqPolicy OID OPTIONAL, nonce INTEGER OPTIONAL, certReq BOOLEAN OPTIONAL }

function tspContent(node) { return node.rawBytes.slice(node.headerLen); }

var TSP_STATUS = {
    0: 'granted（接受）', 1: 'grantedWithMods（接受但有修改）', 2: 'rejection（拒绝）',
    3: 'waiting（等待）', 4: 'revocationWarning（证书撤销警告）', 5: 'revocationNotice（证书撤销通知）'
};
var TSP_FAILINFO = {
    0: 'badAlg（算法错误）', 2: 'badRequest（请求格式错误）', 5: 'badDataFormat（数据格式错误）',
    14: 'timeNotAvailable（TSA 时间不可用）', 15: 'unacceptedPolicy（策略不接受）',
    16: 'unacceptedExtension（扩展不接受）', 17: 'addInfoNotAvailable（附加信息不可用）',
    25: 'systemFailure（系统故障）'
};

// 常见摘要算法 OID → 名称（显示友好）
var TSP_OID_NAMES = {
    '1.3.14.3.2.26': 'SHA-1', '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512', '1.2.156.10197.1.401': 'SM3',
    '1.2.840.113549.2.5': 'MD5', '1.2.840.113549.1.1.11': 'SHA-256 with RSA',
    '1.2.840.113549.1.7.2': 'signedData（PKCS#7）', '1.2.840.113549.1.9.16.1.4': 'id-smime-ct-TSTInfo'
};

// OID 字节 → 点分字符串（首字节 2.x 修正 + 7 位组解码，无运算符优先级坑）
function tspOidToStr(bytes) {
    if (!bytes || bytes.length === 0) return '';
    var first = bytes[0];
    var out;
    if (first < 40) out = '0.' + first;
    else if (first < 80) out = '1.' + (first - 40);
    else out = '2.' + (first - 80);
    var val = 0;
    for (var i = 1; i < bytes.length; i++) {
        val = (val << 7) | (bytes[i] & 0x7f);
        if (!(bytes[i] & 0x80)) { out += '.' + val; val = 0; }
    }
    return out;
}

// 解析 PKIStatusInfo
function tspParseStatus(node) {
    var r = { status: null, statusText: '', failInfo: '' };
    if (!node || node.tagFirst !== 0x30) return r;
    var kids = node.children || [];
    if (kids.length > 0 && kids[0].tagFirst === 0x02) {
        var c = tspContent(kids[0]);
        var val = 0;
        for (var i = 0; i < c.length; i++) val = val * 256 + c[i];
        r.status = val;
        r.statusText = TSP_STATUS[val] || ('未知状态 ' + val);
    }
    for (var k = 1; k < kids.length; k++) {
        if (kids[k].tagFirst === 0xA0) { // statusString [0] IMPLICIT SEQUENCE OF UTF8String（构造 → A0）
            var texts = [];
            (kids[k].children || []).forEach(function (s) {
                texts.push(new TextDecoder('utf-8').decode(tspContent(s)));
            });
            if (texts.length) r.statusText += '；' + texts.join('；');
        }
        if (kids[k].tagFirst === 0x81) { // failInfo [1] IMPLICIT BIT STRING（原始 → 81）
            var bits = tspContent(kids[k]);
            var fails = [];
            for (var bi = 0; bi < bits.length; bi++) {
                for (var bb = 0; bb < 8; bb++) {
                    if (bits[bi] & (0x80 >> bb)) {
                        var code = bi * 8 + bb;
                        if (TSP_FAILINFO[code]) fails.push(TSP_FAILINFO[code]);
                    }
                }
            }
            if (fails.length) r.failInfo = fails.join('；');
        }
    }
    return r;
}

// 解析 messageImprint SEQ{alg OID, hashedMessage OCTET}
function tspParseImprint(node) {
    if (!node || node.tagFirst !== 0x30 || node.children.length < 2) return null;
    var algOid = tspContent(node.children[0].children[0]);
    var hm = tspContent(node.children[1]);
    var oidStr = tspOidToStr(algOid);
    var hex = Array.prototype.map.call(hm, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
    return { alg: oidStr, algName: (TSP_OID_NAMES[oidStr] || oidStr), hashedMessage: hex };
}

// 从 ContentInfo（TimeStampToken）的 SignedData 中提取 TSTInfo DER 并解析
function tspExtractTSTInfo(root) {
    if (root.tagFirst !== 0x30 || root.children.length < 2) return null;
    var oidNode = root.children[0];          // contentType OID
    var wrap = root.children[1];             // content [0] EXPLICIT
    if (oidNode.tagFirst !== 0x06 || wrap.tagFirst !== 0xA0 || wrap.children.length === 0) return null;
    var signedData = wrap.children[0];       // SignedData SEQUENCE
    if (signedData.tagFirst !== 0x30 || signedData.children.length < 4) return null;
    var certCount = 0;
    // SignedData ::= { version, digestAlgorithms SET, encapContentInfo, certificates [0] OPTIONAL, crls [1], signerInfos }
    for (var i = 3; i < signedData.children.length; i++) {
        var ch = signedData.children[i];
        if (ch.tagFirst === 0xA0) { certCount = ch.children.length; break; } // [0] IMPLICIT CertificateSet
    }
    var encap = signedData.children[2];      // EncapsulatedContentInfo SEQ
    if (encap.tagFirst !== 0x30 || encap.children.length < 2) return null;
    var eContent = encap.children[1];        // eContent [0] EXPLICIT OCTET STRING
    if (eContent.tagFirst !== 0xA0 || eContent.children.length === 0) return null;
    var der = tspContent(eContent.children[0]); // TSTInfo DER
    var tst = asn1ParseTlv(der, 0, der.length, 0);
    return { node: tst, certCount: certCount, ctOid: tspOidToStr(tspContent(oidNode)) };
}

// 解析 TSTInfo SEQUENCE
function tspParseTSTInfo(node) {
    var r = {};
    if (node.tagFirst !== 0x30 || node.children.length < 5) return r;
    var kids = node.children;
    var idx = 0;
    if (kids[idx] && kids[idx].tagFirst === 0x02) { r.version = tspContent(kids[idx])[0] + 1; idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x06) { r.policy = tspOidToStr(tspContent(kids[idx])); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x30) {
        var im = tspParseImprint(kids[idx]);
        if (im) { r.hashAlg = im.algName; r.hashedMessage = im.hashedMessage; }
        idx++;
    }
    if (kids[idx] && kids[idx].tagFirst === 0x02) {
        var sc = tspContent(kids[idx]);
        var sv = 0n;
        for (var si = 0; si < sc.length; si++) sv = sv * 256n + BigInt(sc[si]);
        r.serial = sv.toString(10);
        idx++;
    }
    if (kids[idx] && (kids[idx].tagFirst === 0x17 || kids[idx].tagFirst === 0x18)) {
        r.genTime = asn1FormatTime(tspContent(kids[idx]));
        idx++;
    }
    // accuracy SEQ / ordering BOOLEAN / nonce INTEGER / tsa [0/1] / extensions [0]
    for (var ni = idx; ni < kids.length; ni++) {
        if (kids[ni].tagFirst === 0x02) {
            var nc = tspContent(kids[ni]);
            var nv = 0n;
            for (var nb = 0; nb < nc.length; nb++) nv = nv * 256n + BigInt(nc[nb]);
            r.nonce = nv.toString(10);
        }
        if (kids[ni].tagFirst === 0x01) r.ordering = tspContent(kids[ni])[0] !== 0;
    }
    return r;
}

// 解析 TimeStampReq
function tspParseReq(node) {
    var r = { type: 'req' };
    var kids = node.children || [];
    var idx = 0;
    if (kids[idx] && kids[idx].tagFirst === 0x02) { r.version = tspContent(kids[idx])[0] + 1; idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x30) {
        var im = tspParseImprint(kids[idx]);
        if (im) { r.hashAlg = im.algName; r.hashedMessage = im.hashedMessage; }
        idx++;
    }
    for (var ni = idx; ni < kids.length; ni++) {
        if (kids[ni].tagFirst === 0x06) r.reqPolicy = tspOidToStr(tspContent(kids[ni]));
        if (kids[ni].tagFirst === 0x02) {
            var nc = tspContent(kids[ni]);
            var nv = 0n;
            for (var nb = 0; nb < nc.length; nb++) nv = nv * 256n + BigInt(nc[nb]);
            r.nonce = nv.toString(10);
        }
        if (kids[ni].tagFirst === 0x01) r.certReq = tspContent(kids[ni])[0] !== 0;
    }
    return r;
}

// 输入 → 字节（PEM / Base64 / Hex 自适应）
function tspInputToBytes(raw) {
    var b64Match = raw.match(/-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/);
    if (!b64Match) {
        // 纯 Hex 判定优先于裸 Base64 启发式（纯 hex 且偶长，避免 4 倍长 hex 被误当 Base64）
        var hexTry = raw.replace(/0[xX]/g, '').replace(/[\s:]+/g, '');
        if (/^[0-9a-fA-F]+$/.test(hexTry) && hexTry.length % 2 === 0) b64Match = null;
        else if (/^[A-Za-z0-9+/=\s]+$/.test(raw) && raw.replace(/\s+/g, '').length % 4 === 0 && /[A-Za-z]/.test(raw)) b64Match = [null, raw];
    }
    var b64;
    if (b64Match) b64 = b64Match[1];
    if (b64) {
        var bin = atob(b64.replace(/\s+/g, ''));
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
    }
    var hex = raw.replace(/0[xX]/g, '').replace(/[\s:]+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) throw new Error('内容不是合法的 PEM / Base64 / Hex');
    var out = new Uint8Array(hex.length / 2);
    for (var j = 0; j < out.length; j++) out[j] = parseInt(hex.substr(j * 2, 2), 16);
    return out;
}

// 主解析函数
function tspParse() {
    var outEl = document.getElementById('tsp-out');
    var raw = document.getElementById('tsp-in').value.trim();
    if (!raw) { outEl.textContent = '请粘贴 TSQ（请求）或 TSR（应答）内容'; return; }
    try {
        var bytes = tspInputToBytes(raw);
        if (bytes.length < 4) throw new Error('数据过短');
        var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
        if (root.tagFirst !== 0x30) throw new Error('顶层应为 SEQUENCE');
        var kids = root.children || [];
        // 类型判定：Resp 首子元素是 PKIStatusInfo SEQUENCE（内含 INTEGER）；Req 首子元素直接是 INTEGER version
        var isResp = kids.length > 0 && kids[0].tagFirst === 0x30 && (kids[0].children || []).length > 0 &&
            kids[0].children[0].tagFirst === 0x02;
        outEl.innerHTML = '';
        function row(label, val) {
            var d1 = document.createElement('div');
            d1.style.cssText = 'margin-bottom:8px;';
            var b1 = document.createElement('b');
            b1.textContent = label + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(val));
            outEl.appendChild(d1);
        }
        if (isResp) {
            row('类型', 'TimeStampResp（应答 TSR）');
            var stInfo = tspParseStatus(kids[0]);
            row('状态码', stInfo.status !== null ? String(stInfo.status) : '—');
            row('状态', stInfo.statusText || '未识别');
            if (stInfo.failInfo) row('失败原因', stInfo.failInfo);
            if (kids.length > 1 && kids[1].tagFirst === 0x30) {
                var got = tspExtractTSTInfo(kids[1]);
                if (got) {
                    var ti = tspParseTSTInfo(got.node);
                    if (got.ctOid) row('令牌类型', TSP_OID_NAMES[got.ctOid] || got.ctOid);
                    row('TST 版本', ti.version || '—');
                    if (ti.policy) row('策略 OID', ti.policy);
                    if (ti.hashAlg) row('摘要算法', ti.hashAlg);
                    if (ti.hashedMessage) row('消息摘要', ti.hashedMessage.slice(0, 64) + (ti.hashedMessage.length > 64 ? '…' : ''));
                    if (ti.serial) row('序列号', ti.serial);
                    if (ti.genTime) row('签发时间', ti.genTime);
                    if (ti.nonce) row('nonce', ti.nonce);
                    if (ti.ordering !== undefined) row('顺序性 ordering', ti.ordering ? 'true' : 'false');
                    if (got.certCount) row('内含证书数', String(got.certCount));
                } else {
                    row('令牌', '未提取到 TSTInfo（可能为拒绝应答）');
                }
            }
        } else {
            row('类型', 'TimeStampReq（请求 TSQ）');
            var rq = tspParseReq(root);
            row('版本', rq.version || '—');
            if (rq.hashAlg) row('摘要算法', rq.hashAlg);
            if (rq.hashedMessage) row('消息摘要', rq.hashedMessage.slice(0, 64) + (rq.hashedMessage.length > 64 ? '…' : ''));
            if (rq.reqPolicy) row('请求策略 OID', rq.reqPolicy);
            if (rq.nonce) row('nonce', rq.nonce);
            if (rq.certReq !== undefined) row('请求证书 certReq', rq.certReq ? 'true' : 'false');
        }
        showNotification('时间戳解析完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

function tspClear() {
    document.getElementById('tsp-in').value = '';
    document.getElementById('tsp-out').textContent = '粘贴时间戳内容后点击解析';
}
