'use strict';

// ---------------- 密码工具箱 · 密码消息语法（PKCS#7 / CMS）解析页（page-pkcs7） ----------------
// RFC 2315 / RFC 5652 ContentInfo 结构解析（依赖 asn1.js：asn1ParseTlv / asn1DecodeOid / asn1OidName）。
// ContentInfo ::= SEQ { contentType OID, content [0] EXPLICIT OPTIONAL }
// 解析 signedData / envelopedData / digestedData / encryptedData / data 五类，
// 展开签名者信息（含 signedAttrs 的 contentType/messageDigest/signingTime）、收件人信息与证书统计。

function p7Content(node) { return node.rawBytes.slice(node.headerLen); }

// PEM / Base64 / Hex 自适应 → 字节
function p7InputToBytes(raw) {
    // 按用户手工选择的格式（pem/base64/hex）严格解码，不做自适应
    var fmt = moRadio('p7-fmt');
    var s = (raw || '').trim();
    if (!s) throw new Error('请粘贴 PKCS#7 / CMS 内容');
    if (fmt === 'pem') {
        var pm = s.match(/-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/);
        if (!pm) throw new Error('所选格式为 PEM，但内容缺少 -----BEGIN/END 头');
        var bin = atob(pm[1].replace(/\s+/g, ''));
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    if (fmt === 'base64') {
        var b = s.replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('所选格式为 Base64，但内容不合法（需 4 倍长）');
        var bin2 = atob(b);
        var out2 = new Uint8Array(bin2.length);
        for (var j = 0; j < bin2.length; j++) out2[j] = bin2.charCodeAt(j);
        return out2;
    }
    var h = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    if (!/^[0-9a-fA-F]+$/.test(h) || h.length % 2 !== 0) throw new Error('所选格式为 Hex，但内容不合法（需偶长十六进制）');
    var out3 = new Uint8Array(h.length / 2);
    for (var k = 0; k < out3.length; k++) out3[k] = parseInt(h.substr(k * 2, 2), 16);
    return out3;
}

function p7Hex(bytes, max) {
    var s = Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
    return max && s.length > max ? s.slice(0, max) + '…(共 ' + bytes.length + ' 字节)' : s;
}

function p7Oid(node) {
    var dot = asn1DecodeOid(p7Content(node));
    var name = asn1OidName(dot);
    return name ? dot + '（' + name + '）' : dot;
}

function p7Int(node) {
    var c = p7Content(node);
    var v = 0n;
    for (var i = 0; i < c.length; i++) v = v * 256n + BigInt(c[i]);
    return v.toString(10);
}

// 解析 IssuerAndSerialNumber（SEQ { Name, serial INTEGER }）
function p7IssuerSerial(node) {
    if (!node || node.tagFirst !== 0x30 || node.children.length < 2) return '格式异常';
    var serial = p7Int(node.children[1]);
    return '颁发者 DN 字节数 ' + p7Content(node.children[0]).length + '，序列号 ' + serial;
}

// 解析签名属性集合 SET OF SEQ { type OID, values SET }
function p7Attrs(setNode, rows) {
    (setNode.children || []).forEach(function (attr) {
        if (attr.tagFirst !== 0x30 || attr.children.length < 2) return;
        var dot = asn1DecodeOid(p7Content(attr.children[0]));
        var name = asn1OidName(dot) || dot;
        var val = p7Hex(p7Content(attr.children[1]), 64);
        if (dot === '1.2.840.113549.1.9.5') { // signingTime：值为 UTCTime/GeneralizedTime
            var vs = attr.children[1];
            var t = (vs.children && vs.children[0]) ? asn1FormatTime(p7Content(vs.children[0])) : val;
            val = t;
        } else if (dot === '1.2.840.113549.1.9.3') { // contentType：值为 OID
            var vo = attr.children[1];
            if (vo.children && vo.children[0]) val = p7Oid(vo.children[0]);
        }
        rows.push(['属性 ' + name, val]);
    });
}

// 解析单个 SignerInfo
function p7SignerInfo(node, rows) {
    var kids = node.children || [];
    rows.push(['── 签名者', '']);
    if (kids[0] && kids[0].tagFirst === 0x02) rows.push(['版本', p7Int(kids[0])]);
    var idx = 1;
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['标识（颁发者+序列号）', p7IssuerSerial(kids[idx])]); idx++; }
    else if (kids[idx] && kids[idx].tagFirst === 0x80) { rows.push(['标识（SKI）', p7Hex(p7Content(kids[idx]), 32)]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['摘要算法', p7Oid(kids[idx].children[0])]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0xA0) { // signedAttrs [0] IMPLICIT SET
        rows.push(['签名属性', (kids[idx].children || []).length + ' 项']);
        p7Attrs(kids[idx], rows);
        idx++;
    }
    if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['签名算法', p7Oid(kids[idx].children[0])]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x04) { rows.push(['签名值', p7Hex(p7Content(kids[idx]), 64)]); idx++; }
    if (kids[idx] && kids[idx].tagFirst === 0x81) rows.push(['未签名属性', (kids[idx].children || []).length + ' 项']);
}

// 按内容类型分派解析
function p7ParseContent(ctDot, contentNode, rows) {
    if (contentNode.children.length === 0) { rows.push(['内容', '（缺席 data 形式：内容外置）']); return; }
    var inner = contentNode.children[0];
    if (ctDot === '1.2.840.113549.1.7.1') { // data
        rows.push(['data 内容', p7Hex(p7Content(inner), 128)]);
        return;
    }
    if (inner.tagFirst !== 0x30) { rows.push(['内容', '结构异常（顶层非 SEQUENCE）']); return; }
    var kids = inner.children;
    var idx = 0;
    if (kids[idx] && kids[idx].tagFirst === 0x02) { rows.push(['版本', p7Int(kids[idx])]); idx++; }

    if (ctDot === '1.2.840.113549.1.7.2') { // signedData
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // digestAlgorithms SET
            var algs = (kids[idx].children || []).map(function (a) { return p7Oid(a.children[0]); });
            rows.push(['摘要算法集合', algs.join('、')]);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0x30) { // encapContentInfo
            var enc = kids[idx];
            rows.push(['内嵌内容类型', p7Oid(enc.children[0])]);
            if (enc.children[1] && enc.children[1].tagFirst === 0xA0 && enc.children[1].children.length) {
                rows.push(['内嵌内容', p7Hex(p7Content(enc.children[1].children[0]), 96)]);
            } else rows.push(['内嵌内容', '（外置/分离形式 detached）']);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0xA0) { // certificates [0]
            rows.push(['证书', (kids[idx].children || []).length + ' 张']);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0xA1) idx++; // crls [1] 跳过统计
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // signerInfos SET
            var signers = kids[idx].children || [];
            rows.push(['签名者数量', signers.length + ' 个']);
            signers.forEach(function (si) { p7SignerInfo(si, rows); });
        }
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.3' || ctDot === '1.2.840.113549.1.7.4') { // enveloped / signedAndEnveloped
        if (kids[idx] && kids[idx].tagFirst === 0x31) { // recipientInfos SET
            var rcpts = kids[idx].children || [];
            rows.push(['收件人数量', rcpts.length + ' 个']);
            rcpts.forEach(function (ri) {
                if (ri.tagFirst !== 0x30) return;
                var rk = ri.children || [];
                rows.push(['── 收件人', '']);
                var j = 0;
                if (rk[j] && rk[j].tagFirst === 0x02) { rows.push(['版本', p7Int(rk[j])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x30) { rows.push(['标识', p7IssuerSerial(rk[j])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x30) { rows.push(['密钥加密算法', p7Oid(rk[j].children[0])]); j++; }
                if (rk[j] && rk[j].tagFirst === 0x04) rows.push(['加密密钥', p7Hex(p7Content(rk[j]), 48)]);
            });
            idx++;
        }
        if (ctDot === '1.2.840.113549.1.7.4' && kids[idx] && kids[idx].tagFirst === 0x31) idx++; // signedAndEnveloped 的 digestAlgorithms
        if (kids[idx] && kids[idx].tagFirst === 0x30) { // encryptedContentInfo
            var eci = kids[idx];
            rows.push(['内容类型', p7Oid(eci.children[0])]);
            if (eci.children[1] && eci.children[1].tagFirst === 0x30) {
                rows.push(['内容加密算法', p7Oid(eci.children[1].children[0])]);
            }
            if (eci.children[2] && eci.children[2].tagFirst === 0x80) {
                rows.push(['密文', p7Hex(p7Content(eci.children[2]), 96)]);
            } else rows.push(['密文', '（外置/可选缺席）']);
            idx++;
        }
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.5') { // digestedData
        if (kids[idx] && kids[idx].tagFirst === 0x30) { rows.push(['摘要算法', p7Oid(kids[idx].children[0])]); idx++; }
        if (kids[idx] && kids[idx].tagFirst === 0x30) {
            rows.push(['内嵌内容类型', p7Oid(kids[idx].children[0])]);
            idx++;
        }
        if (kids[idx] && kids[idx].tagFirst === 0x04) rows.push(['摘要值', p7Hex(p7Content(kids[idx]), 96)]);
        return;
    }
    if (ctDot === '1.2.840.113549.1.7.6') { // encryptedData
        if (kids[idx] && kids[idx].tagFirst === 0x30) {
            rows.push(['内容类型', p7Oid(kids[idx].children[0])]);
            if (kids[idx].children[1]) rows.push(['内容加密算法', p7Oid(kids[idx].children[1].children[0])]);
            if (kids[idx].children[2] && kids[idx].children[2].tagFirst === 0x80) {
                rows.push(['密文', p7Hex(p7Content(kids[idx].children[2]), 96)]);
            }
        }
        return;
    }
    rows.push(['内容', '未支持的内容类型，仅列出顶层结构']);
}

// 主解析
function p7Parse() {
    var outEl = document.getElementById('p7-out');
    var raw = document.getElementById('p7-in').value.trim();
    if (!raw) { outEl.textContent = '请粘贴 PKCS#7 / CMS 内容'; return; }
    try {
        var bytes = p7InputToBytes(raw);
        var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
        if (root.tagFirst !== 0x30 || root.children.length < 1) throw new Error('顶层应为 ContentInfo SEQUENCE');
        var ctDot = asn1DecodeOid(p7Content(root.children[0]));
        var rows = [['内容类型', p7Oid(root.children[0])]];
        if (root.children.length > 1) {
            var contentNode = root.children[1];
            if (contentNode.tagFirst !== 0xA0) throw new Error('content 应为 [0] 构造标签');
            p7ParseContent(ctDot, contentNode, rows);
        } else {
            rows.push(['内容', '（缺席，detached 形式）']);
        }
        // 渲染
        outEl.innerHTML = '';
        rows.forEach(function (pair) {
            var d1 = document.createElement('div');
            d1.style.cssText = 'margin-bottom:6px;';
            var b1 = document.createElement('b');
            b1.textContent = pair[0] + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(pair[1]));
            outEl.appendChild(d1);
        });
        showNotification('PKCS#7 解析完成');
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

function p7Clear() {
    document.getElementById('p7-in').value = '';
    document.getElementById('p7-out').textContent = '粘贴内容后点击解析';
}
