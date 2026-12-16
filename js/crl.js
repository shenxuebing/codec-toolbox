'use strict';

// ---------------- 密码工具箱 · CRL 解析页（page-crl） ----------------
// RFC 5280 CertificateList 结构解析（依赖 asn1.js 全局：asn1ParseTlv /
// asn1FormatTime / asn1DecodeOid / asn1OidName）：
// CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
// tbsCertList ::= SEQUENCE { [0]version OPTIONAL, signature, issuer, thisUpdate,
//                            nextUpdate OPTIONAL, [0]revokedCertificates OPTIONAL, [0]crlExtensions OPTIONAL }
// 全 DOM API 渲染（issuer DN/条目是外部输入，textContent 防注入）。

function crlContent(node) { return node.rawBytes.slice(node.headerLen); }

// 简版 DN 格式化：Name ::= RDNSequence ::= SEQUENCE OF RelativeDistinguishedName（SET{OID, value}）
function crlFormatDn(nameNode) {
    var parts = [];
    try {
        nameNode.children.forEach(function (rdnSet) {
            rdnSet.children.forEach(function (rdn) {
                if (rdn.tagFirst !== 0x30 || rdn.children.length < 2) return;
                var oid = asn1DecodeOid(crlContent(rdn.children[0]));
                var valNode = rdn.children[1];
                var c = crlContent(valNode);
                var text;
                if (valNode.tagFirst === 0x0C) text = new TextDecoder('utf-8').decode(c);
                else if (valNode.tagFirst === 0x13 || valNode.tagFirst === 0x16) text = String.fromCharCode.apply(null, c);
                else if (valNode.tagFirst === 0x1E) {
                    text = '';
                    for (var i = 1; i < c.length; i += 2) text += String.fromCharCode(c[i]);
                } else text = crlBytesToHex(c);
                parts.push((asn1OidName(oid) || oid) + '=' + text);
            });
        });
    } catch (e) { return '（DN 解析失败）'; }
    return parts.join(', ') || '—';
}

// 撤销原因码（RFC 5280 reasonCode，OID 2.5.840.113549.1.9.21）
var CRL_REASONS = {
    0: '未指定（unspecified）', 1: '密钥泄露（keyCompromise）', 2: 'CA 泄露（cACompromise）',
    3: '隶属变更（affiliationChanged）', 4: '被替代（superseded）', 5: '业务终止（cessationOfOperation）',
    6: '证书暂停（certificateHold）', 8: '从 CRL 移除（removeFromCRL）', 9: '权限撤回（privilegeWithdrawn）',
    10: 'AA 泄露（aACompromise）'
};

// 解析 CertificateList，返回结构化结果
function crlParse(bytes) {
    var root = asn1ParseTlv(bytes, 0, bytes.length, 0);
    if (root.tagFirst !== 0x30 || root.children.length < 2) {
        throw new Error('不是 CRL 结构（顶层应为 SEQUENCE{tbsCertList, signatureAlgorithm[, signatureValue]}）');
    }
    var tbs = root.children[0];
    if (tbs.tagFirst !== 0x30) throw new Error('tbsCertList 应为 SEQUENCE');
    var kids = tbs.children;
    var idx = 0;
    var version = 1;
    if (kids[idx] && kids[idx].tagFirst === 0xA0) {
        var vc = crlContent(kids[idx].children[0]);
        version = (vc.length ? vc[0] : 0) + 1;
        idx++;
    }
    var sigAlgText = '—';
    if (kids[idx] && kids[idx].tagFirst === 0x30) {
        var algOid = asn1DecodeOid(crlContent(kids[idx].children[0]));
        sigAlgText = asn1OidName(algOid) || algOid;
        idx++;
    }
    var issuer = crlFormatDn(kids[idx]);
    idx++;
    var thisUpdate = asn1FormatTime(crlContent(kids[idx]));
    idx++;
    var nextUpdate = null;
    if (kids[idx] && (kids[idx].tagFirst === 0x17 || kids[idx].tagFirst === 0x18)) {
        nextUpdate = asn1FormatTime(crlContent(kids[idx]));
        idx++;
    }
    var revoked = [];
    if (kids[idx] && kids[idx].tagFirst === 0xA0) {
        var revSeq = kids[idx].children[0]; // SEQUENCE OF 撤销条目
        revSeq.children.forEach(function (entry) {
            var serialHex = crlBytesToHex(crlContent(entry.children[0])).toUpperCase();
            var date = asn1FormatTime(crlContent(entry.children[1]));
            var reason = '未指定';
            // 条目扩展 [0]：找 reasonCode（2.5.840.113549.1.9.21）
            if (entry.children.length > 2 && entry.children[2].tagFirst === 0xA0) {
                var extSeq = entry.children[2].children[0];
                extSeq.children.forEach(function (ext) {
                    var oid = asn1DecodeOid(crlContent(ext.children[0]));
                    if (oid === '2.5.840.113549.1.9.21' && ext.children.length > 2) {
                        var vn = ext.children[ext.children.length - 1];
                        var c = crlContent(vn);
                        // extnValue OCTET STRING 内嵌 ENUMERATED
                        var inner = vn.tagFirst === 0x04 ? crlContent(vn) : c;
                        if (inner.length > 0 && inner[0] === 0x0A && inner.length >= 2) {
                            reason = CRL_REASONS[inner[1]] || ('未知码 ' + inner[1]);
                        }
                    }
                });
            }
            revoked.push({ serial: serialHex, date: date, reason: reason });
        });
        idx++;
    }
    var crlNumber = null;
    if (kids[idx] && kids[idx].tagFirst === 0xA0) {
        // CRL 扩展：找 crlNumber（2.5.29.20）
        var extAll = kids[idx].children[0];
        extAll.children.forEach(function (ext) {
            var oid = asn1DecodeOid(crlContent(ext.children[0]));
            if (oid === '2.5.29.20' && ext.children.length > 2) {
                var vn = ext.children[ext.children.length - 1];
                var inner = vn.tagFirst === 0x04 ? crlContent(vn) : crlContent(vn);
                // INTEGER → 十进制
                var v = 0n;
                for (var bi = 0; bi < inner.length; bi++) v = v * 256n + BigInt(inner[bi]);
                crlNumber = v.toString(10);
            }
        });
    }
    var outerSig = '—';
    if (root.children[1] && root.children[1].tagFirst === 0x30) {
        var oAlgOid = asn1DecodeOid(crlContent(root.children[1].children[0]));
        outerSig = asn1OidName(oAlgOid) || oAlgOid;
    }
    return {
        version: 'V' + version,
        sigAlgText: sigAlgText,
        outerSigText: outerSig,
        issuer: issuer,
        thisUpdate: thisUpdate,
        nextUpdate: nextUpdate,
        crlNumber: crlNumber,
        revokedCount: revoked.length,
        revoked: revoked
    };
}

function crlBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

// 主流程：textarea Hex/PEM 优先，否则文件
function crlRun() {
    var outEl = document.getElementById('crl-out');
    var raw = document.getElementById('crl-in').value.trim();
    var f = document.getElementById('crl-file').files[0];
    var text = raw;
    var name = '粘贴内容';
    var p = f ? f.arrayBuffer().then(function (buf) {
        text = new TextDecoder('latin1').decode(new Uint8Array(buf));
        name = f.name;
        return null;
    }) : Promise.resolve(null);
    p.then(function () {
        if (!text) throw new Error('请粘贴 CRL 内容或选择 CRL 文件');
        // PEM/杂混 → DER：定位 base64 块
        var bytes;
        var b64Match = text.match(/-----BEGIN[\s\S]*?-----([A-Za-z0-9+/=\s]+)-----END/);
        if (b64Match) {
            var bin = atob(b64Match[1].replace(/\s+/g, ''));
            bytes = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        } else {
            var hex = text.replace(/0[xX]/g, '').replace(/[\s:]+/g, '');
            if (!/^[0-9a-fA-F]+$/.test(hex)) throw new Error('内容既不是 PEM 也不是 Hex');
            if (hex.length % 2 === 1) hex = '0' + hex;
            bytes = new Uint8Array(hex.length / 2);
            for (var j = 0; j < bytes.length; j++) bytes[j] = parseInt(hex.substr(j * 2, 2), 16);
        }
        var parsed = crlParse(bytes);
        // DOM 渲染
        outEl.innerHTML = '';
        function row(label, value) {
            var d1 = document.createElement('div');
            var b1 = document.createElement('b');
            b1.textContent = label + '：';
            d1.appendChild(b1);
            d1.appendChild(document.createTextNode(value));
            outEl.appendChild(d1);
        }
        row('CRL 版本', parsed.version);
        row('签名算法', parsed.sigAlgText + ' / 外层：' + parsed.outerSigText);
        row('签发者', parsed.issuer);
        row('本次更新（thisUpdate）', parsed.thisUpdate);
        row('下次更新（nextUpdate）', parsed.nextUpdate || '（未设置）');
        if (parsed.crlNumber) row('CRL 编号', parsed.crlNumber);
        row('撤销条目数', parsed.revokedCount);
        if (parsed.revoked.length) {
            var title = document.createElement('div');
            title.style.marginTop = '8px';
            title.textContent = '撤销证书列表：';
            outEl.appendChild(title);
            parsed.revoked.forEach(function (rv, i) {
                var box = document.createElement('div');
                box.style.cssText = 'margin-bottom:6px;padding:6px 10px;background:#f8f9fa;border-left:3px solid #c0392b;border-radius:4px;';
                var line = document.createElement('div');
                line.style.fontFamily = 'Consolas,monospace';
                line.style.wordBreak = 'break-all';
                line.textContent = (i + 1) + '. 序列号 0x' + rv.serial;
                var d2 = document.createElement('div');
                d2.style.cssText = 'color:#868e96;font-size:12px;';
                d2.textContent = '撤销日期：' + rv.date + '　原因：' + rv.reason;
                box.appendChild(line);
                box.appendChild(d2);
                outEl.appendChild(box);
            });
        }
        showNotification('CRL 解析完成：' + parsed.revokedCount + ' 条撤销记录');
    }).catch(function (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    });
}

function crlClear() {
    document.getElementById('crl-in').value = '';
    document.getElementById('crl-file').value = '';
    document.getElementById('crl-out').textContent = '粘贴 CRL 或选择文件后点击解析';
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.crlParse = crlParse;
}
