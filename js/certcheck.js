'use strict';

// ---------------- 密码工具箱 · X.509 合规检查页（page-certcheck） ----------------
// 复用 cert.js 的 certParse 与 asn1.js 的 DER 提取，按密评常见检查项对证书
// 做规则判定，结果分三级：红（高）/ 黄（建议关注）/ 绿（通过）。
// 检查项：有效期、签名哈希强度、公钥算法与长度、密钥用法、基本约束、SAN、版本、序列号长度。
// 渲染全部 DOM API 构建（证书 DN 是外部输入，textContent 防注入）。

function ccReadDer() {
    var f = document.getElementById('cc-file').files[0];
    if (!f) throw new Error('请先选择证书文件（.cer/.crt/.pem/.der）');
    // Blob.arrayBuffer()：现代 API 读文件（与全站 FileReader 封装等效）
    return f.arrayBuffer().then(function (buf) {
        var der = asn1ExtractDerBytes(new Uint8Array(buf), f.name); // PEM/杂混 → 证书 DER
        return der;
    });
}

// 从算法文本提取类别与位数（如 "RSA (2048 位)"）
function ccAlgoKind(algoText) {
    var t = String(algoText || '');
    if (t.indexOf('RSA') === 0) {
        var m = /RSA \((\d+) 位\)/.exec(t);
        return { kind: 'RSA', bits: m ? parseInt(m[1], 10) : 0 };
    }
    if (t.indexOf('SM2') >= 0) return { kind: 'SM2', bits: 256 };
    if (t.indexOf('ECDSA') >= 0 || t.indexOf('ecPublicKey') >= 0) {
        var curveBits = 0;
        if (/P-256|prime256v1|secp256r1/.test(t)) curveBits = 256;
        else if (/P-384|secp384r1/.test(t)) curveBits = 384;
        else if (/P-521|secp521r1/.test(t)) curveBits = 521;
        else if (t.indexOf('192') >= 0) curveBits = 192;
        return { kind: 'ECDSA', bits: curveBits || 256 };
    }
    return { kind: t, bits: 0 };
}

// 规则判定主逻辑（纯函数，Node 可对拍）：certParse 结果 → 规则数组
// level：high=不合规 / warn=建议关注 / pass=通过
function ccCheckRules(parsed) {
    var rules = [];
    function add(level, item, detail) { rules.push({ level: level, item: item, detail: detail }); }

    // ① 有效期
    var v = parsed.validity || {};
    if (v.state === 'expired') {
        add('high', '证书有效期', '已过期——' + v.text + '。过期证书不应再被信任链使用');
    } else if (v.state === 'notyet') {
        add('warn', '证书有效期', v.text);
    } else if (v.state === 'valid') {
        var m = /剩余 (\d+) 天/.exec(v.text || '');
        var days = m ? parseInt(m[1], 10) : 99999;
        if (days <= 30) add('warn', '证书有效期', v.text + '，剩余不足 30 天，应尽快更换');
        else add('pass', '证书有效期', v.text);
    } else {
        add('warn', '证书有效期', '无法解析有效期字段');
    }

    // ② 签名哈希强度
    var hash = String(parsed.sigHash || '—');
    if (hash === 'MD5') add('high', '签名算法', 'MD5 已被证实可构造碰撞（2004 王小云团队），禁止用于签名');
    else if (hash === 'SHA1' || hash === 'SHA-1') add('high', '签名算法', 'SHA-1 已不安全（SHAttered 攻击 2017），CA 自 2016 起停发');
    else if (hash === '—') add('warn', '签名算法', '签名哈希未能识别，请人工确认');
    else add('pass', '签名算法', hash + '（' + parsed.sigAlgText + '）');

    // ③ 公钥算法与长度
    var algo = ccAlgoKind(parsed.spki.algoText);
    if (algo.kind === 'RSA') {
        if (algo.bits < 2048) add('high', '公钥强度', 'RSA ' + algo.bits + ' 位已属不安全范围（NIST 要求 ≥2048），禁止使用');
        else if (algo.bits < 3072) add('warn', '公钥强度', 'RSA 2048 位当前可用，密评建议 ≥3072 或迁移国密 SM2');
        else add('pass', '公钥强度', 'RSA ' + algo.bits + ' 位');
    } else if (algo.kind === 'SM2') {
        add('pass', '公钥强度', 'SM2 256 位（国密推荐，等效 RSA 3072）');
    } else if (algo.kind === 'ECDSA') {
        if (algo.bits < 256) add('high', '公钥强度', 'ECC ' + algo.bits + ' 位低于安全线，建议 ≥256 位（P-256/P-384/SM2）');
        else add('pass', '公钥强度', 'ECC ' + algo.bits + ' 位');
    } else {
        add('warn', '公钥强度', '公钥算法未能识别：' + algo.kind);
    }

    // ④ 密钥用法 / 基本约束 / SAN（从扩展检索）
    var ku = null, bc = null, san = null;
    (parsed.extensions || []).forEach(function (ext) {
        if (ext.oid === '2.5.29.15') ku = ext;
        if (ext.oid === '2.5.29.19') bc = ext;
        if (ext.oid === '2.5.29.17') san = ext;
    });
    var isCA = !!(bc && /CA\s*[:：]?\s*(true|TRUE)/i.test(bc.text || ''));
    if (ku) {
        add('pass', '密钥用法（keyUsage）', ku.text + (ku.critical ? '（critical）' : ''));
        if (isCA && ku.text.indexOf('keyCertSign') === -1) {
            add('high', 'CA 密钥用法', 'basicConstraints 声明 CA:TRUE 但 keyUsage 缺少 keyCertSign——签出的证书会不被校验器接受');
        }
    } else {
        add('warn', '密钥用法（keyUsage）', '未包含 keyUsage 扩展，用途约束缺失');
    }
    if (bc) {
        add('pass', '基本约束（basicConstraints）', bc.text + (bc.critical ? '（critical）' : ''));
    } else {
        add('warn', '基本约束（basicConstraints）', '未包含基本约束，无法区分 CA 与终端证书');
    }
    if (!isCA && !san) {
        add('warn', 'SAN（subjectAltName）', '终端证书未包含 SAN——现代浏览器/客户端只认 SAN 不再回退 CN');
    } else if (san) {
        add('pass', 'SAN（subjectAltName）', san.text);
    }

    // ⑤ 版本
    if (parsed.version === 'V1') {
        add('warn', '证书版本', 'V1 证书不支持扩展（keyUsage/SAN 等无法携带），建议 V3');
    } else {
        add('pass', '证书版本', parsed.version);
    }

    // ⑥ 序列号长度（CA/Browser Forum 要求 ≥64 位熵）
    var hexSerial = String(parsed.serialText || '');
    var hexPart = /0x([0-9A-Fa-f]+)/.exec(hexSerial);
    if (hexPart && hexPart[1].replace(/^0+/, '').length < 16) {
        add('warn', '序列号', '序列号过短（不足 64 位熵），CA/Browser Forum 要求至少 64 位随机');
    } else if (hexPart) {
        add('pass', '序列号', '长度 ' + (hexPart[1].replace(/^0+/, '').length / 2) + ' 字节，符合建议');
    }
    return rules;
}

// 渲染：DOM API 构建（防注入；证书 DN/扩展文本是外部输入）
function ccRender(outEl, parsed, rules) {
    outEl.innerHTML = '';
    var head = document.createElement('div');
    head.style.marginBottom = '12px';
    var subj = document.createElement('div');
    subj.textContent = '证书：' + (parsed.subjectDn || '—');
    var iss = document.createElement('div');
    iss.textContent = '签发者：' + (parsed.issuerDn || '—');
    head.appendChild(subj);
    head.appendChild(iss);
    outEl.appendChild(head);

    var high = 0, warn = 0, pass = 0;
    rules.forEach(function (r) {
        if (r.level === 'high') high++;
        else if (r.level === 'warn') warn++;
        else pass++;
        var mark = r.level === 'high' ? '🔴' : (r.level === 'warn' ? '🟡' : '🟢');
        var color = r.level === 'high' ? '#c0392b' : (r.level === 'warn' ? '#b7791f' : '#2f855a');
        var box = document.createElement('div');
        box.style.marginBottom = '8px';
        box.style.padding = '6px 10px';
        box.style.background = '#f8f9fa';
        box.style.borderLeft = '3px solid ' + color;
        box.style.borderRadius = '4px';
        var title = document.createElement('b');
        title.textContent = mark + ' ' + r.item;
        var detail = document.createElement('div');
        detail.style.color = '#495057';
        detail.style.fontSize = '13px';
        detail.style.marginTop = '2px';
        detail.textContent = r.detail;
        box.appendChild(title);
        box.appendChild(detail);
        outEl.appendChild(box);
    });

    var verdictColor = high > 0 ? '#c0392b' : (warn > 0 ? '#b7791f' : '#2f855a');
    var verdictText = high > 0 ? '存在 ' + high + ' 项高风险问题，不满足密评/现代信任要求'
        : (warn > 0 ? '无高风险问题，但有 ' + warn + ' 项建议关注' : '全部检查项通过');
    var verdict = document.createElement('div');
    verdict.style.marginBottom = '12px';
    verdict.style.fontSize = '15px';
    verdict.style.fontWeight = 'bold';
    verdict.style.color = verdictColor;
    verdict.textContent = verdictText + '（🔴 ' + high + ' / 🟡 ' + warn + ' / 🟢 ' + pass + '）';
    outEl.insertBefore(verdict, outEl.firstChild);
    showNotification('检查完成：🔴 ' + high + ' / 🟡 ' + warn + ' / 🟢 ' + pass);
}

// 主流程
function ccRun() {
    var outEl = document.getElementById('cc-out');
    outEl.textContent = '⏳ 解析与检查中…';
    ccReadDer().then(function (der) {
        var parsed = certParse(der);
        var rules = ccCheckRules(parsed);
        ccRender(outEl, parsed, rules);
    }).catch(function (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    });
}

function ccClear() {
    document.getElementById('cc-file').value = '';
    document.getElementById('cc-out').textContent = '选择证书文件后点击"开始检查"';
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.ccCheckRules = ccCheckRules;
    module.exports.ccAlgoKind = ccAlgoKind;
}
