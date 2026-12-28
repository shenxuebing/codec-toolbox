'use strict';

// ---------------- 密码分析与攻击 · SM2 签名攻击演示（page-signattack） ----------------
// SM2 签名随机数缺陷的代数恢复演示，六种攻击共用同一条核心恒等式。
// SM2 签名方程（GB/T 32918.2）：r = (e + x1) mod n，x1 = x([k]·G)；
//   s = (k − r·d)·(1+d)⁻¹ mod n  ⇔  k = s + d·(r+s) mod n …… (★)
// 六种攻击均由 (★) 推出（全部 BigInt mod n，除法用扩展欧几里得模逆）：
//   ① k 复用：d = (s2−s1)·[(r1+s1)−(r2+s2)]⁻¹
//   ② k 线性 k2 = a·k1 + b：d = (a·s1 + b − s2)·[(r2+s2) − a·(r1+s1)]⁻¹
//   ③ 已知 k 单签名：d = (k − s)·(r+s)⁻¹
//   ④ 已知 r,s,d 反推 k：k = s + d·(r+s)
//   ⑤ 已知 r,s,d 反推 e：x1 = x([k]·G)，e = (r − x1) mod n（SM2 曲线下可叠加 ZA 摘要复核）
//   ⑥ 协同两半私钥 d = d1+d2：先由 ③ 得完整 d，再 d2 = (d − d1) mod n
// 曲线下拉：SM2（默认）/ secp256k1 / P-256，参数为标准常量，运算前做曲线方程校验
// （G 在曲线上）；本页签名为 SM2 方程（可作用于任意素域曲线），焦点在随机数缺陷本身。
// 依赖：js/app.js（showNotification）；攻击⑤摘要复核用 js/sm2curve.js 的 sm2cComputeZa
// 与 smCrypto.sm3（仅 SM2 曲线时）。.auto/test-sga.js 做三组随机数据恢复对拍。

// ---------------- 曲线参数库（标准常量） ----------------

var SGA_CURVES = {
    sm2: {
        label: 'SM2（sm2p256v1）',
        p: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFFn,
        a: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFCn,
        b: 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93n,
        n: 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123n,
        gx: 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7n,
        gy: 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0n
    },
    secp256k1: {
        label: 'secp256k1',
        p: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn,
        a: 0n,
        b: 7n,
        n: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n,
        gx: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
        gy: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n
    },
    p256: {
        label: 'P-256（secp256r1）',
        p: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn,
        a: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFCn,
        b: 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn,
        n: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n,
        gx: 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296n,
        gy: 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5n
    }
};

// ---------------- 通用数学（BigInt，模 n / 模 p） ----------------

// 取单选组当前选中值
function sgaGetRadio(name) {
    var checked = document.querySelector('input[name="' + name + '"]:checked');
    return checked ? checked.value : null;
}

// 归一化到 [0, m)
function sgaNorm(x, m) {
    return ((x % m) + m) % m;
}

// 模逆（扩展欧几里得）：a·x ≡ 1 (mod m)
function sgaModInv(a, m) {
    a = sgaNorm(a, m);
    if (a === 0n) throw new Error('模逆不存在：a ≡ 0');
    var old_r = a, r = m, old_s = 1n, s = 0n;
    while (r !== 0n) {
        var q = old_r / r;
        var t = old_r - q * r; old_r = r; r = t;
        t = old_s - q * s; old_s = s; s = t;
    }
    if (old_r !== 1n) throw new Error('模逆不存在：gcd ≠ 1');
    return sgaNorm(old_s, m);
}

// 无穷远点
function sgaIsInf(P) { return !P || P.inf; }

// 点加（仿射坐标，含无穷远点与垂直线特判）
function sgaAdd(c, P, Q) {
    if (sgaIsInf(P)) return Q;
    if (sgaIsInf(Q)) return P;
    if (P.x === Q.x) {
        if (sgaNorm(P.y + Q.y, c.p) === 0n) return { inf: true, x: 0n, y: 0n };
        return sgaDouble(c, P);
    }
    var lam = sgaNorm((Q.y - P.y) * sgaModInv(Q.x - P.x, c.p), c.p);
    var x3 = sgaNorm(lam * lam - P.x - Q.x, c.p);
    var y3 = sgaNorm(lam * (P.x - x3) - P.y, c.p);
    return { inf: false, x: x3, y: y3 };
}

// 点倍
function sgaDouble(c, P) {
    if (sgaIsInf(P) || P.y === 0n) return { inf: true, x: 0n, y: 0n };
    var lam = sgaNorm((3n * P.x * P.x + c.a) * sgaModInv(2n * P.y, c.p), c.p);
    var x3 = sgaNorm(lam * lam - 2n * P.x, c.p);
    var y3 = sgaNorm(lam * (P.x - x3) - P.y, c.p);
    return { inf: false, x: x3, y: y3 };
}

// 标量乘（双重加法）
function sgaMul(k, c, P) {
    var kk = sgaNorm(k, c.n);
    var R0 = { inf: true, x: 0n, y: 0n }, R1 = P;
    var bits = kk.toString(2);
    for (var i = 0; i < bits.length; i++) {
        if (bits[i] === '0') { R1 = sgaAdd(c, R0, R1); R0 = sgaDouble(c, R0); }
        else { R0 = sgaAdd(c, R0, R1); R1 = sgaDouble(c, R1); }
    }
    return R0;
}

// 曲线方程校验：y² ≡ x³ + ax + b (mod p)
function sgaOnCurve(c, P) {
    if (sgaIsInf(P)) return true;
    return sgaNorm(P.y * P.y, c.p) === sgaNorm((P.x * P.x % c.p) * P.x + c.a * P.x + c.b, c.p);
}

// 基点 G
function sgaBasePoint(c) {
    var G = { inf: false, x: c.gx, y: c.gy };
    if (!sgaOnCurve(c, G)) throw new Error('基点 G 不在所选曲线上（曲线参数校验失败）');
    return G;
}

// Hex 清洗与解析（去 0x 前缀 / 空白 / 分隔符）
function sgaCleanHex(s) {
    return String(s == null ? '' : s).replace(/[\s:,]/g, '').replace(/^0x/i, '').toLowerCase();
}
function sgaHexToBig(text, what) {
    var s = sgaCleanHex(text);
    if (!s) throw new Error('请输入' + what + '（Hex）');
    if (!/^[0-9a-f]+$/.test(s)) throw new Error(what + '不是合法的 Hex 字符串');
    return BigInt('0x' + s);
}
// BigInt → 定长 Hex（默认 32 字节，签名/私钥/摘要习惯 64 位）
function sgaBigToHex(b, bytes) {
    return sgaNorm(b, 1n << BigInt(8 * (bytes || 32))).toString(16).padStart((bytes || 32) * 2, '0');
}
// 解析标量并校验范围 [1, n-1]（e 允许 0，单独放宽）
function sgaScalar(text, c, what, allowZero) {
    var v = sgaHexToBig(text, what);
    var hi = allowZero ? c.n - 1n : c.n;
    if (v < (allowZero ? 0n : 1n) || v > hi) {
        throw new Error(what + '须在 [' + (allowZero ? '0' : '1') + ', n-1] 范围内（当前曲线 n=' + c.n.toString(16) + '）');
    }
    return v;
}

// 随机标量（crypto.getRandomValues，拒绝采样到 [1, n-1]）
function sgaRandScalar(c) {
    for (var i = 0; i < 64; i++) {
        var buf = new Uint8Array(32);
        crypto.getRandomValues(buf);
        var hex = '';
        for (var j = 0; j < 32; j++) hex += (buf[j] < 16 ? '0' : '') + buf[j].toString(16);
        var v = BigInt('0x' + hex) % c.n;
        if (v >= 1n) return v;
    }
    throw new Error('随机标量生成失败');
}

// ---------------- SM2 签名方程（正向，供生成示例数据 / 自检） ----------------

// 正向签名：r = (e + x1) mod n，s = (k − r·d)·(1+d)⁻¹ mod n；无效分量返回 null 由调用方换 k 重试
function sgaSignSm2(c, d, k, e) {
    var G = sgaBasePoint(c);
    var x1 = sgaMul(k, c, G).x;
    var r = sgaNorm(e + x1, c.n);
    if (r === 0n) return null;
    if (sgaNorm(r + k, c.n) === 0n) return null;
    var s = sgaNorm((k - r * d) * sgaModInv(1n + d, c.n), c.n);
    if (s === 0n) return null;
    return { r: r, s: s, x1: x1 };
}

// 带重试的完整签名生成（生成示例数据用）
function sgaSignRetry(c, d, k, e) {
    for (var t = 0; t < 64; t++) {
        var sig = sgaSignSm2(c, d, k, e);
        if (sig) return sig;
        k = sgaRandScalar(c); // r/s 命中禁用值时换 k 重签
    }
    throw new Error('签名生成失败（连续 64 次 k 均命中禁用值），请重试');
}

// ---------------- 六种攻击核心（纯函数，Node 可对拍） ----------------

// (★) 的统一正向复算：由 (r, s, d) 求 k —— 攻击④本体，也是其余攻击的一致性自检基础
function sgaRecoverK(c, r, s, d) {
    return sgaNorm(s + d * sgaNorm(r + s, c.n), c.n);
}

// 一致性自检：由 (r, d, k) 正向复算 s，比对输入 s
function sgaCheckS(c, r, s, d, k) {
    var s2 = sgaNorm((k - r * d) * sgaModInv(1n + d, c.n), c.n);
    return s2 === sgaNorm(s, c.n);
}

// ① k 复用：两条签名共用同一 k（可不同消息）⇒ d = (s2−s1)·[(r1+s1)−(r2+s2)]⁻¹
function sgaAttack1(c, r1, s1, r2, s2) {
    var den = sgaNorm(sgaNorm(r1 + s1, c.n) - sgaNorm(r2 + s2, c.n), c.n);
    if (den === 0n) throw new Error('分母 (r1+s1)−(r2+s2) ≡ 0 mod n，方程退化——若两条签名完全相同（同消息同 k），可直接检出复用但无法解出 d');
    var d = sgaNorm((s2 - s1) * sgaModInv(den, c.n), c.n);
    var k1 = sgaRecoverK(c, r1, s1, d);
    var k2 = sgaRecoverK(c, r2, s2, d);
    return { d: d, k: k1, consistent: k1 === k2 && sgaCheckS(c, r1, s1, d, k1) };
}

// ② k 线性关系 k2 = a·k1 + b (mod n) ⇒ d = (a·s1 + b − s2)·[(r2+s2) − a·(r1+s1)]⁻¹
function sgaAttack2(c, r1, s1, r2, s2, a, b) {
    var den = sgaNorm(sgaNorm(r2 + s2, c.n) - a * sgaNorm(r1 + s1, c.n), c.n);
    if (den === 0n) throw new Error('分母 (r2+s2) − a·(r1+s1) ≡ 0 mod n，方程退化，无法解出 d');
    var num = sgaNorm(a * sgaNorm(s1, c.n) + b - s2, c.n);
    var d = sgaNorm(num * sgaModInv(den, c.n), c.n);
    var k1 = sgaRecoverK(c, r1, s1, d);
    var k2 = sgaRecoverK(c, r2, s2, d);
    return { d: d, k1: k1, k2: k2, consistent: k2 === sgaNorm(a * k1 + b, c.n) && sgaCheckS(c, r1, s1, d, k1) };
}

// ③ 已知 k 与单条签名 ⇒ d = (k − s)·(r+s)⁻¹
function sgaAttack3(c, r, s, k) {
    var den = sgaNorm(r + s, c.n);
    if (den === 0n) throw new Error('r + s ≡ 0 mod n，方程退化，无法解出 d');
    var d = sgaNorm((k - s) * sgaModInv(den, c.n), c.n);
    return { d: d, consistent: sgaCheckS(c, r, s, d, k) };
}

// ④ 已知 r,s,d 反推 k：k = s + d·(r+s) mod n
function sgaAttack4(c, r, s, d) {
    var k = sgaRecoverK(c, r, s, d);
    return { k: k, consistent: sgaCheckS(c, r, s, d, k) };
}

// ⑤ 已知 r,s,d 反推 e（消息摘要关联）：x1 = x([k]·G)，e = (r − x1) mod n
function sgaAttack5(c, r, s, d) {
    var k = sgaRecoverK(c, r, s, d);
    var G = sgaBasePoint(c);
    var x1 = sgaMul(k, c, G).x;
    var e = sgaNorm(r - x1, c.n);
    return { k: k, x1: x1, e: e, consistent: sgaNorm(e + x1, c.n) === sgaNorm(r, c.n) && sgaCheckS(c, r, s, d, k) };
}

// ⑥ 协同两半私钥（d = d1 + d2 mod n）：已知 (r,s,k,d1) → 完整 d 同③，d2 = (d − d1) mod n。
//    注：仅凭 (r,s,d1) 时方程含 k、d2 两个未知数（欠定），必须叠加随机数 k 已知这一前提。
function sgaAttack6(c, r, s, k, d1) {
    var res3 = sgaAttack3(c, r, s, k);
    var d = res3.d;
    var d2 = sgaNorm(d - d1, c.n);
    return { d: d, d2: d2, consistent: res3.consistent && sgaNorm(d1 + d2, c.n) === d };
}

// ---------------- 页面交互 ----------------

function sgaCurveOf(id) {
    var val = document.getElementById(id).value;
    return SGA_CURVES[val];
}

function sgaOut(id, html) {
    document.getElementById(id).innerHTML = html;
}
function sgaFail(id, msg) {
    sgaOut(id, '<div style="color:#d9534f;">❌ ' + msg + '</div>');
    showNotification(msg);
}
function sgaSetVals(prefix, map) {
    Object.keys(map).forEach(function (key) {
        document.getElementById(prefix + key).value = map[key];
    });
}
function sgaHexField(b) {
    return sgaBigToHex(b, 32);
}

// 恢复结果统一渲染：d（或 k / e / d2）+ 一致性自检徽标
function sgaRender(out, title, pairs, consistent) {
    var html = '<div style="font-family:Consolas,monospace;font-size:13px;word-break:break-all;">';
    html += '<b style="color:' + (consistent ? '#2f855a;' : '#d9534f;') + '">'
        + (consistent ? '✅ ' : '❌ ') + title + (consistent ? '' : '（一致性自检未通过，输入数据可能有误）') + '</b><br>';
    pairs.forEach(function (p) {
        html += '<b>' + p[0] + ' = 0x' + p[1] + '</b><br>';
    });
    html += '</div>';
    sgaOut(out, html);
    showNotification(consistent ? title : '一致性自检未通过');
}

// ① k 复用
function sgaRun1() {
    try {
        var c = sgaCurveOf('sga1-curve');
        var r1 = sgaScalar(document.getElementById('sga1-r1').value, c, 'r1');
        var s1 = sgaScalar(document.getElementById('sga1-s1').value, c, 's1');
        var r2 = sgaScalar(document.getElementById('sga1-r2').value, c, 'r2');
        var s2 = sgaScalar(document.getElementById('sga1-s2').value, c, 's2');
        var res = sgaAttack1(c, r1, s1, r2, s2);
        sgaRender('sga1-out', '攻击成功：私钥已恢复',
            [['d', sgaHexField(res.d)], ['共用 k', sgaHexField(res.k)]], res.consistent);
    } catch (e) {
        sgaFail('sga1-out', e.message || e);
    }
}
function sgaGen1() {
    try {
        var c = sgaCurveOf('sga1-curve');
        var d = sgaRandScalar(c);
        var k = sgaRandScalar(c); // 弱点：两条签名共用同一 k
        var sig1 = sgaSignRetry(c, d, k, sgaRandScalar(c));
        var sig2 = sgaSignRetry(c, d, k, sgaRandScalar(c));
        sgaSetVals('sga1-', { r1: sgaHexField(sig1.r), s1: sgaHexField(sig1.s), r2: sgaHexField(sig2.r), s2: sgaHexField(sig2.s) });
        sgaOut('sga1-out', '已生成同 k 双签示例数据（不同消息摘要），点击「攻击推导」恢复 d');
    } catch (e) {
        sgaFail('sga1-out', e.message || e);
    }
}
function sgaClear1() {
    sgaSetVals('sga1-', { r1: '', s1: '', r2: '', s2: '' });
    sgaOut('sga1-out', '输入两条签名后点击「攻击推导」，或点击「生成示例数据」');
}

// ② k 线性关系
function sgaRun2() {
    try {
        var c = sgaCurveOf('sga2-curve');
        var r1 = sgaScalar(document.getElementById('sga2-r1').value, c, 'r1');
        var s1 = sgaScalar(document.getElementById('sga2-s1').value, c, 's1');
        var r2 = sgaScalar(document.getElementById('sga2-r2').value, c, 'r2');
        var s2 = sgaScalar(document.getElementById('sga2-s2').value, c, 's2');
        var a = sgaScalar(document.getElementById('sga2-a').value, c, '系数 a');
        var b = sgaScalar(document.getElementById('sga2-b').value, c, '系数 b', true);
        var res = sgaAttack2(c, r1, s1, r2, s2, a, b);
        sgaRender('sga2-out', '攻击成功：私钥已恢复',
            [['d', sgaHexField(res.d)], ['k1', sgaHexField(res.k1)], ['k2', sgaHexField(res.k2)]], res.consistent);
    } catch (e) {
        sgaFail('sga2-out', e.message || e);
    }
}
function sgaGen2() {
    try {
        var c = sgaCurveOf('sga2-curve');
        var a = 1n + sgaRandScalar(c) % (c.n - 2n);
        var b = sgaRandScalar(c);
        var d = sgaRandScalar(c);
        var k1 = sgaRandScalar(c);
        var k2 = sgaNorm(a * k1 + b, c.n); // 弱点：k2 = a·k1 + b
        if (k2 === 0n) throw new Error('k2 ≡ 0，请重新生成');
        var sig1 = sgaSignRetry(c, d, k1, sgaRandScalar(c));
        var sig2 = sgaSignRetry(c, d, k2, sgaRandScalar(c));
        sgaSetVals('sga2-', {
            r1: sgaHexField(sig1.r), s1: sgaHexField(sig1.s),
            r2: sgaHexField(sig2.r), s2: sgaHexField(sig2.s),
            a: sgaHexField(a), b: sgaHexField(b)
        });
        sgaOut('sga2-out', '已生成 k2 = a·k1 + b 示例数据，点击「攻击推导」恢复 d');
    } catch (e) {
        sgaFail('sga2-out', e.message || e);
    }
}
function sgaClear2() {
    sgaSetVals('sga2-', { r1: '', s1: '', r2: '', s2: '', a: '', b: '' });
    sgaOut('sga2-out', '输入两组签名与系数 a、b 后点击「攻击推导」');
}

// ③ 已知 k 单签名
function sgaRun3() {
    try {
        var c = sgaCurveOf('sga3-curve');
        var r = sgaScalar(document.getElementById('sga3-r').value, c, 'r');
        var s = sgaScalar(document.getElementById('sga3-s').value, c, 's');
        var k = sgaScalar(document.getElementById('sga3-k').value, c, 'k');
        var res = sgaAttack3(c, r, s, k);
        sgaRender('sga3-out', '攻击成功：私钥已恢复', [['d', sgaHexField(res.d)]], res.consistent);
    } catch (e) {
        sgaFail('sga3-out', e.message || e);
    }
}
function sgaGen3() {
    try {
        var c = sgaCurveOf('sga3-curve');
        var d = sgaRandScalar(c);
        var k = sgaRandScalar(c); // 弱点：随机数 k 泄漏
        var sig = sgaSignRetry(c, d, k, sgaRandScalar(c));
        sgaSetVals('sga3-', { r: sgaHexField(sig.r), s: sgaHexField(sig.s), k: sgaHexField(k) });
        sgaOut('sga3-out', '已生成含已知 k 的签名示例，点击「攻击推导」恢复 d');
    } catch (e) {
        sgaFail('sga3-out', e.message || e);
    }
}
function sgaClear3() {
    sgaSetVals('sga3-', { r: '', s: '', k: '' });
    sgaOut('sga3-out', '输入 r、s、k 后点击「攻击推导」');
}

// ④ 已知 r,s,d 反推 k
function sgaRun4() {
    try {
        var c = sgaCurveOf('sga4-curve');
        var r = sgaScalar(document.getElementById('sga4-r').value, c, 'r');
        var s = sgaScalar(document.getElementById('sga4-s').value, c, 's');
        var d = sgaScalar(document.getElementById('sga4-d').value, c, 'd');
        var res = sgaAttack4(c, r, s, d);
        sgaRender('sga4-out', '反推成功：随机数已恢复', [['k', sgaHexField(res.k)]], res.consistent);
    } catch (e) {
        sgaFail('sga4-out', e.message || e);
    }
}
function sgaGen4() {
    try {
        var c = sgaCurveOf('sga4-curve');
        var d = sgaRandScalar(c);
        var k = sgaRandScalar(c);
        var sig = sgaSignRetry(c, d, k, sgaRandScalar(c));
        sgaSetVals('sga4-', { r: sgaHexField(sig.r), s: sgaHexField(sig.s), d: sgaHexField(d) });
        sgaOut('sga4-out', '已生成签名与私钥示例（k 未填入），点击「反推 k」');
    } catch (e) {
        sgaFail('sga4-out', e.message || e);
    }
}
function sgaClear4() {
    sgaSetVals('sga4-', { r: '', s: '', d: '' });
    sgaOut('sga4-out', '输入 r、s、d 后点击「反推 k」');
}

// ⑤ 已知 r,s,d 反推 e（可选 SM2 摘要复核）
function sgaRun5() {
    try {
        var curveKey = document.getElementById('sga5-curve').value;
        var c = SGA_CURVES[curveKey];
        var r = sgaScalar(document.getElementById('sga5-r').value, c, 'r');
        var s = sgaScalar(document.getElementById('sga5-s').value, c, 's');
        var d = sgaScalar(document.getElementById('sga5-d').value, c, 'd');
        var res = sgaAttack5(c, r, s, d);
        var html = '<div style="font-family:Consolas,monospace;font-size:13px;word-break:break-all;">';
        html += '<b style="color:' + (res.consistent ? '#2f855a;' : '#d9534f;') + '">'
            + (res.consistent ? '✅' : '❌') + ' 反推成功：e = 0x' + sgaHexField(res.e)
            + (res.consistent ? '' : '（一致性自检未通过）') + '</b><br>';
        html += '<b>k = 0x' + sgaHexField(res.k) + '</b><br>';
        html += '<b>x1 = 0x' + sgaBigToHex(res.x1, 32) + '</b><br>';
        html += '<span style="color:#6c757d;">关系：e = (r − x1) mod n，x1 = x([k]·G)；e 即消息摘要 SM3(ZA‖M) 的整数值——'
            + '知道 d 与签名即可反查被签消息的摘要指纹。</span>';
        // 可选：SM2 曲线下用公钥 + 消息做 ZA 摘要复核与完整验签
        var pubText = sgaCleanHex(document.getElementById('sga5-pub').value);
        var msgText = document.getElementById('sga5-msg').value;
        if (pubText || msgText) {
            if (curveKey !== 'sm2') {
                html += '<br><span style="color:#b7791f;">ZA 摘要复核与国标验签仅支持 SM2 曲线（secp256k1/P-256 无国标 ZA 预处理）。</span>';
            } else if (pubText.length !== 130 && pubText.length !== 128) {
                html += '<br><span style="color:#b7791f;">公钥应为 04 开头 130 位 Hex（或 128 位 x‖y），已跳过复核。</span>';
            } else if (!msgText) {
                html += '<br><span style="color:#b7791f;">已填公钥但未填消息，跳过摘要复核。</span>';
            } else {
                try {
                    if (typeof smCrypto === 'undefined') throw new Error('sm-crypto 未加载');
                    var P = sm2cHexToPoint(pubText);
                    var userId = document.getElementById('sga5-userid').value || '1234567812345678';
                    var za = sm2cComputeZa(userId, P.x, P.y);
                    var msgBytes = Array.prototype.slice.call(new TextEncoder().encode(msgText));
                    var digestHex = smCrypto.sm3(za.match(/.{2}/g).map(function (h) { return parseInt(h, 16); }).concat(msgBytes));
                    var eDigest = BigInt('0x' + digestHex);
                    var match = sgaNorm(eDigest, c.n) === res.e;
                    var sigHex = sgaHexField(r) + sgaHexField(s);
                    var verifyOk = smCrypto.sm2.doVerifySignature(msgBytes, sigHex, '04' + sgaBigToHex(P.x, 32) + sgaBigToHex(P.y, 32),
                        { hash: true, der: false, userId: userId });
                    html += '<br><b style="color:' + (match ? '#2f855a;' : '#d9534f;') + '">'
                        + (match ? '摘要复核 ✓' : '摘要复核 ✗') + '：SM3(ZA‖M) = 0x' + digestHex + '</b>';
                    html += '<br><b style="color:' + (verifyOk ? '#2f855a;' : '#d9534f;') + '">'
                        + (verifyOk ? '国标验签 ✓' : '国标验签 ✗') + '：该 (r,s) 确为公钥对消息的有效签名</b>';
                } catch (e2) {
                    html += '<br><span style="color:#b7791f;">复核未完成：' + (e2.message || e2) + '</span>';
                }
            }
        }
        html += '</div>';
        sgaOut('sga5-out', html);
        showNotification(res.consistent ? '反推成功：e 已恢复' : '一致性自检未通过');
    } catch (e) {
        sgaFail('sga5-out', e.message || e);
    }
}
function sgaGen5() {
    try {
        var curveKey = document.getElementById('sga5-curve').value;
        var c = SGA_CURVES[curveKey];
        var d = sgaRandScalar(c);
        var k = sgaRandScalar(c);
        var e;
        if (curveKey === 'sm2' && typeof smCrypto !== 'undefined' && smCrypto.sm3) {
            // SM2：走真实摘要路径，e = SM3(ZA‖M)，公钥与消息一并填入供复核
            var msg = 'signattack 演示消息：随机数缺陷让摘要与私钥一并暴露 #' + Math.floor(Math.random() * 100000);
            var P = sgaMul(d, c, sgaBasePoint(c));
            var pubHex = '04' + sgaBigToHex(P.x, 32) + sgaBigToHex(P.y, 32);
            var za = sm2cComputeZa('1234567812345678', P.x, P.y);
            var zaBytes = za.match(/.{2}/g).map(function (h) { return parseInt(h, 16); });
            var msgBytes = Array.prototype.slice.call(new TextEncoder().encode(msg));
            e = BigInt('0x' + smCrypto.sm3(zaBytes.concat(msgBytes)));
            document.getElementById('sga5-pub').value = pubHex;
            document.getElementById('sga5-msg').value = msg;
            document.getElementById('sga5-userid').value = '1234567812345678';
        } else {
            e = sgaRandScalar(c);
            document.getElementById('sga5-pub').value = '';
            document.getElementById('sga5-msg').value = '';
            document.getElementById('sga5-userid').value = '';
        }
        var sig = sgaSignRetry(c, d, k, e);
        sgaSetVals('sga5-', { r: sgaHexField(sig.r), s: sgaHexField(sig.s), d: sgaHexField(d) });
        sgaOut('sga5-out', '已生成签名示例（曲线为 SM2 时附公钥与消息），点击「反推 e」');
    } catch (e3) {
        sgaFail('sga5-out', e3.message || e3);
    }
}
function sgaClear5() {
    sgaSetVals('sga5-', { r: '', s: '', d: '', pub: '', msg: '', userid: '' });
    sgaOut('sga5-out', '输入 r、s、d 后点击「反推 e」；可选填公钥与消息做摘要复核');
}

// ⑥ 协同两半私钥
function sgaRun6() {
    try {
        var c = sgaCurveOf('sga6-curve');
        var r = sgaScalar(document.getElementById('sga6-r').value, c, 'r');
        var s = sgaScalar(document.getElementById('sga6-s').value, c, 's');
        var k = sgaScalar(document.getElementById('sga6-k').value, c, 'k');
        var d1 = sgaScalar(document.getElementById('sga6-d1').value, c, 'd1');
        var res = sgaAttack6(c, r, s, k, d1);
        sgaRender('sga6-out', '攻击成功：另一半私钥已恢复',
            [['完整 d', sgaHexField(res.d)], ['d2 = d − d1', sgaHexField(res.d2)]], res.consistent);
    } catch (e) {
        sgaFail('sga6-out', e.message || e);
    }
}
function sgaGen6() {
    try {
        var c = sgaCurveOf('sga6-curve');
        var d, d1, d2;
        do {
            d = sgaRandScalar(c);
            d1 = sgaRandScalar(c);
            d2 = sgaNorm(d - d1, c.n);
        } while (d2 === 0n || d1 === 0n);
        var k = sgaRandScalar(c); // 弱点：k 泄漏 + 一半私钥 d1 泄漏
        var sig = sgaSignRetry(c, d, k, sgaRandScalar(c));
        sgaSetVals('sga6-', { r: sgaHexField(sig.r), s: sgaHexField(sig.s), k: sgaHexField(k), d1: sgaHexField(d1) });
        sgaOut('sga6-out', '已生成协同场景示例（d = d1 + d2，泄露 r,s,k,d1），点击「攻击推导」恢复 d2');
    } catch (e) {
        sgaFail('sga6-out', e.message || e);
    }
}
function sgaClear6() {
    sgaSetVals('sga6-', { r: '', s: '', k: '', d1: '' });
    sgaOut('sga6-out', '输入 r、s、k、d1 后点击「攻击推导」');
}
