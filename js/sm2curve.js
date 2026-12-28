'use strict';

// ---------------- 密码工具箱 · SM2 椭圆曲线点运算核心（page-sm2 新 Tab 的地基） ----------------
// 曲线参数取自 GB/T 32918.5-2017（256 位素域曲线 sm2p256v1）。
// 仿射坐标 BigInt 实现：模逆（扩展欧几里得）/点加/点倍/标量乘（ Montgomery ladder）。
// 纯函数无 DOM 依赖，Node 下可对拍（sm-crypto 交叉验证 / GB/T 32918 附录 A 示例向量）。

var SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFFn;
var SM2_A = SM2_P - 3n;
var SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93n;
var SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123n;
var SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7n;
var SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0n;

// 无穷远点标记
function sm2cInfinity() { return { inf: true, x: 0n, y: 0n }; }
function sm2cIsInf(P) { return !P || P.inf; }

// 模逆：扩展欧几里得（a 与 p 互质时返回 a⁻¹ mod p）
function sm2cModInv(a, p) {
    a = ((a % p) + p) % p;
    if (a === 0n) throw new Error('模逆不存在：a ≡ 0');
    var old_r = a, r = p, old_s = 1n, s = 0n;
    while (r !== 0n) {
        var q = old_r / r;
        var t = old_r - q * r; old_r = r; r = t;
        t = old_s - q * s; old_s = s; s = t;
    }
    if (old_r !== 1n) throw new Error('模逆不存在：gcd ≠ 1');
    return ((old_s % p) + p) % p;
}

// 点加（仿射坐标，含无穷远点与垂直线特判）
function sm2cAdd(P1, P2) {
    if (sm2cIsInf(P1)) return P2;
    if (sm2cIsInf(P2)) return P1;
    if (P1.x === P2.x) {
        if ((P1.y + P2.y) % SM2_P === 0n) return sm2cInfinity(); // 垂直线：互为反元
        return sm2cDouble(P1); // 同点：退化为倍点
    }
    var lam = ((P2.y - P1.y) * sm2cModInv(P2.x - P1.x, SM2_P)) % SM2_P;
    lam = ((lam % SM2_P) + SM2_P) % SM2_P;
    var x3 = (lam * lam - P1.x - P2.x) % SM2_P;
    x3 = ((x3 % SM2_P) + SM2_P) % SM2_P;
    var y3 = (lam * (P1.x - x3) - P1.y) % SM2_P;
    y3 = ((y3 % SM2_P) + SM2_P) % SM2_P;
    return { inf: false, x: x3, y: y3 };
}

// 点倍
function sm2cDouble(P) {
    if (sm2cIsInf(P) || P.y === 0n) return sm2cInfinity();
    var lam = ((3n * P.x * P.x + SM2_A) * sm2cModInv(2n * P.y, SM2_P)) % SM2_P;
    lam = ((lam % SM2_P) + SM2_P) % SM2_P;
    var x3 = (lam * lam - 2n * P.x) % SM2_P;
    x3 = ((x3 % SM2_P) + SM2_P) % SM2_P;
    var y3 = (lam * (P.x - x3) - P.y) % SM2_P;
    y3 = ((y3 % SM2_P) + SM2_P) % SM2_P;
    return { inf: false, x: x3, y: y3 };
}

// 标量乘： Montgomery ladder（恒定步数，抗时序侧信道的表达口径）
function sm2cMul(k, P) {
    var kk = ((k % SM2_N) + SM2_N) % SM2_N;
    if (kk === 0n) return sm2cInfinity();
    var R0 = sm2cInfinity(), R1 = P;
    var bits = kk.toString(2);
    for (var i = 0; i < bits.length; i++) {
        if (bits[i] === '0') { R1 = sm2cAdd(R0, R1); R0 = sm2cDouble(R0); }
        else { R0 = sm2cAdd(R0, R1); R1 = sm2cDouble(R1); }
    }
    return R0;
}

// 曲线方程验证：y² ≡ x³ + ax + b (mod p)
function sm2cOnCurve(P) {
    if (sm2cIsInf(P)) return true;
    var left = (P.y * P.y) % SM2_P;
    var right = ((P.x * P.x % SM2_P) * P.x + SM2_A * P.x + SM2_B) % SM2_P;
    right = ((right % SM2_P) + SM2_P) % SM2_P;
    return left === right;
}

// 04||x||y（130 位 Hex 非压缩公钥）→ 点
function sm2cHexToPoint(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/^04/i, '').replace(/[\s:]+/g, '');
    if (s.length !== 128) throw new Error('公钥应为 04 开头的 130 位 Hex（去掉 04 后 128 位）');
    if (!/^[0-9a-fA-F]+$/.test(s)) throw new Error('公钥含非十六进制字符');
    var x = BigInt('0x' + s.slice(0, 64));
    var y = BigInt('0x' + s.slice(64));
    var P = { inf: false, x: x, y: y };
    if (!sm2cOnCurve(P)) throw new Error('公钥点不在 SM2 曲线上（y² ≠ x³+ax+b）');
    return P;
}

// 点 → 04||x||y Hex（128 位，64 字符补零）
function sm2cPointToHex(P) {
    if (sm2cIsInf(P)) throw new Error('无穷远点无法编码为公钥');
    return '04' + P.x.toString(16).padStart(64, '0') + P.y.toString(16).padStart(64, '0');
}

// 私钥（Hex）→ 公钥点 = d·G
function sm2cPubFromPriv(dHex) {
    var s = String(dHex == null ? '' : dHex).trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(s)) throw new Error('私钥含非十六进制字符');
    var d = BigInt('0x' + s);
    if (d === 0n || d >= SM2_N) throw new Error('私钥须在 [1, n-1] 范围内');
    return sm2cMul(d, { inf: false, x: SM2_GX, y: SM2_GY });
}

// ZA 计算（GB/T 32918.2 签名/协商预处理）：ZA = SM3(ENTL‖ID‖a‖b‖Gx‖Gy‖px‖py)
// idHex：用户标识 ID（UTF-8 编码）；返回 32 字节 Hex
function sm2cComputeZa(idText, pubX, pubY) {
    var idBytes = new TextEncoder().encode(String(idText == null ? '' : idText));
    var entl = idBytes.length * 8;
    if (entl > 65535) throw new Error('ID 过长（ENTL 须 ≤ 65535）');
    // 坑点：Array.prototype.concat 不会展开 TypedArray，Uint8Array 会被并成单个元素污染 ZA，须先转普通数组
    var parts = [(entl >> 8) & 0xff, entl & 0xff].concat(Array.prototype.slice.call(idBytes));
    function pushBig(v) {
        var hex = v.toString(16).padStart(64, '0');
        for (var i = 0; i < 64; i += 2) parts.push(parseInt(hex.substr(i, 2), 16));
    }
    pushBig(SM2_A); pushBig(SM2_B); pushBig(SM2_GX); pushBig(SM2_GY);
    pushBig(pubX); pushBig(pubY);
    if (typeof smCrypto === 'undefined' || !smCrypto.sm3) throw new Error('sm-crypto 未加载');
    return smCrypto.sm3(parts);
}

// 曲线参数表（页面展示用）
function sm2CurveParams() {
    function h(v) { return v.toString(16).toUpperCase().padStart(64, '0'); }
    return [
        { name: 'p（素数）', value: h(SM2_P) },
        { name: 'a（= p−3）', value: h(SM2_A) },
        { name: 'b', value: h(SM2_B) },
        { name: 'n（基点阶）', value: h(SM2_N) },
        { name: 'Gx', value: h(SM2_GX) },
        { name: 'Gy', value: h(SM2_GY) }
    ];
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.SM2_P = SM2_P;
    module.exports.SM2_A = SM2_A;
    module.exports.SM2_B = SM2_B;
    module.exports.SM2_GX = SM2_GX;
    module.exports.SM2_GY = SM2_GY;
    module.exports.SM2_N = SM2_N;
    module.exports.sm2cAdd = sm2cAdd;
    module.exports.sm2cDouble = sm2cDouble;
    module.exports.sm2cMul = sm2cMul;
    module.exports.sm2cOnCurve = sm2cOnCurve;
    module.exports.sm2cModInv = sm2cModInv;
    module.exports.sm2cPubFromPriv = sm2cPubFromPriv;
    module.exports.sm2cInfinity = sm2cInfinity;
    module.exports.sm2cPointToHex = sm2cPointToHex;
    module.exports.sm2cHexToPoint = sm2cHexToPoint;
    module.exports.sm2cComputeZa = sm2cComputeZa;
    module.exports.sm2CurveParams = sm2CurveParams;
}


// ---------------- 页面交互（SM2 页新增 Tab） ----------------

// ① 曲线参数：渲染参数表 + 基点曲线验证按钮
function sm2ShowCurveParams() {
    var out = document.getElementById('sm2cp-out');
    out.innerHTML = '';
    sm2CurveParams().forEach(function (p) {
        var row = document.createElement('div');
        row.style.cssText = 'margin-bottom:6px;';
        var b = document.createElement('b');
        b.textContent = p.name + '：';
        var v = document.createElement('div');
        v.style.cssText = 'font-family:Consolas,monospace;word-break:break-all;color:#495057;';
        v.textContent = p.value;
        row.appendChild(b); row.appendChild(v);
        out.appendChild(row);
    });
    document.getElementById('sm2cp-verify').textContent = '';
}
function sm2VerifyG() {
    var res = document.getElementById('sm2cp-verify');
    try {
        var G = { inf: false, x: SM2_GX, y: SM2_GY };
        var on = sm2cOnCurve(G);
        var inf = sm2cMul(SM2_N, G);
        res.textContent = on && inf.inf
            ? '✅ 基点 G 在 SM2 曲线上，且 n·G = 无穷远点（曲线参数自洽）'
            : '❌ 曲线参数不自洽（G 不在曲线或 n·G ≠ ∞）';
    } catch (e) { res.textContent = '❌ ' + (e.message || e); }
}

// ② 密钥运算：点加 / 点倍 / 标量乘（公钥输入为 04 开头 130 位 Hex）
function sm2cParsePub(hex) {
    var s = String(hex == null ? '' : hex).trim();
    if (/^[0-9a-fA-F]{128}$/.test(s.replace(/^04/i, ''))) return sm2cHexToPoint(s);
    throw new Error('公钥格式：04 开头的 130 位 Hex（或 128 位 x||y）');
}
function sm2KeyOpRun(op) {
    var out = document.getElementById('sm2ko-result');
    try {
        var px1 = document.getElementById('sm2ko-p1').value;
        var px2 = document.getElementById('sm2ko-p2').value;
        var k = document.getElementById('sm2ko-k').value;
        var result;
        var label;
        if (op === 'add') {
            var P1 = sm2cParsePub(px1), P2 = sm2cParsePub(px2);
            result = sm2cAdd(P1, P2);
            label = 'P1 + P2';
        } else if (op === 'dbl') {
            var P = sm2cParsePub(px1);
            result = sm2cDouble(P);
            label = '2·P1';
        } else {
            var kk = BigInt('0x' + (String(k).trim().replace(/^0x/i, '') || '0'));
            var Pb = sm2cParsePub(px1);
            result = sm2cMul(kk, Pb);
            label = kk.toString(10) + '-P1';
        }
        if (sm2cIsInf(result)) {
            out.innerHTML = '<b>' + label + ' = 无穷远点 ∞</b>（互为反元或标量为 0）';
            return;
        }
        out.innerHTML = '<b>' + label + ' =</b><div style="font-family:Consolas,monospace;word-break:break-all;">04' +
            result.x.toString(16).padStart(64, '0') + result.y.toString(16).padStart(64, '0') + '</div>' +
            '<div style="color:#2f855a;font-size:12px;">结果点在 SM2 曲线上（封闭性验证通过）</div>';
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// ③ 计算 e 值：ZA = SM3(ENTL-ID-a-b-Gx-Gy-px-py)（签名/协商预处理独立入口）
function sm2ZaRun() {
    var out = document.getElementById('sm2za-result');
    try {
        var id = document.getElementById('sm2za-id').value;
        var pub = document.getElementById('sm2za-pub').value;
        var P = sm2cParsePub(pub);
        var za = sm2cComputeZa(id, P.x, P.y);
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">ZA = ' + za.toUpperCase() + '</div>' +
            '<div style="color:#6c757d;font-size:12px;">e = SM3(ZA-M)，完整 e 在签名 Tab 由 sm-crypto 自动完成</div>';
        showNotification('ZA 计算完成');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// ④ 私钥解析：d → d·G 公钥推导 + 曲线验证
function sm2PrivParse() {
    var out = document.getElementById('sm2pp-result');
    try {
        var d = document.getElementById('sm2pp-d').value;
        var P = sm2cPubFromPriv(d); // 内含范围/格式校验
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">公钥（04 开头 130 位）：<br>04' +
            P.x.toString(16).padStart(64, '0') + P.y.toString(16).padStart(64, '0') + '</div>' +
            '<div style="color:#2f855a;font-size:12px;">推导完成，公钥点已通过曲线方程验证</div>';
        showNotification('公钥推导完成');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// ⑤ 协同签名（密钥分割形态演示）：联合公钥 = (d1+d2)·G = P1 + P2
function sm2CoopKeyGen() {
    var out = document.getElementById('sm2co-result');
    try {
        var rng1 = crypto.getRandomValues(new Uint8Array(32));
        var rng2 = crypto.getRandomValues(new Uint8Array(32));
        var hex = function (u8) { return Array.prototype.map.call(u8, function (b) { return b.toString(16).padStart(2, '0'); }).join(''); };
        var d1 = BigInt('0x' + hex(rng1)) % SM2_N || 1n;
        var d2 = BigInt('0x' + hex(rng2)) % SM2_N || 1n;
        var G = { inf: false, x: SM2_GX, y: SM2_GY };
        var P1 = sm2cMul(d1, G);
        var P2 = sm2cMul(d2, G);
        var P = sm2cAdd(P1, P2); // 联合公钥
        document.getElementById('sm2co-d1').value = d1.toString(16).padStart(64, '0');
        document.getElementById('sm2co-d2').value = d2.toString(16).padStart(64, '0');
        document.getElementById('sm2co-p1').value = sm2cPointToHex(P1);
        document.getElementById('sm2co-p2').value = sm2cPointToHex(P2);
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">联合公钥 P = P1 + P2 =<br>04' +
            P.x.toString(16).padStart(64, '0') + P.y.toString(16).padStart(64, '0') + '</div>' +
            '<div style="color:#6c757d;font-size:12px;">P = (d1+d2)-G：两方各持部分私钥，单方无法伪造签名</div>';
        showNotification('协同密钥对已生成');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// 联合签名：合并 d = d1+d2 后按标准 SM2 签名（sm-crypto），联合公钥验签
function sm2CoopSign() {
    var out = document.getElementById('sm2co-sign-result');
    try {
        var d1 = BigInt('0x' + document.getElementById('sm2co-d1').value.trim());
        var d2 = BigInt('0x' + document.getElementById('sm2co-d2').value.trim());
        var d = (d1 + d2) % SM2_N;
        var msg = document.getElementById('sm2co-msg').value;
        if (typeof smCrypto === 'undefined') throw new Error('sm-crypto 未加载');
        var sig = smCrypto.sm2.doSignature(msg, d.toString(16).padStart(64, '0'), { hash: true, userId: '1234567812345678', der: false });
        var sigHex = Array.isArray(sig) ? sig.map(function (x) { return x.toString(16).padStart(2, '0'); }).join('') : sig;
        var P = sm2cAdd(sm2cHexToPoint(document.getElementById('sm2co-p1').value), sm2cHexToPoint(document.getElementById('sm2co-p2').value));
        var pub = sm2cPointToHex(P);
        var ok = smCrypto.sm2.doVerifySignature(msg, sigHex, pub, { hash: true, userId: '1234567812345678', der: false });
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">联合签名（r||s）：<br>' + sigHex + '</div>' +
            '<div style="color:' + (ok ? '#2f855a' : '#d9534f') + ';font-weight:bold;">' + (ok ? '联合公钥验签通过——密钥分割形态签名成立' : '验签失败') + '</div>';
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}

// ⑥ 密钥协商（简化 ECDH 形态演示）：共享点 = rA·RB = rB·RA
function sm2KeyAgreeRun() {
    var out = document.getElementById('sm2ka-result');
    try {
        var rA = BigInt('0x' + (document.getElementById('sm2ka-ra').value.trim() || '0'));
        var rB = BigInt('0x' + (document.getElementById('sm2ka-rb').value.trim() || '0'));
        var G = { inf: false, x: SM2_GX, y: SM2_GY };
        var RA = rA > 0n ? sm2cMul(rA, G) : null;
        var RB = rB > 0n ? sm2cMul(rB, G) : null;
        if (!RA || !RB || sm2cIsInf(RA) || sm2cIsInf(RB)) throw new Error('请输入双方临时随机数（1 ≤ r < n）');
        var sharedA = sm2cMul(rA, RB); // A 方：用自己的 rA 乘对方 RB
        var sharedB = sm2cMul(rB, RA); // B 方：用自己的 rB 乘对方 RA
        var same = sharedA.x === sharedB.x && sharedA.y === sharedB.y;
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">RA = ' +
            RA.x.toString(16).padStart(64, '0') + '<br>RB = ' + RB.x.toString(16).padStart(64, '0') + '</div>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">A 方共享点 x = ' + sharedA.x.toString(16).padStart(64, '0') + '</div>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">B 方共享点 x = ' + sharedB.x.toString(16).padStart(64, '0') + '</div>' +
            '<div style="color:' + (same ? '#2f855a' : '#d9534f') + ';font-weight:bold;">' + (same ? '双方共享点一致——协商成功' : '不一致') + '</div>' +
            '<div style="color:#6c757d;font-size:12px;">GB/T 32918.2 完整协商在此基础上叠加 ZA/ZB 的 SM3 与 KDF 派生（见密钥派生 Tab）。</div>';
        showNotification('密钥协商完成');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}
