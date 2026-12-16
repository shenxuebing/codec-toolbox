'use strict';

// ---------------- 密码工具箱 · 运算工具（第一批新增，5 页共享本模块） ----------------
// 大数运算(page-bignum) / 取模运算(page-modop) / 异或运算(page-xorop) /
// 字节逆序(page-byterev) / 移位运算(page-shift)
// 全部基于 BigInt/字节数组纯本地计算；对拍口径与 Python int/bytes 一致。

// ---------------- 编码小工具（各页共用） ----------------

// 读取本页单选组的选中值（写法与全站各页 GetRadio 一致）
function moRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : '';
}

// 按进制解析大数：dec 直接 BigInt；hex 支持 0x 前缀与负号
function moParseBig(str, base) {
    var s = String(str == null ? '' : str).trim().replace(/\s+/g, '').replace(/,/g, '');
    if (s === '') throw new Error('请输入数值');
    var neg = false;
    if (s.charAt(0) === '-') { neg = true; s = s.slice(1); }
    var v;
    if (base === 'hex') {
        s = s.replace(/^0x/i, ''); // 容忍 0x 前缀（用户自然输入习惯）
        if (!/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制数');
        v = BigInt('0x' + s);
    } else {
        if (!/^\d+$/.test(s)) throw new Error('不是合法的十进制数');
        v = BigInt(s);
    }
    return neg ? -v : v;
}

// BigInt → 指定进制字符串（hex 小写无前缀；十进制原样）
function moBigToStr(v, base) {
    if (base === 'hex') {
        if (v < 0n) return '-0x' + (-v).toString(16);
        return v.toString(16);
    }
    return v.toString(10);
}

// 字节序列 → hex（小写）
function moBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

// hex（奇数位补 0、容忍空格/冒号）→ 字节序列
function moHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

// 输入编码统一入口（hex/text/base64）→ 字节序列
function moDecodeInput(str, enc) {
    if (enc === 'hex') return moHexToBytes(str);
    if (enc === 'base64') return moBase64ToBytes(str);
    return new TextEncoder().encode(String(str == null ? '' : str));
}

// 字节序列 → 输出编码
function moEncodeOutput(bytes, enc) {
    if (enc === 'hex') return moBytesToHex(bytes);
    if (enc === 'base64') return moBytesToBase64(bytes);
    // text：字节按 UTF-8 解码，非法序列用替换符
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function moBase64ToBytes(b64) {
    var s = String(b64 == null ? '' : b64).trim().replace(/\s+/g, '');
    if (s === '') return new Uint8Array(0);
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function moBytesToBase64(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
}

// ---------------- 大数运算（page-bignum） ----------------
// 支持 + - × ÷(商/余) mod 幂^；幂运算指数上限 65536（防结果撑爆内存）
var MO_MAX_POW_EXP = 65536n;

function moBigCalc(op) {
    var base = moRadio('mo-big-base');
    var a = moParseBig(document.getElementById('mo-big-a').value, base);
    var b = moParseBig(document.getElementById('mo-big-b').value, base);
    var r;
    if (op === 'add') r = a + b;
    else if (op === 'sub') r = a - b;
    else if (op === 'mul') r = a * b;
    else if (op === 'div') {
        if (b === 0n) throw new Error('除数不能为 0');
        r = null; // 商与余数分别输出
        var q = a / b, rem = a % b;
        moBigShow([[q, '商'], [rem, '余数']]);
        showNotification('已计算 A ÷ B');
        return;
    } else if (op === 'mod') {
        if (b === 0n) throw new Error('模数不能为 0');
        r = ((a % b) + b) % b; // Python 口径：结果符号随除数（-7 mod 3 = 2）
    } else if (op === 'pow') {
        if (b < 0n) throw new Error('暂不支持负指数');
        if (b > MO_MAX_POW_EXP) throw new Error('指数过大（上限 ' + MO_MAX_POW_EXP + '），请改用"模幂"页');
        r = a ** b;
    } else {
        throw new Error('未知运算');
    }
    moBigShow([[r, '结果']]);
    showNotification('已计算');
}

// 结果展示：十进制 + Hex 双行
function moBigShow(pairs) {
    var out = document.getElementById('mo-big-result');
    var html = '';
    pairs.forEach(function (p) {
        var v = p[0];
        html += '<div style="margin-bottom:8px;"><b>' + p[1] + '</b>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">十进制：' + v.toString(10) + '</div>' +
            '<div style="font-family:Consolas,monospace;word-break:break-all;">十六进制：' + (v < 0n ? '-' : '') + '0x' + (v < 0n ? -v : v).toString(16) + '</div></div>';
    });
    out.innerHTML = html;
}

// ---------------- 取模运算（page-modop）：mod / 模逆 / 模幂 ----------------
// 模逆：扩展欧几里得（BigInt 无原生 modInverse）。gcd(a,m)≠1 时无逆
function moModInverse(a, m) {
    if (m <= 0n) throw new Error('模数必须为正');
    var old_r = ((a % m) + m) % m, r = m;
    var old_s = 1n, s = 0n;
    while (r !== 0n) {
        var q = old_r / r;
        var tmp = old_r - q * r; old_r = r; r = tmp;
        tmp = old_s - q * s; old_s = s; s = tmp;
    }
    if (old_r !== 1n) throw new Error('a 与 m 不互质（gcd=' + old_r + '），模逆不存在');
    return ((old_s % m) + m) % m;
}

// 模幂：BigInt ** 天然快速幂（引擎内部实现），指数可任意大
function moModCalc(op) {
    var base = moRadio('mo-mod-base');
    var a = moParseBig(document.getElementById('mo-mod-a').value, base);
    var m = moParseBig(document.getElementById('mo-mod-m').value, base);
    if (m <= 0n) throw new Error('模数必须为正');
    var r;
    if (op === 'mod') {
        r = ((a % m) + m) % m;
    } else if (op === 'inv') {
        r = moModInverse(a, m);
    } else if (op === 'pow') {
        var e = moParseBig(document.getElementById('mo-mod-e').value, base);
        if (e < 0n) throw new Error('暂不支持负指数（需先算模逆）');
        r = ((a % m) + m) % m;
        r = r === 0n && e > 0n ? 0n : moPowMod(r, e, m);
    } else {
        throw new Error('未知运算');
    }
    var out = document.getElementById('mo-mod-result');
    out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">十进制：' + r.toString(10) + '</div>' +
        '<div style="font-family:Consolas,monospace;word-break:break-all;">十六进制：0x' + r.toString(16) + '</div>';
    showNotification('已计算');
}

// 二进制快速幂（BigInt ** 在指数巨大时结果先膨胀再取模会爆内存，必须边乘边模）
function moPowMod(base, exp, m) {
    var result = 1n;
    var b = ((base % m) + m) % m;
    while (exp > 0n) {
        if (exp & 1n) result = (result * b) % m;
        b = (b * b) % m;
        exp >>= 1n;
    }
    return result;
}

// ---------------- 异或运算（page-xorop） ----------------
// 模式：same=等长异或（长度不等报错）；cycle=B 作为循环密钥（重复铺满 A 长度）
function moXorRun() {
    var inEnc = moRadio('mo-xor-in');
    var outEnc = moRadio('mo-xor-out');
    var mode = moRadio('mo-xor-mode');
    var a = moDecodeInput(document.getElementById('mo-xor-a').value, inEnc);
    var b = moDecodeInput(document.getElementById('mo-xor-b').value, inEnc);
    if (a.length === 0 || b.length === 0) throw new Error('两个输入都不能为空');
    var out;
    if (mode === 'same') {
        if (a.length !== b.length) {
            throw new Error('等长模式要求两侧字节数一致（A=' + a.length + 'B，B=' + b.length + 'B）；密钥较短请改用"循环密钥"模式');
        }
        out = new Uint8Array(a.length);
        for (var i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
    } else {
        out = new Uint8Array(a.length);
        for (var j = 0; j < a.length; j++) out[j] = a[j] ^ b[j % b.length];
    }
    document.getElementById('mo-xor-result').textContent =
        outEnc === 'text' ? moEncodeOutput(out, 'text') : moEncodeOutput(out, outEnc);
    showNotification('已计算（' + out.length + ' 字节）');
}

// ---------------- 字节逆序（page-byterev） ----------------
// 模式：all=整段反转；group=N 字节一组、组内反转；word16/32/64=按字长做大小端字节序交换
function moReverseRun() {
    var inEnc = moRadio('mo-rev-in');
    var outEnc = moRadio('mo-rev-out');
    var mode = moRadio('mo-rev-mode');
    var groupN = parseInt(document.getElementById('mo-rev-n').value, 10);
    var bytes = moDecodeInput(document.getElementById('mo-rev-input').value, inEnc);
    if (bytes.length === 0) throw new Error('请输入内容');
    var out;
    if (mode === 'all') {
        out = bytes.slice().reverse();
    } else if (mode === 'group') {
        if (!groupN || groupN < 2) throw new Error('分组字节数必须 ≥ 2');
        if (bytes.length % groupN !== 0) throw new Error('总字节数（' + bytes.length + '）不是 ' + groupN + ' 的整数倍');
        out = new Uint8Array(bytes.length);
        for (var g = 0; g < bytes.length; g += groupN) {
            for (var i = 0; i < groupN; i++) out[g + i] = bytes[g + groupN - 1 - i];
        }
    } else {
        var w = mode === 'word16' ? 2 : (mode === 'word32' ? 4 : 8);
        if (bytes.length % w !== 0) throw new Error('总字节数（' + bytes.length + '）不是 ' + w + ' 的整数倍');
        out = new Uint8Array(bytes.length);
        for (var off = 0; off < bytes.length; off += w) {
            for (var k = 0; k < w; k++) out[off + k] = bytes[off + w - 1 - k];
        }
    }
    document.getElementById('mo-rev-result').textContent = moEncodeOutput(out, outEnc);
    showNotification('已处理（' + out.length + ' 字节）');
}

// ---------------- 移位运算（page-shift） ----------------
// 模式：num=单个数值（按位宽掩码）；bytes=Hex 字节序列整体按位循环移位
function moShiftRun(dir) {
    var mode = moRadio('mo-shift-mode');
    var type = moRadio('mo-shift-type'); // rotate=循环移位 / logical=逻辑移位（移出补零）
    var bits = parseInt(moRadio('mo-shift-bits'), 10);
    var nRaw = BigInt(Math.max(0, parseInt(document.getElementById('mo-shift-n').value, 10) || 0));
    var n = nRaw % BigInt(bits); // 位数按位宽取模（循环移位超过位宽即绕圈）
    var mask = (1n << BigInt(bits)) - 1n;
    var outEl = document.getElementById('mo-shift-result');
    var v;
    if (mode === 'num') {
        var base = moRadio('mo-shift-base');
        v = moParseBig(document.getElementById('mo-shift-input').value, base);
        v = ((v & mask) + (mask + 1n)) & mask; // 归一到位宽内（负数按补码截断）
        var shifted;
        if (dir === 'left') {
            shifted = type === 'rotate'
                ? ((v << n) & mask) | (v >> BigInt(bits - Number(n)))
                : (v << n) & mask;
        } else {
            shifted = type === 'rotate'
                ? ((v >> n) | ((v << BigInt(bits - Number(n))) & mask)) & mask
                : (v & mask) >> n;
        }
        outEl.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">十进制：' + shifted.toString(10) + '</div>' +
            '<div style="font-family:Consolas,monospace;">十六进制：0x' + shifted.toString(16) + '</div>' +
            '<div style="font-family:Consolas,monospace;">二进制：' + shifted.toString(2).padStart(bits, '0') + '</div>';
    } else {
        // 字节序列：整体按位循环左/右移（跨字节位流），Crypto 比特操作常用
        var bytes = moHexToBytes(document.getElementById('mo-shift-input').value);
        if (bytes.length === 0) throw new Error('请输入 Hex 字节序列');
        var totalBits = BigInt(bytes.length * 8);
        var sh = Number(nRaw % totalBits);
        var bitStr = '';
        for (var i = 0; i < bytes.length; i++) bitStr += bytes[i].toString(2).padStart(8, '0');
        if (dir === 'left') {
            var pad = '';
            for (var pz = 0; pz < sh; pz++) pad += type === 'rotate' ? bitStr.charAt(pz) : '0';
            bitStr = bitStr.slice(sh) + pad;
        } else {
            var padR = '';
            for (var qz = 0; qz < sh; qz++) padR += type === 'rotate' ? bitStr.charAt(bitStr.length - sh + qz) : '0';
            bitStr = padR + bitStr.slice(0, bitStr.length - sh);
        }
        var out = new Uint8Array(bytes.length);
        for (var j = 0; j < bytes.length; j++) out[j] = parseInt(bitStr.substr(j * 8, 8), 2);
        outEl.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">Hex：' + moBytesToHex(out) + '</div>';
    }
    showNotification('已移位');
}

// ---------------- 页面初始化 ----------------
// 移位页"字节序列"模式下位宽选择无意义 → 隐藏（num 模式才需要）
function moShiftModeChange() {
    var isNum = moRadio('mo-shift-mode') === 'num';
    var bitsBlock = document.getElementById('mo-shift-bits-block');
    if (bitsBlock) bitsBlock.style.display = isNum ? '' : 'none';
}

function moInit() {
    var modeRadios = document.querySelectorAll('input[name="mo-shift-mode"]');
    modeRadios.forEach(function (r) {
        r.addEventListener('change', moShiftModeChange);
    });
    moShiftModeChange();
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', moInit);
    } else {
        moInit();
    }
}

// Node 对拍导出（纯函数）
if (typeof module !== 'undefined' && module.exports) {
    module.exports.moModInverse = moModInverse;
    module.exports.moPowMod = moPowMod;
    module.exports.moHexToBytes = moHexToBytes;
    module.exports.moBytesToHex = moBytesToHex;
}
