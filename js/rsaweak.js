"use strict";

// ---------------- 密码分析与攻击 · RSA 弱参数分析（page-rsaweak） ----------------
// 六项经典弱参数检查，全程 BigInt 精确运算（不丢精度）：
//   ① 共享素因子：多组 n 两两 GCD≠1 → 双双分解出 p、q；
//   ② 共模攻击：同 n 不同 e1,e2 且 gcd(e1,e2)=1，同一明文的两组密文 →
//      扩展欧几里得求 a·e1 + b·e2 = 1，m = c1^a · c2^b mod n（负指数用模逆）；
//   ③ 低指数精确开根：e=3/5 且 c < n（即 m^e < n）→ 整数开 e 次根；
//   ④ 广播攻击（Håstad）：同 e 的 ≥e 组 (n_i, C_i) 且 n_i 互素 → CRT 合并出 m^e 后开 e 次根；
//   ⑤ Wiener 小私钥指数：e/n 连分数展开，逐收敛子 k/d 验证 (e·d−1) mod k = 0 →
//      φ = (e·d−1)/k，再由 p+q = n−φ+1 的判别式开方验证 p·q = n（覆盖 d < ~n^0.25/3 的经典界）；
//   ⑥ Fermat 分解：|p−q| 小 → 从 ⌈√n⌉ 起迭代检查 a²−n 是否完全平方。
// 输入支持粘贴 X.509 证书 / RSA 公钥（SPKI）/ PKCS#1 公钥（自含最小 DER 解析提取 n,e），
// 也可手工填 n、e、C（密文可选）；支持多组，"开始分析"逐项运行勾选的检查。

// ---------- 编码 / 数值小工具（本页自含，Node 对拍可直接 require） ----------

function rswRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : "";
}

function rswVal(id) {
    var el = document.getElementById(id);
    return el ? el.value : "";
}

// hex 大整数字符串 → BigInt（容忍 0x 前缀、空白）
function rswHexToBig(s) {
    var t = String(s == null ? "" : s).trim().replace(/[\s:_]+/g, "").replace(/^0x/i, "");
    if (t === "") throw new Error("数值不能为空");
    if (!/^[0-9a-fA-F]+$/.test(t)) throw new Error("不是合法的十六进制数");
    return BigInt("0x" + t);
}

// 进制单选解析（hex/dec 显式指定，不自动猜测）
function rswParseNum(s, base) {
    var t = String(s == null ? "" : s).trim().replace(/[\s,_]+/g, "");
    if (t === "") throw new Error("数值不能为空");
    if (base === "hex") return rswHexToBig(t);
    if (!/^\d+$/.test(t)) throw new Error("不是合法的十进制数");
    return BigInt(t);
}

// BigInt → hex（小写，无前缀；至少两位）
function rswBigToHex(v) {
    var h = v.toString(16);
    if (h.length % 2 === 1) h = "0" + h;
    return h;
}

function rswGcd(a, b) {
    if (a < 0n) a = -a;
    if (b < 0n) b = -b;
    while (b !== 0n) {
        var t = a % b;
        a = b;
        b = t;
    }
    return a;
}

// 扩展欧几里得：返回 { g, x, y } 使 a·x + b·y = g = gcd(a,b)
function rswExtGcd(a, b) {
    var x0 = 1n, y0 = 0n, x1 = 0n, y1 = 1n;
    var r0 = a, r1 = b;
    while (r1 !== 0n) {
        var q = r0 / r1;
        var tr = r0 - q * r1; r0 = r1; r1 = tr;
        var tx = x0 - q * x1; x0 = x1; x1 = tx;
        var ty = y0 - q * y1; y0 = y1; y1 = ty;
    }
    return { g: r0, x: x0, y: y0 };
}

// 模幂：base^exp mod m（平方-乘法，exp 允许为 BigInt）
function rswModPow(base, exp, m) {
    if (m <= 0n) throw new Error("模数必须为正");
    var result = 1n;
    base = ((base % m) + m) % m;
    var e = exp;
    while (e > 0n) {
        if (e & 1n) result = result * base % m;
        base = base * base % m;
        e >>= 1n;
    }
    return result;
}

// 模逆（g 不为 1 时抛出中文错误）
function rswModInv(a, m) {
    var eg = rswExtGcd(((a % m) + m) % m, m);
    if (eg.g !== 1n) throw new Error("模逆不存在（与模数不互素）");
    return ((eg.x % m) + m) % m;
}

function rswBitLen(n) {
    if (n <= 0n) return 0;
    return n.toString(2).length;
}

// 整数平方根（牛顿迭代，向下取整）
function rswIsqrt(n) {
    if (n < 0n) throw new Error("负数无平方根");
    if (n < 2n) return n;
    var x = 1n << BigInt(Math.ceil(rswBitLen(n) / 2)); // 初值 ≥ √n
    while (true) {
        var y = (x + n / x) >> 1n;
        if (y >= x) break;
        x = y;
    }
    return x;
}

// 完全平方判断：是完全平方返回其平方根，否则返回 null
function rswIsSquare(n) {
    if (n < 0n) return null;
    var r = rswIsqrt(n);
    return (r * r === n) ? r : null;
}

// 整数 k 次根（向下取整，二分 + BigInt 幂）；k ≥ 1
function rswIroot(n, k) {
    if (n < 0n) throw new Error("负数不在本工具处理范围");
    if (k <= 1n) return n;
    var hi = 1n << BigInt(Math.ceil(rswBitLen(n) / Number(k)) + 1); // 上界 ≥ n^(1/k)
    var lo = 0n;
    while (lo < hi) {
        var mid = (lo + hi + 1n) >> 1n;
        var pw = rswPowBig(mid, k);
        if (pw <= n) lo = mid; else hi = mid - 1n;
    }
    return lo;
}

// BigInt 整数幂（k 次连乘，k 为小整数）
function rswPowBig(b, k) {
    var r = 1n;
    for (var i = 0n; i < k; i++) r *= b;
    return r;
}

// BigInt → 大端字节（最小长度）
function rswBigToBytes(v) {
    if (v === 0n) return new Uint8Array(1);
    var h = v.toString(16);
    if (h.length % 2 === 1) h = "0" + h;
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
}

// 字节按 UTF-8 解码，若含大量不可打印字节则返回 null（明文预览用）
function rswTryUtf8(bytes) {
    try {
        var s = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        for (var i = 0; i < s.length; i++) {
            var cp = s.codePointAt(i);
            if (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) return null;
            if (i > 4096) break;
        }
        return s;
    } catch (e) {
        return null;
    }
}

// ---------- 最小 DER 解析（证书 / SPKI / RSAPublicKey 提取 RSA n,e） ----------

// 单个 DER TLV 节点：{ tag, constructed, cStart, cEnd, children? }
function rswDerTlv(bytes, off) {
    if (off + 2 > bytes.length) throw new Error("DER 数据不完整");
    var tag = bytes[off];
    var idx = off + 1;
    var lenByte = bytes[idx];
    idx++;
    var len;
    if (lenByte < 0x80) {
        len = lenByte;
    } else {
        var nLen = lenByte & 0x7f;
        if (nLen === 0 || nLen > 4) throw new Error("不支持的 DER 长度编码");
        len = 0;
        for (var i = 0; i < nLen; i++) {
            len = len * 256 + bytes[idx];
            idx++;
        }
    }
    if (idx + len > bytes.length) throw new Error("DER 长度越界");
    var node = {
        tag: tag,
        constructed: (tag & 0x20) !== 0,
        cStart: idx,
        cEnd: idx + len
    };
    if (node.constructed) {
        node.children = [];
        var p = idx;
        while (p < idx + len) {
            var child = rswDerTlv(bytes, p);
            node.children.push(child);
            p = child.cEnd;
        }
    }
    return node;
}

function rswDerContent(node, bytes) {
    return bytes.slice(node.cStart, node.cEnd);
}

// DER INTEGER 内容 → BigInt（前导 0x00 符号填充被数值自然吸收）
function rswDerIntBig(node, bytes) {
    var c = rswDerContent(node, bytes);
    if (c.length === 0) return 0n;
    var hex = "";
    for (var i = 0; i < c.length; i++) hex += (c[i] < 16 ? "0" : "") + c[i].toString(16);
    return BigInt("0x" + hex);
}

// 递归寻找 RSA 公钥节点，兼容三种输入：
//   X.509 证书（顶层 SEQ{tbs, alg, sig}，tbs 内含 SEQ{SEQ algId, BIT STRING} 形态的 SPKI）、
//   SubjectPublicKeyInfo（顶层即 SEQ{SEQ algId, BIT STRING}）、
//   PKCS#1 RSAPublicKey（SEQ{INT n, INT e}）
// 返回 [{ n: BigInt, e: BigInt }]（取第一个命中）
function rswFindRsaPub(node, bytes, depth) {
    if (depth > 12) return [];
    if (node.tag === 0x30 && node.children && node.children.length >= 2) {
        var k0 = node.children[0];
        var k1 = node.children[1];
        // PKCS#1 RSAPublicKey：SEQ{INT,INT}，n 至少 64 字节、e 不超过 5 字节
        if (k0.tag === 0x02 && k1.tag === 0x02 &&
            !k0.constructed && !k1.constructed &&
            (k0.cEnd - k0.cStart) >= 64 && (k1.cEnd - k1.cStart) <= 5) {
            var n = rswDerIntBig(k0, bytes);
            var e = rswDerIntBig(k1, bytes);
            if (n > 0n && e > 1n) return [{ n: n, e: e }];
            return [];
        }
        // SPKI：SEQ{ SEQ algId, BIT STRING }，BIT STRING 内容 00 ‖ SEQUENCE{INT n, INT e}
        if (k0.tag === 0x30 && k0.constructed && k1.tag === 0x03 && k1.children === undefined) {
            var bit = rswDerContent(k1, bytes);
            if (bit.length > 8 && bit[0] === 0x00) {
                try {
                    var inner = rswDerTlv(bit.slice(1), 0);
                    if (inner.tag === 0x30 && inner.children && inner.children.length >= 2 &&
                        inner.children[0].tag === 0x02 && inner.children[1].tag === 0x02) {
                        var bn = rswDerIntBig(inner.children[0], bit.slice(1));
                        var be = rswDerIntBig(inner.children[1], bit.slice(1));
                        if (bn > 0n && be > 1n) return [{ n: bn, e: be }];
                    }
                } catch (err) {
                    // 内层不是 RSA 公钥结构：继续向其它子树找
                }
            }
        }
    }
    if (node.children) {
        for (var i = 0; i < node.children.length; i++) {
            var found = rswFindRsaPub(node.children[i], bytes, depth + 1);
            if (found.length > 0) return found;
        }
    }
    return [];
}

// PEM（含头尾）或裸 Base64 DER → 字节
function rswPemToBytes(text) {
    var s = String(text == null ? "" : text);
    var m = s.match(/-----BEGIN [^-]+-----([\s\S]*?)-----END [^-]+-----/);
    var body = m ? m[1] : s;
    body = body.replace(/[^A-Za-z0-9+/=]/g, "");
    if (body === "") throw new Error("未找到 Base64 内容（请粘贴 PEM 或 Base64 DER）");
    var bin;
    if (typeof atob === "function") {
        bin = atob(body);
    } else if (typeof Buffer !== "undefined") {
        return new Uint8Array(Buffer.from(body, "base64"));
    } else {
        throw new Error("当前环境无 Base64 解码能力");
    }
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// ---------- 六项检查核心（纯计算，Node 对拍入口） ----------

// ① 共享素因子：所有 n 两两 GCD≠1 → 双双分解
function rswChkCommonFactor(groups) {
    var hits = [];
    for (var i = 0; i < groups.length; i++) {
        for (var j = i + 1; j < groups.length; j++) {
            if (groups[i].n === groups[j].n) continue; // 同一模数走共模检查
            var g = rswGcd(groups[i].n, groups[j].n);
            if (g > 1n) {
                hits.push({
                    i: i, j: j,
                    g: g,
                    p1: g, q1: groups[i].n / g,
                    p2: g, q2: groups[j].n / g
                });
            }
        }
    }
    return hits;
}

// ② 共模攻击：同 n、不同 e、gcd(e1,e2)=1，各带同一明文的密文 → 合成明文
function rswChkCommonModulus(groups) {
    var hits = [];
    var notes = [];
    for (var i = 0; i < groups.length; i++) {
        for (var j = i + 1; j < groups.length; j++) {
            var gi = groups[i], gj = groups[j];
            if (gi.n !== gj.n) continue;
            if (gi.c == null || gj.c == null) {
                notes.push("组 " + (i + 1) + " 与组 " + (j + 1) + " 同模，但密文 C 未配齐，跳过");
                continue;
            }
            if (gi.e === gj.e) {
                notes.push("组 " + (i + 1) + " 与组 " + (j + 1) + " 同模且 e 相同，不构成共模条件");
                continue;
            }
            var eg = rswExtGcd(gi.e, gj.e);
            if (eg.g !== 1n) {
                notes.push("组 " + (i + 1) + " 与组 " + (j + 1) + "：gcd(e1,e2)=" + eg.g + " ≠ 1，跳过");
                continue;
            }
            var x;
            if (eg.x >= 0n) {
                x = rswModPow(gi.c, eg.x, gi.n);
            } else {
                var inv1 = rswModInv(gi.c, gi.n); // c 与 n 不互素会抛错
                x = rswModPow(inv1, -eg.x, gi.n);
            }
            var y;
            if (eg.y >= 0n) {
                y = rswModPow(gj.c, eg.y, gj.n);
            } else {
                var inv2 = rswModInv(gj.c, gj.n);
                y = rswModPow(inv2, -eg.y, gj.n);
            }
            var m = (x * y) % gi.n;
            // 验算：m^e1 ≡ c1 (mod n)
            var ok = rswModPow(m, gi.e, gi.n) === ((gi.c % gi.n) + gi.n) % gi.n &&
                rswModPow(m, gj.e, gj.n) === ((gj.c % gj.n) + gj.n) % gj.n;
            hits.push({ i: i, j: j, a: eg.x, b: eg.y, g: eg.g, m: m, ok: ok });
        }
    }
    return { hits: hits, notes: notes };
}

// ③ 低指数精确开根：e ∈ {3,5}（其它小 e 亦尝试），且 c < n（即 m^e < n）→ 整数开根
function rswChkSmallRoot(groups) {
    var hits = [];
    var notes = [];
    for (var i = 0; i < groups.length; i++) {
        var g = groups[i];
        if (g.c == null) continue;
        if (g.e < 2n) continue;
        if (g.e > 5n) continue; // 只对经典低指数 2..5 检查，避免大 e 误报
        if (g.c >= g.n) {
            notes.push("组 " + (i + 1) + "：c ≥ n，无法判定 m^" + g.e + " < n，跳过低指数开根");
            continue;
        }
        var m = rswIroot(g.c, g.e);
        if (rswPowBig(m, g.e) === g.c && m > 1n) {
            hits.push({ i: i, e: g.e, m: m });
        } else {
            notes.push("组 " + (i + 1) + "：c < n 但开 " + g.e + " 次根后幂回验不等（m^e ≥ n 或密文有填充）");
        }
    }
    return { hits: hits, notes: notes };
}

// ④ Håstad 广播攻击：同 e、n_i 互素、≥ e 组 → CRT 合并出 m^e 再开根
function rswChkHastad(groups) {
    var hits = [];
    var notes = [];
    var byE = {};
    for (var i = 0; i < groups.length; i++) {
        var g = groups[i];
        if (g.c == null || g.e < 3n) continue;
        var key = g.e.toString();
        if (!byE[key]) byE[key] = [];
        byE[key].push({ idx: i, n: g.n, c: g.c });
    }
    Object.keys(byE).forEach(function (ek) {
        var e = BigInt(ek);
        var arr = [];
        var seen = {};
        byE[ek].forEach(function (it) {
            if (!seen[it.n.toString()]) {
                seen[it.n.toString()] = true;
                arr.push(it);
            }
        });
        if (arr.length < Number(e)) {
            notes.push("广播攻击（e=" + ek + "）：有效组数 " + arr.length + " < e=" + ek + "，跳过");
            return;
        }
        var use = arr.slice(0, Number(e));
        // n_i 两两互素前提检查
        for (var a = 0; a < use.length; a++) {
            for (var b = a + 1; b < use.length; b++) {
                if (rswGcd(use[a].n, use[b].n) !== 1n) {
                    notes.push("广播攻击（e=" + ek + "）：组 " + (use[a].idx + 1) + " 与组 " + (use[b].idx + 1) +
                        " 的 n 不互素，无法 CRT 合并");
                    return;
                }
            }
        }
        var mods = use.map(function (u) { return u.n; });
        var res = use.map(function (u) { return ((u.c % u.n) + u.n) % u.n; });
        var N = 1n;
        mods.forEach(function (m2) { N *= m2; });
        var x = 0n;
        for (var t = 0; t < mods.length; t++) {
            var Ni = N / mods[t];
            var inv = rswModInv(Ni % mods[t], mods[t]);
            x = (x + (((res[t] * Ni) % N) * inv) % N) % N;
        }
        var m = rswIroot(x, e);
        if (rswPowBig(m, e) === x && m > 1n) {
            hits.push({ e: e, groups: use.map(function (u) { return u.idx + 1; }), N: N, x: x, m: m });
        } else {
            notes.push("广播攻击（e=" + ek + "）：CRT 合并结果不是精确 e 次幂（通常 m^e ≥ ∏n_i 或各组并非同一明文）");
        }
    });
    return { hits: hits, notes: notes };
}

// ⑤ Wiener 小私钥指数：e/n 连分数收敛子 k/d，逐个验证 (e·d−1) mod k = 0、
//    φ = (e·d−1)/k，判别式 (n−φ+1)²−4n 为完全平方 → 分解出 p,q（p·q=n 硬校验）
function rswWiener(n, e) {
    if (e >= n || e < 3n) return null;
    // 连分数展开 e/n（e/n ≈ k/d，收敛子分子为 k、分母为 d）
    var cf = [];
    var a = e, b = n;
    while (b > 0n) {
        cf.push(a / b);
        var t = a % b;
        a = b;
        b = t;
    }
    // 收敛子递推：k_{-2}=0, k_{-1}=1；d_{-2}=1, d_{-1}=0
    var kM2 = 0n, kM1 = 1n, dM2 = 1n, dM1 = 0n;
    for (var i = 0; i < cf.length; i++) {
        var k = cf[i] * kM1 + kM2;
        var d = cf[i] * dM1 + dM2;
        kM2 = kM1; kM1 = k;
        dM2 = dM1; dM1 = d;
        if (k === 0n) continue;
        if (((e * d - 1n) % k) !== 0n) continue;
        var phi = (e * d - 1n) / k;
        if (phi <= 0n) continue;
        // φ = n − (p+q) + 1 → p+q = n − φ + 1；需为完全平方判别式
        var s = n - phi + 1n;
        if (s <= 0n) continue;
        var disc = s * s - 4n * n;
        if (disc < 0n) continue;
        var sq = rswIsqrt(disc);
        if (sq * sq !== disc) continue;
        var p = (s + sq) / 2n;
        var q = (s - sq) / 2n;
        if (p > 1n && q > 1n && p * q === n) {
            return { d: d, k: k, phi: phi, p: p, q: q };
        }
    }
    return null;
}

function rswChkWiener(groups) {
    var hits = [];
    var notes = [];
    for (var i = 0; i < groups.length; i++) {
        var g = groups[i];
        if (g.e < 3n) continue;
        var r = rswWiener(g.n, g.e);
        if (r) {
            // 经典安全界 d < (1/3)·n^(1/4) 等价于 81·d⁴ < n
            var inBound = (81n * r.d * r.d * r.d * r.d) < g.n;
            hits.push({ i: i, d: r.d, k: r.k, phi: r.phi, p: r.p, q: r.q, inBound: inBound });
        } else {
            notes.push("组 " + (i + 1) + "：未检出足够小的 d（连分数无收敛子通过 φ/判别式检验，d 不在 n^0.25/3 量级）");
        }
    }
    return { hits: hits, notes: notes };
}

// ⑥ Fermat 分解：|p−q| 小 → 从 ⌈√n⌉ 起迭代检查 a²−n 是否完全平方
function rswFermat(n, maxIter) {
    if ((n & 1n) === 0n) {
        if (n > 2n) return { p: 2n, q: n / 2n, iter: 0 };
        return null;
    }
    var a = rswIsqrt(n);
    if (a * a < n) a += 1n;
    for (var i = 0; i < maxIter; i++) {
        var b2 = a * a - n;
        if (b2 >= 0n) {
            var b = rswIsqrt(b2);
            if (b * b === b2) {
                var p = a + b;
                var q = a - b;
                if (p > 1n && q > 1n && p * q === n) return { p: p, q: q, iter: i + 1 };
            }
        }
        a += 1n;
    }
    return null;
}

function rswChkFermat(groups) {
    var hits = [];
    var notes = [];
    var MAX_ITER = 100000;
    for (var i = 0; i < groups.length; i++) {
        var r = rswFermat(groups[i].n, MAX_ITER);
        if (r) {
            hits.push({ i: i, p: r.p, q: r.q, iter: r.iter });
        } else {
            notes.push("组 " + (i + 1) + "：Fermat 迭代 " + MAX_ITER + " 步未分解（|p−q| 不够小）");
        }
    }
    return { hits: hits, notes: notes };
}

// ---------- 页面交互 ----------

var RSW_ROW_SEQ = 0;

function rswAddRow(nHex, eHex, cHex) {
    RSW_ROW_SEQ++;
    var seq = RSW_ROW_SEQ;
    var div = document.createElement("div");
    div.className = "rsw-row";
    div.id = "rsw-row-" + seq;
    div.style.cssText = "border:1px solid #dde;padding:8px 10px;margin-bottom:8px;border-radius:6px;";
    div.innerHTML =
        '<div class="pdf-param-row" style="margin-bottom:6px;">' +
        '<label class="param">组 ' + seq + '</label>' +
        '<span style="color:#6c757d;font-size:12px;">n / e / C（C 选填，共模与广播攻击需要；进制按全局单选）</span>' +
        '<button type="button" class="btn" style="margin-left:auto;" onclick="rswDelRow(' + seq + ')">删除本组</button>' +
        "</div>" +
        '<div class="input-group" style="margin-bottom:6px;"><label>模数 n</label>' +
        '<input type="text" id="rsw-n-' + seq + '" value="' + (nHex || "") + '" placeholder="按全局进制输入" spellcheck="false" autocomplete="off"></div>' +
        '<div class="input-group" style="margin-bottom:6px;"><label>公钥指数 e（十进制小整数即可）</label>' +
        '<input type="text" id="rsw-e-' + seq + '" value="' + (eHex || "") + '" placeholder="如 65537" spellcheck="false" autocomplete="off"></div>' +
        '<div class="input-group"><label>密文 C（选填）</label>' +
        '<input type="text" id="rsw-c-' + seq + '" value="' + (cHex || "") + '" placeholder="共模 / 低指数 / 广播攻击需要" spellcheck="false" autocomplete="off"></div>';
    document.getElementById("rsw-rows").appendChild(div);
}

function rswDelRow(seq) {
    var el = document.getElementById("rsw-row-" + seq);
    if (el && el.parentNode) el.parentNode.removeChild(el);
}

function rswClearRows() {
    document.getElementById("rsw-rows").innerHTML = "";
    rswAddRow();
    rswAddRow();
}

// 解析 PEM（证书 / SPKI / PKCS#1）并把提取到的 (n,e) 追加为一组
function rswImportPem() {
    var out = document.getElementById("rsw-pem-out");
    try {
        var text = rswVal("rsw-pem");
        if (!text.trim()) throw new Error("请先粘贴证书或公钥 PEM / Base64 DER");
        var bytes = rswPemToBytes(text);
        var root = rswDerTlv(bytes, 0);
        var pubs = rswFindRsaPub(root, bytes, 0);
        if (pubs.length === 0) throw new Error("未在输入中找到 RSA 公钥（支持 X.509 证书 / SPKI / PKCS#1 公钥；EC 或 SM2 证书不在本页范围）");
        pubs.forEach(function (pub) {
            rswAddRow(rswBigToHex(pub.n), pub.e.toString(10), "");
            out.textContent = "✅ 已提取 RSA 公钥：模长 " + rswBitLen(pub.n) + " 位，e = " + pub.e.toString(10) +
                "，已追加为参数组（进制请切到十六进制查看/编辑）";
        });
        showNotification("PEM 解析完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// 收集所有参数组（按全局进制单选解析；空 n 的行跳过）
function rswCollectGroups() {
    var base = rswRadio("rsw-base") || "hex";
    var groups = [];
    var rows = document.querySelectorAll(".rsw-row");
    rows.forEach(function (row) {
        var m = row.id.match(/^rsw-row-(\d+)$/);
        if (!m) return;
        var seq = m[1];
        var nS = rswVal("rsw-n-" + seq).trim();
        var eS = rswVal("rsw-e-" + seq).trim();
        var cS = rswVal("rsw-c-" + seq).trim();
        if (nS === "" && eS === "" && cS === "") return;
        if (nS === "") throw new Error("组 " + seq + "：填了 e/C 但缺模数 n");
        if (eS === "") throw new Error("组 " + seq + "：缺公钥指数 e");
        var g = { seq: seq, n: rswParseNum(nS, base), e: rswParseNum(eS, base), c: null };
        if (g.n < 6n) throw new Error("组 " + seq + "：模数 n 过小");
        if (g.e < 2n) throw new Error("组 " + seq + "：e 至少为 2");
        if (cS !== "") g.c = rswParseNum(cS, base);
        if (g.c != null && g.c >= g.n) {
            // 密文本应小于模数；超过时大概率是进制填错，直接报错而不是静默取模
            throw new Error("组 " + seq + "：密文 C ≥ n（请检查进制或数据）");
        }
        groups.push(g);
    });
    if (groups.length === 0) throw new Error("请至少填写一组参数（n 与 e 必填，C 视检查项选填）");
    return groups;
}

// 报告区渲染
function rswRender(out, groups) {
    out.innerHTML = "";
    var anyChecked = false;

    function section(title) {
        var h = document.createElement("div");
        h.style.cssText = "margin:10px 0 6px;font-weight:bold;";
        h.textContent = title;
        out.appendChild(h);
        var box = document.createElement("div");
        box.style.cssText = "border-left:3px solid #7aa;padding-left:10px;margin-bottom:10px;";
        out.appendChild(box);
        return box;
    }
    function line(box, text, color) {
        var d = document.createElement("div");
        d.style.cssText = "font-family:Consolas,monospace;word-break:break-all;white-space:pre-wrap;margin-bottom:4px;" +
            (color ? "color:" + color + ";" : "");
        d.textContent = text;
        box.appendChild(d);
    }
    function num(v) {
        return "0x" + rswBigToHex(v);
    }
    function numDec(v) {
        var s = v.toString(10);
        return s.length <= 40 ? s : "(十进制 " + s.length + " 位，略)";
    }
    function plainPreview(m) {
        var bytes = rswBigToBytes(m);
        var t = rswTryUtf8(bytes);
        if (t && t.length > 0 && t.length <= 256) return "；UTF-8 预览：\"" + t + "\"";
        if (bytes.length <= 64) return "；字节 0x" + rswBigToHex(m);
        return "";
    }

    var checks = [
        ["rsw-chk-1", "① 共享素因子（两两 GCD）", function (box) {
            var r = rswChkCommonFactor(groups);
            if (r.length === 0) {
                line(box, "➖ 未发现共享素因子（所有 n 两两互素）", "#2a7");
            } else {
                line(box, "🎯 命中 " + r.length + " 对：存在共享素因子，两组模数同时被分解！", "#c33");
                r.forEach(function (h) {
                    line(box, "组 " + (h.i + 1) + " × 组 " + (h.j + 1) + "：gcd(n1,n2) = " + num(h.g));
                    line(box, "  组 " + (h.i + 1) + "：p = " + num(h.p1) + "，q = " + num(h.q1) +
                        (rswTryUtf8(rswBigToBytes(h.p1)) === null ? "" : ""));
                    line(box, "  组 " + (h.j + 1) + "：p = " + num(h.p2) + "，q = " + num(h.q2));
                    line(box, "  回验：p·q = n ✓（" + (h.p1 * h.q1 === groups[h.i].n ? "组" + (h.i + 1) + " ✓" : "组" + (h.i + 1) + " ✗") +
                        "，" + (h.p2 * h.q2 === groups[h.j].n ? "组" + (h.j + 1) + " ✓" : "组" + (h.j + 1) + " ✗") + "）");
                });
            }
        }],
        ["rsw-chk-2", "② 共模攻击（同 n 不同 e）", function (box) {
            var r = rswChkCommonModulus(groups);
            r.notes.forEach(function (t) { line(box, "ℹ️ " + t, "#888"); });
            if (r.hits.length === 0) {
                if (r.notes.length === 0) line(box, "➖ 未发现同 n 且 e 互素的两组合密文条件", "#2a7");
            } else {
                r.hits.forEach(function (h) {
                    line(box, "🎯 命中：组 " + (h.i + 1) + " 与组 " + (h.j + 1) + " 同模共密文，扩展欧几里得恢复出明文！", "#c33");
                    line(box, "  a·e1 + b·e2 = " + h.g + "，其中 a = " + numDec(h.a) + "，b = " + numDec(h.b));
                    line(box, "  明文 m = c1^a · c2^b mod n = " + num(h.m) + plainPreview(h.m));
                    line(box, "  回验 m^e1 ≡ c1 且 m^e2 ≡ c2 (mod n)：" + (h.ok ? "✓" : "✗"));
                });
            }
        }],
        ["rsw-chk-3", "③ 低指数精确开根（e=3/5，m^e < n）", function (box) {
            var r = rswChkSmallRoot(groups);
            r.notes.forEach(function (t) { line(box, "ℹ️ " + t, "#888"); });
            if (r.hits.length === 0) {
                if (r.notes.length === 0) line(box, "➖ 无满足 c < n 且 e ∈ {2..5} 并可精确开根的组", "#2a7");
            } else {
                r.hits.forEach(function (h) {
                    line(box, "🎯 命中：组 " + (h.i + 1) + "（e=" + h.e + "）密文无填充且 m^" + h.e + " < n，直接整数开根！", "#c33");
                    line(box, "  明文 m = " + num(h.m) + "（十进制 " + numDec(h.m) + "）" + plainPreview(h.m));
                    line(box, "  回验 m^" + h.e + " = c ✓");
                });
            }
        }],
        ["rsw-chk-4", "④ 广播攻击 Håstad（同 e 多组 CRT 合并开根）", function (box) {
            var r = rswChkHastad(groups);
            r.notes.forEach(function (t) { line(box, "ℹ️ " + t, "#888"); });
            if (r.hits.length === 0) {
                if (r.notes.length === 0) line(box, "➖ 无同 e、≥ e 组且 n 互素的广播条件", "#2a7");
            } else {
                r.hits.forEach(function (h) {
                    line(box, "🎯 命中：e=" + h.e + "，组 " + h.groups.join("、") + " 广播同一明文，CRT 合并后开 " + h.e + " 次根成功！", "#c33");
                    line(box, "  CRT 合并值 x = m^" + h.e + " = " + num(h.x));
                    line(box, "  明文 m = " + num(h.m) + "（十进制 " + numDec(h.m) + "）" + plainPreview(h.m));
                });
            }
        }],
        ["rsw-chk-5", "⑤ Wiener 小私钥指数（连分数）", function (box) {
            var r = rswChkWiener(groups);
            r.notes.forEach(function (t) { line(box, "ℹ️ " + t, "#888"); });
            if (r.hits.length === 0) {
                if (r.notes.length === 0) line(box, "➖ 各组 e/n 连分数无有效收敛子（d 不够小）", "#2a7");
            } else {
                r.hits.forEach(function (h) {
                    line(box, "🎯 命中：组 " + (h.i + 1) + " 存在小私钥指数 d，已恢复！", "#c33");
                    line(box, "  d = " + num(h.d) + "（十进制 " + numDec(h.d) + "）");
                    line(box, "  k = " + numDec(h.k) + "，φ(n) = (e·d−1)/k = " + num(h.phi));
                    line(box, "  分解：p = " + num(h.p) + "，q = " + num(h.q) + "（p·q = n 回验 ✓）");
                    line(box, "  安全界：d " + (h.inBound ? "<" : "≥") + " (1/3)·n^(1/4)（81·d⁴ " + (h.inBound ? "<" : "≥") + " n）");
                });
            }
        }],
        ["rsw-chk-6", "⑥ Fermat 分解（|p−q| 小）", function (box) {
            var r = rswChkFermat(groups);
            r.notes.forEach(function (t) { line(box, "ℹ️ " + t, "#888"); });
            if (r.hits.length === 0) {
                if (r.notes.length === 0) line(box, "➖ 各组均未在迭代上限内分解", "#2a7");
            } else {
                r.hits.forEach(function (h) {
                    line(box, "🎯 命中：组 " + (h.i + 1) + " 经 Fermat 平方差第 " + h.iter + " 步分解成功（p、q 相邻）！", "#c33");
                    line(box, "  p = " + num(h.p));
                    line(box, "  q = " + num(h.q));
                    line(box, "  |p−q| = " + num(h.p > h.q ? h.p - h.q : h.q - h.p) + "，p·q = n 回验 ✓");
                });
            }
        }]
    ];

    checks.forEach(function (c) {
        var el = document.getElementById(c[0]);
        if (el && el.checked) {
            anyChecked = true;
            var box = section(c[1]);
            try {
                c[2](box);
            } catch (e) {
                line(box, "❌ 该项检查出错：" + (e.message || e), "#c33");
            }
        }
    });
    if (!anyChecked) {
        line(out, "❌ 请至少勾选一项检查", "#c33");
    }
}

// "开始分析"入口：逐项运行勾选检查
function rswRun() {
    var out = document.getElementById("rsw-out");
    try {
        var groups = rswCollectGroups();
        var head = document.createElement("div");
        head.style.cssText = "font-family:Consolas,monospace;margin-bottom:8px;";
        head.textContent = "共 " + groups.length + " 组参数：" +
            groups.map(function (g, i) {
                return "组" + (i + 1) + "（" + rswBitLen(g.n) + " 位，e=" + g.e.toString(10) + (g.c != null ? "，含密文" : "") + "）";
            }).join("，");
        out.innerHTML = "";
        out.appendChild(head);
        rswRender(out, groups);
        showNotification("RSA 弱参数分析完成");
    } catch (e) {
        out.textContent = "❌ " + (e.message || e);
    }
}

// ---------- 页面初始化（默认两组空行） ----------
function rswInit() {
    if (document.getElementById("rsw-rows") && document.getElementById("rsw-rows").children.length === 0) {
        rswAddRow();
        rswAddRow();
    }
}

if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", rswInit);
    } else {
        rswInit();
    }
}

// ---------------- 文件尾注释块 ----------------
// js/rsaweak.js —— RSA 弱参数分析（page-rsaweak，菜单：密码分析与攻击）
// 核心函数：rswExtGcd / rswModPow / rswModInv / rswIsqrt / rswIroot（BigInt 数论底座）、
//   rswChkCommonFactor（① 两两 GCD）、rswChkCommonModulus（② 扩展欧几里得共模）、
//   rswChkSmallRoot（③ 低指数开根）、rswChkHastad（④ CRT 广播）、
//   rswWiener / rswChkWiener（⑤ 连分数小 d）、rswFermat / rswChkFermat（⑥ 平方差分解）、
//   rswDerTlv / rswFindRsaPub（自含最小 DER 解析，支持证书/SPKI/PKCS#1）、
//   rswImportPem / rswRun（页面入口）。
// Node 对拍：.auto/rsw_test.js 六项全部构造真实弱参数实例并用期望值实算验证。
if (typeof module !== "undefined" && module.exports) {
    module.exports.rswHexToBig = rswHexToBig;
    module.exports.rswParseNum = rswParseNum;
    module.exports.rswBigToHex = rswBigToHex;
    module.exports.rswGcd = rswGcd;
    module.exports.rswExtGcd = rswExtGcd;
    module.exports.rswModPow = rswModPow;
    module.exports.rswModInv = rswModInv;
    module.exports.rswIsqrt = rswIsqrt;
    module.exports.rswIroot = rswIroot;
    module.exports.rswWiener = rswWiener;
    module.exports.rswFermat = rswFermat;
    module.exports.rswChkCommonFactor = rswChkCommonFactor;
    module.exports.rswChkCommonModulus = rswChkCommonModulus;
    module.exports.rswChkSmallRoot = rswChkSmallRoot;
    module.exports.rswChkHastad = rswChkHastad;
    module.exports.rswChkWiener = rswChkWiener;
    module.exports.rswChkFermat = rswChkFermat;
    module.exports.rswPemToBytes = rswPemToBytes;
    module.exports.rswDerTlv = rswDerTlv;
    module.exports.rswFindRsaPub = rswFindRsaPub;
    module.exports.rswBitLen = rswBitLen;
}
