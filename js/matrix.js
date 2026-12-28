'use strict';

// ---------------- 运算工具 · 矩阵运算页（page-matrix，前缀 mx-） ----------------
// 模 p（可选）下的矩阵运算：A×B / A⁻¹（高斯-约当）/ 解线性方程组 A·x=b（高斯消元+回代）。
// 输入：行以分号或换行分隔，列以空格或逗号分隔（如 1 2; 3 4）；元素为整数（可负）。
// 模数 p 留空 = 整数精确运算（BigInt 分数消元，det/伴随/分数解全精确，无浮点误差）；
// 填 p = 模运算（逆元用扩展欧几里得，主元不可逆时报错即存在性判定，Hill 场景 gcd(det,p)=1 可解）。
// 偏移向量（可选）：按列加到 A×B 结果（长度须等于 A 行数），对应 Hill 密码 C = A·P + b。

// ---------- 基础工具 ----------

// BigInt 最大公因数（欧几里得，非负）
function mxGcd(a, b) {
    a = a < 0n ? -a : a; b = b < 0n ? -b : b;
    while (b) { var t = a % b; a = b; b = t; }
    return a;
}

// 模逆：扩展欧几里得（a 与 m 互质才有逆；无逆返回 null）
function mxModInv(a, m) {
    var old_r = ((a % m) + m) % m, r = m, old_s = 1n, s = 0n;
    while (r !== 0n) {
        var q = old_r / r;
        var t = old_r - q * r; old_r = r; r = t;
        t = old_s - q * s; old_s = s; s = t;
    }
    if (old_r !== 1n) return null; // gcd ≠ 1，模逆不存在
    return ((old_s % m) + m) % m;
}

// ---------- BigInt 分数（整数精确模式用，构造即约分防膨胀） ----------

function mxFrac(n, d) {
    if (d === 0n) throw new Error('分数分母为 0（矩阵在此域上奇异）');
    if (d < 0n) { n = -n; d = -d; }
    var g = mxGcd(n, d) || 1n;
    return { n: n / g, d: d / g };
}
function mxFInt(v) { return { n: v, d: 1n }; }
function mxFAdd(x, y) { return mxFrac(x.n * y.d + y.n * x.d, x.d * y.d); }
function mxFSub(x, y) { return mxFrac(x.n * y.d - y.n * x.d, x.d * y.d); }
function mxFMul(x, y) { return mxFrac(x.n * y.n, x.d * y.d); }
function mxFDiv(x, y) {
    if (y.n === 0n) throw new Error('主元为 0，矩阵奇异（消元中断）');
    return mxFrac(x.n * y.d, x.d * y.n);
}
function mxFIsZero(x) { return x.n === 0n; }
function mxFStr(x) { return x.d === 1n ? x.n.toString() : x.n.toString() + '/' + x.d.toString(); }

// 域运算器：整数精确（分数）与模 p 两套统一接口，供泛型消元复用
function mxOpsFrac() {
    return { zero: mxFInt(0n), one: mxFInt(1n), add: mxFAdd, sub: mxFSub, mul: mxFMul,
        div: mxFDiv, neg: function (x) { return { n: -x.n, d: x.d }; }, isZero: mxFIsZero, str: mxFStr };
}
function mxOpsMod(p) {
    return { mod: p, zero: 0n, one: 1n,
        add: function (x, y) { return (x + y) % p; },
        sub: function (x, y) { return ((x - y) % p + p) % p; },
        mul: function (x, y) { return (x * y) % p; },
        div: function (x, y) {
            var iv = mxModInv(y, p);
            if (iv === null) throw new Error('主元 ' + y + ' 与模数 ' + p + ' 不互质（gcd≠1），此模下无法消元——若为 Hill 密码请换素数模或换矩阵');
            return (x * iv) % p;
        },
        neg: function (x) { return (p - x) % p; },
        isZero: function (x) { return x === 0n; },
        // 模模式主元资格：与 p 互质（gcd(det,p)=1 的 Hill 判据下总能选出；零因子作主元无法归一）
        pivotOk: function (x) { return x !== 0n && mxGcd(x, p) === 1n; },
        str: function (x) { return x.toString(); } };
}

// ---------- 矩阵 / 向量解析 ----------

// 解析矩阵：行以分号或换行分隔，列以空格或逗号分隔；返回 BigInt 二维数组（模 p 时逐元素归约）
function mxParseMatrix(text, p, what) {
    var raw = String(text == null ? '' : text).trim();
    if (!raw) throw new Error('请输入' + what);
    var lines = raw.split(/[;\n]+/).filter(function (s) { return s.trim() !== ''; });
    var rows = [];
    for (var i = 0; i < lines.length; i++) {
        var cells = lines[i].trim().split(/[\s,]+/).filter(function (s) { return s !== ''; });
        if (!cells.length) throw new Error(what + '第 ' + (i + 1) + ' 行为空');
        var row = [];
        for (var j = 0; j < cells.length; j++) {
            var s = cells[j].trim();
            if (!/^[+-]?\d+$/.test(s)) throw new Error(what + '第 ' + (i + 1) + ' 行第 ' + (j + 1) + ' 列「' + s + '」不是整数');
            var v = BigInt(s);
            if (p !== null) v = ((v % p) + p) % p;
            row.push(v);
        }
        if (rows.length && row.length !== rows[0].length) {
            throw new Error(what + '各行列数不一致：第 1 行 ' + rows[0].length + ' 列，第 ' + (i + 1) + ' 行 ' + row.length + ' 列');
        }
        rows.push(row);
    }
    return rows;
}

// 解析向量：单行（行向量）或分号/换行分隔的单列（列向量），统一转为一维数组
function mxParseVector(text, p, what) {
    var raw = String(text == null ? '' : text).trim();
    if (!raw) throw new Error('请输入' + what);
    var lines = raw.split(/[;\n]+/).filter(function (s) { return s.trim() !== ''; });
    var vals;
    if (lines.length === 1) {
        vals = lines[0].trim().split(/[\s,]+/).filter(function (s) { return s !== ''; });
    } else {
        vals = lines.map(function (s) { return s.trim(); });
    }
    var out = [];
    for (var i = 0; i < vals.length; i++) {
        var s = vals[i];
        if (!/^[+-]?\d+$/.test(s)) throw new Error(what + '第 ' + (i + 1) + ' 个「' + s + '」不是整数');
        var v = BigInt(s);
        if (p !== null) v = ((v % p) + p) % p;
        out.push(v);
    }
    return out;
}

// 读模数：留空返回 null（整数精确），否则正整数 BigInt
function mxParseMod() {
    var s = String(document.getElementById('mx-p').value || '').trim();
    if (s === '') return null;
    if (!/^\d+$/.test(s)) throw new Error('模数 p 须为非负整数（留空 = 整数精确运算）');
    var p = BigInt(s);
    if (p < 2n) throw new Error('模数 p 至少为 2（p=1 时一切归 0 无意义）');
    return p;
}

// ---------- 泛型高斯消元（RREF 约化梯形阵，含增广列） ----------
// mat：ops 元素二维数组（原地修改为 RREF）；aug：增广列（一维，可 null）
// 返回 { rank, pivots }；pivots 为各主元所在列号（升序）
function mxRref(mat, aug, ops) {
    var m = mat.length, n = mat[0].length;
    var rank = 0, pivots = [];
    var cand = ops.pivotOk || function (x) { return !ops.isZero(x); };
    for (var col = 0; col < n && rank < m; col++) {
        // 主元选择：整数模式首个非零；模模式优先与 p 互质的元素（零因子无法归一）
        var sel = -1;
        for (var r = rank; r < m; r++) {
            if (cand(mat[r][col])) { sel = r; break; }
        }
        if (sel === -1) {
            // 该列存在非零元素但均不可作主元（非素模零因子）：解的完整性无法保证
            var hasNonZero = false;
            for (var r2 = rank; r2 < m; r2++) if (!ops.isZero(mat[r2][col])) { hasNonZero = true; break; }
            if (hasNonZero) throw new Error('第 ' + (col + 1) + ' 列的非零元素均与模数 ' + ops.mod + ' 不互质（非素模零因子），方程组在此模下无法完整求解——请改用素数模');
            continue;
        }
        if (sel !== rank) {
            var tmp = mat[rank]; mat[rank] = mat[sel]; mat[sel] = tmp;
            if (aug) { var ta = aug[rank]; aug[rank] = aug[sel]; aug[sel] = ta; }
        }
        // 主元行归一
        var piv = mat[rank][col];
        if (!ops.isZero(piv) && piv !== ops.one) {
            for (var j2 = col; j2 < n; j2++) mat[rank][j2] = ops.div(mat[rank][j2], piv);
            if (aug) aug[rank] = ops.div(aug[rank], piv);
        }
        // 消其余行（上下都消，直接得 RREF）
        for (var r2 = 0; r2 < m; r2++) {
            if (r2 === rank) continue;
            var f = mat[r2][col];
            if (ops.isZero(f)) continue;
            for (var j3 = col; j3 < n; j3++) mat[r2][j3] = ops.sub(mat[r2][j3], ops.mul(f, mat[rank][j3]));
            if (aug) aug[r2] = ops.sub(aug[r2], ops.mul(f, aug[rank]));
        }
        pivots.push(col);
        rank++;
    }
    return { rank: rank, pivots: pivots };
}

// [A|I] 方阵高斯-约当（两个同尺寸区同步消元）：返回秩；right 区化为 A⁻¹（可逆时）
function mxRrefAug2(mat, right, ops) {
    var n = mat.length, m = mat[0].length;
    var rank = 0;
    var cand = ops.pivotOk || function (x) { return !ops.isZero(x); };
    for (var col = 0; col < m && rank < n; col++) {
        // 主元选择：整数模式首个非零；模模式须与 p 互质（行交换选取）。
        // 若整列无合格主元：秩止步——gcd(det,p)≠1（或 det≡0），求逆判「不可逆」即存在性判定
        var sel = -1;
        for (var r = rank; r < n; r++) if (cand(mat[r][col])) { sel = r; break; }
        if (sel === -1) continue; // 奇异 / 模下不可逆
        if (sel !== rank) {
            var tr = mat[rank]; mat[rank] = mat[sel]; mat[sel] = tr;
            var tr2 = right[rank]; right[rank] = right[sel]; right[sel] = tr2;
        }
        var piv = mat[rank][col];
        if (!ops.isZero(piv) && piv !== ops.one) {
            for (var j = 0; j < m; j++) mat[rank][j] = ops.div(mat[rank][j], piv);
            for (var j2 = 0; j2 < m; j2++) right[rank][j2] = ops.div(right[rank][j2], piv);
        }
        for (var r2 = 0; r2 < n; r2++) {
            if (r2 === rank) continue;
            var f = mat[r2][col];
            if (ops.isZero(f)) continue;
            for (var j3 = 0; j3 < m; j3++) mat[r2][j3] = ops.sub(mat[r2][j3], ops.mul(f, mat[rank][j3]));
            for (var j4 = 0; j4 < m; j4++) right[r2][j4] = ops.sub(right[r2][j4], ops.mul(f, right[rank][j4]));
        }
        rank++;
    }
    return { rank: rank };
}

// 通用行列式：分数高斯消元（部分主元），det = ±主元乘积（整数矩阵结果必为整数）
function mxDetFrac(A) {
    var n = A.length;
    var ops = mxOpsFrac();
    var mat = A.map(function (row) { return row.map(function (v) { return mxFInt(v); }); });
    var det = mxFInt(1n);
    var rank = 0;
    for (var col = 0; col < n && rank < n; col++) {
        var sel = -1;
        for (var r = rank; r < n; r++) if (!ops.isZero(mat[r][col])) { sel = r; break; }
        if (sel === -1) return mxFInt(0n); // 整列零 → det = 0
        if (sel !== rank) {
            var t = mat[rank]; mat[rank] = mat[sel]; mat[sel] = t;
            det = ops.neg(det); // 行交换一次变号
        }
        var piv = mat[rank][col];
        det = ops.mul(det, piv);
        for (var r2 = rank + 1; r2 < n; r2++) {
            if (ops.isZero(mat[r2][col])) continue;
            var f = ops.div(mat[r2][col], piv);
            for (var j = col; j < n; j++) mat[r2][j] = ops.sub(mat[r2][j], ops.mul(f, mat[rank][j]));
        }
        rank++;
    }
    return det;
}

// ---------- 输出格式化：等宽对齐文本矩阵 ----------

// rows：字符串二维数组；[ ] 包裹、列右对齐、两空格分隔
function mxFormat(rows) {
    var w = [];
    for (var j = 0; j < rows[0].length; j++) {
        var mxw = 1;
        for (var i = 0; i < rows.length; i++) if (rows[i][j].length > mxw) mxw = rows[i][j].length;
        w.push(mxw);
    }
    var out = [];
    for (var i2 = 0; i2 < rows.length; i2++) {
        var cells = [];
        for (var j2 = 0; j2 < rows[i2].length; j2++) {
            var s = rows[i2][j2];
            cells.push(' '.repeat(w[j2] - s.length) + s);
        }
        out.push('[ ' + cells.join('  ') + ' ]');
    }
    return out.join('\n');
}

// 数值矩阵 → 字符串矩阵
function mxToStrRows(mat) {
    return mat.map(function (row) { return row.map(function (v) { return v.toString(); }); });
}

// ---------- 偏移向量（Hill 密码 C = A·P + b）：按列加到结果，长度须等于 A 行数 ----------

function mxGetOffset(p, needLen) {
    var raw = String(document.getElementById('mx-offset').value || '').trim();
    if (raw === '') return null;
    var off = mxParseVector(raw, p, '偏移向量');
    if (off.length !== needLen) {
        throw new Error('偏移向量长度 ' + off.length + ' 与 A 行数 ' + needLen + ' 不符（偏移按列加到结果，长度须等于 A 的行数）');
    }
    return off;
}

function mxAddOffset(rows, off, p) {
    for (var j = 0; j < rows[0].length; j++) {
        for (var i = 0; i < rows.length; i++) {
            var v = rows[i][j] + off[i];
            rows[i][j] = p !== null ? ((v % p) + p) % p : v;
        }
    }
    return rows;
}

// 验证 A·B ≡ I (mod p)
function mxMulEqI(A, B, p) {
    var n = A.length;
    for (var i = 0; i < n; i++) {
        for (var j = 0; j < n; j++) {
            var s = 0n;
            for (var k = 0; k < n; k++) s += A[i][k] * B[k][j];
            if (((s % p) + p) % p !== (i === j ? 1n : 0n)) return false;
        }
    }
    return true;
}

// 验证 A·adj = det·I（整数）
function mxMulEqAdjI(A, adj, det) {
    var n = A.length;
    for (var i = 0; i < n; i++) {
        for (var j = 0; j < n; j++) {
            var s = 0n;
            for (var k = 0; k < n; k++) s += A[i][k] * adj[k][j];
            if (s !== det * (i === j ? 1n : 0n)) return false;
        }
    }
    return true;
}

// 从 RREF 结果判定无解/唯一/多解，产出解文本；返回 { sol, lines }
function mxAnalyze(mat, aug, rr, n, ops, p) {
    var r = rr.rank;
    // 无解：任意行化简后出现「系数全零 = 增广非零」矛盾行（rank 止步后的全零行也要查）
    for (var i = 0; i < mat.length; i++) {
        var allZero = true;
        for (var j = 0; j < n; j++) if (!ops.isZero(mat[i][j])) { allZero = false; break; }
        if (allZero && !ops.isZero(aug[i])) {
            return { sol: null, lines: ['❌ 无解：第 ' + (i + 1) + ' 行化简为 0 = ' + ops.str(aug[i]) + '，矛盾（rank(A) = ' + r + ' < rank([A|b])）'] };
        }
    }
    var pv = {};
    rr.pivots.forEach(function (c) { pv[c] = true; });
    var free = [];
    for (var j2 = 0; j2 < n; j2++) if (!pv[j2]) free.push(j2);
    if (free.length === 0) {
        // 唯一解：x[主元列] = 增广列
        var x = new Array(n);
        for (var i2 = 0; i2 < r; i2++) x[rr.pivots[i2]] = aug[i2];
        var strs = x.map(function (v) { return ops.str(v); });
        return { sol: x, lines: ['✅ 唯一解（rank(A) = rank([A|b]) = ' + r + ' = 未知数个数）：', 'x =', mxFormat([strs])] };
    }
    // 多解：特解（自由变量取 0）+ 基础解系
    var lines = ['⚠️ 无穷多解（rank(A) = rank([A|b]) = ' + r + ' < ' + n + '，自由变量 ' + free.length + ' 个）：'];
    var x0 = new Array(n);
    for (var j3 = 0; j3 < n; j3++) x0[j3] = ops.zero;
    for (var i3 = 0; i3 < r; i3++) x0[rr.pivots[i3]] = aug[i3];
    lines.push('特解 x₀（自由变量取 0）=', mxFormat([x0.map(function (v) { return ops.str(v); })]));
    var names = free.map(function (c) { return 'x' + (c + 1); });
    lines.push('通解：x = x₀ + ' + names.map(function (nm) { return 't·' + nm; }).join(' + ') + '（t 任意' + (p !== null ? '，元素取自 mod ' + p : '') + '）');
    for (var f = 0; f < free.length; f++) {
        var v = new Array(n);
        for (var j4 = 0; j4 < n; j4++) v[j4] = ops.zero;
        v[free[f]] = ops.one;
        for (var i4 = 0; i4 < r; i4++) {
            var cf = mat[i4][free[f]];
            if (!ops.isZero(cf)) v[rr.pivots[i4]] = ops.sub(ops.zero, cf);
        }
        lines.push('基础解系 v' + (f + 1) + '（对应自由变量 ' + names[f] + '）=', mxFormat([v.map(function (vv) { return ops.str(vv); })]));
    }
    return { sol: x0, lines: lines };
}

// ---------- ① 矩阵乘法 A×B ----------

function mxMul() {
    var out = document.getElementById('mx-out');
    try {
        var p = mxParseMod();
        var A = mxParseMatrix(document.getElementById('mx-a').value, p, '矩阵 A');
        var B = mxParseMatrix(document.getElementById('mx-b').value, p, '矩阵 B');
        if (A[0].length !== B.length) {
            throw new Error('维度不匹配：A 为 ' + A.length + '×' + A[0].length + '，B 为 ' + B.length + '×' + B[0].length + '（要求 A 的列数 = B 的行数）');
        }
        var off = mxGetOffset(p, A.length);
        var C = [];
        for (var i = 0; i < A.length; i++) {
            var row = [];
            for (var j = 0; j < B[0].length; j++) {
                var s = 0n;
                for (var k = 0; k < A[0].length; k++) s += A[i][k] * B[k][j];
                if (p !== null) s = ((s % p) + p) % p;
                row.push(s);
            }
            C.push(row);
        }
        if (off) C = mxAddOffset(C, off, p);
        var label = 'A × B' + (off ? ' + 偏移（按列加）' : '') + (p !== null ? '  (mod ' + p + ')' : '  (整数精确)') + ' =';
        out.textContent = label + '\n' + mxFormat(mxToStrRows(C));
        showNotification('矩阵乘法完成（' + C.length + '×' + C[0].length + '）');
    } catch (e) {
        out.textContent = '❌ ' + (e.message || e);
    }
}

// ---------- ② 矩阵逆 A⁻¹（高斯-约当，存在性判定） ----------

function mxInv() {
    var out = document.getElementById('mx-out');
    try {
        var p = mxParseMod();
        var A = mxParseMatrix(document.getElementById('mx-a').value, p, '矩阵 A');
        var n = A.length;
        if (n !== A[0].length) throw new Error('求逆要求方阵，当前 A 为 ' + n + '×' + A[0].length);
        if (p !== null) {
            // 模 p：高斯-约当 [A|I] → [I|A⁻¹]；主元与 p 不互质时 div 抛错，即存在性判定
            var ops = mxOpsMod(p);
            var mat = A.map(function (row) { return row.slice(); });
            var I = [];
            for (var i = 0; i < n; i++) {
                var r = [];
                for (var j = 0; j < n; j++) r.push(i === j ? 1n : 0n);
                I.push(r);
            }
            var rr = mxRrefAug2(mat, I, ops);
            if (rr.rank < n) throw new Error('矩阵模 ' + p + ' 下不可逆（秩 ' + rr.rank + ' < ' + n + '，det ≡ 0 mod ' + p + '）');
            var detM = ((mxDetFrac(A).n % p) + p) % p;
            out.textContent = ['A⁻¹ (mod ' + p + ') =', mxFormat(mxToStrRows(I)), '',
                'det(A) mod ' + p + ' = ' + detM.toString(),
                '验证 A·A⁻¹ ≡ I (mod ' + p + ')：' + (mxMulEqI(A, I, p) ? '✅ 通过' : '❌ 失败')].join('\n');
        } else {
            // 整数精确：分数高斯-约当 [A|I]；输出 det / 伴随 adj / 分数逆 A⁻¹ = adj/det
            var opsF = mxOpsFrac();
            var matF = A.map(function (row) { return row.map(function (v) { return mxFInt(v); }); });
            var IF = [];
            for (var i2 = 0; i2 < n; i2++) {
                var r2 = [];
                for (var j2 = 0; j2 < n; j2++) r2.push(mxFInt(i2 === j2 ? 1n : 0n));
                IF.push(r2);
            }
            var rr2 = mxRrefAug2(matF, IF, opsF);
            if (rr2.rank < n) throw new Error('矩阵不可逆（秩 ' + rr2.rank + ' < ' + n + '，det = 0）');
            var det = mxDetFrac(A);
            if (det.d !== 1n) throw new Error('内部错误：整数矩阵行列式应为整数');
            var adj = [], invStr = [];
            for (var i3 = 0; i3 < n; i3++) {
                var adjRow = [], invRow = [];
                for (var j3 = 0; j3 < n; j3++) {
                    var em = mxFMul(IF[i3][j3], det); // adj = det·A⁻¹
                    if (em.d !== 1n) throw new Error('内部错误：伴随矩阵元素应为整数');
                    adjRow.push(em.n);
                    invRow.push(mxFStr(IF[i3][j3]));
                }
                adj.push(adjRow); invStr.push(invRow);
            }
            out.textContent = ['det(A) = ' + det.n.toString(), '',
                'adj(A)（伴随矩阵，adj = det·A⁻¹）=', mxFormat(mxToStrRows(adj)),
                '', 'A⁻¹ = adj(A) / det(A) =', mxFormat(invStr),
                '', '验证 A·adj(A) = det·I：' + (mxMulEqAdjI(A, adj, det.n) ? '✅ 通过' : '❌ 失败')].join('\n');
        }
        showNotification('矩阵求逆完成');
    } catch (e) {
        out.textContent = '❌ ' + (e.message || e);
    }
}

// ---------- ③ 解线性方程组 A·x = b（高斯消元 + 回代，RREF 判定） ----------

function mxSolve() {
    var out = document.getElementById('mx-out');
    try {
        var p = mxParseMod();
        var A = mxParseMatrix(document.getElementById('mx-a').value, p, '矩阵 A');
        var b = mxParseVector(document.getElementById('mx-vec').value, p, '向量 b');
        var m = A.length, n = A[0].length;
        if (b.length !== m) throw new Error('b 长度 ' + b.length + ' 与 A 行数 ' + m + ' 不符');
        var off = mxGetOffset(p, m);
        var res;
        if (p !== null) {
            // 模 p：RREF [A|b]
            var ops = mxOpsMod(p);
            var mat = A.map(function (row) { return row.slice(); });
            var aug = b.slice();
            var rr = mxRref(mat, aug, ops);
            res = mxAnalyze(mat, aug, rr, n, ops, p);
            var head = ['方程组 A·x = b  (mod ' + p + ')：'].concat(res.lines);
            if (off && res.sol) {
                // Hill 加密演示：密文 C = A·x₀ + 偏移（按列加）
                var c0 = res.sol.map(function (v, i) { return ((v + off[i]) % p + p) % p; });
                head.push('', '偏移演示（Hill 密文 C = A·x₀ + 偏移，按列加）=', mxFormat([c0.map(function (v) { return v.toString(); })]));
            }
            out.textContent = head.join('\n');
        } else {
            // 整数精确：分数 RREF [A|b]
            var opsF = mxOpsFrac();
            var matF = A.map(function (row) { return row.map(function (v) { return mxFInt(v); }); });
            var augF = b.map(function (v) { return mxFInt(v); });
            var rr2 = mxRref(matF, augF, opsF);
            res = mxAnalyze(matF, augF, rr2, n, opsF, null);
            out.textContent = ['方程组 A·x = b（整数精确，分数解）：'].concat(res.lines).join('\n');
        }
        showNotification('方程组求解完成');
    } catch (e) {
        out.textContent = '❌ ' + (e.message || e);
    }
}

// ---------- 整理矩阵格式：解析后以统一格式回填输入框 ----------

function mxTidy() {
    var out = document.getElementById('mx-out');
    try {
        var p = mxParseMod();
        var aEl = document.getElementById('mx-a');
        var bEl = document.getElementById('mx-b');
        var vEl = document.getElementById('mx-vec');
        var oEl = document.getElementById('mx-offset');
        var tidied = [];
        if (aEl.value.trim()) { aEl.value = mxFormat(mxToStrRows(mxParseMatrix(aEl.value, p, '矩阵 A'))); tidied.push('矩阵 A'); }
        if (bEl.value.trim()) { bEl.value = mxFormat(mxToStrRows(mxParseMatrix(bEl.value, p, '矩阵 B'))); tidied.push('矩阵 B'); }
        if (vEl.value.trim()) { vEl.value = mxParseVector(vEl.value, p, '向量 b').join(' '); tidied.push('向量 b'); }
        if (oEl.value.trim()) { oEl.value = mxParseVector(oEl.value, p, '偏移向量').join(' '); tidied.push('偏移向量'); }
        if (!tidied.length) { out.textContent = '请先在输入框填写矩阵或向量'; return; }
        out.textContent = '✅ 已整理：' + tidied.join('、') + '（统一为换行分行、空格分列、右对齐显示；模数 p = ' + (p === null ? '留空（整数精确）' : p.toString()) + '）';
    } catch (e) {
        out.textContent = '❌ ' + (e.message || e);
    }
}

function mxClear() {
    ['mx-a', 'mx-b', 'mx-vec', 'mx-offset', 'mx-p'].forEach(function (id) { document.getElementById(id).value = ''; });
    document.getElementById('mx-out').textContent = '输入矩阵后点击运算，结果在此显示';
}

// ---------------- 页面交互结束 ----------------

if (typeof module !== 'undefined' && module.exports) {
    module.exports.mxParseMatrix = mxParseMatrix;
    module.exports.mxParseVector = mxParseVector;
    module.exports.mxModInv = mxModInv;
    module.exports.mxFrac = mxFrac;
    module.exports.mxFAdd = mxFAdd;
    module.exports.mxFSub = mxFSub;
    module.exports.mxFMul = mxFMul;
    module.exports.mxFDiv = mxFDiv;
    module.exports.mxDetFrac = mxDetFrac;
    module.exports.mxRref = mxRref;
    module.exports.mxRrefAug2 = mxRrefAug2;
    module.exports.mxOpsFrac = mxOpsFrac;
    module.exports.mxOpsMod = mxOpsMod;
    module.exports.mxAnalyze = mxAnalyze;
    module.exports.mxFormat = mxFormat;
    module.exports.mxGcd = mxGcd;
}
