'use strict';

// ---------------- 密码工具箱 · 随机数检测页（page-rndcheck） ----------------
// GM/T 0005 随机性检测规范核心项的纯本地实现：
//   单比特频数 / 块内频数 / 扑克 / 游程总数 / 自相关(d=1,2,8,16) / 二元推导(k=3) /
//   近似熵(m=3) / 累加和(前向+后向)
// 统计函数采用 NIST SP 800-22 同款数值实现：erfc 近似（Abramowitz & Stegun）+
// 不完全 Gamma 函数 igamc（Numerical Recipes 连分式），显著性水平 α = 0.01。

// ---------- 数值基础 ----------
// 补余误差函数 erfc 近似（精度约 1e-7，NIST STS 同款）
function rcErfc(x) {
    var z = Math.abs(x);
    var t = 2 / (2 + z);
    var ty = 4 * t - 2;
    var cof = [-1.3026537197817093, 6.4196979235649026e-1, 1.9476473204185836e-2,
        -9.561514786808631e-3, -9.46595344482036e-4, 3.66839497852761e-4,
        4.2523324806907e-5, -2.00009401884777e-5, 5.439061697843e-7, -1.1e-7];
    var d = 0, dd = 0;
    for (var j = cof.length - 1; j > 0; j--) {
        var tmp = d;
        d = ty * d - dd + cof[j];
        dd = tmp;
    }
    var ans = t * Math.exp(-z * z + 0.5 * (cof[0] + ty * d) - dd);
    return x >= 0 ? ans : 2 - ans;
}

// 标准正态分布 Φ(z)
function rcPhi(z) { return 0.5 * rcErfc(-z / Math.SQRT2); }

// P 值钳制到 [0,1]（erfc 近似在极端 z 下可能溢出 1 一点点，仅影响显示）
function rcClamp01(p) { return p < 0 ? 0 : (p > 1 ? 1 : p); }

// ln Γ(x)（Numerical Recipes Lanczos 近似，精度约 2e-15）
function rcLogGamma(x) {
    var cof = [76.18009172947146, -86.50532032941677, 24.01409824083091,
        -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
    var y = x, tmp = x + 5.5;
    tmp -= (x + 0.5) * Math.log(tmp);
    var ser = 1.000000000190015;
    for (var j = 0; j < 6; j++) ser += cof[j] / ++y;
    return -tmp + Math.log(2.5066282746310005 * ser / x);
}

// 正则化下不完全 Gamma P(a,x)（级数展开，含 lnΓ(a) 归一化项）
function rcIgam(a, x) {
    var sum = 1 / a, del = sum, ap = a;
    for (var n = 0; n < 300; n++) {
        ap++;
        del *= x / ap;
        sum += del;
        if (Math.abs(del) < Math.abs(sum) * 1e-12) break;
    }
    return sum * Math.exp(-x + a * Math.log(x) - rcLogGamma(a));
}

// 正则化上不完全 Gamma Q(a,x) = igamc（连分式，NIST STS 同款）
function rcIgac(a, x) {
    if (x <= 0) return 1;
    if (x < a + 1) return 1 - rcIgam(a, x);
    var b = x + 1 - a, c = 1 / 1e-300, d = 1 / b, h = d;
    for (var i = 1; i <= 300; i++) {
        var an = -i * (i - a);
        b += 2;
        d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300;
        c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300;
        d = 1 / d;
        var del = d * c;
        h *= del;
        if (Math.abs(del - 1) < 1e-12) break;
    }
    return Math.exp(-x + a * Math.log(x) - rcLogGamma(a)) * h;
}

// ---------- 输入解析：Hex 或 0/1 串 → 比特数组 ----------
function rcInputToBits(raw) {
    raw = raw.replace(/\s+/g, '').replace(/0[xX]/, '');
    var bits;
    if (/^[01]+$/.test(raw)) bits = raw.split('').map(function (c) { return +c; });
    else if (/^[0-9a-fA-F]+$/.test(raw)) {
        if (raw.length > 2000000) throw new Error('Hex 输入过长（上限 200 万字符）');
        bits = new Uint8Array(raw.length * 4);
        var k = 0;
        for (var i = 0; i < raw.length; i++) {
            var v = parseInt(raw[i], 16);
            bits[k++] = (v >> 3) & 1; bits[k++] = (v >> 2) & 1;
            bits[k++] = (v >> 1) & 1; bits[k++] = v & 1;
        }
    } else throw new Error('输入必须是 Hex 或 0/1 二进制串');
    if (bits.length < 100) throw new Error('样本长度需 ≥ 100 比特（当前 ' + bits.length + '）');
    return bits;
}

// ---------- 各检测项（返回 {name, stat, p, note}） ----------
// ① 单比特频数
function rcMonobit(b) {
    var s = 0;
    for (var i = 0; i < b.length; i++) s += b[i] ? 1 : -1;
    var p = rcClamp01(rcErfc(Math.abs(s) / Math.sqrt(2 * b.length)));
    return { name: '单比特频数', stat: 'S = ' + s, p: p };
}
// ② 块内频数（M=100，末尾不足一块的丢弃）
function rcBlockFreq(b, M) {
    var N = Math.floor(b.length / M);
    if (N < 1) return { name: '块内频数(M=' + M + ')', stat: '—', p: -1, note: '长度不足一块' };
    var chi2 = 0;
    for (var i = 0; i < N; i++) {
        var ones = 0;
        for (var j = 0; j < M; j++) ones += b[i * M + j];
        var pi = ones / M;
        chi2 += (pi - 0.5) * (pi - 0.5);
    }
    chi2 *= 4 * M;
    return { name: '块内频数(M=' + M + ')', stat: 'χ²=' + chi2.toFixed(4), p: rcIgac(N / 2, chi2 / 2), note: '块数 N=' + N };
}
// ③ 扑克检测（m=4）
function rcPoker(b, m) {
    var n = b.length, cnt = 1 << m, counts = new Array(cnt).fill(0);
    if (n < 5 * cnt) return { name: '扑克(m=' + m + ')', stat: '—', p: -1, note: '长度需 ≥ 5·2^m' };
    var blocks = Math.floor(n / m);
    for (var i = 0; i < blocks; i++) {
        var v = 0;
        for (var j = 0; j < m; j++) v = (v << 1) | b[i * m + j];
        counts[v]++;
    }
    var chi2 = 0;
    for (var k = 0; k < cnt; k++) chi2 += counts[k] * counts[k];
    chi2 = cnt / blocks * chi2 - blocks;
    return { name: '扑克(m=' + m + ')', stat: 'χ²=' + chi2.toFixed(4), p: rcIgac((cnt - 1) / 2, chi2 / 2) };
}
// ④ 游程总数（前提：单比特频数通过，即 |π−0.5| < 2/√n）
function rcRuns(b) {
    var n = b.length, ones = 0;
    for (var i = 0; i < n; i++) ones += b[i];
    var pi = ones / n;
    if (Math.abs(pi - 0.5) >= 2 / Math.sqrt(n)) {
        return { name: '游程总数', stat: 'π=' + pi.toFixed(4), p: -1, note: '前提不满足（频数检验未通过）' };
    }
    var v = 1;
    for (var i = 0; i < n - 1; i++) if (b[i] !== b[i + 1]) v++;
    var z = Math.abs(v - 2 * n * pi * (1 - pi)) / (2 * Math.sqrt(2 * n) * pi * (1 - pi));
    return { name: '游程总数', stat: 'V=' + v, p: rcClamp01(rcErfc(z)) };
}
// ⑤ 自相关检测（d=1,2,8,16；正态近似）
function rcAutocorr(b, d) {
    var n = b.length, ad = 0;
    for (var i = 0; i < n - d; i++) ad += b[i] ^ b[i + d];
    var z = Math.abs(2 * ad - (n - d)) / Math.sqrt(n - d);
    return { name: '自相关(d=' + d + ')', stat: 'AD=' + ad, p: rcClamp01(2 * (1 - rcPhi(z))), note: 'Z=' + z.toFixed(4) };
}
// ⑥ 二元推导（k=3 次相邻异或推导后做单比特检验）
function rcDerivative(b, k) {
    var cur = b.slice();
    for (var t = 0; t < k; t++) {
        var nxt = new Uint8Array(cur.length - 1);
        for (var i = 0; i < nxt.length; i++) nxt[i] = cur[i] ^ cur[i + 1];
        cur = nxt;
    }
    var ones = 0;
    for (var j = 0; j < cur.length; j++) ones += cur[j];
    var s = 2 * ones - cur.length;
    return { name: '二元推导(k=' + k + ')', stat: "n'=" + cur.length + ', 1数=' + ones, p: rcClamp01(rcErfc(Math.abs(s) / Math.sqrt(2 * cur.length))) };
}
// ⑦ 近似熵（m 阶，循环窗口）
function rcApEn(b, m) {
    var n = b.length;
    function phi(mm) {
        var count = new Array(1 << mm).fill(0);
        var v = 0, mask = (1 << mm) - 1;
        for (var i = 0; i < n; i++) {
            v = ((v << 1) | b[(i + mm - 1) % n]) & mask;
            count[v]++;
        }
        var s = 0;
        for (var k = 0; k < count.length; k++) {
            if (count[k] > 0) { var p = count[k] / n; s += p * Math.log(p); }
        }
        return s;
    }
    var ap = phi(m) - phi(m + 1);
    var chi2 = 2 * n * (Math.LN2 - ap);
    return { name: '近似熵(m=' + m + ')', stat: 'ApEn=' + ap.toFixed(6), p: rcIgac(Math.pow(2, m - 1), chi2 / 2) };
}
// ⑧ 累加和（前向 + 后向，NIST SP 800-22 公式）
function rcCusumP(n, smax) {
    if (smax === 0) smax = 1;
    var z = smax / Math.sqrt(n), sum = 0;
    var kStart = Math.floor((-n / smax + 1) / 4), kEnd = Math.floor((n / smax - 1) / 4);
    for (var k = kStart; k <= kEnd; k++) {
        sum += rcPhi((4 * k + 1) * z) - rcPhi((4 * k - 1) * z);
        sum += rcPhi((4 * k - 3) * z) - rcPhi((4 * k + 3) * z);
    }
    // 数值噪声可能让 1−sum 略超界，钳制到 [0,1]
    var p = 1 - sum;
    return p < 0 ? 0 : (p > 1 ? 1 : p);
}
function rcCusum(b) {
    var n = b.length, s = 0, sf = 0, s2 = 0, sb = 0;
    for (var i = 0; i < n; i++) {
        s += b[i] ? 1 : -1; if (Math.abs(s) > sf) sf = Math.abs(s);
        s2 += b[n - 1 - i] ? 1 : -1; if (Math.abs(s2) > sb) sb = Math.abs(s2);
    }
    return [
        { name: '累加和(前向)', stat: 'Smax=' + sf, p: rcCusumP(n, sf) },
        { name: '累加和(后向)', stat: 'Smax=' + sb, p: rcCusumP(n, sb) }
    ];
}


// ---------- GM/T 0005 全套补充检测（编号与参考站一致） ----------
// ③' 扑克 m=8（同 rcPoker，m=8）
// ⑤⑥ 重叠子序列检测（Serial Test）：所有 m 位模式的频次偏差 χ²
function rcSerial(b, m) {
    var n = b.length;
    if (n < m * 100) return { name: '重叠子序列(m=' + m + ')', stat: '—', p: -1, note: '长度不足' };
    // NIST/GM/T Serial：n 个循环 m 位子串（首尾相接），∇ψ²(m) = ψ²(m) − ψ²(m−1)
    function psiSeq(mm) {
        var cnt2 = 1 << mm;
        var counts = new Array(cnt2).fill(0);
        var v2 = 0, mask2 = cnt2 - 1;
        for (var i2 = 0; i2 < n + mm - 1; i2++) {
            v2 = ((v2 << 1) | b[i2 % n]) & mask2;
            if (i2 >= mm - 1) counts[v2]++;
        }
        var s = 0;
        for (var k2 = 0; k2 < cnt2; k2++) s += counts[k2] * counts[k2];
        return cnt2 / n * s - n;
    }
    var psiM = psiSeq(m);
    var psiM1 = m > 1 ? psiSeq(m - 1) : 0;
    var dv = psiM - psiM1;
    var df = (1 << m) - (1 << (m - 1));
    return { name: '重叠子序列(m=' + m + ')', stat: 'Δψ²=' + dv.toFixed(4), p: rcIgac(df / 2, dv / 2) };
}
// ⑧ 游程分布检测：各长度游程个数的 χ² 检验（长度 1..maxRun 桶 + ≥maxRun 尾桶）
function rcRunsDist(b) {
    // GM/T 0005 游程分布：0 游程与 1 游程分别按长度 1..V 统计（V=⌈log2 n⌉−2），
    // 期望 e_i = (n+2−i)/2^(i+2)，χ² = Σ (obs−e)²/e，自由度 2V−2
    var n = b.length;
    var V = Math.max(4, Math.ceil(Math.log2(n)) - 2);
    if (n < 100) return { name: '游程分布', stat: '—', p: -1, note: '长度不足' };
    var obs0 = new Array(V).fill(0), obs1 = new Array(V).fill(0);
    var runLen = 1;
    for (var i = 1; i < n; i++) {
        if (b[i] === b[i - 1]) { runLen++; continue; }
        var bucket = Math.min(runLen, V) - 1;
        if (b[i - 1]) obs1[bucket]++; else obs0[bucket]++;
        runLen = 1;
    }
    var last = Math.min(runLen, V) - 1;
    if (b[n - 1]) obs1[last]++; else obs0[last]++;
    var chi2 = 0, df = 0;
    for (var L = 1; L <= V; L++) {
        var e = (n + 2 - L) / Math.pow(2, L + 2);
        if (e >= 5) {
            chi2 += (obs0[L - 1] - e) * (obs0[L - 1] - e) / e + (obs1[L - 1] - e) * (obs1[L - 1] - e) / e;
            df += 2;
        }
    }
    df = Math.max(1, df - 2);
    return { name: '游程分布', stat: 'χ²=' + chi2.toFixed(2), p: rcIgac(df / 2, chi2 / 2) };
}
// ⑪' 二元推导 k=7（同 rcDerivative 参数化）
// ⑱ 矩阵秩检测（32×32 GF(2) 高斯消元，秩 3 桶 χ²）
function rcMatrixRank(b) {
    var Q = 32, rows = Math.floor(b.length / (Q * Q));
    if (rows < 20) return { name: '矩阵秩', stat: '—', p: -1, note: '长度不足（需 ≥20 个 32×32 矩阵）' };
    var cnt = [0, 0, 0]; // 桶：秩=Q、秩=Q-1、秩<Q-1
    for (var m = 0; m < rows; m++) {
        var mat = new Array(Q);
        var rr, cc;
        for (rr = 0; rr < Q; rr++) {
            var row = new Uint8Array(Q);
            for (cc = 0; cc < Q; cc++) row[cc] = b[m * Q * Q + rr * Q + cc];
            mat[rr] = row;
        }
        var rank = 0;
        for (var col2 = 0; col2 < Q && rank < Q; col2++) {
            var piv = -1;
            for (rr = rank; rr < Q; rr++) if (mat[rr][col2]) { piv = rr; break; }
            if (piv >= 0) {
                var tmp = mat[rank]; mat[rank] = mat[piv]; mat[piv] = tmp;
                for (var r2 = rank + 1; r2 < Q; r2++)
                    if (mat[r2][col2])
                        for (var c2 = col2; c2 < Q; c2++) mat[r2][c2] ^= mat[rank][c2];
                rank++;
            }
        }
        if (rank === Q) cnt[2]++;
        else if (rank === Q - 1) cnt[1]++;
        else cnt[0]++;
    }
    // NIST 理论概率（Q=32）：p0≈0.2888, p1≈0.5776, p2≈0.1336
    var p0 = 0.2888, p1 = 0.5776, p2 = 0.1336;
    // 桶-概率配对：cnt[2]=秩Q↔p0、cnt[1]=秩Q-1↔p1、cnt[0]=秩<Q-1↔p2
    var chi2 = (cnt[2] - rows * p0) * (cnt[2] - rows * p0) / (rows * p0) +
        (cnt[1] - rows * p1) * (cnt[1] - rows * p1) / (rows * p1) +
        (cnt[0] - rows * p2) * (cnt[0] - rows * p2) / (rows * p2);
    return { name: '矩阵秩', stat: '秩Q/Q-1/<Q-1=' + cnt[2] + '/' + cnt[1] + '/' + cnt[0], p: rcIgac(2, chi2 / 2) };
}
// ㉗ Maurer 通用统计（L=7, Q=1280 简化版）
function rcMaurer(b, L, Q) {
    var n = b.length;
    if (n < Q * L + 10 * L * (1 << L)) return { name: 'Maurer(L=' + L + ')', stat: '—', p: -1, note: '长度不足' };
    var table = new Array(1 << L).fill(0);
    var i;
    for (i = 0; i < Q; i++) {
        var v = 0;
        for (var j = 0; j < L; j++) v = (v << 1) | b[i * L + j];
        table[v] = i + 1;
    }
    var sum = 0, count = 0;
    for (i = Q; i < Math.floor(n / L); i++) {
        var v2 = 0;
        for (var j2 = 0; j2 < L; j2++) v2 = (v2 << 1) | b[i * L + j2];
        var dist = i + 1 - table[v2];
        table[v2] = i + 1;
        sum += Math.log(dist) / Math.LN2;
        count++;
    }
    var f = sum / count;
    // 期望与方差（L=7 近似）：E≈6.195, σ≈3.125/√count（NIST 表）
    var expected = [null, null, null, null, null, null, 6.195][L] || 6.195;
    var sigma = 3.125 / Math.sqrt(count);
    var z = Math.abs(f - expected) / sigma;
    return { name: 'Maurer(L=' + L + ',Q=' + Q + ')', stat: 'f=' + f.toFixed(5), p: rcClamp01(rcErfc(z / Math.SQRT2)) };
}

// 全套检测（按参考站编号组织）
function rcRunAll(bits) {
    // 按参考站编号（GM/T 0005-2021）：[9][10][18][24][25][27][28] 待后续批次
    var rs = [
        rcMonobit(bits),                                        // [1]
        rcBlockFreq(bits, 100),                                 // [2]
        rcPoker(bits, 4),                                       // [3]
        rcPoker(bits, 8),                                       // [4]
        rcSerial(bits, 3),                                      // [5]
        rcSerial(bits, 5),                                      // [6]
        rcRuns(bits),                                           // [7]
        rcRunsDist(bits),                                       // [8]
        rcDerivative(bits, 3),                                  // [11]
        rcDerivative(bits, 7),                                  // [12]
        rcAutocorr(bits, 1),                                    // [13]
        rcAutocorr(bits, 2),                                    // [14]
        rcAutocorr(bits, 8),                                    // [15]
        rcAutocorr(bits, 16),                                   // [16]
        rcMatrixRank(bits),                                     // [18]
        rcCusum(bits)[0],                                       // [19]
        rcCusum(bits)[1],                                       // [20]
        rcApEn(bits, 2),                                        // [21]
        rcApEn(bits, 5),                                        // [22]
        rcMaurer(bits, 7, 1280)                                 // [27]
    ];
    return rs;
}

// 渲染
function rcRender(outEl, results, alpha) {
    var html = '<table style="border-collapse:collapse;width:100%;font-size:13px;">' +
        '<tr style="background:#f0f4f8;"><th style="border:1px solid #ccd;padding:6px;text-align:left;">检测项</th>' +
        '<th style="border:1px solid #ccd;padding:6px;">统计量</th>' +
        '<th style="border:1px solid #ccd;padding:6px;">P 值</th>' +
        '<th style="border:1px solid #ccd;padding:6px;">结论(α=' + alpha + ')</th></tr>';
    var pass = 0, total = 0;
    results.forEach(function (r) {
        var ok;
        if (r.p < 0) { ok = false; html += '<tr><td style="border:1px solid #ccd;padding:6px;">' + r.name +
            '</td><td style="border:1px solid #ccd;padding:6px;text-align:center;">' + r.stat +
            '</td><td style="border:1px solid #ccd;padding:6px;text-align:center;">—</td>' +
            '<td style="border:1px solid #ccd;padding:6px;color:#d9534f;">' + (r.note || '未通过') + '</td></tr>'; }
        else {
            total++; ok = r.p >= alpha; if (ok) pass++;
            html += '<tr><td style="border:1px solid #ccd;padding:6px;">' + r.name +
                '</td><td style="border:1px solid #ccd;padding:6px;text-align:center;">' + r.stat +
                '</td><td style="border:1px solid #ccd;padding:6px;text-align:center;">' + r.p.toFixed(6) +
                '</td><td style="border:1px solid #ccd;padding:6px;color:' + (ok ? '#2e7d32' : '#d9534f') + ';">' +
                (ok ? '✅ 通过' : '❌ 未通过') + '</td></tr>';
        }
    });
    html += '</table>';
    html += '<div style="margin-top:10px;font-weight:bold;">总体：' + pass + ' / ' + total + ' 项通过' +
        (pass === total ? ' —— 未发现显著非随机特征' : ' —— 存在未通过项，序列可能具有非随机特征') + '</div>';
    outEl.innerHTML = html;
}

// 检测项编号→函数映射（参考站编号；false = 已规划待实现）
var RC_ITEMS = [
    { id: 1, label: '单比特频数检测', fn: function (b) { return [rcMonobit(b)]; } },
    { id: 2, label: '块内频数检测', fn: function (b) { return [rcBlockFreq(b, 100)]; } },
    { id: 3, label: '扑克检测 m=4', fn: function (b) { return [rcPoker(b, 4)]; } },
    { id: 4, label: '扑克检测 m=8', fn: function (b) { return [rcPoker(b, 8)]; } },
    { id: 5, label: '重叠子序列检测 m=3', fn: function (b) { return [rcSerial(b, 3)]; } },
    { id: 6, label: '重叠子序列检测 m=5', fn: function (b) { return [rcSerial(b, 5)]; } },
    { id: 7, label: '游程总数检测', fn: function (b) { return [rcRuns(b)]; } },
    { id: 8, label: '游程分布检测', fn: function (b) { return [rcRunsDist(b)]; } },
    { id: 9, label: '块内最长"0"游程检测', fn: null },
    { id: 10, label: '块内最长"1"游程检测', fn: null },
    { id: 11, label: '二元推导检测 k=3', fn: function (b) { return [rcDerivative(b, 3)]; } },
    { id: 12, label: '二元推导检测 k=7', fn: function (b) { return [rcDerivative(b, 7)]; } },
    { id: 13, label: '自相关检测 d=1', fn: function (b) { return [rcAutocorr(b, 1)]; } },
    { id: 14, label: '自相关检测 d=2', fn: function (b) { return [rcAutocorr(b, 2)]; } },
    { id: 15, label: '自相关检测 d=8', fn: function (b) { return [rcAutocorr(b, 8)]; } },
    { id: 16, label: '自相关检测 d=16', fn: function (b) { return [rcAutocorr(b, 16)]; } },
    { id: 18, label: '矩阵秩检测', fn: function (b) { return [rcMatrixRank(b)]; } },
    { id: 19, label: '累加和检测（前向）', fn: function (b) { return [rcCusum(b)[0]]; } },
    { id: 20, label: '累加和检测（后向）', fn: function (b) { return [rcCusum(b)[1]]; } },
    { id: 21, label: '近似熵检测 m=2', fn: function (b) { return [rcApEn(b, 2)]; } },
    { id: 22, label: '近似熵检测 m=5', fn: function (b) { return [rcApEn(b, 5)]; } },
    { id: 24, label: '线性复杂度检测 m=500', fn: null },
    { id: 25, label: '线性复杂度检测 m=1000', fn: null },
    { id: 27, label: 'Maurer 通用统计检测 L=7，Q=1280', fn: function (b) { return [rcMaurer(b, 7, 1280)]; } },
    { id: 28, label: '离散傅里叶检测', fn: null }
];

function rcRunSelected(bits, selectedIds) {
    var rs = [];
    RC_ITEMS.forEach(function (item) {
        if (selectedIds.indexOf(item.id) < 0) return;
        if (!item.fn) {
            rs.push({ name: item.label, stat: '—', p: -1, note: '待后续批次实现' });
        } else {
            item.fn(bits).forEach(function (r) { rs.push(r); });
        }
    });
    return rs;
}

function rndCheckRun() {
    var outEl = document.getElementById('rnd-out');
    try {
        var bits = rcInputToBits(document.getElementById('rnd-in').value.trim());
        if (bits.length > 4000000) throw new Error('样本过长（上限 400 万比特）');
        outEl.textContent = '检测中…';
        setTimeout(function () {
            var rs = rcRunAll(bits);
            rcRender(outEl, rs, 0.01);
            showNotification('随机性检测完成');
        }, 30);
    } catch (e) {
        outEl.textContent = '❌ ' + (e.message || e);
    }
}

// 随机自检：crypto.getRandomValues 生成 100 万比特真随机序列并检测
function rndCheckSelfTest() {
    var outEl = document.getElementById('rnd-out');
    var total = 1000000;
    var bytes = new Uint8Array(total / 8);
    for (var off = 0; off < bytes.length; off += 65536) {
        crypto.getRandomValues(bytes.subarray(off, Math.min(off + 65536, bytes.length)));
    }
    var bits = new Uint8Array(total);
    for (var i = 0; i < bytes.length; i++) {
        var v = bytes[i];
        for (var j = 0; j < 8; j++) bits[i * 8 + j] = (v >> (7 - j)) & 1;
    }
    outEl.textContent = '已生成 ' + total + ' 比特 Web Crypto 随机序列，检测中…';
    setTimeout(function () {
        var rs = rcRunAll(bits);
        rcRender(outEl, rs, 0.01);
        showNotification('随机自检完成');
    }, 30);
}

function rndCheckFill() {
    // 示例：弱随机序列（交替 01 长串）——预期多项不通过
    var s = '';
    for (var i = 0; i < 20000; i++) s += (i % 8 < 4) ? '1' : '0';
    document.getElementById('rnd-in').value = s;
}

function rndToggleAll(master) {
    document.querySelectorAll('.rnd-method:not([disabled])').forEach(function (el) { el.checked = master.checked; });
    rndUpdateCount();
}
function rndUpdateCount() {
    var n = document.querySelectorAll('.rnd-method:checked').length;
    var el = document.getElementById('rnd-sel-count');
    if (el) el.textContent = '已选 ' + n + ' 项';
}
document.addEventListener('change', function (e) {
    if (e.target && e.target.classList && e.target.classList.contains('rnd-method')) rndUpdateCount();
});
