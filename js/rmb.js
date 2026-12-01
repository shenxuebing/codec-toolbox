'use strict';

// ---------------- 人民币大小写互转（第 40 页 page-rmb） ----------------
// 转换规则依据银行/央行《正确填写票据和结算凭证的基本规定》：
// ① 数字 0-9 → 零壹贰叁肆伍陆柒捌玖；位单位 拾佰仟（组内 4 位），组单位 万亿
//    （每 4 位一组，从右向左），金额单位 元角分，结尾"整"
// ② "拾"前必须带"壹"（10 → 壹拾，15 → 壹拾伍）
// ③ 连续零合并为一个；整段末尾零不写；跨组补零只补一个
//    （10050000 → 壹仟零伍拾万；100000000 → 壹亿——末组全零不补零）
// ④ 角分：有"分"不写"整"；只有"角"写"角整"；元角之间缺角补零（1.06 → 壹元零陆分）；
//    金额不足壹元不写"零元"（0.56 → 伍角陆分；0.06 → 陆分）；零金额 → 零元整

var RMB_DIGITS = '零壹贰叁肆伍陆柒捌玖';
var RMB_INT_UNITS = ['', '拾', '佰', '仟'];       // 组内位单位（低位到高位）
var RMB_GROUP_UNITS = ['', '万', '亿', '万亿'];    // 组单位（4 位一组；第 4 组覆盖 13~15 位整数的最高段）
var RMB_MAX_INT_LEN = 16;                          // 整数位上限（超出会超 JS 安全整数，反向解析失真）

// 4 位以内数字串 → 组内大写（组内零合并、尾零去掉、前导零保留为"零"供跨组拼接）。
// 例：'1005'→壹仟零伍；'10'→壹拾；'0010'→零壹拾；'0000'→''（全零组）
function rmbGroup4ToCN(g) {
    var out = '';
    var pendingZero = false;
    for (var i = 0; i < g.length; i++) {
        var digit = g.charCodeAt(i) - 48;
        var unit = RMB_INT_UNITS[g.length - 1 - i];
        if (digit === 0) {
            pendingZero = true; // 等下一个非零位时输出一个零（连续零合并）
        } else {
            if (pendingZero) {
                out += '零';
                pendingZero = false;
            }
            out += RMB_DIGITS[digit] + unit;
        }
    }
    // 尾部 pendingZero 不输出（段末零不写）
    return out;
}

// 整数部分（纯数字串，无前导零）→ 大写。空串当整数为 0。
// 例：'10050000'→壹仟零伍拾万；'100000000'→壹亿；'10001'→壹万零壹
function rmbIntToCN(intStr) {
    if (intStr === '0' || intStr === '') return '';
    // 从右按 4 位分组
    var groups = [];
    for (var end = intStr.length; end > 0; end -= 4) {
        var start = Math.max(0, end - 4);
        groups.push(intStr.slice(start, end));
    }
    // groups[0] 是最低组；从最高组（数组末尾）向低组拼接
    var out = '';
    var pendingZero = false; // 中间全零组等待补零
    for (var gi = groups.length - 1; gi >= 0; gi--) {
        var gCN = rmbGroup4ToCN(groups[gi]);
        if (gCN === '') {
            // 全零组：中间组标记待补零；末尾全零组靠"后面没有非零组"自然不输出
            if (out !== '') pendingZero = true;
        } else {
            // 跨组补零：仅当组内未自带前导零（gCN 以"零"开头时不再重复补）
            if (pendingZero && out !== '' && gCN.charAt(0) !== '零') out += '零';
            pendingZero = false;
            out += gCN + RMB_GROUP_UNITS[gi];
        }
    }
    return out;
}

// 数字金额字符串 → 人民币大写。非法输入抛 Error（message 直接可展示）。
// 支持负数（前缀"负"）、千分位逗号、最多 2 位小数
function rmbNumberToCN(input) {
    var s = String(input == null ? '' : input).trim().replace(/,/g, '').replace(/\s+/g, '');
    if (s === '') throw new Error('请输入金额');
    var negative = false;
    if (s.charAt(0) === '-') { negative = true; s = s.slice(1); }
    if (!/^\d+(\.\d+)?$/.test(s)) throw new Error('金额格式不正确（示例：1234.56）');
    var dot = s.indexOf('.');
    var intStr = dot === -1 ? s : s.slice(0, dot);
    var decStr = dot === -1 ? '' : s.slice(dot + 1);
    if (intStr.length > 1 && intStr.charAt(0) === '0') throw new Error('整数部分不能有前导零');
    if (intStr.length > RMB_MAX_INT_LEN) throw new Error('整数部分最多 ' + RMB_MAX_INT_LEN + ' 位');
    if (decStr.length > 2) throw new Error('小数最多 2 位（角/分），请先自行取整');
    // 补齐两位小数（'5' → 角 5 分缺省 0）
    var jiao = decStr.length >= 1 ? decStr.charCodeAt(0) - 48 : 0;
    var fen = decStr.length >= 2 ? decStr.charCodeAt(1) - 48 : 0;
    var hasInt = intStr !== '0' && intStr !== '';
    var hasJiao = jiao > 0, hasFen = fen > 0;
    var noDec = !hasJiao && !hasFen;

    var prefix = negative ? '负' : '';
    if (!hasInt && noDec) return prefix + '零元整';

    var out = prefix + rmbIntToCN(intStr);
    if (hasInt) {
        out += '元';
        if (noDec) return out + '整';
        if (hasJiao && !hasFen) return out + RMB_DIGITS[jiao] + '角整';
        if (hasJiao && hasFen) return out + RMB_DIGITS[jiao] + '角' + RMB_DIGITS[fen] + '分';
        // 角为 0 分非 0：元与分之间补"零"
        return out + '零' + RMB_DIGITS[fen] + '分';
    }
    // 不足壹元：不写"零元"
    if (hasJiao && !hasFen) return prefix + RMB_DIGITS[jiao] + '角整';
    if (hasJiao && hasFen) return prefix + RMB_DIGITS[jiao] + '角' + RMB_DIGITS[fen] + '分';
    return prefix + RMB_DIGITS[fen] + '分'; // 0.06 → 陆分
}

// 大写 → 数字金额字符串。非法字符/结构抛 Error。
// 解析采用分级累加：亿/万为组乘数，元切换到小数（角 ×0.1、分 ×0.01）
function rmbCNToNumber(cn) {
    var s = String(cn == null ? '' : cn).trim()
        .replace(/人民币|人民币大写|整|正/g, '');
    if (s === '') throw new Error('请输入大写金额');
    var negative = false;
    if (s.charAt(0) === '负') { negative = true; s = s.slice(1); }

    var yi = 0, wan = 0, rest = 0, curDigit = -1; // curDigit=-1 表示尚未读到数字
    var intDone = false, decJ = null, decF = null; // 小数记数字本身，不浮点累加
    for (var i = 0; i < s.length; i++) {
        var ch = s.charAt(i);
        var di = RMB_DIGITS.indexOf(ch);
        if (di >= 0) {
            curDigit = di;
        } else if (ch === '拾' || ch === '佰' || ch === '仟') {
            var unit = ch === '拾' ? 10 : (ch === '佰' ? 100 : 1000);
            rest += (curDigit >= 0 ? curDigit : 1) * unit; // "拾"开头无数字按 1（容错"拾元"）
            curDigit = -1;
        } else if (ch === '万') {
            wan += (rest + (curDigit >= 0 ? curDigit : 0)) * 10000;
            rest = 0; curDigit = -1;
        } else if (ch === '亿') {
            yi += (wan + rest + (curDigit >= 0 ? curDigit : 0)) * 100000000;
            wan = 0; rest = 0; curDigit = -1;
        } else if (ch === '元') {
            intDone = true;
            rest += curDigit >= 0 ? curDigit : 0; // 元前个位并入（curDigit 将被角/分复用）
            curDigit = -1;
        } else if (ch === '角') {
            decJ = curDigit >= 0 ? curDigit : 0;
            curDigit = -1;
        } else if (ch === '分') {
            decF = curDigit >= 0 ? curDigit : 0;
            curDigit = -1;
        } else if (ch === '零') {
            continue;
        } else {
            throw new Error('包含无法识别的字符：' + ch);
        }
    }
    if (!intDone) {
        // 没写"元"：剩余层级并入整数（如只输入"壹佰贰拾"）
    }
    var intPart = yi + wan + rest + (curDigit >= 0 ? curDigit : 0);
    if (!isFinite(intPart)) throw new Error('数值超出可表示范围');
    // 小数按数字字符直接拼（无浮点运算，角分位零失真）
    var out = String(intPart);
    if (decJ !== null || decF !== null) {
        out += '.' + (decJ !== null ? decJ : 0) + (decF !== null ? decF : 0);
        out = out.replace(/0$/, ''); // 只补了分位时去尾零（.50 → .5）
    }
    return (negative ? '-' : '') + out;
}

// ---------------- 页面 UI（page-rmb） ----------------

// 数字 → 大写：输入即转（容错中间态，非法时提示不覆盖上次结果）
function rmbNumOnChange() {
    var outEl = document.getElementById('rmb-cn-result');
    var input = document.getElementById('rmb-num-input').value;
    try {
        var cn = rmbNumberToCN(input);
        outEl.textContent = cn;
        document.getElementById('rmb-num-err').textContent = '';
    } catch (e) {
        outEl.textContent = input.trim() === '' ? '' : '—';
        document.getElementById('rmb-num-err').textContent = e.message;
    }
}

// 大写 → 数字：输入即转
function rmbCNOnChange() {
    var outEl = document.getElementById('rmb-num-result');
    var input = document.getElementById('rmb-cn-input').value;
    try {
        var num = rmbCNToNumber(input);
        outEl.textContent = num;
        document.getElementById('rmb-cn-err').textContent = '';
    } catch (e) {
        outEl.textContent = input.trim() === '' ? '' : '—';
        document.getElementById('rmb-cn-err').textContent = e.message;
    }
}

function rmbCopyResult(elId) {
    var el = document.getElementById(elId);
    if (!el || !el.textContent) return;
    var done = function () { showNotification('已复制'); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(el.textContent).then(done, function () { rmbFallbackCopy(el, done); });
    } else {
        rmbFallbackCopy(el, done);
    }
}

// clipboard API 不可用（file:// 无 https）时的 execCommand 兜底
function rmbFallbackCopy(el, done) {
    var ta = document.createElement('textarea');
    ta.value = el.textContent;
    document.body.appendChild(ta);
    ta.select();
    try {
        document.execCommand('copy');
        done();
    } catch (e) {
        showNotification('复制失败，请手动选择文本');
    }
    document.body.removeChild(ta);
}

// 大写数字对照表渲染：数字大写（0-9）、位/组单位、金额单位，超大字号便于对照
function rmbRenderChart() {
    var digitBox = document.getElementById('rmb-chart-digits');
    var unitBox = document.getElementById('rmb-chart-units');
    if (!digitBox) return;
    var items = [
        { num: '0', cn: '零' }, { num: '1', cn: '壹' }, { num: '2', cn: '贰' },
        { num: '3', cn: '叁' }, { num: '4', cn: '肆' }, { num: '5', cn: '伍' },
        { num: '6', cn: '陆' }, { num: '7', cn: '柒' }, { num: '8', cn: '捌' },
        { num: '9', cn: '玖' }
    ];
    items.forEach(function (it) {
        var cell = document.createElement('div');
        cell.className = 'rmb-chart-cell';
        var numEl = document.createElement('div');
        numEl.className = 'rmb-chart-num';
        numEl.textContent = it.num;
        var cnEl = document.createElement('div');
        cnEl.className = 'rmb-chart-cn';
        cnEl.textContent = it.cn;
        cell.appendChild(numEl);
        cell.appendChild(cnEl);
        digitBox.appendChild(cell);
    });
    var units = [
        { label: '拾', note: '十位' }, { label: '佰', note: '百位' },
        { label: '仟', note: '千位' }, { label: '万', note: '万位' },
        { label: '亿', note: '亿位' }, { label: '元', note: '整元' },
        { label: '角', note: '一角' }, { label: '分', note: '一分' },
        { label: '整', note: '结尾' }, { label: '零', note: '补位' }
    ];
    units.forEach(function (it) {
        var cell = document.createElement('div');
        cell.className = 'rmb-chart-cell';
        var cnEl = document.createElement('div');
        cnEl.className = 'rmb-chart-cn';
        cnEl.textContent = it.label;
        var noteEl = document.createElement('div');
        noteEl.className = 'rmb-chart-note';
        noteEl.textContent = it.note;
        cell.appendChild(cnEl);
        cell.appendChild(noteEl);
        unitBox.appendChild(cell);
    });
}

// 示例填充（点击示例直接回填输入框触发转换）
function rmbFillExample(kind, value) {
    if (kind === 'num') {
        document.getElementById('rmb-num-input').value = value;
        rmbNumOnChange();
    } else {
        document.getElementById('rmb-cn-input').value = value;
        rmbCNOnChange();
    }
}

// 页面初始化：渲染对照表 + 预填示例（DOMContentLoaded 绑定，写法同全站其他页）
function rmbInit() {
    rmbRenderChart();
    document.getElementById('rmb-num-input').value = '1234.56';
    rmbNumOnChange();
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', rmbInit);
    } else {
        rmbInit();
    }
}

// Node 对拍导出（rmbNumberToCN/rmbCNToNumber 纯函数）
if (typeof module !== 'undefined' && module.exports) {
    module.exports.rmbNumberToCN = rmbNumberToCN;
    module.exports.rmbCNToNumber = rmbCNToNumber;
    module.exports.rmbIntToCN = rmbIntToCN;
}
