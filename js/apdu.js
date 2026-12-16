'use strict';

// ---------------- 密码工具箱 · APDU 报文解析页（page-apdu） ----------------
// 命令 APDU（ISO 7816-4 短/扩展长度）逐字段解析：
//   [CLA INS P1 P2] [Lc Data Lc...] [Le]
// 响应 APDU：[Data] [SW1 SW2]，SW 组合给出常见释义。
// 纯文本规则解析，零依赖本地计算。

var APDU_SW = {
    '9000': '正常处理完成（SW1SW2=9000）',
    '6100': '响应数据未取完：发 GET RESPONSE 取剩余（XX=剩余长度）',
    '61XX': '有更多响应数据：发 GET RESPONSE（Le=XX）',
    '6CXX': 'Le 错误：用 SW2 作为 Le 重发原命令',
    '6282': '文件生命周期终止 / 校验失败警告',
    '6310': '认证失败，剩余尝试次数由 SW2 低 4 位指示',
    '63C1': '验证失败，剩余 1 次尝试',
    '63C2': '验证失败，剩余 2 次尝试',
    '63C3': '验证失败，剩余 3 次尝试',
    '6400': '执行错误（状态标志非易失性存储未改变）',
    '6581': '写入/更新失败（EEPROM 损坏）',
    '6700': 'Lc 与实际数据长度不一致',
    '6800': '卡不支持命令中的参数',
    '6881': '逻辑通道或安全报文不支持',
    '6882': '安全报文不被支持',
    '6982': '安全状态不满足（未通过认证/未选中应用等）',
    '6983': '认证方法锁定（如 PIN 连续错误被锁）',
    '6984': '引用数据无效（文件未建立或已失效）',
    '6985': '使用条件不满足（COS 拒绝）',
    '6986': '当前未选中任何文件/应用，命令无法执行',
    '6A80': 'Data 字段参数错误',
    '6A81': '功能不支持（卡/应用未实现）',
    '6A82': '文件未找到',
    '6A83': '记录未找到',
    '6A84': '文件空间不足',
    '6A86': 'P1/P2 参数不正确',
    '6A87': 'Lc 与 P1-P2 隐含长度不一致',
    '6D00': 'INS 不支持（命令未实现）',
    '6E00': 'CLA 不支持（类别字节不符）',
    '6F00': '未知错误（COS 内部异常）'
};

// 识别常见 CLA/INS 语义（密评 UKey 测试常用集，未命中显示原文）
function apduClaNote(cla) {
    if (cla === '00') return '标准互斥通道';
    if (cla === '80' || cla === '84') return '国密/厂商自定义类别（COS 常见）';
    if (/^8[04C]/.test(cla)) return '厂商自定义类别';
    if ((parseInt(cla, 16) & 0x80) === 0) return 'ISO 7816-4 标准类别';
    return '专有类别（ proprietary ）';
}

function apduParse() {
    var raw = String(document.getElementById('apdu-in').value || '').trim();
    var outEl = document.getElementById('apdu-out');
    var hex = raw.replace(/0[xX]/g, '').replace(/[\s:]+/g, '');
    if (hex === '') { outEl.innerHTML = '<div style="color:#6c757d;">输入 APDU Hex 后点击解析</div>'; return; }
    if (!/^[0-9a-fA-F]+$/.test(hex)) { outEl.innerHTML = '<div style="color:#d9534f;">❌ 含非十六进制字符</div>'; return; }
    if (hex.length < 8) { outEl.innerHTML = '<div style="color:#d9534f;">❌ 命令 APDU 至少 4 字节（CLA INS P1 P2）</div>'; return; }

    var rows = [];
    var i = 0;
    var b = function () { var v = hex.substr(i, 2); i += 2; return v; };
    var cla = b(), ins = b(), p1 = b(), p2 = b();
    var leAt = hex.length; // 无 Lc/Data 时 Le 在尾
    var lc = null, dataHex = '', le = null;

    if (hex.length > 8) {
        var maybeLc = hex.substr(8, 2);
        var lcVal = parseInt(maybeLc, 16);
        var remaining = (hex.length - 10) / 2;
        // 短长度：Lc + Lc 字节 Data + 可能的 Le
        if (lcVal > 0 && remaining >= lcVal) {
            // 区分 [Lc Data... Le] 与 [纯 Le]：若剩余恰为 1 字节且=maybeLc 则是 Le-only
            if (remaining === 1 && lcVal === remaining && hex.length === 10) {
                le = maybeLc;
                i += 2;
            } else {
                lc = maybeLc;
                i += 2;
                dataHex = hex.substr(i, lcVal * 2);
                i += lcVal * 2;
                if (hex.length - i === 2) { le = hex.substr(i, 2); i += 2; }
            }
        } else if (remaining === 1) {
            le = maybeLc;
            i += 2;
        } else if (lcVal === 0 && remaining >= 2) {
            // 扩展长度：00 LcHi LcLo Data... Le2
            var ext = hex.substr(8, 4);
            var extVal = parseInt(ext, 16);
            i += 4;
            dataHex = hex.substr(i, extVal * 2);
            i += extVal * 2;
            lc = ext + '（扩展）';
            if (hex.length - i === 2) { le = hex.substr(i, 2); i += 2; }
            else if (hex.length - i === 4) { le = hex.substr(i, 4) + '（扩展）'; i += 4; }
        }
    }

    var p1Txt = p1 === '00' ? '00' : p1;
    var p12Note = '';
    if (p1 === '00' && p2 === '00') p12Note = '（默认全零）';
    else if (p2 === '00') p12Note = '（P1 选参数 / P2 空）';
    else if ((parseInt(p1, 16) & 0x80) !== 0) p12Note = '（P1 最高位=1：专有/SM 口径）';

    rows.push(['CLA', cla, apduClaNote(cla)]);
    rows.push(['INS', ins, '指令码' + (ins === 'a4' ? '（SELECT FILE 选择文件）' : ins === 'ca' ? '（GET DATA 读数据）' : ins === 'c0' ? '（GET RESPONSE 取响应）' : ins === '20' ? '（VERIFY 验证 PIN）' : ins === '82' ? '（EXTERNAL AUTHENTICATE 外部认证）' : ins === '84' ? '（GET CHALLENGE 取随机数）' : '')]);
    rows.push(['P1', p1Txt, '参数 1']);
    rows.push(['P2', p2, '参数 2' + p12Note]);
    if (lc !== null) rows.push(['Lc', lc, '数据长度：' + (dataHex ? dataHex.length / 2 : 0) + ' 字节']);
    if (dataHex) rows.push(['Data', dataHex.length > 96 ? dataHex.slice(0, 96) + '…（' + (dataHex.length / 2) + ' 字节）' : dataHex, '命令数据字段']);
    if (le !== null) rows.push(['Le', le, '期望响应长度：' + parseInt(le, 16) + ' 字节']);
    if (i < hex.length) rows.push(['剩余未解析', hex.substr(i), '（按当前口径无法归属）']);

    var html = '<div style="font-family:Consolas,monospace;">';
    rows.forEach(function (r) {
        html += '<div style="margin-bottom:6px;"><span style="display:inline-block;width:90px;color:#667eea;font-weight:bold;">' +
            r[0] + '</span><span style="word-break:break-all;">' + r[1] + '</span>' +
            (r[2] ? '<div style="color:#868e96;font-size:12px;margin-left:90px;">' + r[2] + '</div>' : '') + '</div>';
    });
    html += '</div>';
    // 响应 SW 释义
    if (hex.length >= 4 && lc === null && le === null && hex.length % 2 === 0) {
        var sw = hex.slice(-4);
        if (APDU_SW[sw] || APDU_SW[sw.slice(0, 2) + 'XX']) {
            var note = APDU_SW[sw] || APDU_SW[sw.slice(0, 2) + 'XX'];
            html += '<div style="margin-top:10px;color:#495057;">识别为响应 APDU：SW=' + sw + ' → ' + note + '</div>';
        }
    }
    outEl.innerHTML = html;
    showNotification('解析完成');
}

function apduFillExample(cmd) {
    document.getElementById('apdu-in').value = cmd;
    apduParse();
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.apduParseText = null; // 解析依赖 DOM，Node 对拍走 apduClaNote 等
    module.exports.APDU_SW = APDU_SW;
    module.exports.apduClaNote = apduClaNote;
}
