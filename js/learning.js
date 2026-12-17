'use strict';

// ---------------- 密码工具箱 · 算法学习文档库（page-learning） ----------------
// 结构与条目对齐灵析密码工具箱文档库（14 分类 / 45 篇），内容基于公开标准
// （GB/T、GM/T、FIPS、RFC、NIST SP）自撰撰写，不复制任何第三方文案。
// 数据由 learning-data.js（LEARN_DOCS）提供；本文件只负责渲染。
// body 结构：[{ h: 小节标题, p: 段落（可多段，\n 分段）, code: 可选等宽块, table: 可选 [[h1,h2],[v,v]] }]

function learningRenderBody(doc, el) {
    // 标题与标准号
    var title = document.createElement('div');
    title.style.cssText = 'font-size:20px;font-weight:bold;color:#2b2856;margin-bottom:6px;';
    title.textContent = doc.title;
    el.appendChild(title);

    if (doc.std) {
        var std = document.createElement('div');
        std.style.cssText = 'display:inline-block;background:#eef2fd;color:#3a5fc8;border-radius:6px;padding:2px 12px;font-size:12.5px;margin-bottom:14px;';
        std.textContent = doc.std;
        el.appendChild(std);
    }

    (doc.body || []).forEach(function (sec) {
        if (sec.h) {
            var h = document.createElement('div');
            h.style.cssText = 'font-size:16px;font-weight:bold;color:#1f2d5c;margin:18px 0 8px;padding-left:10px;border-left:4px solid #667eea;';
            h.textContent = sec.h;
            el.appendChild(h);
        }
        (sec.p || '').split('\n').forEach(function (para) {
            if (!para.trim()) return;
            var p = document.createElement('p');
            p.style.cssText = 'line-height:1.9;font-size:14px;color:#333;margin:6px 0;text-align:justify;';
            p.textContent = para;
            el.appendChild(p);
        });
        if (sec.code) {
            var code = document.createElement('pre');
            code.style.cssText = 'background:#f5f6fa;border:1px solid #e3e6ee;border-radius:8px;padding:12px 14px;font-family:Consolas,monospace;font-size:12.5px;line-height:1.7;overflow-x:auto;white-space:pre;';
            code.textContent = sec.code;
            el.appendChild(code);
        }
        if (sec.table) {
            var tbl = document.createElement('table');
            tbl.style.cssText = 'border-collapse:collapse;width:100%;font-size:13px;margin:10px 0;';
            sec.table.forEach(function (row, ri) {
                var tr = document.createElement('tr');
                row.forEach(function (cell) {
                    var td = document.createElement(ri === 0 ? 'th' : 'td');
                    td.style.cssText = 'border:1px solid #d8dce8;padding:6px 10px;' + (ri === 0 ? 'background:#f0f2f8;font-weight:bold;' : '');
                    td.textContent = cell;
                    tr.appendChild(td);
                });
                tbl.appendChild(tr);
            });
            el.appendChild(tbl);
        }
    });
}

// 分类卡片网格
function learningInit() {
    var grid = document.getElementById('learning-grid');
    if (!grid) return;
    var order = [];
    var byCat = {};
    (window.LEARN_DOCS || []).forEach(function (doc, i) {
        var cat = doc.cat || '其他';
        if (!byCat[cat]) { byCat[cat] = []; order.push(cat); }
        byCat[cat].push({ idx: i, doc: doc });
    });
    order.forEach(function (cat) {
        var card = document.createElement('div');
        card.className = 'learn-card';
        var head = document.createElement('div');
        head.className = 'learn-card-head';
        var t = document.createElement('span');
        t.textContent = cat;
        var badge = document.createElement('span');
        badge.className = 'learn-badge';
        badge.textContent = byCat[cat].length + ' 篇';
        head.appendChild(t); head.appendChild(badge);
        card.appendChild(head);
        byCat[cat].forEach(function (entry) {
            var item = document.createElement('button');
            item.type = 'button';
            item.className = 'learn-item';
            item.innerHTML = '<span class="learn-doc-icon">📄</span><span></span>';
            item.lastChild.textContent = entry.doc.title;
            item.addEventListener('click', function () {
                document.querySelectorAll('.learn-item').forEach(function (x) { x.classList.remove('active'); });
                item.classList.add('active');
                learningShow(entry.idx);
                var target = document.getElementById('learning-content');
                if (target) target.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            });
            card.appendChild(item);
        });
        grid.appendChild(card);
    });
}

function learningShow(idxArg) {
    var el = document.getElementById('learning-content');
    if (!el) return;
    var idx = idxArg;
    if (isNaN(idx) || idx < 0 || idx >= (window.LEARN_DOCS || []).length) {
        el.textContent = '点击上方分类卡片中的文档条目查看学习内容';
        return;
    }
    var doc = window.LEARN_DOCS[idx];
    el.innerHTML = '';
    el.style.cssText = 'min-height:200px;line-height:1.8;font-size:14px;background:#fff;border:1px solid #e3e6ee;border-radius:10px;padding:18px 22px;';
    learningRenderBody(doc, el);
}

if (typeof module !== 'undefined') module.exports = { learningRenderBody: learningRenderBody, learningInit: learningInit, learningShow: learningShow };

// DOM 就绪后渲染分类卡片
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', learningInit);
} else {
    learningInit();
}
