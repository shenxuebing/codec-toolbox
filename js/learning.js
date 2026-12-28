'use strict';

// ---------------- 密码工具箱 · 算法学习文档库（page-learning） ----------------
// 结构与条目对齐灵析密码工具箱文档库（14 分类 / 47 篇），内容基于公开标准
// （GB/T、GM/T、FIPS、RFC、NIST SP）自撰撰写，不复制任何第三方文案。
// 数据由 learning-data-a/b/c.js（合并为 window.LEARN_DOCS）提供；本文件只负责渲染。
// body 结构：[{ h1: 大节 }, { h2: 小节 }, { p: 段落，**加粗** 标记 }, { formula: 公式 }, { code }, { table }]

// 文档内工具引用 → 工具箱页面跳转映射（长名优先匹配，避免 'PKCS#7 页' 抢占 'PKCS#7/CMS 页'）
var LEARN_TOOL_LINKS = [
    ['PKCS#7/CMS 页', 'page-pkcs7'],
    ['PKCS#7 解析页', 'page-pkcs7'],
    ['ZUC 序列算法工具', 'page-streamcipher'],
    ['分组加密解密工具', 'page-sm4'],
    ['GCM 认证加密工具', 'page-gcm'],
    ['可鉴别加密页', 'page-gcm'],
    ['随机性检测工具', 'page-rndcheck'],
    ['数据填充工具', 'page-padding'],
    ['综合哈希工具', 'page-hash'],
    ['SM3 摘要工具', 'page-hash'],
    ['MAC 计算工具', 'page-mac'],
    ['KDF 密钥派生页', 'page-kdf'],
    ['PKCS#7 页', 'page-pkcs7'],
    ['SM2 页', 'page-sm2'],
    ['SM9 页', 'page-sm9'],
    ['RSA 页', 'page-rsa'],
    ['ECDSA 页', 'page-ecdsa'],
    ['EdDSA 页', 'page-eddsa'],
    ['DSA 页', 'page-dsa'],
    ['KDF 页', 'page-kdf']
].sort(function (x, y) { return y[0].length - x[0].length; });

// 文本节点写入 + 工具名链接化（递归处理剩余部分）
function learningAppendLinked(parent, text) {
    var hit = null, hi = -1;
    for (var i = 0; i < LEARN_TOOL_LINKS.length; i++) {
        var idx = text.indexOf(LEARN_TOOL_LINKS[i][0]);
        if (idx >= 0 && (hit === null || idx < hi)) { hit = LEARN_TOOL_LINKS[i]; hi = idx; }
    }
    if (!hit) { parent.appendChild(document.createTextNode(text)); return; }
    parent.appendChild(document.createTextNode(text.slice(0, hi)));
    var a = document.createElement('span');
    a.textContent = hit[0];
    a.style.cssText = 'color:#3a5fc8;cursor:pointer;text-decoration:underline;';
    a.title = '跳转到工具页';
    a.onclick = function () { if (typeof switchPage === 'function') switchPage(hit[1]); };
    parent.appendChild(a);
    learningAppendLinked(parent, text.slice(hi + hit[0].length));
}

function learningRenderBody(doc, el) {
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
        if (sec.h1) {
            var h1 = document.createElement('div');
            h1.style.cssText = 'font-size:19px;font-weight:bold;color:#1a2b5c;margin:26px 0 12px;padding-bottom:6px;border-bottom:2px solid #667eea;';
            h1.textContent = sec.h1;
            el.appendChild(h1);
        }
        if (sec.h2) {
            var h2 = document.createElement('div');
            h2.style.cssText = 'font-size:15.5px;font-weight:bold;color:#2b3f7c;margin:18px 0 8px;padding-left:10px;border-left:4px solid #8ba2f3;';
            h2.textContent = sec.h2;
            el.appendChild(h2);
        }
        (sec.p || '').split('\n').forEach(function (para) {
            if (!para.trim()) return;
            // 段内插图标记：▶ img:<路径>|<图题> —— 渲染为居中图片
            if (para.indexOf('▶ img:') === 0) {
                var bits = para.slice(6).split('|');
                var wrapEl = document.createElement('div');
                wrapEl.style.cssText = 'text-align:center;margin:12px 0;';
                var imgEl = document.createElement('img');
                imgEl.src = bits[0].trim();
                imgEl.alt = (bits[1] || '').trim();
                imgEl.style.cssText = 'max-width:100%;border:1px solid #e3e6ee;border-radius:8px;background:#fff;';
                wrapEl.appendChild(imgEl);
                if (bits[1] && bits[1].trim()) {
                    var capEl = document.createElement('div');
                    capEl.style.cssText = 'font-size:12.5px;color:#7a7f92;margin-top:4px;';
                    capEl.textContent = bits[1].trim();
                    wrapEl.appendChild(capEl);
                }
                el.appendChild(wrapEl);
                return;
            }
            var p = document.createElement('p');
            p.style.cssText = 'line-height:1.95;font-size:14px;color:#2c3345;margin:7px 0;text-align:justify;';
            var parts = para.split('**');
            for (var pi = 0; pi < parts.length; pi++) {
                if (parts[pi] === '') continue;
                if (pi % 2 === 1) {
                    var strong = document.createElement('strong');
                    strong.style.color = '#1f2d5c';
                    strong.textContent = parts[pi];
                    p.appendChild(strong);
                } else {
                    learningAppendLinked(p, parts[pi]);
                }
            }
            el.appendChild(p);
        });
        if (sec.formula) {
            (Array.isArray(sec.formula) ? sec.formula : [sec.formula]).forEach(function (f) {
                var fEl = document.createElement('div');
                fEl.style.cssText = 'text-align:center;font-family:Georgia,serif;font-size:15px;color:#1a2b5c;margin:10px 0;letter-spacing:1px;';
                fEl.textContent = f;
                el.appendChild(fEl);
            });
        }
        if (sec.img) {
            var imgWrap = document.createElement('div');
            imgWrap.style.cssText = 'text-align:center;margin:12px 0;';
            var img = document.createElement('img');
            img.src = sec.img;
            img.alt = sec.imgAlt || '';
            img.style.cssText = 'max-width:100%;border:1px solid #e3e6ee;border-radius:8px;background:#fff;';
            imgWrap.appendChild(img);
            if (sec.imgAlt) {
                var cap = document.createElement('div');
                cap.style.cssText = 'font-size:12.5px;color:#7a7f92;margin-top:4px;';
                cap.textContent = sec.imgAlt;
                imgWrap.appendChild(cap);
            }
            el.appendChild(imgWrap);
        }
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

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', learningInit);
} else {
    learningInit();
}
