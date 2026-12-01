// ========== PDF 工具页（page-pdf） ==========
// 三个本地化 vendor 库协作，全程浏览器本地处理（file:// 直接可用）：
//   pdfjsLib（js/vendor/pdfjs.min.js）——解析 / 渲染 / 文本提取
//   PDFLib  （js/vendor/pdf-lib.min.js）——页面级编辑（旋转/删页/提取/合并/裁剪/盖白）
//   fflate  （js/vendor/fflate.umd.js）——ZIP 打包（转图片、逐页拆分）
// 全页 6 个 Section 共享第 1 节选中的同一个文件（字节缓存在 PDF_STATE）。

// 文件大小上限（浏览器端 ArrayBuffer 处理 50MB 以内较稳妥）
var PDF_MAX_SIZE = 50 * 1024 * 1024;
// 单次"转图片"页数上限（防止一次渲染几十上百页 canvas 导致内存暴涨）
var PDF2IMG_MAX_PAGES = 50;

// 模块状态：bytes 为原始字节；两个文档对象惰性加载（首次使用时初始化，重选文件时重置）
// 注意：pdfjsDoc 缓存的是"只读"用途（渲染/文本）；pdf-lib 的页面编辑操作每次都从
// bytes 重新 load（避免在已改动的文档上累积误操作），故 pdfLibDoc 仅用于第 1 节读首页尺寸
var PDF_STATE = {
    bytes: null,     // Uint8Array：已选 PDF 的完整字节
    name: 'file.pdf',
    size: 0,
    pdfjsDoc: null,  // pdfjs PDFDocumentProxy（惰性）
    pdfLibDoc: null  // pdf-lib PDFDocument（惰性，只读用途）
};

// 第 2 节转图片结果（zip 打包与逐页下载用）
var PDF2IMG_STATE = { items: [], urls: [] };
// 第 3 节提取的纯文本（复制 / 下载 .txt / 伪 .doc 导出共用）
var PDF_TEXT_RESULT = '';

// ---------------- 通用小工具 ----------------

// 单选组当前值（无选中返回 ''，由调用方兜底）
function pdfRadio(name) {
    var el = document.querySelector('input[name="' + name + '"]:checked');
    return el ? el.value : '';
}

// 页范围解析：'1-3,5' → [1,2,3,5]；空/全空白 → 全部页 1..maxPage；
// 越界自动裁剪（maxPage=10 时 '2-100' → 2..10）；格式非法（如 'abc'）抛错。
// 容错：连续逗号、倒写区间（5-2）、重复页码；返回升序去重的 1 起始页码数组。
function pdfParseRange(str, maxPage) {
    if (typeof maxPage !== 'number' || maxPage < 1 || Math.floor(maxPage) !== maxPage) {
        throw new Error('maxPage 必须为正整数');
    }
    var s = String(str == null ? '' : str).trim();
    var out = [];
    var i, k;
    if (s === '') {
        for (i = 1; i <= maxPage; i++) out.push(i);
        return out;
    }
    var parts = s.split(',');
    for (var p = 0; p < parts.length; p++) {
        var seg = parts[p].trim();
        if (seg === '') continue; // 容错：首尾/连续逗号
        var a, b;
        var m = seg.match(/^(\d+)\s*-\s*(\d+)$/);
        if (m) {
            a = parseInt(m[1], 10);
            b = parseInt(m[2], 10);
        } else if (/^\d+$/.test(seg)) {
            a = b = parseInt(seg, 10);
        } else {
            throw new Error('页范围格式错误："' + seg + '"（示例：1-3,5）');
        }
        if (a > b) { var t = a; a = b; b = t; } // 倒写区间容错（5-2 → 2-5）
        if (a < 1) a = 1;             // 越界下裁剪
        if (b > maxPage) b = maxPage; // 越界上裁剪
        for (k = a; k <= b; k++) out.push(k);
    }
    if (out.length === 0) {
        throw new Error('页范围内没有有效页码（文档共 ' + maxPage + ' 页）');
    }
    out.sort(function (x, y) { return x - y; });
    var dedup = [];
    for (i = 0; i < out.length; i++) {
        if (dedup.length === 0 || dedup[dedup.length - 1] !== out[i]) dedup.push(out[i]);
    }
    return dedup;
}

// 下载文件名 = 已选文件去扩展名 + 后缀 + .pdf（如 report_页面操作.pdf）
function pdfBuildDocName(suffix) {
    var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
    return base + suffix + '.pdf';
}

// HTML 转义（伪 .doc / 结果区拼接时防注入）
function pdfEscapeHtml(s) {
    return String(s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Blob 下载（a.download + objectURL，用后即弃）
function pdfDownloadBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    // 异步释放，避免个别浏览器在 click 事件内即回收导致下载失败
    setTimeout(function () { URL.revokeObjectURL(url); }, 3000);
}

// 统一错误出口：通知 + 控制台留痕（结果区文本由各调用方自行补充）
function pdfShowError(where, err) {
    var msg = pdfIsPasswordError(err) ? 'PDF 已加密，本工具暂不支持口令 PDF'
        : (err && err.message ? err.message : String(err));
    showNotification('❌ ' + msg);
    console.error('[pdftool] ' + where + ' 失败：', err);
}

// pdfjs 遇到口令 PDF 抛 PasswordException。只按 err.name 判定：
// ① 异常跨 worker/主线程后 instanceof 本来就不可靠（官方 DocException 处理
//    也是按 name 分发）；② 本地化压缩版 UMD 顶层没导出 PasswordException 类
//    （pdfjsLib.PasswordException === undefined），instanceof 直接抛
//    "Right-hand side of 'instanceof' is not an object"，且发生在 catch 内
//    会吞掉 ❌ 反馈让页面永远停在"转换中…"（用户实测）
function pdfIsPasswordError(err) {
    return !!err && err.name === 'PasswordException';
}

// 顺序执行异步任务（浏览器渲染/保存需逐页排队，避免并发撑爆内存）；
// fn(item, index) —— 回调同时拿到 0 起始序号（进度显示用）
function pdfSequence(items, fn) {
    var results = [];
    var chain = Promise.resolve();
    items.forEach(function (item, idx) {
        chain = chain.then(function () {
            return Promise.resolve(fn(item, idx)).then(function (r) { results.push(r); });
        });
    });
    return chain.then(function () { return results; });
}

// 有界并发执行：同时最多 limit 个 fn 在跑，results 按原顺序收集。
// 与 pdfSequence（纯串行）的区别：pdfjs worker 支持请求流水线，版面还原的
// getTextContent 并发 4 路可把几十页文档从分钟级压到十几秒；图片版 render
// 每页占一块 canvas 内存，用并发 2。失败即整体 reject（与 pdfSequence 一致）
function pdfSequenceLimit(items, fn, limit) {
    return new Promise(function (resolve, reject) {
        var results = new Array(items.length);
        var next = 0, done = 0;
        if (items.length === 0) { resolve([]); return; }
        var launch = function () {
            // 在飞数量（next-done）达到上限时停止补充，等一个完成再补位
            while (next < items.length && next - done < limit) {
                (function (idx) {
                    next++;
                    Promise.resolve(fn(items[idx], idx)).then(function (r) {
                        results[idx] = r;
                        done++;
                        if (done === items.length) resolve(results);
                        else launch();
                    }, reject);
                })(next);
            }
        };
        launch();
    });
}

// canvas → Blob（toBlob 不可用时降级 dataURL 手工转）
function pdfCanvasToBlob(canvas, mime) {
    return new Promise(function (resolve, reject) {
        if (typeof canvas.toBlob === 'function') {
            canvas.toBlob(function (blob) {
                if (blob) resolve(blob);
                else reject(new Error('canvas 导出 ' + mime + ' 失败'));
            }, mime, mime === 'image/jpeg' ? 0.92 : undefined);
            return;
        }
        try {
            var parts = canvas.toDataURL(mime).split(',');
            var bin = atob(parts[1]);
            var arr = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
            resolve(new Blob([arr], { type: mime }));
        } catch (e) {
            reject(e);
        }
    });
}

// Blob → Uint8Array（zipSync 需要；优先 Blob.arrayBuffer，老浏览器降级 FileReader）
function pdfBlobToBytes(blob) {
    if (typeof blob.arrayBuffer === 'function') {
        return blob.arrayBuffer().then(function (buf) { return new Uint8Array(buf); });
    }
    return new Promise(function (resolve, reject) {
        var r = new FileReader();
        r.onload = function (e) { resolve(new Uint8Array(e.target.result)); };
        r.onerror = function () { reject(new Error('Blob 读取失败')); };
        r.readAsArrayBuffer(blob);
    });
}

// File → Uint8Array（带 50MB 上限校验，读取失败给出文件名）
function pdfReadFileBytes(file) {
    return new Promise(function (resolve, reject) {
        if (file.size > PDF_MAX_SIZE) {
            reject(new Error('文件 ' + file.name + ' 超过 50MB 上限'));
            return;
        }
        var r = new FileReader();
        r.onload = function (e) { resolve(new Uint8Array(e.target.result)); };
        r.onerror = function () { reject(new Error('文件 ' + file.name + ' 读取失败')); };
        r.readAsArrayBuffer(file);
    });
}

// 各操作节的前置校验：未选文件时提示并返回 false
function pdfEnsureFile() {
    if (!PDF_STATE.bytes) {
        showNotification('请先在本页第 1 节选择 PDF 文件');
        return false;
    }
    return true;
}

// 数字输入框取值（非法/负数按 NaN 处理，由调用方校验）
function pdfNum(id) {
    return parseFloat(document.getElementById(id).value);
}

// ---------------- 惰性文档加载 ----------------

// pdfjs 文档（只读缓存）。注意：pdfjs 会"转移"传入缓冲区的所有权（原视图被 detach），
// 因此必须传 bytes.slice() 副本，保住 PDF_STATE.bytes 供 pdf-lib 等其他功能复用
function pdfGetJsDoc() {
    if (PDF_STATE.pdfjsDoc) return Promise.resolve(PDF_STATE.pdfjsDoc);
    return pdfjsLib.getDocument({ data: PDF_STATE.bytes.slice() }).promise.then(function (doc) {
        PDF_STATE.pdfjsDoc = doc;
        return doc;
    });
}

// pdf-lib 文档（只读缓存，仅第 1 节取首页尺寸用）。
// ignoreEncryption：允许载入加密 PDF 的结构，但不会解密内容——对其做页面编辑
// 得到的输出可能不完整/异常，第 4/6 节执行时会另行提示
function pdfGetLibDoc() {
    if (PDF_STATE.pdfLibDoc) return Promise.resolve(PDF_STATE.pdfLibDoc);
    return PDFLib.PDFDocument.load(PDF_STATE.bytes, { ignoreEncryption: true }).then(function (doc) {
        PDF_STATE.pdfLibDoc = doc;
        return doc;
    });
}

// 主线程降级第一步：把 worker 脚本加载进主线程。pdfjs-worker.min.js 是 UMD，
// 挂 window.pdfjsWorker（含 WorkerMessageHandler）。pdfjs 的 PDFWorker._initialize
// 检测到 _mainThreadWorkerMessageHandler（即 globalThis.pdfjsWorker.WorkerMessageHandler）
// 非空时跳过真实 Web Worker 创建，直接走主线程 fake worker（LoopbackPort）——
// 不再依赖可能被环境冻结/挂起的 Web Worker
function pdfLoadWorkerScriptToMainThread() {
    if (window.pdfjsWorker && window.pdfjsWorker.WorkerMessageHandler) return Promise.resolve();
    return new Promise(function (resolve, reject) {
        var s = document.createElement('script');
        s.src = 'js/vendor/pdfjs-worker.min.js';
        s.onload = function () {
            if (window.pdfjsWorker && window.pdfjsWorker.WorkerMessageHandler) resolve();
            else reject(new Error('主线程解析模块加载后未找到 WorkerMessageHandler'));
        };
        s.onerror = function () { reject(new Error('主线程解析模块（pdfjs-worker.min.js）加载失败')); };
        document.head.appendChild(s);
    });
}

// 带健康竞速的 doc 获取：getDocument 8 秒无回包（Web Worker 被环境后台节流冻结，
// 请求发出去永远没有响应）→ 销毁挂起实例，自动降级主线程解析模式重试。
// 降级是一次性的：window.pdfjsWorker 就位后，后续所有 getDocument 都走主线程；
// 主线程模式不受 worker 冻结影响，页面回到前台后即恢复正常推进（慢于 worker
// 模式但功能完整）。转 Word 两档使用；转图片/提取文本等沿用原 pdfGetJsDoc
function pdfGetJsDocSafe() {
    if (PDF_STATE.pdfjsDoc) return Promise.resolve(PDF_STATE.pdfjsDoc);
    var pending = pdfGetJsDoc(); // 发起 getDocument（完成后写入缓存）
    return new Promise(function (resolve) {
        var settled = false;
        var timer = setTimeout(function () {
            if (settled) return;
            settled = true;
            resolve('__STUCK__');
        }, 8000);
        pending.then(function (doc) {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(doc);
        }, function (err) {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve({ __ERR__: err });
        });
    }).then(function (r) {
        if (r !== '__STUCK__') {
            if (r && r.__ERR__) throw r.__ERR__;
            return r;
        }
        // worker 8 秒无回包：销毁挂起实例防泄漏（其 promise 永不 resolve，
        // 缓存也不会被污染），降级主线程重试
        pending.then(function (doc) { try { doc.destroy(); } catch (e) { /* 挂起实例可能无法销毁 */ } }, function () {});
        PDF_STATE.pdfjsDoc = null;
        console.info('PDF worker 8 秒无响应，自动降级主线程解析模式');
        return pdfLoadWorkerScriptToMainThread().then(function () {
            return pdfGetJsDoc(); // window.pdfjsWorker 已就位 → PDFWorker 走主线程
        });
    });
}

// ---------------- 文件选择与状态重置 ----------------

// 释放并复位全部共享状态（更换文件时调用）
function pdfResetState() {
    if (PDF_STATE.pdfjsDoc) {
        try { PDF_STATE.pdfjsDoc.destroy(); } catch (e) { /* 忽略销毁异常 */ }
    }
    PDF_STATE.bytes = null;
    PDF_STATE.pdfjsDoc = null;
    PDF_STATE.pdfLibDoc = null;
    PDF_STATE.name = 'file.pdf';
    PDF_STATE.size = 0;
    PDF_TEXT_RESULT = '';
    pdf2imgClearResults();
    var textResult = document.getElementById('pdf-text-result');
    if (textResult) textResult.textContent = '';
    // Section 8 压缩结果也依赖主文件，清空避免旧结果误下载
    PDF_CMP_STATE.bytes = null;
    PDF_CMP_STATE.srcName = '';
    var cmpResult = document.getElementById('pdfcmp-result');
    if (cmpResult) cmpResult.textContent = '基于第 1 节选择的文件压缩，完成后此处显示结果';
    var cmpDl = document.getElementById('pdfcmp-download-btn');
    if (cmpDl) cmpDl.style.display = 'none';
}

// 清空主 PDF 文件及所有依赖它的结果（Section 1/2/3/4/6/8）
function pdfClearAll() {
    pdfResetState();
    var infoEl = document.getElementById('pdf-info');
    if (infoEl) infoEl.textContent = '选择文件后此处显示页数、元数据与首页尺寸';
    var thumbsEl = document.getElementById('pdf-thumbs');
    if (thumbsEl) thumbsEl.innerHTML = '';
    var fileInput = document.getElementById('pdf-file');
    if (fileInput) fileInput.value = '';
    var dropZone = document.getElementById('pdf-drop');
    if (dropZone) dropZone.classList.remove('dragover');
    // Section 4/6 输入保持为用户填写值，但清空不会影响；提供明确反馈
    showNotification('已清空 PDF 文件与相关结果');
}

// 处理拖拽/点击选中的 PDF 文件：读字节 → 复位状态 → 解析信息与缩略图
function pdfHandleFile(file) {
    if (!file) return;
    pdfReadFileBytes(file).then(function (bytes) {
        pdfResetState();
        PDF_STATE.bytes = bytes;
        PDF_STATE.name = file.name || 'file.pdf';
        PDF_STATE.size = file.size;
        pdfLoadInfo();
    }).catch(function (err) {
        pdfShowError('读取文件', err);
    });
}

// ---------------- Section 1：信息与预览 ----------------

// 解析并展示：页数 / 是否加密 / 元数据（Title/Author/Producer/CreationDate）/
// 首页尺寸（pdf-lib，pt）+ 前 3 页缩略图（canvas 渲染）
function pdfLoadInfo() {
    var infoEl = document.getElementById('pdf-info');
    var thumbsEl = document.getElementById('pdf-thumbs');
    infoEl.textContent = '⏳ 解析中…';
    thumbsEl.innerHTML = '';

    pdfGetJsDocSafe().then(function (doc) { // 竞速降级版
        return doc.getMetadata().then(function (md) {
            return { doc: doc, info: md.info || {} };
        });
    }).then(function (r) {
        var lines = [];
        lines.push('文件：' + PDF_STATE.name + '（' + formatFileSize(PDF_STATE.size) + '）');
        lines.push('页数：' + r.doc.numPages +
            '　|　加密：' + (r.info.IsEncrypted ? '是（空口令已解开）' : '否'));
        // 元数据字段可能不存在或为空串，逐个判空展示
        var metaFields = [
            ['标题', r.info.Title], ['作者', r.info.Author],
            ['生成器', r.info.Producer], ['创建时间', r.info.CreationDate]
        ];
        var metaParts = [];
        metaFields.forEach(function (f) {
            if (f[1]) metaParts.push(f[0] + '：' + f[1]);
        });
        if (metaParts.length > 0) lines.push(metaParts.join('　|　'));
        infoEl.textContent = lines.join('\n');

        // 首页尺寸走 pdf-lib（与第 4/6 节同一坐标体系，pt）
        return pdfGetLibDoc().then(function (libDoc) {
            var size = libDoc.getPage(0).getSize();
            infoEl.textContent += '\n首页尺寸：' + Math.round(size.width) + ' × ' +
                Math.round(size.height) + ' pt（1 pt = 1/72 英寸）';
        }).catch(function () {
            infoEl.textContent += '\n首页尺寸：读取失败（文件可能已加密）';
        });
        // 缩略图渲染不阻塞信息展示
        var total = Math.min(3, r.doc.numPages);
        var pages = [];
        for (var i = 1; i <= total; i++) pages.push(i);
        return pdfSequence(pages, function (no) {
            return pdfRenderThumb(r.doc, no).then(function (canvas) {
                var item = document.createElement('div');
                item.className = 'pdf-thumb-item';
                var label = document.createElement('div');
                label.className = 'pdf-thumb-label';
                label.textContent = '第 ' + no + ' 页';
                item.appendChild(canvas);
                item.appendChild(label);
                thumbsEl.appendChild(item);
            });
        });
    }).catch(function (err) {
        if (pdfIsPasswordError(err)) {
            infoEl.textContent = '❌ PDF 已加密，本工具暂不支持口令 PDF';
        } else {
            infoEl.textContent = '❌ 解析失败：' + (err && err.message ? err.message : err);
        }
        pdfShowError('解析 PDF', err);
    });
}

// 渲染单页缩略图（宽度归一到 150px 的 canvas，高度按页面比例）
function pdfRenderThumb(doc, pageNo) {
    return doc.getPage(pageNo).then(function (page) {
        var vp1 = page.getViewport({ scale: 1 });
        var vp = page.getViewport({ scale: 150 / vp1.width });
        var canvas = document.createElement('canvas');
        canvas.width = Math.floor(vp.width);
        canvas.height = Math.floor(vp.height);
        return page.render({
            canvasContext: canvas.getContext('2d'),
            viewport: vp
        }).promise.then(function () { return canvas; });
    });
}

// ---------------- Section 2：PDF 转图片 ----------------

// 清空转图片结果（释放全部 objectURL）
function pdf2imgClearResults() {
    PDF2IMG_STATE.urls.forEach(function (u) { URL.revokeObjectURL(u); });
    PDF2IMG_STATE.items = [];
    PDF2IMG_STATE.urls = [];
    var el = document.getElementById('pdf2img-result');
    if (el) el.innerHTML = '每页转换完成后此处显示逐页下载按钮';
    var prog = document.getElementById('pdf2img-progress');
    if (prog) prog.textContent = '';
}

// 用户主动清空转图片结果
function pdf2imgClear() {
    pdf2imgClearResults();
    showNotification('已清空转图片结果');
}

// 主流程：pdfjs 逐页 render（scale = DPI/72）→ toBlob → 逐页下载按钮 + 待打包列表
function pdf2imgRun() {
    if (!pdfEnsureFile()) return;
    var rangeStr = document.getElementById('pdf2img-range').value;
    var dpi = parseInt(pdfRadio('pdf2img-dpi'), 10) || 96;
    var mime = pdfRadio('pdf2img-format') || 'image/jpeg';
    var ext = mime === 'image/png' ? 'png' : 'jpg';
    var progressEl = document.getElementById('pdf2img-progress');
    pdf2imgClearResults();

    pdfGetJsDocSafe().then(function (doc) { // 竞速降级版
        var pages = pdfParseRange(rangeStr, doc.numPages); // 非法格式在此抛错
        if (pages.length > PDF2IMG_MAX_PAGES) {
            throw new Error('单次最多转换 ' + PDF2IMG_MAX_PAGES +
                ' 页（本次 ' + pages.length + ' 页），请用页范围分批');
        }
        var scale = dpi / 72; // PDF 用户空间单位 72pt/英寸
        var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
        return pdfSequence(pages, function (no, idx) {
            progressEl.textContent = '⏳ 渲染中：第 ' + (idx + 1) + '/' + pages.length + ' 页（' + dpi + ' DPI）';
            return doc.getPage(no).then(function (page) {
                var vp = page.getViewport({ scale: scale });
                var canvas = document.createElement('canvas');
                canvas.width = Math.floor(vp.width);
                canvas.height = Math.floor(vp.height);
                return page.render({
                    canvasContext: canvas.getContext('2d'),
                    viewport: vp
                }).promise.then(function () {
                    return pdfCanvasToBlob(canvas, mime);
                }).then(function (blob) {
                    var name = base + '_' + no + '.' + ext;
                    PDF2IMG_STATE.items.push({ name: name, blob: blob });
                    pdf2imgAppendRow(name, blob, no);
                });
            });
        }).then(function () {
            progressEl.textContent = '✅ 转换完成：共 ' + PDF2IMG_STATE.items.length +
                ' 页（' + dpi + ' DPI，' + ext.toUpperCase() + '）';
        });
    }).catch(function (err) {
        progressEl.textContent = '❌ ' + (pdfIsPasswordError(err)
            ? 'PDF 已加密，本工具暂不支持口令 PDF'
            : (err && err.message ? err.message : err));
        pdfShowError('PDF 转图片', err);
    });
}

// 结果区追加一行："第 N 页 + 下载"（DOM API 构建，不拼 HTML）
function pdf2imgAppendRow(name, blob, pageNo) {
    var box = document.getElementById('pdf2img-result');
    var row = document.createElement('div');
    row.className = 'pdf-img-item';
    var label = document.createElement('span');
    label.textContent = '第 ' + pageNo + ' 页';
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary';
    btn.textContent = '下载';
    var url = URL.createObjectURL(blob);
    PDF2IMG_STATE.urls.push(url);
    btn.addEventListener('click', function () {
        var a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    });
    row.appendChild(label);
    row.appendChild(btn);
    box.appendChild(row);
}

// 全部转出的图片打包 ZIP（fflate zipSync，文件名 = 原名_页码.ext）
function pdf2imgDownloadZip() {
    if (PDF2IMG_STATE.items.length === 0) {
        showNotification('请先点击"转图片"生成结果');
        return;
    }
    var entries = {};
    pdfSequence(PDF2IMG_STATE.items, function (item) {
        return pdfBlobToBytes(item.blob).then(function (bytes) {
            entries[item.name] = bytes;
        });
    }).then(function () {
        var zipped = fflate.zipSync(entries);
        var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
        pdfDownloadBlob(new Blob([zipped], { type: 'application/zip' }), base + '_images.zip');
    }).catch(function (err) {
        pdfShowError('打包 ZIP', err);
    });
}

// ---------------- Section 3：提取文本 ----------------

// 逐页 getTextContent 拼接：【第 N 页】+ 该页文本（hasEOL 处补换行）
function pdfTextRun() {
    if (!pdfEnsureFile()) return;
    var resultEl = document.getElementById('pdf-text-result');
    resultEl.textContent = '⏳ 提取中…';
    pdfGetJsDocSafe().then(function (doc) { // 竞速降级版
        var pages = [];
        for (var i = 1; i <= doc.numPages; i++) pages.push(i);
        return pdfSequence(pages, function (no) {
            return doc.getPage(no).then(function (page) {
                return page.getTextContent();
            }).then(function (tc) {
                var text = '';
                (tc.items || []).forEach(function (it) {
                    text += it.str;
                    if (it.hasEOL) text += '\n';
                });
                text = text.replace(/\n{3,}/g, '\n\n').trim();
                return '【第 ' + no + ' 页】\n' + (text || '（本页无文字层）');
            });
        });
    }).then(function (lines) {
        PDF_TEXT_RESULT = lines.join('\n\n');
        resultEl.textContent = PDF_TEXT_RESULT || '（未提取到任何文本）';
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (pdfIsPasswordError(err)
            ? 'PDF 已加密，本工具暂不支持口令 PDF'
            : (err && err.message ? err.message : err));
        pdfShowError('提取文本', err);
    });
}

// 下载 .txt（UTF-8 带 BOM，记事本/Excel 直接识别编码）
function pdfTextDownload() {
    if (!PDF_TEXT_RESULT) {
        showNotification('请先点击"提取文本"');
        return;
    }
    var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
    // 前置 （BOM 字符）让记事本/Excel 按 UTF-8 识别
    pdfDownloadBlob(new Blob(['\ufeff' + PDF_TEXT_RESULT], { type: 'text/plain;charset=utf-8' }),
        base + '_文本.txt');
}

// 导出 Word（.doc）——注意：这是"伪 doc"：MIME 为 application/msword 的 HTML 包装，
// Word/WPS 可直接打开编辑，但它不是真正的 OLE2/OOXML .doc 格式，仅作轻量导出通道；
// 换行用 <pre> 保留、<br> 兜底，正文经 HTML 转义防注入
function pdfTextToWord() {
    if (!PDF_TEXT_RESULT) {
        showNotification('请先点击"提取文本"');
        return;
    }
    var html = '<html xmlns:o="urn:schemas-microsoft-com:office:office" ' +
        'xmlns:w="urn:schemas-microsoft-com:office:word">' +
        '<head><meta charset="utf-8"><title>' + pdfEscapeHtml(PDF_STATE.name) + '</title></head>' +
        '<body><pre>' + pdfEscapeHtml(PDF_TEXT_RESULT) + '</pre></body></html>';
    var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
    // 前置 （BOM 字符）让 Word 按 UTF-8 识别中文
    pdfDownloadBlob(new Blob(['\ufeff' + html], { type: 'application/msword' }), base + '_文本.doc');
}

// 清空提取文本结果
function pdfTextClear() {
    PDF_TEXT_RESULT = '';
    var resultEl = document.getElementById('pdf-text-result');
    if (resultEl) resultEl.textContent = '';
    showNotification('已清空提取文本结果');
}

// ---------------- Section 4：页面操作（pdf-lib，纯函数可对拍） ----------------

// 对给定字节执行页面操作，返回操作后 save() 的新字节（不改 PDF_STATE）。
// op：rotate90/rotate180/rotate270（全部页累加旋转）/ remove（删指定页）/
//     extract（提取指定页为新文档）/ reverse（全部页倒序）
// rangeStr：'1-3,5' 语法，remove/extract 必填，rotate/reverse 忽略（留空即可）
function pdfApplyPageOp(bytes, op, rangeStr) {
    return PDFLib.PDFDocument.load(bytes, { ignoreEncryption: true }).then(function (pdfDoc) {
        var total = pdfDoc.getPageCount();
        var angle = op === 'rotate90' ? 90 : op === 'rotate180' ? 180 : op === 'rotate270' ? 270 : 0;
        if (angle) {
            // setRotation 是"绝对角度"：在原角度基础上累加后对 360 取模
            for (var i = 0; i < total; i++) {
                var page = pdfDoc.getPage(i);
                page.setRotation(PDFLib.degrees((page.getRotation().angle + angle) % 360));
            }
            return pdfDoc.save();
        }
        if (op === 'reverse') {
            // 倒序：新文档按倒序逐页 copy（copyPages 保内容流，比交换页树节点直观可靠）
            var order = [];
            for (var j = total - 1; j >= 0; j--) order.push(j);
            return pdfCopyToNew(pdfDoc, order);
        }
        if (op === 'remove' || op === 'extract') {
            var pageNos = pdfParseRange(rangeStr, total); // 1 起始
            var indices = pageNos.map(function (n) { return n - 1; }); // → 0 起始索引
            if (op === 'remove') {
                if (indices.length >= total) {
                    throw new Error('删除后至少保留 1 页（共 ' + total + ' 页，不能全删）');
                }
                // 必须从大索引往小删，否则前面的删除会使后面的索引位移
                indices.sort(function (a, b) { return b - a; });
                indices.forEach(function (idx) { pdfDoc.removePage(idx); });
                return pdfDoc.save();
            }
            return pdfCopyToNew(pdfDoc, indices);
        }
        throw new Error('未知操作：' + op);
    });
}

// 从 src 按 0 起始索引列表复制页到新文档并 save（extract/reverse 共用）
function pdfCopyToNew(srcDoc, indices) {
    return PDFLib.PDFDocument.create().then(function (outDoc) {
        return outDoc.copyPages(srcDoc, indices).then(function (copied) {
            copied.forEach(function (p) { outDoc.addPage(p); });
            return outDoc.save();
        });
    });
}

// "执行并下载"入口：读取单选与页范围 → pdfApplyPageOp → 下载
function pdfPageRun() {
    if (!pdfEnsureFile()) return;
    var op = pdfRadio('pdfpage-op') || 'rotate90';
    var rangeStr = document.getElementById('pdfpage-range').value;
    if ((op === 'remove' || op === 'extract') && !rangeStr.trim()) {
        showNotification('该操作需要填写页范围（如 1-3,5）');
        return;
    }
    try {
        pdfApplyPageOp(PDF_STATE.bytes, op, rangeStr).then(function (outBytes) {
            if (PDF_STATE.pdfLibDoc && PDF_STATE.pdfLibDoc.isEncrypted) {
                // ignoreEncryption 只是允许解析：加密文档的内容并未解密，输出可能异常
                showNotification('⚠️ 源文件已加密，输出结果可能不完整，请注意检查');
            }
            pdfDownloadBlob(new Blob([outBytes], { type: 'application/pdf' }),
                pdfBuildDocName('_页面操作'));
        }).catch(function (err) {
            pdfShowError('页面操作', err);
        });
    } catch (e) {
        pdfShowError('页面操作', e);
    }
}

// ---------------- Section 5：合并 / 拆分 ----------------

// 合并多份字节（顺序即传入顺序）→ 新文档字节（纯函数可对拍）
function pdfMergeBytes(list) {
    return PDFLib.PDFDocument.create().then(function (outDoc) {
        return pdfSequence(list, function (item) {
            return PDFLib.PDFDocument.load(item.bytes, { ignoreEncryption: true })
                .then(function (src) {
                    var indices = [];
                    for (var i = 0; i < src.getPageCount(); i++) indices.push(i);
                    return outDoc.copyPages(src, indices);
                })
                .then(function (copied) {
                    copied.forEach(function (p) { outDoc.addPage(p); });
                });
        }).then(function () {
            return outDoc.save();
        });
    });
}

// 合并入口：按 input files 的选择顺序读取 → pdfMergeBytes → merged.pdf
function pdfMergeRun() {
    var input = document.getElementById('pdfmerge-files');
    var files = input && input.files ? Array.prototype.slice.call(input.files) : [];
    if (files.length < 2) {
        showNotification('请至少选择 2 个 PDF 文件（按选择顺序合并）');
        return;
    }
    pdfSequence(files, function (f) {
        return pdfReadFileBytes(f);
    }).then(function (bytesList) {
        return pdfMergeBytes(bytesList.map(function (b, i) {
            return { name: files[i].name, bytes: b };
        }));
    }).then(function (outBytes) {
        pdfDownloadBlob(new Blob([outBytes], { type: 'application/pdf' }), 'merged.pdf');
    }).catch(function (err) {
        pdfShowError('合并 PDF', err);
    });
}

// 清空合并文件选择
function pdfMergeClear() {
    var input = document.getElementById('pdfmerge-files');
    if (input) input.value = '';
    showNotification('已清空合并文件选择');
}

// 每页拆分为单独的单页 PDF，打包 ZIP 下载（文件名 = 原名_p页码.pdf）
function pdfSplitEach() {
    if (!pdfEnsureFile()) return;
    PDFLib.PDFDocument.load(PDF_STATE.bytes, { ignoreEncryption: true }).then(function (src) {
        var total = src.getPageCount();
        var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
        var entries = {};
        var indices = [];
        for (var i = 0; i < total; i++) indices.push(i);
        return pdfSequence(indices, function (idx) {
            return pdfCopyToNew(src, [idx]).then(function (onePageBytes) {
                entries[base + '_p' + (idx + 1) + '.pdf'] = onePageBytes;
            });
        }).then(function () {
            var zipped = fflate.zipSync(entries);
            pdfDownloadBlob(new Blob([zipped], { type: 'application/zip' }), base + '_拆分.zip');
        });
    }).catch(function (err) {
        pdfShowError('逐页拆分', err);
    });
}

// ---------------- Section 6：去水印（安全途径，纯函数可对拍） ----------------

// ① 裁剪页边：对每页设置 CropBox（x=左, y=下，宽高 = 原尺寸减四边）。
// 说明：只是视觉裁剪（显示/打印按 CropBox），原内容字节仍保留在文件中；
// 坐标为 PDF 用户空间（原点在左下角），不随页面 /Rotate 旋转交换
function pdfApplyCrop(bytes, top, bottom, left, right) {
    return PDFLib.PDFDocument.load(bytes, { ignoreEncryption: true }).then(function (pdfDoc) {
        var pages = pdfDoc.getPages();
        for (var i = 0; i < pages.length; i++) {
            var mb = pages[i].getMediaBox(); // 一般原点为 0,0，非零时按其偏移计算
            var w = mb.width - left - right;
            var h = mb.height - top - bottom;
            if (w <= 0 || h <= 0) {
                throw new Error('第 ' + (i + 1) + ' 页裁剪后宽/高非正（' +
                    Math.round(w) + '×' + Math.round(h) + '），请减小四边裁剪量');
            }
            pages[i].setCropBox(mb.x + left, mb.y + bottom, w, h);
        }
        return pdfDoc.save();
    });
}

// ② 盖白矩形：对指定页在 (x,y) 位置画 width×height 的纯白矩形。
// 诚实说明局限：矩形追加在该页内容流末尾，只能盖住"绘制次序在其之前"的内容；
// 若正文/水印绘制在其之后（或以平铺图案、注解层呈现），盖白会把正文一起挡住或水印仍在上层，
// 仅适合"水印位于固定矩形区域且其上层无正文"的场景
function pdfApplyCover(bytes, rangeStr, x, y, width, height) {
    return PDFLib.PDFDocument.load(bytes, { ignoreEncryption: true }).then(function (pdfDoc) {
        var pageNos = pdfParseRange(rangeStr, pdfDoc.getPageCount());
        pageNos.forEach(function (n) {
            pdfDoc.getPage(n - 1).drawRectangle({
                x: x, y: y, width: width, height: height,
                color: PDFLib.rgb(1, 1, 1)
            });
        });
        return pdfDoc.save();
    });
}

// 裁剪入口：四边读取 + 校验（非负、不全为 0）
function pdfCropRun() {
    if (!pdfEnsureFile()) return;
    var t = pdfNum('pdfcrop-t'), b = pdfNum('pdfcrop-b');
    var l = pdfNum('pdfcrop-l'), r = pdfNum('pdfcrop-r');
    var edges = [t, b, l, r];
    if (edges.some(function (v) { return isNaN(v) || v < 0; })) {
        showNotification('四边裁剪量必须为不小于 0 的数字');
        return;
    }
    if (t + b + l + r === 0) {
        showNotification('四边均为 0，无需裁剪');
        return;
    }
    pdfApplyCrop(PDF_STATE.bytes, t, b, l, r).then(function (outBytes) {
        pdfDownloadBlob(new Blob([outBytes], { type: 'application/pdf' }), pdfBuildDocName('_裁剪'));
    }).catch(function (err) {
        pdfShowError('裁剪页边', err);
    });
}

// 盖白入口：坐标/宽高读取 + 校验（宽高必须为正）
function pdfCoverRun() {
    if (!pdfEnsureFile()) return;
    var x = pdfNum('pdfcover-x'), y = pdfNum('pdfcover-y');
    var w = pdfNum('pdfcover-w'), h = pdfNum('pdfcover-h');
    if ([x, y, w, h].some(function (v) { return isNaN(v); })) {
        showNotification('X / Y / 宽 / 高必须为数字');
        return;
    }
    if (w <= 0 || h <= 0) {
        showNotification('宽和高必须大于 0');
        return;
    }
    var rangeStr = document.getElementById('pdfcover-range').value;
    pdfApplyCover(PDF_STATE.bytes, rangeStr, x, y, w, h).then(function (outBytes) {
        pdfDownloadBlob(new Blob([outBytes], { type: 'application/pdf' }), pdfBuildDocName('_盖白'));
    }).catch(function (err) {
        pdfShowError('盖白矩形', err);
    });
}

// ---------------- 初始化 ----------------

// 绑定拖拽/点击选择区 + 设置 pdfjs worker
function pdfInit() {
    // workerSrc 指向本地化的 worker 脚本：相对路径（相对 index.html，file:// 协议可用），
    // 不需要（也不能）用 <script> 引入 worker 文件本身；
    // 个别浏览器禁止 file:// 下创建 Worker 时，pdfjs 会自动降级为主线程解析（fake worker），
    // 功能不受影响、仅速度略降
    if (typeof pdfjsLib !== 'undefined' && pdfjsLib.GlobalWorkerOptions) {
        pdfjsLib.GlobalWorkerOptions.workerSrc = 'js/vendor/pdfjs-worker.min.js';
    }

    // 拖拽/点击二合一选择区（写法同 imgcompress/imgtool 页）
    var dropZone = document.getElementById('pdf-drop');
    var fileInput = document.getElementById('pdf-file');
    if (dropZone && fileInput) {
        dropZone.addEventListener('click', function (event) {
            if (event.target === fileInput) return; // 拦截 input 冒泡，避免无限递归
            fileInput.click();
        });
        dropZone.addEventListener('dragover', function (event) {
            event.preventDefault(); // 必须 preventDefault，否则浏览器直接打开文件
            dropZone.classList.add('dragover');
        });
        dropZone.addEventListener('dragleave', function (event) {
            event.preventDefault();
            dropZone.classList.remove('dragover');
        });
        dropZone.addEventListener('drop', function (event) {
            event.preventDefault();
            dropZone.classList.remove('dragover');
            var files = event.dataTransfer && event.dataTransfer.files;
            if (files && files.length > 0) pdfHandleFile(files[0]);
        });
        fileInput.addEventListener('change', function () {
            if (fileInput.files && fileInput.files.length > 0) {
                pdfHandleFile(fileInput.files[0]);
                fileInput.value = ''; // 允许连续选择同一文件也能触发 change
            }
        });
    }
}

// 本文件在 body 尾加载，正常情况下元素已就绪可直接初始化；
// readyState 判断用于兜底：若未来被改为提前加载，则等待 DOM 就绪后再初始化
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', pdfInit);
    } else {
        pdfInit();
    }
}

// Node 环境导出（浏览器中 module 未定义，此块自动跳过，便于对拍自测）：
// pdfParseRange/pdfBuildDocName 为纯函数；pdfApply* 系列仅依赖全局 PDFLib，
// Node 下先 require vendor/pdf-lib.min.js 挂到全局即可全流程对拍
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        pdfParseRange: pdfParseRange,
        pdfBuildDocName: pdfBuildDocName,
        pdfEscapeHtml: pdfEscapeHtml,
        pdfSequence: pdfSequence,
        pdfApplyPageOp: pdfApplyPageOp,
        pdfApplyCrop: pdfApplyCrop,
        pdfApplyCover: pdfApplyCover,
        pdfMergeBytes: pdfMergeBytes
    };
}

// ---------------- Section 7：图片转 PDF（追加于上述既有代码之后，不改任何旧逻辑） ----------------
// 多张图片按列表顺序逐张成页合入一个新 PDF 文档（pdf-lib embedJpg/embedPng）。
// 本节全部逻辑依赖 DOM/Image/canvas（无纯函数可拆），与第 1 节共享文件无关（独立列表独立状态）。

// 已选图片列表（数组顺序即页序）：{ file: File, url: 缩略图 objectURL, type: MIME, name: 文件名 }
// url 在移除单项 / 清空列表时须 URL.revokeObjectURL 释放
var PDF_IMG_FILES = [];

// 追加图片到列表（不清空已有，支持分批添加）：
// 过滤非图片（MIME 非 image/* 的跳过；MIME 为空的宽容放行，交给后续魔数分型/解码阶段报错）
function pdfImgAddFiles(fileList) {
    var files = fileList && fileList.length ? Array.prototype.slice.call(fileList) : [];
    var added = 0, skipped = 0;
    files.forEach(function (f) {
        if (f.type && f.type.indexOf('image/') !== 0) { skipped++; return; }
        if (f.size > PDF_MAX_SIZE) {
            showNotification('已跳过 ' + f.name + '：超过 50MB 上限');
            return;
        }
        // 缩略图 objectURL：列表展示与后续 canvas 重绘共用同一 URL，避免重复创建
        PDF_IMG_FILES.push({ file: f, url: URL.createObjectURL(f), type: f.type || '', name: f.name || 'image' });
        added++;
    });
    if (skipped > 0) showNotification('已跳过 ' + skipped + ' 个非图片文件');
    if (added > 0) showNotification('已添加 ' + added + ' 张图片（当前共 ' + PDF_IMG_FILES.length + ' 张）');
    pdfImgRenderList();
}

// 渲染已选列表：每行 = 缩略图(40px 高) + 序号/名称/大小 + 上移/下移/移除（DOM API 构建，不拼 HTML）
function pdfImgRenderList() {
    var box = document.getElementById('pdfimg-list');
    if (!box) return;
    box.innerHTML = '';
    if (PDF_IMG_FILES.length === 0) {
        box.textContent = '（尚未选择图片，可点击上方选区或拖拽分批添加）';
        box.style.cssText = 'font-size:12px;color:#6c757d;padding:4px 0;';
        return;
    }
    box.style.cssText = '';
    PDF_IMG_FILES.forEach(function (item, idx) {
        var row = document.createElement('div');
        row.className = 'pdfimg-row';

        // 缩略图：直接引用 item.url（objectURL），高度由 CSS 固定 40px、宽度等比
        var thumb = document.createElement('img');
        thumb.src = item.url;
        thumb.alt = item.name;

        // 名称 + 大小（flex:1 占满剩余宽度，超长省略）
        var meta = document.createElement('span');
        meta.className = 'pdfimg-meta';
        meta.textContent = (idx + 1) + '. ' + item.name + '（' + formatFileSize(item.file.size) + '）';
        meta.title = item.name; // 悬停看全名

        // 上移/下移：交换数组相邻元素后整体重渲染（首位/末位禁用）
        var up = document.createElement('button');
        up.type = 'button';
        up.className = 'btn btn-secondary';
        up.textContent = '↑';
        up.title = '上移（提前一页）';
        if (idx === 0) up.disabled = true;
        up.addEventListener('click', function () {
            var t = PDF_IMG_FILES[idx - 1];
            PDF_IMG_FILES[idx - 1] = PDF_IMG_FILES[idx];
            PDF_IMG_FILES[idx] = t;
            pdfImgRenderList();
        });

        var down = document.createElement('button');
        down.type = 'button';
        down.className = 'btn btn-secondary';
        down.textContent = '↓';
        down.title = '下移（推后一页）';
        if (idx === PDF_IMG_FILES.length - 1) down.disabled = true;
        down.addEventListener('click', function () {
            var t = PDF_IMG_FILES[idx + 1];
            PDF_IMG_FILES[idx + 1] = PDF_IMG_FILES[idx];
            PDF_IMG_FILES[idx] = t;
            pdfImgRenderList();
        });

        // 移除：释放该行 objectURL 后从数组删除
        var del = document.createElement('button');
        del.type = 'button';
        del.className = 'btn btn-secondary';
        del.textContent = '✕';
        del.title = '移除';
        del.addEventListener('click', function () {
            URL.revokeObjectURL(item.url);
            PDF_IMG_FILES.splice(idx, 1);
            pdfImgRenderList();
        });

        row.appendChild(thumb);
        row.appendChild(meta);
        row.appendChild(up);
        row.appendChild(down);
        row.appendChild(del);
        box.appendChild(row);
    });
}

// 单图 → 嵌入对象。分型逻辑（pdf-lib 仅支持 JPG/PNG 两种字节流直嵌）：
//   ① JPEG（魔数 FF D8）→ embedJpg(原字节)：零重编码、零损耗；
//   ② PNG（魔数 89 50 4E 47）→ embedPng(原字节)：同上；
//   ③ 其他格式（BMP/GIF/WebP/SVG…pdf-lib 不认识）→ Image 加载 → 离屏 canvas 重绘 →
//      canvas.toBlob('image/png') 归一为 PNG 字节再 embedPng。
//   说明：MIME type 可能为空或不准（拖拽场景），故按文件头魔数分型而非 type 字段；
//   canvas 重绘路径上 drawImage 会自动应用浏览器默认的 image-orientation（即 EXIF 方向），
//   归一化产物以"浏览器渲染方向"为准；直嵌路径不解析 EXIF（PDF 阅读器普遍忽略 EXIF 方向标记）。
function pdfImgEmbedOne(pdfDoc, item) {
    return pdfReadFileBytes(item.file).then(function (bytes) {
        // 魔数嗅探：JPEG = FF D8，PNG = 89 50 4E 47（'‰PNG'）
        var isJpg = bytes.length > 2 && bytes[0] === 0xFF && bytes[1] === 0xD8;
        var isPng = bytes.length > 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47;
        if (isJpg) return pdfDoc.embedJpg(bytes);
        if (isPng) return pdfDoc.embedPng(bytes);

        // 其他格式归一化：objectURL → Image → canvas（naturalWidth/Height 为浏览器
        // 解码后的尺寸，已含 EXIF 方向矫正）→ PNG Blob → 字节 → embedPng
        return new Promise(function (resolve, reject) {
            var img = new Image();
            img.onload = function () { resolve(img); };
            img.onerror = function () {
                reject(new Error('浏览器无法解码该图片（' + item.name + '），请先转为 JPG/PNG'));
            };
            img.src = item.url; // 复用缩略图的 objectURL（File 的 blob URL，Image 可直接加载）
        }).then(function (img) {
            if (!img.naturalWidth || !img.naturalHeight) {
                throw new Error(item.name + ' 无固有尺寸（如未设 width/height 的 SVG），无法转换');
            }
            // GIF 动图在此只取第一帧；BMP/WebP 等经 canvas 像素级重绘
            var canvas = document.createElement('canvas');
            canvas.width = img.naturalWidth;
            canvas.height = img.naturalHeight;
            canvas.getContext('2d').drawImage(img, 0, 0);
            // 复用第 2 节的 canvas→Blob 工具（PNG 无质量参数）
            return pdfCanvasToBlob(canvas, 'image/png');
        }).then(function (blob) {
            return pdfBlobToBytes(blob); // Blob → Uint8Array（embedPng 需要）
        }).then(function (pngBytes) {
            return pdfDoc.embedPng(pngBytes);
        });
    });
}

// A4 纵向尺寸（pt）：210mm × 297mm = 595.28 × 841.89
var PDFIMG_A4_W = 595.28;
var PDFIMG_A4_H = 841.89;

// 主流程：逐张嵌入 → 按"页面尺寸"选项建页排版 → save → 下载 images.pdf
function pdfImgToPdf() {
    var resultEl = document.getElementById('pdfimg-result');
    if (PDF_IMG_FILES.length === 0) {
        showNotification('请先选择至少 1 张图片');
        return;
    }
    var pageSize = pdfRadio('pdfimg-pagesize') || 'fit';
    var margin = pdfNum('pdfimg-margin');
    if (isNaN(margin) || margin < 0 || margin > 100) {
        showNotification('边距必须为 0～100 之间的数字（pt）');
        return;
    }

    var total = PDF_IMG_FILES.length;
    resultEl.textContent = '⏳ 处理中…';
    PDFLib.PDFDocument.create().then(function (pdfDoc) {
        return pdfSequence(PDF_IMG_FILES, function (item, idx) {
            resultEl.textContent = '⏳ 处理中：第 ' + (idx + 1) + '/' + total + ' 张（' + item.name + '）';
            return pdfImgEmbedOne(pdfDoc, item).catch(function (err) {
                // 单张失败带上文件名重抛，中断整体（避免静默缺页）
                throw new Error('第 ' + (idx + 1) + ' 张（' + item.name + '）处理失败：' +
                    (err && err.message ? err.message : err));
            }).then(function (emb) {
                // emb.width/height = 嵌入图像的固有像素尺寸（直嵌=原图像素；归一化=canvas 尺寸）
                var iw = emb.width, ih = emb.height;
                if (pageSize === 'a4') {
                    // A4 纵向：等比缩放放入 (页宽-2m)×(页高-2m) 内容框（小图不放大，scale 上限 1），
                    // 水平垂直居中；坐标原点在页面左下角
                    var availW = PDFIMG_A4_W - 2 * margin;
                    var availH = PDFIMG_A4_H - 2 * margin;
                    if (availW <= 0 || availH <= 0) {
                        throw new Error('边距过大：A4 内容区已无剩余空间（边距 ' + margin + ' pt）');
                    }
                    var scale = Math.min(availW / iw, availH / ih, 1);
                    var dw = iw * scale, dh = ih * scale;
                    var page = pdfDoc.addPage([PDFIMG_A4_W, PDFIMG_A4_H]);
                    page.drawImage(emb, {
                        x: (PDFIMG_A4_W - dw) / 2,
                        y: (PDFIMG_A4_H - dh) / 2,
                        width: dw,
                        height: dh
                    });
                } else {
                    // 按图片尺寸：页面 = 图片像素尺寸（1px = 1pt），整页铺满无边距
                    var page2 = pdfDoc.addPage([iw, ih]);
                    page2.drawImage(emb, { x: 0, y: 0, width: iw, height: ih });
                }
            });
        }).then(function () {
            return pdfDoc.save();
        });
    }).then(function (outBytes) {
        var blob = new Blob([outBytes], { type: 'application/pdf' });
        // a.download 下载（pdfDownloadBlob 内部即 gmCopyInput 式 a.download + objectURL）
        pdfDownloadBlob(blob, 'images.pdf');
        // 每张图恰好一页（GIF 取首帧也不多页），页数 = 图片张数
        resultEl.textContent = '✅ ' + total + ' 张图片 → ' + total + ' 页 PDF，大小 ' + formatFileSize(blob.size);
        showNotification('✅ 已生成 images.pdf（' + total + ' 页）');
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (err && err.message ? err.message : err);
        pdfShowError('图片转 PDF', err);
    });
}

// 清空列表：逐个释放 objectURL → 清数组 → 清文件输入 → 复位结果区
function pdfImgClear() {
    PDF_IMG_FILES.forEach(function (item) { URL.revokeObjectURL(item.url); });
    PDF_IMG_FILES = [];
    var input = document.getElementById('pdfimg-files');
    if (input) input.value = ''; // 允许再次选择同一批文件仍触发 change
    var resultEl = document.getElementById('pdfimg-result');
    if (resultEl) resultEl.textContent = '选择图片并点击"生成 PDF"后此处显示结果';
    pdfImgRenderList();
    showNotification('已清空图片列表');
}

// 绑定 Section 7 拖拽/点击选区（写法同第 1 节 pdf-drop，multiple 多选；独立绑定，不改 pdfInit）
function pdfImgInit() {
    var dropZone = document.getElementById('pdfimg-drop');
    var fileInput = document.getElementById('pdfimg-files');
    if (!dropZone || !fileInput) return;
    dropZone.addEventListener('click', function (event) {
        if (event.target === fileInput) return; // 拦截 input 冒泡，避免无限递归
        fileInput.click();
    });
    dropZone.addEventListener('dragover', function (event) {
        event.preventDefault(); // 必须 preventDefault，否则浏览器直接打开文件
        dropZone.classList.add('dragover');
    });
    dropZone.addEventListener('dragleave', function (event) {
        event.preventDefault();
        dropZone.classList.remove('dragover');
    });
    dropZone.addEventListener('drop', function (event) {
        event.preventDefault();
        dropZone.classList.remove('dragover');
        var files = event.dataTransfer && event.dataTransfer.files;
        if (files && files.length > 0) pdfImgAddFiles(files);
    });
    fileInput.addEventListener('change', function () {
        if (fileInput.files && fileInput.files.length > 0) {
            pdfImgAddFiles(fileInput.files);
            fileInput.value = ''; // 允许连续选择同一批文件也能触发 change
        }
    });
}

// Section 7 自己的 readyState 绑定（追加块独立于文件头部的 pdfInit 绑定，互不影响）
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', pdfImgInit);
    } else {
        pdfImgInit();
    }
}

// ---------------- Section 8：PDF 压缩（栅格化重编码，追加于上述既有代码之后，不改任何旧逻辑） ----------------
//
// 【原理与局限（诚实说明，与页面 tool-hint 一致）】
// 浏览器端无法对矢量 PDF 做"无损重压缩"（真正的无损压缩需要重写内容流/重建交叉引用表，
// 属于 Ghostscript/qpdf 等原生工具的能力范围）。本节的方案是<b>栅格化重编码</b>：
//   pdf.js 逐页 render 成位图（scale = DPI/72，PDF 用户空间 72pt/英寸）
//   → canvas 以指定 JPEG 质量编码（toBlob）
//   → pdf-lib embedJpg 嵌入新文档，页面尺寸保持原页 pt 尺寸（视觉排版不变）
// 体积通常显著下降（JPEG 连续调压缩远强于 PDF 内嵌的原始位图/字体流）。
// 代价：① 文本层被"烧"进位图，不再可选中、可搜索；② 清晰度受 DPI 与 JPEG 质量双重限制；
// ③ 对纯矢量文字小文件，重编码后可能反而变大（结果区会明确提示"请用原文件"）。
//
// 两种模式：
//   按质量 —— 用户指定 JPEG 质量 + DPI，一次渲染完成；
//   按目标大小 —— 对质量做二分搜索（lo=10 / hi=90，最多 6 轮），每轮全量渲染，
//                 返回"达到目标大小的最高质量"结果；全部不达标时兜底返回质量 10 的结果。

// 压缩结果缓存（pdfCmpDownload 用）：bytes = 输出字节；srcName = 压缩时的源文件名
// （用户在第 1 节更换文件后旧结果失效，下载前按 srcName 比对拦截）
var PDF_CMP_STATE = { bytes: null, srcName: '' };

// 压缩模式切换：按质量 → 显示质量滑块；按目标大小 → 显示目标大小输入（DPI 单选两种模式共用）
function pdfCmpModeChange() {
    var mode = pdfRadio('pdfcmp-mode') || 'quality';
    var qBlock = document.getElementById('pdfcmp-quality-block');
    var tBlock = document.getElementById('pdfcmp-target-block');
    if (qBlock) qBlock.style.display = mode === 'quality' ? '' : 'none';
    if (tBlock) tBlock.style.display = mode === 'target' ? '' : 'none';
}

// 单次全量渲染 + 重新封装（"按质量"一次完成；"按目标大小"的每一轮也调用它）：
//   doc            —— pdfjs PDFDocumentProxy（由调用方解析好传入）
//   quality        —— JPEG 质量 10..90（canvas.toBlob 取 0..1，内部除以 100）
//   dpi            —— 渲染分辨率（scale = dpi/72）
//   progressPrefix —— 进度前缀（按目标大小模式传"第 k 轮："，按质量模式传 ''）
//   progressEl     —— 进度显示元素（#pdfcmp-result）
// 返回 Promise<Uint8Array>（新 PDF 的 save() 字节）
function pdfCmpRenderQuality(doc, quality, dpi, progressPrefix, progressEl) {
    var total = doc.numPages;
    var scale = dpi / 72; // PDF 用户空间 72pt/英寸
    // 跨页复用同一个 canvas 元素：避免多页文档反复 createElement 撑爆内存；
    // 每页先重设 width/height（重设即清空画布）再补一次显式白色填充——
    // JPEG 无透明通道，PDF 页面本身不自带白底（透明区域会编码成黑色），必须先铺白
    var canvas = document.createElement('canvas');
    var ctx = canvas.getContext('2d');
    return PDFLib.PDFDocument.create().then(function (outDoc) {
        var pages = [];
        for (var i = 1; i <= total; i++) pages.push(i);
        return pdfSequence(pages, function (no, idx) {
            if (progressEl) {
                progressEl.textContent = '⏳ ' + progressPrefix + '第 ' + (idx + 1) + '/' + total + ' 页';
            }
            return doc.getPage(no).then(function (page) {
                var vp1 = page.getViewport({ scale: 1 }); // 原页 pt 尺寸（已含 /Rotate 旋转）
                var vp = page.getViewport({ scale: scale });
                canvas.width = Math.max(1, Math.floor(vp.width));
                canvas.height = Math.max(1, Math.floor(vp.height));
                ctx.fillStyle = '#ffffff';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                return page.render({
                    canvasContext: ctx,
                    viewport: vp
                }).promise.then(function () {
                    return pdfCmpCanvasToJpeg(canvas, quality / 100);
                }).then(pdfBlobToBytes).then(function (jpgBytes) {
                    return outDoc.embedJpg(jpgBytes);
                }).then(function (emb) {
                    // 页尺寸 = 原页 pt 尺寸（排版与原文一致），位图整页铺满
                    var wPt = vp1.width, hPt = vp1.height;
                    var p = outDoc.addPage([wPt, hPt]);
                    p.drawImage(emb, { x: 0, y: 0, width: wPt, height: hPt });
                });
            });
        }).then(function () {
            return outDoc.save(); // → Uint8Array
        });
    });
}

// canvas → JPEG Blob（带质量参数；不复用第 2 节的 pdfCanvasToBlob——那里质量写死 0.92）
function pdfCmpCanvasToJpeg(canvas, q) {
    return new Promise(function (resolve, reject) {
        if (typeof canvas.toBlob === 'function') {
            canvas.toBlob(function (b) {
                if (b) resolve(b);
                else reject(new Error('canvas JPEG 编码失败'));
            }, 'image/jpeg', q);
            return;
        }
        // toBlob 不可用的老浏览器：dataURL 手工转（同 pdfCanvasToBlob 的兜底路径）
        try {
            var parts = canvas.toDataURL('image/jpeg', q).split(',');
            var bin = atob(parts[1]);
            var arr = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
            resolve(new Blob([arr], { type: 'image/jpeg' }));
        } catch (e) {
            reject(e);
        }
    });
}

// 按目标大小的质量二分搜索（纯逻辑函数，渲染通过 renderFn 注入，Node 下可对拍）：
//   targetBytes —— 目标字节数（MB×1024×1024）
//   renderFn(q) —— 以质量 q 全量渲染，返回 Promise<Uint8Array>（输出字节）
// 区间 [lo=10, hi=90]，最多 6 轮：每轮 mid = round((lo+hi)/2)，输出 ≤ 目标则 lo=mid 记录
// 当前最优，否则 hi=mid；相邻整数质量已无待测值（hi-lo ≤ 1）或满 6 轮即收敛结束。
// 返回 Promise<{ quality, bytes, ok }>：
//   ok=true  —— 达标结果中质量最高者（best）；
//   ok=false —— 全部轮次均不达标（二分过程中的 mid 恒 > 10），补渲染一次最低质量 10 兜底，
//               由调用方注明"已达最低质量仍大于目标"
function pdfCmpBinarySearchQuality(targetBytes, renderFn) {
    var lo = 10, hi = 90, best = null, round = 0;
    function step() {
        if (hi - lo <= 1 || round >= 6) {
            if (best) return Promise.resolve({ quality: best.quality, bytes: best.bytes, ok: true });
            return renderFn(10).then(function (bytes) {
                return { quality: 10, bytes: bytes, ok: false };
            });
        }
        round++;
        var mid = Math.round((lo + hi) / 2);
        return renderFn(mid).then(function (bytes) {
            if (bytes.length <= targetBytes) {
                lo = mid;
                best = { quality: mid, bytes: bytes }; // 达标 → 记录最优（质量更高者后续覆盖）
            } else {
                hi = mid;
            }
            return step(); // 尾递归驱动下一轮（Promise 链顺序执行）
        });
    }
    return step();
}

// "开始压缩"入口：读取模式/质量/DPI/目标 → 重新 getDocument（不复用 PDF_STATE.pdfjsDoc
// 缓存——压缩流程多轮全量渲染，独占一份文档对象更稳妥）→ 渲染 → 结果统计 + 下载按钮
function pdfCompressRun() {
    if (!pdfEnsureFile()) return;
    var resultEl = document.getElementById('pdfcmp-result');
    var dlBtn = document.getElementById('pdfcmp-download-btn');
    var mode = pdfRadio('pdfcmp-mode') || 'quality';
    var dpi = parseInt(pdfRadio('pdfcmp-dpi'), 10) || 120;
    var quality = parseInt(document.getElementById('pdfcmp-quality').value, 10);
    if (isNaN(quality) || quality < 10 || quality > 90) quality = 60; // 滑块异常值兜底
    var targetMB = 0;
    if (mode === 'target') {
        targetMB = pdfNum('pdfcmp-target');
        if (isNaN(targetMB) || targetMB <= 0) {
            showNotification('目标大小必须为大于 0 的数字（MB）');
            return;
        }
    }

    // 复位上一轮结果（按钮隐藏、缓存清空），进度区进入工作状态
    dlBtn.style.display = 'none';
    PDF_CMP_STATE.bytes = null;
    resultEl.textContent = '⏳ 正在解析 PDF…';

    // bytes.slice() 副本：pdfjs 会转移传入缓冲区所有权（同 pdfGetJsDoc 的注意事项）
    var jsDoc = null;
    function releaseDoc() {
        if (jsDoc) { try { jsDoc.destroy(); } catch (e) { /* 忽略销毁异常 */ } }
        jsDoc = null;
    }

    pdfjsLib.getDocument({ data: PDF_STATE.bytes.slice() }).promise.then(function (doc) {
        jsDoc = doc;
        if (doc.numPages > 30) {
            showNotification('页数较多（' + doc.numPages + ' 页），栅格化耗时较长，请耐心等待');
        }
        var roundNo = 0; // 已执行的全量渲染轮数（进度前缀与结果统计共用）
        var renderFn = function (q) {
            roundNo++;
            var prefix = mode === 'target' ? '第 ' + roundNo + ' 轮：' : '';
            return pdfCmpRenderQuality(doc, q, dpi, prefix, resultEl);
        };
        if (mode === 'target') {
            var targetBytes = Math.round(targetMB * 1024 * 1024);
            return pdfCmpBinarySearchQuality(targetBytes, renderFn).then(function (r) {
                return {
                    bytes: r.bytes,
                    quality: r.quality,
                    rounds: roundNo,
                    // 不达标时注明（达标时为空串，不渲染该段）
                    note: r.ok ? '' : '已达最低质量 10 仍大于目标 ' + targetMB + ' MB'
                };
            });
        }
        return renderFn(quality).then(function (bytes) {
            return { bytes: bytes, quality: quality, rounds: 1, note: '' };
        });
    }).then(function (r) {
        releaseDoc(); // 渲染全部结束，释放 worker 侧文档
        PDF_CMP_STATE.bytes = r.bytes;
        PDF_CMP_STATE.srcName = PDF_STATE.name;

        // 统计：压缩率 = (1 - 输出/原文)×100（负数即反而增大）
        var origSize = PDF_STATE.bytes.length;
        var outSize = r.bytes.length;
        var ratio = origSize > 0 ? (1 - outSize / origSize) * 100 : 0;
        var lines = [];
        if (outSize >= origSize) {
            // 诚实提示：扫描件已高度压缩/矢量小文件重编码后常见反而增大，仍提供下载由用户自行取舍
            lines.push('⚠️ 原文件已足够优化，压缩后反而增大，请用原文件');
        }
        var stat = '原文 ' + formatFileSize(origSize) + ' → 压缩后 ' + formatFileSize(outSize) +
            '（压缩率 ' + ratio.toFixed(1) + '%，质量 ' + r.quality + ' / ' + dpi + ' DPI';
        stat += mode === 'target' ? '，二分 ' + r.rounds + ' 轮）' : '）';
        lines.push(stat);
        if (r.note) lines.push('⚠️ ' + r.note + '，如需更小请改用"按质量"模式并调低质量/DPI');
        resultEl.textContent = lines.join('\n');
        dlBtn.style.display = ''; // 显示下载按钮（不达标/增大也提供下载）
    }).catch(function (err) {
        releaseDoc();
        resultEl.textContent = '❌ ' + (pdfIsPasswordError(err)
            ? 'PDF 已加密，本工具暂不支持口令 PDF'
            : (err && err.message ? err.message : err));
        pdfShowError('PDF 压缩', err);
    });
}

// 下载压缩结果（文件名 = 原名_compressed.pdf）；源文件已更换时拦截并提示重新压缩
function pdfCmpDownload() {
    if (!PDF_CMP_STATE.bytes) {
        showNotification('请先点击"开始压缩"');
        return;
    }
    if (!PDF_STATE.bytes || PDF_CMP_STATE.srcName !== PDF_STATE.name) {
        showNotification('源文件已更换，请重新压缩后再下载');
        return;
    }
    pdfDownloadBlob(new Blob([PDF_CMP_STATE.bytes], { type: 'application/pdf' }),
        pdfBuildDocName('_compressed'));
}

// 清空压缩结果（不影响主文件）
function pdfCmpClear() {
    PDF_CMP_STATE.bytes = null;
    PDF_CMP_STATE.srcName = '';
    var resultEl = document.getElementById('pdfcmp-result');
    if (resultEl) resultEl.textContent = '基于第 1 节选择的文件压缩，完成后此处显示结果';
    var dlBtn = document.getElementById('pdfcmp-download-btn');
    if (dlBtn) dlBtn.style.display = 'none';
    showNotification('已清空压缩结果');
}

// Section 8 初始化：质量滑块 input 事件同步数值显示；模式单选初始可见性对齐
function pdfCmpInit() {
    var slider = document.getElementById('pdfcmp-quality');
    var sliderValue = document.getElementById('pdfcmp-quality-value');
    if (slider && sliderValue) {
        slider.addEventListener('input', function () {
            sliderValue.textContent = slider.value;
        });
    }
    pdfCmpModeChange(); // 页面加载时按当前选中模式对齐参数区可见性（HTML 已默认一致，此处兜底）
}

// Section 8 自己的 readyState 绑定（追加块独立于文件头部的 pdfInit 绑定，互不影响）
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', pdfCmpInit);
    } else {
        pdfCmpInit();
    }
}

// 追加导出（不改动文件中部既有的 module.exports 赋值块，向其挂新属性）：
// pdfCmpBinarySearchQuality 为纯逻辑（渲染函数注入），Node 下用假 renderFn 即可对拍二分收敛
if (typeof module !== 'undefined' && module.exports) {
    module.exports.pdfCmpBinarySearchQuality = pdfCmpBinarySearchQuality;
}

// ---------------- Section 3 扩展：PDF → Word（版面还原 / 图片版） ----------------
// 两者都是 HTML 包装的伪 .doc（Word/WPS 可直接打开），但版式能力分两档：
// ① 版面还原：pdfjs getTextContent 拿到每个文本项的 transform（坐标矩阵），经
//    pdfjsLib.Util.transform 映射到视口坐标（自动处理页面 /Rotate 旋转），按基线 y
//    聚类成行、行内按 x 排序，以绝对定位 div 重建版面——段落位置/字号/行序保留，
//    文字仍可编辑；图片、表格线、颜色、字体无法在浏览器端还原。
// ② 图片版：逐页 2x 渲染 canvas → JPEG dataURL 整页内嵌——像素级保真，但文字不可编辑。

// 文本项行聚类（纯函数）：基线 y 差 ≤ max(3pt, 字号×0.4) 视为同一行（PDF 同一行内
// 各文本项基线一致；跨行差异通常大于字号的一半，3pt 兜底小字号密集排版场景）。
// 先按 y 升序（视口坐标向下）、x 升序排序再做扫描线聚合——同一行的项排序后必然
// 相邻，只需与"当前行"比较。旧实现对每个 item 线性扫描全部已有行 O(n²)，遇到
// 每字符一个文本项的密集页（表格/矢量导出类 PDF，单页数千 items）会卡住数十秒，
// 用户实测版面还原进度长时间停滞
function pdfWordGroupLines(items) {
    if (!items.length) return [];
    var sorted = items.slice().sort(function (a, b) {
        return (a.y - b.y) || (a.x - b.x);
    });
    var lines = [];
    var cur = null;
    for (var i = 0; i < sorted.length; i++) {
        var it = sorted[i];
        if (!it.str) continue; // 完全空串的定位标记项跳过；纯空格项保留以免行内单词粘连
        var size = it.size || 12;
        var tol = Math.max(3, size * 0.4);
        if (cur && Math.abs(cur.y - it.y) <= tol) {
            cur.items.push(it);
            if (size > cur.size) cur.size = size;
        } else {
            cur = { y: it.y, items: [it], size: size };
            lines.push(cur);
        }
    }
    lines.forEach(function (l) {
        // y 容差内基线微差的项排序后 x 可能交错，行内再按 x 稳定排序保证阅读顺序
        l.items.sort(function (a, b) { return a.x - b.x; });
        l.xMin = l.items[0].x;
    });
    return lines; // 已按 y 升序（自上而下）
}

// 把原始 items 归一为 {x, y, size, str}（经视口变换映射，处理页面旋转）
function pdfWordNormalizeItems(page, tc) {
    var vp = page.getViewport({ scale: 1 });
    return (tc.items || []).map(function (it) {
        var t = pdfjsLib.Util.transform(vp.transform, it.transform);
        return {
            x: t[4],
            y: t[5], // 基线在视口坐标系的 y（向下增长）
            size: Math.hypot(t[2], t[3]) || 12,
            str: it.str
        };
    });
}

// Word HTML 文档壳：@page Section1 显式声明纸张尺寸与零边距 + mso 分页符。
// 这是 Word"另存为网页"的原生语法，Word/WPS 都按声明尺寸分页——旧版没有它，
// Word 按默认边距（上下各 1in）排版，页面 div/img 高 841.9pt 超出可用区（约 698pt），
// 且 img 百分比尺寸解析失败时回退原始像素（A4@2x = 1190px 宽 > 页宽）被裁掉右侧，
// 用户实测"放大只有一半"。
// pageSizeW/H：以第一页 pt 尺寸为准（绝大多数 PDF 全文统一纸张）；
// parts：每页一段 HTML（img 或行容器），页间由 mso 分页符串联。
// 每页有效高度留 2.9pt（约 0.1cm）余量，防止末行行框溢出把分页符挤成空白页
function pdfWordShell(name, pageSizeW, pageSizeH, parts) {
    var h = Math.max(1, pageSizeH - 2.9);
    var pageBreak = "<br clear=all style='mso-special-character:line-break;page-break-before:always'>";
    return '<html xmlns:o="urn:schemas-microsoft-com:office:office" ' +
        'xmlns:w="urn:schemas-microsoft-com:office:word"><head><meta charset="utf-8">' +
        '<title>' + pdfEscapeHtml(name) + '</title><style>' +
        '@page Section1 { size:' + pageSizeW.toFixed(1) + 'pt ' + pageSizeH.toFixed(1) +
        'pt; margin:0cm 0cm 0cm 0cm; }' +
        'div.Section1 { page:Section1; }' +
        'body { margin:0; font-family:"Microsoft YaHei","SimSun",sans-serif; }' +
        '</style></head><body><div class="Section1">' +
        parts.join(pageBreak) + '</div></body></html>';
}

// PDF→Word 两档共用防重入标志：两个转换都吃同一个 pdfjs worker，并行启动会
// 互相排队造成"进度停在第一页"的假死（用户实测 49 页文档先点图片版再点版面
// 还原，版面还原的提取请求排在几十页渲染任务后面长时间无响应）
var WORD_RUNNING = false;

// 转换启动看门狗：嵌入型浏览器/后台标签页会对页面做定时器节流与 worker 冻结
// （实测 setTimeout(50) 变 800ms+），pdfjs 的文档解析全靠 worker，冻结时进度
// 会永久停在初始文案。每 3 秒检查一次：只要还没完成任何一页，就更新停滞提示
// 指引用户换环境；一旦有进展或转换结束即自清，不干扰正常进度。
// timerId 存 WORD_WATCHDOG 供转换结束时显式清理
var WORD_WATCHDOG = null;
function pdfWordStartWatchdog(startMs, finishedFn, resultEl) {
    pdfWordStopWatchdog();
    WORD_WATCHDOG = setInterval(function () {
        if (!WORD_RUNNING || finishedFn() > 0) { pdfWordStopWatchdog(); return; }
        var sec = ((Date.now() - startMs) / 1000).toFixed(0);
        resultEl.textContent = '⏳ 转换中…（已 ' + sec + ' 秒无进展）⚠️ 页面可能被浏览器后台节流：' +
            '请保持本标签页在前台；若仍停滞，请改用系统浏览器（双击 index.html 打开）重试';
    }, 3000);
}
function pdfWordStopWatchdog() {
    if (WORD_WATCHDOG) { clearInterval(WORD_WATCHDOG); WORD_WATCHDOG = null; }
}

// ① 版面还原：按坐标逐行绝对定位重建版面，导出可编辑的伪 .doc
function pdfWordLayout() {
    if (!pdfEnsureFile()) return;
    if (WORD_RUNNING) {
        showNotification('Word 转换进行中，请等当前转换完成后再操作');
        return;
    }
    WORD_RUNNING = true;
    var resultEl = document.getElementById('pdf-text-result');
    resultEl.textContent = '⏳ 版面还原中…';
    var startMs = Date.now();
    var finished = 0; // 完成计数提到外层：看门狗需要读取判断是否有进展
    pdfWordStartWatchdog(startMs, function () { return finished; }, resultEl);
    pdfGetJsDocSafe().then(function (doc) { // 竞速降级版：worker 冻结时自动切主线程
        var pages = [];
        for (var i = 1; i <= doc.numPages; i++) pages.push(i);
        var parts = [];
        var pageW = 0, pageH = 0; // 第一页尺寸决定 @page 纸张（PDF 全文通常统一）
        // 并发 4 路提取：pdfjs worker 支持请求流水线，49 页文档串行需分钟级，
        // 并发后十几秒；进度按完成数推进（并发下 idx 不再等于当前进度）
        return pdfSequenceLimit(pages, function (no) {
            return doc.getPage(no).then(function (page) {
                return page.getTextContent();
            }).then(function (tc) {
                var vp = page.getViewport({ scale: 1 });
                if (no === 1) { pageW = vp.width; pageH = vp.height; }
                var lines = pdfWordGroupLines(pdfWordNormalizeItems(page, tc));
                // 页容器高度用 @page 后的可用高度（页高减 2.9pt 余量），不再依赖
                // page-break-after（mso 分页符统一由壳层插入）
                var html = '<div style="position:relative;overflow:hidden;width:' +
                    vp.width.toFixed(1) + 'pt;height:' + Math.max(1, vp.height - 2.9).toFixed(1) + 'pt;">';
                lines.forEach(function (l) {
                    var text = '';
                    l.items.forEach(function (it) { text += it.str; });
                    if (!text.trim()) return; // 整行空白不输出
                    // 基线 y → 文本盒顶部（近似 ascent ≈ 0.85×字号）；字号最小 1pt 防退化
                    var top = l.y - Math.max(1, l.size) * 0.85;
                    // 全内联 style：WPS 对 <style> 里的 class 支持不稳，内联最保险
                    html += '<div style="position:absolute;white-space:pre;left:' + l.xMin.toFixed(1) +
                        'pt;top:' + top.toFixed(1) + 'pt;font-size:' + Math.max(1, l.size).toFixed(1) +
                        'pt;">' + pdfEscapeHtml(text) + '</div>';
                });
                html += '</div>';
                parts.push(html);
                finished++;
                var sec = ((Date.now() - startMs) / 1000).toFixed(0);
                resultEl.textContent = '⏳ 版面还原中：已完成 ' + finished + '/' + pages.length +
                    ' 页（已 ' + sec + ' 秒）';
            });
        }, 4).then(function () {
            var docHtml = pdfWordShell(PDF_STATE.name, pageW, pageH, parts);
            var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
            // 前置 \ufeff（BOM）让 Word 按 UTF-8 识别中文
            pdfDownloadBlob(new Blob(['\ufeff' + docHtml], { type: 'application/msword' }),
                base + '_版面还原.doc');
            resultEl.textContent = '✅ 版面还原 Word 已生成并开始下载（' + pages.length +
                ' 页，耗时 ' + ((Date.now() - startMs) / 1000).toFixed(1) + ' 秒）。\n' +
                '说明：按 PDF 内部坐标逐行绝对定位重建版面（纸张尺寸取第一页），保留段落位置/字号/行序，文字可编辑；' +
                '图片、表格线、颜色与原字体无法在浏览器端还原，Word 缺字体时回退系统字体。需要像素级保真请用"图片版"。';
        });
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (pdfIsPasswordError(err)
            ? 'PDF 已加密，本工具暂不支持口令 PDF'
            : (err && err.message ? err.message : err));
        pdfShowError('转 Word（版面还原）', err);
    }).then(function () {
        WORD_RUNNING = false; // 成功/失败都复位（链尾保证 finally 语义）
        pdfWordStopWatchdog();
    });
}

// dataURL → Uint8Array（docx.js ImageRun 的 data 入参要求）
function pdfDataUrlToBytes(dataUrl) {
    var bin = atob(dataUrl.split(',')[1]);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
}

// ② 图片版：逐页 2x 渲染 → docx.js 组**真 OOXML .docx**。
// 弃用 HTML 伪 doc 的原因：Word 对 HTML 的图片尺寸/分页解析存在实现差异
// （百分比尺寸回退原始像素致"裁半"、页高超可用区分页错位），而 .docx 是
// 结构化文档——图片以 drawing 按显式尺寸锚定、纸张/零边距在 sectPr 声明，
// Word/WPS 打开为原生文档，不存在 HTML 解析歧义。
// 页数上限沿用转图片节的 50 页保护（防渲染内存）
function pdfWordImage() {
    if (!pdfEnsureFile()) return;
    if (WORD_RUNNING) {
        showNotification('Word 转换进行中，请等当前转换完成后再操作');
        return;
    }
    if (typeof docx === 'undefined') {
        showNotification('docx 组件未加载（js/vendor/docx.umd.min.js）');
        return;
    }
    WORD_RUNNING = true;
    var resultEl = document.getElementById('pdf-text-result');
    resultEl.textContent = '⏳ 渲染页面中…';
    var startMs = Date.now();
    var finished = 0; // 完成计数提到外层：看门狗需要读取判断是否有进展
    pdfWordStartWatchdog(startMs, function () { return finished; }, resultEl);
    pdfGetJsDocSafe().then(function (doc) { // 竞速降级版：worker 冻结时自动切主线程
        var pages = [];
        for (var i = 1; i <= doc.numPages; i++) pages.push(i);
        if (pages.length > PDF2IMG_MAX_PAGES) {
            throw new Error('图片版单次最多 ' + PDF2IMG_MAX_PAGES +
                ' 页（本次 ' + pages.length + ' 页），请先用"页面操作-提取"拆分后再转');
        }
        var dataUrls = []; // 按页序存放（并发完成顺序不定，按下标回填保证页序）
        var pageW = 0, pageH = 0;
        // 并发 2 路渲染：每页 canvas 占一块大内存（A4@2x ≈ 1190×1684），并发太多
        // 易撑爆移动端/低配机器；进度按完成数推进
        return pdfSequenceLimit(pages, function (no) {
            return doc.getPage(no).then(function (page) {
                var vp = page.getViewport({ scale: 2 });
                var canvas = document.createElement('canvas');
                canvas.width = Math.floor(vp.width);
                canvas.height = Math.floor(vp.height);
                return page.render({
                    canvasContext: canvas.getContext('2d'),
                    viewport: vp
                }).promise.then(function () {
                    // scale=2 渲染后换算回 pt 尺寸（÷2）；JPEG 0.9 质量兼顾体积与清晰度
                    if (no === 1) { pageW = vp.width / 2; pageH = vp.height / 2; }
                    dataUrls[no - 1] = canvas.toDataURL('image/jpeg', 0.9);
                    finished++;
                    var sec = ((Date.now() - startMs) / 1000).toFixed(0);
                    resultEl.textContent = '⏳ 渲染中：已完成 ' + finished + '/' + pages.length +
                        ' 页（已 ' + sec + ' 秒）';
                });
            });
        }, 2).then(function () {
            // docx 组装：纸张尺寸按第一页（pt→twip ×20）；零边距；每页一图。
            // 图片宽 = 页宽、高 = 页高留 5pt 余量（防行框溢出推挤产生空白页），
            // transformation 单位是像素（96dpi：pt×96/72）
            var wTwip = Math.round(pageW * 20);
            var hTwip = Math.round(pageH * 20);
            var wPx = Math.round(pageW * 96 / 72);
            var hPx = Math.round((pageH - 5) * 96 / 72);
            var children = dataUrls.map(function (dataUrl) {
                return new docx.Paragraph({
                    spacing: { before: 0, after: 0 },
                    children: [new docx.ImageRun({
                        data: pdfDataUrlToBytes(dataUrl),
                        transformation: { width: wPx, height: hPx }
                    })]
                });
            });
            var docxDoc = new docx.Document({
                sections: [{
                    properties: {
                        page: {
                            size: { width: wTwip, height: hTwip },
                            margin: { top: 0, bottom: 0, left: 0, right: 0 }
                        }
                    },
                    children: children
                }]
            });
            return docx.Packer.toBlob(docxDoc);
        }).then(function (blob) {
            var base = PDF_STATE.name.replace(/\.[^.]*$/, '') || 'pdf';
            pdfDownloadBlob(blob, base + '_图片版.docx');
            resultEl.textContent = '✅ 图片版 Word 已生成并开始下载（' + pages.length +
                ' 页，真 .docx 格式，2x 渲染 JPEG 整页嵌入，纸张尺寸取第一页）。\n' +
                '说明：真 OOXML 文档（非 HTML 伪 doc），版面/图片/表格/配色像素级保真；' +
                '文字不可编辑、不可选中。需要可编辑文字请用"版面还原"。';
        });
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (pdfIsPasswordError(err)
            ? 'PDF 已加密，本工具暂不支持口令 PDF'
            : (err && err.message ? err.message : err));
        pdfShowError('转 Word（图片版）', err);
    }).then(function () {
        WORD_RUNNING = false; // 成功/失败都复位（链尾保证 finally 语义）
        pdfWordStopWatchdog();
    });
}

// ---------------- Section 9：SVG 转图片 / PDF ----------------
// 浏览器原生 <img> 渲染 SVG（file:// 下经 Blob URL 加载，零外部依赖）→ canvas 按倍率
// 栅格化；转 PDF 用 pdf-lib embedPng 组页（固定 2x 高清栅格化，页尺寸 = SVG 固有尺寸，
// 1px = 1pt，与"图片转 PDF"节的口径一致）。
// 局限：引用外部图片/字体的 SVG 出于安全策略无法加载外部资源；web 字体回退系统字体。

var SVG_STATE = { files: [], items: [], urls: [] };
// 转换进行中标志：svg2imgRun/svg2pdfRun 共用，防止用户快速连点造成两轮
// pdfSequence 并行清写 SVG_STATE.items 的竞态（真实踩坑：结果区文案与 items 错位）
var SVG_RUNNING = false;

// Section 9 转换入口共用的防重入检查：进行中时提示并拒绝新请求
function svgCheckNotRunning() {
    if (SVG_RUNNING) {
        showNotification('转换进行中，请等当前转换完成后再操作');
        return false;
    }
    SVG_RUNNING = true;
    return true;
}

// 读取 SVG 文本（FileReader，与 pdfReadFileBytes 风格一致）
function svgReadText(file) {
    return new Promise(function (resolve, reject) {
        var r = new FileReader();
        r.onload = function (e) { resolve(String(e.target.result)); };
        r.onerror = function () { reject(new Error('文件 ' + file.name + ' 读取失败')); };
        r.readAsText(file, 'utf-8');
    });
}

// 从 SVG 源码解析固有尺寸：width/height 属性（数值+可选 px/pt 单位）优先，
// 其次 viewBox 宽高，兜底 300×150（浏览器对无尺寸 SVG 的默认视口）。
// 百分比宽度（width="100%"）无法确定实际值，按缺失处理走 viewBox/兜底
function svgParseSize(text) {
    var m = text.match(/<svg[^>]*>/i);
    var tag = m ? m[0] : '';
    var pick = function (attr) {
        var r = tag.match(new RegExp('\\b' + attr + '\\s*=\\s*["\']\\s*([\\d.]+)(px|pt)?\\s*["\']', 'i'));
        if (!r) return null;
        var v = parseFloat(r[1]);
        return isFinite(v) && v > 0 ? v : null;
    };
    var w = pick('width'), h = pick('height');
    if (!w || !h) {
        var vb = tag.match(/viewBox\s*=\s*["']\s*([-\d.eE\s,]+)["']/i);
        if (vb) {
            var p = vb[1].trim().split(/[\s,]+/).map(parseFloat);
            if (p.length === 4 && p[2] > 0 && p[3] > 0) {
                if (!w) w = p[2];
                if (!h) h = p[3];
            }
        }
    }
    if (!w || !h) {
        w = w || 300;
        h = h || 150;
    }
    return { w: Math.ceil(w), h: Math.ceil(h) };
}

// 文本 → <img> 加载（Blob URL；file:// 页面里 blob:null 同源可用），加载完即 revoke
function svgLoadImage(text) {
    return new Promise(function (resolve, reject) {
        var blob = new Blob([text], { type: 'image/svg+xml;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var img = new Image();
        img.onload = function () {
            URL.revokeObjectURL(url);
            resolve(img);
        };
        img.onerror = function () {
            URL.revokeObjectURL(url);
            reject(new Error('SVG 解析/渲染失败（格式非法，或引用了外部图片/字体等无法加载的资源）'));
        };
        img.src = url;
    });
}

// 单个 SVG → canvas：scale 倍栅格化；JPEG 先铺白底（无透明通道），PNG 保持透明。
// 用固定尺寸 drawImage 强制缩放——无固有尺寸的 SVG 在部分浏览器 img.naturalWidth 为 0
function svgRenderCanvas(entry, scale, mime) {
    return svgLoadImage(entry.text).then(function (img) {
        var cw = Math.max(1, Math.round(entry.size.w * scale));
        var ch = Math.max(1, Math.round(entry.size.h * scale));
        var canvas = document.createElement('canvas');
        canvas.width = cw;
        canvas.height = ch;
        var ctx = canvas.getContext('2d');
        if (mime === 'image/jpeg') {
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(0, 0, cw, ch);
        }
        ctx.drawImage(img, 0, 0, cw, ch);
        return canvas;
    });
}

// 处理拖拽/点击选中的 SVG 文件：按扩展名/MIME 过滤 → 读文本 + 预解析尺寸 → 追加列表
function svgHandleFiles(fileList) {
    var arr = Array.prototype.slice.call(fileList || []);
    var picked = [];
    arr.forEach(function (f) {
        if (/\.svg$/i.test(f.name) || f.type === 'image/svg+xml') picked.push(f);
    });
    if (!picked.length) {
        showNotification('未选择 SVG 文件（仅支持 .svg）');
        return;
    }
    var entries = picked.map(function (f) {
        return { file: f, name: f.name, text: '', size: null };
    });
    pdfSequence(entries, function (entry) {
        return svgReadText(entry.file).then(function (text) {
            entry.text = text;
            entry.size = svgParseSize(text);
        });
    }).then(function () {
        SVG_STATE.files = SVG_STATE.files.concat(entries);
        svgRenderList();
        showNotification('已添加 ' + entries.length + ' 个 SVG 文件');
    }).catch(function (err) {
        pdfShowError('读取 SVG', err);
    });
}

// 列表渲染：序号 + 名称 + 解析出的固有尺寸 + 移除（每次全量重建，简单可靠）
function svgRenderList() {
    var box = document.getElementById('svg-list');
    box.innerHTML = '';
    SVG_STATE.files.forEach(function (entry, idx) {
        var row = document.createElement('div');
        row.className = 'pdfimg-row';
        var label = document.createElement('span');
        label.textContent = (idx + 1) + '. ' + entry.name +
            '（' + entry.size.w + '×' + entry.size.h + '）';
        var del = document.createElement('button');
        del.type = 'button';
        del.className = 'btn btn-secondary';
        del.textContent = '移除';
        del.addEventListener('click', function () {
            SVG_STATE.files.splice(idx, 1);
            svgRenderList();
        });
        row.appendChild(label);
        row.appendChild(del);
        box.appendChild(row);
    });
}

// 清空转图片结果（列表保留）
function svgClearResults() {
    SVG_STATE.items = [];
    SVG_STATE.urls.forEach(function (u) { URL.revokeObjectURL(u); });
    SVG_STATE.urls = [];
    var rows = document.getElementById('svg-result-rows');
    if (rows) rows.innerHTML = '';
}

// 转图片（PNG/JPEG）：逐个渲染 → 逐行追加下载按钮；完成后可打包 ZIP
function svg2imgRun(mime) {
    if (!SVG_STATE.files.length) {
        showNotification('请先选择 SVG 文件');
        return;
    }
    if (!svgCheckNotRunning()) return;
    var scale = parseInt(pdfRadio('svg-scale'), 10) || 2;
    var ext = mime === 'image/jpeg' ? 'jpg' : 'png';
    var resultEl = document.getElementById('svg-result');
    svgClearResults();
    var total = SVG_STATE.files.length;
    pdfSequence(SVG_STATE.files, function (entry, idx) {
        resultEl.textContent = '⏳ 渲染中：' + (idx + 1) + '/' + total +
            '（' + entry.name + '，' + scale + 'x）';
        // 嵌套而非链式：svgAppendRow 需要引用同一作用域的 canvas 尺寸，
        // 链式写法里 canvas 在外层 then 已出作用域（真实踩坑：ReferenceError）
        return svgRenderCanvas(entry, scale, mime).then(function (canvas) {
            return pdfCanvasToBlob(canvas, mime).then(function (blob) {
                var name = entry.name.replace(/\.svg$/i, '') + '_' + scale + 'x.' + ext;
                SVG_STATE.items.push({ name: name, blob: blob });
                svgAppendRow(name, blob, canvas.width + '×' + canvas.height);
            });
        });
    }).then(function () {
        resultEl.textContent = '✅ 转换完成：共 ' + SVG_STATE.items.length +
            ' 个（' + ext.toUpperCase() + '，' + scale + 'x），可逐个下载或打包 ZIP';
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (err && err.message ? err.message : err);
        pdfShowError('SVG 转图片', err);
    }).then(function () {
        // 成功/失败都要复位标志（放链尾保证 finally 语义）
        SVG_RUNNING = false;
    });
}

// 结果区追加一行：文件名 + 像素尺寸 + 下载按钮（DOM API 构建，样式复用转图片节）
function svgAppendRow(name, blob, sizeText) {
    var box = document.getElementById('svg-result-rows');
    var row = document.createElement('div');
    row.className = 'pdf-img-item';
    var label = document.createElement('span');
    label.textContent = name + '（' + sizeText + '）';
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary';
    btn.textContent = '下载';
    var url = URL.createObjectURL(blob);
    SVG_STATE.urls.push(url);
    btn.addEventListener('click', function () {
        var a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    });
    row.appendChild(label);
    row.appendChild(btn);
    box.appendChild(row);
}

// 全部转出的图片打包 ZIP（fflate zipSync，与转图片节同口径）
function svg2imgZip() {
    if (!SVG_STATE.items.length) {
        showNotification('请先点击"全部转 PNG/JPEG"生成结果');
        return;
    }
    var entries = {};
    pdfSequence(SVG_STATE.items, function (item) {
        return pdfBlobToBytes(item.blob).then(function (bytes) {
            entries[item.name] = bytes;
        });
    }).then(function () {
        var zipped = fflate.zipSync(entries);
        pdfDownloadBlob(new Blob([zipped], { type: 'application/zip' }), 'SVG转图片.zip');
    }).catch(function (err) {
        pdfShowError('打包 ZIP', err);
    });
}

// 全部转 PDF：固定 2x 栅格化 PNG 嵌入，页尺寸 = SVG 固有尺寸（1px = 1pt）
function svg2pdfRun() {
    if (!SVG_STATE.files.length) {
        showNotification('请先选择 SVG 文件');
        return;
    }
    if (!svgCheckNotRunning()) return;
    var resultEl = document.getElementById('svg-result');
    var total = SVG_STATE.files.length;
    PDFLib.PDFDocument.create().then(function (outDoc) {
        return pdfSequence(SVG_STATE.files, function (entry, idx) {
            resultEl.textContent = '⏳ 处理中：' + (idx + 1) + '/' + total + '（' + entry.name + '）';
            return svgRenderCanvas(entry, 2, 'image/png').then(function (canvas) {
                return pdfCanvasToBlob(canvas, 'image/png');
            }).then(pdfBlobToBytes).then(function (bytes) {
                return outDoc.embedPng(bytes);
            }).then(function (img) {
                // 页尺寸 = SVG 固有尺寸（1px = 1pt）；2x 栅格图铺满页面保证高清
                var page = outDoc.addPage([entry.size.w, entry.size.h]);
                page.drawImage(img, {
                    x: 0, y: 0,
                    width: entry.size.w, height: entry.size.h
                });
            });
        }).then(function () {
            return outDoc.save();
        });
    }).then(function (bytes) {
        pdfDownloadBlob(new Blob([bytes], { type: 'application/pdf' }), 'SVG转换.pdf');
        resultEl.textContent = '✅ 已生成 PDF（' + total +
            ' 页，2x 高清栅格化，页尺寸 = SVG 尺寸）并开始下载';
    }).catch(function (err) {
        resultEl.textContent = '❌ ' + (err && err.message ? err.message : err);
        pdfShowError('SVG 转 PDF', err);
    }).then(function () {
        // 成功/失败都要复位标志（放链尾保证 finally 语义）
        SVG_RUNNING = false;
    });
}

// 清空列表与全部结果
function svgClear() {
    SVG_STATE.files = [];
    svgClearResults();
    svgRenderList();
    var resultEl = document.getElementById('svg-result');
    if (resultEl) resultEl.textContent = '选择 SVG 后点击上方按钮，完成后此处显示结果';
    showNotification('已清空 SVG 列表与结果');
}

// Section 9 初始化：拖拽/点击二合一选文件（写法同第 7 节 pdfImgInit）
function svgInit() {
    var dropZone = document.getElementById('svg-drop');
    var fileInput = document.getElementById('svg-files');
    if (!dropZone || !fileInput) return;
    dropZone.addEventListener('click', function (event) {
        event.stopPropagation();
        fileInput.click();
    });
    dropZone.addEventListener('dragover', function (event) {
        event.preventDefault();
        dropZone.classList.add('dragover');
    });
    dropZone.addEventListener('dragleave', function (event) {
        event.preventDefault();
        dropZone.classList.remove('dragover');
    });
    dropZone.addEventListener('drop', function (event) {
        event.preventDefault();
        dropZone.classList.remove('dragover');
        svgHandleFiles(event.dataTransfer.files);
    });
    fileInput.addEventListener('change', function () {
        svgHandleFiles(fileInput.files);
        fileInput.value = ''; // 允许重复选择同一文件
    });
}

// Section 9 自己的 readyState 绑定（追加块独立于头部 pdfInit，互不影响）
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', svgInit);
    } else {
        svgInit();
    }
}
