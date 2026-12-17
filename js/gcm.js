'use strict';

// ---------------- 密码工具箱 · 可鉴别加密页（page-gcm，参照灵析版式） ----------------
// AES-GCM（Web Crypto 原生，Tag 128 位）；消息 UTF8/十六进制/Base64 手工选择、
// 密文 十六进制/Base64；AAD 十六进制；密钥/IV 生成。CCM/EAX/ChaCha20-Poly1305/SM4-GCM 待后续批次。

function aeKeyLen() {
    var alg = moRadio('ae-alg');
    return alg === 'aes128' ? 16 : alg === 'aes192' ? 24 : 32;
}

function aeGenKey() {
    var b = new Uint8Array(aeKeyLen());
    crypto.getRandomValues(b);
    document.getElementById('ae-key').value = bcToHex(b);
    pqSetOut('ae-out', '密钥已生成（' + b.length + ' 字节）');
}

function aeGenIv() {
    var b = new Uint8Array(12);
    crypto.getRandomValues(b);
    document.getElementById('ae-iv').value = bcToHex(b);
    pqSetOut('ae-out', 'IV 已生成（12 字节，GCM 推荐）');
}

function aeClear() {
    ['ae-msg', 'ae-ct', 'ae-aad', 'ae-key', 'ae-iv', 'ae-tag'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = '';
    });
    pqSetOut('ae-out', '已清空');
}

function aeCheckMode() {
    var mode = moRadio('ae-mode');
    if (mode !== 'gcm') throw new Error('该认证加密模式待后续批次实现（当前支持 GCM）');
    var alg = moRadio('ae-alg');
    if (alg === 'sm4') throw new Error('SM4-GCM 待后续批次实现（当前支持 AES-GCM）');
    return { name: 'AES-GCM', keyLen: aeKeyLen() };
}

function aeEncrypt() {
    var out = 'ae-out';
    try {
        var cfg = aeCheckMode();
        var keyHex = document.getElementById('ae-key').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var ivHex = document.getElementById('ae-iv').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        if (keyHex.length !== cfg.keyLen * 2) throw new Error('密钥需 ' + cfg.keyLen + ' 字节（' + cfg.keyLen * 2 + ' 位 hex）');
        if (!ivHex) throw new Error('请输入 IV/Nonce');
        var msg = scDecodeInput(document.getElementById('ae-msg').value, moRadio('ae-infmt'));
        var aadHex = document.getElementById('ae-aad').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var aad = aadHex ? bcHexToBytes(aadHex) : undefined;
        var cfgWeb = { name: 'AES-GCM', iv: bcHexToBytes(ivHex), tagLength: 128 };
        if (aad) cfgWeb.additionalData = aad;
        crypto.subtle.importKey('raw', bcHexToBytes(keyHex), 'AES-GCM', false, ['encrypt'])
            .then(function (key) { return crypto.subtle.encrypt(cfgWeb, key, msg); })
            .then(function (buf) {
                // Web Crypto GCM 输出 = 密文‖Tag（Tag 16 字节附尾），拆分显示
                var all = new Uint8Array(buf);
                var ct = all.slice(0, all.length - 16);
                var tag = all.slice(all.length - 16);
                var ctfmt = moRadio('ae-ctfmt');
                document.getElementById('ae-ct').value =
                    ctfmt === 'base64' ? bcBytesToB64(ct) : bcToHex(ct);
                document.getElementById('ae-tag').value = bcToHex(tag);
                pqSetOut(out, '加密完成（密文 ' + ct.length + ' 字节 + Tag 16 字节）');
                showNotification('AES-GCM 加密完成');
            })
            .catch(function (e) { pqSetOut(out, '❌ ' + (e.message || e), false); });
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}

function aeDecrypt() {
    var out = 'ae-out';
    try {
        aeCheckMode();
        var keyHex = document.getElementById('ae-key').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var ivHex = document.getElementById('ae-iv').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var tagHex = document.getElementById('ae-tag').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        if (keyHex.length !== aeKeyLen() * 2) throw new Error('密钥长度不匹配');
        if (!ivHex) throw new Error('请输入 IV/Nonce');
        if (!tagHex) throw new Error('请输入认证标签 Tag');
        // 密文按所选格式（十六进制/Base64）解码
        var ctFmt = moRadio('ae-ctfmt');
        var ctEl = document.getElementById('ae-ct').value.trim();
        var ct;
        if (ctFmt === 'base64') {
            var b = ctEl.replace(/\s+/g, '');
            if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) throw new Error('密文 Base64 不合法');
            var bin = atob(b);
            ct = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) ct[i] = bin.charCodeAt(i);
        } else {
            ct = bcHexToBytes(ctEl);
        }
        // 拼回 密文‖Tag 供 Web Crypto 解密
        var tag = bcHexToBytes(tagHex);
        var all = new Uint8Array(ct.length + tag.length);
        all.set(ct, 0); all.set(tag, ct.length);
        var aadHex = document.getElementById('ae-aad').value.trim().replace(/^0[xX]/i, '').replace(/[\s:]+/g, '');
        var aad = aadHex ? bcHexToBytes(aadHex) : undefined;
        var cfgWeb = { name: 'AES-GCM', iv: bcHexToBytes(ivHex), tagLength: 128 };
        if (aad) cfgWeb.additionalData = aad;
        crypto.subtle.importKey('raw', bcHexToBytes(keyHex), 'AES-GCM', false, ['decrypt'])
            .then(function (key) { return crypto.subtle.decrypt(cfgWeb, key, all); })
            .then(function (buf) {
                var pt = new Uint8Array(buf);
                // 明文按输入格式口径回显：text 直接解码，hex/base64 显示编码
                var inFmt = moRadio('ae-infmt');
                if (inFmt === 'text') {
                    document.getElementById('ae-msg').value = new TextDecoder().decode(pt);
                } else if (inFmt === 'base64') {
                    document.getElementById('ae-msg').value = bcBytesToB64(pt);
                } else {
                    document.getElementById('ae-msg').value = bcToHex(pt);
                }
                pqSetOut(out, '✅ 解密成功且 Tag 校验通过（明文 ' + pt.length + ' 字节）');
                showNotification('AES-GCM 解密完成');
            })
            .catch(function () {
                pqSetOut(out, '❌ 解密失败：密文、密钥、IV、AAD 或 Tag 不匹配（鉴别失败）', true);
            });
    } catch (e) { pqSetOut(out, '❌ ' + (e.message || e), false); }
}
