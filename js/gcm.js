'use strict';

// ---------------- 密码工具箱 · AES-GCM 可鉴别加密页（page-gcm） ----------------
// Web Crypto 原生 AES-GCM：密文与鉴别标签 Tag 连在一起输出（Web Crypto 默认
// Tag 附加在密文尾部）；AAD 附加鉴别数据参与完整性校验但不进入输出。
// 解密时 Tag 或 AAD 任一被篡改 → decrypt reject（ distinguishable 失败提示）。

function gcmHexToBytes(hex) {
    var s = String(hex == null ? '' : hex).trim().replace(/[\s:]+/g, '').replace(/^0x/i, '');
    if (s.length % 2 === 1) s = '0' + s;
    if (s !== '' && !/^[0-9a-fA-F]+$/.test(s)) throw new Error('不是合法的十六进制');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function gcmBytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
}

// 生成随机 256 位密钥（Hex）
function gcmGenKey() {
    var k = crypto.getRandomValues(new Uint8Array(32));
    document.getElementById('gcm-key').value = gcmBytesToHex(k);
    showNotification('已生成 256 位随机密钥');
}

// 生成随机 12 字节 IV（GCM 推荐长度）
function gcmGenIv() {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    document.getElementById('gcm-iv').value = gcmBytesToHex(iv);
    showNotification('已生成 12 字节随机 IV');
}

function gcmCollect(needKey) {
    var keyHex = document.getElementById('gcm-key').value;
    if (!keyHex) throw new Error('请输入或生成密钥');
    var keyBytes = gcmHexToBytes(keyHex);
    if (keyBytes.length !== 32 && keyBytes.length !== 16 && keyBytes.length !== 24) {
        throw new Error('密钥长度须为 16/24/32 字节（当前 ' + keyBytes.length + '）');
    }
    var ivBytes = gcmHexToBytes(document.getElementById('gcm-iv').value);
    if (ivBytes.length === 0) throw new Error('IV 不能为空（推荐 12 字节随机）');
    var aad = gcmHexToBytes(document.getElementById('gcm-aad').value);
    var ivCopy = ivBytes.slice();
    return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
        .then(function (key) {
            // additionalData 缺省时不能显式传 undefined（Chrome 对 GCM params 的
            // undefined 属性会 reject），须按条件组装
            var params = { name: 'AES-GCM', iv: ivCopy, tagLength: 128 };
            if (aad.length) params.additionalData = aad;
            return { key: key, params: params };
        });
}

// 加密：明文（UTF-8）→ 密文+Tag（Hex）
function gcmEncrypt() {
    gcmCollect().then(function (ctx) {
        var pt = new TextEncoder().encode(document.getElementById('gcm-pt').value);
        if (pt.length === 0) throw new Error('明文不能为空');
        return crypto.subtle.encrypt(ctx.params, ctx.key, pt);
    }).then(function (ct) {
        document.getElementById('gcm-result').textContent = gcmBytesToHex(new Uint8Array(ct));
        showNotification('加密完成（Tag 128 位已附加密文尾部）');
    }).catch(function (e) {
        document.getElementById('gcm-result').textContent = '❌ ' + (e.message || e);
    });
}

// 解密：密文+Tag（Hex）→ 明文
function gcmDecrypt() {
    gcmCollect().then(function (ctx) {
        var ct = gcmHexToBytes(document.getElementById('gcm-ct').value);
        if (ct.length === 0) throw new Error('密文不能为空');
        return crypto.subtle.decrypt(ctx.params, ctx.key, ct);
    }).then(function (pt) {
        document.getElementById('gcm-result').textContent =
            new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(pt));
        showNotification('解密完成（完整性校验通过）');
    }).catch(function (e) {
        // GCM 校验失败会 reject OperationError——给出鉴别失败语境而非裸错误名
        var msg = e && e.name === 'OperationError'
            ? '❌ 鉴别失败：密文/Tag/IV/AAD 与加密时不匹配（内容被篡改或参数不一致）'
            : '❌ ' + (e.message || e);
        document.getElementById('gcm-result').textContent = msg;
    });
}
