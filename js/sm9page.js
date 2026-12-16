'use strict';

// ---------------- 密码工具箱 · SM9 标识密码页（page-sm9） ----------------
// 依赖 js/vendor/sm9lib.bundle.js（sm-crypto-wasm 0.7.1，Apache-2.0，GM/T 0044 对齐，
// wasm 已 base64 内嵌改造支持 file:// 本地运行）。
// 三个 Tab：签名/验签、加密/解密、密钥对生成。主密钥 = KGC 主密钥（PEM 或 hex 自适应）。

var SM9_READY = null;
function sm9Ensure() {
    if (!SM9_READY) {
        if (!window.sm9lib) throw new Error('SM9 库未加载（js/vendor/sm9lib.bundle.js）');
        SM9_READY = window.sm9lib.ensureLoaded();
    }
    return SM9_READY;
}

// 消息输入自适应：合法偶长 hex → 字节；否则按 UTF-8 文本
function sm9MsgToBytes(str) {
    var s = (str || '').trim();
    if (!s) throw new Error('消息不能为空');
    var hex = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) {
        var out = new Uint8Array(hex.length / 2);
        for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
        return out;
    }
    return new TextEncoder().encode(s);
}

function sm9HexToBytes(hex) {
    var s = (hex || '').replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
}

function sm9BytesToHex(bytes) {
    return Array.prototype.map.call(bytes, function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
}

// 主私钥/主公钥输入自适应：PEM 透传；裸 hex；裸 Base64 → hex
function sm9KeyNormalize(v) {
    var s = (v || '').trim();
    if (!s) throw new Error('请输入主密钥（PEM 或 hex）');
    if (s.indexOf('-----BEGIN') >= 0) return s;
    var hex = s.replace(/^0[xX]/, '').replace(/[\s:]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) return hex;
    var bin = atob(s.replace(/\s+/g, ''));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return sm9BytesToHex(bytes);
}

function sm9SetOut(elId, text, ok) {
    var el = document.getElementById(elId);
    el.textContent = text;
    el.style.color = ok === false ? '#d9534f' : '';
}

// GM/T 0044.5 附录 A 权威向量（GmSSL tests/sm9test.c 同源）
var SM9_KAT = {
    ks: '000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4',
    ke: '0001EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22',
    id: 'Alice',
    idb: 'Bob',
    msg: 'Chinese IBS standard',
    rSign: '000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4',
    rEnc: '00018B98C44BEF9F8537FB7D071B2C928B3BC65BD3D69E1EEE213564905634FE'
};

// ---------- Tab1 签名 / 验签 ----------
async function sm9SignRun() {
    var out = 'sm9-sign-out';
    try {
        await sm9Ensure();
        var ks = sm9KeyNormalize(document.getElementById('sm9-sign-key').value);
        var id = document.getElementById('sm9-sign-id').value.trim();
        if (!id) throw new Error('用户标识不能为空');
        var msg = sm9MsgToBytes(document.getElementById('sm9-sign-msg').value);
        var rHex = document.getElementById('sm9-sign-r').value.trim().replace(/^0[xX]/i, '');
        var sig = await window.sm9lib.sign(ks, id, msg, rHex || undefined);
        document.getElementById('sm9-sign-sig').value = sig;
        sm9SetOut(out, '签名完成（' + sig.length / 2 + ' 字节，h‖S）');
        showNotification('SM9 签名完成');
    } catch (e) { sm9SetOut(out, '❌ ' + (e.message || e), false); }
}

async function sm9VerifyRun() {
    var out = 'sm9-sign-out';
    try {
        await sm9Ensure();
        var ppub = sm9KeyNormalize(document.getElementById('sm9-sign-key').value);
        var id = document.getElementById('sm9-id-warning') ? document.getElementById('sm9-sign-id').value.trim() : document.getElementById('sm9-sign-id').value.trim();
        var msg = sm9MsgToBytes(document.getElementById('sm9-sign-msg').value);
        var sig = document.getElementById('sm9-sign-sig').value.trim().replace(/^0[xX]/i, '');
        if (!sig || !/^[0-9a-fA-F]+$/.test(sig)) throw new Error('签名值需为 hex');
        var ok = await window.sm9lib.verify(ppub, id, msg, sig);
        sm9SetOut(out, ok ? '✅ 验签通过' : '❌ 验签失败（消息或签名被篡改）', ok);
        showNotification(ok ? 'SM9 验签通过' : 'SM9 验签失败');
    } catch (e) { sm9SetOut(out, '❌ ' + (e.message || e), false); }
}

// 一键填入 GM/T 0044.5 附录 A 向量（定 r 可复现标准签名）
function sm9FillDemo() {
    document.getElementById('sm9-sign-key').value = SM9_KAT.ks;
    document.getElementById('sm9-sign-id').value = SM9_KAT.id;
    document.getElementById('sm9-sign-msg').value = SM9_KAT.msg;
    document.getElementById('sm9-sign-r').value = SM9_KAT.rSign;
    sm9SetOut('sm9-sign-out', '已填入 GM/T 0044.5 附录 A 向量（Alice / Chinese IBS standard / 定 r）');
}

// ---------- Tab2 加密 / 解密 ----------
// 一键填入 GM/T 0044.5 附录 A 加密向量（Bob / 定 r 可复现标准密文）
function sm9FillEncDemo() {
    document.getElementById('sm9-enc-key').value = SM9_KAT.ke;
    document.getElementById('sm9-enc-id').value = SM9_KAT.idb;
    document.getElementById('sm9-enc-msg').value = SM9_KAT.msg;
    document.getElementById('sm9-enc-r').value = SM9_KAT.rEnc;
    sm9SetOut('sm9-enc-out', '已填入 GM/T 0044.5 附录 A 加密向量（Bob / 定 r，密文 117 字节）');
}

async function sm9EncRun() {
    var out = 'sm9-enc-out';
    try {
        await sm9Ensure();
        var ke = sm9KeyNormalize(document.getElementById('sm9-enc-key').value);
        var id = document.getElementById('sm9-enc-id').value.trim() || 'Bob';
        var msg = sm9MsgToBytes(document.getElementById('sm9-enc-msg').value);
        var rHex = document.getElementById('sm9-enc-r').value.trim().replace(/^0[xX]/i, '');
        var ppubE = await window.sm9lib.getEncPublicKey(ke);
        var ct = await window.sm9lib.encrypt(ppubE, id, msg, rHex || undefined);
        document.getElementById('sm9-enc-ct').value = ct;
        sm9SetOut(out, '加密完成（' + ct.length / 2 + ' 字节，C1‖C3‖C2）');
        showNotification('SM9 加密完成');
    } catch (e) { sm9SetOut(out, '❌ ' + (e.message || e), false); }
}

async function sm9DecRun() {
    var out = 'sm9-enc-out';
    try {
        await sm9Ensure();
        var ke = sm9KeyNormalize(document.getElementById('sm9-enc-key').value);
        var id = document.getElementById('sm9-enc-id').value.trim();
        var ct = document.getElementById('sm9-enc-ct').value.trim().replace(/^0[xX]/i, '');
        if (!ct || !/^[0-9a-fA-F]+$/.test(ct)) throw new Error('密文需为 hex');
        var pt = await window.sm9lib.decrypt(ke, id, ct);
        sm9SetOut(out, '解密完成');
        document.getElementById('sm9-enc-msg').value = new TextDecoder().decode(sm9HexToBytes(pt));
        showNotification('SM9 解密完成');
    } catch (e) { sm9SetOut(out, '❌ ' + (e.message || e), false); }
}

// ---------- Tab3 密钥对生成 ----------
async function sm9GenPair() {
    var out = 'sm9-gen-out';
    try {
        await sm9Ensure();
        var purpose = moRadio('sm9-gen-purpose');
        var id = document.getElementById('sm9-gen-id').value.trim() || 'Alice';
        var kp = await window.sm9lib.generateKeyPair({ id: id, purpose: purpose });
        document.getElementById('sm9-gen-master-priv').value = kp.masterPrivatePem;
        document.getElementById('sm9-master-pub').value = kp.masterPublicPem;
        document.getElementById('sm9-gen-user-priv').value = kp.userPrivatePem;
        document.getElementById('sm9-gen-user-pub').value = kp.userPublicPem;
        // 方便起见把主私钥同步到上方操作页输入框
        document.getElementById('sm9-sign-key').value = kp.masterPrivatePem;
        if (purpose === 'enc') document.getElementById('sm9-enc-key').value = kp.masterPrivatePem;
        sm9SetOut(out, '密钥对生成完成（purpose=' + purpose + '），主私钥已同步到签名/加密页');
        showNotification('SM9 密钥对生成完成');
    } catch (e) { sm9SetOut(out, '❌ ' + (e.message || e), false); }
}
