'use strict';

// ---------------- 密码工具箱 · DH 密钥协商页（page-dh） ----------------
// 有限域 Diffie-Hellman：BigInt 模幂纯本地实现。
// 复用 mathops.js 的 moPowMod/moParseBig（页面加载顺序 mathops.js 在 dh.js 前）。

function dhRun() {
    var out = document.getElementById('dh-result');
    try {
        var p = BigInt('0x' + document.getElementById('dh-p').value.trim().replace(/^0x/i, '').replace(/[\s:]+/g, ''));
        var g = BigInt(document.getElementById('dh-g').value.trim());
        var a = BigInt('0x' + document.getElementById('dh-a').value.trim().replace(/^0x/i, ''));
        var b = BigInt('0x' + document.getElementById('dh-b').value.trim().replace(/^0x/i, ''));
        if (p <= 0n) throw new Error('p 必须为正');
        var A = moPowMod(g, a, p);
        var B = moPowMod(g, b, p);
        var K_A = moPowMod(B, a, p); // A 方：B^a mod p
        var K_B = moPowMod(A, b, p); // B 方：A^b mod p
        var same = K_A === K_B;
        out.innerHTML = '<div style="font-family:Consolas,monospace;word-break:break-all;">' +
            'A 方公钥 A = g^a mod p =<br>0x' + A.toString(16) + '<br>' +
            'B 方公钥 B = g^b mod p =<br>0x' + B.toString(16) + '<br>' +
            '共享密钥 K = ' + (same ? '✅ 双方一致' : '❌ 不一致') + '<br>0x' + K_A.toString(16) + '</div>';
        showNotification(same ? 'DH 协商成功' : '协商不一致');
    } catch (e) {
        out.innerHTML = '<div style="color:#d9534f;">错误：' + (e.message || e) + '</div>';
    }
}
