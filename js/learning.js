'use strict';

// ---------------- 密码工具箱 · 算法学习文档库（page-learning） ----------------
// 数据驱动渲染：ALGO_DOCS 数组逐条加载，与工具箱页面互相跳转。

var ALGO_DOCS = [
    { id: 'sm4', name: 'SM4 分组密码', std: 'GM/T 0002-2012', category: '分组密码', cat: '对称密码',
      summary: 'SM4 是中国国家密码标准规定的 128 位分组密码算法，分组长度和密钥长度均为 128 位（16 字节）。',
      points: [
        '加密：32 轮非线性轮函数（S 盒替换 + 线性变换 L），每轮使用 32 位轮密钥',
        '解密：与加密结构相同，轮密钥反序使用',
        '工作模式：ECB / CBC / CFB / OFB / CTR（GB/T 32907 推荐 CBC 和 CTR）',
        '密钥扩展：32 个 32 位轮密钥由加密密钥经 S 盒和固定变换 FK/CK 生成',
        '安全性：128 位密钥可抵抗暴力攻击和差分/线性分析'
      ]},
    { id: 'sm3', name: 'SM3 密码杂凑', std: 'GM/T 0004-2012', category: 'SM3 密码杂凑', cat: '哈希',
      summary: 'SM3 是中国国家密码标准规定的 256 位密码杂凑算法，输出 256 位摘要。',
      points: [
        '消息填充：与 SHA-256 相同（1 + 零 + 64 位长度 BE）',
        '压缩函数：64 轮（消息扩展 48 字 + 压缩 64 步），迭代压缩',
        '输出：256 位（8 × 32 位字，大端串联）',
        '安全性：可抵抗碰撞攻击、原像攻击和第二原像攻击',
        '用途：数字签名、消息认证码、随机数生成、密钥派生'
      ]},
    { id: 'sm2', name: 'SM2 椭圆曲线公钥密码', std: 'GB/T 32918-2016', category: 'SM2 椭圆曲线公钥', cat: '非对称',
      summary: 'SM2 是基于椭圆曲线的中国国家公钥密码标准，包含数字签名、密钥交换和公钥加密三部分。',
      points: [
        '曲线：256 位素域曲线 sm2p256v1（GB/T 32918.5）',
        '签名：e = SM3(ZA‖M)，r/s 由随机数 k 和 e/d 计算（GB/T 32918.2）',
        '加密：C1（随机点）‖ C3（SM3 密钥杂凑）‖ C2（密文 XOR KDF），GB/T 32918.4',
        '密钥交换：两方协商（GB/T 32918.3），共享点 = rA·RB + rA·PB 的 x 坐标 KDF',
        '预处理：ZA = SM3(ENTL‖ID‖a‖b‖Gx‖Gy‖px‖py)，ENTL 为 ID 位长 2 字节大端'
      ]},
    { id: 'sm9', name: 'SM9 标识密码', std: 'GM/T 0044-2016', category: 'SM9 标识密码', cat: '非对称',
      summary: 'SM9 是基于双线性对的标识密码标准，用户公钥即身份标识（如邮箱/手机号），无需证书。',
      points: [
        '双线性对：e(P, Q+R) = e(P, Q) · e(P, R)，在超奇异曲线/BN 曲线上实现',
        '签名：主密钥对生成用户签名私钥（ks·(ID+h1)⁻¹P1），用户用该私钥签名',
        '加密：主公钥 + 接收者 ID 加密，只有对应私钥可解',
        '密钥封装：KEM 产生封装密文和会话密钥',
        '适用场景：不需要 PKI/CA 体系的标识认证场景'
      ]},
    { id: 'aes', name: 'AES 高级加密标准', std: 'FIPS 197', category: '分组密码', cat: '对称密码',
      summary: 'AES 是美国 NIST 规定的分组密码标准，分组 128 位，密钥 128/192/256 位。',
      points: [
        '轮数：128 位密钥 10 轮 / 192 位 12 轮 / 256 位 14 轮',
        '每轮变换：SubBytes（S 盒）→ ShiftRows → MixColumns（末轮无）→ AddRoundKey',
        '工作模式：ECB/CBC/CTR/GCM/CCM/EAX 等（NIST SP 800-38 系列）',
        'GCM：加密 + 鉴别一体（AEAD），Tag 128 位，IV 12 字节推荐',
        '密钥扩展：Round Constant Rcon 逐轮生成子密钥'
      ]},
    { id: 'sha', name: 'SHA 安全杂凑算法', std: 'FIPS 180-4', category: 'SHA 系列', cat: '哈希',
      summary: 'SHA 家族包括 SHA-1（160 位）、SHA-2（224/256/384/512 位）和 SHA-3（Keccak）。',
      points: [
        'SHA-256：64 轮，消息填充 1+零+64 位 BE 长度，输出 256 位',
        'SHA-512：80 轮，64 位字运算，输出 512 位',
        'SHA-3：Keccak 海绵结构（与 MD 结构完全不同）',
        'SHA-1 已被证明不安全（碰撞攻击），禁止用于安全场景',
        '长度扩展攻击：Merkle–Damgård 结构固有弱点，防御用 HMAC 或 SHA-3'
      ]},
    { id: 'hmac', name: 'HMAC 消息认证码', std: 'RFC 2104 / FIPS 198-1', category: 'MAC 消息鉴别码', cat: 'MAC',
      summary: 'HMAC = H((K⊕opad) ‖ H((K⊕ipad) ‖ M))——基于哈希的消息认证码。',
      points: [
        'ipad = 0x36 重复（块大小），opad = 0x5C 重复',
        '密钥长度超过块大小时先哈希；不足时补零',
        '安全性与底层哈希相同（HMAC-MD5 仍可用于非安全场景）',
        'CMAC：基于分组密码（AES/SM4）的 MAC（NIST SP 800-38B）',
        'TLS/SSH/IPSec 等协议广泛使用 HMAC 做消息完整性验证'
      ]},
    { id: 'rsa', name: 'RSA 公钥密码', std: 'RFC 8017 (PKCS#1 v2.2)', category: 'RSA 公钥密码', cat: '非对称',
      summary: 'RSA 基于大整数分解难题：n = pq，加密 c = m^e mod n，解密 m = c^d mod n。',
      points: [
        '密钥生成：大素数 p/q → n = pq → φ(n) = (p−1)(q−1) → d = e⁻¹ mod φ(n)',
        '加密：c = m^e mod n（OAEP 填充防选择密文攻击）',
        '签名：s = m^d mod n（PKCS#1 v1.5 或 PSS 填充）',
        '密钥长度：≥2048 位（NIST 要求），3072 位推荐',
        'PKCS#1：定义 RSA 公钥/私钥的 ASN.1 结构和加密/签名方案'
      ]},
    { id: 'ecdsa', name: 'ECDSA 椭圆曲线数字签名', std: 'FIPS 186-5 / RFC 6979', category: 'ECDSA 椭圆曲线签名', cat: '非对称',
      summary: 'ECDSA 基于椭圆曲线离散对数难题（ECDLP），比同安全级别 RSA 密钥更短。',
      points: [
        '签名：r = (k·G).x mod n，s = k⁻¹(e + r·d) mod n',
        '验签：验证 (s⁻¹·e)·G + (s⁻¹·r)·Q 的 x 坐标 mod n == r',
        '确定性 ECDSA（RFC 6979）：k 由 HMAC(私钥, 消息) 生成，防随机数弱化',
        '曲线：P-256/secp256k1/P-384/P-521',
        'k 重用或弱随机 k 会泄露私钥'
      ]},
    { id: 'ecdh', name: 'ECDH 密钥协商', std: 'RFC 7748 / SEC 1', category: '密钥协商', cat: '非对称',
      summary: 'ECDH 基于椭圆曲线 Diffie-Hellman 问题：双方各自选私钥，交换公钥，得到相同共享点。',
      points: [
        'A 方：dA·G = QA，B 方：dB·G = QB',
        '共享点 = dA·QB = dB·QA = dA·dB·G（乘法交换律）',
        'X25519（RFC 7748）：Curve25519 上的 X-only ECDH，恒定时间实现',
        '前向保密：临时密钥对每次会话重新生成，长期密钥泄露不影响历史会话',
        'ECDHE：E 表示 Ephemeral（临时），TLS 1.3 强制使用'
      ]},
    { id: 'eddsa', name: 'EdDSA（Ed25519 / Ed448）', std: 'RFC 8032', category: 'Ed25519 签名', cat: '非对称',
      summary: 'EdDSA 是基于 Edwards 曲线的高性能确定性签名算法，无哈希参数可选项。',
      points: [
        'Ed25519：Curve25519 twisted Edwards 曲线，签名 64 字节，公钥 32 字节',
        '确定性签名：r = SHA-512(prefix‖M)，同一消息同一密钥签名结果相同',
        '性能：比 ECDSA 快（无模逆，无需随机数）',
        '安全性：128 位安全级别，无侧信道泄露风险（恒定时间实现简单）'
      ]},
    { id: 'dsa', name: 'DSA 数字签名算法', std: 'FIPS 186-5', category: 'DSA 数字签名', cat: '非对称',
      summary: 'DSA 基于离散对数难题（DLP），在素数阶子群上操作。',
      points: [
        '参数：p（大素数）、q（p−1 的素因子，160~256 位）、g = h^((p−1)/q) mod p',
        '签名：r = (g^k mod p) mod q，s = k⁻¹(H(m) + r·x) mod q',
        'DSA 的 k 弱随机数会泄露私钥（Sony PS3 被破解即此原因）',
        '新版 FIPS 186-5 已移除 DSA，推荐 ECDSA/EdDSA 替代'
      ]},
    { id: 'pkcs7', name: 'PKCS#7 / CMS 密码消息语法', std: 'RFC 5652', category: 'PKCS#7 数字信封', cat: '协议',
      summary: 'PKCS#7/CMS 定义了密码消息的封装格式：SignedData（签名）、EnvelopedData（加密）、CompressedData（压缩）。',
      points: [
        'SignedData：签名者证书链 + 摘要算法 + 签名值 + 签名属性',
        'EnvelopedData：接收者证书 + 内容加密算法 + 会话密钥加密（数字信封）',
        '签名+信封：先签名后加密（sign-then-encrypt），内层内容类型为 signedData',
        '容器体系：国际 PKCS#7/CMS（RFC 5652）与国密 GM/T 0010（SM2/SM3/SM4）',
        'Detach 模式：原文分离传输，签名只包含摘要'
      ]},
    { id: 'padding', name: '数据填充', std: 'RFC 5652 / ISO', category: '数据填充', cat: '协议',
      summary: '分组密码需要将数据填充到块大小的整数倍，去填充时需要校验填充合法性。',
      points: [
        'PKCS#7：补 N 个值为 N 的字节（AES/SM4 标准口径，恰好对齐补一整块）',
        'ANSI X9.23：中间补零，最后一字节 = 填充长度',
        'ISO 10126：中间补随机字节（已撤回，仅兼容用）',
        'ISO 7816-4：先 0x80 再补零（智能卡报文口径）',
        '去填充时必须校验填充合法性（防 padding oracle 攻击）'
      ]},
    { id: 'blockmode', name: '分组密码工作模式', std: 'NIST SP 800-38A', category: '分组密码', cat: '对称密码',
      summary: '工作模式定义了如何安全地使用分组密码加密超过一个块的数据。',
      points: [
        'ECB：独立加密每块，相同明文→相同密文（不推荐，安全模式除外）',
        'CBC：每块与前一块密文 XOR 后加密，需要随机 IV',
        'CTR：计数器模式加密计数器生成密钥流，可并行，无需填充',
        'GCM：CTR 加密 + GHASH 鉴别（AEAD），Tag 128 位',
        'CFB/OFB：将分组密码转为流密码（自同步/同步流）'
      ]},
    { id: 'kdf', name: '密钥派生函数 KDF', std: 'NIST SP 800-108 / RFC 5869', category: '密钥派生', cat: '密钥派生',
      summary: 'KDF 从主密钥/口令/共享秘密派生出多个子密钥。',
      points: [
        'PBKDF2（RFC 2898）：口令 + 盐 + 迭代 → 位串（防暴力破解）',
        'HKDF（RFC 5869）：Extract-Then-Expand 两阶段，TLS 1.3 主流',
        'SM3-KDF（GB/T 32918.2）：Z‖ct 计数器迭代，ct 自 1 起大端 4 字节',
        'TLS 1.2 PRF（RFC 5246）：HMAC(secret, A(i)+seed) 迭代拼接'
      ]},
];

// 页面渲染：下拉选择 + 内容展示
// 分类卡片网格（参照灵析文档库版式：分类卡片 + N 篇角标 + 条目列表）
function learningInit() {
    var grid = document.getElementById('learning-grid');
    if (!grid) return;
    var order = [];
    var byCat = {};
    ALGO_DOCS.forEach(function (doc, i) {
        var cat = doc.category || doc.cat || '其他';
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
            item.lastChild.textContent = entry.doc.name;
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
    var sel = document.getElementById('learning-select');
    var idx = (idxArg !== undefined) ? idxArg : parseInt(sel ? sel.value : 'NaN', 10);
    var el = document.getElementById('learning-content');
    if (isNaN(idx) || idx < 0 || idx >= ALGO_DOCS.length) { el.textContent = '选择算法后显示学习文档'; return; }
    var doc = ALGO_DOCS[idx];
    el.innerHTML = '';
    var title = document.createElement('div');
    title.style.cssText = 'font-size:18px;font-weight:bold;color:#2b2856;margin-bottom:8px;';
    title.textContent = doc.name;
    var stdEl = document.createElement('div');
    stdEl.style.cssText = 'color:#667eea;font-weight:bold;margin-bottom:8px;';
    stdEl.textContent = '标准：' + doc.std + '　分类：' + doc.cat;
    var sum = document.createElement('div');
    sum.style.cssText = 'margin-bottom:12px;color:#495057;';
    sum.textContent = doc.summary;
    el.appendChild(title); el.appendChild(stdEl); el.appendChild(sum);
    var listTitle = document.createElement('div');
    listTitle.style.cssText = 'font-weight:bold;margin-bottom:6px;color:#333;';
    listTitle.textContent = '要点：';
    el.appendChild(listTitle);
    var ul = document.createElement('ul');
    ul.style.cssText = 'margin:0;padding-left:20px;';
    doc.points.forEach(function (pt) {
        var li = document.createElement('li');
        li.style.cssText = 'margin-bottom:4px;color:#495057;';
        li.textContent = pt;
        ul.appendChild(li);
    });
    el.appendChild(ul);
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', learningInit);
    } else {
        learningInit();
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports.ALGO_DOCS = ALGO_DOCS;
}
