'use strict';

// ---------------- 算法学习文档库 · 数据（第二部分：SM9/RSA/DSA/ECDSA/Ed25519/PKCS#7/数字证书） ----------------

var LEARN_DOCS_B = [
// ===================== SM9 标识密码（6 篇） =====================
{ cat: 'SM9 标识密码', title: 'SM9总则', std: 'GM/T 0044.1-2016 / GB/T 42890',
  body: [
    { h: '什么是标识密码（IBC）', p: '标识密码以用户身份标识（邮箱、手机号、设备号）直接作为公钥，由密钥生成中心（KGC）用主密钥为用户派生私钥——无需证书分发与验证，大幅简化 PKI。SM9 由国密局 2016 年发布（GM/T 0044），2017 年纳入 ISO/IEC 14888-3（签名部分）。' },
    { h: '数学基础', p: 'SM9 定义在 256 位 BN（Barreto-Naehrig）曲线上的双线性对 e(P, Q) ∈ G_T，满足双线性 e(aP, bQ) = e(P, Q)^{ab}。曲线 y² = x³ + b，参数（t、q、n）由 GM/T 0044 附录 A 给出。' },
    { h: '系统角色', p: 'KGC：生成主密钥对（ks 签名主私钥/ke 加密主私钥）并公开主公钥（Ppub-s/Ppub-e）；用户：ID 即公钥，私钥由 KGC 通过安全信道下发。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9数字签名算法', std: 'GM/T 0044.2-2016 / GB/T 38635.2',
  body: [
    { h: '签名流程', p: '1) 计算 H1(ID ‖ hid) 得 e1；2) 用户私钥 ds = [ks·(e1 + ks)⁻¹]P2（G2 上点）；3) 选随机 r：g = e([P1]Ppub-s, g2)，w = g^r；4) h = H2(M ‖ w) mod n；5) S = [r − h]·ds（G1 点）。签名 = h ‖ S（96 字节）。' },
    { h: '验签流程', p: '1) 由 ID 计算用户公钥 QA = [H1(ID‖hid)]P2 + Ppub-s；2) g = e(Ppub-s 的 G1 分量, g2)；3) u = e(QA, [h]S)；4) w′ = u·g^h；5) H2(M‖w′) == h 则验签通过。' },
    { h: '对拍', p: 'GM/T 0044.5 附录 A 给出定 r 端到端向量（ks = 00130E78…，ID Alice，消息 "Chinese IBS standard"）：签名 96 字节、加密密文 117 字节。本工具箱 SM9 页已按此向量精确命中。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9密钥交换协议', std: 'GM/T 0044.3-2016',
  body: [
    { h: '协议目标', p: '两方基于各自 ID 与 KGC 主密钥，经一次半交互协商共享密钥，并双向确认（比 ECDH 少了证书交换）。' },
    { h: '流程概要', p: '1) 发起方 A 生成随机 rA，计算 RA = [rA]P1 与可选杂凑；2) 响应方 B 生成 rB、RB，双方向计算 g1/g2/g3 双线性对值（涉及双方用户公钥与主公钥）；3) KDF 派生会话密钥；4) 交换 S1/S2 杂凑确认对端持有正确私钥。' },
    { h: '实现要点', p: '双方 ID 在杂凑输入中的先后顺序、hid 字节（0x02 签名/0x03 加密）必须严格对齐标准；Fp12 元素序列化按 a2‖a1‖a0。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9密钥封装机制', std: 'GM/T 0044.4-2016 / GB/T 38635.1',
  body: [
    { h: 'KEM 概念', p: '密钥封装机制（Key Encapsulation Mechanism）不直接加密消息，而是"封装"一个会话密钥：发送方用 (ID, Ppub-e) 生成封装密文 + 会话密钥；接收方用私钥 de 解封同一会话密钥，再用会话密钥做对称加密（KEM/DEM 构造）。' },
    { h: '流程', p: '封装：选随机 r，C = [r]P1 相关的点运算 + KDF 派生 K；解封装：de 计算 K。封装密文固定 32 字节（非压缩点 + 杂凑）。' },
    { h: '应用', p: 'SM9-KEM + SM4-GCM 组合可构成 SM9 混合加密（对应 sm-crypto-wasm 的 hybridEncrypt）。KEM/DEM 是后量子算法（ML-KEM）通用的接口范式。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9公钥加密算法', std: 'GM/T 0044.5-2016',
  body: [
    { h: '加密流程', p: '1) 由接收方 ID 计算 QB = [H1(ID‖hid)]P1 + Ppub-e；2) 选随机 r：C1 = [r]P1；g = e(QB, P2)；w = g^r；3) KDF(w ‖ C1 ‖ C2, klen) 得密钥；C2 = M ⊕ K；C3 = SM3(x2 ‖ C1 ‖ C2 ‖ y2)。密文 = C1 ‖ C3 ‖ C2。' },
    { h: '解密流程', p: '私钥 de 计算 w′ = e(C1, de)；K = KDF(w′ ‖ C1 ‖ C2, klen)；M = C2 ⊕ K；校验 C3 后输出。' },
    { h: '与 SM2 加密的对比', p: 'SM2 需要证书传递公钥，SM9 只需 ID——适合大规模终端、无 PKI 基础的场景；代价是双线性对运算开销显著高于椭圆曲线点乘，且 KGC 主密钥泄露影响全系统用户。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9参数与算法示例', std: 'GM/T 0044.5-2016 附录 A',
  body: [
    { h: '曲线参数', p: 'SM9 BN 曲线：q = B6400000 00000000 00000000 00000000 0E8F0F68 7E0D8C1C C6BF8A1B 1D19E5A9（256 位素数）；t = 06668E4A 4FC09E43；n = q + 1 − t；b = 05；Fp2/Fp4/Fp12 经 1-2-4-12 塔式扩域构造。' },
    { h: '附录 A 示例向量', p: '签名：ks = 00130E78 459D7854 5CB54C58 7E02CF48 0CE0B663 40F319F3 48A1D5B1 F2DC5F4；用户 Alice；消息 "Chinese IBS standard"；定 r = 同 ks 值；期望签名以 a6060daa6491c735 开头（h 段）。加密：ke = 0001EDEE 3778F441 F8DEA3D9 FA0ACC4E 07EE36C9 3F9A0861 8AF4AD85 CEDE1C22；Bob；定 r = 00018B98 C44BEF9F…；密文 117 字节以 0433a18f 开头。' },
    { h: '对拍来源', p: '本工具箱 SM9 页的向量取自库 repo tests/vectors/sm9/params.json（标注来源 GmSSL tests/sm9test.c 附录 A 转录），已实现签名/加密双端到端精确命中。' }
  ]},

// ===================== RSA 公钥密码（4 篇） =====================
{ cat: 'RSA 公钥密码', title: 'RSA概述与密钥', std: 'RFC 8017 (PKCS#1 v2.2)',
  body: [
    { h: '数学基础', p: 'RSA 安全性基于大整数分解难题：n = p·q（两个大素数），e·d ≡ 1 (mod λ(n))。公钥 = (n, e)，私钥 = (n, d)（或 CRT 参数 p/q/dP/dQ/qInv）。1977 年由 Rivest/Shamir/Adleman 提出。' },
    { h: '密钥生成', p: '1) 选两个大素数 p、q（各自 ≥1024 位，|p|≈|q|）；2) n = p·q；3) e 取 65537（费马素数，加密快）；4) d = e⁻¹ mod λ(n)，λ(n) = lcm(p−1, q−1)。' },
    { h: '密钥长度', p: 'RSA-2048 为当前最低安全线（NIST 2030 后建议 3072+）；RSA-1024 已禁止用于新系统。RSA 对量子计算（Shor 算法）无抵抗力——长期保密需求应规划 PQC 迁移。' },
    { h: 'CRT 解密加速', p: '解密使用 dP = d mod (p−1)、dQ = d mod (q−1)、qInv = q⁻¹ mod p 做 CRT 合并，速度约为直接 d 的 4 倍；实现须防 Bellcore 故障攻击（CRT 结果必须校验）。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA加密方案', std: 'RFC 8017 §7.2',
  body: [
    { h: 'RSAES-PKCS1-v1_5', p: '填充格式：00 ‖ 02 ‖ 非零随机 PS ‖ 00 ‖ M。1998 年 Bleichenbacher 自适应选择密文攻击（百万次查询恢复明文）针对该方案，虽经 TLS 反制（ROBOT 仍不断复现），新系统应使用 OAEP。' },
    { h: 'RSAES-OAEP', p: '最优非对称加密填充（Bellare/Rogaway）：MGP1 = seed⊕dbMask、maskedDB = DB⊕seedMask 两层 MGF1（基于 Hash）掩码，安全性可归约到 RSA 问题（ROSE 模型）。推荐 Hash=SHA-256、label 为空。' },
    { h: '限制', p: 'RSA 加密明文长度受模数限制（OAEP-SHA256/2048 位：最大 190 字节）；大数据加密采用"RSA 包裹对称密钥 + 对称算法加密数据"的数字信封结构。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA数字签名方案', std: 'RFC 8017 §8.2 / FIPS 186-5',
  body: [
    { h: 'RSASSA-PKCS1-v1_5', p: '签名填充：00 ‖ 01 ‖ FF…FF ‖ 00 ‖ DigestInfo ‖ H(M)。DigestInfo 为 DER 编码的算法标识+摘要。实现简单且兼容性最好，TLS 证书签名仍大量使用；实现须防签名验签分离的 Bleichenbacher 伪造（e=3 且验签宽松时）。' },
    { h: 'RSASSA-PSS', p: '概率签名方案：随机盐 salt 参与 MGF1 掩码与摘要，安全性可证明归约（严格安全证明），FIPS 186-5 推荐。salt 长度通常等于 Hash 输出长度。' },
    { h: '推荐', p: '新系统签名统一 RSASSA-PSS + SHA-256/384；PGP/JWT 常见 RS256（PKCS1-SHA256）；PS256 为 PSS 版本。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA安全性与实现要点', std: 'RFC 8017 / NIST SP 800-56B',
  body: [
    { h: '参数陷阱', p: '共享素数（两个模数含同一素数，GCD 即可分解）——CA 历史上屡次出现；小指数 e=3 且无填充的广播攻击（同一明文发给 3 个接收方）；低私钥指数 d < n^0.25 的 Wiener 攻击；p、q 过近的 Fermat 分解。生成密钥必须用 CSPRNG 且独立来源。' },
    { h: '侧信道', p: '简单功耗分析（SPA）可从 CRT 解密的分支恢复 d——实现需恒定时间化；滑动攻击针对 Montgomery 乘法。密钥导出后应清零内存。' },
    { h: '格式要点', p: 'DER 编码 RSAPrivateKey 九字段（version/n/e/d/p/q/dP/dQ/qInv）；PKCS#8 包装（AlgorithmIdentifier rsaEncryption + NULL）；SPKI 公钥。本工具箱密钥格式转换页已按 node crypto 权威对拍。' }
  ]},

// ===================== DSA 数字签名（3 篇） =====================
{ cat: 'DSA 数字签名', title: 'DSA概述与密钥', std: 'FIPS 186-5',
  body: [
    { h: '算法概况', p: 'DSA（Digital Signature Algorithm）由 NIST 1994 年 FIPS 186 标准化，基于有限域离散对数问题（DLP），是首个获政府背书的数字签名专用算法（ElGamal 签名的变体，签名更短）。' },
    { h: '域参数', p: 'p（模数，1024/2048/3072 位）、q（子群阶，160/256 位，q | p−1）、g = h^{(p−1)/q} mod p（子群生成元）。用户私钥 x ∈ [1, q−1]，公钥 y = g^x mod p。' },
    { h: '现状', p: 'FIPS 186-5（2023）已将 DSA 从标准算法中移除（仅保留存量验证），新系统应使用 ECDSA/EdDSA/RSA-PSS。Chrome 等 Web Crypto 实现不支持 DSA——本工具箱 DSA 页为 BigInt 纯本地实现并按 RFC 6979 对拍。' }
  ]},
{ cat: 'DSA 数字签名', title: 'DSA签名生成与验证', std: 'FIPS 186-5 §4.2',
  body: [
    { h: '签名', p: '1) 计算消息摘要 h = H(M)；2) 选随机 k ∈ [1, q−1]（或 RFC 6979 确定性 k = HMAC_d(h ‖ x…)）；3) r = (g^k mod p) mod q；4) s = k⁻¹(h + x·r) mod q。若 r 或 s 为 0 重选。签名 = (r, s)。' },
    { h: '验证', p: '检查 r、s ∈ [1, q−1]；w = s⁻¹ mod q；u1 = h·w mod q；u2 = r·w mod q；v = (g^{u1}·y^{u2} mod p) mod q；v == r 则通过。' },
    { h: '致命陷阱——k', p: 'k 重用直接恢复私钥（x = (k·s − h)·r⁻¹ mod q）；索尼 PS3 全平台签名私钥泄露即因固定 k。RFC 6979 确定性 k 从私钥+消息派生，彻底消除该风险——本工具箱 DSA 页已按 RFC 6979 A.2.1 向量对拍。' }
  ]},
{ cat: 'DSA 数字签名', title: 'DSA安全性与弃用历程', std: 'FIPS 186-5 / RFC 6979',
  body: [
    { h: '参数强度', p: '1024 位 DSA（L=1024, N=160）安全强度约 80 位——已不足；2048/256（强度 128）为最低新部署线；3072/256（强度 192）用于高安全。' },
    { h: '随机数质量', p: '除 k 重用外，k 的部分泄露（几比特）即可通过多个签名格点攻击（lattice attack，2010 年 Debian 弱随机事件下的 OpenSSL DSA/ECDSA 签名被批量恢复私钥）。' },
    { h: '弃用时间线', p: 'NIST SP 800-131A rev2：DSA 生成签名 2023 年后不再允许（验证保留）；FIPS 186-5 正式移除。迁移路径：ECDSA P-256/P-384 或 EdDSA。' }
  ]},

// ===================== ECDSA 椭圆曲线签名（3 篇） =====================
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA概述与密钥', std: 'FIPS 186-5 / SEC 1',
  body: [
    { h: '算法概况', p: 'ECDSA（Elliptic Curve DSA）将 DSA 的有限域指数运算替换为椭圆曲线点乘（ECDLP 难题），同等安全强度下密钥与签名大幅缩短：256 位 ECDSA ≈ 3072 位 RSA。比特币、TLS 证书、JWT ES256 均使用。' },
    { h: '常用曲线', p: 'NIST P-256（secp256r1，FIPS 186-4/5 与 NSA Suite B）、P-384、P-521；Bitcoin secp256k1；国密 SM2 曲线（公式同构，参数与签名公式不同）。Curve25519 仅用于 X25519/Ed25519（非 ECDSA）。' },
    { h: '密钥', p: '私钥 d 为 [1, n−1] 随机整数；公钥 Q = [d]G（非压缩 04‖x‖y 65 字节 / P-256）。RFC 6979 还定义了从 seed 确定性生成 d 的方法。' }
  ]},
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA签名生成与验证', std: 'FIPS 186-5 §6.4.1',
  body: [
    { h: '签名', p: '1) e = H(M) 左截 n 位；2) 选随机 k（或 RFC 6979 确定性）；3) (x1, y1) = [k]G；r = x1 mod n；4) s = k⁻¹(e + d·r) mod n。签名 (r, s)，输出 P1363 定长 r‖s 或 DER SEQ{r,s}（TLS/证书用 DER）。' },
    { h: '验证', p: '检查 r、s ∈ [1, n−1]；u1 = e·s⁻¹；u2 = r·s⁻¹；R = [u1]G + [u2]Q；r′ = R.x mod n == r 则通过。' },
    { h: '实现要点', p: 'k 的随机性/确定性同 DSA 教训；签名验证必须检查点的在曲线上与范围（否则 Invalid Curve Attack 可恢复密钥）；DER 编码的 r/s 可能比定长短（高位零去除）——解析需容忍。本工具箱 ECDSA 页（Web Crypto P-256/P-384）与 RFC 6979 对拍一致。' }
  ]},
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA安全性与实现要点', std: 'RFC 6979 / Minerva 攻击',
  body: [
    { h: '随机数灾难案例', p: '2010 年索尼 PS3 固定 k 泄露私钥；2010-2013 年 Android Bitcoin 钱包弱随机（SecureRandom）批量失窃；2012-2014 年多个路由器固件共享 R 未更新种子。RFC 6979 是治本方案。' },
    { h: '侧信道（Minerva/TPM-Fail）', p: '2019 年 Minerva 攻击证明：ECDSA 的 Montgomery 乘法时间泄漏（每签名泄漏几比特 nonce LSB）经数百签名即可格点恢复私钥——受影响设备含 Infineon TPM、YubiKey 4 等。对策：RFC 6979 确定性 k、恒定时间实现、盲化。' },
    { h: '工程建议', p: '验证库必须强制点的子群检查与坐标范围；跨平台签名互通统一 DER/P1363 编码口径；CANONICAL 化（比特币 low-s 规范）防 malleability。' }
  ]},

// ===================== Ed25519 签名（3 篇） =====================
{ cat: 'Ed25519 签名', title: 'Ed25519概述与密钥', std: 'RFC 8032',
  body: [
    { h: '算法概况', p: 'Ed25519（EdDSA 实例化）基于 twisted Edwards 曲线 Curve25519：−x² + y² = 1 + d·x²y²（d 为小数），基点阶 n = 2^255 − 19。由 Bernstein 等人 2011 年提出，RFC 8032 标准化。' },
    { h: '设计优势', p: '完全确定性签名（无随机数，杜绝 k 灾难）；快速（坐标无需求逆的统一公式，天然抗部分时序攻击）；抗碰撞 128 位安全；公钥/签名紧凑（32/64 字节）。SSH、Signal、区块链广泛采用。' },
    { h: '密钥形态', p: '私钥即 32 字节随机种子 seed；公钥 A = [s]B，其中 s = SHA-512(seed) 低半段 clamped 后的标量。与 X25519 密钥可转换（不同 clamping）。' }
  ]},
{ cat: 'Ed25519 签名', title: 'Ed25519签名生成与验证', std: 'RFC 8032 §5.1.6',
  body: [
    { h: '签名', p: '1) h = SHA-512(seed)；a = clamp(h[0:32])；A = [a]B；2) r = SHA-512(h[32:64] ‖ PH(M))；R = [r]B；3) k = SHA-512(R ‖ A ‖ PH(M)) mod n；4) S = (r + k·a) mod n。签名 = R ‖ S（64 字节）。' },
    { h: '验证', p: '解码 A、R、S（检查范围）；k = SHA-512(R ‖ A ‖ PH(M)) mod n；验证 [S]B == R + [k]A（shank/BABY 步或双标量乘）。' },
    { h: '变体', p: 'Ed448（RFC 8032 §5.2，448 位曲线，安全强度更高）；context 参数（Ed25519ctx/ph 变体）；预哈希模式。' }
  ]},
{ cat: 'Ed25519 签名', title: 'Ed25519安全性与实现要点', std: 'RFC 8032 / RFC 8410',
  body: [
    { h: '确定性双刃剑', p: '无随机数意味着实现永远不出 k 重用错误；但同一消息永远同一签名（可被外部关联），需要不可关联性时应外挂随机（Web Crypto Ed25519 默认确定性）。' },
    { h: '实现陷阱', p: '1) 公钥/签名解码必须严格范围校验（非规范编码可导致签名延展性）；2) SHA-512(clamp) 的 clamping（清低 3 位、置高位）不可省略；3) 验证用 cofactorless 等式 [S]B = R + [k]A 即可（RFC 讨论）。' },
    { h: '生态', p: 'Web Crypto 在 Chrome 137+/Firefox 129+ 支持 Ed25519（本工具箱 EdDSA 页自动探测可用性）；OpenSSH 默认密钥类型；FIPS 世界暂不认可（FIPS 186-5 已加入 Ed25519 认可清单）。' }
  ]},

// ===================== PKCS#7 数字信封（3 篇） =====================
{ cat: 'PKCS#7 数字信封', title: '数字信封概述与CMS基础', std: 'RFC 5652 / GM/T 0010-2023',
  body: [
    { h: '什么是数字信封', p: '用接收方公钥加密对称会话密钥，用对称算法加密实际数据——两者组合即数字信封。兼具非对称的密钥分发能力与对称的加密性能。' },
    { h: 'CMS 结构', p: 'Cryptographic Message Syntax（RFC 5652，原 PKCS#7 RFC 2315）：顶层 ContentInfo { contentType OID, content [0] }，内容类型含 data/signedData/envelopedData/digestedData/encryptedData/authenticatedData。' },
    { h: '解析基础', p: '所有结构基于 DER；.contentType OID 决定内层结构（pkcs7-signedData 1.2.840.113549.1.7.2 等）。本工具箱 PKCS#7 解析页按五类内容类型展开，ASN.1 解析页可看原始树。' }
  ]},
{ cat: 'PKCS#7 数字信封', title: 'EnvelopedData结构与流程', std: 'RFC 5652 §6 / GM/T 0010-2023',
  body: [
    { h: 'EnvelopedData 结构', p: 'SEQ { version, recipientInfos SET OF RecipientInfo, encryptedContentInfo { contentType, contentEncryptionAlgorithm, encryptedContent [0] } }。' },
    { h: 'RecipIentInfo', p: '每个收件人一条：ktri（key transport）= { version, issuerAndSerialNumber, keyEncryptionAlgorithm, encryptedKey }——用收件人 RSA/SM2 公钥加密对称密钥；kari（key agreement）用于 ECDH 类。' },
    { h: '流程', p: '发送方：生成对称内容加密密钥 CEK → 按 RecipientInfo 用各收件人公钥分别加密 CEK → 用 CEK 加密内容。收件方：用自己的私钥解出 CEK → 解密内容。一人发多人收，密钥只需加密 n 次。' }
  ]},
{ cat: 'PKCS#7 数字信封', title: '国密数字信封GM/T 0010-2023', std: 'GM/T 0010-2023（原 SM2 密码消息语法规范）',
  body: [
    { h: '标准沿革', p: 'GM/T 0010 源自 2012 版《SM2 密码消息语法规范》，2023 年升格并更名为《信息安全技术 SM2 密码消息语法规范》，与 RFC 5652 结构同构，算法标识替换为国密 OID。' },
    { h: '国密要点', p: '1) 加密：SM2 密文（C1C3C2 或 C1C2C3 口径需约定）包裹 SM4 密钥；2) 签名：SM2-signature + SM3 摘要；3) OID：加密内容类型沿用 pkcs7 族，算法 OID 1.2.156.10197.*。' },
    { h: '互通要点', p: '与 OpenSSL 的国密扩展（GmSSL）互通时注意 SM2 密文口径、SM4 密钥 wrapped 长度（GM/T 0009 密钥保护格式）、SM3Digest 标识排布。本工具箱 EnDataUtil 页针对 GM/T 0009 格式做了双口径自适应解析。' }
  ]},

// ===================== 数字证书格式（3 篇） =====================
{ cat: '数字证书格式', title: '数字证书概述与结构', std: 'GB/T 20518-2018 / RFC 5280',
  body: [
    { h: '证书作用', p: '数字证书将公钥与持有者身份绑定，由 CA 私钥签名背书。验证链：叶子证书 → 中间 CA → 根 CA（自签）。信任锚在本地信任库。' },
    { h: 'X.509 v3 结构', p: 'Certificate = SEQ { tbsCertificate { version [0], serialNumber, signature AlgorithmIdentifier, issuer Name, validity { notBefore, notAfter }, subject Name, subjectPublicKeyInfo, extensions [3] }, signatureAlgorithm, signatureValue BIT STRING }。' },
    { h: '国密证书', p: 'GB/T 20518-2018《信息安全技术 公钥基础设施 基础数据结构》定义国密证书：SM2 with SM3 签名算法 OID 1.2.156.10197.1.501，密钥 OID 1.2.156.10197.1.301；国密双证书体系（签名证书 + 加密证书，加密私钥由 KMC 托管分发）。本工具箱证书查看页可直接解析国密证书。' }
  ]},
{ cat: '数字证书格式', title: '证书扩展项', std: 'GB/T 20518-2018 / RFC 5280 §4.2',
  body: [
    { h: '常见扩展', table: [['OID', '扩展', '作用'], ['2.5.29.19', 'basicConstraints', 'CA:TRUE/FALSE 与路径深度'], ['2.5.29.15', 'keyUsage', 'digitalSignature/keyEncipherment 等 9 位'], ['2.5.29.37', 'extKeyUsage', 'serverAuth/clientAuth/codeSigning'], ['2.5.29.17', 'subjectAltName', 'DNS/IP/邮箱等替代名（现代证书主体实际在 SAN）'], ['2.5.29.14', 'subjectKeyIdentifier', '公钥 SHA-1 指纹'], ['2.5.29.35', 'authorityKeyIdentifier', '签发者 SKI 绑定'], ['1.3.6.1.5.5.7.1.1', 'AIA', 'OCSP/CAIssuers 地址'], ['2.5.29.31', 'CRLDistributionPoints', 'CRL 分发点'] ] },
    { h: '关键标记', p: 'extensions 每项可标 critical：不识别的 critical 扩展必须拒绝证书——CA:TRUE 未标 critical 的中间证书是常见配置缺陷。' }
  ]},
{ cat: '数字证书格式', title: 'CRL格式与实现要点', std: 'GB/T 20518-2018 / RFC 5280 §5',
  body: [
    { h: 'CRL 结构', p: 'CertificateList = SEQ { tbsCertList { version, signature, issuer, thisUpdate, nextUpdate?, revokedCertificates [0] SEQ OF { serial, revocationDate, crlEntryExtensions }, crlExtensions [0] }, signatureAlgorithm, signatureValue }。' },
    { h: '要点', p: '撤销原因（cRLReason 扩展：keyCompromise/caCompromise/superseded…）；CRL 由 CA 签名分发；增量 CRL（delta-CRL）只发布变化；OCSP（RFC 6960）在线查询单证书状态，国密 OCSP 响应使用 SM2/SM3。' },
    { h: '解析要点', p: 'tbsCertList 的 revokedCertificates [0] 每项 = { serial INTEGER, revocationDate UTCTime, entryExts [1] 可选 }。本工具箱 CRL 解析页按 RFC 5280 递归解析并展示撤销原因。' }
  ]}
];

// 合并两个数据分片（learning.js 引擎读取 window.LEARN_DOCS）
window.LEARN_DOCS = LEARN_DOCS_A.concat(LEARN_DOCS_B);
