'use strict';

// ---------------- 算法学习文档库 · 数据 C（深度版） ----------------
// SM9 标识密码 6 篇 / RSA 公钥密码 4 篇 / DSA 3 篇 / ECDSA 3 篇 / Ed25519 3 篇
// / PKCS#7 数字信封 3 篇 / 数字证书格式 3 篇 —— 共 25 篇。
// 内容基于公开标准（GM/T 0044、RFC 8017、FIPS 186-5、RFC 8032、RFC 5280 等）自撰撰写。

var LEARN_DOCS_C = [

// ===================== SM9 标识密码（6 篇 · 深度版） =====================
{ cat: 'SM9 标识密码', title: 'SM9总则', std: 'GM/T 0044.1-2016 / GB/T 38635',
  body: [
    { h1: '什么是标识密码（IBC）' },
    { p: '传统公钥体系（PKI）中，公钥是一串无意义的数学量（如椭圆曲线上的一个点坐标），必须由证书（CA 签名的绑定文件）将公钥与持有者身份关联起来，接收方才能确认"这个公钥确实属于这个人"——证书签发、存储、验证、吊销构成了庞大的 PKI 基础设施。' },
    { p: '标识密码（Identity-Based Cryptography，IBC）从根本上简化了这一流程：**用户的身份标识（邮箱、手机号、设备编号）直接就是公钥**。密钥生成中心（KGC）持有系统主密钥，为每个用户标识派生对应的私钥并通过安全信道下发。发送方只需知道对方 ID 与系统主公钥即可加密或验签，无需查询证书。' },
    { h2: '适用场景' },
    { p: 'IBC 的优势场景：①大规模终端（物联网设备无法管理证书）；②短周期通信（一次会话即用即弃）；③身份天然有意义的系统（邮件加密——邮箱即公钥）。代价：KGC 拥有全系统用户私钥（密钥托管），主密钥泄露影响全系统——这是与 PKI 的根本性安全模型差异，需要 KGC 的严格管理与审计。' },
    { h1: '数学基础：双线性对' },
    { p: 'SM9 的核心是双线性对（Bilinear Pairing）映射 e: G1 × G2 → GT，满足三条性质：**双线性** e([a]P, [b]Q) = e(P, Q)^{ab}；**非退化** e(P, Q) ≠ 1；**可计算性**存在高效算法。\nSM9 使用 BN（Barreto-Naehrig）曲线：基域素数 q = B6400000…1D19E5A9（256 位），曲线方程 y² = x³ + b（b = 05），群阶 n = q + 1 − t。G1 为 E(Fq) 的 n 阶子群（曲线点），G2 为 E(Fq²) 扭曲曲线的 n 阶子群，GT 为乘法群 Fq12*。12 次扩域经 1-2-4-12 塔式构造实现。' },
    { h2: '系统角色与密钥层级' },
    { code: 'KGC 主密钥对（系统级）：\n  签名：ks（32B 随机）/ Ppub-s = [ks]P2（G2 点，128B）\n  加密：ke（32B 随机）/ Ppub-e = [ke]P1（G1 点，64B）\n用户私钥（KGC 派生，安全信道下发）：\n  签名私钥 ds = [ks·(H1(ID‖hid)+ks)^(-1)]P1（64B G1 点）\n  加密私钥 de（128B G2 点）' },
    { h1: '算法族' },
    { p: 'GM/T 0044 共五部分：第 1 部分总则、第 2 部分数字签名、第 3 部分密钥交换、第 4 部分密钥封装、第 5 部分公钥加密。2017 年数字签名部分纳入 ISO/IEC 14888-3 国际标准。配套标准 GM/T 0045（参数定义）、GB/T 38635（签名/封装国标版）。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9数字签名算法', std: 'GM/T 0044.2-2016 / GB/T 38635.2',
  body: [
    { h1: '辅助函数' },
    { p: 'H1(ID ‖ hid)：标识杂凑——SM3 摘要经模 n 与补充运算派生整数，hid 字节区分用途（签名 0x01）。H2(M ‖ w)：数据杂凑——对消息与 GT 元素的序列化做 SM3。\n两者的区别：H1 用于从 ID 派生整数（密钥派生/公钥计算），H2 用于从消息+GT 元素派生签名挑战 h。' },
    { h1: '签名流程' },
    { code: '输入：消息 M、签名主私钥 ks、用户 ID\n1. g = e([P1]Ppub-s, g2)      （固定值，可缓存）\n2. 选随机数 r ∈ [1, n-1]\n3. w = g^r                    （GT 元素）\n4. h = H2(M ‖ w) mod n       （挑战值）\n5. S = [r - h] · ds          （G1 点，64 字节）\n输出签名 (h ‖ S) 共 96 字节' },
    { h1: '验签流程' },
    { code: '输入：签名 (h, S)、ID、消息 M、主公钥 Ppub-s\n1. QA = [H1(ID‖hid)]P2 + Ppub-s   （用户公钥，128B）\n2. g = e([P1 分量]Ppub-s, g2)\n3. u = e(QA, [h]S)\n4. w′ = u · g^h\n5. H2(M ‖ w′) == h 则验签通过' },
    { h1: '标准示例（GM/T 0044.5 附录 A）' },
    { p: '签名主私钥 ks = 00130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4；用户 ID = Alice；消息 = "Chinese IBS standard"；签名随机数 r = 000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4（与 ks 同值的确定性选择）。\n期望签名以 a6060daa6491c735225778c2 开头（96 字节）。本工具箱 SM9 页已按此向量精确命中。' },
    { h1: '安全分析' },
    { p: 'SM9 签名的安全性基于 GBDH（Generalized Bilinear Diffie-Hellman）问题难解性假设——在随机预言模型下可归约为 BDH 难题。签名 96 字节 = h(32) + S(64)。\n注意：k/随机数 r 泄露不影响私钥（与 ECDSA 不同），但重用 r 会导致签名可预测——工程上建议确定性派生或 CSPRNG。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9密钥交换协议', std: 'GM/T 0044.3-2016',
  body: [
    { h1: '协议目标' },
    { p: '双方基于各自 ID 与 KGC 主密钥，一次半往返协商共享密钥并双向确认——比 ECDH 少了证书交换，比静态 DH 多了身份认证。' },
    { h1: '中间量 w 的计算' },
    { code: 'w = ⌈⌈log2(n)⌉/2⌉ - 1（256 位曲线 = 127）\nx̄ = 2^w + (x & (2^w - 1))   （将 x 坐标高位置 1）\n此步骤防止小值攻击：确保协商点坐标不低于 2^w' },
    { h1: '交互流程' },
    { code: 'A 方：rA 随机 → RA = [rA]P1（65B）发给 B\nB 方：rB 随机 → RB = [rB]P1 发给 A\n双方各自计算：\n  g1 = e(RA, deB 相关点)\n  g2 = e(RB, deA 相关点)\n  g3 = e(RA, RB)\n  K = KDF(g1 ‖ g2 ‖ g3 ‖ IDA ‖ IDB, klen)\n  S1 = SM3(g1 ‖ g3 ‖ g2 ‖ ZA ‖ ZB ‖ IDA ‖ IDB)  （A→B 确认）\n  S2 = SM3(g2 ‖ g3 ‖ g1 ‖ ZB ‖ ZA ‖ IDB ‖ IDA)  （B→A 确认）' },
    { h1: '实现要点' },
    { p: '① Fp12 元素序列化顺序必须为 a2‖a1‖a0（GmSSL 口径）；② 双方 ID 在杂凑输入中的拼接顺序（A 前 B 后）不可交换；③ hid 字节（签名 0x01/加密 0x03）参与 H1 派生。本工具箱 SM9 密钥交换页后续批次接入后按 GmSSL 向量对拍。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9密钥封装机制', std: 'GM/T 0044.4-2016 / GB/T 38635.1',
  body: [
    { h1: 'KEM/DEM 范式' },
    { p: '密钥封装机制（KEM）不直接加密业务消息，而是"封装"一个对称会话密钥：发送方用 (ID, Ppub-e) 生成封装密文与共享密钥；接收方用私钥解封同一密钥；双方再用该密钥做对称加密（DEM——Data Encapsulation Mechanism，如 SM4-GCM）。KEM/DEM 接口范式是后量子算法（ML-KEM）通用的接口设计。' },
    { h1: '封装流程' },
    { code: '发送方：\n1. QB = [H1(IDB‖hid)]P1 + Ppub-e\n2. 选随机 r，C = [r]P1（G1 点，封装密文）\n3. g = e(QB, P2)\n4. K = KDF(g^r ‖ IDB ‖ C ‖ ..., klen)\n输出 (C, K)\n\n接收方：\n1. w′ = e(C, deB)   （deB 为接收方加密私钥）\n2. K = KDF(w′, klen)  得同一 K' },
    { h1: 'KEM + DEM 组合应用' },
    { p: 'sm-crypto-wasm 的 hybridEncrypt 即 KEM(SM9) + DEM(SM4-GCM)：KEM 封装 SM4 密钥，SM4-GCM 加密业务数据——兼顾 SM9 的标识便捷与对称算法的高性能。封装密文固定 32 字节（G1 点），会话密钥 32 字节。' }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9公钥加密算法', std: 'GM/T 0044.5-2016',
  body: [
    { h1: '加密流程' },
    { code: '输入：明文 M（klen 位）、接收方 ID、加密主公钥 Ppub-e\n1. QB = [H1(IDB‖hid)]P1 + Ppub-e\n2. 选随机 r ∈ [1, n-1]\n3. C1 = [r]P1（65B，椭圆曲线点）\n4. w = e(QB, P2)^r   （GT 元素）\n5. K = KDF(w ‖ C1 ‖ C2, klen)\n6. C2 = M ⊕ K\n7. C3 = SM3(x2 ‖ C2 ‖ y2)\n输出 C1 ‖ C3 ‖ C2（密文总长 = 明文 + 97 字节）' },
    { h1: '解密流程' },
    { code: '输入：密文 C1 ‖ C3 ‖ C2、加密私钥 de\n1. w′ = e(C1, deB)   （双线性对运算）\n2. K = KDF(w′ ‖ C1 ‖ C2, klen)\n3. M′ = C2 ⊕ K\n4. 校验 SM3(x2 ‖ M′ ‖ y2) == C3\n5. 通过则输出 M′' },
    { h1: '标准示例' },
    { p: '附录 A 定 r 加密向量：ke = 0001EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22、接收方 ID = Bob、消息同签名示例：密文 117 字节以 0433a18f2b8204d7 开头。本工具箱 SM9 页已逐字节命中。' },
    { h1: '与 SM2 加密的对比' },
    { table: [['维度', 'SM2 加密', 'SM9 加密'], ['公钥来源', '证书传递', 'ID 即公钥'], ['核心运算', '椭圆曲线点乘', '双线性对'], ['密文开销', '明文 + 97 字节', '明文 + 97 字节'], ['性能', '快（EC 点乘）', '慢（pairing ≈ 10× 点乘）'], ['适用', '有 PKI 基础', '无 PKI / 大规模终端']] }
  ]},
{ cat: 'SM9 标识密码', title: 'SM9参数与算法示例', std: 'GM/T 0044.5-2016 附录 A',
  body: [
    { h1: 'BN 曲线参数' },
    { code: 'q（基域素数）= B6400000 00000000 00000000\n     00000000 0E8F0F68 7E0D8C1C C6BF8A1B 1D19E5A9\nt（trace）    = 06668E4A 4FC09E43\nn（群阶=q+1−t）= B6400000 00000000 00000000\n     00000000 613EE577 BD81CD35 2E02B30F 9C4DE9A7\nb（曲线系数） = 05\nFp12 经 1-2-4-12 塔式扩域构造（Fq²/Fq⁴/Fq¹²）' },
    { h1: '附录 A 向量全景' },
    { table: [['项目', '值（hex 头部）'], ['签名 ks', '000130E78459D78545CB54C587E02CF4…'], ['加密 ke', '0001EDEE3778F441F8DEA3D9FA0ACC4E…'], ['签名定 r', '同 ks 值'], ['加密定 r', '00018B98C44BEF9F8537FB7D071B2C9…'], ['期望签名头', 'a6060daa6491c735225778c2…'], ['期望密文头', '0433a18f2b8204d73b4a01266d…']] },
    { h1: '向量来源纪律' },
    { p: '本工具箱全部 SM9 向量来自 sm-crypto-wasm repo 的 params.json（标注来源 GmSSL tests/sm9test.c 附录 A 转录，38 项逐字节核对）；严禁手抄 256 位常量——本工具箱曾因手抄丢字符导致 31 字节 ks 报错。SM4-GCM 与 ZUC 等后续算法同理，一律从权威向量文件程序化提取。' }
  ]},

// ===================== RSA 公钥密码（4 篇 · 深度版） =====================
{ cat: 'RSA 公钥密码', title: 'RSA概述与密钥', std: 'RFC 8017 (PKCS#1 v2.2)',
  body: [
    { h1: '数学基础' },
    { p: 'RSA 安全性基于大整数分解难题：n = p·q（两个大素数的乘积），已知 n 求 p/q 在经典计算模型下不可行（目前最优算法 GNFS 为亚指数复杂度，2048 位模数需 10^20 年量级）。e·d ≡ 1 (mod λ(n))，λ(n) = lcm(p−1, q−1)。公钥 (n, e)，私钥 (n, d) 或 CRT 参数 (p, q, dP, dQ, qInv)。1977 年由 Rivest/Shamir/Adleman 提出。' },
    { h1: '密钥生成' },
    { code: '1. 选大素数 p、q（各自 ≥1024 位，|p| ≈ |q|）\n2. n = p · q\n3. e = 65537（费马素数 F4 = 2^16 + 1，二进制仅两处 1，加密快）\n4. λ(n) = lcm(p-1, q-1)\n5. d = e^(-1) mod λ(n)\n6. dP = d mod (p-1)，dQ = d mod (q-1)，qInv = q^(-1) mod p\n输出公钥 (n, e)、私钥 (n, e, d, p, q, dP, dQ, qInv)' },
    { h1: '密钥长度' },
    { table: [['RSA 位数', '安全强度', '状态'], ['1024', '≈80 位', '禁止新用'], ['2048', '≈112 位', '当前最低线'], ['3072', '≈128 位', '长期推荐'], ['4096', '≈152 位', '高安全']] },
    { h1: '量子威胁' },
    { p: 'Shor 算法在容错量子计算机上多项式时间分解 n——RSA/ECDSA 均无抵抗力。NIST 2022 年启动 PQC 迁移（ML-KEM/ML-DSA 本工具箱已支持），长期保密数据应规划"先存后解"（Harvest Now, Decrypt Later）风险应对。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA加密方案', std: 'RFC 8017 §7.2',
  body: [
    { h1: 'RSAES-PKCS1-v1_5' },
    { code: 'EM = 00 ‖ 02 ‖ PS(非零随机) ‖ 00 ‖ M\n明文最大长度 = k − 11（k 为模数字节数）\n解密：剥离后校验 00 02 开头与分隔 00' },
    { h1: 'Bleichenbacher 攻击（1998）' },
    { p: '自适应选择密文攻击（CCA）：解密端区分"填充合法/非法"两种错误响应，攻击者发送约 2^20 个修改密文即可逐字节恢复明文。该攻击针对 PKCS#1 v1.5 的 TLS 实现反复出现（ROBOT 漏洞族，2017 年仍发现多家厂商受影响）。\n对策：解密失败返回统一错误 + 恒定时间随机 dummy 处理。新系统应使用 OAEP。' },
    { h1: 'RSAES-OAEP' },
    { code: 'EM = maskedDB ‖ dbMask\nDB = lHash ‖ PS ‖ 0x01 ‖ M\nseed ⊕ MGF1(dbMask) → maskedDB\nDB ⊕ MGF1(seed) → DB\nMGF1 = Hash(m) 截取\nOAEP-SHA256 / 2048 位模数最大明文 190 字节' },
    { p: 'OAEP（Optimal Asymmetric Encryption Padding）安全性可证明归约到 RSA 问题（ROSE 模型）。推荐 Hash=SHA-256、label 为空。MGF1 基于 Hash 的掩码生成函数，种子与 DB 通过两层异或掩码交织。' },
    { h1: '工程限制' },
    { p: '明文长度受模数限制（OAEP-SHA256/2048 位：最大 190 字节）；大数据加密采用"数字信封"——RSA 包裹对称密钥（SM4/AES），内容用对称算法加密。本工具箱 PKCS#7/CMS 页即该结构。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA数字签名方案', std: 'RFC 8017 §8.2 / FIPS 186-5',
  body: [
    { h1: 'RSASSA-PKCS1-v1_5' },
    { code: 'EM = 00 ‖ 01 ‖ FF…FF(≥8) ‖ 00 ‖ DigestInfo ‖ H(M)\nDigestInfo = DER SEQ{ OID(算法), OCTET(摘要) }\n签名 s = EM^d mod n' },
    { h1: 'DigestInfo OID 前缀' },
    { table: [['算法', 'DER 前缀（hex）'], ['MD5', '3020300c06082a864886f70d020505000410'], ['SHA-1', '3021300906052b0e03021a05000414'], ['SHA-256', '3031300d060960864801650304020105000420']] },
    { h1: 'Bleichenbacher 伪造（2006）' },
    { p: '验签实现若只解析 DigestInfo 尾部且容忍尾随垃圾（e=3 时），攻击者可构造假签名立方体化通过验证——验签实现必须严格校验 EM 全部字节（尾部 00 后只能是 DigestInfo，不能有多余数据）。' },
    { h1: 'RSASSA-PSS（推荐）' },
    { code: 'M′ = 00…00 ‖ mHash ‖ salt\nH = Hash(M′)\nDB = maskedDB ⊕ dbMask（MGF1(H)）\n签名 s = EM^d mod n\n随机 salt 使同一消息签名不同\n安全性有严格证明，FIPS 186-5 推荐' },
    { p: '随机 salt 长度通常等于 Hash 输出长度（SHA-256 为 32 字节）。JWT 中的 PS256 即 RSASSA-PSS + SHA-256，RS256 为 PKCS1-v1_5 版本——PS256 在严格安全场景优先。' }
  ]},
{ cat: 'RSA 公钥密码', title: 'RSA安全性与实现要点', std: 'NIST SP 800-56B / RFC 8017',
  body: [
    { h1: '参数陷阱' },
    { table: [['陷阱', '后果'], ['两模数共享素数', 'GCD 即分解（CA 历史上批量出现）'], ['e=3 无安全填充', '广播攻击/伪造'], ['d 过小 (< n^0.25)', 'Wiener 连分式恢复私钥'], ['p、q 过近', 'Fermat 分解'], ['弱 CSPRNG 生成', '密钥可预测'], ['CRT 结果不校验', 'Bellcore 故障注入恢复 p']] },
    { h1: '侧信道防护' },
    { p: 'CRT 解密的分支差异可被 SPA（简单功耗分析）读出 d 的位——实现需恒定时间化（消除早期返回与分支）；滑动攻击针对 Montgomery 乘法。密钥导出后应清零内存（防冷启动/内存转储泄露）。' },
    { h1: '密钥格式' },
    { p: 'RSAPrivateKey（PKCS#1）九字段 INTEGER：version/n/e/d/p/q/dP/dQ/qInv；PKCS#8 包装（PrivateKeyInfo）；SPKI 公钥三段。本工具箱密钥格式转换页已按 node crypto 权威 JWK 与 DER 逐字节对拍。' }
  ]},

// ===================== DSA 数字签名（3 篇） =====================
{ cat: 'DSA 数字签名', title: 'DSA概述与密钥', std: 'FIPS 186-5（已移除，存量验证）',
  body: [
    { h1: '算法概况' },
    { p: 'DSA（Digital Signature Algorithm）1994 年 FIPS 186 标准化，是 ElGamal/Schnorr 签名的变体——首个政府背书的签名专用算法（不含加密），基于有限域离散对数（DLP）。签名 (r, s) 更短（同为 q 位数）是相对 RSA 的优势。' },
    { h1: '域参数' },
    { code: 'p：L 位大素数（1024/2048/3072）\nq：N 位素数（160/224/256），q 整除 p-1\ng = h^((p-1)/q) mod p ≠ 1（子群生成元）\n用户私钥 x ∈ [1, q-1] 随机\n用户公钥 y = g^x mod p' },
    { h1: '参数强度与现状' },
    { table: [['L/N', '强度', '状态'], ['1024/160', '≈80 位', '禁止'], ['2048/224', '≈112 位', '存量最低'], ['3072/256', '≈128 位', '推荐（已停签）']] },
    { p: 'FIPS 186-5（2023）已将 DSA 从标准算法中**移除**——只允许存量签名验证，不允许生成新签名。Chrome 等浏览器 Web Crypto 不支持 DSA——本工具箱 DSA 页为 BigInt 纯本地实现，已按 RFC 6979 A.2.1 向量精确对拍。' }
  ]},
{ cat: 'DSA 数字签名', title: 'DSA签名生成与验证', std: 'FIPS 186-5 §4.2 / RFC 6979',
  body: [
    { h1: '签名' },
    { code: '1. h = H(M)（截取至 N 位）\n2. k ∈ [1, q-1]（随机或 RFC 6979 确定性）\n3. r = (g^k mod p) mod q，若 r=0 重选\n4. s = k^(-1) · (h + x·r) mod q，若 s=0 重选\n输出 (r, s)' },
    { h1: '验证' },
    { code: '1. 校验 r, s ∈ [1, q-1]\n2. w = s^(-1) mod q\n3. u1 = h·w mod q\n4. u2 = r·w mod q\n5. v = (g^u1 · y^u2 mod p) mod q\n6. v == r 则通过' },
    { h1: 'k 的致命性' },
    { p: 'k 重用：s1·k ≡ h1 + x·r，s2·k ≡ h2 + x·r → 两式相减解出 k，再解 x——Sony PS3 全平台签名私钥即因固定 k 泄露。k 部分泄露（每签名几比特）经格点攻击也可恢复。RFC 6979 确定性 k（从 x 与消息 HMAC 派生）是治本方案——本工具箱 DSA 页已按 RFC 6979 A.2.1 向量精确对拍。' }
  ]},
{ cat: 'DSA 数字签名', title: 'DSA安全性与弃用历程', std: 'FIPS 186-5 / NIST SP 800-131A',
  body: [
    { h1: '弃用历程' },
    { p: 'DSA 1994 年发布即伴随争议（NSA 设计且曾故意弱化质询环节的强度声称）；1998 年 Schneier 在《Applied Cryptography》第二版前言中公开批评"NSA 说服 NIST 限制 DSA 的安全余量"。2023 年 FIPS 186-5 正式将 DSA 移出标准（EdDSA/ECDSA/RSA-PSS 取代）——存量验证保留至 2026 年后逐步关闭。' },
    { h1: '工程红线' },
    { p: '新系统禁用 DSA 签名生成；验证端保留存量；密钥必须 CSPRNG 生成（Debian 2008 弱随机事件导致 OpenSSL 全系密钥可预测——批量 DSA/ECDSA 密钥被恢复）。参数迁移：1024→2048→3072 位或直接迁移 ECDSA P-256。' }
  ]},

// ===================== ECDSA 椭圆曲线签名（3 篇） =====================
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA概述与密钥', std: 'FIPS 186-5 / SEC 1',
  body: [
    { h1: '算法概况' },
    { p: 'ECDSA 将 DSA 的模幂运算替换为椭圆曲线点乘（安全性基于 ECDLP），同等安全强度下密钥与签名大幅缩短：P-256 ECDSA ≈ 3072 位 RSA。比特币、TLS 证书、JWT ES256 全在用。' },
    { h1: '常用曲线' },
    { table: [['曲线', '位', '备注'], ['P-256 (secp256r1)', '256', 'NIST/NSA Suite B，最广泛'], ['P-384', '384', '高安全'], ['P-521', '521', '高安全'], ['secp256k1', '256', '比特币专用'], ['sm2p256v1', '256', '国密（公式同但签名算法不同）'], ['Curve25519', '—', '仅用于 X25519/Ed25519']] },
    { h1: '密钥形态' },
    { p: '私钥 d ∈ [1, n−1] 随机；公钥 Q = [d]G——非压缩 04‖x‖y（65 字节/P-256）或压缩 02/03‖x。RFC 6979 定义从确定性 seed 生成 d 的方法（避免生成期随机缺陷）。' }
  ]},
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA签名生成与验证', std: 'FIPS 186-5 §6.4.1 / SEC 1',
  body: [
    { h1: '签名' },
    { code: '1. e = H(M)（左截至 n 位）\n2. k ∈ [1, n-1]（CSPRNG 或 RFC 6979）\n3. (x1, y1) = [k]G\n4. r = x1 mod n，若 r=0 重选\n5. s = k^(-1) · (e + d·r) mod n，若 s=0 重选\n输出 (r, s)：P1363 定长 r‖s 或 DER SEQ{INTEGER}' },
    { h1: '验证' },
    { code: '1. 校验 r, s ∈ [1, n-1]；Q 在曲线上\n2. u1 = e·s^(-1) mod n\n3. u2 = r·s^(-1) mod n\n4. R = [u1]G + [u2]Q\n5. r′ = R.x mod n == r 则通过' },
    { h1: 'DER 编码陷阱' },
    { p: 'r/s 各为 INTEGER，高位为 1 时需前补 0x00，高位零去除后可短于定长——解析端必须容忍变长；比特币引入 low-s 规范（s ≤ n/2）消除签名延展性。本工具箱 ECDSA 页（Web Crypto P-256/P-384）与 DER/P1363 双口径对拍一致。' }
  ]},
{ cat: 'ECDSA 椭圆曲线签名', title: 'ECDSA安全性与实现要点', std: 'RFC 6979 / Minerva 攻击 / CVE',
  body: [
    { h1: '随机数灾难史' },
    { code: '2010 Sony PS3：固定 k → 私钥公开\n2010-2013 Android Bitcoin 钱包：弱随机 → 批量失窃\n2012 路由器固件：共享 R 未更新 → 全设备密钥可预测\nDebian 2008：弱随机种子 → OpenSSL 全系密钥可枚举' },
    { h1: '侧信道：Minerva / TPM-Fail（2019）' },
    { p: 'ECDSA 的 Montgomery 乘法存在分支泄漏（每签名泄露 nonce 的几个 LSB），数百签名即可通过格点攻击恢复私钥——受影响：Infineon TPM、YubiKey 4/5、多种智能卡。对策：RFC 6979 确定性 k、标量乘盲化、恒定时间实现。' },
    { h1: '验证端红线' },
    { p: '① 点必须校验在指定曲线（Invalid Curve Attack 可逐位恢复私钥）；② r/s 范围校验；③ 子群校验（cofactor h≠1 的曲线必须乘 h）；④ 验签宽容解析（DER 松散）可被签名延展利用。' }
  ]},

// ===================== Ed25519 签名（3 篇） =====================
{ cat: 'Ed25519 签名', title: 'Ed25519概述与密钥', std: 'RFC 8032',
  body: [
    { h1: '算法概况' },
    { p: 'Ed25519 是 EdDSA（Edwards-curve Digital Signature Algorithm）在 Curve25519 变体曲线上的实例化：−x² + y² = 1 + d·x²y²（twisted Edwards 形式，d 为特定小常数），基点 B 阶 n = 2^255 − 19。2011 年 Bernstein 等人提出，RFC 8032 标准化。' },
    { h1: '三大设计优势' },
    { p: '① **完全确定性签名**——无随机数，彻底杜绝 k 重用灾难；② **高速**——twisted Edwards 曲线的统一加法公式无需求逆的特判分支，天然减少时序侧信道；③ **紧凑**——公钥 32 字节、签名 64 字节。SSH、Signal、区块链广泛采用。' },
    { h1: '密钥形态' },
    { p: '私钥 = 32 字节随机种子 seed；h = SHA-512(seed)，标量 a = clamp(h[0:32])（清低 3 位、置第 254 位），公钥 A = [a]B（32 字节）。签名另用 h[32:64] 作为"前缀"派生确定性 r。' }
  ]},
{ cat: 'Ed25519 签名', title: 'Ed25519签名生成与验证', std: 'RFC 8032 §5.1.6',
  body: [
    { h1: '签名' },
    { code: '1. h = SHA-512(seed)\n2. a = clamp(h[0:32])   （清低 3 位、置位 254）\n3. A = [a]B（32 字节公钥）\n4. r = SHA-512(h[32:64] ‖ PH(M)) mod n  （确定性 r！）\n5. R = [r]B\n6. k = SHA-512(R ‖ A ‖ PH(M)) mod n\n7. S = (r + k·a) mod n\n输出签名 = R ‖ S（64 字节）' },
    { h1: '验证' },
    { code: '解码 A、R、S（严格范围校验）\nk = SHA-512(R ‖ A ‖ PH(M)) mod n\n校验 [S]B == R + [k]A（双标量乘或 Shank 法）' },
    { h1: '与 ECDSA 的差异' },
    { p: 'Ed25519 无随机数（S 内嵌进杂凑），签名可复现、无弱随机风险；速度快（每签名一次标量乘+一次 SHA-512）；批验证更快。Web Crypto 已在 Chrome 137+/Firefox 129+ 支持（本工具箱 EdDSA 页自动探测可用性）。' }
  ]},
{ cat: 'Ed25519 签名', title: 'Ed25519安全性与实现要点', std: 'RFC 8032 / RFC 8410 / FIPS 186-5',
  body: [
    { h1: '确定性是双刃剑' },
    { p: '无随机数意味着实现永远不出 k 重用错误；但同一消息永远同一签名（可被外部关联），需要不可关联性时应外挂随机化方案（Ed25519 可通过盲化 A 实现）。' },
    { h1: '实现陷阱清单' },
    { p: '① 公钥/签名解码必须严格范围校验（非规范编码可导致签名延展性）；② SHA-512(clamp) 的 clamping（清低 3 位、置高位）不可省略；③ SHA-512(R‖A‖PH(M)) 中字段顺序固定；④ cofactorless 验证等式 [S]B = R + [k]A 在 RFC 8032 中已认可；⑤ 消息很大时可预哈希（Ed25519ph 变体，context 参数绑定）。' },
    { h1: '生态与迁移', p: 'OpenSSH 默认密钥类型；Signal、iMessage、Bitcoin（taproot 内部）全面采用；X25519（密钥交换）与 Ed25519（签名）可从同一 seed 转换（RFC 9380 相关规范）。FIPS 186-5 已纳入 Ed25519 认可清单。本工具箱 EdDSA 页（Web Crypto 原生）已按 Wycheproof 向量对拍。' }
  ]},

// ===================== PKCS#7 数字信封（3 篇） =====================
{ cat: 'PKCS#7 数字信封', title: '数字信封概述与CMS基础', std: 'RFC 5652 / GM/T 0010-2023',
  body: [
    { h1: '什么是数字信封' },
    { p: '用接收方公钥加密对称会话密钥 CEK，用 CEK 加密实际数据——两者组合即数字信封。兼得非对称的密钥分发能力与对称的加密性能。发多人收：CEK 只需用每个收件人公钥分别加密一份。' },
    { h1: 'CMS 顶层结构' },
    { code: 'ContentInfo ::= SEQ {\n  contentType  OID   （内容类型标识）\n  content [0] EXPLICIT ANY\n}\n六类内容类型：\n  data               1.2.840.113549.1.7.1\n  signedData         1.2.840.113549.1.7.2\n  envelopedData      1.2.840.113549.1.7.3\n  digestedData       1.2.840.113549.1.7.5\n  encryptedData      1.2.840.113549.1.7.6\n  authenticatedData  1.2.840.113549.1.9.16.1.2' },
    { h1: '解析要点' },
    { p: '全部基于 DER 编码；contentType OID 决定内层结构走向。本工具箱 PKCS#7 解析页按五类内容展开（signedData 含签名者明细与属性、envelopedData 含收件人明细），ASN.1 解析页可看原始树。' }
  ]},
{ cat: 'PKCS#7 数字信封', title: 'EnvelopedData结构与流程', std: 'RFC 5652 §6 / GM/T 0010-2023',
  body: [
    { h1: 'EnvelopedData 结构' },
    { code: 'EnvelopedData ::= SEQ {\n  version                版本号\n  recipientInfos  SET OF RecipientInfo   （每收件人一条）\n  encryptedContentInfo {\n      contentType        内容类型 OID（通常 pkcs7-data）\n      contentEncryptionAlgorithm  内容加密算法\n      encryptedContent [0]       密文（可选，外置式缺席）\n  }\n}' },
    { h1: 'RecipientInfo（ktri 形态）' },
    { code: 'RecipientInfo ::= SEQ {\n  version                  版本\n  issuerAndSerialNumber    收件人证书定位\n  keyEncryptionAlgorithm   密钥加密算法（RSA/SM2）\n  encryptedKey OCTET       被加密的 CEK\n}' },
    { h1: '加解密封流程' },
    { p: '发送方：生成随机 CEK → 用每个收件人公钥加密 CEK 生成 RecipientInfo → 用 CEK 加密内容。收件方：用自己的私钥解出 CEK → 解密内容。一人发多人收，密钥只需加密 n 次。本工具箱 PKCS#7 页已实现解析展示。' }
  ]},
{ cat: 'PKCS#7 数字信封', title: '国密数字信封GM/T 0010-2023', std: 'GM/T 0010-2023（原 SM2 消息语法规范）',
  body: [
    { h1: '标准沿革' },
    { p: 'GM/T 0010 源自 2012 版《SM2 密码消息语法规范》，2023 年升格《信息安全技术 SM2 密码消息语法规范》。与 RFC 5652 结构同构，算法 OID 替换为国密分支（1.2.156.10197.*）。' },
    { h1: '国密差异点' },
    { code: '1. 签名：SM2-signature（SM3 摘要 + SM2 签名）\n2. 加密：SM2 密文包裹 SM4 密钥\n3. 密文排布：C1C3C2 或 C1C2C3 需约定\n4. OID：SM4-ECB 1.2.156.10197.1.104.1 等' },
    { h1: '互通要点' },
    { p: '与 GmSSL 互通时注意：SM2 密文口径（新旧排布）、SM4 密钥 wrapped 长度（GM/T 0009 密钥保护双布局 1B/1B/1B 与 1B/3B/4B）、SM3Digest 标识排布。本工具箱 EnDataUtil 页针对 GM/T 0009 做了双口径自适应解析。' }
  ]},

// ===================== 数字证书格式（3 篇） =====================
{ cat: '数字证书格式', title: '数字证书概述与结构', std: 'GB/T 20518-2018 / RFC 5280',
  body: [
    { h1: '证书作用' },
    { p: '数字证书将公钥与持有者身份绑定并由 CA 私钥签名背书。信任链：叶子证书 → 中间 CA → 根 CA（自签、信任锚在本地信任库）。链上每级需检查：签名、有效期、basicConstraints(CA)、keyUsage、吊销状态。' },
    { h1: 'X.509 v3 结构' },
    { code: 'Certificate ::= SEQ {\n  tbsCertificate SEQ {\n    version [0]      v3\n    serialNumber     序列号（CA 唯一）\n    signature        签名算法（与外层一致）\n    issuer           颁发者 DN\n    validity         notBefore / notAfter\n    subject          主体 DN\n    subjectPublicKeyInfo  公钥\n    extensions [3]   扩展集\n  }\n  signatureAlgorithm\n  signatureValue BIT STRING\n}' },
    { h1: '国密证书' },
    { p: 'GB/T 20518-2018《公钥基础设施 基础数据结构》：签名 OID 1.2.156.10197.1.501（SM2-1 with SM3）、密钥 OID 1.2.156.10197.1.301；**国密双证书体系**——签名证书（用户持私钥）+ 加密证书（私钥由 KMC 托管分发）成对使用，与 RSA 单证书体系不同。本工具箱证书查看页可直接解析国密证书。' }
  ]},
{ cat: '数字证书格式', title: '证书扩展项', std: 'GB/T 20518-2018 / RFC 5280 §4.2',
  body: [
    { h1: '扩展集结构' },
    { p: 'Extension ::= SEQ { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }——不识别的 critical 扩展必须拒绝证书；CA:TRUE 未标 critical 是常见配置缺陷。' },
    { h1: '常见扩展速查' },
    { table: [['OID', '扩展', '作用'], ['2.5.29.19', 'basicConstraints', 'CA:TRUE/FALSE 与路径深度'], ['2.5.29.15', 'keyUsage', 'digitalSignature 等 9 位位图'], ['2.5.29.37', 'extKeyUsage', 'serverAuth/clientAuth/codeSigning'], ['2.5.29.17', 'subjectAltName', 'DNS/IP/邮箱（现代证书主体实际在 SAN）'], ['2.5.29.14', 'subjectKeyIdentifier', '公钥 SHA-1 指纹'], ['2.5.29.35', 'authorityKeyIdentifier', '签发者 SKI 绑定'], ['1.3.6.1.5.5.7.1.1', 'AIA', 'OCSP/CAIssuers 地址'], ['2.5.29.31', 'CRLDistributionPoints', 'CRL 分发点']] },
    { h1: '现代证书要点' },
    { p: 'RFC 5280：CN 已弃用，主体身份实际在 SAN（subjectAltName）；证书透明度（CT）要求所有公共证书进日志；Baseline Requirements 每年更新。' }
  ]},
{ cat: '数字证书格式', title: 'CRL格式与实现要点', std: 'GB/T 20518-2018 / RFC 5280 §5',
  body: [
    { h1: 'CRL 结构' },
    { code: 'CertificateList ::= SEQ {\n  tbsCertList SEQ {\n    version\n    signature\n    issuer\n    thisUpdate\n    nextUpdate OPTIONAL\n    revokedCertificates [0] SEQ OF\n        SEQ { serial, revocationDate,\n              entryExts [1] OPTIONAL }\n    crlExtensions [0] OPTIONAL\n  }\n  signatureAlgorithm\n  signatureValue BIT STRING\n}' },
    { h1: '要点' },
    { p: '撤销原因（cRLReason：keyCompromise/caCompromise/superseded 等 10 种）；增量 CRL（delta-CRL）只发布变化；OCSP（RFC 6960）在线查询单证书；国密 CRL 使用 SM2/SM3 签名。' },
    { h1: '解析要点' },
    { p: 'tbsCertList 的 revokedCertificates [0] 每项 = { serial INTEGER, revocationDate UTCTime, entryExts [1] 可选 }。本工具箱 CRL 解析页按 RFC 5280 递归解析并展示撤销原因与扩展。' }
  ]}
];

// 合并全部数据分片（learning.js 引擎读取 window.LEARN_DOCS）
window.LEARN_DOCS = LEARN_DOCS_A.concat(LEARN_DOCS_B).concat(LEARN_DOCS_C);
