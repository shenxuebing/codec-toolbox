# 增强版多功能编解码工具箱

浏览器离线编解码 / 密码学辅助工具箱。左侧**两层可折叠菜单**（🧰 密码工具箱 + 🛠️ 综合工具两大一级分组，密码类前置），右侧内容区；多 Section 页面自动生成页内 Tab。共 **92 个功能页面**，双击 `index.html` 即可使用；除 GitHub 热榜、文本翻译外全部功能无需联网，所有计算在本地完成，数据不离开本机。

## 🚀 使用方法

双击打开 `index.html`（推荐 Chrome/Edge），左侧菜单切换功能页面。使用普通 `<script src>` 加载（非 ES modules），`file://` 协议直接运行；移动或分发时保持整个目录完整即可。

## 📚 算法学习文档库

内置 47 篇密码算法学习文档（14 个分类），全部为深度版内容：

- **覆盖**：分组密码（概述/SM4/AES/工作模式/可鉴别加密）、SHA 系列、SM3、SM2、序列密码（含 ZUC/128-EEA3/EIA3）、MAC、数据填充、SM9、RSA、DSA、ECDSA、Ed25519、PKCS#7/CMS、数字证书格式（GB/T 20518）、密钥派生
- **内容要素**：算法原理、数学定义、参数表、C/伪代码实现、标准测试向量（GB/T、GM/T、FIPS、RFC 官方向量逐字节对拍）、安全性分析、参考标准与工具跳转
- **插图**：Feistel/SP 网络结构、SM4 机构图、AES 流程/状态矩阵/S 盒全表（GF(2⁸) 乘法逆+仿射程序实算）/Rcon、五种工作模式流程图（自绘 SVG，数据类图按标准程序实算生成）
- **交互**：分类卡片网格导航；文档内工具名自动链接到对应工具页面；公式居中渲染、代码等宽块、数据表格

## 🧰 密码工具箱

### 编码与基础
- **编码转换**：Hex ↔ Base64（含 Base64URL 变体、JWT 场景）
- **ASN.1 / DER 解析**：缩进树形结构，OID→名称（内置国密 1.2.156.10197 全家族与 X.509/PKCS 常用 OID）、时间/OCTET 内嵌 DER 递归展开、错误字节定位
- **数据填充**：PKCS#7 / ANSI X9.23 / ISO 10126 / ISO 7816-4 / ZERO / NO PADDING 加填与去填校验
- **进制转换**（BigInt，2-62 进制）、**字符串编码**（UTF-8/GBK）、**URL 工具**、**Unicode 转换**、**HTML 实体**、**时间戳转换**、**ASCII 码表**

### 对称密码
- **分组密码综合页**：SM4 / AES-128/192/256 / DES / 3DES × ECB/CBC/CTR/OFB/CFB-128/XTS × PKCS7/ISO10126/ISO7816-4/X9.23/ZERO/TLS 等填充；生成密钥/IV、标准向量一键填入
- **序列密码**：RC4、ChaCha20（RFC 8439 对拍）、ZUC 祖冲之（GB/T 33133）及 128-EEA3/128-EIA3 演示
- **可鉴别加密**：AES-GCM（Tag 128 位、AAD、篡改即失败）
- **EnDataUtil 加解密**：与 EnDataUtil.dll 封装格式互通（密钥派生链逐字节对拍，random 大小写自适应）

### 哈希与 MAC
- **哈希算法**：MD5 / SHA-1/224/256/384/512 / SM3，输入文本(UTF-8/GBK)/Hex/Base64，盐值与迭代
- **MAC 算法**：HMAC-SM3（GB/T 15852.2 自实现）/ HMAC-SHA 系列 / HMAC-MD5 / SM4-CBC-MAC
- **哈希算法猜测**：按摘要特征反推算法类型

### 非对称算法
- **SM2**：10 Tab（密钥与加解密/签名验签/密文互转/曲线参数/密钥运算/ZA 计算/私钥推导/协同签名/密钥协商），曲线常量经附录 A 向量对拍
- **SM9**：标识密码全功能（GB/T 41889 / GM/T 0044，wasm 实现经官方 KAT 对拍）
- **RSA**：密钥对生成、OAEP 与 PKCS#1 v1.5 加解密、RSASSA-PSS/PKCS1-v1_5 签名验签、CSR 生成（SM2/RSA 双支持）
- **ECDSA / EdDSA / DSA**：P-256/P-384、Ed25519（RFC 8032）、DSA（FIPS 186）
- **ECDH / DH**：双栏密钥协商一致性判定
- **密钥格式转换 / 密钥工具**：PKCS#1↔#8、SPKI/JWK 导出、椭圆曲线点压缩解压（SM2/P-256/secp256k1）、PFX 结构查看、GM/T 0009/0016/0018 密钥格式
- **PKCS#7 / CMS**：解析 + 组装（SignedData 封装签名/解封验签、EnvelopedData 数字信封多接收者、签名+信封组合、EncryptedData 口令基）

### 密钥派生
PBKDF2（Web Crypto）/ HKDF / SM3-KDF（GB/T 32918）/ TLS 1.2 PRF / **TLS/TLCP 密钥生成与 EMS**（主密钥标准与扩展双模式 + key expansion 六段切分明细）

### 证书与签章
X.509 证书查看、合规检查（密评规则分级）、CRL 解析、CSR 生成与签发、时间戳解析、OID 查询（130 条含国密 71 条）、**密码应用量化评估**（GB/T 39786 四等级条目表/得分率/雷达图/分数弥补）

### 协议解析
pcap/pcapng 公共解析底座（链路层剥离/IPv4v6/TCP 会话重组）+ APDU 指令解析、TLS/TLCP 抓包解析（record/handshake 分层、GM/T 0024 套件译码）、SSH 协议包解析（KEXINIT 协商结论）、IPsec/IKE 报文解析、UKey 通信包解析（APDU 提取/SW 译码/AID 识别）、HAR 文件本地解析（安全头归类）

### 密码分析与攻击
哈希长度扩展攻击、随机数检测（GM/T 0005 全 25 项：线性复杂度/块内最长游程/离散傅里叶等）、SM2 加密-K 分析、SM2 签名攻击演示（k 复用/k 线性/已知 k 等六式）、证书替换攻击演示、SM2/SM4 密文结构分析、GCM nonce 重用攻击（GF(2¹²⁸) 伪造）、密钥流复用分析、RSA 弱参数分析（共模/Wiener/Fermat 等六项）

### 运算工具
大数运算（BigInt）、取模/模逆/模幂、异或、字节逆序、移位运算、矩阵运算（整数与模 p 两域的乘法/求逆/解方程）、密码生成器、随机字节（Web Crypto）、UUID/NanoID/ULID

### 抗量子算法
ML-KEM、ML-DSA（NIST ACVP/Wycheproof 对拍）、SLH-DSA（FIPS 205 ACVP 456 例）、Falcon（round3 KAT 200 例）、Aigis-Enc、Aigis-Sig（PQMagic 官方 KAT 逐字节对拍）

## 🛠️ 综合工具

PDF 工具（预览/转图片/提取文本/转 Word 版面还原与图片版/页面操作/合并拆分/去水印/图片转 PDF/压缩）、文档扫描（五级检测降级链 + OpenCV）、图片 Base64 与压缩、二维码生成识别、文件工具（五哈希）、JSON / JSON↔CSV / 正则测试 / 文本批量处理 / 文本 Diff / SQL 格式化 / IP 子网计算 / Cron 解析 / HTTP-MIME 速查 / 年龄计算 / 人民币大小写 / GitHub 热榜（联网）/ 文本翻译（联网）

## 📁 项目结构

```
编解码工具/
├── index.html                  # 主入口（两层折叠菜单 + 92 个功能页面）
├── css/style.css               # 全部样式
├── js/
│   ├── vendor/                 # 第三方库（官方 dist 本地化，Apache-2.0/MIT 许可入库）
│   │   ├── crypto-js.js        # CryptoJS 4.2.0（AES/DES/MD5 等）
│   │   ├── sm-crypto.js        # 国密 SM2/SM3/SM4
│   │   ├── sm9lib.*.js         # SM9 wasm 库（GM/T 0044 对齐）
│   │   ├── pqlib.bundle.js     # noble/post-quantum（ML-KEM/ML-DSA）
│   │   ├── pqlib2.bundle.js    # noble/post-quantum 0.8.1（+SLH-DSA/Falcon）
│   │   ├── pqmagic-aigis*.bundle.js  # PQMagic wasm（Aigis-Enc/Sig，双 KDF）
│   │   ├── pdfjs / pdf-lib / fflate / docx  # PDF 工具链
│   │   ├── opencv.js           # OpenCV.js 4.10（文档扫描）
│   │   └── gbk / jsqr / qrcode-generator / cronstrue / sql-formatter ...
│   ├── pcaplib.js              # pcap/pcapng 解析底座（协议解析组共享）
│   ├── learning*.js            # 算法学习文档库（引擎 + 三数据分片 47 篇）
│   ├── learning-img/           # 学习文档插图（自绘 SVG/程序生成）
│   ├── asn1.js / cert.js / keytool.js / oidtool.js ...
│   ├── blockcipher.js / streamcipher.js / gcm.js / gmsm.js ...
│   ├── sm2k.js / signattack.js / certreplace.js / cipanalysis.js ...
│   ├── gcmreuse.js / keystream.js / rsaweak.js / tlskey.js / matrix.js ...
│   ├── tlsparse.js / sshparse.js / ipseparse.js / ukey.js / har.js ...
│   ├── validate.js / scoring.js / aigispage.js ...
│   └── （按页面拆分的其余实现文件）
└── 启动服务.bat / 停止服务.bat   # 本地 HTTP 服务（可选，供局域网访问）
```

> 说明：普通 `<script src>` 全局作用域（非 ES modules），`file://` 协议双击运行；wasm 库已 base64 内嵌或本地化，无需联网加载。新页面按「js/xxx.js + 菜单项 + page 容器」模式扩展，元素 ID 全站唯一。

## ✅ 质量验证

- 每个算法模块带**锚点对拍**：国标/官方测试向量（GB/T、GM/T、FIPS、RFC、NIST CAVP/ACVP/Wycheproof、PQMagic KAT）、往返自洽、Node crypto 独立校验端交叉
- 全站一致性审计：菜单 ↔ page 容器双向映射、onclick 引用函数全量定义、元素 ID 全站唯一性、骨架占位残留检查
- 全站 92 页逐页点击遍历回归：无缺失容器、无 JS 运行错误
- 期望值一律由程序实算生成或取自标准原文，绝不手抄
