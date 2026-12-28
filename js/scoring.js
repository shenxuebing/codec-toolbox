'use strict';

// ---------------- 密码工具箱 · 密码应用量化评估（密评）页（page-scoring） ----------------
// 依据 GB/T 39786-2021《信息安全技术 信息系统密码应用基本要求》的打分工作表（参考口径）：
//   8 个维度（物理和环境 / 网络和通信 / 设备和计算 / 应用和数据 / 管理制度 /
//   人员管理 / 建设管理 / 运维管理）× 各等级条目表；等级切换（一/二/三/四级）。
//   各等级均为独立完整条目表，条目数量级 一级(32) < 二级(43) < 三级(59) < 四级(64)：
//   · 第一/二级：按标准附录A（表A.1 各等级密码应用基本要求汇总列）结构整理，
//     并按正文第 5 章通用要求补入算法/技术合规条目（通用要求适用于全部等级）；
//   · 第三级：按公开常用口径整理（59 条，保持既有口径不变）；
//   · 第四级：在三级公开口径基础上，按附录A 第四级列将宜项强化为应项，
//     并补入标准第四级条目（安全接入认证、访问控制信息完整性、定期评估及
//     攻防对抗演习、事件处置与上报）。
//   条目名称与应/宜/可要求强度为公开资料整理口径（标准原文受版权保护，此处仅
//   整理条目名称与适用性结构），正式测评以 GB/T 39786-2021 标准原文与测评机构口径为准。
// 打分：符合(1) / 部分符合(0.5) / 不符合(0) / 不适用(不计入分母) + 可编辑权重（应=2、宜/可=1 起始）
// 汇总：总得分率 = Σ得分 / Σ适用分值；维度小计 + canvas 雷达图 + 结论档位（参考口径）
// 分数弥补：对不符合/部分符合项记录整改措施与弥补后预估分，重算得分率
// 持久化：localStorage（key 前缀 kps-），核心计算函数与 DOM 解耦供 node 对拍。

// ---------- 第三级条目表（公开常用口径，59 条；min 字段为历史遗留，已不参与等级过滤） ----------
var KP_DIMS = [
    {
        key: 'pes', name: '物理和环境安全', short: '物理环境', items: [
            { code: 'PES-01', name: '机房出入口人员身份鉴别（宜采用密码技术）', law: '宜', min: 1 },
            { code: 'PES-02', name: '电子门禁（宜采用密码技术进行物理访问控制）', law: '宜', min: 2 },
            { code: 'PES-03', name: '视频监控记录的完整性保护（宜采用密码技术/密码产品）', law: '宜', min: 3 },
            { code: 'PES-04', name: '机房防盗措施', law: '宜', min: 1 },
            { code: 'PES-05', name: '防雷措施', law: '宜', min: 1 },
            { code: 'PES-06', name: '防火措施', law: '宜', min: 1 },
            { code: 'PES-07', name: '防水和防潮措施', law: '宜', min: 1 },
            { code: 'PES-08', name: '温湿度控制', law: '宜', min: 1 },
            { code: 'PES-09', name: '电力供应保障', law: '宜', min: 1 },
            { code: 'PES-10', name: '电磁防护', law: '宜', min: 1 }
        ]
    },
    {
        key: 'ncs', name: '网络和通信安全', short: '网络通信', items: [
            { code: 'NCS-01', name: '使用国家密码主管部门认可的密码算法（国密算法优先）', law: '应', min: 1 },
            { code: 'NCS-02', name: '密码技术应用合规（正确使用，未 misuse）', law: '应', min: 1 },
            { code: 'NCS-03', name: '采用通过商用密码认证的密码产品', law: '应', min: 1 },
            { code: 'NCS-04', name: '通信双方身份鉴别（如 TLCP 双向认证）', law: '应', min: 1 },
            { code: 'NCS-05', name: '通信数据保密性（传输加密）', law: '应', min: 1 },
            { code: 'NCS-06', name: '通信数据完整性（MAC/签名校验）', law: '应', min: 1 },
            { code: 'NCS-07', name: '抗抵赖（数字签名）', law: '宜', min: 3 },
            { code: 'NCS-08', name: '集中管控通道安全（安全管理中心通信保护）', law: '宜', min: 3 },
            { code: 'NCS-09', name: '边界访问控制信息完整性', law: '宜', min: 3 }
        ]
    },
    {
        key: 'dec', name: '设备和计算安全', short: '设备计算', items: [
            { code: 'DEC-01', name: '采用通过商用密码认证的密码产品（服务器密码机/安全网关等）', law: '应', min: 1 },
            { code: 'DEC-02', name: '设备登录身份鉴别（口令/UKey/证书）', law: '应', min: 1 },
            { code: 'DEC-03', name: '远程管理通道保密性（HTTPS/SSH/TLCP）', law: '应', min: 1 },
            { code: 'DEC-04', name: '设备关键数据存储保密性', law: '宜', min: 2 },
            { code: 'DEC-05', name: '设备关键数据存储完整性', law: '宜', min: 3 },
            { code: 'DEC-06', name: '系统资源访问控制信息完整性', law: '宜', min: 3 },
            { code: 'DEC-07', name: '设备重要信息资源敏感标记完整性', law: '宜', min: 4 },
            { code: 'DEC-08', name: '日志记录完整性保护', law: '宜', min: 2 },
            { code: 'DEC-09', name: '设备侧密钥管理规范（生成/导入/更新/销毁）', law: '应', min: 2 },
            { code: 'DEC-10', name: '可信时间源/时间戳应用', law: '宜', min: 3 }
        ]
    },
    {
        key: 'app', name: '应用和数据安全', short: '应用数据', items: [
            { code: 'APP-01', name: '应用使用国家认可的密码算法', law: '应', min: 1 },
            { code: 'APP-02', name: '应用密码技术应用合规', law: '应', min: 1 },
            { code: 'APP-03', name: '应用采用通过认证的密码产品', law: '应', min: 1 },
            { code: 'APP-04', name: '应用用户身份鉴别（含敏感操作重鉴别）', law: '应', min: 1 },
            { code: 'APP-05', name: '应用数据传输保密性', law: '应', min: 1 },
            { code: 'APP-06', name: '应用数据传输完整性', law: '应', min: 1 },
            { code: 'APP-07', name: '应用数据存储保密性（关键数据加密存储）', law: '应', min: 2 },
            { code: 'APP-08', name: '应用数据存储完整性', law: '宜', min: 3 },
            { code: 'APP-09', name: '业务抗抵赖（交易/操作签名）', law: '宜', min: 3 },
            { code: 'APP-10', name: '敏感数据标记完整性', law: '宜', min: 4 },
            { code: 'APP-11', name: '应用密钥管理（全生命周期）', law: '应', min: 2 }
        ]
    },
    {
        key: 'mgmt', name: '管理制度', short: '管理制度', items: [
            { code: 'MGMT-01', name: '密码应用管理制度建立与发布', law: '宜', min: 1 },
            { code: 'MGMT-02', name: '密钥管理规则（密钥生命周期管理制度化）', law: '应', min: 1 },
            { code: 'MGMT-03', name: '密码应用操作规程 / 实施文档', law: '宜', min: 2 },
            { code: 'MGMT-04', name: '制度落实与监督检查机制', law: '宜', min: 2 }
        ]
    },
    {
        key: 'person', name: '人员管理', short: '人员', items: [
            { code: 'PERSON-01', name: '人员配备（密码安全管理员等岗位职责）', law: '宜', min: 1 },
            { code: 'PERSON-02', name: '人员教育与培训（密码应用相关）', law: '宜', min: 1 },
            { code: 'PERSON-03', name: '人员考核（上岗与定期考核）', law: '宜', min: 2 },
            { code: 'PERSON-04', name: '密码从业人员管理', law: '应', min: 2 }
        ]
    },
    {
        key: 'build', name: '建设管理', short: '建设', items: [
            { code: 'BUILD-01', name: '密码应用方案设计（方案论证/审核）', law: '应', min: 1 },
            { code: 'BUILD-02', name: '密码产品选型与采购合规', law: '应', min: 1 },
            { code: 'BUILD-03', name: '开发建设按密码应用方案实施', law: '宜', min: 2 },
            { code: 'BUILD-04', name: '上线前密码应用安全性评估（密评）', law: '应', min: 2 },
            { code: 'BUILD-05', name: '投运验收（含密码应用内容）', law: '宜', min: 2 }
        ]
    },
    {
        key: 'ops', name: '运维管理', short: '运维', items: [
            { code: 'OPS-01', name: '密码设备运维管理（台账/巡检/维护）', law: '宜', min: 1 },
            { code: 'OPS-02', name: '密钥管理与定期更换', law: '应', min: 2 },
            { code: 'OPS-03', name: '密码应用应急预案与响应', law: '应', min: 2 },
            { code: 'OPS-04', name: '监控审计（密码设备与日志监控）', law: '宜', min: 2 },
            { code: 'OPS-05', name: '变更管理（密码相关变更受控）', law: '宜', min: 2 },
            { code: 'OPS-06', name: '备份恢复（含密钥备份恢复机制）', law: '宜', min: 2 }
        ]
    }
];

// ---------- 第一级条目表（按 GB/T 39786-2021 附录A 表A.1 第一级列 + 第5章通用要求整理，32 条） ----------
// 表A.1 第一级技术条目要求强度均为"可"（密码服务为"应"），管理条目为"应"（应急策略为"可"）。
var KP_DIMS_L1 = [
    {
        key: 'pes', name: '物理和环境安全', short: '物理环境', items: [
            { code: 'PES-01', name: '重要区域出入人员身份鉴别（可采用密码技术进行物理访问控制）', law: '可' },
            { code: 'PES-02', name: '电子门禁系统进出记录数据存储完整性（可采用密码技术）', law: '可' },
            { code: 'PES-03', name: '密码服务合规（物理环境场景，应经商用密码认证机构认证合格）', law: '应' }
        ]
    },
    {
        key: 'ncs', name: '网络和通信安全', short: '网络通信', items: [
            { code: 'NCS-01', name: '使用符合法律法规与国家/行业标准的密码算法（通用要求）', law: '应' },
            { code: 'NCS-02', name: '密码技术遵循国家标准与行业标准（通用要求）', law: '应' },
            { code: 'NCS-03', name: '通信实体身份鉴别（可采用密码技术保证通信实体身份真实性）', law: '可' },
            { code: 'NCS-04', name: '通信数据完整性（可采用密码技术）', law: '可' },
            { code: 'NCS-05', name: '通信过程中重要数据机密性（可采用密码技术）', law: '可' },
            { code: 'NCS-06', name: '网络边界访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'NCS-07', name: '密码服务合规（网络通信场景，应经商用密码认证机构认证合格）', law: '应' }
        ]
    },
    {
        key: 'dec', name: '设备和计算安全', short: '设备计算', items: [
            { code: 'DEC-01', name: '设备登录用户身份鉴别（可采用密码技术保证用户身份真实性）', law: '可' },
            { code: 'DEC-02', name: '系统资源访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'DEC-03', name: '日志记录完整性（可采用密码技术）', law: '可' },
            { code: 'DEC-04', name: '密码服务合规（设备计算场景，应经商用密码认证机构认证合格）', law: '应' }
        ]
    },
    {
        key: 'app', name: '应用和数据安全', short: '应用数据', items: [
            { code: 'APP-01', name: '应用使用符合法律法规与国家/行业标准的密码算法（通用要求）', law: '应' },
            { code: 'APP-02', name: '应用密码技术遵循国家标准与行业标准（通用要求）', law: '应' },
            { code: 'APP-03', name: '应用登录用户身份鉴别（可采用密码技术保证用户身份真实性）', law: '可' },
            { code: 'APP-04', name: '应用访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'APP-05', name: '重要数据传输机密性（可采用密码技术）', law: '可' },
            { code: 'APP-06', name: '重要数据存储机密性（可采用密码技术）', law: '可' },
            { code: 'APP-07', name: '重要数据传输完整性（可采用密码技术）', law: '可' },
            { code: 'APP-08', name: '重要数据存储完整性（可采用密码技术）', law: '可' },
            { code: 'APP-09', name: '密码服务合规（应用数据场景，应经商用密码认证机构认证合格）', law: '应' }
        ]
    },
    {
        key: 'mgmt', name: '管理制度', short: '管理制度', items: [
            { code: 'MGMT-01', name: '密码应用安全管理制度建立（人员/密钥/建设运行/应急处置/软硬件介质等）', law: '应' },
            { code: 'MGMT-02', name: '根据密码应用方案建立密钥管理规则', law: '应' }
        ]
    },
    {
        key: 'person', name: '人员管理', short: '人员', items: [
            { code: 'PERSON-01', name: '人员了解并遵守密码相关法律法规与管理制度', law: '应' },
            { code: 'PERSON-02', name: '关键岗位人员保密与调离制度（含离岗权限及时终止）', law: '应' }
        ]
    },
    {
        key: 'build', name: '建设管理', short: '建设', items: [
            { code: 'BUILD-01', name: '依据密码相关标准和应用需求制定密码应用方案', law: '应' },
            { code: 'BUILD-02', name: '确定密钥种类、体系及生存周期各环节密钥管理要求（参照附录B）', law: '应' },
            { code: 'BUILD-03', name: '按照密码应用方案实施建设', law: '应' },
            { code: 'BUILD-04', name: '投入运行前密码应用安全性评估', law: '可' }
        ]
    },
    {
        key: 'ops', name: '运维管理', short: '运维', items: [
            { code: 'OPS-01', name: '密码应用安全事件自主处置（按密码产品提供的安全策略）', law: '可' }
        ]
    }
];

// ---------- 第二级条目表（按 GB/T 39786-2021 附录A 表A.1 第二级列 + 第5章通用要求整理，43 条） ----------
// 相比一级增项：视频监控未列入（表A.1 第二级为"—"）；新增密码产品（37092 一级及以上）、
// 操作规程、岗位责任/培训制度、设备与应用侧密钥管理、运维与应急策略等条目。
var KP_DIMS_L2 = [
    {
        key: 'pes', name: '物理和环境安全', short: '物理环境', items: [
            { code: 'PES-01', name: '重要区域出入人员身份鉴别（宜采用密码技术进行物理访问控制）', law: '宜' },
            { code: 'PES-02', name: '电子门禁系统进出记录数据存储完整性（可采用密码技术）', law: '可' },
            { code: 'PES-03', name: '密码服务合规（物理环境场景，应经商用密码认证机构认证合格）', law: '应' },
            { code: 'PES-04', name: '密码产品合规（物理环境场景，GB/T 37092 一级及以上）', law: '应' }
        ]
    },
    {
        key: 'ncs', name: '网络和通信安全', short: '网络通信', items: [
            { code: 'NCS-01', name: '使用符合法律法规与国家/行业标准的密码算法（通用要求）', law: '应' },
            { code: 'NCS-02', name: '密码技术遵循国家标准与行业标准（通用要求）', law: '应' },
            { code: 'NCS-03', name: '通信实体身份鉴别（宜采用密码技术保证通信实体身份真实性）', law: '宜' },
            { code: 'NCS-04', name: '通信数据完整性（可采用密码技术）', law: '可' },
            { code: 'NCS-05', name: '通信过程中重要数据机密性（宜采用密码技术）', law: '宜' },
            { code: 'NCS-06', name: '网络边界访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'NCS-07', name: '密码服务合规（网络通信场景，应经商用密码认证机构认证合格）', law: '应' },
            { code: 'NCS-08', name: '密码产品合规（网络通信场景，GB/T 37092 一级及以上）', law: '应' }
        ]
    },
    {
        key: 'dec', name: '设备和计算安全', short: '设备计算', items: [
            { code: 'DEC-01', name: '设备登录用户身份鉴别（宜采用密码技术保证用户身份真实性）', law: '宜' },
            { code: 'DEC-02', name: '系统资源访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'DEC-03', name: '日志记录完整性（可采用密码技术）', law: '可' },
            { code: 'DEC-04', name: '设备侧密钥管理规范（生成/导入/更新/销毁，参照附录B）', law: '应' },
            { code: 'DEC-05', name: '密码服务合规（设备计算场景，应经商用密码认证机构认证合格）', law: '应' },
            { code: 'DEC-06', name: '密码产品合规（设备计算场景，GB/T 37092 一级及以上）', law: '应' }
        ]
    },
    {
        key: 'app', name: '应用和数据安全', short: '应用数据', items: [
            { code: 'APP-01', name: '应用使用符合法律法规与国家/行业标准的密码算法（通用要求）', law: '应' },
            { code: 'APP-02', name: '应用密码技术遵循国家标准与行业标准（通用要求）', law: '应' },
            { code: 'APP-03', name: '应用登录用户身份鉴别（宜采用密码技术保证用户身份真实性）', law: '宜' },
            { code: 'APP-04', name: '应用访问控制信息完整性（可采用密码技术）', law: '可' },
            { code: 'APP-05', name: '重要数据传输机密性（宜采用密码技术）', law: '宜' },
            { code: 'APP-06', name: '重要数据存储机密性（宜采用密码技术）', law: '宜' },
            { code: 'APP-07', name: '重要数据传输完整性（宜采用密码技术）', law: '宜' },
            { code: 'APP-08', name: '重要数据存储完整性（宜采用密码技术）', law: '宜' },
            { code: 'APP-09', name: '应用密钥管理（全生命周期，参照附录B）', law: '应' },
            { code: 'APP-10', name: '密码服务合规（应用数据场景，应经商用密码认证机构认证合格）', law: '应' },
            { code: 'APP-11', name: '密码产品合规（应用数据场景，GB/T 37092 一级及以上）', law: '应' }
        ]
    },
    {
        key: 'mgmt', name: '管理制度', short: '管理制度', items: [
            { code: 'MGMT-01', name: '密码应用安全管理制度建立（人员/密钥/建设运行/应急处置/软硬件介质等）', law: '应' },
            { code: 'MGMT-02', name: '根据密码应用方案建立密钥管理规则', law: '应' },
            { code: 'MGMT-03', name: '管理人员/操作人员日常管理操作规程', law: '应' }
        ]
    },
    {
        key: 'person', name: '人员管理', short: '人员', items: [
            { code: 'PERSON-01', name: '人员了解并遵守密码相关法律法规与管理制度', law: '应' },
            { code: 'PERSON-02', name: '密码应用岗位责任制度（明确各岗位职责与权限）', law: '应' },
            { code: 'PERSON-03', name: '上岗人员培训制度（密码操作和管理人员专门培训）', law: '应' },
            { code: 'PERSON-04', name: '关键岗位人员保密与调离制度（签订保密合同）', law: '应' }
        ]
    },
    {
        key: 'build', name: '建设管理', short: '建设', items: [
            { code: 'BUILD-01', name: '依据密码相关标准和应用需求制定密码应用方案', law: '应' },
            { code: 'BUILD-02', name: '确定密钥种类、体系及生存周期各环节密钥管理要求（参照附录B）', law: '应' },
            { code: 'BUILD-03', name: '按照密码应用方案实施建设（制定实施方案）', law: '应' },
            { code: 'BUILD-04', name: '投入运行前密码应用安全性评估', law: '宜' }
        ]
    },
    {
        key: 'ops', name: '运维管理', short: '运维', items: [
            { code: 'OPS-01', name: '密码应用应急策略制定与应急资源准备', law: '应' },
            { code: 'OPS-02', name: '密码设备/密码产品运维管理（台账/巡检/维护）', law: '宜' },
            { code: 'OPS-03', name: '密钥管理与定期更换', law: '应' }
        ]
    }
];

// ---------- 第四级条目表（三级公开口径 + 附录A 表A.1 第四级列强化与补入标准四级条目，64 条） ----------
// 相比三级：物理三项（门禁身份鉴别/门禁记录/视频监控记录）宜→应；边界访问控制完整性、
// 系统资源访问控制完整性、安全标记完整性、日志完整性、存储完整性、抗抵赖、敏感标记、
// 管理与人员条目宜→应；补入安全接入认证、应用访问控制信息完整性、定期评估及攻防对抗
// 演习、事件处置与上报；密码产品按 GB/T 37092 三级及以上口径标注。
var KP_DIMS_L4 = [
    {
        key: 'pes', name: '物理和环境安全', short: '物理环境', items: [
            { code: 'PES-01', name: '机房出入口人员身份鉴别（应采用密码技术）', law: '应' },
            { code: 'PES-02', name: '电子门禁（应采用密码技术进行物理访问控制）', law: '应' },
            { code: 'PES-03', name: '视频监控记录的完整性保护（应采用密码技术/密码产品）', law: '应' },
            { code: 'PES-04', name: '机房防盗措施', law: '宜' },
            { code: 'PES-05', name: '防雷措施', law: '宜' },
            { code: 'PES-06', name: '防火措施', law: '宜' },
            { code: 'PES-07', name: '防水和防潮措施', law: '宜' },
            { code: 'PES-08', name: '温湿度控制', law: '宜' },
            { code: 'PES-09', name: '电力供应保障', law: '宜' },
            { code: 'PES-10', name: '电磁防护', law: '宜' }
        ]
    },
    {
        key: 'ncs', name: '网络和通信安全', short: '网络通信', items: [
            { code: 'NCS-01', name: '使用国家密码主管部门认可的密码算法（国密算法优先）', law: '应' },
            { code: 'NCS-02', name: '密码技术应用合规（正确使用，未 misuse）', law: '应' },
            { code: 'NCS-03', name: '采用通过商用密码认证的密码产品（网络通信场景，GB/T 37092 三级及以上）', law: '应' },
            { code: 'NCS-04', name: '通信双方身份鉴别（如 TLCP 双向认证）', law: '应' },
            { code: 'NCS-05', name: '通信数据保密性（传输加密）', law: '应' },
            { code: 'NCS-06', name: '通信数据完整性（MAC/签名校验）', law: '应' },
            { code: 'NCS-07', name: '抗抵赖（数字签名）', law: '宜' },
            { code: 'NCS-08', name: '集中管控通道安全（安全管理中心通信保护）', law: '宜' },
            { code: 'NCS-09', name: '边界访问控制信息完整性', law: '应' },
            { code: 'NCS-10', name: '外部接入设备安全接入认证（接入设备身份鉴别）', law: '宜' }
        ]
    },
    {
        key: 'dec', name: '设备和计算安全', short: '设备计算', items: [
            { code: 'DEC-01', name: '采用通过商用密码认证的密码产品（服务器密码机/安全网关等，GB/T 37092 三级及以上）', law: '应' },
            { code: 'DEC-02', name: '设备登录身份鉴别（口令/UKey/证书）', law: '应' },
            { code: 'DEC-03', name: '远程管理通道保密性（HTTPS/SSH/TLCP）', law: '应' },
            { code: 'DEC-04', name: '设备关键数据存储保密性', law: '宜' },
            { code: 'DEC-05', name: '设备关键数据存储完整性', law: '宜' },
            { code: 'DEC-06', name: '系统资源访问控制信息完整性', law: '应' },
            { code: 'DEC-07', name: '设备重要信息资源敏感标记完整性', law: '应' },
            { code: 'DEC-08', name: '日志记录完整性保护', law: '应' },
            { code: 'DEC-09', name: '设备侧密钥管理规范（生成/导入/更新/销毁）', law: '应' },
            { code: 'DEC-10', name: '可信时间源/时间戳应用', law: '宜' }
        ]
    },
    {
        key: 'app', name: '应用和数据安全', short: '应用数据', items: [
            { code: 'APP-01', name: '应用使用国家认可的密码算法', law: '应' },
            { code: 'APP-02', name: '应用密码技术应用合规', law: '应' },
            { code: 'APP-03', name: '应用采用通过认证的密码产品（GB/T 37092 三级及以上）', law: '应' },
            { code: 'APP-04', name: '应用用户身份鉴别（含敏感操作重鉴别）', law: '应' },
            { code: 'APP-05', name: '应用数据传输保密性', law: '应' },
            { code: 'APP-06', name: '应用数据传输完整性', law: '应' },
            { code: 'APP-07', name: '应用数据存储保密性（关键数据加密存储）', law: '应' },
            { code: 'APP-08', name: '应用数据存储完整性', law: '应' },
            { code: 'APP-09', name: '业务抗抵赖（交易/操作签名）', law: '应' },
            { code: 'APP-10', name: '敏感数据标记完整性', law: '应' },
            { code: 'APP-11', name: '应用密钥管理（全生命周期）', law: '应' },
            { code: 'APP-12', name: '应用访问控制信息完整性保护', law: '应' }
        ]
    },
    {
        key: 'mgmt', name: '管理制度', short: '管理制度', items: [
            { code: 'MGMT-01', name: '密码应用管理制度建立与发布', law: '应' },
            { code: 'MGMT-02', name: '密钥管理规则（密钥生命周期管理制度化）', law: '应' },
            { code: 'MGMT-03', name: '密码应用操作规程 / 实施文档', law: '应' },
            { code: 'MGMT-04', name: '制度落实与监督检查（定期修订/发布流程/执行记录留存）', law: '应' }
        ]
    },
    {
        key: 'person', name: '人员管理', short: '人员', items: [
            { code: 'PERSON-01', name: '人员配备（密码安全管理员等岗位职责）', law: '应' },
            { code: 'PERSON-02', name: '人员教育与培训（密码应用相关）', law: '应' },
            { code: 'PERSON-03', name: '人员考核（上岗与定期考核）', law: '应' },
            { code: 'PERSON-04', name: '密码从业人员管理', law: '应' }
        ]
    },
    {
        key: 'build', name: '建设管理', short: '建设', items: [
            { code: 'BUILD-01', name: '密码应用方案设计（方案论证/审核）', law: '应' },
            { code: 'BUILD-02', name: '密码产品选型与采购合规', law: '应' },
            { code: 'BUILD-03', name: '按密码应用方案实施建设（实施方案）', law: '应' },
            { code: 'BUILD-04', name: '上线前密码应用安全性评估（通过后方可正式运行）', law: '应' },
            { code: 'BUILD-05', name: '投运验收（含密码应用内容）', law: '宜' },
            { code: 'BUILD-06', name: '定期开展密码应用安全性评估及攻防对抗演习', law: '应' }
        ]
    },
    {
        key: 'ops', name: '运维管理', short: '运维', items: [
            { code: 'OPS-01', name: '密码设备运维管理（台账/巡检/维护）', law: '宜' },
            { code: 'OPS-02', name: '密钥管理与定期更换', law: '应' },
            { code: 'OPS-03', name: '密码应用应急预案与响应（应急策略与资源准备）', law: '应' },
            { code: 'OPS-04', name: '监控审计（密码设备与日志监控）', law: '宜' },
            { code: 'OPS-05', name: '变更管理（密码相关变更受控）', law: '宜' },
            { code: 'OPS-06', name: '备份恢复（含密钥备份恢复机制）', law: '宜' },
            { code: 'OPS-07', name: '密码应用安全事件及时处置', law: '应' },
            { code: 'OPS-08', name: '事件处置情况上报主管部门', law: '应' }
        ]
    }
];

// ---------- 各等级条目表注册与口径说明 ----------
var KP_LEVEL_TABLES = { 1: KP_DIMS_L1, 2: KP_DIMS_L2, 3: KP_DIMS, 4: KP_DIMS_L4 };

var KP_LEVEL_NOTES = {
    1: '一级条目表按 GB/T 39786-2021 附录A（表A.1）第一级要求结构整理',
    2: '二级条目表按 GB/T 39786-2021 附录A（表A.1）第二级要求结构整理',
    3: '三级条目表按公开常用口径整理',
    4: '四级条目表在三级公开口径基础上按附录A 第四级要求强化（宜→应并补入标准四级条目）'
};

// 结论档位区间（参考口径，非 GB/T 39786 正式结论规则）
var KP_GRADES = [
    { min: 90, name: '优' },
    { min: 80, name: '良' },
    { min: 60, name: '中' },
    { min: 0, name: '差' }
];

function kpDefaultW(item) { return item.law === '应' ? 2 : 1; }

// 取指定等级的维度条目表（各等级均为独立完整表，直接返回该等级全部条目）
function kpsDimsForLevel(level) {
    return KP_LEVEL_TABLES[level] || KP_DIMS;
}

function kpsItemsForLevel(level) {
    var out = [];
    kpsDimsForLevel(level).forEach(function (d) {
        d.items.forEach(function (it) {
            out.push({ dim: d, item: it });
        });
    });
    return out;
}

// ---------- 核心计算（与 DOM 解耦） ----------
// answers: { code: { v: 1|0.5|0, na: true, w: 权重 } }
// remedies: [ { code, measure, est } ] —— est 为弥补后预估分（0.5/1）
// items: 可选条目集覆盖（[{dim, item}, …] 形态，默认按等级取全量）——便于小表对拍测试
// 返回 { baseRate, rate, got, applicable, grade, dims, unanswered, remediedCount }
function kpsCompute(level, answers, remedies, items) {
    answers = answers || {};
    remedies = remedies || [];
    var remMap = {};
    remedies.forEach(function (r) { remMap[r.code] = r; });
    var list = items || kpsItemsForLevel(level);
    var dims = [], dimMap = {};
    list.forEach(function (entry) {
        var k = entry.dim.key;
        if (!dimMap[k]) {
            dimMap[k] = { key: k, name: entry.dim.name, short: entry.dim.short, got: 0, applicable: 0, count: 0 };
            dims.push(dimMap[k]);
        }
    });
    var got = 0, applicable = 0, unanswered = 0, remediedCount = 0;
    var gotBase = 0;
    list.forEach(function (entry) {
        var d = dimMap[entry.dim.key];
        var code = entry.item.code;
        var a = answers[code] || {};
        if (a.na) return; // 不适用：不计入分母与分子
        var w = (typeof a.w === 'number' && a.w > 0) ? a.w : kpDefaultW(entry.item);
        var v = (a.v === 0.5 || a.v === 1 || a.v === 0) ? a.v : 0;
        if (a.v === undefined) unanswered++;
        d.applicable += w;
        applicable += w;
        d.got += w * v;
        gotBase += w * v;
        d.count++;
        var rv = remMap[code];
        if (rv && (rv.est === 1 || rv.est === 0.5)) {
            remediedCount++;
            d.got += w * (rv.est - v);
            got += w * rv.est;
        } else {
            got += w * v;
        }
    });
    var rate = applicable > 0 ? got / applicable * 100 : 0;
    var baseRate = applicable > 0 ? gotBase / applicable * 100 : 0;
    dims.forEach(function (d) { d.rate = d.applicable > 0 ? d.got / d.applicable * 100 : 0; });
    var grade = KP_GRADES.filter(function (g) { return rate >= g.min; })[0] || KP_GRADES[KP_GRADES.length - 1];
    return {
        total: list.length,
        got: Math.round(got * 100) / 100,
        applicable: Math.round(applicable * 100) / 100,
        rate: Math.round(rate * 100) / 100,
        baseRate: Math.round(baseRate * 100) / 100,
        grade: grade.name,
        dims: dims,
        unanswered: unanswered,
        remediedCount: remediedCount
    };
}

// ---------- 页面交互 ----------
var KP_LS_PREFIX = 'kps-'; // localStorage key 前缀

function kpsGetLevel() {
    var el = document.querySelector('input[name="kps-level"]:checked');
    return el ? parseInt(el.value, 10) : 3;
}

function kpsLsKey(suffix) { return KP_LS_PREFIX + suffix + '-L' + kpsGetLevel(); }

function kpsLsGet(key, fallback) {
    try {
        var raw = localStorage.getItem(key);
        return raw ? JSON.parse(raw) : fallback;
    } catch (e) { return fallback; }
}

function kpsLsSet(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); } catch (e) { /* 隐私模式忽略 */ }
}

// 当前答案表（从 DOM 读取）
function kpsReadAnswers() {
    var answers = {};
    kpsItemsForLevel(kpsGetLevel()).forEach(function (entry) {
        var code = entry.item.code;
        var sel = document.querySelector('input[name="kps-v-' + code + '"]:checked');
        var wIn = document.getElementById('kps-w-' + code);
        var a = {};
        if (sel) {
            if (sel.value === 'na') a.na = true;
            else a.v = parseFloat(sel.value);
        }
        if (wIn && parseFloat(wIn.value) > 0) a.w = parseFloat(wIn.value);
        if (Object.keys(a).length) answers[code] = a;
    });
    return answers;
}

var kpsRemedies = []; // [{code, measure, est}]

function kpsLevelChanged() {
    // 等级切换：重挂条目表并恢复该等级已存答案
    kpsRemedies = kpsLsGet(kpsLsKey('rem'), []);
    kpsBuildTable();
    kpsRestoreAnswers();
    kpsRenderRemedies();
    kpsCalc();
    kpsLsSet('kps-level', kpsGetLevel());
}

function kpsBuildTable() {
    var level = kpsGetLevel();
    var wrap = document.getElementById('kps-table-wrap');
    var noteEl = document.getElementById('kps-level-note');
    var total = kpsItemsForLevel(level).length;
    noteEl.style.display = '';
    noteEl.textContent = KP_LEVEL_NOTES[level] + '（共 ' + total +
        ' 条，参考口径）；条目名称与应/宜/可强度为公开资料整理，正式测评以 GB/T 39786-2021 标准原文与测评机构口径为准。';
    var html = '<table class="query-table"><thead><tr><th>维度</th><th>编码</th><th>测评单元条目</th><th>要求强度</th><th>权重</th><th>打分</th></tr></thead><tbody>';
    kpsDimsForLevel(level).forEach(function (d) {
        var rows = d.items;
        if (!rows.length) return;
        rows.forEach(function (it, i) {
            html += '<tr>' +
                (i === 0 ? '<td rowspan="' + rows.length + '" style="font-weight:bold;">' + d.name + '</td>' : '') +
                '<td>' + it.code + '</td>' +
                '<td>' + it.name + '</td>' +
                '<td>' + it.law + '</td>' +
                '<td><input type="number" id="kps-w-' + it.code + '" min="0.5" step="0.5" value="' + kpDefaultW(it) + '" style="width:52px;" onchange="kpsCalc()"></td>' +
                '<td>' +
                '<label style="margin-right:8px;"><input type="radio" name="kps-v-' + it.code + '" value="1" onchange="kpsCalc()">符合</label>' +
                '<label style="margin-right:8px;"><input type="radio" name="kps-v-' + it.code + '" value="0.5" onchange="kpsCalc()">部分符合</label>' +
                '<label style="margin-right:8px;"><input type="radio" name="kps-v-' + it.code + '" value="0" onchange="kpsCalc()">不符合</label>' +
                '<label><input type="radio" name="kps-v-' + it.code + '" value="na" onchange="kpsCalc()">不适用</label>' +
                '</td></tr>';
        });
    });
    html += '</tbody></table>';
    wrap.innerHTML = html;
}

// 恢复该等级已保存答案到表单
function kpsRestoreAnswers() {
    var answers = kpsLsGet(kpsLsKey('ans'), {});
    kpsItemsForLevel(kpsGetLevel()).forEach(function (entry) {
        var code = entry.item.code;
        var a = answers[code];
        var wIn = document.getElementById('kps-w-' + code);
        if (a && wIn && typeof a.w === 'number' && a.w > 0) wIn.value = a.w;
        var sel = a ? document.querySelector('input[name="kps-v-' + code + '"][value="' + (a.na ? 'na' : String(a.v)) + '"]') : null;
        if (sel) sel.checked = true;
    });
}

function kpsCalc() {
    var answers = kpsReadAnswers();
    var sum = kpsCompute(kpsGetLevel(), answers, kpsRemedies);
    kpsLsSet(kpsLsKey('ans'), answers);
    kpsRenderSummary(sum);
    kpsDrawRadar(sum);
    // 弥补下拉框只列不符合/部分符合且未弥补的条目
    kpsRefreshRemedySelect(answers, sum);
    return sum;
}

function kpsRenderSummary(sum) {
    var el = document.getElementById('kps-summary');
    var dimRows = sum.dims.filter(function (d) { return d.count > 0 || d.applicable > 0; }).map(function (d) {
        return '<tr><td>' + d.name + '</td><td>' + d.count + '</td><td>' + d.applicable + '</td><td>' + d.got + '</td><td>' +
            d.rate.toFixed(1) + '%</td></tr>';
    }).join('');
    var remedTxt = sum.remediedCount > 0 ?
        '（含弥补：基线得分率 ' + sum.baseRate.toFixed(2) + '% → 弥补后 ' + sum.rate.toFixed(2) + '%，弥补 ' + sum.remediedCount + ' 项）' : '';
    el.innerHTML =
        '<div style="font-size:16px;margin-bottom:6px;">总得分率：<b style="color:#1971c2;">' + sum.rate.toFixed(2) + '%</b>' +
        '　结论档位：<b style="color:#1971c2;">' + sum.grade + '</b>' +
        '　<span style="color:#868e96;font-size:12px;">（得分 ' + sum.got + ' / 适用分值 ' + sum.applicable + '；档位区间 优≥90 / 良≥80 / 中≥60 / 差<60，参考口径）</span></div>' +
        (remedTxt ? '<div style="font-size:12px;color:#2b8a3e;margin-bottom:4px;">' + remedTxt + '</div>' : '') +
        (sum.unanswered > 0 ? '<div style="font-size:12px;color:#e8590c;margin-bottom:4px;">⚠️ 尚有 ' + sum.unanswered + ' 条未打分（按不符合计入分母）</div>' : '') +
        '<table class="query-table"><thead><tr><th>维度</th><th>条目数</th><th>适用分值</th><th>得分</th><th>得分率</th></tr></thead><tbody>' +
        dimRows + '</tbody></table>';
}

// ---------- 雷达图（canvas 手绘） ----------
function kpsDrawRadar(sum) {
    var cv = document.getElementById('kps-radar');
    var ctx = cv.getContext('2d');
    var W = cv.width, H = cv.height;
    ctx.clearRect(0, 0, W, H);
    var cx = W / 2, cy = H / 2 + 6;
    var R = Math.min(W, H) / 2 - 42;
    var dims = sum.dims;
    var n = dims.length;
    // 背景网格（25/50/75/100%）
    ctx.strokeStyle = '#dee2e6';
    ctx.lineWidth = 1;
    for (var ring = 1; ring <= 4; ring++) {
        ctx.beginPath();
        for (var i = 0; i <= n; i++) {
            var ang = -Math.PI / 2 + i * 2 * Math.PI / n;
            var r = R * ring / 4;
            var x = cx + Math.cos(ang) * r, y = cy + Math.sin(ang) * r;
            if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        ctx.stroke();
    }
    // 轴线与标签
    ctx.font = '12px sans-serif';
    dims.forEach(function (d, i) {
        var ang = -Math.PI / 2 + i * 2 * Math.PI / n;
        var x = cx + Math.cos(ang) * R, y = cy + Math.sin(ang) * R;
        ctx.strokeStyle = '#ced4da';
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(x, y);
        ctx.stroke();
        ctx.fillStyle = '#495057';
        var lx = cx + Math.cos(ang) * (R + 22), ly = cy + Math.sin(ang) * (R + 16);
        ctx.textAlign = 'center';
        ctx.fillText(d.short, lx, ly);
        ctx.fillStyle = '#1971c2';
        ctx.fillText(d.rate.toFixed(0) + '%', lx, ly + 13);
    });
    // 数据多边形
    ctx.beginPath();
    dims.forEach(function (d, i) {
        var ang = -Math.PI / 2 + i * 2 * Math.PI / n;
        var r = R * Math.max(0, Math.min(100, d.rate)) / 100;
        var x = cx + Math.cos(ang) * r, y = cy + Math.sin(ang) * r;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.closePath();
    ctx.fillStyle = 'rgba(25,113,194,0.18)';
    ctx.fill();
    ctx.strokeStyle = '#1971c2';
    ctx.lineWidth = 2;
    ctx.stroke();
}

// ---------- 分数弥补 ----------
function kpsRefreshRemedySelect(answers, sum) {
    var sel = document.getElementById('kps-rem-item');
    if (!sel) return;
    var cur = sel.value;
    var opts = '';
    kpsItemsForLevel(kpsGetLevel()).forEach(function (entry) {
        var code = entry.item.code;
        var a = answers[code];
        if (!a || a.na) return;
        if (a.v !== 0 && a.v !== 0.5) return;
        var remedied = kpsRemedies.some(function (r) { return r.code === code; });
        if (remedied) return;
        opts += '<option value="' + code + '">' + code + ' ' + entry.item.name + '（当前 ' + a.v + '）</option>';
    });
    sel.innerHTML = '<option value="">— 选择不符合/部分符合条目 —</option>' + opts;
    if (cur && opts.indexOf('value="' + cur + '"') >= 0) sel.value = cur;
}

function kpsAddRemedy() {
    var sel = document.getElementById('kps-rem-item');
    var measure = document.getElementById('kps-rem-measure').value.trim();
    var est = parseFloat(document.getElementById('kps-rem-est').value);
    if (!sel.value) { showNotification('请选择要弥补的条目'); return; }
    if (!measure) { showNotification('请填写整改措施'); return; }
    if (est !== 0.5 && est !== 1) { showNotification('弥补后预估分只能为 0.5 或 1'); return; }
    kpsRemedies.push({ code: sel.value, measure: measure, est: est });
    document.getElementById('kps-rem-measure').value = '';
    kpsLsSet(kpsLsKey('rem'), kpsRemedies);
    kpsRenderRemedies();
    kpsCalc();
    showNotification('已记录弥补措施');
}

function kpsDelRemedy(idx) {
    kpsRemedies.splice(idx, 1);
    kpsLsSet(kpsLsKey('rem'), kpsRemedies);
    kpsRenderRemedies();
    kpsCalc();
}

function kpsRenderRemedies() {
    var el = document.getElementById('kps-rem-list');
    if (!kpsRemedies.length) {
        el.innerHTML = '<div style="color:#868e96;">暂无弥补记录</div>';
        return;
    }
    var itemMap = {};
    kpsItemsForLevel(kpsGetLevel()).forEach(function (e) { itemMap[e.item.code] = e.item; });
    var html = '<table class="query-table"><thead><tr><th>#</th><th>条目</th><th>整改措施</th><th>预估分</th><th>操作</th></tr></thead><tbody>';
    kpsRemedies.forEach(function (r, i) {
        var it = itemMap[r.code];
        html += '<tr><td>' + (i + 1) + '</td><td>' + r.code + ' ' + (it ? it.name : '（不在当前等级条目内）') +
            '</td><td>' + String(r.measure).replace(/</g, '&lt;') + '</td><td>' + r.est + '</td>' +
            '<td><button type="button" class="btn btn-secondary" onclick="kpsDelRemedy(' + i + ')">删除</button></td></tr>';
    });
    html += '</tbody></table>';
    el.innerHTML = html;
}

// ---------- 导出 ----------
function kpsExportJson() {
    var answers = kpsReadAnswers();
    var sum = kpsCompute(kpsGetLevel(), answers, kpsRemedies);
    var out = {
        standard: 'GB/T 39786-2021（参考口径）',
        level: kpsGetLevel(),
        time: new Date().toISOString(),
        answers: answers,
        remedies: kpsRemedies,
        summary: sum
    };
    kpDownload('密评评估表-L' + kpsGetLevel() + '.json', JSON.stringify(out, null, 2));
}

function kpsExportCsv() {
    var answers = kpsReadAnswers();
    var sum = kpsCompute(kpsGetLevel(), answers, kpsRemedies);
    var remMap = {};
    kpsRemedies.forEach(function (r) { remMap[r.code] = r; });
    var lines = ['维度,编码,测评单元条目,要求强度,权重,打分,是否适用,得分,弥补后预估'];
    kpsItemsForLevel(kpsGetLevel()).forEach(function (entry) {
        var it = entry.item, code = it.code, a = answers[code] || {};
        var w = (typeof a.w === 'number' && a.w > 0) ? a.w : kpDefaultW(it);
        var v = (a.v === 0.5 || a.v === 1 || a.v === 0) ? a.v : (a.na ? '' : 0);
        var na = a.na ? '不适用' : '适用';
        var score = a.na ? '' : (w * v);
        var est = remMap[code] ? remMap[code].est : '';
        function esc(s) { return '"' + String(s).replace(/"/g, '""') + '"'; }
        lines.push([entry.dim.name, code, esc(it.name), it.law, w, v === '' ? '未打分' : v, na, score, est].join(','));
    });
    lines.push('');
    lines.push('总得分率,' + sum.rate.toFixed(2) + '%,结论档位,' + sum.grade + ',（参考口径）');
    kpDownload('密评结果-L' + kpsGetLevel() + '.csv', lines.join('\n'));
}

function kpDownload(name, text) {
    var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { window.URL.revokeObjectURL(url); }, 1000);
}

// 清空当前等级打分（保留弥补记录？一并清空，需确认）
function kpsReset() {
    if (!window.confirm('确认清空当前等级的全部打分与弥补记录？')) return;
    kpsRemedies = [];
    kpsLsSet(kpsLsKey('ans'), {});
    kpsLsSet(kpsLsKey('rem'), []);
    kpsBuildTable();
    kpsRenderRemedies();
    kpsCalc();
    showNotification('已清空');
}

// 初始化：恢复上次等级与数据
function kpsInit() {
    var saved = 3;
    try {
        var raw = localStorage.getItem('kps-level');
        if (raw) saved = JSON.parse(raw);
    } catch (e) { /* 忽略 */ }
    var radio = document.querySelector('input[name="kps-level"][value="' + saved + '"]');
    if (radio) radio.checked = true;
    kpsLevelChanged();
}

// Node 对拍出口（页面内不生效）
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        KP_DIMS: KP_DIMS,
        KP_LEVEL_TABLES: KP_LEVEL_TABLES,
        KP_LEVEL_NOTES: KP_LEVEL_NOTES,
        KP_GRADES: KP_GRADES,
        kpsDimsForLevel: kpsDimsForLevel,
        kpsItemsForLevel: kpsItemsForLevel,
        kpsCompute: kpsCompute,
        kpDefaultW: kpDefaultW
    };
}

// 页面初始化：脚本置于 body 尾部，DOM 已就绪（Node require 环境无 document 跳过）
if (typeof document !== 'undefined' && document.getElementById('page-scoring')) {
    kpsInit();
}
