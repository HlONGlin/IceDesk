# IceDesk 完整产品需求清单（Requirements Specification）

> 本文档定义 **IceDesk**（IceFlow 桌面版）的全部功能性需求（FR）与非功能性需求（NFR）。
> - **P0**：首发 MVP 必须 100% 实现并通过自动化与手工验收
> - **P1**：完整桌面体验（参考 v2rayN 核心高频功能与 IceFlow 特色功能），要求在一键生成流程中同步落地
> - **P2**：进阶增强功能，架构需预留扩展点，条件允许时在最终 Milestone 补齐

---

## 1. 产品定位与核心目标

| 维度 | 目标定义 |
| :--- | :--- |
| 产品名称 | **IceDesk**（品牌副标：`IceFlow Desktop`） |
| 代理内核 | 仅使用 **Mihomo（Clash Meta）**（最低基线 `v1.19.x`），通过 Tauri Sidecar 管理生命周期，通过本地 Named Pipe / Loopback External Controller（带随机 Bearer Secret）通信 |
| 布局范式 | 完全参考 **v2rayN（v7 桌面版）**：顶部菜单栏 + 可变分栏主工作区（左侧/上方节点表格 + 右侧/下方日志/策略组/实时连接多标签页）+ 底部全局状态控制栏 + 系统托盘 |
| 视觉风格 | 高度贴近 **IceFlow**：浅蓝/薄荷绿/樱花粉/蜜桃橙/曜石黑 5 套主题、OLED 纯黑深色模式、iOS 风格圆角卡片/胶囊/开关、统一 `IceRadius` 与 `IceFlowMotion` |
| 目标平台 | Tauri v2 跨平台架构；**Windows 10/11（x64 / arm64）首发完整支持**；预留 macOS & Linux 平台适配层（Trait） |
| 数据互通 | 完整兼容 **IceFlow Android** 的 `BackupDocument v1` JSON 导入导出及 `iceflow://`、`clash://`、`v2rayn://`、`sing-box://` 深链接 |

---

## 2. 功能性需求清单（Functional Requirements）

### 2.1 主工作台布局与导航（参考 v2rayN MainWindow）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-UI-01` | P0 | 顶部菜单栏（Menu Bar） | 提供完整 v2rayN 风格顶栏菜单：**服务器**、**订阅分组**、**设置**、**重载**、**帮助**、**退出**；顶栏最右侧内置 IceFlow 快捷控制区（主题色块下拉切换、明暗模式快捷切换按钮、检查更新徽标提示）。 |
| `FR-UI-02` | P0 | 主工作区可拖拽分栏 | 主区域由 **主面板（节点工作区）** 与 **副面板（多标签监控区）** 组成；支持用户自由切换布局模式：**左右分栏（默认）**、**上下分栏**、**仅显示主面板（折叠副面板）**；中间具备可拖拽分割条，分栏比例与窗口尺寸/位置持久化保存。 |
| `FR-UI-03` | P0 | 底部全局状态控制栏（Status Bar） | 固定在窗口底部，从左至右依次展示与控制：<br>1. **入站信息**：`Mixed/SOCKS5/HTTP` 本地监听端口与 `LAN` 状态（点击可一键复制终端代理命令 `set http_proxy=...` / `$env:HTTP_PROXY=...`）<br>2. **TUN 模式开关**：iOS 风格 ToggleSwitch，显示开启/关闭/需提权状态<br>3. **系统代理模式下拉**：`清除系统代理` / `自动配置系统代理` / `不改变系统代理` / `PAC 模式`<br>4. **路由模式 / 规则集下拉**：快速切换当前激活的路由方案（如绕过大陆、全局代理、全局直连、自定义规则集）<br>5. **当前节点与运行态**：活动节点名称、核心运行状态指示点、可选出口公网 IP 展示<br>6. **实时速率监控**：代理流量 `↑/↓` 与直连流量 `↑/↓`（每秒刷新）。 |
| `FR-UI-04` | P0 | 系统托盘（System Tray） | 应用启动即驻留系统托盘，左键切换主窗口，图标随核心、系统代理及 TUN 状态变化。Windows 右键菜单依次显示路由、分组和配置项，切换分组后可在同一菜单中选择该组节点。菜单还支持清除或自动配置系统代理、保持当前系统代理、导入、订阅更新、终端代理命令、核心管理、开机自启及退出。PAC 和 TUN 由主窗口控制。 |
| `FR-UI-05` | P0 | 单实例与窗口恢复 | 重复启动程序时自动唤醒已运行的 IceDesk 窗口并置顶，不产生多开冲突；支持通过 DeepLink 参数拉起已运行实例并弹出导入确认框。 |
| `FR-UI-06` | P1 | 全局快捷键 | 支持在设置中自定义全局热键（Windows 原生注册）：切换系统代理、切换 TUN 模式、切换路由模式、显示/隐藏主窗口、重载核心、清除系统代理。 |

---

### 2.2 节点管理与主面板表格（参考 v2rayN ProfilesView + IceFlow 节点能力）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-NODE-01` | P0 | 分组标签栏（Group Pills） | 位于节点表格顶部，以 IceFlow 圆润胶囊标签展示：**全部** + 所有 **本地分组** + 所有 **订阅分组**（带节点数量徽标与订阅流量/过期提示 Tooltip）；支持拖拽调整分组排序；支持右键菜单（编辑分组、新建分组、更新该订阅、删除分组）及左侧快捷 `+` / 编辑图标按钮。 |
| `FR-NODE-02` | P0 | 表格快捷工具条 | 与分组栏联动，提供：实时搜索过滤框（按名称/地址/协议/分组筛选）、自适应列宽按钮、一键快速真连接测速（⚡）、综合测速（延迟+下载速度）、当前组排序方式切换（原始/按名称/按延迟）。 |
| `FR-NODE-03` | P0 | 节点虚拟化数据表格 | 支持万级节点流畅渲染（虚拟滚动）；支持行号显示、单选/多选（`Ctrl`/`Shift`）、列宽拖拽、列显示/隐藏配置、点击列头排序；双击打开节点编辑，按 `Enter` 设为活动节点并立即生效。<br>**标准列清单**：<br>`# 行号`、`协议类型`（彩色胶囊芯片）、`别名/备注`（活动节点左侧显示 IceFlow 主题色圆点 + `活动中` 胶囊徽标）、`服务器地址`、`端口`、`传输协议`、`TLS/安全层`、`所属分组`、`延迟(ms)`（语义色：`≤50ms` 绿、`≤150ms` 橙、`>150ms/超时` 红）、`测试速度(MB/s)`、`出口 IP / 地区`、`今日上/下行`、`总计上/下行`。 |
| `FR-NODE-04` | P0 | 节点表格右键菜单与快捷键 | 完整对齐 v2rayN 高频右键操作：<br>- 设为活动服务器（`Enter`）<br>- 编辑节点（`Ctrl+D`）、克隆节点、删除选中节点（`Delete`/`Backspace`）<br>- 去重（按协议+地址+端口+核心凭证）、移除无效测速结果节点<br>- TCPing 测试（`Ctrl+O`）、真连接延迟测试（`Ctrl+R`）、下载测速（`Ctrl+T`）、出口 IP 检测、按测速结果排序<br>- 移动到指定分组、排序微调（置顶 `T` / 上移 `U` / 下移 `D` / 置底 `B`）、全选（`Ctrl+A`）<br>- 分享二维码（`Ctrl+F`）、复制分享链接（`Ctrl+C`）、复制 Base64 订阅内容、导出当前节点 Mihomo YAML 配置（文件/剪贴板）<br>- 从选中节点快速创建 **代理链节点** 或 **负载均衡策略组**。 |
| `FR-NODE-05` | P0 | 多渠道节点导入（含导入确认） | 支持以下导入方式，且外部导入（剪贴板批量/文件/深链接）遵循 IceFlow 安全规范——先展示**导入预览确认弹窗**（解析条数、协议分布、目标分组），确认后再写入、不自动切换活动节点：<br>1. 剪贴板导入（`Ctrl+V`，支持单条链接、多行链接、Base64 订阅、Clash YAML）<br>2. 屏幕二维码扫描（`Ctrl+S`，截图识别屏幕上二维码）<br>3. 本地图片二维码识别<br>4. 本地配置文件导入（`.yaml` / `.yml` / `.json` / `.txt`，上限 4 MiB）<br>5. URL Scheme 深链接导入（`iceflow://`、`icedesk://`、`clash://`、`v2rayn://`、`sing-box://` 及 18 种节点 URI Scheme）。 |
| `FR-NODE-06` | P0 | 14 协议手动添加与可视化编辑 | 完整覆盖 IceFlow `Protocol` 枚举及 Mihomo 支持协议：<br>`VMess`、`VLESS`（含 Reality / XHTTP / X25519MLKEM768 / Vision）、`Trojan`、`Shadowsocks`（含插件）、`Hysteria`、`Hysteria2`、`TUIC`（v4/v5）、`WireGuard`、`ShadowsocksR`、`HTTP`、`SOCKS5`、`Mieru`、`AnyTLS`、`Sudoku`。<br>节点编辑器提供**结构化表单视图**与**高级 Clash YAML/JSON 原文预览/编辑视图**双向切换，并包含字段实时校验。 |
| `FR-NODE-07` | P1 | 代理链（Chain）与负载均衡（Balance）合成节点 | 延续 IceFlow `ProxyComposition` 与 v2rayN 策略组/代理链能力：<br>- 支持在分组级别配置 `frontNodeId`（前置节点）与 `landingNodeId`（落地节点）<br>- 支持创建独立的 **链式代理节点**（多跳 `dialer-proxy`）与 **负载均衡策略组节点**（`round-robin`、`consistent-hashing`、`sticky-sessions` 及 Mihomo 原生 `url-test`、`fallback`、`select`）<br>- 支持按地区自动生成策略组（如香港/日本/美国/新加坡）。 |
| `FR-NODE-08` | P1 | 节点分享与导出 | 支持单节点/多节点导出为标准分享 URI、二维码弹窗（支持保存 PNG/复制图片）、导出完整 Mihomo YAML 配置文件，以及将原始 Clash 完整配置节点（`Custom Config`）原样托管给 Mihomo 运行。 |

---

### 2.3 订阅与分组管理（参考 v2rayN SubSetting + IceFlow Group）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-SUB-01` | P0 | 订阅分组 CRUD | 支持新建、编辑、删除、启用/禁用订阅；字段包含：分组名称、订阅 URL（默认要求 HTTPS，可选显式允许 HTTP 用于内网测试）、自动更新间隔（0~720 小时，0 为关闭）、自定义 User-Agent（默认模拟 Clash/Mihomo UA 以获取完整 YAML）、筛选正则（包含/排除关键词）、分组默认排序、前置/落地节点、分组负载均衡配置。 |
| `FR-SUB-02` | P0 | 订阅解析与流量信息展示 | 自动识别并解析 Clash YAML（完整保留 `clashConfig` 原生字段，不丢失高级选项）、Base64 分享链接列表、明文分享链接列表、SIP008 JSON；解析 HTTP 响应头 `subscription-userinfo`（`upload`, `download`, `total`, `expire`）并在分组详情/Tooltip 中可视化展示剩余流量进度条与到期日。 |
| `FR-SUB-03` | P0 | 订阅更新策略 | 顶栏提供 4 种更新模式（对齐 v2rayN）：<br>- 更新全部订阅（不通过代理 / 通过当前代理）<br>- 更新当前分组订阅（不通过代理 / 通过当前代理）<br>更新时保留该订阅组内用户手动添加的节点（`manuallyAdded = true`），并支持按历史流量/延迟智能继承选中态。 |
| `FR-SUB-04` | P1 | 定时后台自动更新 | 根据各订阅 `updateIntervalHours` 在后台静默检查并刷新订阅，更新结果写入运行日志并在必要时无感重载。 |

---

### 2.4 副面板：日志、Mihomo 策略组与实时连接（参考 v2rayN 右侧/下方三联 Tab）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-MON-01` | P0 | 运行日志面板（Logs / MsgView） | 汇总显示 IceDesk 应用事件日志与 Mihomo 内核实时日志（对接 Mihomo `/logs` WebSocket + Rust 日志流）；支持关键词搜索过滤、日志级别筛选（Debug/Info/Warning/Error）、复制选中/复制全部、清空、自动刷新开关、自动滚动到底部开关；支持查看历史日志文件目录与按保留天数自动清理（默认 3 天）。 |
| `FR-MON-02` | P0 | Mihomo 策略组面板（Proxies / ClashProxiesView） | 直接对接 Mihomo External Controller `/proxies` 与 `/configs`：<br>- 顶部栏：规则模式切换（`Rule` / `Global` / `Direct`）、节点排序（默认 / 名称 / 延迟）、刷新按钮、当前策略组一键测速按钮、自动刷新开关<br>- 左侧列表：所有策略组卡片（显示组名、策略类型 `Selector/URLTest/Fallback/LoadBalance`、当前选中出口）<br>- 右侧网格：该策略组下全部节点（采用 IceFlow 圆角卡片风格，左侧主题色竖条指示活动节点，右下角显示协议类型与语义色延迟，单击切换出口，右键单独测速）。 |
| `FR-MON-03` | P0 | 实时连接监控（Connections / ClashConnectionsView） | 直接对接 Mihomo `/connections` WebSocket：<br>- 顶部栏：主机/进程/规则过滤框、一键断开全部连接按钮、自适应列宽、暂停/自动刷新开关、当前活跃连接数与总上传/下载汇总<br>- 连接列表表格：主机（Host:Port）、代理链（Chains）、命中规则（Rule & Payload）、网络类型（TCP/UDP）、入站类型、进程名（ProcessPath，桌面端支持 `find-process-mode: strict`）、上传/下载字节、连接持续时间；右键支持断开单条连接、复制 Host、快速将 Host 加入直连/代理/阻止规则！ |

---

### 2.5 Mihomo 内核管理、测速与网络控制

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-CORE-01` | P0 | Mihomo Sidecar 生命周期管理 | 内置或自动引导下载 Mihomo 正式二进制（`mihomo-windows-amd64.exe` 等）；启动前动态生成并校验完整运行配置 `runtime-config.yaml`；分配空闲或固定本地 External Controller 端口 + 随机 Bearer Token；支持平滑热重载（优先通过 `PUT /configs?force=true` 热加载，必要时重启进程）；异常退出自动检测并在日志与状态栏清晰告警。 |
| `FR-CORE-02` | P0 | 本地入站监听（Mixed / SOCKS5 / HTTP） | 默认开启本地监听（对齐 IceFlow 与 v2rayN 习惯：支持 Mixed 端口或独立 SOCKS5 端口默认 `10808` + HTTP 端口默认 `10809`）；支持开启 UDP 转发、域名嗅探（Sniffing）、允许局域网连接（Allow LAN，开启 LAN 时强制校验或建议开启用户名/密码鉴权，延续 IceFlow 安全要求）。 |
| `FR-CORE-03` | P0 | Windows 系统代理控制 | 支持 4 种系统代理状态（完全对应 v2rayN）：<br>1. `清除系统代理`：关闭 `ProxyEnable` 并刷新 WinINET<br>2. `自动配置系统代理`：写入 `ProxyServer=127.0.0.1:<port>` 与 `ProxyOverride`（绕过列表）并刷新 WinINET<br>3. `不改变系统代理`：保持系统现有设置不动<br>4. `PAC 模式`：本地启动轻量 HTTP PAC 服务并设置 `AutoConfigURL`。<br>支持自定义绕过地址列表、是否跳过本地地址；程序退出时自动按配置还原系统代理。 |
| `FR-CORE-04` | P0 | TUN 模式（虚拟网卡接管） | 通过 Mihomo 原生 TUN 配置接管全局系统流量：<br>- 支持选择协议栈（`system` / `gvisor` / `mixed`）、MTU（1280~1500，默认 1500）、Auto Route、Strict Route、DNS Hijack（`any:53`）、IPv6 开关<br>- Windows 下自动检测 `wintun.dll` 与管理员权限；若当前非管理员权限，一键提供 **“以管理员身份重启并启用 TUN”**（UAC 提权）流程（P2 阶段可扩展为 Windows Service 后台提权免 UAC）。 |
| `FR-CORE-05` | P0 | 测速引擎（TCPing / 真连接延迟 / 吞吐测速 / IP 检测） | 完整覆盖 v2rayN 四类测速能力：<br>1. **TCPing**：Rust 异步并发 TCP 握手耗时测试（不启动内核，极快）<br>2. **真连接延迟（Real Delay）**：通过 Mihomo 临时测试实例或内置 Delay API 访问可配置测速 URL（默认 `https://www.google.com/generate_204`），支持自定义并发数与超时<br>3. **下载测速**：经代理通道拉取可配置测速文件计算平均吞吐速度（MB/s）<br>4. **出口公网 IP 检测**：经选中节点查询可配置 IP API（展示国家/地区旗帜 + IP，支持一键复制）。 |
| `FR-CORE-06` | P1 | 流量统计持久化 | 实时记录每个节点的 **今日上传/下载** 与 **总计上传/下载**（跨日自动归零今日统计），存入本地 SQLite 数据库；菜单支持一键清除统计数据。 |
| `FR-CORE-07` | P1 | 内核与 Geo 资源更新 | 在设置/帮助中支持查看当前 Mihomo 版本、GeoIP/GeoSite/MMDB 文件版本与更新时间；支持一键检查并下载更新 Mihomo 内核二进制与 Geo 数据库（支持配置自定义镜像源，如 ghproxy/jsdelivr，方便国内用户）。 |
| `FR-CORE-08` | P1 | Windows 专属网络辅助 | 顶部设置菜单提供 **以管理员身份重启** 与 **UWP 应用回环豁免（CheckNetIsolation）** 快捷工具弹窗（支持勾选/一键豁免 Microsoft Store / Edge / UWP 应用）。 |

---

### 2.6 路由规则与 DNS 配置（参考 v2rayN Routing/DNS + IceFlow 规则体系）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-ROUTE-01` | P0 | 多套路由方案管理 | 支持创建、编辑、复制、删除、排序多套路由方案（内置预设：`绕过大陆（默认）`、`全局代理`、`全局直连`、`黑名单模式`；可选区域预设：中国/俄罗斯/伊朗），并在底部状态栏实时一键切换。 |
| `FR-ROUTE-02` | P0 | 可视化路由规则编辑器 | 单套方案内支持多条有序规则（支持拖拽调序、启用/禁用开关、搜索、批量导入/导出 JSON & Clash YAML）；单条规则字段完全兼容 IceFlow `RoutingRule` 并扩展桌面进程匹配：<br>- 匹配条件：`domains`（`full:`/`domain:`/`keyword:`/`regexp:`/`geosite:`）、`ips`（IP/CIDR/`geoip:`）、`port`、`source`、`sourcePort`、`network`（tcp/udp）、`processName`（桌面端进程名/路径分流，如 `chrome.exe`）<br>- 动作/出口：`PROXY`（默认代理）、`DIRECT`（直连）、`BLOCK`（阻止），或 **按规则指定具体节点/分组出口**（`outboundTargetId`：`node:<id>` / `group:<id>`）。 |
| `FR-ROUTE-03` | P1 | 远程规则集管理（Remote Rule Sets） | 兼容 IceFlow `RemoteRoutingRuleSet`（`DOMAIN_LIST` / `IP_LIST` / `CLASH_CLASSICAL` / `CLASH_DOMAIN` / `CLASH_IPCIDR`）及 Mihomo 原生 `rule-providers`（MRS/YAML/TEXT），支持定时自动更新与手动刷新。 |
| `FR-DNS-01` | P0 | DNS 分流与高级设置 | 对齐 v2rayN DNS 窗口与 IceFlow DNS 配置：<br>- **基础 DNS**：国内直连 DNS（默认 `223.5.5.5` / DoH）、远程代理 DNS（默认 `1.1.1.1` / DoH）、Bootstrap / Proxy-Server-Nameserver、IPv6 开关<br>- **高级 DNS**：Fake-IP 开关与网段配置（`198.18.0.1/16`、`fc00::/18`）、Fake-IP Filter 过滤列表、自定义 Hosts 映射、使用系统 Hosts<br>- **自定义 Mihomo DNS YAML**：允许高级用户开启自定义 DNS 配置段直写覆盖。 |
| `FR-TPL-01` | P1 | 完整配置模板与 YAML 覆写（Merge / Override） | 允许高级用户查看当前生成的完整 Mihomo YAML，或编写 YAML Merge 覆写模板（如自定义 `sniffer`、`geox-url`、`profile` 等）。 |

---

### 2.7 外观主题、本地化与备份互通（完全承袭 IceFlow）

| ID | 优先级 | 需求项 | 详细描述与验收标准 |
| :--- | :---: | :--- | :--- |
| `FR-THEME-01` | P0 | IceFlow 5 套主题 + 明暗模式 | 完整复刻 IceFlow 的 5 套官方主题：**浅蓝（默认）**、**薄荷绿**、**樱花粉**、**蜜桃橙**、**曜石黑**，配合 4 种夜间模式：**跟随系统**、**始终深色**、**始终浅色**、**定时自动（22:00–06:00）**；提供带双色圆环预览的 IceFlow 风格主题选择弹窗，所有主题切换实时生效且不断开代理连接。 |
| `FR-THEME-02` | P0 | 字号缩放与多语言（i18n） | 支持字号调节（小 `100%` / 中 `108%` / 大 `118%`，桌面端微调比例确保表格不溢出）与界面语言切换：**简体中文（zh-CN，默认）**、**繁體中文（zh-TW）**、**English（en）**，切换即时生效且不断开连接。 |
| `FR-SYNC-01` | P0 | 备份与恢复（兼容 IceFlow v1） | 支持导出/导入标准 **IceFlow Backup v1 JSON**（`format: "IceFlow", version: 1`，上限 16 MiB），实现与 Android 端 IceFlow 节点、订阅、分组、路由规则、DNS、主题设定的双向迁移；同时支持桌面全量备份 ZIP（含桌面窗口布局、快捷键、多套路由方案与自定义模板）。 |
| `FR-APP-01` | P1 | 开机自启与自动更新 | 支持 Windows 开机自启（可配置启动后自动最小化到托盘）；支持启动静默检查 GitHub Releases 更新（可关闭），发现新版本时在顶栏显示醒目胶囊提示并支持查看更新日志与跳转/下载。 |

---

## 3. 非功能性需求清单（Non-Functional Requirements）

| ID | 类别 | 指标与要求 |
| :--- | :--- | :--- |
| `NFR-PERF-01` | 启动与内存 | 冷启动首屏可交互时间 `< 1.5s`；常态后台托盘运行时（含 WebView 休眠或最小化）前端+Rust 宿主内存占用目标 `< 80 MB`（不含 Mihomo 内核自身内存）；10,000 个节点列表滚动帧率稳定 `60 FPS`。 |
| `NFR-SEC-01` | 安全与凭据保护 | Mihomo External Controller 必须绑定 `127.0.0.1`（或本地 Named Pipe）并使用每次启动随机生成的 32 字节高熵 `secret`；禁止在日志或报错弹窗中打印节点密码、UUID、私钥或订阅 Token；导入 YAML 时防御 YAML Bomb（限制体积 ≤ 4 MiB、嵌套深度与别名数）。 |
| `NFR-REL-01` | 稳定性与断网防护 | 进程崩溃或收到 `SIGINT/SIGTERM/WM_QUERYENDSESSION` 时，必须同步执行清理钩子：清除已设置的 Windows 系统代理 + 终止 Mihomo 子进程；启动时检测残留孤儿 `mihomo` 进程与上次异常退出标记，自动恢复网络干净状态。 |
| `NFR-UX-01` | 交互反馈与无障碍 | 所有长耗时异步操作（订阅拉取、批量测速、TUN 切换、核心重载）均提供清晰的非阻塞进度条/浮层与可取消按钮；所有核心高频操作支持纯键盘快捷键；弹窗支持 `Esc` 关闭与焦点管理。 |
| `NFR-PORT-01` | 跨平台扩展性 | 所有 OS 强相关逻辑（系统代理、TUN 提权、开机自启、UWP 豁免、打开目录）统一封装在 Rust `platform` Trait 层下；Windows 为默认完整实现，macOS / Linux 提供可编译的存根或基础实现，保证代码结构清晰无散落的 `#[cfg(windows)]` 污染业务层。 |
| `NFR-TEST-01` | 自动化测试覆盖 | 核心解析器（14 协议 ShareLink + Clash YAML + DeepLink + BackupCodec）、Mihomo 配置映射器、规则引擎、存储层必须具备完整 Rust 单元测试；前端关键状态机与组件具备 Vitest 测试；构建流水线执行 `cargo test` + `tsc --noEmit` + `vitest` + `tauri build` 零告警通过。 |
