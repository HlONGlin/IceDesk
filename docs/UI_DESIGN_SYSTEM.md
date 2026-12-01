# IceDesk UI 设计系统与 v2rayN 布局融合规范

> **核心视觉策略**：**「v2rayN 的效率骨架 × IceFlow 的极简美学皮肤」**
> - **布局、信息密度、菜单路径、快捷键、表格列、状态栏控件**：100% 尊重 v2rayN 桌面用户的肌肉记忆。
> - **色彩、表面层级、圆角、阴影、控件形态、动效曲线、品牌图标**：100% 源自 IceFlow（`Color.kt`、`Theme.kt`、`Type.kt`、`Motion.kt`、`gen_icons.py`），并针对桌面端高分辨率大屏做克制的精致化适配。

---

## 1. 品牌标识与图标规范

承袭 IceFlow `dev/tools/gen_icons.py` 的品牌基因：
- **品牌色板**：
  - 深蓝主色（Deep Blue）：`#1E3A8A`
  - 冰川亮蓝（Light Blue / Flow）：`#3B82F6`
  - 活力橙点缀（Accent Orange）：`#FF6B35`
  - 纯白（Pure White）：`#FFFFFF`
- **桌面端应用图标（App Icon）**：圆角白底（或深海蓝渐变角标）上的几何化 **冰川流线 F / D 组合标志**（深蓝主体 + 亮蓝双流线 + 左上活力橙流动三角箭头），提供 `32x32`、`128x128`、`256x256`、`icon.ico`（Windows）、`icon.icns`（macOS）。
- **系统托盘动态图标（4 种状态）**：
  1. **未连接 / 空闲**：单色深灰/浅灰轮廓（随 Windows 任务栏亮暗自适应）
  2. **运行中（直连/无系统代理）**：品牌深蓝 `#1E3A8A` + 亮蓝流线 `#3B82F6`
  3. **系统代理已开启**：当前主题主色（如浅蓝 `#007AFF`）+ 橙色角标 `#FF6B35`
  4. **TUN 模式已开启**：高对比度实心主色 + 翠绿 `#34C759` 守护光点

---

## 2. IceFlow 完整色彩令牌（5 套主题 × 明暗模式）

> **强制铁律**：前端代码中**严禁**出现裸写 Hex 色值（除图标品牌色与主题预览卡片外）。所有组件必须统一使用以下 CSS Variables（挂载于 `:root[data-theme][data-mode]`）映射至 Tailwind CSS v4 `@theme` 语义色。

### 2.1 浅色模式（Light Mode）精确色板

| Token | 浅蓝 `light-blue`（默认） | 薄荷绿 `mint-green` | 樱花粉 `sakura-pink` | 蜜桃橙 `peach-orange` | 曜石黑 `obsidian-black`（强制深色） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--ice-bg`（主背景） | `#FFFFFF` | `#FFFFFF` | `#FFFFFF` | `#FFFFFF` | `#000000` |
| `--ice-surface`（面板/卡片） | `#FFFFFF` | `#FFFFFF` | `#FFFFFF` | `#FFFFFF` | `#111111` |
| `--ice-surface-2`（次级表面/表头/工具条） | `#F5F5F7` | `#F4FAF7` | `#FBF5F8` | `#FAF6F2` | `#1F1F1F` |
| `--ice-primary`（主题主色） | `#007AFF` | `#00C896` | `#FF6B9D` | `#FF9F5A` | `#A6A6A6` |
| `--ice-primary-soft`（选中态/柔和底色） | `#E5F3FF` | `#E5F9F1` | `#FFE5EE` | `#FFEDD9` | `#2A2A2A` |
| `--ice-secondary`（辅助强调色） | `#5856D6` | `#007AFF` | `#AF52DE` | `#5E5CE6` | `#8E8E93` |
| `--ice-secondary-soft` | `#EDEDFF` | `#E5F3FF` | `#F6EBFF` | `#EDEDFF` | `#26262A` |
| `--ice-text-primary`（主文本） | `#1C1C1E` | `#1A1F1E` | `#1E1A1C` | `#1F1C1A` | `#FFFFFF` |
| `--ice-text-secondary`（次文本） | `#6B6B6F` | `#5F6B68` | `#6B5F66` | `#6B645F` | `#B3B3B3` |
| `--ice-text-tertiary`（弱文本/占位符） | `#A0A0A5` | `#9AA59F` | `#A59AA1` | `#A59E9A` | `#808080` |
| `--ice-border`（边框/分割线） | `#D1D1D6` | `#D1E5DD` | `#E5D1DC` | `#E5DDD1` | `#404040` |
| `--ice-border-subtle`（表格行细分割线） | `#ECECF0` | `#E6F2EC` | `#F3E6ED` | `#F2ECE4` | `#262626` |
| `--ice-success` | `#34C759` | `#00C896` | `#2DB87D` | `#30C268` | `#32D74B` |
| `--ice-warning` | `#FF9500` | `#FFA03A` | `#FF8F3A` | `#FF9F5A` | `#FF9F0A` |
| `--ice-error` | `#FF3B30` | `#FF4757` | `#FF385C` | `#FF4444` | `#FF453A` |
| `--ice-info` | `#007AFF` | `#00A8E8` | `#5B9AFF` | `#4A9AFF` | `#9E9E9E` |

### 2.2 深色模式（Dark Mode，纯黑 OLED 质感，对齐 IceFlow `Theme.kt`）

当 `NightMode` 判定为深色（或用户选择 `obsidian-black`）时：
- `--ice-bg`: `#000000`
- `--ice-surface`: `#111111`
- `--ice-surface-2`: `#1F1F1F`
- `--ice-text-primary`: `#FFFFFF`
- `--ice-text-secondary`: `#B3B3B3`
- `--ice-text-tertiary`: `#808080`
- `--ice-border`: `#404040`
- `--ice-border-subtle`: `#242424`
- `--ice-primary`: 保持当前主题 Accent 色（如浅蓝 `#007AFF` / 薄荷绿 `#00C896` / 樱花粉 `#FF6B9D` / 蜜桃橙 `#FF9F5A` / 曜石黑 `#A6A6A6`）
- `--ice-primary-soft`（对应 IceFlow `primaryContainer` 深色版）：
  - `light-blue`: `#12324A`
  - `mint-green`: `#123C31`
  - `sakura-pink`: `#472333`
  - `peach-orange`: `#4A2D1A`
  - `obsidian-black`: `#2A2A2A`

### 2.3 语义色规则（延迟与协议芯片）

- **延迟语义色**（严格复刻 `Latency.kt`）：
  - `null`（未测速）：`--ice-text-tertiary`（显示 `-`）
  - `< 0`（超时/失败）：`--ice-error`（显示 `超时` 或 `失败`）
  - `0 < ms <= 50`：`--ice-success`
  - `50 < ms <= 150`：`--ice-warning`
  - `ms > 150`：`--ice-error`
- **协议芯片样式**：使用柔和半透明底色 + 6px 圆角胶囊（`--ice-radius-chip`），等宽或半粗字体（如 `VLESS`、`Hysteria2`、`Trojan`、`SS`、`VMess`、`AnyTLS`、`WireGuard`、`TUIC`、`Chain`、`Balance`）。

---

## 3. 圆角、间距、字体与动效令牌

### 3.1 圆角体系（对齐 `IceRadius` 桌面微调版）

| Token | 数值 | 应用场景 |
| :--- | :--- | :--- |
| `--ice-radius-chip` | `6px` | 协议标签、活动状态胶囊、快捷键徽标、小图标按钮 |
| `--ice-radius-control` | `10px` | 输入框、下拉框、普通按钮、表格选中行圆角 |
| `--ice-radius-row` | `12px` | 策略组卡片、分组标签胶囊、菜单浮层项 |
| `--ice-radius-card` | `16px` | 独立内容面板（主表格容器/副面板容器）、设置分组卡片、主题预览卡 |
| `--ice-radius-panel` | `20px` | 模态对话框、导入确认弹窗、分享二维码弹窗 |

### 3.2 字体与字号缩放

- **无衬线主字体栈**：`"Inter", "SF Pro Display", "Segoe UI Variable", "Segoe UI", "PingFang SC", "Microsoft YaHei UI", sans-serif`
- **等宽数据字体栈**（IP、端口、延迟、速率、日志、YAML 编辑器）：`"JetBrains Mono", "Cascadia Mono", "Consolas", monospace`（表格数字开启 `font-variant-numeric: tabular-nums` 防止测速和网速跳动）
- **桌面字号缩放倍率**（对应 IceFlow `TextSize` 枚举）：
  - `SMALL`：`13px` 基准（1.0x，紧凑高密度）
  - `MEDIUM`：`14px` 基准（1.08x，默认推荐）
  - `LARGE`：`15.5px` 基准（1.18x，大屏舒适）

### 3.3 动效规范（对齐 `IceFlowMotion`）

- `--ice-ease`: `cubic-bezier(0.65, 0, 0.35, 1)`
- `--ice-duration-fast`: `160ms`（按钮悬停、菜单展开、行选态）
- `--ice-duration-medium`: `320ms`（主题切换过渡、弹窗弹出、开关滑动）
- `--ice-duration-slow`: `500ms`（分栏布局切换、连接状态脉冲光晕）

---

## 4. 主窗口布局蓝图（完全参考 v2rayN，IceFlow 视觉呈现）

默认窗口尺寸：`1240 × 800`（最小 `860 × 560`），窗口外围留 `8px` 呼吸感边距，内部各个面板以 `16px` 圆角 + `1px solid var(--ice-border)` 柔和卡片化呈现（告别传统 WinForms 锐利直角线框）。

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ [图标 IceDesk] 服务器▾  订阅分组▾  设置▾  重载  帮助▾  退出    [📐分栏] [🎨浅蓝▾] [🌓] [🔔] │  ← 顶部菜单栏 (40px)
├────────────────────────────────────────────────────────────────────────────────────────┤
│ ┌──────────────────────────────────────────┐ ⋮ ┌─────────────────────────────────────┐ │
│ │ [全部(42)] [● 默认订阅(28)] [自建(14)] [+][✎] │ ⋮ │ [ 运行日志 ] [ 策略组 ] [ 实时连接 ]  │ │  ← 分组胶囊 & 副面板 Tab
│ │ [🔍 筛选名称/地址/协议... ] [↔] [⚡] [📊] [⇅] │ ⋮ ├─────────────────────────────────────┤ │
│ ├──────────────────────────────────────────┤ ⋮ │ (Tab 1: 运行日志 MsgView)            │ │
│ │ #  协议   别名/备注       地址  端口 延迟 速度│ ⋮ │ [🔍 过滤日志] [级别▾] [📋][🗑] 刷新● 滚底●│ │
│ │──────────────────────────────────────────│ ⋮ │ 19:42:01 INFO  mihomo v1.19.x ready │ │
│ │ 1 [VLESS] ● 香港-IEPL-01  hk..  443  32ms 85M│ ⋮ │ 19:42:02 INFO  [TCP] github.com...  │ │
│ │           [活动中]                         │ ⋮ │                                     │ │
│ │ 2 [HY2]   日本-东京-02    jp..  443  68ms 62M│ ⋮ │ (Tab 2: Mihomo 策略组 ProxiesView)  │ │
│ │ 3 [Trojan]新加坡-03       sg..  443  95ms  - │ ⋮ │ [规则▾] [排序▾] [↻] [⚡整组测速]       │ │
│ │ 4 [AnyTLS]美国-洛杉矶     us..  443 162ms  - │ ⋮ │ 左: 策略组列表 | 右: IceFlow 节点卡片网格 │ │
│ │ 5 [Chain] 双跳落地链路    ...   -    84ms  - │ ⋮ │                                     │ │
│ │ ... (虚拟滚动，支持列拖拽/显隐/多选/右键)   │ ⋮ │ (Tab 3: 实时连接 ConnectionsView)    │ │
│ │                                          │ ⋮ │ [🔍 主机/进程] [✕ 全部断开] 自动刷新●  │ │
│ │                                          │ ⋮ │ 主机 | 链路 | 规则 | 进程 | 流量 | 耗时│ │
│ └──────────────────────────────────────────┘ ⋮ └─────────────────────────────────────┘ │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 🔌 Mixed:10808 (LAN关) │ TUN [◯──] │ [自动配置系统代理▾] │ [绕过大陆▾] │ ● 香港-IEPL-01 │ ↑12K ↓1.4M │ ← 状态栏 (44px)
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.1 顶部菜单栏完整菜单树（对齐 v2rayN `MainWindow.axaml`）

1. **服务器（Servers）**
   - 从剪贴板导入批量 URL / YAML (`Ctrl+V`)
   - 扫描屏幕上的二维码 (`Ctrl+S`)
   - 识别本地图片二维码
   - 导入本地配置文件 (`.yaml/.yml/.json/.txt`)
   - ---
   - 添加自定义完整 Clash/Mihomo 配置
   - 添加代理链配置（Chain）
   - 添加负载均衡 / 策略组配置（Balance / Selector / URLTest）
   - ---
   - 添加 `[VMess]` / `[VLESS]` / `[Trojan]` / `[Shadowsocks]` / `[Hysteria2]` / `[Hysteria]` / `[TUIC]` / `[WireGuard]` / `[AnyTLS]` / `[Mieru]` / `[SSR]` / `[Sudoku]` / `[SOCKS5]` / `[HTTP]` 服务器
2. **订阅分组（Subscription）**
   - 订阅与本地分组设置...
   - ---
   - 更新全部订阅（不通过代理）
   - 更新全部订阅（通过代理）
   - 更新当前分组订阅（不通过代理）
   - 更新当前分组订阅（通过代理）
3. **设置（Settings）**
   - 参数设置...
   - 路由规则设置...
   - DNS 设置...
   - 完整配置模板与覆写...
   - 全局快捷键设置...
   - ---
   - 以管理员身份重启 *(Windows)*
   - UWP 应用回环豁免... *(Windows)*
   - 清除服务器流量统计
   - ---
   - 区域规则预设 ▸（中国大陆默认 / 俄罗斯 / 伊朗）
   - 备份与恢复（支持 IceFlow v1 互通）...
   - 打开配置文件所在目录
4. **重载（Reload）**：一键重新生成配置并平滑重载 Mihomo 核心
5. **帮助（Help）**
   - 检查更新（App + Mihomo 内核 + Geo 数据库）
   - 导出诊断包（脱敏）
   - 项目主页（GitHub）
   - 关于 IceDesk
6. **退出（Exit）**：清理系统代理 → 停止 Mihomo → 彻底退出进程
7. **右侧 IceFlow 快捷区**（非菜单，直接点击交互）：
   - **布局切换按钮**：循环切换 `左右分栏` / `上下分栏` / `纯节点列表`
   - **主题快捷选择**：显示当前主题双色圆点（44px 缩略至 16px 双圆点），点击展开 IceFlow 经典 **5 主题预览卡片浮层**（浅蓝/薄荷绿/樱花粉/蜜桃橙/曜石黑）
   - **明暗模式切换**：跟随系统 / 浅色 / 深色 / 定时自动
   - **更新提醒徽标**：发现新版本时显示柔和胶囊按钮 `新版本 vX.Y.Z`

### 4.2 主面板（ProfilesView）设计细节

- **分组标签栏**：
  - 使用横向可滚动/换行胶囊（`border-radius: 12px`），选中分组以 `--ice-primary-soft` 为底、`--ice-primary` 文字加粗 + 底部/左侧指示条，与 IceFlow 移动端的 `GroupNavigation` 视觉高度呼应。
  - 订阅分组胶囊悬停时显示精简悬浮卡：订阅 URL（脱敏）、上次更新时间、已用/总流量进度条、剩余天数。
- **节点表格（DataGrid）视觉融合**：
  - 放弃传统网格重边框，改用清爽的**仅水平细线**（`1px solid var(--ice-border-subtle)`）+ 宽松行高（默认 `38px`）+ 圆角高亮选态。
  - **活动节点行**：整行柔和铺底 `var(--ice-primary-soft)`，左侧 `3px` 主题色圆角竖条 + 节点名称旁展示实心主题色圆点与 `活动中` 小胶囊（复用 IceFlow `nodes.png` 的标志性选态风格）。
  - **右键上下文菜单**：圆角 `12px` 磨砂/纯色浮层 + 轻投影 + 右侧等宽快捷键提示。
- **批量测速浮层（BulkTestOverlay）**：
  - 承袭 IceFlow `BulkTestOverlay.kt`，测速进行时在表格右下角或顶部出现紧凑胶囊进度条（已测 `12/42`、并发状态、一键 `取消` 按钮），不遮挡用户浏览已测出的节点延迟。

### 4.3 副面板（Inspector Tabs）设计细节

- 采用 IceFlow 分段控制器（`SegmentedSelector` 风格圆角胶囊 Tab 栏）：`运行日志` | `策略组` | `实时连接`（附实时连接数量徽标）。
- **策略组面板（ProxiesView）**：
  - 左侧策略组栏宽度 `180px`；右侧节点以 CSS Grid 自适应卡片展示（每卡最小宽度 `168px`，圆角 `14px`，选中节点左侧 `4px` 主题色圆角条 + `--ice-primary-soft` 底色）。
- **实时连接面板（ConnectionsView）**：
  - 顶部带实时摘要胶囊：`活跃连接 24` · `↑ 12.4 MB` · `↓ 248.1 MB`；表格支持点击单行查看该连接完整元数据（目标 IP、ASN/规则命中详情、完整进程路径）。

### 4.4 底部状态栏（StatusBarView）设计细节

- 固定高度 `44px`，独立圆角底座或顶部 `1px solid var(--ice-border)` 分隔。
- **控件全部采用 IceFlow iOS 风格组件**：
  - `TUN 模式` 开关使用 iOS 圆润 Pill Switch（开启时填充 `--ice-primary`，滑块平滑 `200ms` 位移）。
  - `系统代理` 与 `路由方案` 下拉选择器采用圆角胶囊边框，选中系统代理开启时在下拉框左侧展示绿/蓝呼吸状态点。
  - **入站端口块**悬停显示完整端口列表（SOCKS5/HTTP/Mixed/Controller），点击弹出快捷菜单：复制 `PowerShell` / `CMD` / `Bash` 代理环境变量命令。
  - **实时速率块**使用 `tabular-nums` 等宽数字双行展示：`代理 ↑ 12.4 KB/s ↓ 1.82 MB/s` 与 `直连 ↑ 2.1 KB/s ↓ 45.0 KB/s`。

---

## 5. 核心独立弹窗 / 抽屉清单

所有弹窗遵循 IceFlow `SettingsScreen` 风格：左侧分栏导航（或顶部 Segmented Tabs）+ 右侧分组圆角卡片（`16px`）+ 统一底部 `取消` / `保存并生效` 操作条：

1. **参数设置弹窗（OptionSettingsModal）**：6 个分组 Tab
   - `核心与入站`（Mixed/SOCKS5/HTTP 端口、UDP、Sniffing、Allow LAN + 鉴权、日志级别、默认 Fingerprint、Hysteria 默认上下行带宽）
   - `外观与交互`（IceFlow 5 主题预览卡片网格、4 种夜间模式、3 档字号、3 种语言、主界面分栏方向、双击激活、关闭最小化到托盘、开机自启、自动隐藏窗口、显示公网 IP / 流量统计开关）
   - `测速与诊断`（并发数、超时秒数、延迟测速 URL、下载测速 URL、出口 IP 查询 API）
   - `系统代理`（绕过本地地址、例外地址列表、自定义 PAC 规则）
   - `TUN 模式`（协议栈 system/gvisor/mixed、MTU 1280~1500、AutoRoute、StrictRoute、IPv6、DNS Hijack、Wintun 状态检测、管理员权限状态与一键提权按钮）
   - `内核与资源`（Mihomo 内核路径与版本、一键更新 Mihomo、GeoIP/GeoSite/MMDB 版本与镜像源配置、日志保留天数）
2. **路由规则设置弹窗（RoutingSettingsModal）**：左侧多套方案列表 + 右侧规则表格（拖拽排序、规则增删改、远程规则集标签页、一键导入导出）。
3. **DNS 设置弹窗（DnsSettingsModal）**：3 个 Tab（`基础 DNS` / `高级 DNS & Fake-IP & Hosts` / `自定义 Mihomo DNS YAML`）。
4. **订阅与本地分组弹窗（SubscriptionSettingsModal）**：分组列表表格 + 新建/编辑表单（含代理链前后置节点、负载均衡策略）。
5. **节点编辑器弹窗（NodeEditorModal）**：动态协议表单 + `Raw Clash YAML/JSON` 切换页 + 代理链/负载均衡可视化编排器。
6. **导入预览确认弹窗（ImportConfirmModal）**：严格延续 IceFlow 体验，展示来源、解析出的有效/重复/无效节点统计、目标分组选择器，用户确认后入库。
7. **分享二维码弹窗（ShareQrModal）**：清晰高对比二维码 + URI 文本框 + 复制链接 / 保存图片按钮。
8. **备份与恢复弹窗（BackupRestoreModal）**：一键导出/导入 `IceFlow Backup v1 (.json)`（与移动端互通）或 `IceDesk 完整桌面快照 (.zip)`。
9. **全局快捷键弹窗（HotkeyModal）**：可视化按键录制器，防冲突检测。
10. **UWP 回环豁免弹窗（UwpLoopbackModal，Windows）**：列出已安装 UWP 容器，支持搜索、勾选、全选、一键应用 `CheckNetIsolation`。
11. **关于与更新弹窗（AboutUpdateModal）**：展示 IceDesk 版本、Mihomo 内核版本、Geo 资源状态、检查更新与 GitHub 链接。

---

## 6. 桌面端完整快捷键映射表（对齐 v2rayN）

| 作用域 | 快捷键 | 功能 |
| :--- | :--- | :--- |
| 全局（主窗口） | `Ctrl + V` | 从剪贴板导入节点/订阅（弹确认框） |
| 全局（主窗口） | `Ctrl + S` | 扫描屏幕二维码导入 |
| 全局（主窗口） | `Ctrl + ,` | 打开参数设置 |
| 全局（主窗口） | `F5` | 重载 Mihomo 核心配置 |
| 节点表格 | `Enter` | 将当前高亮节点设为活动服务器并连接 |
| 节点表格 | `Ctrl + D` | 编辑当前选中节点 |
| 节点表格 | `Delete` / `Backspace` | 删除选中节点（弹确认提示） |
| 节点表格 | `Ctrl + A` | 全选当前分组可见节点 |
| 节点表格 | `Ctrl + C` | 导出选中节点分享链接到剪贴板 |
| 节点表格 | `Ctrl + F` | 显示选中节点分享二维码 |
| 节点表格 | `Ctrl + O` | 对选中节点执行 TCPing 测试 |
| 节点表格 | `Ctrl + R` | 对选中节点执行真连接延迟测试 |
| 节点表格 | `Ctrl + T` | 对选中节点执行下载测速 |
| 节点表格 | `T` / `U` / `D` / `B` | 将选中节点置顶 / 上移 / 下移 / 置底 |
| 弹窗 / 浮层 | `Esc` | 关闭当前弹窗或取消搜索框焦点 |
