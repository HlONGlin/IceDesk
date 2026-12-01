# IceDesk 技术架构与分阶段实现方案（Implementation Plan）

> 本文档为下游 AI Agent 与工程师提供可直接落地的 **Tauri v2 + Rust + React/TypeScript** 全栈工程蓝图、模块职责边界、IPC 接口契约、Windows 原生能力实现细节及分阶段构建验证门禁。

---

## 1. 技术选型与核心依赖矩阵

### 1.1 前端层（`src/`）

| 职责 | 选型 | 理由 |
| :--- | :--- | :--- |
| 构建与框架 | **React 19 + TypeScript 5.8 + Vite 6** | 生态最成熟、严格类型约束、热更新快 |
| 样式体系 | **Tailwind CSS v4 + CSS Variables** | 原生 `@theme` 与 `:root[data-theme]` 完美驱动 IceFlow 5 套主题 + OLED 深色模式 |
| 基础交互组件 | **Radix UI Primitives**（Dialog / DropdownMenu / ContextMenu / Tabs / Select / Switch / Tooltip） | 键盘导航、焦点陷阱、无障碍与桌面菜单体验极佳，视觉完全交由 IceFlow Token 定制 |
| 虚拟化表格 | **@tanstack/react-table v8 + @tanstack/react-virtual v3** | 万级节点 60 FPS 虚拟滚动，原生支持列排序、列宽拖拽、列显隐、行多选 |
| 分栏容器 | **react-resizable-panels** | 丝滑实现 v2rayN 风格左右/上下可变分栏与比例持久化 |
| 状态管理 | **Zustand v5**（模块化 Store） | 零样板代码，配合 Tauri Event 订阅高频流量/日志/连接更新不引发整树重渲染 |
| 国际化 | **i18next + react-i18next** | 完整支持 `zh-CN` / `zh-TW` / `en` 即时热切换 |
| 图标库 | **lucide-react** | 线条纤细圆润，与 IceFlow iOS/M3 视觉风格一致 |
| 二维码生成 | **qrcode** | 分享弹窗高对比度二维码生成与 PNG 导出 |
| 代码/YAML 编辑器 | **@codemirror/view + @codemirror/lang-yaml**（轻量按需加载） | 体积远小于 Monaco，适合自定义 DNS / Clash YAML 节点 / 覆写模板编辑 |
| 测试 | **Vitest + @testing-library/react** | 单元测试与组件交互回归测试 |

### 1.2 后端层（`src-tauri/`）

| 职责 | 选型（Rust Crates） | 说明 |
| :--- | :--- | :--- |
| 桌面宿主 | **tauri v2** + 官方插件：<br>`tauri-plugin-single-instance`<br>`tauri-plugin-deep-link`<br>`tauri-plugin-autostart`<br>`tauri-plugin-global-shortcut`<br>`tauri-plugin-clipboard-manager`<br>`tauri-plugin-dialog`<br>`tauri-plugin-opener`<br>`tauri-plugin-notification` | 托盘、单实例、深链接、开机自启、全局快捷键、系统剪贴板与文件对话框全原生支持 |
| 异步运行时 | **tokio**（`full`） | 管理 Mihomo 子进程、并发测速、WebSocket 控制流、本地 PAC 服务 |
| 数据持久化 | **rusqlite**（bundled SQLite）+ **serde / serde_json / serde_yaml_ng** | 节点、分组、订阅、路由方案、流量统计存 SQLite；设置/备份用 JSON；Mihomo 配置用 YAML |
| HTTP / WS 客户端 | **reqwest**（`rustls-tls`, `socks`, `json`）+ **tokio-tungstenite** | 订阅拉取、Mihomo External Controller REST/WebSocket、下载测速与内核更新 |
| 屏幕/图片二维码扫描 | **xcap**（跨平台截屏）+ **rqrr**（纯 Rust 二维码解码）+ **image** | 零外部原生依赖实现 v2rayN `Ctrl+S` 扫屏与图片识码 |
| Windows 原生 API | **windows**（`Win32_Networking_WinInet`, `Win32_Security`, `Win32_UI_Shell`, `Win32_System_Threading`）+ **winreg** | 直接操作 WinINET 系统代理并通知刷新、检测管理员权限、UAC 提权重启、优雅退出清理 |
| 日志与诊断 | **tracing + tracing-subscriber + tracing-appender** | 统一结构化日志、按日轮转与按保留天数自动清理 |
| 错误与工具 | **thiserror / anyhow / uuid / base64 / url / regex / sha2 / rand / zip** | 协议解析、安全校验、脱敏与 ZIP 全量备份 |

---

## 2. 推荐项目目录蓝图

```text
IceDesk/
├── AGENT_PROMPT.md                  # 下游 Agent 一键生成总控提示词
├── docs/                            # 本套规范文档
├── package.json                     # pnpm 管理前端依赖与脚本
├── tsconfig.json
├── vite.config.ts
├── index.html
├── scripts/
│   ├── fetch-mihomo.ps1             # Windows 一键拉取官方 Mihomo 二进制 + GeoIP/GeoSite/MMDB + Wintun
│   └── fetch-mihomo.sh              # macOS/Linux 对应脚本
├── public/
├── src/                             # React + TypeScript 前端
│   ├── main.tsx
│   ├── App.tsx
│   ├── styles/
│   │   ├── tokens.css               # IceFlow 5套主题 + 明暗模式完整 CSS Variables
│   │   └── globals.css              # Tailwind v4 入口、滚动条与基础样式
│   ├── types/
│   │   ├── models.ts                # 与 Rust 1:1 对齐的 ServerProfile/Subscription/Settings 等类型
│   │   └── ipc.ts                   # Tauri invoke 命令参数与返回值强类型封装
│   ├── lib/
│   │   ├── tauri.ts                 # 类型安全的 IPC invoke & listen 适配层
│   │   ├── format.ts                # 字节/速率/延迟/时间格式化工具
│   │   └── theme.ts                 # 主题应用、定时夜间模式（22:00-06:00）调度器
│   ├── i18n/
│   │   ├── index.ts
│   │   └── locales/                 # zh-CN.json / zh-TW.json / en.json
│   ├── stores/
│   │   ├── useServerStore.ts        # 节点、分组、订阅、多选态、筛选态
│   │   ├── useSettingsStore.ts      # AppSettings + DesktopSettings
│   │   ├── useRuntimeStore.ts       # 核心运行态、实时速率、系统代理态、TUN态、出口IP
│   │   ├── useMonitorStore.ts       # 副面板日志缓冲区、策略组缓存、实时连接快照
│   │   └── useModalStore.ts         # 全局弹窗统一管理（含导入预览队列）
│   ├── components/
│   │   ├── ui/                      # IceFlow 风格基础原子组件（IceButton/IceSwitch/IcePill/IceModal/ThemePreviewCard）
│   │   ├── layout/
│   │   │   ├── TopMenuBar.tsx       # v2rayN 顶部菜单栏 + 右侧主题/布局/更新快捷区
│   │   │   ├── MainWorkspace.tsx    # react-resizable-panels 三模式可拖拽工作区
│   │   │   └── StatusBar.tsx        # v2rayN 底部状态控制栏
│   │   ├── profiles/
│   │   │   ├── GroupPillBar.tsx     # 分组胶囊标签栏 + Tooltip 流量条
│   │   │   ├── ProfileToolbar.tsx   # 搜索框、快速测速、自适应列宽、排序
│   │   │   ├── ProfileTable.tsx     # TanStack 虚拟化节点表格 + 右键菜单 + 键盘事件
│   │   │   └── BulkTestOverlay.tsx  # IceFlow 风格批量测速胶囊浮层
│   │   ├── monitor/
│   │   │   ├── InspectorPanel.tsx   # 副面板三联 Tab 容器
│   │   │   ├── LogsView.tsx         # 运行日志面板
│   │   │   ├── ProxiesView.tsx      # Mihomo 策略组面板（IceFlow 卡片网格）
│   │   │   └── ConnectionsView.tsx  # 实时连接表格 + 连接详情抽屉
│   │   └── modals/
│   │       ├── OptionSettingsModal.tsx
│   │       ├── RoutingSettingsModal.tsx
│   │       ├── DnsSettingsModal.tsx
│   │       ├── SubscriptionSettingsModal.tsx
│   │       ├── NodeEditorModal.tsx
│   │       ├── ImportConfirmModal.tsx
│   │       ├── ShareQrModal.tsx
│   │       ├── BackupRestoreModal.tsx
│   │       ├── HotkeyModal.tsx
│   │       ├── UwpLoopbackModal.tsx
│   │       └── AboutUpdateModal.tsx
│   └── hooks/
│       ├── useKeyboardShortcuts.ts  # 窗口内 v2rayN 快捷键绑定
│       └── useTauriEvents.ts        # 统一监听 Rust 推送事件并更新 Store
└── src-tauri/                       # Rust 后端与原生集成
    ├── Cargo.toml
    ├── tauri.conf.json
    ├── capabilities/default.json
    ├── icons/                       # IceDesk 品牌图标 + 4 种托盘状态图标
    ├── binaries/                    # 存放带 Target Triple 的 Sidecar（.gitignore 忽略大二进制，CI/脚本拉取）
    ├── resources/                   # 默认 geoip.dat / geosite.dat / country.mmdb / wintun.dll
    └── src/
        ├── main.rs
        ├── lib.rs                   # Tauri Builder 装配、插件、状态注入、退出清理钩子
        ├── error.rs                 # 统一错误枚举（前端友好脱敏序列化）
        ├── state.rs                 # AppState（DB/Settings/CoreManager/Platform/TestCancel）
        ├── models/                  # Rust 数据模型（1:1 对齐 docs/DATA_AND_MIHOMO_SPEC.md）
        │   ├── mod.rs
        │   ├── server.rs
        │   ├── routing.rs
        │   ├── settings.rs
        │   └── backup.rs            # IceFlow Backup v1 Codec
        ├── storage/
        │   ├── mod.rs
        │   ├── db.rs                # SQLite 初始化、Schema 迁移、CRUD 与流量统计表
        │   └── paths.rs             # 配置目录/缓存目录/日志目录/Geo 目录管理
        ├── parser/
        │   ├── mod.rs               # 统一文本/文件/深链接嗅探分发
        │   ├── share_links.rs       # 14 协议 18 种 URI Scheme 解析与导出
        │   ├── clash_yaml.rs        # Clash YAML 安全解析器（带防炸弹限制与 clashConfig 保留）
        │   ├── deep_link.rs         # iceflow:// / icedesk:// / clash:// / v2rayn:// / sing-box://
        │   └── qrcode.rs            # 屏幕截图与图片二维码识别（xcap + rqrr）
        ├── mihomo/
        │   ├── mod.rs
        │   ├── config_builder.rs    # 核心配置生成器（含 10 条归一化与守卫规则）
        │   ├── process.rs           # Mihomo 子进程管理、就绪探针、崩溃检测、优雅关闭
        │   ├── api.rs               # External Controller HTTP Client（/version /configs /proxies /connections）
        │   └── streams.rs           # WS /traffic /logs /connections 守护协程与 Tauri Event 广播
        ├── services/
        │   ├── subscription.rs      # HTTPS 订阅拉取、userinfo 解析、过滤与后台定时调度
        │   ├── speedtest.rs         # 并发 TCPing、Mihomo 真连接延迟、下载吞吐测速、出口 IP 查询
        │   ├── pac_server.rs        # 轻量本地 HTTP PAC 文件服务
        │   ├── updater.rs           # App / Mihomo 二进制 / Geo 文件检查与镜像下载更新
        │   └── tray.rs              # 动态系统托盘图标与右键菜单同步
        ├── platform/                # 跨平台抽象层
        │   ├── mod.rs               # PlatformService Trait 定义
        │   ├── windows.rs           # Windows 完整实现（WinINET / UAC / Wintun / UWP）
        │   ├── macos.rs             # macOS 预留骨架（networksetup 存根）
        │   └── linux.rs             # Linux 预留骨架（gsettings / env 存根）
        └── commands/                # Tauri IPC Commands（按领域拆分）
            ├── mod.rs
            ├── servers.rs
            ├── subscriptions.rs
            ├── core.rs
            ├── routing.rs
            ├── settings.rs
            ├── speedtest.rs
            ├── monitor.rs
            ├── import_export.rs
            └── system.rs
```

---

## 3. Tauri IPC 接口契约（Commands & Events）

### 3.1 前端调用后端 Commands（`invoke`）

| 领域 | Command 名称 | 关键入参 / 返回值说明 |
| :--- | :--- | :--- |
| **初始化** | `bootstrap_state` | 返回 `{ store, appSettings, desktopSettings, runtimeStatus, isAdmin, platform }` |
| **节点管理** | `save_server` / `delete_servers` / `clone_servers` / `move_servers_to_group` / `reorder_servers` / `deduplicate_servers` / `remove_invalid_servers` | 全部返回最新 `ServerStore` 或增量变更，持久化至 SQLite |
| **活动连接** | `set_active_server(serverId)` / `reload_core()` / `stop_core()` | 生成 `runtime-config.yaml` → 校验 → 优先热重载或启动 Mihomo → 更新托盘与状态 |
| **分组与订阅** | `save_local_group` / `delete_local_group` / `save_subscription` / `delete_subscription` / `reorder_groups` / `update_subscriptions({ scope, viaProxy })` | 拉取订阅并保留 `manuallyAdded` 节点，推送更新进度 |
| **导入导出** | `parse_import_preview({ kind, payload })` / `commit_import({ request, targetGroupId })` / `scan_screen_qr()` / `scan_image_qr(path)` / `export_share_urls(ids)` / `export_mihomo_yaml(serverId)` | 强制两阶段：**先预览，确认后再入库** |
| **备份恢复** | `export_iceflow_backup(path)` / `import_iceflow_backup(path)` / `export_desktop_snapshot(path)` / `import_desktop_snapshot(path)` | 完整兼容 IceFlow v1 JSON 格式 |
| **路由与 DNS** | `save_routing_profiles` / `set_active_routing_profile(id)` / `apply_regional_preset(preset)` / `refresh_remote_rule_sets` / `save_dns_settings` | 保存后若核心运行中则自动热重载 |
| **测速引擎** | `run_tcping(serverIds)` / `run_real_delay_test(serverIds)` / `run_speed_test(serverIds)` / `lookup_exit_ip(serverId)` / `cancel_tests()` | 异步并发执行，通过事件实时流式回传单个节点结果 |
| **代理控制** | `set_system_proxy_mode(mode)` / `set_tun_enabled(enabled)` / `set_clash_mode(mode)` | 实时变更 WinINET / PAC / Mihomo TUN，若开启 TUN 且无管理员权限返回 `NeedElevation` 状态码引导提权 |
| **Mihomo 监控** | `get_clash_proxies()` / `select_clash_proxy(group, name)` / `test_clash_group_delay(group)` / `close_clash_connection(id)` / `close_all_clash_connections()` / `flush_fakeip_cache()` | 封装 Mihomo External Controller HTTP 请求 |
| **设置与系统** | `save_app_settings` / `save_desktop_settings` / `clear_traffic_stats` / `open_config_dir` / `restart_as_admin(enableTunAfterRestart)` / `list_uwp_apps` / `apply_uwp_exemptions(sids)` / `check_updates` / `update_mihomo_core` / `update_geo_assets` | 主题/语言/字号变更不重启核心；入站/DNS/TUN 变更平滑重载 |

### 3.2 后端推送前端 Events（`app.emit`）

| Event 名称 | Payload | 频率与用途 |
| :--- | :--- | :--- |
| `runtime://status` | `{ running, coreVersion, activeServerId, activeServerName, systemProxyMode, tunEnabled, controllerPort, lastError? }` | 核心状态变化时立即推送 |
| `runtime://traffic` | `{ proxyUp, proxyDown, directUp, directDown, sessionUp, sessionDown }` | 每秒 1 次，驱动底部状态栏网速 |
| `monitor://log` | `{ timestamp, level, source: "mihomo"\|"app", message }` | 批量节流（每 100ms 聚合成数组推送），防高频刷新卡顿 |
| `monitor://connections` | `{ downloadTotal, uploadTotal, connections: ClashConnection[] }` | 每秒 1 次（仅当副面板“实时连接”页可见时高频推送） |
| `test://progress` | `{ taskId, kind, completed, total, serverId, latencyMs?, speedMbps?, exitIpInfo? }` | 每测完 1 个节点立即更新表格行与 `BulkTestOverlay` |
| `import://deeplink` | `ImportPreviewResult` | 外部深链接拉起时自动弹出 `ImportConfirmModal` |
| `app://toast` | `{ level: "info"\|"success"\|"warning"\|"error", title, detail? }` | 后台订阅更新、核心重载或错误提醒 |

---

## 4. Windows 平台原生实现细节（首发重点）

### 4.1 跨平台 Trait 边界（`src-tauri/src/platform/mod.rs`）

```rust
pub trait PlatformService: Send + Sync {
    fn set_system_proxy(&self, config: &SystemProxyApply) -> Result<()>;
    fn clear_system_proxy(&self) -> Result<()>;
    fn is_elevated(&self) -> bool;
    fn restart_as_admin(&self, extra_args: &[String]) -> Result<()>;
    fn list_uwp_apps(&self) -> Result<Vec<UwpAppInfo>>;          // 非 Windows 返回空
    fn set_uwp_exemptions(&self, sids: &[String]) -> Result<()>; // 非 Windows 返回 Unsupported
    fn open_directory(&self, path: &Path) -> Result<()>;
}
```

### 4.2 Windows 系统代理（`platform/windows.rs`）

- 读写注册表：`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
  - **AUTO**：`ProxyEnable = 1`、`ProxyServer = "127.0.0.1:<http_or_mixed_port>"`、`ProxyOverride = "<exceptions>"`、清空 `AutoConfigURL`
  - **PAC**：`ProxyEnable = 0`、`AutoConfigURL = "http://127.0.0.1:<pac_port>/pac?t=<nonce>"`
  - **CLEAR**：`ProxyEnable = 0`、清空 `AutoConfigURL`
- 每次写入后必须调用 Win32 API：
  - `InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)`
  - `InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)`
- **防断网保护机制**：
  - 修改系统代理时在配置目录写入锁文件 `active_proxy.lock`；
  - 监听应用正常退出、`RunEvent::Exit`、`ctrlc` / `WM_QUERYENDSESSION`，确保退出前同步执行 `clear_system_proxy()`（若模式为 AUTO/PAC）+ 终止 Mihomo 进程 + 删除锁文件；
  - 下次启动时若发现上次异常残留的 `active_proxy.lock`，自动清理残留代理并记录日志。

### 4.3 Windows TUN 模式与 UAC 提权

- Mihomo 在 Windows 上启用 TUN 需要：
  1. 管理员权限（`TokenElevation` 检测）；
  2. 同目录（或 Mihomo 工作目录）存在架构匹配的 `wintun.dll`。
- 交互闭环：
  - 用户点击底部状态栏 `TUN` 开关时：
    - 先检查 `wintun.dll` 是否存在（缺失时提示一键自动下载至工作目录）；
    - 再调用 `platform.is_elevated()`；若为 `false`，弹出 IceFlow 风格确认框：“开启 TUN 模式需要管理员权限，是否以管理员身份重启 IceDesk 并自动启用 TUN？”；
    - 用户点击确认后，调用 `ShellExecuteW(..., "runas", current_exe, "--enable-tun")` 提权启动新实例并优雅关闭旧实例。

### 4.4 UWP 应用回环豁免

- 枚举 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings` 获取已安装 UWP 应用名称、包族名与 SID；
- 调用 `CheckNetIsolation.exe LoopbackExempt -s` 获取当前已豁免列表；
- 用户保存后批量执行 `CheckNetIsolation.exe LoopbackExempt -a -p=<SID>` / `-d -p=<SID>`。

### 4.5 测速引擎架构（零冲突、高并发）

- **TCPing**：纯 Rust `tokio::net::TcpStream::connect` + `tokio::time::timeout` + `Semaphore(concurrency)`，直接测量握手 RTT，无需启动 Mihomo。
- **真连接延迟（Real Delay）**：
  - 当批量测试当前活动节点以外的多个节点时，利用一个**临时独立 Mihomo 测速配置**（或将当前分组所有节点放入运行中 Mihomo 的隐藏测速组，推荐采用后者或按需启停无入站/无 TUN 的临时测速 Mihomo 进程），并发请求 `GET /proxies/{name}/delay?url=...&timeout=...`，完全不干扰主连接！
  - 每次测速绑定 `CancellationToken`，用户在 `BulkTestOverlay` 点击取消时立即中止全部在途任务。

---

## 5. 分阶段实现里程碑与验证门禁（Milestones）

下游 Agent 必须**严格按以下 7 个里程碑顺序执行**，每个里程碑完成后必须通过其对应的验收门禁，才能进入下一阶段。

| 阶段 | 名称 | 核心交付内容 | 强制验证门禁（Gate） |
| :--- | :--- | :--- | :--- |
| **M0** | 工程脚手架与资源脚本 | 初始化 Tauri v2 + Vite + React 19 + TS + Tailwind v4 + Rust Workspace；配置 `tauri.conf.json`、Capabilities、IceDesk 品牌图标与 4 状态托盘图标；编写 `scripts/fetch-mihomo.ps1` 与 `.sh`（支持拉取 Mihomo + Geo + Wintun）。 | `pnpm install`、`pnpm typecheck`、`cargo check --manifest-path src-tauri/Cargo.toml` 全部 0 错误通过 |
| **M1** | 数据模型、SQLite 存储与协议解析器 | 完成 Rust `models/`、`storage/db.rs`、`parser/`（14 协议 URI + Clash YAML 安全解析 + DeepLink + BackupCodec v1）及前后端 1:1 类型定义。 | `cargo test` 覆盖 14 协议解析、YAML 保留、Backup v1 编解码往返、SQLite CRUD 全部通过（≥ 40 个单测） |
| **M2** | Mihomo 核心配置生成与 Sidecar 管控 | 完成 `mihomo/config_builder.rs`（含 10 条归一化守卫规则）、`mihomo/process.rs`、`mihomo/api.rs`、`mihomo/streams.rs`、系统托盘 `services/tray.rs` 与防断网退出清理钩子。 | `cargo test` 覆盖全部配置映射与边界守卫（IPv6、AnyTLS、httpupgrade、WireGuard peers、spiderX、ProxyChain、DNS policy、规则编译）；Mock/真实 Mihomo 启动与热重载链路验证通过 |
| **M3** | Windows 原生平台层与测速/订阅服务 | 完成 `platform/windows.rs`（WinINET 系统代理、UAC 提权、Wintun 校验、UWP 豁免）+ macOS/Linux 存根；完成 `services/pac_server.rs`、`services/subscription.rs`、`services/speedtest.rs`、`parser/qrcode.rs`、`services/updater.rs`；暴露全部 Tauri IPC Commands。 | `cargo test` 全部通过；Windows 环境下系统代理读写与清理、PAC 本地响应、并发 TCPing 单测通过 |
| **M4** | IceFlow 设计系统与 v2rayN 主工作台 UI | 实现 `tokens.css`（5 主题 × 明暗模式）、`IceFlow` 原子组件、i18n 三语资源、`TopMenuBar`、`MainWorkspace`（三布局拖拽分栏）、`GroupPillBar`、`ProfileToolbar`、`ProfileTable`（虚拟化表格 + 全部列 + 右键菜单 + 快捷键）、`BulkTestOverlay`、`StatusBar`。 | `pnpm typecheck` + `pnpm test`（主题切换、表格排序筛选、快捷键与 IPC mock 测试）全部通过；5 主题 × 明暗模式零硬编码色校验通过 |
| **M5** | 副面板三联监控与全部 11 个弹窗 | 完成 `LogsView`、`ProxiesView`（IceFlow 卡片网格）、`ConnectionsView`；完成 11 个独立设置/编辑/导入确认/二维码/备份/快捷键/UWP/关于更新弹窗；接入 `useTauriEvents` 实时事件流。 | `pnpm typecheck` + `pnpm test` + `pnpm build` 零错误零警告；全链路前后端 IPC 类型检查一致 |
| **M6** | 集成联调、打包构建与验收交付 | 执行全量单元测试 + 前端构建 + `tauri build` 生成 Windows 安装包（NSIS/MSI）；运行端到端冒烟检查（冷启动、剪贴板导入确认、节点切换、系统代理切换与退出自动还原、策略组切换、IceFlow v1 备份导出导入）；更新根目录 `README.md`。 | `cargo test` + `pnpm typecheck` + `pnpm test` + `pnpm tauri build`（或 `--no-bundle` 环境验证）全部通过，并逐项勾选 `docs/REQUIREMENTS.md` 验收报告 |

---

## 6. 关键工程防踩坑指南（给下游 Agent）

1. **禁止直接暴露未脱敏凭据**：任何 `tracing::error!`、前端 Toast 或弹窗错误消息中，严禁序列化完整 `ServerProfile` 或打印 `uuid`/`password`/`private-key`/`secret`/订阅 URL 查询参数。
2. **禁止在前端写业务逻辑与配置拼接**：所有协议解析、Mihomo YAML 生成、订阅拉取、系统代理、文件校验必须全部在 Rust 端完成，前端只负责状态展示与调用 IPC。
3. **WebSocket / 日志防内存爆炸**：前端 `useMonitorStore` 的日志数组必须采用定长环形缓冲（上限如 `2000` 条），后端推送采用 `100ms` 节流批量发送，避免高频日志导致 WebView 卡死。
4. **副面板按需订阅连接流**：当用户隐藏副面板或未停留在“实时连接”Tab 时，降低或暂停 `/connections` 详细列表向前端的推送（后台仍可轻量化累加节点流量统计），把空闲 CPU 压到最低。
5. **切换外观配置绝不重启 Mihomo**：遵循 IceFlow `hasSameConnection` 原则，修改主题、夜间模式、字号、语言、窗口布局、列宽、测速 URL 时仅更新本地状态与 UI，严禁触发 Mihomo 重载导致现有连接中断。
6. **无 Mihomo 二进制时的友好降级**：开发机或用户首次打开时若 `binaries/` 中尚未下载 `mihomo`，应用不得崩溃，应在顶部与状态栏展示优雅的“未检测到 Mihomo 内核 — 点击一键下载或手动指定路径”引导卡片，同时确保节点管理、订阅导入、规则编辑、主题切换等全部离线功能正常可用。
