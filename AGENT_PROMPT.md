# IceDesk 下游 Agent 一键式生成总控指令（Turnkey Execution Prompt）

> **给项目发起人**：将本仓库交给任意具备代码编写与终端执行能力的 AI Coding Agent 时，直接发送下方「一键启动提示词」即可开始全自动分阶段开发与自检。

---

## 一键启动提示词（直接复制发送给下游 Agent）

```text
请作为资深 Rust + Tauri v2 + React/TypeScript 全栈桌面客户端架构师，负责从零完整构建当前仓库中的桌面代理客户端项目 **IceDesk**（IceFlow 官方桌面版）。

请先完整阅读本仓库中的全部规范文档（按顺序）：
1. AGENT_PROMPT.md（本文件，严格遵守全部执行纪律与红线）
2. docs/README.md
3. docs/REQUIREMENTS.md
4. docs/UI_DESIGN_SYSTEM.md
5. docs/DATA_AND_MIHOMO_SPEC.md
6. docs/IMPLEMENTATION_PLAN.md

然后严格按照 docs/IMPLEMENTATION_PLAN.md 第 5 节的 M0 → M1 → M2 → M3 → M4 → M5 → M6 里程碑顺序逐阶段实现全部 P0 与 P1 需求（架构预留 P2 扩展点）。
每完成一个里程碑，必须实际运行该阶段的门禁命令（cargo check / cargo test / pnpm typecheck / pnpm test / pnpm build），全部通过且零阻塞错误后方可进入下一阶段，最终输出完整构建产物与逐项需求验收报告。
```

---

## 1. 下游 Agent 执行纪律（必须严格遵守）

### 1.1 工作流要求
1. **先读后写**：在创建任何源码文件前，必须通读 `docs/` 下全部 4 份规范文档，确保前后端类型、IPC 命令名、CSS Token 名、Mihomo YAML 字段完全一致。
2. **禁止跳步与烂尾**：严格按 **M0 → M6** 顺序推进。所有 P0 和 P1 需求必须编写**真实可用的完整实现**，严禁使用假数据、硬编码模拟列表、空按钮回调或 `todo!()` / `unimplemented!()` 敷衍（仅允许 `src-tauri/src/platform/macos.rs` 和 `linux.rs` 为跨平台存根实现）。
3. **单一事实来源**：
   - 前端 `src/types/models.ts` 与 Rust `src-tauri/src/models/` 的 JSON 序列化键名必须严格采用 `camelCase` 且 100% 对齐 `docs/DATA_AND_MIHOMO_SPEC.md`。
   - 前端所有颜色、圆角、字号、动效必须 100% 引用 `src/styles/tokens.css` 中的 `--ice-*` 变量，对齐 `docs/UI_DESIGN_SYSTEM.md`。
4. **环境探测优先**：在 M0 开始前先检测当前宿主机工具链（`node -v`、`pnpm -v`、`rustc -V`、`cargo -V`、`git --version`）；若缺少 `pnpm` 可用 `corepack enable` 或按环境提示安装，切勿盲目假设路径。
5. **Mihomo Sidecar 容错**：编写 `scripts/fetch-mihomo.ps1` 与 `scripts/fetch-mihomo.sh` 自动拉取官方 MetaCubeX/mihomo 二进制、`geoip.dat`、`geosite.dat`、`country.mmdb` 及 `wintun.dll`；若在受限离线环境下无法下载，必须确保所有单测、前端构建及应用离线界面完整可用，并在 UI 中优雅展示“内核未就绪 — 一键下载 / 手动选择路径”引导，不得崩溃。

### 1.2 绝对红线（违背即视为未通过验收）
- ❌ **严禁硬编码颜色**：除品牌图标 SVG 与 5 主题预览卡片色块外，组件样式中不得写死 `#FFFFFF`、`#000000`、`#007AFF` 等裸色值；切换 5 套主题 + 4 种夜间模式时，顶栏、表格、副面板、弹窗、状态栏必须 100% 同步变色。
- ❌ **严禁泄漏敏感凭据**：日志输出、Toast 提示、错误弹窗、诊断导出中严禁出现节点 `password`、`uuid`、`private-key`、Mihomo `secret` 或订阅 URL 的鉴权查询参数。
- ❌ **严禁静默丢弃 Mihomo 不支持字段**：必须完整实现 `docs/DATA_AND_MIHOMO_SPEC.md` §4.2 中的全部 10 条归一化与守卫规则（IPv6 剥括号、AnyTLS 去布尔 `tls`、`httpupgrade` 转 `ws`、VLESS `ws-headers` 迁移、WireGuard `allowed-ips` 转 `peers`、`spiderX` 守卫、`alterId` 守卫、代理链 `dialer-proxy` 防环校验等），并逐条编写 Rust 单元测试。
- ❌ **严禁退出残留系统代理**：必须实现进程退出/崩溃恢复清理钩子，确保应用退出时还原或清除 Windows 系统代理并终止 Mihomo 子进程，防止用户断网。
- ❌ **严禁修改外观时中断连接**：切换主题、夜间模式、字号、语言、分栏布局或测速 URL 时，不得重启或重载 Mihomo 核心。
- ❌ **严禁外部导入静默写入或自动连接**：剪贴板批量导入、文件导入、URL Scheme 深链接必须先弹出 `ImportConfirmModal` 展示解析摘要并由用户确认目标分组后再写入，且写入后不自动切换活动节点。

---

## 2. 分阶段执行检查单与验证命令

下游 Agent 在每个里程碑结束后，需在终端真实运行对应命令确认通过：

### M0：脚手架与品牌资源
- [ ] 初始化 Tauri v2 + React 19 + TypeScript + Vite + Tailwind CSS v4 工程
- [ ] 配置 `tauri.conf.json`（窗口默认 `1240x800`、最小 `860x560`、单实例、DeepLink Scheme：`icedesk` / `iceflow` / `clash` / `v2rayn` / `sing-box`）
- [ ] 生成 IceDesk 品牌 SVG/PNG/ICO 图标（承袭 IceFlow `#1E3A8A` / `#3B82F6` / `#FF6B35` 视觉基因）及 4 种状态系统托盘图标
- [ ] 编写 `scripts/fetch-mihomo.ps1` 与 `scripts/fetch-mihomo.sh`
- **门禁命令**：
  ```powershell
  pnpm install
  pnpm typecheck
  cargo check --manifest-path src-tauri/Cargo.toml
  ```

### M1：数据模型、SQLite 存储与协议解析
- [ ] 完成 `src-tauri/src/models/*` 与 `src/types/models.ts`（1:1 对齐 `DATA_AND_MIHOMO_SPEC.md`）
- [ ] 完成 `storage/db.rs`（SQLite 表结构、事务 CRUD、今日/总计流量统计与跨日归零）
- [ ] 完成 `parser/share_links.rs`（14 协议 18 种 URI 解析与导出）、`parser/clash_yaml.rs`（防 YAML Bomb + 保留 `clashConfig`）、`parser/deep_link.rs`
- [ ] 完成 `models/backup.rs`（`IceFlow Backup v1` 双向编解码与严格校验）
- **门禁命令**：
  ```powershell
  cargo test --manifest-path src-tauri/Cargo.toml
  ```
  *(要求：覆盖全部 14 协议解析、YAML 保留、DeepLink、Backup v1 往返与 DB CRUD，测试数 ≥ 40 且全部 PASS)*

### M2：Mihomo 配置生成器、Sidecar 管控与托盘
- [ ] 完成 `mihomo/config_builder.rs`（含全部 10 条归一化与守卫规则、路由规则编译器、DNS policy、自定义 YAML 安全注入）
- [ ] 完成 `mihomo/process.rs`（Sidecar 启动、随机 32 字节 Bearer Secret、`/version` 就绪探针、崩溃监控、热重载与退出清理）
- [ ] 完成 `mihomo/api.rs` 与 `mihomo/streams.rs`（`/traffic`、`/logs` 100ms 节流、`/connections` 按需推送）
- [ ] 完成 `services/tray.rs`（动态托盘图标 + 完整右键菜单联动）
- **门禁命令**：
  ```powershell
  cargo test --manifest-path src-tauri/Cargo.toml
  ```
  *(要求：`config_builder` 所有 10 条规则与路由/DNS/代理链单测全部 PASS)*

### M3：Windows 原生平台层、测速、订阅与全量 IPC
- [ ] 完成 `platform/mod.rs` Trait + `platform/windows.rs`（WinINET 注册表 + `InternetSetOptionW` 实时刷新、`active_proxy.lock` 崩溃自愈、UAC 提权重启、Wintun 检测、UWP `CheckNetIsolation`）+ `macos.rs` / `linux.rs` 存根
- [ ] 完成 `services/pac_server.rs`、`services/subscription.rs`（含 `subscription-userinfo` 解析与定时更新）、`services/speedtest.rs`（并发 TCPing、Mihomo 真连接延迟、下载测速、出口 IP、取消令牌）、`parser/qrcode.rs`（`xcap` + `rqrr`）、`services/updater.rs`
- [ ] 完成 `commands/*` 全部 IPC Command 注册与前端 `src/lib/tauri.ts` 强类型封装
- **门禁命令**：
  ```powershell
  cargo test --manifest-path src-tauri/Cargo.toml
  cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
  ```

### M4：IceFlow 主题系统与 v2rayN 主工作台
- [ ] 完成 `src/styles/tokens.css`（5 套主题 × 浅色/OLED 深色完整变量）与定时夜间模式调度（22:00–06:00）
- [ ] 完成 `src/i18n/locales/{zh-CN,zh-TW,en}.json` 完整三语字典
- [ ] 完成 `src/components/ui/*`（IceFlow 圆角卡片/胶囊/开关/弹窗/5 主题预览卡片）
- [ ] 完成 `TopMenuBar`、`MainWorkspace`（左右/上下/纯列表三模式 + `react-resizable-panels` 比例持久化）、`GroupPillBar`、`ProfileToolbar`、`ProfileTable`（TanStack 虚拟化表格、全部标准列、完整右键菜单与快捷键）、`BulkTestOverlay`、`StatusBar`
- **门禁命令**：
  ```powershell
  pnpm typecheck
  pnpm test
  ```

### M5：副面板三联监控与全部 11 个独立弹窗
- [ ] 完成 `InspectorPanel`：`LogsView`（定长 2000 行环形缓冲 + 级别/搜索过滤 + 滚底）、`ProxiesView`（模式切换 + 排序 + 整组测速 + IceFlow 节点卡片网格）、`ConnectionsView`（主机/进程过滤 + 一键断开 + 右键快速加规则）
- [ ] 完成全部 11 个独立弹窗：`OptionSettingsModal`（6 Tab）、`RoutingSettingsModal`、`DnsSettingsModal`（3 Tab）、`SubscriptionSettingsModal`、`NodeEditorModal`（14 协议表单 + YAML + 代理链/负载均衡编排）、`ImportConfirmModal`、`ShareQrModal`、`BackupRestoreModal`、`HotkeyModal`、`UwpLoopbackModal`、`AboutUpdateModal`
- [ ] 完整接入 `useTauriEvents` 与 `useKeyboardShortcuts`
- **门禁命令**：
  ```powershell
  pnpm typecheck
  pnpm test
  pnpm build
  ```

### M6：联调打包与最终自检验收
- [ ] 编写根目录最终用户文档 `README.md`（功能特性、构建方式、Mihomo 内核准备说明、快捷键与 IceFlow 备份互通说明）
- [ ] 运行全量自动化验证并执行 Tauri 桌面构建（Windows 下验证可执行文件产出）
- **最终门禁命令**：
  ```powershell
  cargo test --manifest-path src-tauri/Cargo.toml
  pnpm typecheck
  pnpm test
  pnpm build
  pnpm tauri build --no-bundle
  ```
  *(如宿主机已安装 WiX / NSIS，继续执行 `pnpm tauri build` 输出安装包)*

---

## 3. 最终交付报告格式要求

下游 Agent 在全部里程碑完成后，必须输出一份结构化验收总结，包含：
1. **需求覆盖对照表**：逐条列出 `docs/REQUIREMENTS.md` 中所有 `FR-*` 与 `NFR-*` 的完成状态（已完成 / 受限原因与后续方案）。
2. **验证命令实测结果**：贴出 `cargo test`、`cargo clippy`、`pnpm typecheck`、`pnpm test`、`pnpm build`、`tauri build` 的实际退出码与通过用例数。
3. **快速启动指南**：说明开发者如何运行 `scripts/fetch-mihomo.ps1` 与 `pnpm tauri dev` 在本地启动 IceDesk。
