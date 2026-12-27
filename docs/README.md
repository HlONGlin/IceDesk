# IceDesk 项目规范与实现方案文档索引

**IceDesk** 是 [IceFlow](https://github.com/HlONGlin/IceFlow) 的官方桌面端产品：
- **核心引擎**：**多内核架构（默认内置纯 Rust `IceCore` 引擎，按需可选 `Mihomo` 兼容模式）**——新用户默认开箱即用零外部依赖的 `IceCore`（模块化纯 Rust 数据面 + 原生 Wintun 双栈 TUN + 真实浏览器 uTLS 指纹），并保留 `Mihomo` Sidecar 控制面支持高阶 YAML 覆写与用户自由切换
- **交互与功能布局**：完整参考 **v2rayN**（桌面工作台、顶部菜单栏、分组标签 + 节点表格、可拆分副面板、底部状态栏、系统托盘与快捷键）
- **视觉与主题风格**：忠实承袭 **IceFlow**（iOS/Material3 融合的极简圆润质感、5 套品牌主题 + OLED 深色模式、语义色与动效规范）
- **技术栈**：**Tauri v2 + Rust + React 19 + TypeScript + Vite + Tailwind CSS v4**
- **平台策略**：跨平台架构设计，**Windows 10/11 首发并完整适配**（系统代理、TUN 提权与 Wintun、UWP 回环豁免、开机自启、全局快捷键、DeepLink），通过 Rust Platform Trait 预留 macOS / Linux 适配层。

---

## 文档阅读顺序

| 序号 | 文档 | 用途 | 面向阶段 |
| :--- | :--- | :--- | :--- |
| 0 | [AGENT_PROMPT.md](../AGENT_PROMPT.md) | **下游 Agent 一键式生成总控指令**：执行纪律、分阶段顺序、门禁验证命令与自检清单 | 全程总控 |
| 1 | [REQUIREMENTS.md](./REQUIREMENTS.md) | **完整产品需求清单**：按模块编号（`FR-*` / `NFR-*`）、优先级（P0/P1/P2）与逐条验收标准 | 需求对齐 & 验收 |
| 2 | [UI_DESIGN_SYSTEM.md](./UI_DESIGN_SYSTEM.md) | **UI 设计系统与 v2rayN 布局融合规范**：IceFlow 5 主题色板、CSS 变量、圆角/字号/动效、桌面主窗口与各弹窗线框图、快捷键表 | 前端 UI 实现 |
| 3 | [DATA_AND_MIHOMO_SPEC.md](./DATA_AND_MIHOMO_SPEC.md) | **数据模型与 Mihomo 映射规范**：TS/Rust 共享数据结构、IceFlow Backup v1 双向互通、14 协议解析器、Mihomo 配置生成器与 Controller API 契约 | 后端核心 & 协议层 |
| 4 | [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) | **技术架构与分阶段实现方案**：Tauri v2 工程目录蓝图、Rust 模块划分、IPC Command/Event 清单、Windows 平台原生实现、Milestone 0~6 交付计划与测试方案 | 工程落地 & CI |
| 5 | [OPTIMIZATION_SHOWCASE.md](./OPTIMIZATION_SHOWCASE.md) | **当前版本优化展示**：工作台截图、双内核与网络能力概览、悬浮球动效示意 | 界面演示 |
| 6 | [ICEDESK_SHELL_SHOWCASE.md](./ICEDESK_SHELL_SHOWCASE.md) | **隔离式 UI 外壳动效**：不接触本地内核的悬浮球、控制面板和工作台动画演示 | 方案评审 & 录屏素材 |

---

## 核心设计原则（不可违背）

1. **安全退出不留断网隐患**：应用退出、崩溃恢复或核心异常终止时，必须保证自动恢复/清除 Windows 系统代理并优雅回收 Mihomo 子进程与 TUN 接口。
2. **IceFlow 生态互通**：数据模型与 `BackupDocument`（`format: "IceFlow", version: 1`）保持向后与双向兼容，用户可在 Android 端 IceFlow 与桌面端 IceDesk 之间无缝互导节点、订阅、分组与路由规则。
3. **多核协同、默认 IceCore、严禁静默丢字段**：默认优先使用内置纯 Rust `IceCore` 引擎（通过 `icecore_adapter` 严格编译并在不兼容特性时给出可解释原因或自动回落 `Mihomo`）；同时完整保留 `Mihomo` 兼容模式供用户按需自由选择，绝不静默忽略不支持的配置字段。
4. **v2rayN 效率 × IceFlow 美感**：保留 v2rayN 极高的桌面信息密度与键盘操作效率（多选、快捷键、表格列、状态栏直控、分栏实时监控），同时彻底摒弃传统 WinForms 灰硬边框感，全部使用 IceFlow 的色板、留白、圆角、胶囊徽标与柔和选态。
5. **零硬编码颜色**：所有 UI 组件必须消费主题 CSS Variables / Tailwind 语义 Token，确保 5 套主题 × 明暗模式切换时 100% 视图即时同步。
