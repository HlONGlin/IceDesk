# IceDesk 0.1.0 验收报告

验收日期为 2026 年 12 月 1 日。构建和桌面联调在 Windows x64 上完成，使用 Mihomo v1.19.34。

## 构建与测试

| 命令 | 退出码 | 实测结果 |
| --- | ---: | --- |
| `pnpm install` | 0 | M0 依赖安装完成 |
| `cargo check --manifest-path src-tauri/Cargo.toml` | 0 | Rust 工程通过检查 |
| `cargo test --manifest-path src-tauri/Cargo.toml` | 0 | 74 通过、0 失败，1 个真实内核用例单独运行 |
| `cargo test --manifest-path src-tauri/Cargo.toml real_mihomo_start_hot_reload_and_stop -- --ignored` | 0 | 1 通过，覆盖端口占用、启动、重载前取消、热重载及停止 |
| `cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings` | 0 | 无警告 |
| `pnpm typecheck` | 0 | TypeScript 检查通过 |
| `pnpm test` | 0 | 6 通过、0 失败 |
| `pnpm build` | 0 | Vite 生产构建无警告 |
| `pnpm tauri build --no-bundle` | 0 | 生成 Windows x64 可执行文件 |
| `pnpm tauri build --ci` | 0 | 生成 NSIS 与 MSI 安装包 |

产物在 `src-tauri/target/release/` 下，包括 `icedesk.exe`、`bundle/nsis/IceDesk_0.1.0_x64-setup.exe` 和 `bundle/msi/IceDesk_0.1.0_x64_en-US.msi`。桌面联调使用发布可执行文件。安装与卸载仍待实机验证。

## Windows 桌面联调

| 场景 | 实测结果 |
| --- | --- |
| 无内核启动 | 工作区可用，顶部显示下载及选择可执行文件的操作。 |
| 随附内核启动 | 检测到 Mihomo 与 x64 Wintun。单次干净启动到 WebView 工作区可交互为 1.33 秒，含探测开销。 |
| 单实例与确认导入 | 向运行中实例传入 SOCKS5 URI。确认前节点数为零，选择分组并确认后写入一条，活动节点保持未选。 |
| 内核与策略组 | 两个节点激活切换复用同一 Controller 端口，策略组出口切换立即反映在实时面板。 |
| 外观独立于内核 | 连接中切换薄荷绿、深色、英语及测速 URL，Controller 端口和临时 Direct 模式保持。 |
| WinINET | 实际验证 Automatic、PAC、Keep existing 及正常退出后的四项注册表值精确还原。 |
| 异常终止及会话结束通知 | 强制终止测试宿主后，监护进程恢复四项 WinINET 值并清除恢复日志，Job Object 关闭 Mihomo。另向窗口定向发送 `WM_QUERYENDSESSION`，验证恢复与关闭。实际注销和重启待实机验证。 |
| 实时连接与流量 | 本地 SOCKS5 夹具产生代理流量。连接出现在监控表格，流量记到实际策略组成员。 |
| JSON 与 ZIP | 从桌面导出 IceFlow v1 和 IceDesk ZIP，删除节点后分别恢复，节点数恢复且核心停止。 |
| 弹窗与渲染 | 用发布 WebView 实测参数设置六个标签、节点快捷键、QR 生成、PNG 二维码解析和 YAML 编辑器。解析二维码只生成导入预览。 |
| 万节点表格 | 实际导入额外 10,000 条节点，视口挂载 20 行。约 6.5 秒从首行滚动到末行，WebView 动画帧回调平均 182.8 次/秒，间隔 P95 为 10 毫秒，最大 25 毫秒。这项测试未统计合成器实际呈现帧数。 |
| 托盘内存 | 初测关闭窗口约 2 秒后为 143.3 MiB。接入 WebView2 低内存模式及挂起后，无调试端口的发布版前台为 108.3 MiB，隐藏后约 2 秒为 90.9 MiB，约 14 秒为 89.4 MiB。统计宿主与六个 WebView 子进程的私有工作集，排除 Mihomo。通过第二实例唤醒隐藏窗口后，原 WebView 状态和运行中的 Controller 均保留。 |

## FR 逐项验收

| 编号 | 状态 | 证据或待复测范围 |
| --- | --- | --- |
| FR-UI-01 | 已完成 | 顶部菜单、主题与明暗控制、更新入口和退出已接入。 |
| FR-UI-02 | 已完成 | 三种分栏、拖拽比例和窗口状态持久化。 |
| FR-UI-03 | 已完成 | 入站端口、LAN、TUN、系统代理、路由、活动节点和实时速率。 |
| FR-UI-04 | 已验证主要路径 | 实测关闭窗口后托盘驻留，恢复窗口后保留 WebView 状态和 Controller。各托盘菜单项待在安装机逐项复测。 |
| FR-UI-05 | 已验证 | 发布 WebView 接收第二个进程的节点 URI 并展示导入确认。五类安装 Scheme 已配置。 |
| FR-UI-06 | 实现，待实机复测 | 热键录制、冲突校验和原生注册已接入。待逐一验证六种 Windows 热键操作。 |
| FR-NODE-01 | 已完成 | 分组胶囊、计数、订阅提示、右键和拖拽排序。 |
| FR-NODE-02 | 已完成 | 搜索、列宽适配、真连接与综合测速、排序方式。 |
| FR-NODE-03 | 已验证 | 万节点虚拟化及末行滚动，含标准列、选择、调宽和改列。 |
| FR-NODE-04 | 已完成 | 节点操作菜单与快捷键。QR 和编辑快捷键在发布 WebView 验证。 |
| FR-NODE-05 | 已验证核心流程 | 确认模态的 Vitest 测试、第二实例链接、剪贴板类型 IPC 和 PNG 二维码导入预览已验证。实际屏幕扫描待复测。 |
| FR-NODE-06 | 已完成 | 14 协议表单与 YAML/JSON 编辑。Rust 测试验证编辑字段后保留原生扩展。未逐一连接全部协议的远端服务器。 |
| FR-NODE-07 | 已完成 | 可编辑前置和落地节点、多跳链、策略组、地区别名匹配。测试验证链路防环和订阅策略映射。 |
| FR-NODE-08 | 实现，部分验证 | 分享 URI、QR 和 YAML 导出已接入，实测 QR 生成。待在目标机复测复制图片和保存 PNG。 |
| FR-SUB-01 | 已完成 | 订阅编辑、HTTPS 校验、手动允许 HTTP、筛选与排序、前后置节点和负载均衡。 |
| FR-SUB-02 | 已完成 | 解析覆盖 YAML、Base64、明文、SIP008，流量头有单测和界面展示。 |
| FR-SUB-03 | 已完成 | 四种更新入口，Rust 测试覆盖保留手动节点和活动节点继承。 |
| FR-SUB-04 | 实现，待长时复测 | 定时刷新已接入。待用受控订阅源验证跨更新间隔及网络失败场景。 |
| FR-MON-01 | 已完成 | 运行日志缓冲、筛选、选择复制、文件日志及保留期。 |
| FR-MON-02 | 已验证 | 真实 Mihomo 模式和策略出口切换，自动刷新和测速入口已接入。 |
| FR-MON-03 | 已验证 | 实时连接事件和表格已通过本地 SOCKS5 流量测试，筛选、断开及快速加规则入口已接入。 |
| FR-CORE-01 | 已验证 | 缺失提示、真实启动、配置校验、端口冲突提示、热重载和停止。 |
| FR-CORE-02 | 已验证核心流程 | 本地 Mixed 监听以真实流量验证。Rust 测试覆盖 LAN 鉴权，独立入站组合待额外实测。 |
| FR-CORE-03 | 已验证 | WinINET Automatic、PAC、Keep existing 和退出还原经过实测。Clear 由平台实现。 |
| FR-CORE-04 | 实现，待原生 TUN 验证 | 已检查 x64 Wintun 并接入提权，当前未实测管理员 UAC 对话框及虚拟网卡接管。 |
| FR-CORE-05 | 实现，部分验证 | TCPing 回环用例通过。真连接、下载、出口查询和组合取消已接入，待以可控代理测试各类远端结果。 |
| FR-CORE-06 | 已验证主要路径 | SQLite 跨日和累计用例通过，真实策略组流量按实际成员归属。极短连接可能在 WebSocket 快照间隔内完成。 |
| FR-CORE-07 | 实现，部分验证 | 拉取脚本实测获得内核、Geo 和 Wintun；UI 支持镜像和本地 Geo 时间。应用内更新待实测更多镜像及正在运行时的替换。 |
| FR-CORE-08 | 实现，待提权复测 | Windows 管理员重启及 UWP 回环工具已接入。待在有权限的测试机修改和还原豁免。 |
| FR-ROUTE-01 | 已完成 | 创建、编辑、复制、删除、拖拽、区域预设及状态栏切换。 |
| FR-ROUTE-02 | 已验证主要路径 | 发布版实测 JSON 导入，解析器覆盖单条件及可映射为编辑器字段的 AND/OR 组合。发布 WebView 导入的复合规则通过真实内核校验，Rust 测试验证 YAML 往返保留 IceDesk 本地出口 ID。超出编辑器表达范围的任意逻辑、外部出口及扩展参数需使用完整 Mihomo YAML。 |
| FR-ROUTE-03 | 实现，待网络复测 | 远程规则格式、计划刷新与手动刷新对接 Mihomo。待复测 MRS、YAML 和 TEXT 样本。 |
| FR-DNS-01 | 已完成 | 基础 DNS、节点域名解析、Fake-IP、Hosts 和自定义 YAML 已接入。 |
| FR-TPL-01 | 已完成 | 可查看生成配置，支持 Merge 覆写及控制面、系统监听保护。 |
| FR-THEME-01 | 已验证核心流程 | 主题 Token、定时调度单测、真实连接中的主题切换均通过。 |
| FR-THEME-02 | 已验证核心流程 | 三档字号和三语字典已接入，实测语言即时切换且连接持续。 |
| FR-SYNC-01 | 部分验证 | Windows 发布版完成 IceFlow v1 JSON 和桌面 ZIP 往返。待用 Android IceFlow 各导入一次确认双向互通。 |
| FR-APP-01 | 实现，待系统与发布复测 | Windows 开机自启、托盘启动和 GitHub 更新提示已接入，待验证系统登录及存在更新版本时的体验。 |

## NFR 逐项验收

| 编号 | 状态 | 证据或待复测范围 |
| --- | --- | --- |
| NFR-PERF-01 | 内存目标未达 | 单次冷启动 1.33 秒。托盘私有工作集约 14 秒后为 89.4 MiB，高于 80 MB 目标。万节点滚动平均回调频率超过 60 次/秒，最长间隔超过 16.7 毫秒，稳定 60 FPS 未达验收条件。 |
| NFR-SEC-01 | 已验证主要路径 | Controller 本地绑定和随机 32 字节凭据，Rust 用例验证日志脱敏与 YAML 体积、深度、别名限制。 |
| NFR-REL-01 | 已验证主要路径 | 正常退出、强制终止、目标窗口收到 `WM_QUERYENDSESSION` 三种路径均实测恢复 WinINET。强制终止后同时确认 Mihomo 和代理监护进程均退出。实际 Windows 注销与重启待复测。 |
| NFR-UX-01 | 已验证主要路径 | 测速、订阅、内核重载和 TUN 提供非阻塞进度和取消入口。真实内核测试验证配置提交前取消保持原连接，提交后会完成事务。TUN 的提权及实机取消待复测。 |
| NFR-PORT-01 | 部分验证 | Windows 平台层、macOS 和 Linux 存根已实现。本次构建与运行覆盖 Windows x64。 |
| NFR-TEST-01 | 已验证 | Rust、Clippy、Vitest、tsc、Vite 和两种 Windows 安装器构建通过。 |

## 快速启动

~~~powershell
pnpm install
.\scripts\fetch-mihomo.ps1
pnpm tauri dev
~~~
