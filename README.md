# IceDesk

IceDesk 是 IceFlow 的 Windows 桌面代理客户端，使用 Mihomo 内核。主工作区把节点与分组、日志、策略组和实时连接放在同一个窗口里。可以切换左右分栏、上下分栏和纯列表布局。

- 导入分享链接、Clash YAML、SIP008、二维码和订阅。外部导入需要确认目标分组，确认后可从表格手动连接。
- 支持 14 种协议的节点编辑、代理链、负载均衡、路由方案、DNS 分流及 Mihomo YAML 覆写。
- 从状态栏或托盘切换 Windows 系统代理和 TUN。TUN 需要匹配系统架构的 Wintun 和管理员权限。
- 提供五套 IceFlow 主题、定时夜间模式，以及简体中文、繁體中文和 English。

## Windows 开发启动

准备 Node.js、pnpm、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 WebView2 Runtime。在仓库根目录运行以下命令。

~~~powershell
pnpm install
.\scripts\fetch-mihomo.ps1
pnpm tauri dev
~~~

脚本默认下载固定版本 Mihomo v1.19.34，同时准备 GeoIP、GeoSite、MMDB 和 Wintun。可传入 `-Version` 或 `-Architecture` 选择版本与架构。资源放在 `src-tauri/resources/`。离线时可以跳过下载步骤，启动后使用顶部提示中的「选择可执行文件」。应用也可以在联网时从这个提示下载官方内核。

## 绕过大陆的定时更新

从状态栏或托盘的路由菜单选择「绕过大陆」。方案使用 MetaCubeX 的 GeoSite 和 GeoIP 匹配大陆域名与 IP，并将局域网地址直连。内置数据可在离线时使用。「设置 → 参数设置 → 内核与资源」可查看 Geo 文件、手动更新，以及调整自动更新间隔。默认每 24 小时检查一次，设为 0 可关闭。

自动更新在 Mihomo 运行 GeoSite／GeoIP 分流时进行。Mihomo 校验并加载新数据，更新失败时保留已加载的数据，IceDesk 会在 30 分钟后重试。[上游构建与发布](https://github.com/MetaCubeX/meta-rules-dat)

## 构建和验证

~~~powershell
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
pnpm typecheck
pnpm test
pnpm build
pnpm tauri build --no-bundle
pnpm tauri build --ci
~~~

独立可执行文件位于 `src-tauri/target/release/icedesk.exe`。随独立程序分发内核时，把 `src-tauri/resources/` 中的资源复制到可执行文件旁的 `resources/` 目录。NSIS 和 MSI 安装包会打包构建时已准备的资源，分别位于 `src-tauri/target/release/bundle/nsis/` 和 `src-tauri/target/release/bundle/msi/`。

## 常用快捷键

| 快捷键 | 操作 |
| --- | --- |
| Ctrl+V、Ctrl+S | 从剪贴板导入或扫描屏幕二维码 |
| Ctrl+,、F5 | 打开参数设置或重载内核 |
| Enter、Ctrl+D、Delete | 连接选中节点、编辑或删除 |
| Ctrl+A、Ctrl+C、Ctrl+F | 全选当前列表、复制分享链接或显示二维码 |
| Ctrl+O、Ctrl+R、Ctrl+T | TCPing、真连接延迟或下载测速 |
| T、U、D、B | 置顶、上移、下移、置底 |
| Esc | 关闭弹窗或退出搜索 |

表格快捷键在节点列表获得焦点后生效。可在「设置 → 全局快捷键」中录制 Windows 全局组合键。

## 备份与恢复

在「设置 → 备份与恢复」中选择 IceFlow Backup v1 JSON 或 IceDesk 桌面 ZIP。JSON 包含节点、分组、订阅和移动端兼容设置。ZIP 还包含桌面分栏、列宽、全局热键、路由方案和覆盖模板。恢复会替换当前数据并停止连接。备份文件含节点凭据和订阅链接，请保存在可信位置。

同一窗口可导入 v2rayN 的 ZIP 备份，也可直接选择其中的 `guiNDB.db` 或含节点列表的旧版 `guiNConfig.json`。确认后，兼容节点和分组合并到现有数据。相同订阅地址和同名本地分组会复用，重复节点会跳过。新订阅支持手动更新，路由、DNS 和内核设置在 IceDesk 中配置。

构建命令、Windows 联调结果与逐项状态见 [验收报告](docs/ACCEPTANCE.md)。
