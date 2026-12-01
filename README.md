# IceDesk

IceDesk 是 IceFlow 的 Windows 桌面代理客户端，使用 Mihomo 内核。节点、分组、日志、策略组和实时连接集中在同一个工作台，可切换左右分栏、上下分栏和纯列表布局。

## 下载与上手

从 [GitHub Releases](https://github.com/HlONGlin/IceDesk/releases/latest) 下载 Windows x64 版本。日常使用可选择 `-setup.exe` 安装包。Release 也提供 MSI 安装包和可直接运行的独立 EXE。

1. 首次打开时，在顶部提示点击「下载内核」，或选择已有的 Mihomo 可执行文件。应用内下载也会准备 Geo 分流数据。
2. 从「服务器」导入分享链接、订阅、Clash YAML、SIP008 或二维码。使用 v2rayN 的用户可在「设置 → 备份与恢复」中导入备份。
3. 选中节点后按 Enter 连接。用底部状态栏或托盘调整系统代理和路由。TUN 需要管理员权限和匹配系统架构的 Wintun。

## 界面预览

![IceDesk 工作台的上下分栏布局，节点列表在同一列展示 TCP 或 UDP 延迟](docs/screenshots/workspace.png)

<details>
<summary>查看分组管理界面</summary>

![IceDesk 分组管理窗口，右侧可设置分组类型、订阅地址、前置和落地节点](docs/screenshots/groups.png)

</details>

截图中的节点、订阅和测速数值均为演示数据。

## 主要功能

- **节点与测速**支持 14 种协议，加上 TCPing、真连接延迟、UDP、下载速度、出口 IP 和批量测试。延迟列显示该节点最近一次测试的 TCP 或 UDP 结果。
- **订阅与分组**支持定时更新、筛选、自定义请求头以及订阅分组和本地分组双向转换。分组切换在主窗口和托盘之间同步。
- **路由与代理**支持代理链、负载均衡、路由方案、DNS 分流、系统代理、TUN 和 Mihomo YAML 覆写。
- **桌面设置**提供五套 IceFlow 主题、定时夜间模式，以及简体中文、繁體中文和 English。

## 绕过大陆的定时更新

从状态栏或托盘的路由菜单选择「绕过大陆」。方案使用 MetaCubeX 的 GeoSite 和 GeoIP 匹配大陆域名与 IP，并将局域网地址直连。下载好的数据可在离线时使用。「设置 → 参数设置 → 内核与资源」可查看 Geo 文件、手动更新，以及调整自动更新间隔。默认每 24 小时检查一次，设为 0 可关闭。

自动更新在 Mihomo 运行 GeoSite／GeoIP 分流时进行。Mihomo 校验并加载新数据，更新失败时保留已加载的数据，IceDesk 会在 30 分钟后重试。[上游构建与发布](https://github.com/MetaCubeX/meta-rules-dat)

## 常用快捷键

| 快捷键 | 操作 |
| --- | --- |
| Ctrl+V、Ctrl+S | 从剪贴板导入或扫描屏幕二维码 |
| Ctrl+,、F5 | 打开参数设置或重载内核 |
| Enter、Ctrl+D、Delete | 连接选中节点、编辑或删除 |
| Ctrl+A、Ctrl+C、Ctrl+F | 全选当前列表、复制分享链接或显示二维码 |
| Ctrl+O、Ctrl+R、Ctrl+T、Ctrl+E | TCPing、真连接延迟、下载测速或当前列表综合测速 |
| T、U、D、B | 置顶、上移、下移、置底 |
| Esc | 关闭弹窗或退出搜索 |

表格快捷键在节点列表获得焦点后生效。可在「设置 → 全局快捷键」中录制 Windows 全局组合键。

## 备份与恢复

在「设置 → 备份与恢复」中选择 IceFlow Backup v1 JSON 或 IceDesk 桌面 ZIP。JSON 包含节点、分组、订阅和移动端兼容设置。ZIP 还包含桌面分栏、列宽、全局热键、路由方案和覆盖模板。恢复会替换当前数据并停止连接。备份文件含节点凭据和订阅链接，请保存在可信位置。

同一窗口可导入 v2rayN 的 ZIP 备份，也可直接选择其中的 `guiNDB.db` 或含节点列表的旧版 `guiNConfig.json`。确认后，兼容节点和分组合并到现有数据。相同订阅地址和同名本地分组会复用，重复节点会跳过。新订阅支持手动更新，路由、DNS 和内核设置在 IceDesk 中配置。

## Windows 开发与构建

准备 Node.js、pnpm、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 WebView2 Runtime。在仓库根目录运行以下命令。

~~~powershell
pnpm install --frozen-lockfile
.\scripts\fetch-mihomo.ps1
pnpm tauri dev
~~~

开发脚本会把 Mihomo、Geo 数据和 Wintun 放入 `src-tauri/resources/`。可用 `-Version` 和 `-Architecture` 指定内核版本与架构。已有内核时，可跳过下载脚本，在应用内选择该可执行文件。

~~~powershell
pnpm typecheck
pnpm test
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib
pnpm tauri build --no-bundle
pnpm tauri build --ci
~~~

独立 EXE 位于 `src-tauri/target/release/icedesk.exe`，NSIS 和 MSI 安装包位于同目录下的 `bundle/nsis/` 和 `bundle/msi/`。开发构建的安装包会携带已加入 `src-tauri/resources/` 的文件。项目规格和 Windows 联调记录见 [开发文档](docs/README.md)与 [验收报告](docs/ACCEPTANCE.md)。
