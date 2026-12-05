<p align="center">
  <img src="public/icedesk.svg" alt="IceDesk 图标" width="88" height="88">
</p>

<h1 align="center">IceDesk</h1>

<p align="center"><strong>IceFlow 的 Windows 桌面代理客户端，使用 Mihomo 内核</strong></p>

<p align="center">
  <a href="https://github.com/HlONGlin/IceDesk/releases/latest"><img src="https://img.shields.io/github/v/release/HlONGlin/IceDesk?label=Download%20for%20Windows%20x64&amp;style=for-the-badge&amp;labelColor=172554&amp;color=2563eb" alt="下载 Windows x64 最新版"></a>
</p>

<p align="center">
  <a href="#界面预览">界面预览</a> ·
  <a href="#安装与上手">安装指南</a> ·
  <a href="#主要功能">功能一览</a> ·
  <a href="#备份与迁移">备份与迁移</a> ·
  <a href="docs/README.md">开发文档</a>
</p>

## 界面预览

以下为 **IceDesk 0.1.4** 的界面截图。节点、订阅地址、测速结果和连接记录均为演示数据。点击图片可查看原图。

### 工作台

[![IceDesk 浅色工作台，上方是带有 TCP 和 UDP 延迟结果的节点表格，下方是运行日志](docs/screenshots/workspace.png)](docs/screenshots/workspace.png)

在默认的上下分栏中，上方切换分组和测速，下方可查看运行日志、策略组或实时连接。TCP 与 UDP 测试结果共用一列，状态栏可直接切换系统代理和路由。

<details>
<summary>查看深色主题与实时连接</summary>

[![薄荷绿深色工作台，下方的实时连接显示目标地址、代理链、匹配规则及进程](docs/screenshots/connections-dark.png)](docs/screenshots/connections-dark.png)

</details>

### 路由与节点组织

[![路由编辑器从左到右展示路由方案、规则列表和规则编辑区](docs/screenshots/routing.png)](docs/screenshots/routing.png)

在同一个窗口切换路由方案、调整匹配顺序，并为指定域名选择出站节点或分组。

<table>
  <tr>
    <th width="50%">订阅与分组</th>
    <th width="50%">代理链</th>
  </tr>
  <tr>
    <td valign="top">
      <a href="docs/screenshots/groups.png"><img src="docs/screenshots/groups.png" alt="分组管理窗口中的分组类型、订阅地址、前置节点和落地节点"></a><br>
      转换分组类型，设置订阅刷新间隔、筛选规则和前置或落地节点。
    </td>
    <td valign="top">
      <a href="docs/screenshots/chain.png"><img src="docs/screenshots/chain.png" alt="代理链编辑器的可用节点列表和按连接顺序排列的两跳节点"></a><br>
      按分组搜索候选节点，批量添加后调整各跳的连接顺序。
    </td>
  </tr>
</table>

### 外观与 Windows 托盘

<table>
  <tr>
    <th width="73%">外观设置</th>
    <th width="27%">托盘菜单</th>
  </tr>
  <tr>
    <td valign="top">
      <a href="docs/screenshots/appearance.png"><img src="docs/screenshots/appearance.png" alt="参数设置中的五套主题卡片、夜间模式和窗口布局选项"></a><br>
      选择主题、夜间模式、窗口布局及开机启动方式。
    </td>
    <td valign="top">
      <a href="docs/screenshots/tray.png"><img src="docs/screenshots/tray.png" alt="托盘菜单显示系统代理选项和当前路由、分组及节点"></a><br>
      快速切换路由、分组和节点。分组选择与主窗口同步。
    </td>
  </tr>
</table>

## 安装与上手

从 [最新发行版](https://github.com/HlONGlin/IceDesk/releases/latest) 下载 Windows x64 版本。

| 下载文件 | 使用方式 |
| --- | --- |
| `*_x64-setup.exe` | 运行安装向导 |
| `*.msi` | 使用 Windows Installer 安装 |
| `*_x64-portable.zip` | 解压后运行 `IceDesk.exe`，并保留同级 `resources` 文件夹 |
| `SHA256SUMS.txt` | 核对下载文件的 SHA‑256 |

1. 安装或解压后打开 IceDesk，从「服务器」导入分享链接、订阅、Clash YAML、SIP008 或二维码。已有 v2rayN 数据可直接导入备份。
2. 选中节点后按 <kbd>Enter</kbd> 连接，再通过状态栏或托盘调整系统代理和路由。启用 TUN 需要管理员权限。

EXE、MSI 安装包和 ZIP 便携版均附带 Mihomo、Geo 分流数据、Wintun 及第三方许可说明。使用便携版时，请完整解压并保留 `IceDesk.exe` 同级的 `resources` 文件夹。

## 主要功能

| 功能 | 可完成的操作 |
| --- | --- |
| 节点与测速 | 编辑 14 种协议的节点，测试 TCPing、真连接延迟、UDP、下载速度和出口 IP。延迟列显示最近一次 TCP 或 UDP 结果。 |
| 订阅与分组 | 定时刷新订阅，按规则筛选节点，配置自定义请求头。通过「管理分组 → 分组类型」在订阅和本地分组之间转换，同时保留现有节点。 |
| 路由与代理 | 配置代理链、负载均衡、DNS 分流与 Mihomo YAML 覆写。在状态栏切换系统代理、TUN 和路由方案。 |
| Windows 工作台 | 切换左右分栏、上下分栏和纯列表布局，查看运行日志、策略组和实时连接。主窗口和托盘同步分组选择。 |
| 外观与语言 | 选择五套 IceFlow 主题、定时夜间模式，以及简体中文、繁體中文和 English。 |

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

## 备份与迁移

在「设置 → 备份与恢复」中选择文件。

| 文件格式 | 导入行为 |
| --- | --- |
| v2rayN ZIP、`guiNDB.db` 或含节点列表的旧版 `guiNConfig.json` | 将兼容的节点和分组合并到现有数据。相同订阅地址和同名本地分组会复用，重复节点会跳过。 |
| IceFlow Backup v1 JSON | 恢复节点、分组、订阅和移动端兼容设置。 |
| IceDesk 桌面 ZIP | 同时恢复工作台布局、列宽、全局热键、路由方案和覆盖模板。 |

IceFlow JSON 和 IceDesk ZIP 恢复时会替换当前数据并停止连接。备份文件含节点凭据和订阅链接，请保存在可信位置。v2rayN 迁移完成后，新订阅可手动刷新，路由、DNS 和内核设置可在 IceDesk 中配置。

## 第三方组件

便携 ZIP 随附 Mihomo、Geo 规则数据和 Wintun 的许可文本、版本与来源，详见 [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md)。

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
