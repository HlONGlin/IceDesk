<p align="center">
  <img src="public/icedesk.svg" alt="IceDesk 图标" width="88" height="88">
</p>

<h1 align="center">IceDesk</h1>

<p align="center"><strong>IceFlow 的 Windows 桌面代理客户端 · 多内核架构，默认内置纯 Rust IceCore 引擎</strong></p>

<p align="center">
  <a href="https://github.com/HlONGlin/IceDesk/releases/latest"><img src="https://img.shields.io/badge/Download%20for%20Windows%20x64-2563eb?style=for-the-badge" alt="下载 Windows x64 最新版"></a>
</p>

<p align="center">
  <a href="#多内核引擎">多内核引擎</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#安装与上手">安装指南</a> ·
  <a href="#主要功能">功能一览</a> ·
  <a href="#备份与迁移">备份与迁移</a> ·
  <a href="docs/README.md">开发文档</a>
</p>

## 多内核引擎

IceDesk 现已升级为**多内核架构**，新安装与升级用户**默认使用全新内置的纯 Rust 内核 `IceCore`**，开箱即用、无需额外下载外置内核，同时完整保留 `Mihomo` 兼容模式供按需切换：

| 内核模式 | 说明 | 适用场景 |
| --- | --- | --- |
| **自动双引擎（默认，优先 IceCore）** | 新用户与默认配置自动优先使用内置纯 Rust `IceCore`；当配置包含原始 Clash YAML 覆写等外置专有特性时，自动无缝回落至 `Mihomo` | **推荐绝大多数用户使用** |
| **纯 Rust 独立模式（IceCore）** | 强制仅使用内置 `IceCore` 运行，零子进程、极低内存占用与空闲功耗、原生高速转发与真实浏览器级 uTLS 指纹 | 追求极致轻量、低功耗与零外部依赖 |
| **兼容 Mihomo 模式** | 切换为传统 `Mihomo` 外置内核运行，支持在「设置 → 参数设置 → 内核与资源」一键下载或手动指定本地 `mihomo.exe` | 依赖 Clash 高级覆写脚本或特定 Mihomo 行为 |

> 可随时在 **「设置 → 参数设置 → 内核与资源 → 代理内核引擎」** 中自由切换内核，状态栏也会实时展示当前运行引擎（`IceCore` / `Mihomo`）。

## 界面预览

以下为 **IceDesk** 的界面截图。节点、订阅地址、测速结果和连接记录均为演示数据。点击图片可查看原图。

### 工作台

[![IceDesk 浅色工作台，上方是带有 TCP 和 UDP 延迟结果的节点表格，下方是运行日志](docs/screenshots/workspace.png)](docs/screenshots/workspace.png)

在默认的上下分栏中，上方切换分组和测速，下方可查看运行日志、策略组或实时连接。TCP 与 UDP 测试结果共用一列，状态栏可直接切换系统代理、TUN、路由方案以及查看当前代理内核。

<details>
<summary>查看深色主题与实时连接</summary>

[![薄荷绿深色工作台，下方的实时连接显示目标地址、代理链、匹配规则及进程](docs/screenshots/connections-dark.png)](docs/screenshots/connections-dark.png)

</details>

### 路由与节点组织

[![路由编辑器从左到右展示路由方案、规则列表和规则编辑区](docs/screenshots/routing.png)](docs/screenshots/routing.png)

在同一个窗口切换路由方案、调整匹配顺序，并为指定域名、IP 或进程选择出站节点或分组。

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
| `*-lite-setup.exe` / `*-setup-full.exe` | 精简版 / 完整版安装向导 |
| `*.msi` | 使用 Windows Installer 安装 |
| `*-lite-portable.zip` / `*-portable-full.zip` | 精简版 / 完整版便携包，完整解压后运行 `IceDesk.exe`，保留同级 `resources` 文件夹 |
| `SHA256SUMS.txt` | 核对下载文件的 SHA‑256 |

1. 安装或解压后打开 IceDesk，默认即启用内置纯 Rust **IceCore** 内核，无需额外下载任何外置核心。
2. 从「服务器」导入分享链接、订阅、Clash YAML、sing-box / Xray JSON、SIP008 或二维码；已有 v2rayN 数据可直接导入备份。
3. 选中节点后按 <kbd>Enter</kbd> 连接，再通过状态栏或托盘调整系统代理、TUN 和路由。启用 TUN 需要管理员权限。

从 v0.4.2 起，精简版（Lite）和完整版（Full）均内置 **IceCore**，附带 Wintun、GeoIP、GeoSite、Country 数据和第三方许可。精简版可在「设置 → 参数设置 → 内核与资源」下载 Mihomo 或指定本地路径。完整版另附 `resources/mihomo.exe`，可直接切换至 Mihomo 或混合模式。旧版自动升级默认选择精简版，首次使用完整版请手动下载。便携版切换版本时请解压到空目录。

## 主要功能

| 功能 | 可完成的操作 |
| --- | --- |
| 多内核与全协议支持 | 默认内置纯 Rust **IceCore**（支持 VLESS + REALITY/Vision/XHTTP、VMess、Trojan、Shadowsocks/SS2022、Hysteria v1/v2、TUIC v4/v5、WireGuard/AmneziaWG、AnyTLS、Mieru v3、Sudoku、ShadowTLS v3、Snell v4/v5、SSH、MASQUE、SSR、SOCKS4/5、HTTP/HTTPS 等 20+ 协议，内置 Chrome/Firefox/Safari 真实 uTLS 指纹、原生 Wintun 双栈 TUN、20 秒全链路拨号预算、FakeIP 活跃租约保护与断网自愈路由清理），并可随时切换至 Mihomo。 |
| 软件锁定（App Lock） | 自动发现本机运行中进程与已安装应用（原生图标提取），支持手动选 `.exe`、锁定整个目录或输入进程名；强制指定软件**仅走代理（节点失效严格 Fail-Closed 阻断，绝不回退直连）**或**仅直连**，优先级高于规则/全局/直连路由模式；IceCore 下支持子进程链继承、热切换定向踢断受影响的旧连接（不重启 TUN）及实时诊断统计，实时连接右键即可一键锁定。 |
| 节点与测速 | 可视化编辑节点参数，支持并发 TCPing、真连接延迟、UDP 连通性、下载速度与出口 IP 测试；支持自由排队与随时追加测速任务。 |
| 订阅与分组 | 定时刷新订阅，按规则筛选节点，配置自定义请求头；支持分组拖拽排序、滚轮横向滚动与右键快捷移动，并可在订阅与本地分组间无损转换。 |
| 路由与 DNS 分流 | 支持代理链、URLTest/Fallback/负载均衡策略组、DoT/DoH/DoQ 分流 DNS、IPv4/IPv6 FakeIP、按需 GeoIP/IP-CIDR 解析、AND/OR/NOT 组合规则及 Mihomo YAML 覆写。 |
| 低功耗与 Windows 工作台 | 空闲近零 CPU 唤醒、事件驱动 Wintun、极低内存占用；支持左右分栏、上下分栏与纯列表布局，以及秒开无卡顿的系统托盘菜单。 |
| 外观与语言 | 五套 IceFlow 主题、定时夜间模式，支持简体中文、繁體中文和 English，以及应用内代理加速一键自更新。 |

## 绕过大陆与 Geo 分流更新

从状态栏或托盘的路由菜单选择「绕过大陆」。方案使用 MetaCubeX 的 GeoSite 和 GeoIP 匹配大陆域名与 IP，并将局域网地址直连；内置 IceCore 与 Mihomo 均支持系统代理与 TUN 下的域名、GeoSite 及 GeoIP/IP-CIDR 规则分流。下载好的数据可在离线时使用。「设置 → 参数设置 → 内核与资源」可查看 Geo 文件、手动更新，以及调整自动更新间隔（默认每 24 小时检查一次，设为 0 可关闭）。[上游构建与发布](https://github.com/MetaCubeX/meta-rules-dat)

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
| IceDesk 桌面 ZIP | 同时恢复工作台布局、列宽、全局热键、路由方案、内核偏好和覆盖模板。 |

IceFlow JSON 和 IceDesk ZIP 恢复时会替换当前数据并停止连接。备份文件含节点凭据和订阅链接，请保存在可信位置。v2rayN 迁移完成后，新订阅可手动刷新，路由、DNS 和内核设置可在 IceDesk 中配置。

## 第三方组件

安装包与便携 ZIP 随附 Geo 规则数据和 Wintun 的许可文本、版本与来源（以及可选下载的 Mihomo 许可说明），详见 [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md)。

## Windows 开发与构建

准备 Node.js、pnpm、Rust MSVC 工具链、Visual Studio C++ Build Tools 和 WebView2 Runtime。在仓库根目录运行以下命令：

~~~powershell
pnpm install --frozen-lockfile
pnpm tauri dev
~~~

由于 IceDesk 默认内置纯 Rust `IceCore` 引擎，直接运行 `pnpm tauri dev` 即可完整启动与调试；如需同时拉取 Geo 数据、Wintun 与可选的 Mihomo 外置核心，可运行：

~~~powershell
.\scripts\fetch-mihomo.ps1
~~~

该脚本会将 Geo 数据、Wintun 与 Mihomo 放入 `src-tauri/resources/`（可用 `-Version` 和 `-Architecture` 指定 Mihomo 版本与架构）。完整检查与正式打包命令如下：

~~~powershell
pnpm typecheck
pnpm test
cargo test --locked --manifest-path src-tauri/Cargo.toml --workspace --lib
pnpm tauri build --bundles nsis msi
~~~

独立 EXE 位于 `src-tauri/target/release/icedesk.exe`。准备好第三方资源后，运行 `.\scripts\build-release.ps1 -PackZip` 生成两个版本的 ZIP、NSIS、MSI 及 SHA256SUMS.txt，输出到 `src-tauri/target/release/packages-<版本号>/`。项目规格和 Windows 联调记录见 [开发文档](docs/README.md) 与 [验收报告](docs/ACCEPTANCE.md)。
