# IceDesk 数据模型、协议解析与 Mihomo 内核映射规范

> 本文档为后端（Rust）与前端（TypeScript）的**唯一事实来源（Single Source of Truth）**。所有 JSON 序列化统一采用 `camelCase` 字段命名，与 Android 端 [IceFlow](https://github.com/HlONGlin/IceFlow) 的 `kotlinx.serialization` 模型保持直接兼容，实现双向 `BackupDocument v1` 无缝互通。

---

## 1. 核心数据模型契约（TypeScript / Rust 对齐）

### 1.1 协议枚举与节点模型（对齐 IceFlow `ServerProfile.kt`）

```ts
export type Protocol =
  | "VMESS"
  | "VLESS"
  | "TROJAN"
  | "SHADOWSOCKS"
  | "HYSTERIA"
  | "HYSTERIA2"
  | "TUIC"
  | "WIREGUARD"
  | "SHADOWSOCKSR"
  | "HTTP"
  | "SOCKS"
  | "MIERU"
  | "ANYTLS"
  | "SUDOKU";

export type ProxyCompositionKind = "CHAIN" | "BALANCE";

export type LoadBalanceStrategy =
  | "RANDOM"
  | "ROUND_ROBIN"
  | "LEAST_PING"
  | "LEAST_LOAD"
  | "CONSISTENT_HASHING"
  | "STICKY_SESSIONS";

export interface ProxyComposition {
  kind: ProxyCompositionKind;
  serverIds: string[];
  strategy: LoadBalanceStrategy;
  testUrl: string;
  intervalSeconds: number; // 10..86400, default 300
}

export interface ServerProfile {
  id: string;                              // UUID v4
  name: string;                            // 节点别名（Remarks）
  protocol: Protocol;
  address: string;                         // 域名或 IPv4/IPv6（IPv6 存储不含方括号）
  port: number;                            // 1..65535
  uuid: string;                            // VMess / VLESS / TUIC v5
  password: string;                        // Trojan / SS / Hy2 / AnyTLS / Mieru / HTTP / SOCKS / TUIC v4 token
  alterId: number;                         // VMess alterId（Mihomo 仅支持 0）
  security: string;                        // VMess cipher / SS method，默认 "auto"
  flow: string;                            // VLESS flow（如 "xtls-rprx-vision"）
  encryption: string;                      // VLESS encryption，默认 "none"
  network: string;                         // tcp / ws / grpc / httpupgrade / xhttp
  headerType: string;                      // 默认 "none"
  host: string;
  path: string;
  serviceName: string;                     // gRPC serviceName
  tls: string;                             // none / tls / reality
  sni: string;
  alpn: string;                            // 逗号分隔，如 "h2,http/1.1"
  fingerprint: string;                     // uTLS fingerprint，如 "chrome"
  publicKey: string;                       // Reality / WireGuard publicKey
  shortId: string;                         // Reality shortId
  supportX25519Mlkem768: boolean;          // Reality 后量子密钥交换
  spiderX: string;                         // 仅允许 "" 或 "/"，其余显式拒绝
  allowInsecure: boolean;
  username: string;                        // HTTP / SOCKS5 / Mieru
  protocolOptions: Record<string, string>; // 协议扩展参数键值
  clashConfig?: Record<string, unknown> | null; // Clash YAML 原生节点对象（权威优先）
  subscriptionId?: string | null;          // 所属订阅 ID
  groupId?: string | null;                 // 所属本地分组 ID
  latencyMs?: number | null;               // null=未测速，-1=超时，-2=失败，>0=毫秒
  speedMbps?: number | null;               // 桌面扩展：下载测速结果（MB/s）
  exitIpInfo?: string | null;              // 桌面扩展：出口 IP / 国家地区
  todayUploadBytes?: number;               // 桌面扩展：今日上传字节
  todayDownloadBytes?: number;             // 桌面扩展：今日下载字节
  uploadBytes: number;                     // 总计上传字节
  downloadBytes: number;                   // 总计下载字节
  composition?: ProxyComposition | null;   // 代理链 / 负载均衡合成配置
  manuallyAdded: boolean;                  // 订阅刷新时保留手动添加节点
  customRawYaml?: string | null;           // 桌面扩展：v2rayN 风格完整自定义 Clash YAML 配置节点
}
```

### 1.2 订阅分组与本地分组模型

```ts
export type GroupSort = "ORIGINAL" | "NAME" | "LATENCY";

export interface Subscription {
  id: string;
  name: string;
  url: string;
  updatedAt: number;                       // Epoch ms
  uploadBytes: number;                     // 来自 subscription-userinfo
  downloadBytes: number;
  totalBytes?: number;                     // 桌面扩展：套餐总流量（0 表示未知）
  expireAt?: number;                       // 桌面扩展：到期时间戳（Epoch sec）
  updateIntervalHours: number;             // 0..720，0 为不自动更新
  downloadedConfigBytes: number;
  sort: GroupSort;
  frontNodeId?: string | null;
  landingNodeId?: string | null;
  enabled?: boolean;                       // 桌面扩展：是否参与全部更新，默认 true
  userAgent?: string;                      // 桌面扩展：默认 "clash.meta/1.19 IceDesk/1.0"
  includeFilter?: string;                  // 桌面扩展：保留正则
  excludeFilter?: string;                  // 桌面扩展：排除正则
}

export interface LocalGroup {
  id: string;
  name: string;
  sort: GroupSort;
  frontNodeId?: string | null;
  landingNodeId?: string | null;
  balanceStrategy?: LoadBalanceStrategy | null;
  balanceNodeIds: string[];
  balanceTestUrl: string;
  balanceIntervalSeconds: number;
}

export interface ServerStore {
  servers: ServerProfile[];
  selectedId?: string | null;
  subscriptions: Subscription[];
  localGroups: LocalGroup[];
  selectedGroupId?: string | null;
  groupOrder: string[];
  localSort: GroupSort;
}
```

### 1.3 路由规则、路由方案与远程规则集

```ts
export type RouteAction = "PROXY" | "DIRECT" | "BLOCK";
export type RoutingMode = "RULE" | "GLOBAL" | "DIRECT";

export interface RoutingRule {
  id: string;
  name: string;
  enabled: boolean;
  action: RouteAction;
  outboundTargetId?: string | null;        // "node:<id>" | "group:<id>" | null
  domains: string[];                       // full: / domain: / keyword: / regexp: / geosite:
  ips: string[];                           // IP / CIDR / geoip:
  port: string;                            // 如 "80,443,1000-2000"
  source: string[];                        // 来源 IP / CIDR / geoip:
  sourcePort: string;
  network: "" | "tcp" | "udp" | "tcp,udp";
  protocols: string[];                     // 保留字段以兼容 IceFlow Backup
  processNames?: string[];                 // 桌面扩展：如 ["chrome.exe", "WeChat.exe"]
}

export interface RoutingProfile {          // 桌面扩展：多套路由方案（对齐 v2rayN）
  id: string;
  name: string;
  mode: RoutingMode;
  rules: RoutingRule[];
  isBuiltin?: boolean;
  sortOrder: number;
}

export type RemoteRuleSetFormat =
  | "DOMAIN_LIST"
  | "IP_LIST"
  | "CLASH_CLASSICAL"
  | "CLASH_DOMAIN"
  | "CLASH_IPCIDR";

export interface RemoteRoutingRuleSet {
  id: string;
  name: string;
  url: string;                             // HTTPS URL
  format: RemoteRuleSetFormat;
  action: RouteAction;
  updateIntervalHours: number;             // 0..720
  enabled: boolean;
}
```

### 1.4 设置模型（`AppSettings` + `DesktopSettings` 分层）

为了保证 `IceFlow Backup v1` 100% 兼容，将配置划分为两层持久化：
1. **`AppSettings`（与 IceFlow 字段 1:1 对齐）**：
   - `socksPort` (默认 `10808`), `httpPort` (默认 `10809`), `socksEnabled` (`true`), `httpEnabled` (`true` 桌面默认开启便于系统代理), `socksUdp` (`true`), `socksUsername`, `socksPassword`, `allowLan` (`false`)
   - `remoteDns` (`"1.1.1.1"`), `domesticDns` (`"223.5.5.5"`), `dnsServers` (`["1.1.1.1"]`), `dnsProxyEnabled` (`true`), `fakeDns` (`true`), `ipv6Enabled` (`true`), `bypassLan` (`true`), `tunMtu` (`1500`)
   - `routingMode` (`"RULE"`), `routingRules`, `remoteRuleSets`, `testUrl` (`"https://www.google.com/generate_204"`)
   - `theme` (`"LIGHT_BLUE" | "MINT_GREEN" | "SAKURA_PINK" | "PEACH_ORANGE" | "OBSIDIAN_BLACK"`), `nightMode` (`"FOLLOW_SYSTEM" | "ENABLED" | "DISABLED" | "AUTO"`), `textSize` (`"SMALL" | "MEDIUM" | "LARGE"`), `language` (`"zh-CN" | "zh-TW" | "en"`)
   - `showTrafficStats`, `showNodeLatency`, `showPublicIp`, `logRetentionDays` (`3`)
2. **`DesktopSettings`（IceDesk 桌面专有配置）**：
   - `mixedPortEnabled: boolean`（默认 `true`，使用 `socksPort` 作为 Mihomo `mixed-port`，或分离 socks/http 端口）
   - `systemProxyMode: "CLEAR" | "AUTO" | "UNCHANGED" | "PAC"`（默认 `"CLEAR"`）
   - `systemProxyExceptions: string`（默认 Windows 标准绕过列表：`localhost;127.*;10.*;172.16.*;192.168.*;<local>`）
   - `systemProxyNotLocal: boolean`
   - `pacPort: number`（默认 `10812`）
   - `tunEnabled: boolean`（默认 `false`）
   - `tunStack: "system" | "gvisor" | "mixed"`（默认 `"mixed"`）
   - `tunAutoRoute: boolean`（默认 `true`），`tunStrictRoute: boolean`（默认 `true`）
   - `findProcessMode: "strict" | "always" | "off"`（桌面默认 `"strict"` 以便在实时连接页展示进程名与支持进程分流）
   - `sniffingEnabled: boolean`（默认 `true`）
   - `logLevel: "debug" | "info" | "warning" | "error" | "silent"`（默认 `"info"`）
   - `activeRoutingProfileId: string`（当前选中的路由方案 ID）
   - `routingProfiles: RoutingProfile[]`
   - `layoutMode: "HORIZONTAL" | "VERTICAL" | "LIST_ONLY"`（默认 `"VERTICAL"`，上方为节点列表，下方为监控面板）
   - `splitRatio: number`（左右分栏中节点列表的比例，默认 `0.58`）
   - `verticalSplitRatio: number`（上下分栏中节点列表的比例，默认 `0.68`）
   - `windowBounds: { width: number; height: number; x?: number; y?: number; maximized: boolean }`
   - `visibleColumns: string[]` & `columnWidths: Record<string, number>`
   - `startOnBoot: boolean`, `autoHideOnStart: boolean`, `closeToTray: boolean`（默认 `true`）
   - `startOnBootAsAdmin: boolean`（默认 `false`，记录 Windows 自启权限。启用管理员自启使用当前账户的登录计划任务。）
   - `speedTestConcurrency: number`（默认 `16`）, `speedTestTimeoutMs: number`（默认 `5000`）, `speedDownloadUrl: string`, `ipLookupUrl: string`, `udpTestTarget: string`（默认 `dns:1.1.1.1`，支持 `dns`、`ntp`、`stun` 与 `mcbe`）
   - `hotkeys: Record<HotkeyAction, string>`
   - `customDnsYamlEnabled: boolean`, `customDnsYaml: string`
   - `configOverrideYamlEnabled: boolean`, `configOverrideYaml: string`
   - `geoSourceMirror: string`, `geoUpdateIntervalHours: number`（默认 24，0 关闭，最大 720）, `autoCheckUpdate: boolean`

---

## 2. IceFlow Backup v1 双向互通规范

完全对齐 `app/src/main/java/com/iceflow/data/BackupCodec.kt`：
```json
{
  "format": "IceFlow",
  "version": 1,
  "store": { "...ServerStore" },
  "settings": { "...AppSettings" }
}
```
- **导出为 IceFlow v1 备份**：
  - 剥离仅限桌面端的额外扩展字段或保证 Android 端 `ignoreUnknownKeys = true` 安全忽略；
  - 校验体积 `<= 16 MiB`、所有 `server.id` / `group.id` 唯一、HTTPS 订阅合法、MTU ∈ `1280..1500`、端口 ∈ `1024..65535`。
- **导入 IceFlow v1 备份**：
  - 严格校验 `format === "IceFlow" && version === 1`；
  - 导入 `store` 与 `settings` 后，自动将 `settings.routingRules` 同步到默认桌面 `RoutingProfile`；
  - 忽略 Android 专属包名列表（`bypassApps`），在界面温和提示“Android 分应用包名已忽略，桌面端可在路由规则中使用进程名分流”。

---

## 3. 14 协议链接、Clash YAML 与深链接解析规范

### 3.1 支持的导入格式（Rust `parser` 模块）

| 来源 | 支持格式与要求 |
| :--- | :--- |
| 节点分享 URI（18 种 Scheme） | `vmess://`（标准 V2RayN Base64 JSON & AEAD URI）、`vless://`（含 `security=reality`、`pbk`、`sid`、`spx`、`fp`、`flow`、`type=xhttp`）、`trojan://`、`ss://`（SIP002 + Legacy Base64 + plugin 参数）、`ssr://`、`hysteria://` / `hy://`、`hysteria2://` / `hy2://`、`tuic://`（v4/v5）、`wireguard://` / `wg://`、`socks://` / `socks5://` / `socks5h://`、`http://` / `https://`（显式代理文本导入时）、`anytls://`、`mieru://` / `mierus://`、`sudoku://` |
| Clash / Mihomo YAML | 解析 `proxies:` 列表，**完整保留每条节点的原始 JSON 对象至 `clashConfig`**（包括 `ws-opts`、`grpc-opts`、`xhttp-opts`、`reality-opts`、`ech-opts`、`smux`、`plugin-opts`、`peers`、`amnezia-wg-option` 等），同时向 `ServerProfile` 顶层投影 `name/protocol/address/port/network/tls` 供表格检索展示。若整份 YAML 包含复杂 `proxy-groups` 与 `rules`，也允许用户选择“作为完整自定义配置节点导入”。 |
| Base64 批量订阅 | 自动检测标准/URL-safe Base64（自动补齐 `=` padding），解码后按行分发至 URI 解析器。 |
| 深链接 Scheme（OS 注册） | `icedesk://install-config?url=...&name=...`、`iceflow://install-config|import-config?...`、`clash://install-config?...`、`v2rayn://install-sub?...`、`sing-box://import-remote-profile?...` 及全部节点 URI Scheme。**所有外部深链接强制弹出确认弹窗，绝不静默写入或自动连接**。 |
| 安全边界 | 单个导入文本/订阅/文件上限 **4 MiB**；YAML 解析禁止无限锚点炸弹（嵌套深度 ≤ 20、拒绝循环别名）。 |

---

## 4. Mihomo 配置生成规范（Rust `mihomo::config_builder`）

严格承袭 IceFlow `MihomoConfigBuilder.kt` 的“**严格校验、显式报错、绝不静默丢字段**”哲学，同时适配桌面端需求（External Controller、桌面 TUN、进程识别、多策略组展示）。

### 4.1 生成的标准 `runtime-config.yaml` 结构

```yaml
# 由 IceDesk 自动生成，请勿手动修改
mixed-port: 10808          # 若混合端口模式启用；若独立端口模式则改用 listeners 列表
allow-lan: false
bind-address: "127.0.0.1"  # allow-lan=true 时为 "*" 并启用 authentication
mode: rule                 # rule | global | direct
log-level: info            # debug | info | warning | error | silent
ipv6: true
find-process-mode: strict  # 桌面端开启，支持连接面板显示进程与 PROCESS-NAME 分流
unified-delay: true
tcp-concurrent: true
geodata-mode: true
geodata-loader: standard
external-controller: "127.0.0.1:<ephemeral_or_configured_port>"
secret: "<random_32_byte_hex_token>"

profile:
  store-selected: false
  store-fake-ip: true

sniffer:                   # sniffingEnabled = true 时启用
  enable: true
  parse-pure-ip: true
  sniff:
    HTTP: { ports: [80, 8080-8880], override-destination: true }
    TLS: { ports: [443, 8443] }
    QUIC: { ports: [443, 8443] }

tun:                       # tunEnabled = true 时 enable: true
  enable: false
  stack: mixed             # system | gvisor | mixed
  mtu: 1500                # 1280..1500
  auto-route: true
  auto-detect-interface: true
  strict-route: true
  dns-hijack:
    - "any:53"
    - "tcp://any:53"

dns:
  enable: true
  listen: "127.0.0.1:<dns_port_if_needed>"
  ipv6: true
  enhanced-mode: fake-ip   # fakeDns=true -> fake-ip，否则 redir-host
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fc00::/18
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "localhost.ptlogin2.qq.com"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
  default-nameserver:
    - "223.5.5.5"
    - "119.29.29.29"
  proxy-server-nameserver:
    - "223.5.5.5"
  direct-nameserver:
    - "223.5.5.5"
  nameserver:
    - "https://1.1.1.1/dns-query#PROXY"   # 根据 remoteDns 构造
  nameserver-policy:
    "geosite:cn":
      - "223.5.5.5#DIRECT"
    # + 所有启用中的 DIRECT 域名规则自动映射至 domesticDns

proxies:
  - { ...活动节点 / 代理链各跳 / 规则指定出口节点 / 当前分组供策略组切换的节点 }

proxy-groups:
  - name: PROXY
    type: select           # 若当前节点为负载均衡则切换为 load-balance，否则 select 默认指向当前活动节点
    proxies:
      - "<active_node_name>"
      - ...                # 当前分组其他节点，方便用户在“策略组”面板直接切换
  # + 规则指定的 group:<id> 负载均衡组 / 自定义策略组

rules:
  # 按激活的 RoutingProfile 顺序编译：
  # - DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX / GEOSITE
  # - IP-CIDR / IP-CIDR6 / GEOIP / SRC-IP-CIDR / SRC-GEOIP
  # - DST-PORT / SRC-PORT / NETWORK / PROCESS-NAME
  # - 复合条件使用 Mihomo 逻辑规则 AND,((...),(...)),<TARGET> / OR,((...),(...)),<TARGET>
  # - 末尾兜底: MATCH,PROXY (RULE/GLOBAL) 或 MATCH,DIRECT (DIRECT)
```

### 4.2 关键协议归一化与防踩坑规则（直接承袭 IceFlow 实测经验）

下游 Agent 在编写 `mihomo::config_builder` 时**必须**实现以下全部归一化与守卫规则并配齐单元测试：

1. **IPv6 方括号剥离**：若 `server` 为 `[2001:db8::1]`，必须剥离外层 `[` 和 `]`，因为 Mihomo 内部拼接 `server:port` 时会自动加方括号，重复包裹会导致拨号失败。
2. **AnyTLS 布尔 `tls` 剥离**：Clash 订阅导出的 `anytls` 节点若携带 `tls: true/false`，生成配置前必须移除该键（Mihomo `AnyTLSOption` 强制 TLS 且不接受 `tls` 字段）。
3. **HTTP Upgrade 转换**：`network = "httpupgrade"` 必须转换为 `network: "ws"` + `ws-opts.v2ray-http-upgrade: true`（仅允许 VMess/VLESS/Trojan）。
4. **VLESS 顶层 `ws-headers` 迁移**：若原始配置含顶层 `ws-headers: { Host: "..." }`，归一化合并到 `ws-opts.headers.Host` 并删除顶层 `ws-headers`。
5. **WireGuard `allowed-ips` 迁移**：若顶层无 `peers` 但存在非空 `allowed-ips`，自动转为显式单元素 `peers: [{ server, port, public-key, pre-shared-key?, allowed-ips }]` 并清理顶层重复字段。
6. **`spiderX` 严格守卫**：仅允许 `""` 或 `"/"`；若携带非根路径或查询参数，明确返回 `MihomoMappingError` 告知用户“Mihomo 内核不支持非根路径 spiderX”，不静默忽略。
7. **VMess `alterId` 守卫**：Mihomo v1.19+ 仅支持 `alterId: 0`（AEAD），若 `alterId > 0` 明确报错提示。
8. **代理链（Chain）编译**：按 `[frontNode?, mainNode, landingNode?]` 或 `ProxyComposition(CHAIN).serverIds` 依次生成 outbound，第 `i > 0` 跳注入 `"dialer-proxy": hop_names[i - 1]`，并检测循环/重复节点 ID。
9. **允许局域网连接安全校验**：`allowLan = true` 时，若未配置 `socksUsername` / `socksPassword`，UI 与后端给出强安全警告（或支持在桌面设置中明确确认“无密码局域网共享”开关）。
10. **自定义完整 YAML 节点模式**：当 `profile.customRawYaml` 非空时，保留其 `proxies` / `proxy-groups` / `rules`，仅安全注入/覆写 IceDesk 所需的 `external-controller`、`secret`、`mixed-port`/`listeners`、`tun`（按用户当前状态栏开关）与 `log-level`，保证原生 Clash 订阅规则完整生效。

---

## 5. Mihomo External Controller API 通信契约

Rust 后端统一代理或直接管理与 Mihomo 控制面的通信（前端不直接硬编码端口，通过 Tauri IPC 或带鉴权的本地事件流消费）：

| 能力 | Mihomo 端点 | 协议 | 用途 |
| :--- | :--- | :--- | :--- |
| 版本与健康检查 | `GET /version` | HTTP | 启动就绪探针、状态栏/关于页内核版本展示 |
| 热重载配置 | `PUT /configs?force=true` | HTTP | 切换节点/路由/DNS/TUN 时优先无中断热更新 |
| 切换运行模式 | `PATCH /configs` (`{ "mode": "rule\|global\|direct" }`) | HTTP | 策略组面板顶部模式下拉实时切换 |
| 获取全部策略组与节点 | `GET /proxies` | HTTP | 渲染副面板 `策略组 (ProxiesView)` |
| 切换策略组选中节点 | `PUT /proxies/{groupName}` (`{ "name": "{proxyName}" }`) | HTTP | 在策略组面板单击节点卡片立即生效 |
| 节点/组延迟测速 | `GET /proxies/{name}/delay?timeout=5000&url=...` & `GET /group/{group}/delay?...` | HTTP | 策略组页单节点/整组延迟测试 |
| 实时速率流 | `WS /traffic` | WebSocket | 每秒接收 `{ up, down }` 推送至底部状态栏 |
| 实时日志流 | `WS /logs?level=info` | WebSocket | 实时推送至副面板 `运行日志 (MsgView)` |
| 实时连接流 | `WS /connections` | WebSocket | 每秒接收活跃连接快照、总流量，驱动 `实时连接` 页与节点今日/总计流量累加 |
| 断开单条/全部连接 | `DELETE /connections/{id}` & `DELETE /connections` | HTTP | 连接面板右键断开 / 一键断开全部 |
| 清除 Fake-IP 缓存 | `POST /cache/fakeip/flush` | HTTP | 切换网络或排障时清理 Fake-IP 映射 |
