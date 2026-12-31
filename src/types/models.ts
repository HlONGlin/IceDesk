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
  | "SUDOKU"
  | "SHADOWTLS"
  | "SNELL"
  | "SSH"
  | "MASQUE";

export type ProxyCompositionKind = "CHAIN" | "BALANCE";
export type LatencyKind = "tcp" | "udp";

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
  selector?: boolean;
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
  udpLatencyMs?: number | null;
  lastLatencyKind?: LatencyKind | null;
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
  requestHeaders?: string;
  includeFilter?: string;                  // 桌面扩展：保留正则
  excludeFilter?: string;                  // 桌面扩展：排除正则
  balanceStrategy?: LoadBalanceStrategy | null;
  balanceNodeIds?: string[];
  balanceTestUrl?: string;
  balanceIntervalSeconds?: number;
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
  pausedSubscription?: { subscription: Subscription; managedNodeIds: string[] };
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


export type RouteAction = "PROXY" | "DIRECT" | "BLOCK";
export type RoutingMode = "RULE" | "GLOBAL" | "DIRECT";
export type AppLockAction = "PROXY" | "DIRECT" | "BLOCK";
export type AppLockMatchKind = "PROCESS_PATH" | "PROCESS_DIR" | "PROCESS_NAME";

export interface AppLockRule {
  id: string;
  name: string;
  enabled: boolean;
  matchKind: AppLockMatchKind;
  target: string;
  processName: string;
  action: AppLockAction;
  outboundTargetId?: string | null;
  includeChildren: boolean;
}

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

export type Theme = "LIGHT_BLUE" | "MINT_GREEN" | "SAKURA_PINK" | "PEACH_ORANGE" | "OBSIDIAN_BLACK";
export type NightMode = "FOLLOW_SYSTEM" | "ENABLED" | "DISABLED" | "AUTO";
export type TextSize = "SMALL" | "MEDIUM" | "LARGE";
export type Language = "zh-CN" | "zh-TW" | "en";
export type LayoutMode = "HORIZONTAL" | "VERTICAL" | "LIST_ONLY";
export type SystemProxyMode = "CLEAR" | "AUTO" | "UNCHANGED" | "PAC";
export type HotkeyAction = "toggleProxy" | "toggleTun" | "cycleRouting" | "toggleWindow" | "reloadCore" | "clearProxy";
export type TunStack = "system" | "gvisor" | "mixed";
export type FindProcessMode = "strict" | "always" | "off";
export type LogLevel = "debug" | "info" | "warning" | "error" | "silent";

export interface WindowBounds {
  width: number;
  height: number;
  x?: number;
  y?: number;
  maximized: boolean;
}

export interface AppSettings {
  socksPort: number;
  httpPort: number;
  socksEnabled: boolean;
  httpEnabled: boolean;
  socksUdp: boolean;
  socksUsername: string;
  socksPassword: string;
  allowLan: boolean;
  remoteDns: string;
  domesticDns: string;
  dnsServers: string[];
  dnsProxyEnabled: boolean;
  fakeDns: boolean;
  ipv6Enabled: boolean;
  bypassLan: boolean;
  tunMtu: number;
  routingMode: RoutingMode;
  routingRules: RoutingRule[];
  remoteRuleSets: RemoteRoutingRuleSet[];
  testUrl: string;
  theme: Theme;
  nightMode: NightMode;
  textSize: TextSize;
  language: Language;
  showTrafficStats: boolean;
  showNodeLatency: boolean;
  showPublicIp: boolean;
  logRetentionDays: number;
}

export type CoreEngineMode = 'RUST' | 'HYBRID' | 'MIHOMO';

export function normalizeEngineMode(mode?: string | null): CoreEngineMode {
  switch (mode) {
    case 'AUTO':
    case 'HYBRID': return 'HYBRID';
    case 'MIHOMO': return 'MIHOMO';
    default: return 'RUST';
  }
}

export interface DesktopSettings {
  coreEngineMode?: CoreEngineMode;
  mixedPortEnabled: boolean;
  systemProxyMode: SystemProxyMode;
  systemProxyExceptions: string;
  systemProxyNotLocal: boolean;
  pacPort: number;
  tunEnabled: boolean;
  tunStack: TunStack;
  tunAutoRoute: boolean;
  tunStrictRoute: boolean;
  findProcessMode: FindProcessMode;
  sniffingEnabled: boolean;
  logLevel: LogLevel;
  activeRoutingProfileId: string;
  routingProfiles: RoutingProfile[];
  layoutMode: LayoutMode;
  splitRatio: number;
  verticalSplitRatio: number;
  windowBounds: WindowBounds;
  visibleColumns: string[];
  columnWidths: Record<string, number>;
  startOnBoot: boolean;
  startOnBootAsAdmin: boolean;
  autoHideOnStart: boolean;
  closeToTray: boolean;
  minimizeOnClose: boolean;
  alwaysOnTop: boolean;
  speedTestConcurrency: number;
  speedTestTimeoutMs: number;
  udpTestTarget: string;
  speedDownloadUrl: string;
  ipLookupUrl: string;
  hotkeys: Partial<Record<HotkeyAction, string>>;
  customDnsYamlEnabled: boolean;
  customDnsYaml: string;
  configOverrideYamlEnabled: boolean;
  configOverrideYaml: string;
  geoSourceMirror: string;
  geoUpdateIntervalHours: number;
  autoCheckUpdate: boolean;
  checkUpdateViaProxy: boolean;
  corePath?: string | null;
  allowInsecureSubscriptions: boolean;
  fakeIpRange: string;
  fakeIpRange6: string;
  fakeIpFilter: string[];
  dnsHosts: Record<string, string>;
  proxyServerDns: string;
  useSystemHosts: boolean;
  tunDnsHijack: string[];
  pacRules: string;
  defaultFingerprint: string;
  hysteriaDefaultUp: string;
  hysteriaDefaultDown: string;
  appLocksEnabled?: boolean;
  appLockCloseConnections?: boolean;
  appLockStrictUnknown?: boolean;
  appLockBypassLan?: boolean;
  appLocks?: AppLockRule[];
  floatingBallEnabled?: boolean;
  navShortcuts?: string[];
}
