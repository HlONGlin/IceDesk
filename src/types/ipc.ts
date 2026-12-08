import type { AppSettings, DesktopSettings, LocalGroup, ServerStore, Subscription, SystemProxyMode } from './models';

export interface RuntimeStatus {
  running: boolean;
  coreReady: boolean;
  coreVersion: string | null;
  activeServerId: string | null;
  activeServerName: string | null;
  systemProxyMode: SystemProxyMode;
  tunEnabled: boolean;
  controllerPort: number | null;
  lastError: string | null;
}
export interface Snapshot { store: ServerStore; appSettings: AppSettings; desktopSettings: DesktopSettings }
export interface Bootstrap extends Snapshot { runtimeStatus: RuntimeStatus; isAdmin: boolean; wintunReady: boolean; platform: string; version: string; recentLogs?: LogEntry[]; release?: Release | null }
export interface ImportPreview { token: string; source: string; valid: number; duplicates: number; invalid: number; protocols: Record<string, number>; canImportRaw: boolean; subscriptionName: string | null }
export type ImportKind = 'clipboard' | 'file' | 'image' | 'screen' | 'deepLink' | 'text';
export interface ImportRequest { token: string; importRaw: boolean }
export interface V2raynPreview { token: string; nodes: number; subscriptions: number; localGroups: number; duplicates: number; skipped: number }
export interface LogEntry { timestamp: string; level: string; source: 'app' | 'mihomo'; message: string }
export interface Traffic { proxyUp: number; proxyDown: number; directUp: number; directDown: number; sessionUp: number; sessionDown: number }
export type NodeTraffic = Record<string, { uploadBytes: number; downloadBytes: number; todayUploadBytes: number; todayDownloadBytes: number }>;
export interface ClashProxy { name: string; type: string; now?: string; all?: string[]; alive: boolean; history: { time: string; delay: number }[] }
export interface ClashConnection { id: string; metadata: { host?: string; destinationIP?: string; destinationPort?: string; network: string; type: string; process?: string; processPath?: string; sourceIP?: string }; upload: number; download: number; start: string; chains: string[]; rule: string; rulePayload: string }
export interface Connections { uploadTotal: number; downloadTotal: number; connections: ClashConnection[] | null }
export type TestKind = 'tcp' | 'delay' | 'udp' | 'download' | 'combined' | 'exitIp';
export type GroupConversion = { kind: 'local'; group: LocalGroup } | { kind: 'subscription'; group: Subscription };
export interface TestProgress {
  taskId: string;
  operation: TestKind;
  kind: TestKind;
  completed: number;
  total: number;
  serverId: string;
  latencyMs: number | null;
  speedMbps: number | null;
  exitIpInfo: string | null;
  outcome: 'running' | 'result' | 'failed' | 'skipped';
  targetIds?: string[];
  done: boolean;
  cancelled: boolean;
}
export interface SubscriptionProgress { completed: number; total: number; failed: number; done: boolean }
export type UpdateTarget = 'check' | 'app' | 'core' | 'geo';
export type UpdateStage = 'checking' | 'downloading' | 'verifying' | 'extracting' | 'installing' | 'done' | 'error';
export interface UpdateProgress {
  target: UpdateTarget;
  stage: UpdateStage;
  item: string;
  viaProxy: boolean;
  downloaded: number;
  total: number | null;
  speedBps: number;
  completedFiles: number;
  totalFiles: number;
  done: boolean;
}
export interface UwpApp { sid: string; name: string; packageFamily: string; exempt: boolean }
export interface Release { version: string; releasePage: string; notes: string }
export interface GeoVersion { name: string; bytes: number; modifiedAt: number | null }
export interface UpdateInfo { app: Release | null; mihomo: Release; geoVersions: GeoVersion[] }
export interface Toast { level: 'info' | 'success' | 'warning' | 'error'; title: string; detail?: string }
export type WorkspaceSettings = Partial<Pick<DesktopSettings, 'layoutMode' | 'splitRatio' | 'verticalSplitRatio' | 'visibleColumns' | 'columnWidths'>>;

export interface Events {
  'runtime://status': RuntimeStatus;
  'runtime://traffic': Traffic;
  'traffic://totals-changed': null;
  'monitor://log': LogEntry[];
  'monitor://connections': Connections;
  'test://progress': TestProgress[];
  'subscription://progress': SubscriptionProgress;
  'import://deeplink': null;
  'tray://choose-node': null;
  'data://changed': null;
  'server://activated': RuntimeStatus;
  'group://selected': string | null;
  'workspace://changed': DesktopSettings;
  'app://toast': Toast;
  'app://update': Release;
  'update://progress': UpdateProgress;
}
