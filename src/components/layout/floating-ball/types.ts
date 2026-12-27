import type { Language, NightMode, RoutingMode, SystemProxyMode, TextSize, Theme } from '../../../types/models';
import type { EngineBridgeStatus } from '../../../types/ipc';

export type BallWindowMode = 'IDLE_BALL' | 'HOVER_CAPSULE' | 'EDGE_DOCKED' | 'PANEL_OPEN';
export type BallState = BallWindowMode | 'DRAGGING';
export type DockEdge = 'left' | 'right' | null;
export type TrafficSubState = 'SILENT' | 'ACTIVE' | 'BURST' | 'DISCONNECTED';

export interface PanelAnchor {
  horizontal: 'left' | 'right';
  vertical: 'up' | 'down';
}

export interface FloatingBallNode {
  id: string;
  name: string;
  protocol: string;
  latencyMs: number | null;
  groupId: string | null;
}

export interface FloatingBallGroup {
  id: string;
  name: string;
}

export interface FloatingBallState extends EngineBridgeStatus {
  running: boolean;
  appLockStandalone?: boolean;
  appLockInterceptActive?: boolean;
  activeEngine?: string;
  engineName: string;
  activeServerId: string | null;
  activeServerName: string | null;
  activeProtocol: string | null;
  activeLatencyMs: number | null;
  exitIpInfo: string | null;
  exitIpLoading: boolean;
  systemProxyMode: SystemProxyMode;
  tunEnabled: boolean;
  routingMode: RoutingMode;
  selectedGroupId: string | null;
  groups: FloatingBallGroup[];
  quickNodes: FloatingBallNode[];
  expanded: boolean;
  windowMode?: BallWindowMode;
  dragging?: boolean;
  dockedEdge: DockEdge;
  peeking: boolean;
  panelAnchor?: PanelAnchor | null;
  opacity: number;
  autoHide: boolean;
  theme: Theme;
  nightMode: NightMode;
  textSize: TextSize;
  language: Language;
}

export interface TrafficTick {
  proxyUp: number;
  proxyDown: number;
  directUp: number;
  directDown: number;
  sessionUp: number;
  sessionDown: number;
}
