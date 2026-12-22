import type { TrafficSubState } from './types';

export const HOVER_ENTER_MS = 60;
export const HOVER_LEAVE_MS = 140;
export const DOCK_PEEK_ENTER_MS = 120;
export const DRAG_THRESHOLD_PX = 4;
export const SILENT_THRESHOLD_BYTES = 5 * 1024;
export const BURST_THRESHOLD_BYTES = 5 * 1024 * 1024;
export const SILENT_DELAY_MS = 5000;

export function exceededDragThreshold(x0: number, y0: number, x1: number, y1: number): boolean {
  return Math.hypot(x1 - x0, y1 - y0) > DRAG_THRESHOLD_PX;
}

export function classifyTraffic(
  running: boolean,
  downBytes: number,
  upBytes: number,
  silentDurationMs: number,
): TrafficSubState {
  if (!running) return 'DISCONNECTED';
  const total = Math.max(0, downBytes) + Math.max(0, upBytes);
  if (total > BURST_THRESHOLD_BYTES) return 'BURST';
  if (total < SILENT_THRESHOLD_BYTES && silentDurationMs >= SILENT_DELAY_MS) return 'SILENT';
  return total >= SILENT_THRESHOLD_BYTES ? 'ACTIVE' : 'SILENT';
}

export function formatBallSpeed(bytesPerSec: number): { value: string; unit: string } {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return { value: '0', unit: 'K/s' };
  if (bytesPerSec >= 1024 * 1024 * 1024) {
    return { value: (bytesPerSec / (1024 * 1024 * 1024)).toFixed(1), unit: 'G/s' };
  }
  if (bytesPerSec >= 1024 * 1024) {
    const mb = bytesPerSec / (1024 * 1024);
    return { value: mb >= 10 ? mb.toFixed(0) : mb.toFixed(1), unit: 'M/s' };
  }
  const kb = bytesPerSec / 1024;
  return { value: kb >= 10 ? kb.toFixed(0) : kb.toFixed(kb >= 1 ? 1 : 0), unit: 'K/s' };
}

export function formatCapsuleSpeed(bytesPerSec: number): string {
  const { value, unit } = formatBallSpeed(bytesPerSec);
  return `${value}${unit.replace('/s', '')}`;
}

export function latencyTone(ms: number | null | undefined): 'good' | 'warn' | 'err' | 'muted' {
  if (ms == null) return 'muted';
  if (ms <= 0 || ms > 180) return 'err';
  if (ms > 80) return 'warn';
  return 'good';
}

export function latencyBarRatio(ms: number | null | undefined): number {
  if (ms == null || ms <= 0) return 0;
  return Math.min(1, Math.max(0.06, ms / 300));
}
