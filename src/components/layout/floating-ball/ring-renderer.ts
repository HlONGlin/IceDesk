import type { TrafficSubState } from './types';

export interface RingPalette {
  track: string;
  downStart: string;
  downEnd: string;
  upStart: string;
  upEnd: string;
  leadGlow: string;
  accent: string;
}

const LOGICAL_SIZE = 52;
const CENTER = 26;
const OUTER_RADIUS = 21.5;
const OUTER_WIDTH = 2.4;
const INNER_RADIUS = 17.5;
const INNER_WIDTH = 1.6;
const START_ANGLE = -Math.PI / 2;
const MAX_REF_BYTES = 20 * 1024 * 1024; // 20 MB/s full-arc reference
const EMA_FACTOR = 0.14;
const SETTLE_EPSILON = 0.002;

/** Log-normalized speed ratio in [0.06, 0.96] (0.04 when near zero). */
export function mapSpeedToRatio(bytesPerSec: number): number {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 1024) return 0.04;
  const normalized = Math.log10(bytesPerSec / 1024 + 1) / Math.log10(MAX_REF_BYTES / 1024 + 1);
  return Math.min(0.96, Math.max(0.06, normalized));
}

export function readRingPalette(el: HTMLElement | null): RingPalette {
  const style = el ? getComputedStyle(el) : null;
  const pick = (name: string, fallback: string) => style?.getPropertyValue(name).trim() || fallback;
  return {
    track: pick('--c4-ring-track', 'rgba(148, 163, 184, 0.14)'),
    downStart: pick('--c4-ring-down-start', '#38BDF8'),
    downEnd: pick('--c4-ring-down-end', '#7DD3FC'),
    upStart: pick('--c4-ring-up-start', '#818CF8'),
    upEnd: pick('--c4-ring-up-end', '#C4B5FD'),
    leadGlow: pick('--c4-ring-lead-glow', 'rgba(125, 211, 252, 0.72)'),
    accent: pick('--c4-mode-accent', '#38BDF8'),
  };
}

/**
 * DPR-adaptive dual concentric Canvas ring renderer with EMA interpolation
 * and automatic requestAnimationFrame sleep when settled.
 */
export class DualRingRenderer {
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D | null;
  private dpr = 1;
  private rafId: number | null = null;
  private displayDown = 0.04;
  private displayUp = 0.04;
  private targetDown = 0.04;
  private targetUp = 0.04;
  private trafficState: TrafficSubState = 'SILENT';
  private palette: RingPalette;
  private disposed = false;
  private motionQuery = typeof window !== 'undefined' ? window.matchMedia?.('(prefers-reduced-motion: reduce)') : undefined;

  private onMotionChange = () => {
    if (!this.motionQuery?.matches) {
      if (this.trafficState === 'BURST') this.ensureLoop();
      return;
    }
    this.stopLoop();
    this.displayDown = this.targetDown;
    this.displayUp = this.targetUp;
    this.drawFrame(performance.now());
  };

  constructor(canvas: HTMLCanvasElement, palette: RingPalette) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.palette = palette;
    this.motionQuery?.addEventListener('change', this.onMotionChange);
    this.resize();
  }

  public resize() {
    if (this.disposed) return;
    const nextDpr = Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 3);
    this.dpr = nextDpr;
    this.canvas.width = Math.round(LOGICAL_SIZE * nextDpr);
    this.canvas.height = Math.round(LOGICAL_SIZE * nextDpr);
    this.canvas.style.width = `${LOGICAL_SIZE}px`;
    this.canvas.style.height = `${LOGICAL_SIZE}px`;
    this.drawFrame(performance.now());
  }

  public setPalette(palette: RingPalette) {
    if (this.disposed || (Object.keys(palette) as Array<keyof RingPalette>)
      .every(key => palette[key] === this.palette[key])) return;
    this.palette = palette;
    this.drawFrame(performance.now());
  }

  public setTarget(downBytes: number, upBytes: number, state: TrafficSubState) {
    if (this.disposed) return;
    const down = state === 'DISCONNECTED' ? 0 : mapSpeedToRatio(downBytes);
    const up = state === 'DISCONNECTED' ? 0 : mapSpeedToRatio(upBytes);
    if (this.trafficState === state && this.targetDown === down && this.targetUp === up) return;
    this.trafficState = state;
    this.targetDown = down;
    this.targetUp = up;
    if (state === 'DISCONNECTED' || this.motionQuery?.matches) {
      this.displayDown = down;
      this.displayUp = up;
      this.stopLoop();
      this.drawFrame(performance.now());
      return;
    }
    this.ensureLoop();
  }

  public isAnimating(): boolean {
    return this.rafId !== null;
  }

  private ensureLoop() {
    if (!this.ctx || this.rafId !== null || this.disposed) return;
    const tick = (now: number) => {
      if (this.disposed) {
        this.rafId = null;
        return;
      }
      this.displayDown += (this.targetDown - this.displayDown) * EMA_FACTOR;
      this.displayUp += (this.targetUp - this.displayUp) * EMA_FACTOR;
      const settled = Math.abs(this.targetDown - this.displayDown) < SETTLE_EPSILON
        && Math.abs(this.targetUp - this.displayUp) < SETTLE_EPSILON;
      if (settled && this.trafficState !== 'BURST') {
        this.displayDown = this.targetDown;
        this.displayUp = this.targetUp;
        this.drawFrame(now);
        this.rafId = null;
        return;
      }
      this.drawFrame(now);
      this.rafId = requestAnimationFrame(tick);
    };
    this.rafId = requestAnimationFrame(tick);
  }

  private stopLoop() {
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  private drawFrame(now: number) {
    const ctx = this.ctx;
    if (!ctx) return;
    ctx.save();
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, LOGICAL_SIZE, LOGICAL_SIZE);

    if (this.trafficState === 'DISCONNECTED') {
      ctx.beginPath();
      ctx.setLineDash([3, 4]);
      ctx.arc(CENTER, CENTER, OUTER_RADIUS, 0, Math.PI * 2);
      ctx.strokeStyle = this.palette.track;
      ctx.lineWidth = 1.8;
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.restore();
      return;
    }

    // Track circles
    ctx.beginPath();
    ctx.arc(CENTER, CENTER, OUTER_RADIUS, 0, Math.PI * 2);
    ctx.strokeStyle = this.palette.track;
    ctx.lineWidth = OUTER_WIDTH;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(CENTER, CENTER, INNER_RADIUS, 0, Math.PI * 2);
    ctx.strokeStyle = this.palette.track;
    ctx.lineWidth = INNER_WIDTH;
    ctx.stroke();

    const arcAlpha = this.trafficState === 'SILENT' ? 0.28 : 1;
    ctx.globalAlpha = arcAlpha;

    // Outer arc: download
    const downAngle = START_ANGLE + Math.max(0.02, this.displayDown) * Math.PI * 2;
    const downGrad = ctx.createLinearGradient(0, 0, LOGICAL_SIZE, LOGICAL_SIZE);
    downGrad.addColorStop(0, this.palette.downStart);
    downGrad.addColorStop(1, this.palette.downEnd);
    ctx.beginPath();
    ctx.arc(CENTER, CENTER, OUTER_RADIUS, START_ANGLE, downAngle);
    ctx.strokeStyle = downGrad;
    ctx.lineWidth = OUTER_WIDTH;
    ctx.lineCap = 'round';
    ctx.stroke();

    // Inner arc: upload
    const upAngle = START_ANGLE + Math.max(0.02, this.displayUp) * Math.PI * 2;
    const upGrad = ctx.createLinearGradient(LOGICAL_SIZE, 0, 0, LOGICAL_SIZE);
    upGrad.addColorStop(0, this.palette.upStart);
    upGrad.addColorStop(1, this.palette.upEnd);
    ctx.beginPath();
    ctx.arc(CENTER, CENTER, INNER_RADIUS, START_ANGLE, upAngle);
    ctx.strokeStyle = upGrad;
    ctx.lineWidth = INNER_WIDTH;
    ctx.lineCap = 'round';
    ctx.stroke();

    // Lead pearl on download arc when active/burst
    if (this.trafficState === 'ACTIVE' || this.trafficState === 'BURST') {
      const lx = CENTER + OUTER_RADIUS * Math.cos(downAngle);
      const ly = CENTER + OUTER_RADIUS * Math.sin(downAngle);
      const pulse = this.trafficState === 'BURST'
        ? 0.55 + 0.45 * Math.sin(now * 0.008)
        : 0.72;
      ctx.globalAlpha = pulse;
      ctx.beginPath();
      ctx.arc(lx, ly, 3.8, 0, Math.PI * 2);
      ctx.fillStyle = this.palette.leadGlow;
      ctx.fill();

      ctx.globalAlpha = 1;
      ctx.beginPath();
      ctx.arc(lx, ly, 1.8, 0, Math.PI * 2);
      ctx.fillStyle = '#FFFFFF';
      ctx.fill();
    }

    ctx.restore();
  }

  public dispose() {
    this.disposed = true;
    this.motionQuery?.removeEventListener('change', this.onMotionChange);
    this.stopLoop();
  }
}
