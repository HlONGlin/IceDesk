/**
 * 性能监控系统 - 收集和上报关键性能指标
 * 支持前端性能监控、IPC 延迟、内存占用等
 */

interface ExtendedPerformance extends Performance {
  memory?: {
    usedJSHeapSize: number;
    totalJSHeapSize: number;
    jsHeapSizeLimit: number;
  };
}

export interface PerformanceMetrics {
  // 页面加载
  domContentLoaded?: number;
  pageLoadTime?: number;

  // 渲染性能
  fps?: number;
  largestContentfulPaint?: number;
  cumulativeLayoutShift?: number;
  firstInputDelay?: number;

  // IPC 通信
  ipcLatency?: {
    min: number;
    max: number;
    avg: number;
  };

  // 内存
  heapUsed?: number;
  heapTotal?: number;

  // UI 交互
  responseTime?: {
    tableSort?: number;
    tableFilter?: number;
    nodeSwitch?: number;
  };
}

class PerformanceMonitor {
  private metrics: PerformanceMetrics = {};
  private ipcTimings: number[] = [];
  private maxIPCTimings = 100;
  private enabled = typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('perf');

  /**
   * 启用/禁用监控
   */
  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
  }

  /**
   * 记录 IPC 调用延迟
   */
  recordIPCTiming(duration: number): void {
    if (!this.enabled) return;

    this.ipcTimings.push(duration);
    // 只保留最近 100 条记录
    if (this.ipcTimings.length > this.maxIPCTimings) {
      this.ipcTimings.shift();
    }

    // 更新统计
    if (this.ipcTimings.length > 0) {
      this.metrics.ipcLatency = {
        min: Math.min(...this.ipcTimings),
        max: Math.max(...this.ipcTimings),
        avg: this.ipcTimings.reduce((a, b) => a + b, 0) / this.ipcTimings.length,
      };
    }
  }

  /**
   * 记录 UI 交互时间
   */
  recordUIInteraction(type: 'tableSort' | 'tableFilter' | 'nodeSwitch', duration: number): void {
    if (!this.enabled) return;

    if (!this.metrics.responseTime) {
      this.metrics.responseTime = {};
    }
    this.metrics.responseTime[type] = duration;
  }

  /**
   * 更新内存信息
   */
  updateMemory(): void {
    if (!this.enabled) return;

    const perf = performance as ExtendedPerformance;
    if (perf.memory) {
      this.metrics.heapUsed = Math.round(perf.memory.usedJSHeapSize / 1024 / 1024);
      this.metrics.heapTotal = Math.round(perf.memory.totalJSHeapSize / 1024 / 1024);
    }
  }

  /**
   * 计算 FPS
   */
  measureFPS(callback: (fps: number) => void): void {
    if (!this.enabled) return;

    let frameCount = 0;
    let lastTime = performance.now();

    const measure = () => {
      frameCount++;
      const currentTime = performance.now();
      const delta = currentTime - lastTime;

      // 每 1000ms 计算一次 FPS
      if (delta >= 1000) {
        const fps = Math.round((frameCount * 1000) / delta);
        this.metrics.fps = fps;
        callback(fps);
        frameCount = 0;
        lastTime = currentTime;
      }

      requestAnimationFrame(measure);
    };

    requestAnimationFrame(measure);
  }

  /**
   * 获取所有指标
   */
  getMetrics(): PerformanceMetrics {
    this.updateMemory();
    return { ...this.metrics };
  }

  /**
   * 获取摘要（用于日志输出）
   */
  getSummary(): string {
    this.updateMemory();
    const lines = [
      '┌─ IceDesk 性能指标 ─────────────────',
      `│ 堆内存: ${this.metrics.heapUsed ?? '?'} MB / ${this.metrics.heapTotal ?? '?'} MB`,
    ];

    if (this.metrics.fps) {
      lines.push(`│ 帧率: ${this.metrics.fps} FPS`);
    }

    if (this.metrics.ipcLatency) {
      lines.push(`│ IPC 延迟: ${this.metrics.ipcLatency.avg.toFixed(1)}ms (${this.metrics.ipcLatency.min.toFixed(1)}-${this.metrics.ipcLatency.max.toFixed(1)}ms)`);
    }

    if (this.metrics.responseTime) {
      if (this.metrics.responseTime.tableSort) {
        lines.push(`│ 排序响应: ${this.metrics.responseTime.tableSort.toFixed(1)}ms`);
      }
      if (this.metrics.responseTime.tableFilter) {
        lines.push(`│ 筛选响应: ${this.metrics.responseTime.tableFilter.toFixed(1)}ms`);
      }
    }

    lines.push('└─────────────────────────────────────');
    return lines.join('\n');
  }

  /**
   * 重置所有指标
   */
  reset(): void {
    this.metrics = {};
    this.ipcTimings = [];
  }
}

export const performanceMonitor = new PerformanceMonitor();

/**
 * 装饰器：自动测量函数执行时间
 */
export function measureTime(label: string) {
  return function <T extends (...args: any[]) => Promise<any>>(
    target: any,
    propertyKey: string,
    descriptor: PropertyDescriptor,
  ) {
    const originalMethod = descriptor.value;

    descriptor.value = async function (...args: any[]) {
      const start = performance.now();
      try {
        const result = await originalMethod.apply(this, args);
        const duration = performance.now() - start;

        if (label === 'IPC') {
          performanceMonitor.recordIPCTiming(duration);
        }

        if (duration > 100) {
          console.warn(`⚠️ ${label} took ${duration.toFixed(1)}ms (slower than 100ms)`);
        }

        return result;
      } catch (error) {
        const duration = performance.now() - start;
        console.error(`❌ ${label} failed after ${duration.toFixed(1)}ms:`, error);
        throw error;
      }
    };

    return descriptor;
  };
}
