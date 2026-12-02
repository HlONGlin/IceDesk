/**
 * 事件聚合器 - 合并高频事件，防止频繁重渲染
 * 适用于流量数据、连接列表等高频推送的事件
 */
export class EventBatcher {
  private batches = new Map<string, unknown[]>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private callbacks = new Map<string, (payload: unknown[]) => void>();
  private pendingFlush = false;

  /**
   * @param flushInterval 刷新间隔，毫秒。建议 16ms (60FPS)
   */
  constructor(private flushInterval = 16) {}

  /**
   * 注册事件类型及其处理回调
   */
  on(type: string, callback: (payload: unknown[]) => void): void {
    this.callbacks.set(type, callback);
  }

  /**
   * 添加事件到批处理队列
   */
  add(type: string, payload: unknown): void {
    if (!this.batches.has(type)) {
      this.batches.set(type, []);
    }
    this.batches.get(type)!.push(payload);
    this.scheduleFlush();
  }

  /**
   * 立即刷新所有待处理的批次
   */
  flush(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.pendingFlush = false;

    for (const [type, payloads] of this.batches) {
      const callback = this.callbacks.get(type);
      if (callback && payloads.length > 0) {
        try {
          callback(payloads);
        } catch (error) {
          console.error(`Error in event batcher for ${type}:`, error);
        }
      }
    }
    this.batches.clear();
  }

  /**
   * 清空所有未处理的批次
   */
  clear(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.batches.clear();
    this.pendingFlush = false;
  }

  private scheduleFlush(): void {
    if (this.pendingFlush) return;

    this.pendingFlush = true;
    this.timer = setTimeout(() => this.flush(), this.flushInterval);
  }
}
