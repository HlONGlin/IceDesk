/**
 * IPC 请求合并器 - 防止短时间内多个相同请求
 * 应用场景：
 * - bootstrap 初始化
 * - 获取流量统计
 * - 其他频繁调用的命令
 */

interface PendingRequest<T> {
  promise: Promise<T>;
  createdAt: number;
}

export class IPCMerger {
  private pending = new Map<string, PendingRequest<any>>();
  // 同 key 在途请求的安全上限（毫秒），覆盖冷启动 chunk 加载耗时
  private readonly maxWaitTime = 5000;

  /**
   * 合并相同的 IPC 请求
   * @param key 请求的唯一标识
   * @param fn 执行请求的函数
   * @returns 返回 promise，如果已有相同请求则返回该请求的 promise
   */
  async merge<T>(
    key: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const existing = this.pending.get(key);

    // 如果已有相同请求且未超时，返回该请求
    if (existing) {
      const age = Date.now() - existing.createdAt;
      if (age < this.maxWaitTime) {
        return existing.promise;
      }
      this.pending.delete(key);
    }

    // 创建新请求
    const promise = fn();
    const entry: PendingRequest<T> = {
      promise,
      createdAt: Date.now(),
    };

    this.pending.set(key, entry);

    // 仅清理自身对应的 entry，避免误删后续新请求
    promise
      .finally(() => {
        if (this.pending.get(key) === entry) {
          this.pending.delete(key);
        }
      })
      .catch(() => {
        // 忽略错误，允许重试
      });

    return promise;
  }

  /**
   * 清空所有待处理请求
   */
  clear(): void {
    this.pending.clear();
  }

  /**
   * 获取当前待处理请求数
   */
  getPendingCount(): number {
    return this.pending.size;
  }
}

// 单例实例
export const ipcMerger = new IPCMerger();
