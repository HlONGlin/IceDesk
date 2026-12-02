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
  // 请求合并的最大等待时间（毫秒）
  private readonly maxWaitTime = 50;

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
      } else {
        // 请求已过期，删除它
        this.pending.delete(key);
      }
    }

    // 创建新请求
    const promise = fn();

    this.pending.set(key, {
      promise,
      createdAt: Date.now(),
    });

    // 请求完成后清理
    promise
      .finally(() => {
        this.pending.delete(key);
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
