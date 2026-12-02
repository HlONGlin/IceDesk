/**
 * 环形缓冲区 - 防止日志无限增长导致垃圾回收压力
 * 固定容量，新元素自动覆盖最旧的元素
 */
export class RingBuffer<T> {
  private buffer: (T | undefined)[];
  private head = 0;
  private tail = 0;
  private size = 0;

  constructor(readonly capacity: number) {
    if (capacity <= 0) throw new Error('Capacity must be positive');
    this.buffer = new Array(capacity);
  }

  /**
   * 添加元素到缓冲区
   * 如果缓冲区满，会覆盖最旧的元素
   */
  push(item: T): void {
    this.buffer[this.head] = item;
    this.head = (this.head + 1) % this.capacity;

    if (this.size < this.capacity) {
      this.size++;
    } else {
      this.tail = (this.tail + 1) % this.capacity;
    }
  }

  /**
   * 添加多个元素
   */
  pushBatch(items: T[]): void {
    for (const item of items) {
      this.push(item);
    }
  }

  /**
   * 获取所有元素（按插入顺序）
   */
  toArray(): T[] {
    const result: T[] = [];
    for (let i = 0; i < this.size; i++) {
      const idx = (this.tail + i) % this.capacity;
      result.push(this.buffer[idx]!);
    }
    return result;
  }

  /**
   * 获取最后 N 个元素
   */
  getLastN(n: number): T[] {
    const count = Math.min(n, this.size);
    const result: T[] = [];
    for (let i = 0; i < count; i++) {
      const idx = (this.head - count + i + this.capacity * 10) % this.capacity;
      result.push(this.buffer[idx]!);
    }
    return result;
  }

  /**
   * 清空缓冲区
   */
  clear(): void {
    this.head = this.tail = this.size = 0;
    this.buffer.fill(undefined);
  }

  /**
   * 获取当前元素数量
   */
  getSize(): number {
    return this.size;
  }

  /**
   * 检查缓冲区是否满
   */
  isFull(): boolean {
    return this.size === this.capacity;
  }

  /**
   * 检查缓冲区是否为空
   */
  isEmpty(): boolean {
    return this.size === 0;
  }
}
