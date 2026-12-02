/**
 * 性能监控仪表板 - 在开发环境显示实时性能指标
 * 仅在开发环境和 URL 中含有 ?perf 时显示
 */

import { useEffect, useState } from 'react';
import { ChevronDown, Gauge } from 'lucide-react';
import { performanceMonitor } from '../lib/performanceMonitor';
import type { PerformanceMetrics } from '../lib/performanceMonitor';

export default function PerformanceDashboard() {
  const [isVisible, setIsVisible] = useState(false);
  const [isExpanded, setIsExpanded] = useState(true);
  const [metrics, setMetrics] = useState<PerformanceMetrics>({});

  useEffect(() => {
    // 只在开发环境显示
    const showPerf = new URLSearchParams(window.location.search).has('perf');
    if (!showPerf) return;

    setIsVisible(true);

    // 每 500ms 更新一次指标
    const interval = setInterval(() => {
      setMetrics({ ...performanceMonitor.getMetrics() });
    }, 500);

    return () => clearInterval(interval);
  }, []);

  if (!isVisible) return null;

  return (
    <div className="performance-dashboard">
      <div className="dashboard-header">
        <button onClick={() => setIsExpanded(!isExpanded)}>
          <Gauge size={16} />
          <span>性能监控</span>
          <ChevronDown size={14} style={{ transform: isExpanded ? '' : 'rotate(-90deg)' }} />
        </button>
      </div>

      {isExpanded && (
        <div className="dashboard-content">
          <MetricRow label="堆内存" value={`${metrics.heapUsed ?? '?'} / ${metrics.heapTotal ?? '?'} MB`} />
          <MetricRow label="FPS" value={metrics.fps ? `${metrics.fps} FPS` : '-'} />

          {metrics.ipcLatency && (
            <MetricRow
              label="IPC 延迟"
              value={`${metrics.ipcLatency.avg.toFixed(1)}ms (${metrics.ipcLatency.min.toFixed(1)}-${metrics.ipcLatency.max.toFixed(1)})`}
            />
          )}

          {metrics.responseTime && (
            <>
              {metrics.responseTime.tableSort && (
                <MetricRow label="排序响应" value={`${metrics.responseTime.tableSort.toFixed(1)}ms`} />
              )}
              {metrics.responseTime.tableFilter && (
                <MetricRow label="筛选响应" value={`${metrics.responseTime.tableFilter.toFixed(1)}ms`} />
              )}
            </>
          )}
        </div>
      )}

      <style>{`
        .performance-dashboard {
          position: fixed;
          bottom: 20px;
          right: 20px;
          background: rgba(0, 0, 0, 0.85);
          border: 1px solid rgba(255, 255, 255, 0.2);
          border-radius: 8px;
          padding: 0;
          font-family: 'Monaco', 'Menlo', monospace;
          font-size: 12px;
          color: #0f0;
          z-index: 10000;
          backdrop-filter: blur(10px);
          box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
          max-width: 320px;
        }

        .dashboard-header {
          padding: 10px 12px;
          border-bottom: 1px solid rgba(255, 255, 255, 0.1);
          cursor: pointer;
        }

        .dashboard-header button {
          background: none;
          border: none;
          color: #0f0;
          display: flex;
          align-items: center;
          gap: 6px;
          font-size: 12px;
          font-family: inherit;
          cursor: pointer;
          width: 100%;
        }

        .dashboard-header button:hover {
          color: #0ff;
        }

        .dashboard-header svg {
          flex-shrink: 0;
          transition: transform 0.2s;
        }

        .dashboard-content {
          padding: 8px 12px;
          display: flex;
          flex-direction: column;
          gap: 6px;
          max-height: 400px;
          overflow-y: auto;
        }

        .metric-row {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 12px;
          padding: 4px 0;
          border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }

        .metric-row:last-child {
          border-bottom: none;
        }

        .metric-label {
          flex-shrink: 0;
          color: rgba(0, 255, 0, 0.7);
          min-width: 80px;
        }

        .metric-value {
          flex-grow: 1;
          text-align: right;
          color: #0f0;
          font-weight: bold;
        }

        .metric-value.warning {
          color: #ff0;
        }

        .metric-value.critical {
          color: #f00;
        }
      `}</style>
    </div>
  );
}

function MetricRow({ label, value }: { label: string; value: string }) {
  const isCritical = label.includes('延迟') && parseFloat(value) > 200;
  const isWarning = label.includes('延迟') && parseFloat(value) > 100;

  return (
    <div className="metric-row">
      <div className="metric-label">{label}</div>
      <div className={`metric-value ${isCritical ? 'critical' : isWarning ? 'warning' : ''}`}>
        {value}
      </div>
    </div>
  );
}
