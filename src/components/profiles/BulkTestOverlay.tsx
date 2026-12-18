import { LoaderCircle, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import { IconButton } from '../ui';
import { cancelTest, testLabels } from './profileActions';

export default function BulkTestOverlay() {
  const { t } = useTranslation();
  const test = useWorkspace(state => state.test);
  const activeTests = useWorkspace(state => state.activeTests);
  const cancelling = useWorkspace(state => state.testCancelling);
  const subscription = useWorkspace(state => state.subscription);
  const core = useWorkspace(state => state.coreOperation);

  const tasks = Object.values(activeTests);
  const testActive = tasks.length > 0 || Boolean(test && !test.done);
  const testCompleted = tasks.length > 0 ? tasks.reduce((sum, item) => sum + item.completed, 0) : (test?.completed ?? 0);
  const testTotal = tasks.length > 0 ? tasks.reduce((sum, item) => sum + item.total, 0) : (test?.total ?? 0);
  const primaryOp = tasks.at(-1)?.operation ?? test?.operation;

  const shown = core ? {
    label: core === 'reload' ? t('reloadingCore') : t('changingTun'),
    indeterminate: true,
    percent: 0,
    cancel: desktop.cancelCoreChange,
  } : testActive && primaryOp ? {
    label: cancelling
      ? t('testStopping')
      : testTotal > 1
        ? `${t(testLabels[primaryOp])} ${testCompleted}/${testTotal}`
        : t(testLabels[primaryOp]),
    indeterminate: testTotal <= 1 || testCompleted === 0,
    percent: testTotal > 1 ? Math.min(100, Math.round((testCompleted / testTotal) * 100)) : 0,
    cancel: cancelTest,
    disabled: cancelling,
    shortcut: 'Escape',
  } : subscription && !subscription.done ? {
    label: t('updating', { completed: subscription.completed, total: subscription.total }),
    indeterminate: subscription.total <= 1 || subscription.completed === 0,
    percent: subscription.total > 0 ? Math.min(100, Math.round((subscription.completed / subscription.total) * 100)) : 0,
    cancel: desktop.cancelSubscriptions,
  } : undefined;

  if (!shown) return null;
  return (
    <aside className="progress-capsule" role="status">
      <LoaderCircle className="spinning" size={13} />
      <span className="progress-capsule-label">{shown.label}</span>
      <IconButton
        label={shown.shortcut ? t('cancelTest') : t('cancel')}
        aria-keyshortcuts={shown.shortcut}
        disabled={shown.disabled}
        onClick={() => void attempt(shown.cancel, false)}
      >
        <X size={13} />
      </IconButton>
      <span className="progress-capsule-rail" aria-hidden="true">
        <span
          className={'progress-capsule-fill' + (shown.indeterminate ? ' is-indeterminate' : '')}
          style={shown.indeterminate ? undefined : { width: `${shown.percent}%` }}
        />
      </span>
    </aside>
  );
}
