import { LoaderCircle, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import { IconButton } from '../ui';
import { cancelTest, testLabels } from './profileActions';

export default function BulkTestOverlay() {
  const { t } = useTranslation();
  const test = useWorkspace(state => state.test);
  const cancelling = useWorkspace(state => state.testCancelling);
  const subscription = useWorkspace(state => state.subscription);
  const core = useWorkspace(state => state.coreOperation);
  const shown = core ? { label: core === 'reload' ? t('reloadingCore') : t('changingTun'), cancel: desktop.cancelCoreChange }
    : test && !test.done ? { completed: test.completed, total: test.total, label: cancelling ? t('testStopping') : t(testLabels[test.operation]) + ' · ' + test.completed + ' / ' + test.total, cancel: cancelTest, disabled: cancelling, shortcut: 'Escape' }
    : subscription && !subscription.done ? { completed: subscription.completed, total: subscription.total, label: t('updating', { completed: subscription.completed, total: subscription.total }), cancel: desktop.cancelSubscriptions }
    : undefined;
  if (!shown) return null;
  return <aside className="progress-capsule" role="status"><LoaderCircle className="spinning" size={15} /><span>{shown.label}</span>
    {shown.total !== undefined && <progress value={shown.completed} max={Math.max(1, shown.total)} />}
    <IconButton label={shown.shortcut ? t('cancelTest') : t('cancel')} aria-keyshortcuts={shown.shortcut} disabled={shown.disabled} onClick={() => void attempt(shown.cancel, false)}><X size={15} /></IconButton></aside>;
}
