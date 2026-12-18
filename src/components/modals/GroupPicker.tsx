import { useTranslation } from 'react-i18next';
import { groupsInOrder } from '../../lib/profiles';
import type { ServerStore } from '../../types/models';
import { SelectField } from './fields';

export function GroupPicker({ store, value, onChange, required = false }: { store: ServerStore; value: string; onChange: (id: string) => void; required?: boolean }) {
  const { t } = useTranslation();
  return <SelectField label={t('targetGroup')} value={value} onChange={onChange} options={[
    ...(required ? [['', t('chooseGroup')], ['@local', t('local')]] as const : [['', t('local')]] as const),
    ...groupsInOrder(store).map(group => [group.id, group.name] as const),
  ]} />;
}
