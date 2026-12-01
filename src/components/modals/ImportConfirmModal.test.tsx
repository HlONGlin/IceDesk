// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { useWorkspace } from '../../stores/workspace';
import type { ImportPreview } from '../../types/ipc';
import ImportConfirmModal from './ImportConfirmModal';

const mocks = vi.hoisted(() => ({ commitImport: vi.fn() }));
vi.mock('../../lib/tauri', () => ({ desktop: { commitImport: mocks.commitImport } }));

const store = { servers: [], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' as const };
const preview: ImportPreview = { token: 'one-time', source: 'clipboard', valid: 1, duplicates: 0, invalid: 0, protocols: { SOCKS: 1 }, canImportRaw: false, subscriptionName: null };

beforeEach(async () => {
  await i18n.changeLanguage('en');
  mocks.commitImport.mockReset().mockResolvedValue(store);
  useWorkspace.setState({ imports: [preview] });
});
afterEach(cleanup);

it('requires explicit group selection and confirmation before committing', async () => {
  render(<ImportConfirmModal preview={preview} store={store} />);
  const confirm = screen.getByRole<HTMLButtonElement>('button', { name: 'Confirm' });
  expect(confirm.disabled).toBe(true);
  expect(mocks.commitImport).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText('Destination group'), { target: { value: '@local' } });
  expect(confirm.disabled).toBe(false);
  fireEvent.click(confirm);
  await waitFor(() => expect(useWorkspace.getState().imports).toHaveLength(0));
  expect(mocks.commitImport).toHaveBeenCalledExactlyOnceWith({ token: 'one-time', importRaw: false }, undefined);
});

it('dismisses a preview without writing any nodes', () => {
  render(<ImportConfirmModal preview={preview} store={store} />);
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(useWorkspace.getState().imports).toHaveLength(0);
  expect(mocks.commitImport).not.toHaveBeenCalled();
});
