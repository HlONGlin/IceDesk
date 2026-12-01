// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import type { ServerProfile, ServerStore } from '../../types/models';
import { Modal } from '../ui';
import { TargetField, useTargetCatalog } from './TargetField';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it('renders results on open and selects the matching ID for duplicate names', async () => {
  await i18n.changeLanguage('en');
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(240);
  const store: ServerStore = {
    servers: [
      { id: 'west', name: 'Shared name', protocol: 'VLESS', address: 'west.example', port: 443 },
      { id: 'east', name: 'Shared name', protocol: 'TROJAN', address: 'east.example', port: 8443 },
    ] as ServerProfile[],
    subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
  };
  const select = vi.fn();
  const close = vi.fn();
  function Settings() {
    const catalog = useTargetCatalog(store, 'routing');
    return <Modal title="Routing" onClose={close}>
      <TargetField label="Outbound" value="" onChange={select} catalog={catalog} emptyLabel="Use rule action" missingLabel="Unavailable target" />
    </Modal>;
  }

  render(<Settings />);
  const trigger = screen.getByRole('button', { name: 'Outbound Use rule action' });
  fireEvent.click(trigger);
  const results = screen.getByRole('listbox', { name: 'Outbound' });
  expect(within(results).getAllByRole('option')).toHaveLength(2);
  const search = screen.getByRole('combobox', { name: /search name/i });
  expect(document.activeElement).toBe(search);
  fireEvent.change(search, { target: { value: 'SHARED east.example:8443 Trojan' } });
  expect(within(results).getByRole('option').textContent).toContain('east.example:8443');
  fireEvent.keyDown(search, { key: 'Enter' });
  expect(select).toHaveBeenCalledExactlyOnceWith('node:east');
  await waitFor(() => expect(document.activeElement).toBe(trigger));
  expect(close).not.toHaveBeenCalled();
});
