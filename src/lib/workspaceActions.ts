import { open, save } from '@tauri-apps/plugin-dialog';
import { readText, writeText } from '@tauri-apps/plugin-clipboard-manager';
import { desktop } from './tauri';
import { attempt, useWorkspace } from '../stores/workspace';
import type { AppSettings, ServerStore } from '../types/models';
import type { RuntimeStatus, WorkspaceSettings } from '../types/ipc';

export async function changeCore(operation: 'reload' | 'tun', action: () => Promise<RuntimeStatus>) {
  if (useWorkspace.getState().coreOperation) return;
  useWorkspace.setState({ coreOperation: operation });
  try {
    await attempt(async () => {
      try { useWorkspace.setState({ runtime: await action() }); }
      catch (error) { if (error !== 'The operation was cancelled') throw error; }
    }, false);
  } finally {
    useWorkspace.setState({ coreOperation: undefined });
  }
}

export async function copy(value: string) {
  await writeText(value);
  useWorkspace.getState().toast({ level: 'success', title: 'copied' });
}
export async function clipboardImport() {
  const defaultTargetGroupId = useWorkspace.getState().group;
  const value = await readText();
  if (!value?.trim()) { useWorkspace.getState().toast({ level: 'warning', title: 'emptyImport' }); return; }
  const preview = await desktop.parseImport('clipboard', value);
  useWorkspace.getState().addImport({ ...preview, defaultTargetGroupId });
}
export async function fileImport(kind: 'file' | 'image') {
  const selected = await open({ filters: [{ name: kind === 'file' ? 'Configuration' : 'Image', extensions: kind === 'file' ? ['yaml', 'yml', 'json', 'txt'] : ['png', 'jpg', 'jpeg', 'bmp', 'webp'] }] });
  if (typeof selected === 'string') useWorkspace.getState().addImport(await (kind === 'file' ? desktop.parseImport('file', selected) : desktop.scanImage(selected)));
}
export async function screenImport() {
  useWorkspace.getState().addImport(await desktop.scanScreen());
}
export async function chooseCore() {
  const selected = await open({ filters: [{ name: 'Mihomo', extensions: ['exe'] }] });
  if (typeof selected === 'string') useWorkspace.getState().setSnapshot(await desktop.setCorePath(selected));
}
export async function changeAppearance(update: Partial<AppSettings>) {
  const current = useWorkspace.getState().data;
  if (!current) return;
  const previous = current.appSettings;
  const next = { ...previous, ...update };
  useWorkspace.setState(state => ({ data: state.data && { ...state.data, appSettings: next } }));
  try {
    useWorkspace.getState().setSnapshot(await desktop.saveSettings(next));
  } catch (error) {
    useWorkspace.setState(state => ({ data: state.data && { ...state.data, appSettings: previous } }));
    throw error;
  }
}
export async function changeWorkspace(update: WorkspaceSettings) {
  const state = useWorkspace.getState();
  if (state.data) state.setDesktop({ ...state.data.desktopSettings, ...update });
  return desktop.saveWorkspace(update);
}
export function changeStore(operation: () => Promise<ServerStore>) {
  return attempt(async () => useWorkspace.getState().setStore(await operation()));
}
export async function exportYaml(id: string, clipboard: boolean) {
  const content = await desktop.exportYaml(id);
  if (clipboard) return copy(content);
  const file = await save({ defaultPath: 'mihomo.yaml', filters: [{ name: 'YAML', extensions: ['yaml'] }] });
  if (file) await desktop.saveFile(file, content);
}
export async function shareLinks(ids: string[], encoded: boolean) {
  let text = (await desktop.shareUrls(ids)).join('\n');
  if (encoded) {
    const bytes = new TextEncoder().encode(text);
    const pieces: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += 8192) pieces.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)));
    text = btoa(pieces.join(''));
  }
  return copy(text);
}
