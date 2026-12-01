import { useEffect, useRef } from "react";
import { EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { yaml } from "@codemirror/lang-yaml";

const editorTheme = EditorView.theme({
  '&': { background: 'var(--ice-surface-2)', color: 'var(--ice-text-primary)', fontSize: 'var(--ice-small)' },
  '.cm-scroller': { fontFamily: 'var(--ice-mono)', maxHeight: '38vh', minHeight: '130px', overflow: 'auto' },
  '&.cm-focused': { outline: '1px solid var(--ice-primary)' },
});

export default function YamlField({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView>(null);
  const handler = useRef(onChange);
  handler.current = onChange;
  useEffect(() => {
    if (!host.current) return;
    const editor = new EditorView({ parent: host.current, state: EditorState.create({ extensions: [yaml(), editorTheme, EditorView.contentAttributes.of({ 'aria-label': label, spellcheck: 'false' }), EditorView.updateListener.of(update => { if (update.docChanged) handler.current(update.state.doc.toString()); })] }) });
    view.current = editor;
    return () => { view.current = null; editor.destroy(); };
  }, [label]);
  useEffect(() => {
    const editor = view.current;
    if (editor && editor.state.doc.toString() !== value) editor.dispatch({ changes: { from: 0, to: editor.state.doc.length, insert: value } });
  }, [label, value]);
  return <div className="field full"><span>{label}</span><div className="yaml-editor" ref={host} /></div>;
}

