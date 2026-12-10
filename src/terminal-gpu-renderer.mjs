import { WebglAddon } from '@xterm/addon-webgl';

// The WebGL renderer draws every glyph into its own cell, so wide CJK
// characters always occupy exactly two cells instead of drifting with the
// fallback font's advance width. Only the visible session holds a GPU
// context; hidden sessions keep xterm's DOM renderer and their buffers.
let unsupported = false;

export function attachTerminalGpuRenderer(terminal, { onChange } = {}) {
  let addon = null;
  let lost = false;
  const disable = () => {
    const current = addon;
    if (!current) return;
    addon = null;
    try { current.dispose(); } catch { /* The DOM renderer takes over regardless. */ }
    onChange?.();
  };
  const enable = () => {
    if (addon || unsupported || lost) return;
    let next;
    try {
      next = new WebglAddon();
      // A lost context (GPU reset, driver update, too many contexts) falls
      // back to the DOM renderer for this session instead of retrying in a loop.
      next.onContextLoss(() => { lost = true; disable(); });
      terminal.loadAddon(next);
    } catch {
      unsupported = true;
      try { next?.dispose(); } catch { /* Activation failed before a context existed. */ }
      return;
    }
    addon = next;
    onChange?.();
  };
  return { enable, disable, dispose: disable };
}
