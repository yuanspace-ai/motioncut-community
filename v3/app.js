// Zero-dependency MotionCut v3.0 Decentralized Registry & Interactive 24-Token Playground.
// Security invariants:
// 1. All registry JSON text is rendered via textContent (never innerHTML).
// 2. Pack HTML is parsed with inert DOMParser, stripped of pack CSP/refresh/base/frame tags,
//    and prepended with a closed-world CSP + hostBridge as the first children of <head>.
// 3. All repo-relative paths are strictly validated against traversal, schemes & protocol-relative URLs.

const KIND_LABELS = { card: '动效卡', template: '模板', style: '风格包' };
const SUPPORTED_ASPECTS = ['16:9', '9:16', '3:4', '4:3', '1:1', '21:9'];
const SAFE_REPO_REL_RE = /^[A-Za-z0-9@._/+ -]+$/;

const PREVIEW_SAFE_MARGINS = {
  '16:9': { top: '24px', right: '28px', bottom: '40px', left: '28px' },
  '21:9': { top: '20px', right: '32px', bottom: '32px', left: '32px' },
  '4:3': { top: '24px', right: '24px', bottom: '38px', left: '24px' },
  '1:1': { top: '24px', right: '22px', bottom: '34px', left: '22px' },
  '3:4': { top: '20px', right: '18px', bottom: '32px', left: '18px' },
  '9:16': { top: '18px', right: '14px', bottom: '28px', left: '14px' },
};

const SANDBOX_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';";

const HOST_BRIDGE_SOURCE = `(function(){
  const SAFE_TOKEN_RE = /^--mc-[a-z0-9-]+$/;
  const SAFE_SLOT_RE = /^[a-zA-Z0-9_-]{1,40}$/;
  const SAFE_PARAM_VAR_RE = /^--mc-param-[a-z0-9-]+$/;
  const FORBIDDEN_CSS_RE = /[{};<>\\\\\\x00-\\x1f\\x7f]|url\\s*\\(|image-set\\s*\\(|expression\\s*\\(|attr\\s*\\(|@import|javascript:|data:/i;
  const SAFE_PARAM_VAL_RE = /^[A-Za-z0-9#%,._() -]{1,80}$/;

  function applyTokens(tokens) {
    if (!tokens || typeof tokens !== 'object') return;
    const root = document.documentElement.style;
    for (const [k, v] of Object.entries(tokens)) {
      if (SAFE_TOKEN_RE.test(k) && typeof v === 'string' && v.length <= 220 && !FORBIDDEN_CSS_RE.test(v)) {
        root.setProperty(k, v);
      }
    }
  }

  function applyParams(params, specs) {
    if (!params || typeof params !== 'object') return;
    const root = document.documentElement.style;
    for (const spec of (specs || [])) {
      const val = params[spec.key];
      const hasVal = val !== null && val !== undefined;
      if (spec.bind && spec.bind.selector && hasVal) {
        const m = /^\\[data-mc-slot=['"]([a-zA-Z0-9_-]+)['"]\\]$/.exec(spec.bind.selector);
        if (m && SAFE_SLOT_RE.test(m[1])) {
          const el = document.querySelector('[data-mc-slot="' + m[1] + '"]');
          if (el) el.textContent = String(val);
        }
      }
      if (spec.bind && spec.bind.cssVar && SAFE_PARAM_VAR_RE.test(spec.bind.cssVar)) {
        const strVal = hasVal ? String(val).trim() : '';
        if (strVal && SAFE_PARAM_VAL_RE.test(strVal) && !FORBIDDEN_CSS_RE.test(strVal)) {
          root.setProperty(spec.bind.cssVar, strVal);
        } else {
          root.removeProperty(spec.bind.cssVar);
        }
      }
    }
    try {
      window.dispatchEvent(new CustomEvent('mc:params', { detail: { params: params } }));
    } catch (_) {}
  }

  window.addEventListener('message', function(ev) {
    const msg = ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'mc:state') {
      applyTokens(msg.tokens);
      applyParams(msg.params, msg.paramSpecs);
      if (window.film && typeof window.film.frame === 'function') {
        try { window.film.frame(Number(msg.t) || 0, { aspect: msg.aspect || '16:9', cues: {} }); } catch (_) {}
      }
    }
  });

  window.addEventListener('load', function() {
    try { window.parent.postMessage({ type: 'mc:ready' }, '*'); } catch (_) {}
  });
})();`;

export function resolveRepoPath(rel) {
  const s = String(rel || '').trim();
  if (!s || s.startsWith('/') || s.includes('\\') || s.includes('?') || s.includes('#')) {
    throw new Error(`Unsafe repository-relative path: ${JSON.stringify(rel)}`);
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s) || !SAFE_REPO_REL_RE.test(s)) {
    throw new Error(`Disallowed scheme or characters in path: ${JSON.stringify(rel)}`);
  }
  const segs = s.split('/');
  for (const seg of segs) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Path traversal forbidden in path: ${JSON.stringify(rel)}`);
    }
  }
  return `../${s}`;
}

function stripDangerousNodes(doc) {
  const dangerous = doc.querySelectorAll('base, iframe, object, embed, applet, frame, frameset, portal, noscript, template, math, link');
  for (const node of dangerous) node.remove();
  for (const meta of doc.querySelectorAll('meta[http-equiv]')) {
    const equiv = String(meta.getAttribute('http-equiv') || '').trim().toLowerCase();
    if (equiv === 'content-security-policy' || equiv === 'refresh' || equiv === 'set-cookie') {
      meta.remove();
    }
  }
}

export function buildSandboxedSrcdoc(rawHtml, ParserCtor = globalThis.DOMParser) {
  const parser = new ParserCtor();
  // Two-pass idempotent sanitize defeats HTML/foreign-content mXSS parser differentials
  const pass1 = parser.parseFromString(String(rawHtml || ''), 'text/html');
  stripDangerousNodes(pass1);
  const doc = parser.parseFromString('<!doctype html>\n' + pass1.documentElement.outerHTML, 'text/html');
  stripDangerousNodes(doc);

  let head = doc.head;
  if (!head) {
    head = doc.createElement('head');
    doc.documentElement.insertBefore(head, doc.documentElement.firstChild);
  }

  const cspMeta = doc.createElement('meta');
  cspMeta.setAttribute('http-equiv', 'Content-Security-Policy');
  cspMeta.setAttribute('content', SANDBOX_CSP);

  const bridgeScript = doc.createElement('script');
  bridgeScript.textContent = HOST_BRIDGE_SOURCE;

  head.insertBefore(bridgeScript, head.firstChild);
  head.insertBefore(cspMeta, head.firstChild);

  return '<!doctype html>\n' + doc.documentElement.outerHTML;
}

function buildEmptyPreviewSrcdoc(item, ParserCtor = globalThis.DOMParser) {
  const titleText = localized(item?.title) || 'MotionCut Pack';
  const subText = item?.kind === 'style'
    ? '该风格包仅定义 24 项 --mc-* 语义色板（无独立演示入口），下方即时渲染 24-Token 实时色板。'
    : '该资产包未声明可交互 HTML 预览入口。';

  const shellHtml = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; }
  html, body {
    margin: 0; width: 100%; height: 100%; display: grid; place-items: center;
    background: var(--mc-bg, #f6f6f7); color: var(--mc-ink, #14161a);
    font-family: var(--mc-font-display, -apple-system, sans-serif);
    padding: 20px;
  }
  .card {
    width: min(100%, 520px); padding: 22px; border-radius: var(--mc-radius-lg, 16px);
    background: var(--mc-surface, #ffffff); border: 1px solid var(--mc-border, rgba(0,0,0,0.12));
    box-shadow: var(--mc-shadow, 0 12px 32px rgba(0,0,0,0.1));
  }
  h1 { margin: 0 0 8px; font-size: 18px; }
  p { margin: 0 0 14px; font-size: 13px; color: var(--mc-ink-muted, #5d6470); line-height: 1.5; }
  .swatches { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
  .sw { height: 28px; border-radius: var(--mc-radius-sm, 6px); border: 1px solid var(--mc-border, rgba(0,0,0,0.1)); }
</style>
</head>
<body>
  <div class="card">
    <h1 id="t"></h1>
    <p id="s"></p>
    <div class="swatches">
      <div class="sw" style="background:var(--mc-bg)"></div>
      <div class="sw" style="background:var(--mc-surface)"></div>
      <div class="sw" style="background:var(--mc-accent)"></div>
      <div class="sw" style="background:var(--mc-positive)"></div>
    </div>
  </div>
<script>window.film = { duration: 1, frame() {} };</script>
</body>
</html>`;
  const parser = new ParserCtor();
  const doc = parser.parseFromString(shellHtml, 'text/html');
  doc.getElementById('t').textContent = titleText;
  doc.getElementById('s').textContent = subText;
  return buildSandboxedSrcdoc('<!doctype html>\n' + doc.documentElement.outerHTML, ParserCtor);
}

const state = {
  index: null,
  itemsById: new Map(),
  styles: [],
  filterKind: 'all',
  search: '',
  activeId: null,
  activeStyleId: '',
  activeScenes: [],
  activeSceneIdx: 0,
  aspect: '16:9',
  paramValues: {},
  colorInputsByKey: new Map(),
  customAccent: null,
  time: 1.2,
  duration: 4.0,
  playing: false,
  rafId: 0,
  lastTick: 0,
  selectSeq: 0,
  sandboxHostReady: false,
  pendingSrcdoc: null,
};

function localized(obj) {
  if (!obj) return '';
  return obj['zh-CN'] || obj.en || '';
}

function getElements() {
  return {
    search: document.getElementById('search-input'),
    kindTabs: document.getElementById('kind-tabs'),
    catalogMeta: document.getElementById('catalog-meta'),
    packList: document.getElementById('pack-list'),
    activeTitle: document.getElementById('active-title'),
    activeRef: document.getElementById('active-ref'),
    sceneField: document.getElementById('scene-field'),
    sceneSelect: document.getElementById('scene-select'),
    styleSelect: document.getElementById('style-select'),
    aspectGroup: document.getElementById('aspect-group'),
    stageError: document.getElementById('stage-error'),
    frameShell: document.getElementById('frame-shell'),
    sandboxFrame: document.getElementById('sandbox-frame'),
    btnPlay: document.getElementById('btn-play'),
    scrubber: document.getElementById('time-scrubber'),
    timeReadout: document.getElementById('time-readout'),
    paramsContainer: document.getElementById('params-container'),
    overrideAccent: document.getElementById('override-accent'),
    btnResetAccent: document.getElementById('btn-reset-accent'),
    securityBadges: document.getElementById('security-badges'),
    integrityFacts: document.getElementById('integrity-facts'),
    cliCommand: document.getElementById('cli-command'),
    btnCopyCli: document.getElementById('btn-copy-cli'),
    btnDownload: document.getElementById('btn-download'),
    btnItemJson: document.getElementById('btn-item-json'),
    btnTheme: document.getElementById('btn-theme'),
  };
}

let els = null;

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function showStageError(msg) {
  if (!els?.stageError) return;
  if (!msg) {
    els.stageError.hidden = true;
    els.stageError.textContent = '';
  } else {
    els.stageError.hidden = false;
    els.stageError.textContent = msg;
  }
}

async function fetchJson(rel) {
  const res = await fetch(resolveRepoPath(rel), { cache: 'no-store' });
  if (!res.ok) throw new Error(`HTTP ${res.status} loading ${rel}`);
  return res.json();
}

async function fetchText(rel) {
  const res = await fetch(resolveRepoPath(rel), { cache: 'no-store' });
  if (!res.ok) throw new Error(`HTTP ${res.status} loading ${rel}`);
  return res.text();
}

function hexFromColor(colorStr, fallback = '#1A63FF') {
  if (typeof colorStr === 'string' && /^#[0-9a-f]{6}$/i.test(colorStr.trim())) {
    return colorStr.trim();
  }
  if (typeof colorStr === 'string' && /^#[0-9a-f]{3}$/i.test(colorStr.trim())) {
    const [, r, g, b] = colorStr.trim();
    return `#${r}${r}${g}${g}${b}${b}`;
  }
  return fallback;
}

function currentStyleTokens() {
  const styleItem = state.styles.find((s) => s.qualifiedId === state.activeStyleId);
  const base = styleItem?.styleTokens?.tokens ? { ...styleItem.styleTokens.tokens } : {};
  if (state.customAccent) base['--mc-accent'] = state.customAccent;
  const margins = PREVIEW_SAFE_MARGINS[state.aspect] || PREVIEW_SAFE_MARGINS['16:9'];
  base['--mc-safe-top'] = margins.top;
  base['--mc-safe-right'] = margins.right;
  base['--mc-safe-bottom'] = margins.bottom;
  base['--mc-safe-left'] = margins.left;
  return base;
}

function syncColorPickersToStyle() {
  const tokens = currentStyleTokens();
  if (!state.customAccent) {
    els.overrideAccent.value = hexFromColor(tokens['--mc-accent'], '#1A63FF');
  }
  for (const [key, { input, fallbackToken }] of state.colorInputsByKey.entries()) {
    if (!state.paramValues[key]) {
      input.value = hexFromColor(tokens[fallbackToken || '--mc-accent'], '#1A63FF');
    }
  }
}

function pushFrameState() {
  const item = state.itemsById.get(state.activeId);
  const win = els.sandboxFrame.contentWindow;
  if (!item || !win) return;
  els.timeReadout.textContent = `${state.time.toFixed(2)}s / ${state.duration.toFixed(2)}s`;
  els.scrubber.value = String(state.time);
  win.postMessage({
    type: 'mc:state',
    t: state.time,
    aspect: state.aspect,
    tokens: currentStyleTokens(),
    params: state.paramValues,
    paramSpecs: item.params || [],
  }, '*');
}

function renderList() {
  clearNode(els.packList);
  const q = state.search.trim().toLowerCase();
  const rows = (state.index?.items || []).filter((row) => {
    if (state.filterKind !== 'all' && row.kind !== state.filterKind) return false;
    if (!q) return true;
    const hay = [row.qualifiedId, localized(row.title), localized(row.summary), ...(row.genres || [])].join(' ').toLowerCase();
    return hay.includes(q);
  });

  els.catalogMeta.textContent = `共 ${rows.length} / ${state.index?.itemCount ?? 0} 个开放资产包 · Digest ${String(state.index?.catalogDigest || '').slice(0, 12)}`;

  for (const row of rows) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    const isActive = row.qualifiedId === state.activeId;
    btn.type = 'button';
    btn.className = 'pack-item' + (isActive ? ' active' : '');
    if (isActive) btn.setAttribute('aria-current', 'true');
    btn.addEventListener('click', () => void selectPack(row.qualifiedId));

    const top = document.createElement('div');
    top.className = 'pack-item-top';
    const title = document.createElement('span');
    title.className = 'pack-item-title';
    title.textContent = localized(row.title);
    const tag = document.createElement('span');
    tag.className = 'kind-tag';
    tag.textContent = KIND_LABELS[row.kind] || row.kind;
    top.append(title, tag);

    const idEl = document.createElement('span');
    idEl.className = 'pack-item-id';
    idEl.textContent = row.pinnedRef;

    btn.append(top, idEl);
    li.append(btn);
    els.packList.append(li);
  }
}

function renderAspectControls(item) {
  clearNode(els.aspectGroup);
  const declared = Array.isArray(item.responsive?.aspects) && item.responsive.aspects.length
    ? item.responsive.aspects.filter((a) => SUPPORTED_ASPECTS.includes(a))
    : ['16:9'];
  const allowed = declared.length ? declared : ['16:9'];
  if (!allowed.includes(state.aspect)) {
    state.aspect = allowed[0];
  }
  els.frameShell.dataset.aspect = state.aspect;

  const isFixedSingle = item.responsive?.mode === 'fixed' && allowed.length === 1;
  for (const asp of allowed) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'chip' + (asp === state.aspect ? ' active' : '');
    btn.dataset.aspect = asp;
    btn.setAttribute('aria-pressed', asp === state.aspect ? 'true' : 'false');
    btn.textContent = isFixedSingle ? `${asp} (固定)` : asp;
    btn.disabled = isFixedSingle;
    els.aspectGroup.append(btn);
  }
}

function extractPlayableScenes(item) {
  const scenes = [];
  if (item.kind === 'template' && Array.isArray(item.tracks)) {
    for (const track of item.tracks) {
      for (const clip of track.clips || []) {
        if (typeof clip.src === 'string' && clip.src.toLowerCase().endsWith('.html')) {
          scenes.push({
            id: clip.id || clip.src,
            src: `${item.sourceDir}/${clip.src}`,
            duration: typeof clip.duration === 'number' && clip.duration > 0 ? clip.duration : (item.durationSec || 4.0),
          });
        }
      }
    }
  }
  if (!scenes.length && typeof item.entry === 'string' && item.entry.toLowerCase().endsWith('.html')) {
    scenes.push({
      id: 'entry',
      src: `${item.sourceDir}/${item.entry}`,
      duration: typeof item.durationSec === 'number' && item.durationSec > 0 ? item.durationSec : 4.0,
    });
  }
  return scenes;
}

function renderSceneControls(scenes) {
  clearNode(els.sceneSelect);
  if (scenes.length <= 1) {
    els.sceneField.hidden = true;
    return;
  }
  els.sceneField.hidden = false;
  scenes.forEach((sc, idx) => {
    const opt = document.createElement('option');
    opt.value = String(idx);
    opt.textContent = `${sc.id} (${sc.duration.toFixed(1)}s)`;
    els.sceneSelect.append(opt);
  });
  els.sceneSelect.value = String(state.activeSceneIdx);
}

function renderInspector(item) {
  els.activeTitle.textContent = localized(item.title);
  els.activeRef.textContent = item.pinnedRef;
  state.colorInputsByKey.clear();

  clearNode(els.paramsContainer);
  const params = item.params || [];
  if (!params.length) {
    const empty = document.createElement('p');
    empty.className = 'catalog-meta';
    empty.textContent = item.kind === 'style'
      ? '该风格包提供 24 项标准 --mc-* 语义变量，可在上方直接切换预览效果。'
      : '该资产包无额外可编辑参数。';
    els.paramsContainer.append(empty);
  } else {
    const tokens = currentStyleTokens();
    for (const p of params) {
      const label = document.createElement('label');
      label.className = 'field-row';
      const span = document.createElement('span');
      span.textContent = `${localized(p.label) || p.key} (${p.key})`;
      label.append(span);

      if (p.type === 'color') {
        const row = document.createElement('div');
        row.className = 'color-row';
        const input = document.createElement('input');
        input.type = 'color';
        input.value = hexFromColor(state.paramValues[p.key] || tokens[p.fallbackToken || '--mc-accent'], '#1A63FF');
        state.colorInputsByKey.set(p.key, { input, fallbackToken: p.fallbackToken || '--mc-accent' });
        input.addEventListener('input', () => {
          state.paramValues[p.key] = input.value;
          pushFrameState();
        });
        const reset = document.createElement('button');
        reset.type = 'button';
        reset.className = 'btn-mini';
        reset.textContent = `跟随 ${p.fallbackToken || '--mc-accent'}`;
        reset.addEventListener('click', () => {
          state.paramValues[p.key] = null;
          syncColorPickersToStyle();
          pushFrameState();
        });
        row.append(input, reset);
        label.append(row);
      } else if (p.type === 'boolean') {
        const row = document.createElement('div');
        row.className = 'checkbox-row';
        const input = document.createElement('input');
        input.type = 'checkbox';
        input.checked = Boolean(state.paramValues[p.key]);
        const stateText = document.createElement('span');
        stateText.textContent = input.checked ? '开启' : '关闭';
        input.addEventListener('change', () => {
          state.paramValues[p.key] = input.checked;
          stateText.textContent = input.checked ? '开启' : '关闭';
          pushFrameState();
        });
        row.append(input, stateText);
        label.append(row);
      } else if (p.type === 'enum') {
        const select = document.createElement('select');
        const options = Array.isArray(p.options) ? p.options : [];
        for (const optDef of options) {
          const opt = document.createElement('option');
          const val = typeof optDef === 'object' && optDef !== null ? optDef.value : optDef;
          const lbl = typeof optDef === 'object' && optDef !== null ? (localized(optDef.label) || String(val)) : String(val);
          opt.value = String(val);
          opt.textContent = lbl;
          select.append(opt);
        }
        if (state.paramValues[p.key] !== null && state.paramValues[p.key] !== undefined) {
          select.value = String(state.paramValues[p.key]);
        }
        select.addEventListener('change', () => {
          state.paramValues[p.key] = select.value;
          pushFrameState();
        });
        label.append(select);
      } else if (p.type === 'number') {
        const input = document.createElement('input');
        input.type = 'number';
        if (typeof p.min === 'number') input.min = String(p.min);
        if (typeof p.max === 'number') input.max = String(p.max);
        if (typeof p.step === 'number') input.step = String(p.step);
        input.value = state.paramValues[p.key] ?? '';
        input.addEventListener('input', () => {
          const n = Number(input.value);
          state.paramValues[p.key] = Number.isFinite(n) ? n : p.default;
          pushFrameState();
        });
        label.append(input);
      } else if (['image', 'video', 'audio'].includes(p.type)) {
        const pill = document.createElement('div');
        pill.className = 'media-slot-pill';
        pill.textContent = p.default ? `默认本地素材：${p.default}` : `${p.type} 媒体槽（在剪辑工作台绑定本地素材）`;
        label.append(pill);
      } else {
        const input = document.createElement('input');
        input.type = 'text';
        input.value = state.paramValues[p.key] ?? '';
        input.addEventListener('input', () => {
          state.paramValues[p.key] = input.value;
          pushFrameState();
        });
        label.append(input);
      }
      els.paramsContainer.append(label);
    }
  }

  // Security & transparency badges (honest governance labels — no unverified signature claims)
  clearNode(els.securityBadges);
  const perms = item.permissions || {};
  const badgeList = [
    perms.network === 'none' ? '0 外部联网' : '需联网',
    perms.sandbox === 'isolated-iframe' ? '隔离沙盒' : '沙盒未声明',
    perms.deterministicClock ? '确定性帧时钟' : '非确定性时钟',
    item.verifiedOfficial ? '官方维护命名空间' : '社区贡献包',
    item.license || 'CC0-1.0',
  ];
  for (const text of badgeList) {
    const b = document.createElement('span');
    b.className = 'badge';
    b.textContent = text;
    els.securityBadges.append(b);
  }

  // Integrity facts
  clearNode(els.integrityFacts);
  const rows = [
    ['Archive SHA', item.integrity?.archiveSha256 || '—'],
    ['体积', `${item.integrity?.archiveBytes ?? 0} bytes`],
    ['适配比例', (item.responsive?.aspects || []).join(' · ')],
    ['Remix 血缘', item.lineage?.derivedFrom || '原创首发'],
  ];
  for (const [k, v] of rows) {
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    els.integrityFacts.append(dt, dd);
  }

  els.cliCommand.textContent = `node tools/motioncut-cli.mjs add ${item.pinnedRef}`;
  try {
    els.btnDownload.href = resolveRepoPath(item.downloadUrl);
    els.btnDownload.removeAttribute('aria-disabled');
  } catch {
    els.btnDownload.href = '#';
    els.btnDownload.setAttribute('aria-disabled', 'true');
  }
  try {
    els.btnItemJson.href = resolveRepoPath(`registry/items/@${item.owner}/${item.slug}.json`);
    els.btnItemJson.removeAttribute('aria-disabled');
  } catch {
    els.btnItemJson.href = '#';
    els.btnItemJson.setAttribute('aria-disabled', 'true');
  }
}

function mountSandboxedSrcdoc(html) {
  state.pendingSrcdoc = html;
  if (state.sandboxHostReady && els.sandboxFrame.contentWindow) {
    state.pendingSrcdoc = null;
    els.sandboxFrame.contentWindow.postMessage({ type: 'mc:load', html }, '*');
  }
}

async function loadActiveScene(item, seq) {
  const scene = state.activeScenes[state.activeSceneIdx] || null;
  if (!scene) {
    state.duration = typeof item.durationSec === 'number' && item.durationSec > 0 ? item.durationSec : 1.0;
    state.time = 0;
    els.scrubber.max = String(state.duration);
    els.scrubber.value = '0';
    els.timeReadout.textContent = `0.00s / ${state.duration.toFixed(2)}s`;
    mountSandboxedSrcdoc(buildEmptyPreviewSrcdoc(item));
    return;
  }

  state.duration = scene.duration;
  state.time = Math.min(1.2, state.duration * 0.45);
  els.scrubber.max = String(state.duration);
  els.scrubber.value = String(state.time);
  els.timeReadout.textContent = `${state.time.toFixed(2)}s / ${state.duration.toFixed(2)}s`;

  const html = await fetchText(scene.src);
  if (seq !== state.selectSeq) return;
  mountSandboxedSrcdoc(buildSandboxedSrcdoc(html));
}

async function selectPack(qualifiedId) {
  stopPlayback();
  showStageError('');
  state.selectSeq += 1;
  const seq = state.selectSeq;
  const prevActiveId = state.activeId;
  state.activeId = qualifiedId;
  renderList();

  try {
    let item = state.itemsById.get(qualifiedId);
    if (!item) {
      const row = state.index.items.find((it) => it.qualifiedId === qualifiedId);
      if (!row) return;
      item = await fetchJson(row.itemUrl);
      if (seq !== state.selectSeq) return;
      state.itemsById.set(qualifiedId, item);
    }

    state.paramValues = {};
    for (const p of item.params || []) {
      state.paramValues[p.key] = p.default;
    }

    if (item.kind === 'style') {
      state.activeStyleId = item.qualifiedId;
      state.customAccent = null;
      els.styleSelect.value = item.qualifiedId;
    }

    state.activeScenes = extractPlayableScenes(item);
    state.activeSceneIdx = 0;

    renderAspectControls(item);
    renderSceneControls(state.activeScenes);
    renderInspector(item);
    syncColorPickersToStyle();

    await loadActiveScene(item, seq);
    if (seq !== state.selectSeq) return;

    const url = new URL(window.location.href);
    url.searchParams.set('pack', qualifiedId);
    window.history.replaceState(null, '', url);
  } catch (err) {
    if (seq !== state.selectSeq) return;
    state.activeId = prevActiveId;
    renderList();
    showStageError(`加载资产包 ${qualifiedId} 失败：${err.message}`);
  }
}

function stopPlayback() {
  state.playing = false;
  if (state.rafId) cancelAnimationFrame(state.rafId);
  state.rafId = 0;
  if (els?.btnPlay) els.btnPlay.textContent = '播放';
}

function tickPlayback(now) {
  if (!state.playing) return;
  const dt = Math.min(0.1, (now - state.lastTick) / 1000);
  state.lastTick = now;
  state.time = (state.time + dt) % state.duration;
  pushFrameState();
  state.rafId = requestAnimationFrame(tickPlayback);
}

async function boot() {
  els = getElements();

  // Attach sandbox message listener BEFORE any network await so mc:host-ready is never missed
  window.addEventListener('message', (ev) => {
    if (ev.source !== els.sandboxFrame.contentWindow) return;
    if (ev.data?.type === 'mc:host-ready') {
      state.sandboxHostReady = true;
      if (state.pendingSrcdoc) {
        const html = state.pendingSrcdoc;
        state.pendingSrcdoc = null;
        els.sandboxFrame.contentWindow.postMessage({ type: 'mc:load', html }, '*');
      }
      return;
    }
    if (ev.data?.type === 'mc:ready') {
      pushFrameState();
    }
  });
  els.sandboxFrame.addEventListener('load', () => {
    els.sandboxFrame.contentWindow?.postMessage({ type: 'mc:ping' }, '*');
  });
  els.sandboxFrame.contentWindow?.postMessage({ type: 'mc:ping' }, '*');

  state.index = await fetchJson('registry/index.json');

  // Preload all style packs so 24-Token switching is instant
  const styleRows = (state.index.items || []).filter((it) => it.kind === 'style');
  for (const row of styleRows) {
    const full = await fetchJson(row.itemUrl);
    state.itemsById.set(row.qualifiedId, full);
    state.styles.push(full);
    const opt = document.createElement('option');
    opt.value = full.qualifiedId;
    opt.textContent = localized(full.title);
    els.styleSelect.append(opt);
  }
  if (state.styles.length) {
    const preferred = state.styles.find((s) => s.slug === 'warm-editorial-paper')
      || state.styles.find((s) => s.slug === 'studio-clean-light')
      || state.styles[0];
    state.activeStyleId = preferred.qualifiedId;
    els.styleSelect.value = state.activeStyleId;
    syncColorPickersToStyle();
  }

  els.search.addEventListener('input', () => {
    state.search = els.search.value;
    renderList();
  });

  els.kindTabs.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-kind]');
    if (!btn) return;
    state.filterKind = btn.dataset.kind;
    for (const b of els.kindTabs.querySelectorAll('button')) {
      const active = b === btn;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    renderList();
  });

  els.sceneSelect.addEventListener('change', async () => {
    stopPlayback();
    showStageError('');
    const item = state.itemsById.get(state.activeId);
    if (!item) return;
    state.selectSeq += 1;
    const seq = state.selectSeq;
    state.activeSceneIdx = Number(els.sceneSelect.value) || 0;
    try {
      await loadActiveScene(item, seq);
    } catch (err) {
      if (seq === state.selectSeq) showStageError(`加载分镜失败：${err.message}`);
    }
  });

  els.styleSelect.addEventListener('change', () => {
    state.activeStyleId = els.styleSelect.value;
    state.customAccent = null;
    syncColorPickersToStyle();
    pushFrameState();
  });

  els.aspectGroup.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-aspect]');
    if (!btn || btn.disabled) return;
    state.aspect = btn.dataset.aspect;
    els.frameShell.dataset.aspect = state.aspect;
    for (const b of els.aspectGroup.querySelectorAll('button')) {
      const active = b === btn;
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
    pushFrameState();
  });

  els.scrubber.addEventListener('input', () => {
    stopPlayback();
    state.time = Number(els.scrubber.value) || 0;
    pushFrameState();
  });

  els.btnPlay.addEventListener('click', () => {
    if (state.playing) {
      stopPlayback();
    } else {
      state.playing = true;
      state.lastTick = performance.now();
      els.btnPlay.textContent = '暂停';
      state.rafId = requestAnimationFrame(tickPlayback);
    }
  });

  els.overrideAccent.addEventListener('input', () => {
    state.customAccent = els.overrideAccent.value;
    pushFrameState();
  });

  els.btnResetAccent.addEventListener('click', () => {
    state.customAccent = null;
    syncColorPickersToStyle();
    pushFrameState();
  });

  els.btnCopyCli.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(els.cliCommand.textContent || '');
      els.btnCopyCli.textContent = '已复制';
      setTimeout(() => { els.btnCopyCli.textContent = '复制命令'; }, 1200);
    } catch { /* clipboard optional */ }
  });

  els.btnTheme.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    els.btnTheme.textContent = next === 'dark' ? '浅色外观' : '深色外观';
  });

  const requested = new URL(window.location.href).searchParams.get('pack');
  const firstId = state.index.items.find((i) => i.qualifiedId === requested)?.qualifiedId
    || state.index.items.find((i) => i.slug === 'quote-callout-card')?.qualifiedId
    || state.index.items[0]?.qualifiedId;

  renderList();
  if (firstId) await selectPack(firstId);
}

if (typeof document !== 'undefined') {
  boot().catch((err) => {
    const meta = document.getElementById('catalog-meta');
    if (meta) meta.textContent = `加载失败：${err.message}`;
  });
}
