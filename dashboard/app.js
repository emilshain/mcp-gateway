// Live node-and-wire control dashboard for the MCP gateway. No build step, no dependencies.
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) =>
  String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const short = (s, n = 8) => String(s ?? '').slice(0, n);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const ANON = '__anon';
const STAGES = ['auth', 'scope', 'schema', 'policy', 'audit'];
const COLORS = { accent: '#38bdf8', allow: '#34d399', deny: '#fb7185', warn: '#fbbf24', key: '#facc15', info: '#9fb0c8' };
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

let adminToken = sessionStorage.getItem('mcpgw-admin') ?? '';
let state = null;
let selected = { kind: 'gateway' };
let lastSecret = null;
let paused = false;
const held = []; // audit events that arrived while the live view was paused
const feed = [];
const recent = []; // { ts, kind } for per-minute metrics
const toolCounts = new Map();
const ports = new Map(); // key -> port element
const wires = new Map(); // key -> svg path
const heat = new Map(); // key -> { v, color }
const pulses = [];

// ---------- API ----------
async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`/api/admin${path}`, {
    method,
    headers: { authorization: `Bearer ${adminToken}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) {
    showLogin('That admin token was not accepted. Check it and paste it again.');
    throw new Error('unauthorised');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ?? `Request failed with HTTP ${res.status}`);
  return data;
}

function toast(msg, kind = '') {
  const t = $('#toast');
  t.textContent = msg;
  t.style.borderColor = kind ? COLORS[kind] : '';
  t.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('show'), 2800);
}

async function act(fn, ok) {
  try {
    const r = await fn();
    if (ok) toast(typeof ok === 'function' ? ok(r) : ok, 'allow');
    await refresh();
    renderInspector(true);
    return r;
  } catch (err) {
    toast(err.message, 'deny');
  }
}

// ---------- Login ----------
function showLogin(error = '') {
  $('#login').classList.remove('hidden');
  $('#login-error').textContent = error;
  $('#login-token').focus();
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  adminToken = $('#login-token').value.trim();
  try {
    await api('/state');
    sessionStorage.setItem('mcpgw-admin', adminToken);
    $('#login').classList.add('hidden');
    boot();
  } catch {
    /* showLogin already called */
  }
});

$('#logout').addEventListener('click', () => {
  sessionStorage.removeItem('mcpgw-admin');
  location.reload();
});

// ---------- Helpers ----------
const globRe = new Map();
function globMatch(glob, value) {
  let re = globRe.get(glob);
  if (!re) {
    re = new RegExp(`^${glob.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\/]/g, '\\$&')).join('.*')}$`);
    globRe.set(glob, re);
  }
  return re.test(value);
}
const clientKnown = (id) => state?.clients.some((c) => c.id === id);
const clientKey = (id) => `c:${id && clientKnown(id) ? id : ANON}`;
const toolKey = (up, tool) => `t:${up}/${tool}`;
const tokensFor = (id) => state.tokens.filter((t) => t.client_id === id && new Date(t.expires_at) > new Date());
const policiesFor = (id) => state.policies.filter((p) => !p.client_id || p.client_id === id);
const wiresShown = () => getComputedStyle($('#wires')).display !== 'none';

// ---------- Rendering: nodes ----------
function render() {
  if (!state) return;
  const locked = state.settings.lockdown === true;
  $('#gateway').classList.toggle('locked', locked);
  $('#gw-sub').textContent = locked ? 'Locked down. Every request is refused.' : 'Default deny. Every call re-checked.';
  const active = state.policies.filter((p) => p.enabled).length;
  $('#gw-foot').textContent = `${plural(active, 'active policy', 'active policies')} · ${plural(state.tokens.length, 'live token')}`;
  const lb = $('#lockdown');
  lb.textContent = locked ? 'Lift lockdown' : 'Lock down gateway';
  lb.setAttribute('aria-pressed', String(locked));
  $('#m-tokens').textContent = state.tokens.length;

  $('#clients').innerHTML =
    state.clients
      .map((c) => {
        const live = tokensFor(c.id).length;
        const label = `${c.name}, ${c.enabled ? 'enabled' : 'disabled'}, ${plural(live, 'live token')}`;
        return `<div class="node client ${c.enabled ? '' : 'disabled'}" data-select="client" data-id="${esc(c.id)}" role="button" tabindex="0" aria-label="${esc(label)}">
          <div class="port out" data-port="c:${esc(c.id)}"></div>
          <div class="node-head"><span class="dot ${c.enabled ? '' : 'off'}"></span>
            <div><p class="node-title">${esc(c.name)}</p><p class="node-id">${esc(c.id)}</p></div></div>
          <p class="node-meta"><span><b>${live}</b> live ${live === 1 ? 'token' : 'tokens'}</span>
            <span><b>${c.allowed_scopes.length}</b> ${c.allowed_scopes.length === 1 ? 'scope' : 'scopes'}</span><span><b>${c.max_token_ttl} s</b> max TTL</span></p>
        </div>`;
      })
      .join('') +
    `<div class="node client anon" data-select="anon" role="button" tabindex="0" aria-label="Unauthenticated requests">
       <div class="port out" data-port="c:${ANON}"></div>
       <div class="node-head"><span class="dot err"></span>
         <div><p class="node-title">Unauthenticated</p><p class="node-id">Unknown or forged credentials</p></div></div>
     </div>`;

  $('#upstreams').innerHTML = state.upstreams
    .map((u) => {
      const status = !u.enabled ? 'off' : u.last_error ? 'err' : '';
      return `<div class="node upstream ${u.enabled ? '' : 'disabled'}" data-card="upstream" data-id="${esc(u.id)}">
        <div class="node-head" data-select="upstream" data-id="${esc(u.id)}" role="button" tabindex="0" aria-label="${esc(`${u.name}, ${u.enabled ? 'enabled' : 'disabled'}`)}">
          <span class="dot ${status}"></span>
          <div><p class="node-title">${esc(u.name)}</p><p class="node-id">${esc(u.id)} · ${plural(u.tools.length, 'tool')}</p></div></div>
        <div class="tools">${u.tools
          .map(
            (t) => `<div class="tool" data-select="tool" data-up="${esc(u.id)}" data-tool="${esc(t.name)}" role="button" tabindex="0" aria-label="${esc(`Tool ${t.name} on ${u.name}`)}">
              <div class="port in" data-port="${esc(toolKey(u.id, t.name))}"></div>
              <span>${esc(t.name)}</span><span class="count" data-count="${esc(toolKey(u.id, t.name))}" aria-label="calls in the last 15 minutes">${toolCounts.get(toolKey(u.id, t.name)) ?? 0}</span>
            </div>`,
          )
          .join('')}</div>
      </div>`;
    })
    .join('');

  ports.clear();
  $$('[data-port]').forEach((el) => ports.set(el.dataset.port, el));
  markSelection();
  layoutWires();
  renderInspector(false);
}

function nodeFor(s) {
  if (s.kind === 'gateway') return $('#gateway');
  if (s.kind === 'anon') return $('.client.anon');
  if (s.kind === 'tool') return $(`.tool[data-up="${CSS.escape(s.up)}"][data-tool="${CSS.escape(s.tool)}"]`);
  if (s.kind === 'upstream') return $(`.upstream[data-id="${CSS.escape(s.id)}"]`);
  return $(`.client[data-id="${CSS.escape(s.id)}"]`);
}

function markSelection() {
  $$('.selected').forEach((el) => el.classList.remove('selected'));
  $$('[aria-current]').forEach((el) => el.removeAttribute('aria-current'));
  const el = nodeFor(selected);
  el?.classList.add('selected');
  (el?.matches('[data-select]') ? el : el?.querySelector('[data-select]'))?.setAttribute('aria-current', 'true');
}

function select(el) {
  const kind = el.dataset.select;
  selected = kind === 'tool' ? { kind, up: el.dataset.up, tool: el.dataset.tool } : { kind, id: el.dataset.id };
  lastSecret = null;
  markSelection();
  renderInspector(true);
}

$('#stage').addEventListener('click', (e) => {
  const el = e.target.closest('[data-select]');
  if (!el) return;
  e.stopPropagation();
  select(el);
});
$('#stage').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const el = e.target.closest('[data-select]');
  if (!el || el !== e.target) return;
  e.preventDefault();
  select(el);
  // On a stacked layout the details sit below the map; take the reader there.
  if (!wiresShown() || innerWidth < 1100) $('#inspector').querySelector('h2')?.focus();
});

// ---------- Rendering: wires ----------
function center(el, stageRect, stage) {
  const r = el.getBoundingClientRect();
  return { x: r.left + r.width / 2 - stageRect.left + stage.scrollLeft, y: r.top + r.height / 2 - stageRect.top + stage.scrollTop };
}

function curve(a, b) {
  const dx = Math.max(40, (b.x - a.x) / 2);
  return `M ${a.x} ${a.y} C ${a.x + dx} ${a.y}, ${b.x - dx} ${b.y}, ${b.x} ${b.y}`;
}

/** Creates/removes wire paths and sets their state. Geometry follows the nodes every frame. */
function layoutWires() {
  const layer = $('#wire-layer');
  const want = new Set();
  const locked = state?.settings.lockdown === true;
  for (const key of ports.keys()) {
    let cls = 'wire';
    if (key.startsWith('c:')) {
      const c = state.clients.find((x) => `c:${x.id}` === key);
      if (key === `c:${ANON}` || (c && !c.enabled) || locked) cls += ' blocked';
      else if (c && tokensFor(c.id).length === 0) cls += ' dim';
    } else {
      const up = state.upstreams.find((u) => key.startsWith(`t:${u.id}/`));
      if (!up?.enabled || locked) cls += ' blocked';
    }
    want.add(key);
    let path = wires.get(key);
    if (!path) {
      path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      layer.appendChild(path);
      wires.set(key, path);
    }
    path.setAttribute('class', cls);
  }
  for (const [key, path] of wires) {
    if (!want.has(key)) {
      path.remove();
      wires.delete(key);
    }
  }
  updateGeometry();
}

let lastGeometry = '';
function updateGeometry() {
  if (!state || !wiresShown()) return;
  const stage = $('#stage');
  const svg = $('#wires');
  const sr = stage.getBoundingClientRect();
  const gin = center($('#gw-in'), sr, stage);
  const gout = center($('#gw-out'), sr, stage);
  let sig = `${gin.x},${gin.y},${gout.x},${gout.y},${stage.scrollWidth},${stage.scrollHeight}`;
  const ds = [];
  for (const [key, port] of ports) {
    const p = center(port, sr, stage);
    sig += `|${p.x},${p.y}`;
    ds.push([key, key.startsWith('c:') ? curve(p, gin) : curve(gout, p)]);
  }
  if (sig === lastGeometry) return;
  lastGeometry = sig;
  svg.style.height = `${stage.scrollHeight}px`;
  svg.style.width = `${stage.scrollWidth}px`;
  for (const [key, d] of ds) wires.get(key)?.setAttribute('d', d);
}

new ResizeObserver(() => layoutWires()).observe($('#stage'));
$('#stage').addEventListener('scroll', () => updateGeometry(), { passive: true });

// ---------- Animation ----------
function pulse(key, { reverse = false, color = COLORS.accent, dur = 520, r = 4 } = {}) {
  return new Promise((resolve) => {
    if (!wires.has(key) || !wiresShown()) return resolve();
    const h = heat.get(key) ?? { v: 0, color };
    h.v = Math.min(h.v + 0.6, 1.4);
    h.color = color;
    heat.set(key, h);
    // Reduced motion: the wire still changes colour, nothing travels.
    if (reducedMotion.matches) return resolve();
    const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    dot.setAttribute('r', r);
    dot.setAttribute('fill', color);
    dot.setAttribute('class', 'pulse');
    $('#pulse-layer').appendChild(dot);
    pulses.push({ key, reverse, start: performance.now(), dur, dot, resolve });
  });
}

function hexA(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

function frame(now) {
  // Measuring every port is layout work; do it only while something is moving.
  if (pulses.length || heat.size) updateGeometry();
  for (let i = pulses.length - 1; i >= 0; i--) {
    const p = pulses[i];
    const path = wires.get(p.key);
    const t = Math.min((now - p.start) / p.dur, 1);
    if (path) {
      const len = path.getTotalLength();
      const eased = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
      const pt = path.getPointAtLength(len * (p.reverse ? 1 - eased : eased));
      p.dot.setAttribute('cx', pt.x);
      p.dot.setAttribute('cy', pt.y);
    }
    if (t >= 1 || !path) {
      p.dot.remove();
      pulses.splice(i, 1);
      p.resolve();
    }
  }
  for (const [key, h] of heat) {
    const path = wires.get(key);
    h.v *= 0.965;
    if (!path) continue;
    if (h.v < 0.03) {
      path.style.stroke = '';
      path.style.strokeWidth = '';
      heat.delete(key);
    } else {
      path.style.stroke = hexA(h.color, Math.min(0.25 + h.v * 0.6, 0.95));
      path.style.strokeWidth = `${1.5 + Math.min(h.v, 1) * 1.8}`;
    }
  }
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);

function flash(el, kind) {
  if (!el) return;
  el.classList.remove('flash-allow', 'flash-deny');
  el.classList.add(`flash-${kind}`);
  clearTimeout(el._flash);
  el._flash = setTimeout(() => el.classList.remove(`flash-${kind}`), 600);
}

function lightStages(upTo, ok) {
  const items = $$('.pipeline li');
  const stop = STAGES.indexOf(upTo);
  items.forEach((li, i) => {
    if (i > stop) return;
    setTimeout(() => {
      const cls = i === stop && !ok ? 'hit-deny' : 'hit-allow';
      li.classList.add(cls);
      setTimeout(() => li.classList.remove(cls), i === stop && !ok ? 900 : 450);
    }, reducedMotion.matches ? 0 : i * 70);
  });
}

function stageForDenial(e) {
  const r = e.reason ?? '';
  if (e.event_type !== 'tool.denied') return 'auth';
  if (/lockdown/.test(r)) return 'auth';
  if (/lacks scope/.test(r)) return 'scope';
  if (/inputSchema|arguments must|catalog|malformed|unknown upstream|is disabled/.test(r)) return 'schema';
  return 'policy';
}

async function animate(e) {
  const ck = clientKey(e.client_id);
  const clientEl = ports.get(ck)?.parentElement;
  const tk = e.upstream_id && e.tool ? toolKey(e.upstream_id, e.tool) : null;
  const toolEl = tk ? ports.get(tk)?.parentElement : null;
  switch (e.event_type) {
    case 'tool.call':
      flash(clientEl, 'allow');
      await pulse(ck);
      lightStages('audit', true);
      flash($('#gateway'), 'allow');
      if (tk) {
        await pulse(tk, { dur: 420 });
        flash(toolEl?.closest('.upstream'), 'allow');
      }
      break;
    case 'tool.result': {
      const color = e.decision === 'allow' ? COLORS.allow : COLORS.warn;
      if (tk) await pulse(tk, { reverse: true, color, dur: 420 });
      await pulse(ck, { reverse: true, color });
      break;
    }
    case 'tool.denied':
    case 'auth.denied':
    case 'token.denied':
      flash(clientEl, 'deny');
      await pulse(ck, { color: COLORS.deny, dur: 480 });
      lightStages(stageForDenial(e), false);
      flash($('#gateway'), 'deny');
      break;
    case 'token.issued':
      await pulse(ck, { reverse: true, color: COLORS.key, r: 5, dur: 600 });
      break;
    default:
      if (e.event_type.startsWith('admin.')) {
        flash($('#gateway'), 'allow');
        toast(adminMessage(e), 'info');
      }
  }
}

const ADMIN_WORDS = {
  'admin.client.created': 'Client created',
  'admin.client.updated': 'Client updated',
  'admin.client.secret_rotated': 'Client secret rotated',
  'admin.tokens.revoked': 'Tokens revoked',
  'admin.token.revoked': 'Token revoked',
  'admin.policy.created': 'Policy created',
  'admin.policy.updated': 'Policy updated',
  'admin.policy.deleted': 'Policy deleted',
  'admin.upstream.saved': 'Upstream saved',
  'admin.upstream.updated': 'Upstream updated',
  'admin.lockdown.engaged': 'Gateway locked down',
  'admin.lockdown.released': 'Lockdown lifted',
};
const adminMessage = (e) => `${ADMIN_WORDS[e.event_type] ?? e.event_type}${e.client_id || e.upstream_id ? `: ${e.client_id ?? e.upstream_id}` : ''}`;

// ---------- Feed + metrics ----------
const DECISION_FILTER = { allow: '#f-allow', error: '#f-allow', deny: '#f-deny', info: '#f-info' };
let freshId = null;
function renderFeed() {
  const show = (d) => $(DECISION_FILTER[d] ?? '#f-info').checked;
  const rows = feed.filter((e) => show(e.decision)).slice(0, 200);
  $('#feed').innerHTML = rows.length
    ? rows
        .map((e) => {
          const where = e.upstream_id && e.tool ? `${e.upstream_id}/${e.tool}` : (e.tool ?? '');
          return `<div class="entry${e.id === freshId ? ' fresh' : ''}">
        <span class="t">${esc(new Date(e.ts).toLocaleTimeString([], { hourCycle: 'h23' }))}</span>
        <span class="d-${esc(e.decision)}">${esc(e.decision)}</span>
        <span>${esc(e.event_type)}</span>
        <span data-tool="${esc(where)}">${esc(e.client_id ?? '—')}</span>
        <span>${esc(where)}</span>
        <span class="r" title="${esc(e.reason)}">${esc(e.reason)}${e.latency_ms != null ? ` · ${e.latency_ms} ms` : ''}</span>
      </div>`;
        })
        .join('')
    : '<p class="empty">No entries match these filters yet.</p>';
}
['#f-allow', '#f-deny', '#f-info'].forEach((s) => $(s).addEventListener('change', renderFeed));

function updateMetrics() {
  const cutoff = Date.now() - 60000;
  while (recent.length && recent[0].ts < cutoff) recent.shift();
  $('#m-allow').textContent = recent.filter((r) => r.kind === 'allow').length;
  $('#m-deny').textContent = recent.filter((r) => r.kind === 'deny').length;
  $('#m-error').textContent = recent.filter((r) => r.kind === 'error').length;
  $$('[data-exp]').forEach((el) => {
    const s = Math.max(0, Math.round((new Date(el.dataset.exp) - Date.now()) / 1000));
    el.textContent = s > 0 ? `expires in ${s} s` : 'expired';
  });
}
setInterval(updateMetrics, 1000);

function onAudit(e) {
  // Metrics and counters keep counting while paused; only the moving parts hold.
  if (e.event_type === 'tool.call' && e.decision === 'allow') recent.push({ ts: Date.now(), kind: 'allow' });
  if (e.decision === 'deny') recent.push({ ts: Date.now(), kind: 'deny' });
  if (e.decision === 'error') recent.push({ ts: Date.now(), kind: 'error' });
  if (e.event_type === 'tool.call' && e.upstream_id) {
    const k = toolKey(e.upstream_id, e.tool);
    toolCounts.set(k, (toolCounts.get(k) ?? 0) + 1);
    const el = $(`[data-count="${CSS.escape(k)}"]`);
    if (el) el.textContent = toolCounts.get(k);
  }
  updateMetrics();
  if (paused) {
    held.push(e);
    $('#feed-paused').textContent = `Paused · ${plural(held.length, 'new entry', 'new entries')} waiting`;
    return;
  }
  feed.unshift(e);
  if (feed.length > 400) feed.length = 400;
  freshId = e.id;
  renderFeed();
  animate(e);
  if (selected.kind === 'tool' && e.tool === selected.tool && e.upstream_id === selected.up) renderInspector(false);
}

$('#pause').addEventListener('click', () => {
  paused = !paused;
  const b = $('#pause');
  b.setAttribute('aria-pressed', String(paused));
  b.textContent = paused ? 'Resume live view' : 'Pause live view';
  const note = $('#feed-paused');
  note.hidden = !paused;
  note.textContent = 'Paused · 0 new entries waiting';
  if (!paused && held.length) {
    feed.unshift(...held.reverse());
    held.length = 0;
    if (feed.length > 400) feed.length = 400;
    freshId = null;
    renderFeed();
  }
});

// ---------- Inspector ----------
const switchHtml = (on, attrs, label) =>
  `<label class="switch"><input type="checkbox" role="switch" ${on ? 'checked' : ''} ${attrs} aria-label="${esc(label)}"><span></span></label>`;

function policyRows(list) {
  if (!list.length) return '<p class="empty">No policies match, so default deny applies.</p>';
  return list
    .map(
      (p) => `<div class="row">
        <div class="grow">
          <p class="row-title"><span class="tag tag--${esc(p.effect)}">${esc(p.effect)}</span>${esc(p.name)}</p>
          <small><code>${esc(p.tool_pattern)}</code> · ${p.client_id ? esc(p.client_id) : 'all clients'}${p.rate_limit_per_min ? ` · ${p.rate_limit_per_min} per minute` : ''} · priority ${p.priority}</small>
          ${p.param_schema ? `<details class="schema-toggle"><summary>Parameter schema</summary><pre class="schema">${esc(JSON.stringify(p.param_schema, null, 2))}</pre></details>` : ''}
        </div>
        ${switchHtml(p.enabled, `data-policy-toggle="${esc(p.id)}"`, `${p.enabled ? 'Disable' : 'Enable'} policy ${p.name}`)}
        <button class="btn btn--quiet btn--sm" data-policy-delete="${esc(p.id)}" aria-label="Delete policy ${esc(p.name)}">Delete</button>
      </div>`,
    )
    .join('');
}

const heading = (title, sub) => `<h2 tabindex="-1">${esc(title)}</h2><p class="sub">${esc(sub)}</p>`;

function renderInspector(force = true) {
  if (!state) return;
  const el = $('#inspector');
  // Don't clobber forms or expanded sections while the operator is using them.
  if (!force && (el.contains(document.activeElement) || el.querySelector('details[open]'))) return;
  const s = selected;
  let html = '';

  if (s.kind === 'client') {
    const c = state.clients.find((x) => x.id === s.id);
    if (!c) return ((selected = { kind: 'gateway' }), renderInspector());
    const toks = tokensFor(c.id);
    html = `${heading(c.name, `client · ${c.id}`)}
      <div class="row"><span>${c.enabled ? 'Enabled' : 'Disabled'}</span>${switchHtml(c.enabled, `data-client-toggle="${esc(c.id)}"`, `${c.enabled ? 'Disable' : 'Enable'} client ${c.name}`)}</div>
      <div class="section"><h3>Scope ceiling</h3>${c.allowed_scopes.map((x) => `<span class="tag">${esc(x)}</span>`).join('') || '<p class="empty">No scopes, so this client cannot call any tool.</p>'}</div>
      <div class="section"><h3>Live tokens (${toks.length})</h3>${
        toks
          .map(
            (t) => `<div class="row"><div class="grow"><code>${esc(short(t.jti))}…</code> <small><span data-exp="${esc(t.expires_at)}"></span> · ${t.scopes.map(esc).join(' ')}</small></div>
            <button class="btn btn--danger btn--sm" data-revoke="${esc(t.jti)}">Revoke token</button></div>`,
          )
          .join('') || '<p class="empty">No live tokens.</p>'
      }</div>
      ${lastSecret ? `<div class="section"><h3>New secret, shown once</h3><div class="secret">${esc(lastSecret)}</div></div>` : ''}
      <div class="btn-row">
        <button class="btn btn--danger" data-revoke-all="${esc(c.id)}">Revoke all tokens</button>
        <button class="btn btn--secondary" data-rotate="${esc(c.id)}">Rotate secret</button>
      </div>
      <div class="section"><h3>Policies that apply</h3>${policyRows(policiesFor(c.id))}</div>`;
  } else if (s.kind === 'upstream') {
    const u = state.upstreams.find((x) => x.id === s.id);
    if (!u) return ((selected = { kind: 'gateway' }), renderInspector());
    html = `${heading(u.name, `upstream · ${u.id}`)}
      <div class="row"><span>${u.enabled ? 'Enabled' : 'Disabled'}</span>${switchHtml(u.enabled, `data-upstream-toggle="${esc(u.id)}"`, `${u.enabled ? 'Disable' : 'Enable'} upstream ${u.name}`)}</div>
      <div class="row"><span>Address</span><code>${esc(u.url)}</code></div>
      <div class="row"><span>Last tool list</span><small>${u.last_seen_at ? esc(new Date(u.last_seen_at).toLocaleString()) : 'Never fetched'}</small></div>
      ${u.last_error ? `<div class="row"><span>Last error</span><small style="color:var(--deny)">${esc(u.last_error)}</small></div>` : ''}
      <div class="btn-row"><button class="btn btn--secondary" data-refresh="${esc(u.id)}">Refresh tool list</button></div>
      <div class="section"><h3>Tools (${u.tools.length})</h3>${u.tools.map((t) => `<div class="row"><div class="grow"><code>${esc(t.name)}</code><small>${esc(t.description)}</small></div></div>`).join('') || '<p class="empty">No tools listed yet.</p>'}</div>`;
  } else if (s.kind === 'tool') {
    const u = state.upstreams.find((x) => x.id === s.up);
    const t = u?.tools.find((x) => x.name === s.tool);
    if (!t) return ((selected = { kind: 'gateway' }), renderInspector());
    const ref = `${u.id}/${t.name}`;
    const scoped = state.clients.filter((c) => c.allowed_scopes.some((g) => globMatch(g, `tool:${ref}`)));
    const calls = feed.filter((e) => e.upstream_id === u.id && e.tool === t.name).slice(0, 12);
    html = `${heading(t.name, `tool · ${u.id}__${t.name}`)}
      ${t.description ? `<p class="lead">${esc(t.description)}</p>` : ''}
      <div class="section"><h3>Input schema the gateway enforces</h3><pre class="schema">${esc(JSON.stringify(t.inputSchema, null, 2))}</pre></div>
      <div class="section"><h3>Clients whose ceiling covers it</h3>${scoped.map((c) => `<span class="tag">${esc(c.id)}</span>`).join('') || '<p class="empty">No client may call it.</p>'}</div>
      <div class="section"><h3>Matching policies</h3>${policyRows(state.policies.filter((p) => globMatch(p.tool_pattern, ref)))}</div>
      <div class="section"><h3>Recent calls</h3>${
        calls
          .map((e) => `<div class="row"><div class="grow"><p class="row-title"><span class="tag tag--${e.decision === 'deny' ? 'deny' : 'allow'}">${esc(e.decision)}</span>${esc(e.client_id ?? 'unknown')}</p><small>${esc(e.reason)}</small></div></div>`)
          .join('') || '<p class="empty">No calls seen since this page opened.</p>'
      }</div>`;
  } else if (s.kind === 'anon') {
    html = `${heading('Unauthenticated requests', 'no valid identity')}
      <p class="lead">Requests with a missing, forged, expired or revoked token, and token requests from unknown clients, stop here and never reach policy checks.</p>
      <div class="section"><h3>Recent attempts</h3>${
        feed
          .filter((e) => /^(auth|token)\.denied$/.test(e.event_type))
          .slice(0, 15)
          .map((e) => `<div class="row"><div class="grow"><code>${esc(e.event_type)}</code> ${esc(e.client_id ?? '')}<small>${esc(e.reason)}</small></div></div>`)
          .join('') || '<p class="empty">No attempts since this page opened.</p>'
      }</div>`;
  } else {
    const clientOpts = state.clients.map((c) => `<option value="${esc(c.id)}">${esc(c.id)}</option>`).join('');
    html = `${heading('Gateway policies', `${plural(state.policies.length, 'policy', 'policies')} · deny wins over allow`)}
      ${policyRows(state.policies)}
      <div class="section">
      <details class="form-block"><summary>New policy</summary>
        <form class="form" id="policy-form">
          <label class="field">Name<input name="name" required></label>
          <label class="field">Tool pattern <span class="hint">upstream/tool, * matches anything, e.g. docs/read_*</span><input name="tool_pattern" required spellcheck="false"></label>
          <label class="field">Effect<select name="effect"><option value="allow">Allow</option><option value="deny">Deny</option></select></label>
          <label class="field">Client<select name="client_id"><option value="">All clients</option>${clientOpts}</select></label>
          <label class="field">Calls per minute <span class="hint">leave empty for no limit</span><input name="rate_limit_per_min" type="number" min="1" inputmode="numeric"></label>
          <label class="field">Priority<input name="priority" type="number" value="100" inputmode="numeric"></label>
          <label class="field">Parameter schema <span class="hint">JSON Schema the arguments must match, optional</span><textarea name="param_schema" spellcheck="false"></textarea></label>
          <button class="btn btn--primary">Create policy</button>
        </form></details>
      <details class="form-block"><summary>Register a client</summary>
        <form class="form" id="client-form">
          <label class="field">Client id <span class="hint">lowercase letters, digits, - and _</span><input name="id" required pattern="[a-z0-9][a-z0-9_\\-]{1,62}" spellcheck="false"></label>
          <label class="field">Display name<input name="name"></label>
          <label class="field">Scope ceiling <span class="hint">space separated, e.g. tool:docs/*</span><input name="allowed_scopes" spellcheck="false"></label>
          <label class="field">Longest token life in seconds<input name="max_token_ttl" type="number" value="300" min="10" max="3600" inputmode="numeric"></label>
          <button class="btn btn--primary">Create client</button>
          ${lastSecret ? `<div class="secret">${esc(lastSecret)}</div>` : ''}
        </form></details>
      <details class="form-block"><summary>Register an upstream</summary>
        <form class="form" id="upstream-form">
          <label class="field">Upstream id <span class="hint">lowercase letters, digits and -</span><input name="id" required pattern="[a-z0-9][a-z0-9\\-]{0,31}" spellcheck="false"></label>
          <label class="field">Name<input name="name"></label>
          <label class="field">MCP address<input name="url" required type="url" spellcheck="false"></label>
          <label class="field">Auth header variable <span class="hint">environment variable holding its Authorization header, optional</span><input name="auth_env" spellcheck="false"></label>
          <button class="btn btn--primary">Register upstream</button>
        </form></details>
      </div>`;
  }
  el.innerHTML = html;
  updateMetrics();
}

$('#inspector').addEventListener('change', (e) => {
  const t = e.target;
  if (t.dataset.policyToggle)
    act(() => api(`/policies/${t.dataset.policyToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Policy enabled' : 'Policy disabled');
  if (t.dataset.clientToggle)
    act(() => api(`/clients/${t.dataset.clientToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Client enabled' : 'Client disabled and its tokens revoked');
  if (t.dataset.upstreamToggle)
    act(() => api(`/upstreams/${t.dataset.upstreamToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Upstream enabled' : 'Upstream disabled');
});

$('#inspector').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.revoke) act(() => api(`/tokens/${b.dataset.revoke}/revoke`, { method: 'POST' }), 'Token revoked');
  if (b.dataset.revokeAll) act(() => api(`/clients/${b.dataset.revokeAll}/revoke-tokens`, { method: 'POST' }), (r) => `Revoked ${plural(r.revoked, 'token')}`);
  if (b.dataset.rotate && confirm('Rotate this secret? The agent needs the new secret, and its live tokens are revoked now.')) {
    api(`/clients/${b.dataset.rotate}/rotate-secret`, { method: 'POST' })
      .then(async (r) => {
        await refresh();
        lastSecret = r.client_secret;
        renderInspector();
      })
      .catch((err) => toast(err.message, 'deny'));
  }
  if (b.dataset.refresh) act(() => api(`/upstreams/${b.dataset.refresh}/refresh`, { method: 'POST' }), (r) => `Found ${plural(r.tools, 'tool')}`);
  if (b.dataset.policyDelete && confirm('Delete this policy? Calls it allowed fall back to default deny.'))
    act(() => api(`/policies/${b.dataset.policyDelete}`, { method: 'DELETE' }), 'Policy deleted');
});

$('#inspector').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = Object.fromEntries(new FormData(e.target));
  if (e.target.id === 'policy-form') {
    let schema = null;
    if (f.param_schema.trim()) {
      try {
        schema = JSON.parse(f.param_schema);
      } catch {
        return toast('The parameter schema is not valid JSON. Check its brackets and quotes.', 'deny');
      }
    }
    act(
      () =>
        api('/policies', {
          method: 'POST',
          body: {
            name: f.name,
            tool_pattern: f.tool_pattern,
            effect: f.effect,
            client_id: f.client_id || null,
            rate_limit_per_min: f.rate_limit_per_min ? Number(f.rate_limit_per_min) : null,
            priority: Number(f.priority || 100),
            param_schema: schema,
          },
        }),
      'Policy created',
    );
  } else if (e.target.id === 'client-form') {
    api('/clients', {
      method: 'POST',
      body: { id: f.id, name: f.name || f.id, allowed_scopes: f.allowed_scopes.split(/\s+/).filter(Boolean), max_token_ttl: Number(f.max_token_ttl) },
    })
      .then(async (r) => {
        await refresh();
        lastSecret = `${r.id}: ${r.client_secret}`;
        renderInspector();
        $('#client-form')?.closest('details')?.setAttribute('open', '');
      })
      .catch((err) => toast(err.message, 'deny'));
  } else if (e.target.id === 'upstream-form') {
    act(
      () => api('/upstreams', { method: 'POST', body: { id: f.id, name: f.name || f.id, url: f.url, auth_env: f.auth_env || null } }),
      (r) => (r.discovery_error ? `Registered, but its tool list failed: ${r.discovery_error}` : `Registered with ${plural(r.tools, 'tool')}`),
    );
  }
});

// ---------- Top bar actions ----------
$('#lockdown').addEventListener('click', () => {
  const engage = state.settings.lockdown !== true;
  if (engage && !confirm('Lock down the gateway? Every live token is revoked and every request is refused until you lift it.')) return;
  act(() => api('/lockdown', { method: 'POST', body: { enabled: engage } }), engage ? 'Gateway locked down' : 'Lockdown lifted');
});

$('#verify').addEventListener('click', async () => {
  try {
    const r = await api('/audit/verify');
    toast(r.ok ? `Audit log intact: ${plural(r.checked, 'entry', 'entries')} verified` : `Audit log altered at entry ${r.firstBadId}`, r.ok ? 'allow' : 'deny');
  } catch (err) {
    toast(err.message, 'deny');
  }
});

// ---------- Live stream ----------
let refreshTimer;
async function refresh() {
  state = await api('/state');
  render();
}
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => refresh().catch(() => {}), 200);
}

function setConn(on, text) {
  const conn = $('#conn');
  conn.className = `status ${on ? 'status--on' : 'status--off'}`;
  conn.textContent = text;
}

async function stream() {
  for (let backoff = 1000; ; backoff = Math.min(backoff * 2, 15000)) {
    try {
      const res = await fetch('/api/admin/events', { headers: { authorization: `Bearer ${adminToken}` } });
      if (res.status === 401) return showLogin('That admin token was not accepted. Check it and paste it again.');
      if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
      setConn(true, 'Live');
      backoff = 1000;
      scheduleRefresh();
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += value;
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const chunk = buf.slice(0, i);
          buf = buf.slice(i + 2);
          let event = 'message';
          let data = '';
          for (const line of chunk.split('\n')) {
            if (line.startsWith('event:')) event = line.slice(6).trim();
            else if (line.startsWith('data:')) data += line.slice(5).trim();
          }
          if (!data) continue;
          const payload = JSON.parse(data);
          if (event === 'audit') onAudit(payload);
          else if (event === 'config') scheduleRefresh();
        }
      }
    } catch {
      /* fall through to reconnect */
    }
    setConn(false, 'Reconnecting');
    await new Promise((r) => setTimeout(r, backoff));
  }
}

async function boot() {
  try {
    await refresh();
    for (const s of state.stats) {
      if (s.event_type !== 'tool.call') continue;
      const k = toolKey(s.upstream_id, s.tool);
      toolCounts.set(k, (toolCounts.get(k) ?? 0) + s.n);
    }
    const { entries } = await api('/audit?limit=120');
    feed.push(...entries);
    render();
    renderFeed();
    stream();
  } catch {
    /* login shown */
  }
}

if (adminToken) boot();
else showLogin();
