// Live node-and-wire control dashboard for the MCP gateway. No build step, no dependencies.
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) =>
  String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const short = (s, n = 8) => String(s ?? '').slice(0, n);
const ANON = '__anon';
const STAGES = ['auth', 'scope', 'schema', 'policy', 'audit'];
const COLORS = { accent: '#38bdf8', allow: '#34d399', deny: '#f43f5e', warn: '#fbbf24', key: '#facc15', info: '#a78bfa' };

let adminToken = sessionStorage.getItem('mcpgw-admin') ?? '';
let state = null;
let selected = { kind: 'gateway' };
let lastSecret = null;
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
    showLogin('Admin token rejected.');
    throw new Error('unauthorised');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ?? `HTTP ${res.status}`);
  return data;
}

function toast(msg, kind = '') {
  const t = $('#toast');
  t.textContent = msg;
  t.style.borderColor = kind ? COLORS[kind] : '';
  t.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('show'), 2600);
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

// ---------- Rendering: nodes ----------
function render() {
  if (!state) return;
  const locked = state.settings.lockdown === true;
  $('#gateway').classList.toggle('locked', locked);
  $('#gw-sub').textContent = locked ? 'LOCKDOWN — all traffic refused' : 'default deny · every call re-verified';
  $('#gw-foot').textContent = `${state.policies.filter((p) => p.enabled).length} active policies · ${state.tokens.length} live tokens`;
  const lb = $('#lockdown');
  lb.textContent = locked ? 'Release lockdown' : 'Engage lockdown';
  lb.classList.toggle('active', locked);
  $('#m-tokens').textContent = state.tokens.length;

  $('#clients').innerHTML =
    state.clients
      .map((c) => {
        const live = tokensFor(c.id).length;
        return `<div class="node client ${c.enabled ? '' : 'disabled'}" data-select="client" data-id="${esc(c.id)}">
          <div class="port out" data-port="c:${esc(c.id)}"></div>
          <div class="node-head"><span class="dot ${c.enabled ? '' : 'off'}"></span>
            <div><div class="node-title">${esc(c.name)}</div><div class="node-id">${esc(c.id)}</div></div></div>
          <div class="node-meta"><span><b>${live}</b> token${live === 1 ? '' : 's'}</span>
            <span><b>${c.allowed_scopes.length}</b> scope ceiling</span><span>ttl ≤ <b>${c.max_token_ttl}s</b></span></div>
        </div>`;
      })
      .join('') +
    `<div class="node client anon" data-select="anon" style="border-style:dashed">
       <div class="port out" data-port="c:${ANON}"></div>
       <div class="node-head"><span class="dot err"></span>
         <div><div class="node-title">Unauthenticated</div><div class="node-id">unknown / forged credentials</div></div></div>
     </div>`;

  $('#upstreams').innerHTML = state.upstreams
    .map((u) => {
      const status = !u.enabled ? 'off' : u.last_error ? 'err' : '';
      return `<div class="node upstream ${u.enabled ? '' : 'disabled'}" data-select="upstream" data-id="${esc(u.id)}">
        <div class="node-head"><span class="dot ${status}"></span>
          <div><div class="node-title">${esc(u.name)}</div><div class="node-id">${esc(u.id)} · ${u.tools.length} tools</div></div></div>
        <div class="tools">${u.tools
          .map(
            (t) => `<div class="tool" data-select="tool" data-up="${esc(u.id)}" data-tool="${esc(t.name)}">
              <div class="port in" data-port="${esc(toolKey(u.id, t.name))}"></div>
              <span>${esc(t.name)}</span><span class="count" data-count="${esc(toolKey(u.id, t.name))}">${toolCounts.get(toolKey(u.id, t.name)) ?? 0}</span>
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

function markSelection() {
  $$('.selected').forEach((el) => el.classList.remove('selected'));
  const s = selected;
  const el =
    s.kind === 'gateway' ? $('#gateway')
    : s.kind === 'anon' ? $('.client.anon')
    : s.kind === 'tool' ? $(`.tool[data-up="${CSS.escape(s.up)}"][data-tool="${CSS.escape(s.tool)}"]`)
    : $(`.node[data-select="${s.kind}"][data-id="${CSS.escape(s.id)}"]`);
  el?.classList.add('selected');
}

document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-select]');
  if (!el || !$('#stage').contains(el)) return;
  e.stopPropagation();
  const kind = el.dataset.select;
  selected = kind === 'tool' ? { kind, up: el.dataset.up, tool: el.dataset.tool } : { kind, id: el.dataset.id };
  lastSecret = null;
  markSelection();
  renderInspector();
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

function layoutWires() {
  const stage = $('#stage');
  const svg = $('#wires');
  svg.style.height = `${stage.scrollHeight}px`;
  svg.style.width = `${stage.scrollWidth}px`;
  const sr = stage.getBoundingClientRect();
  const gin = center($('#gw-in'), sr, stage);
  const gout = center($('#gw-out'), sr, stage);
  const layer = $('#wire-layer');
  const want = new Set();
  const locked = state?.settings.lockdown === true;

  for (const [key, port] of ports) {
    const p = center(port, sr, stage);
    let d;
    let cls = 'wire';
    if (key.startsWith('c:')) {
      d = curve(p, gin);
      const c = state.clients.find((x) => `c:${x.id}` === key);
      if (key === `c:${ANON}` || (c && !c.enabled) || locked) cls += ' blocked';
      else if (c && tokensFor(c.id).length === 0) cls += ' dim';
    } else {
      d = curve(gout, p);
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
    path.setAttribute('d', d);
    path.setAttribute('class', cls);
  }
  for (const [key, path] of wires) {
    if (!want.has(key)) {
      path.remove();
      wires.delete(key);
    }
  }
}

new ResizeObserver(() => layoutWires()).observe($('#stage'));
$('#stage').addEventListener('scroll', () => layoutWires());

// ---------- Animation ----------
function pulse(key, { reverse = false, color = COLORS.accent, dur = 520, r = 4 } = {}) {
  return new Promise((resolve) => {
    if (!wires.has(key)) return resolve();
    const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    dot.setAttribute('r', r);
    dot.setAttribute('fill', color);
    dot.setAttribute('class', 'pulse');
    $('#pulse-layer').appendChild(dot);
    pulses.push({ key, reverse, start: performance.now(), dur, dot, resolve });
    const h = heat.get(key) ?? { v: 0, color };
    h.v = Math.min(h.v + 0.6, 1.4);
    h.color = color;
    heat.set(key, h);
  });
}

function hexA(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

function frame(now) {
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
      path.style.strokeWidth = `${1.6 + Math.min(h.v, 1) * 1.8}`;
    }
  }
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);

function flash(el, kind) {
  if (!el) return;
  el.classList.remove('flash-allow', 'flash-deny');
  void el.offsetWidth;
  el.classList.add(`flash-${kind}`);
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
    }, i * 70);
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
      await pulse(ck);
      lightStages('audit', true);
      flash($('#gateway'), 'allow');
      if (tk) {
        await pulse(tk, { dur: 420 });
        flash(toolEl, 'allow');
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
        toast(`${e.event_type.replace('admin.', '')} ${e.client_id ?? e.upstream_id ?? ''}`.trim(), 'info');
      }
  }
}

// ---------- Feed + metrics ----------
const DECISION_FILTER = { allow: '#f-allow', error: '#f-allow', deny: '#f-deny', info: '#f-info' };
function renderFeed() {
  const show = (d) => $(DECISION_FILTER[d] ?? '#f-info').checked;
  $('#feed').innerHTML = feed
    .filter((e) => show(e.decision))
    .slice(0, 200)
    .map(
      (e) => `<div class="entry">
        <span class="t">${esc(new Date(e.ts).toLocaleTimeString())}</span>
        <span class="d-${esc(e.decision)}">${esc(e.decision)}</span>
        <span>${esc(e.event_type)}</span>
        <span>${esc(e.client_id ?? '—')}</span>
        <span>${esc(e.upstream_id && e.tool ? `${e.upstream_id}/${e.tool}` : (e.tool ?? ''))}</span>
        <span class="r" title="${esc(e.reason)}">${esc(e.reason)}${e.latency_ms != null ? ` · ${e.latency_ms}ms` : ''}</span>
      </div>`,
    )
    .join('');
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
    el.textContent = s > 0 ? `${s}s left` : 'expired';
  });
}
setInterval(updateMetrics, 1000);

function onAudit(e) {
  feed.unshift(e);
  if (feed.length > 400) feed.length = 400;
  renderFeed();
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
  animate(e);
  if (selected.kind === 'tool' && e.tool === selected.tool && e.upstream_id === selected.up) renderInspector(false);
}

// ---------- Inspector ----------
const switchHtml = (on, attrs) => `<label class="switch"><input type="checkbox" ${on ? 'checked' : ''} ${attrs}><span></span></label>`;

function policyRows(list) {
  if (!list.length) return '<div class="row"><small>No policies — default deny applies.</small></div>';
  return list
    .map(
      (p) => `<div class="row">
        <div class="grow">
          <div><span class="tag ${esc(p.effect)}">${esc(p.effect)}</span><b>${esc(p.name)}</b></div>
          <small><code>${esc(p.tool_pattern)}</code> · ${p.client_id ? esc(p.client_id) : 'all clients'}${p.rate_limit_per_min ? ` · ${p.rate_limit_per_min}/min` : ''} · prio ${p.priority}</small>
          ${p.param_schema ? `<details><summary><small style="display:inline">param schema</small></summary><pre class="schema">${esc(JSON.stringify(p.param_schema, null, 2))}</pre></details>` : ''}
        </div>
        ${switchHtml(p.enabled, `data-policy-toggle="${esc(p.id)}"`)}
        <button class="btn small ghost" data-policy-delete="${esc(p.id)}" title="Delete">✕</button>
      </div>`,
    )
    .join('');
}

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
    html = `<h3>${esc(c.name)}</h3><div class="sub">client · ${esc(c.id)}</div>
      <div class="row"><span>Enabled</span>${switchHtml(c.enabled, `data-client-toggle="${esc(c.id)}"`)}</div>
      <div class="section"><h2>Scope ceiling</h2>${c.allowed_scopes.map((x) => `<span class="tag">${esc(x)}</span>`).join('') || '<small class="muted">none</small>'}</div>
      <div class="section"><h2>Live tokens (${toks.length})</h2>${
        toks
          .map(
            (t) => `<div class="row"><div class="grow"><code>${esc(short(t.jti))}…</code> <small><span data-exp="${esc(t.expires_at)}"></span> · ${t.scopes.map(esc).join(' ')}</small></div>
            <button class="btn small danger" data-revoke="${esc(t.jti)}">Revoke</button></div>`,
          )
          .join('') || '<div class="row"><small>No live tokens.</small></div>'
      }</div>
      ${lastSecret ? `<div class="section"><h2>New secret — shown once</h2><div class="secret">${esc(lastSecret)}</div></div>` : ''}
      <div class="btn-row">
        <button class="btn danger" data-revoke-all="${esc(c.id)}">Revoke all tokens</button>
        <button class="btn" data-rotate="${esc(c.id)}">Rotate secret</button>
      </div>
      <div class="section"><h2>Applicable policies</h2>${policyRows(policiesFor(c.id))}</div>`;
  } else if (s.kind === 'upstream') {
    const u = state.upstreams.find((x) => x.id === s.id);
    if (!u) return ((selected = { kind: 'gateway' }), renderInspector());
    html = `<h3>${esc(u.name)}</h3><div class="sub">upstream · ${esc(u.id)}</div>
      <div class="row"><span>Enabled</span>${switchHtml(u.enabled, `data-upstream-toggle="${esc(u.id)}"`)}</div>
      <div class="row"><span>URL</span><code>${esc(u.url)}</code></div>
      <div class="row"><span>Last discovery</span><small>${u.last_seen_at ? esc(new Date(u.last_seen_at).toLocaleString()) : 'never'}</small></div>
      ${u.last_error ? `<div class="row"><span>Last error</span><small style="color:var(--deny)">${esc(u.last_error)}</small></div>` : ''}
      <div class="btn-row"><button class="btn" data-refresh="${esc(u.id)}">Re-discover tools</button></div>
      <div class="section"><h2>Tools</h2>${u.tools.map((t) => `<div class="row"><div class="grow"><code>${esc(t.name)}</code><small>${esc(t.description)}</small></div></div>`).join('')}</div>`;
  } else if (s.kind === 'tool') {
    const u = state.upstreams.find((x) => x.id === s.up);
    const t = u?.tools.find((x) => x.name === s.tool);
    if (!t) return ((selected = { kind: 'gateway' }), renderInspector());
    const ref = `${u.id}/${t.name}`;
    const scoped = state.clients.filter((c) => c.allowed_scopes.some((g) => globMatch(g, `tool:${ref}`)));
    const calls = feed.filter((e) => e.upstream_id === u.id && e.tool === t.name).slice(0, 12);
    html = `<h3>${esc(t.name)}</h3><div class="sub">tool · ${esc(u.id)}__${esc(t.name)}</div>
      <p class="muted">${esc(t.description)}</p>
      <div class="section"><h2>Input schema (enforced)</h2><pre class="schema">${esc(JSON.stringify(t.inputSchema, null, 2))}</pre></div>
      <div class="section"><h2>Clients with scope ceiling</h2>${scoped.map((c) => `<span class="tag">${esc(c.id)}</span>`).join('') || '<small class="muted">none</small>'}</div>
      <div class="section"><h2>Matching policies</h2>${policyRows(state.policies.filter((p) => globMatch(p.tool_pattern, ref)))}</div>
      <div class="section"><h2>Recent calls</h2>${
        calls
          .map((e) => `<div class="row"><div class="grow"><span class="tag ${e.decision === 'deny' ? 'deny' : 'allow'}">${esc(e.decision)}</span>${esc(e.client_id ?? '?')}<small>${esc(e.reason)}</small></div></div>`)
          .join('') || '<div class="row"><small>No calls observed yet.</small></div>'
      }</div>`;
  } else if (s.kind === 'anon') {
    html = `<h3>Unauthenticated traffic</h3><div class="sub">no valid identity</div>
      <p class="muted">Requests with missing, forged, expired or revoked tokens, and token requests from unknown clients, are routed here. They never reach policy evaluation.</p>
      <div class="section"><h2>Recent</h2>${
        feed
          .filter((e) => /^(auth|token)\.denied$/.test(e.event_type))
          .slice(0, 15)
          .map((e) => `<div class="row"><div class="grow"><code>${esc(e.event_type)}</code> ${esc(e.client_id ?? '')}<small>${esc(e.reason)}</small></div></div>`)
          .join('') || '<div class="row"><small>Nothing yet.</small></div>'
      }</div>`;
  } else {
    const clientOpts = state.clients.map((c) => `<option value="${esc(c.id)}">${esc(c.id)}</option>`).join('');
    html = `<h3>Gateway</h3><div class="sub">policy decision point</div>
      <div class="section"><h2>Policies</h2>${policyRows(state.policies)}</div>
      <details class="section"><summary><h2 style="display:inline">New policy</h2></summary>
        <form class="form" id="policy-form" style="margin-top:10px">
          <label>Name<input name="name" required placeholder="Docs: read-only"></label>
          <label>Tool pattern<input name="tool_pattern" required placeholder="docs/*"></label>
          <label>Effect<select name="effect"><option>allow</option><option>deny</option></select></label>
          <label>Client<select name="client_id"><option value="">all clients</option>${clientOpts}</select></label>
          <label>Rate limit / min<input name="rate_limit_per_min" type="number" min="1" placeholder="none"></label>
          <label>Priority<input name="priority" type="number" value="100"></label>
          <label>Param schema (JSON Schema, optional)<textarea name="param_schema" placeholder='{"type":"object","properties":{"path":{"pattern":"^/public/"}}}'></textarea></label>
          <button class="btn primary">Create policy</button>
        </form></details>
      <details class="section"><summary><h2 style="display:inline">Register client</h2></summary>
        <form class="form" id="client-form" style="margin-top:10px">
          <label>Client id<input name="id" required pattern="[a-z0-9][a-z0-9_-]{1,62}" placeholder="my-agent"></label>
          <label>Display name<input name="name" placeholder="My Agent"></label>
          <label>Scope ceiling (space separated)<input name="allowed_scopes" placeholder="tool:docs/* tool:billing/get_invoice"></label>
          <label>Max token TTL (s)<input name="max_token_ttl" type="number" value="300" min="10" max="3600"></label>
          <button class="btn primary">Create client</button>
        </form>
        ${lastSecret ? `<div class="secret" style="margin-top:8px">${esc(lastSecret)}</div>` : ''}
      </details>
      <details class="section"><summary><h2 style="display:inline">Register upstream</h2></summary>
        <form class="form" id="upstream-form" style="margin-top:10px">
          <label>Upstream id<input name="id" required pattern="[a-z0-9][a-z0-9-]{0,31}" placeholder="github"></label>
          <label>Name<input name="name" placeholder="GitHub MCP"></label>
          <label>MCP URL<input name="url" required type="url" placeholder="https://host/mcp"></label>
          <label>Auth header env var (optional)<input name="auth_env" placeholder="GITHUB_MCP_AUTH"></label>
          <button class="btn primary">Register & discover</button>
        </form></details>`;
  }
  el.innerHTML = html;
  updateMetrics();
}

$('#inspector').addEventListener('change', (e) => {
  const t = e.target;
  if (t.dataset.policyToggle) act(() => api(`/policies/${t.dataset.policyToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), 'Policy updated');
  if (t.dataset.clientToggle)
    act(() => api(`/clients/${t.dataset.clientToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Client enabled' : 'Client disabled, tokens revoked');
  if (t.dataset.upstreamToggle)
    act(() => api(`/upstreams/${t.dataset.upstreamToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), 'Upstream updated');
});

$('#inspector').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.revoke) act(() => api(`/tokens/${b.dataset.revoke}/revoke`, { method: 'POST' }), 'Token revoked');
  if (b.dataset.revokeAll) act(() => api(`/clients/${b.dataset.revokeAll}/revoke-tokens`, { method: 'POST' }), (r) => `Revoked ${r.revoked} tokens`);
  if (b.dataset.rotate && confirm('Rotate secret? The agent will need the new secret, and its live tokens are revoked.')) {
    api(`/clients/${b.dataset.rotate}/rotate-secret`, { method: 'POST' })
      .then(async (r) => {
        await refresh();
        lastSecret = r.client_secret;
        renderInspector();
      })
      .catch((err) => toast(err.message, 'deny'));
  }
  if (b.dataset.refresh) act(() => api(`/upstreams/${b.dataset.refresh}/refresh`, { method: 'POST' }), (r) => `Discovered ${r.tools} tools`);
  if (b.dataset.policyDelete && confirm('Delete this policy?')) act(() => api(`/policies/${b.dataset.policyDelete}`, { method: 'DELETE' }), 'Policy deleted');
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
        return toast('Param schema is not valid JSON', 'deny');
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
      (r) => (r.discovery_error ? `Registered; discovery failed: ${r.discovery_error}` : `Registered with ${r.tools} tools`),
    );
  }
});

// ---------- Top bar actions ----------
$('#lockdown').addEventListener('click', () => {
  const engage = state.settings.lockdown !== true;
  if (engage && !confirm('Engage lockdown? All live tokens are revoked and every request is refused until released.')) return;
  act(() => api('/lockdown', { method: 'POST', body: { enabled: engage } }), engage ? 'Lockdown engaged' : 'Lockdown released');
});

$('#verify').addEventListener('click', async () => {
  try {
    const r = await api('/audit/verify');
    toast(r.ok ? `Audit chain intact · ${r.checked} entries verified` : `Audit chain BROKEN at entry #${r.firstBadId}`, r.ok ? 'allow' : 'deny');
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

async function stream() {
  const conn = $('#conn');
  for (let backoff = 1000; ; backoff = Math.min(backoff * 2, 15000)) {
    try {
      const res = await fetch('/api/admin/events', { headers: { authorization: `Bearer ${adminToken}` } });
      if (res.status === 401) return showLogin('Admin token rejected.');
      if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
      conn.className = 'pill on';
      conn.textContent = 'live';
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
    conn.className = 'pill off';
    conn.textContent = 'reconnecting';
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
