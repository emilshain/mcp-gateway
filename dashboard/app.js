// Live blast-radius console for the MCP gateway. No build step, no dependencies.
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) =>
  String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const short = (s, n = 8) => String(s ?? '').slice(0, n);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const kfmt = (n) => (n >= 10_000 ? `${Math.round(n / 1000)}k` : n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n));
const ANON = '__anon';
const STAGES = ['token', 'scope', 'schema', 'policy', 'limits', 'approval', 'audit'];
const KIND_LABEL = { mcp: 'MCP', rest: 'REST', grpc: 'gRPC' };
const COLORS = { accent: '#38bdf8', allow: '#34d399', deny: '#fb7185', warn: '#fbbf24', key: '#facc15', info: '#9fb0c8' };
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

let adminToken = sessionStorage.getItem('mcpgw-admin') ?? '';
let state = null;
let selected = { kind: 'gateway' };
let radius = null; // blast radius of the selected agent
let lastSecret = null;
let paused = false;
const held = [];
const feed = [];
const recent = []; // { ts, kind, tokens } for per-minute metrics
const toolStats = new Map(); // key -> { calls, latency }
const ports = new Map();
const wires = new Map();
const heat = new Map();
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
const agentKnown = (id) => state?.agents.some((a) => a.id === id);
const agentKey = (id) => `c:${id && agentKnown(id) ? id : ANON}`;
const toolKey = (up, tool) => `t:${up}/${tool}`;
const tokensFor = (id) => state.tokens.filter((t) => t.agent_id === id && new Date(t.expires_at) > new Date());
const policiesFor = (id) => state.policies.filter((p) => !p.agent_id || p.agent_id === id);
const wiresShown = () => getComputedStyle($('#wires')).display !== 'none';
const killed = () => state?.settings.kill_switch === true;
const riskTag = (risk) => `<span class="risk risk--${esc(risk)}">${esc(risk)}</span>`;

// ---------- Rendering: nodes ----------
function render() {
  if (!state) return;
  const k = killed();
  $('#gateway').classList.toggle('locked', k);
  $('#gw-sub').textContent = k ? 'Kill switch engaged. Every request is refused.' : 'Default deny. Every call re-checked.';
  const active = state.policies.filter((p) => p.enabled).length;
  $('#gw-foot').textContent = `${plural(active, 'active rule')} · ${plural(state.tokens.length, 'live token')}`;
  const kb = $('#kill');
  kb.textContent = k ? 'Release kill switch' : 'Engage kill switch';
  kb.setAttribute('aria-pressed', String(k));
  renderPending();

  $('#agents').innerHTML =
    state.agents
      .map((a) => {
        const live = tokensFor(a.id).length;
        const spend = a.spend_last_hour ?? 0;
        const spendText = a.spend_cap_per_hour ? `${kfmt(spend)} / ${kfmt(a.spend_cap_per_hour)}` : kfmt(spend);
        const label = `${a.name}, ${a.enabled ? 'enabled' : 'disabled'}, ${plural(live, 'live token')}`;
        return `<div class="node client ${a.enabled ? '' : 'disabled'}" data-select="agent" data-id="${esc(a.id)}" role="button" tabindex="0" aria-label="${esc(label)}">
          <div class="port out" data-port="c:${esc(a.id)}"></div>
          <div class="node-head"><span class="dot ${a.enabled ? '' : 'off'}"></span>
            <div><p class="node-title">${esc(a.name)}</p><p class="node-id">${esc(a.id)}</p></div></div>
          <p class="node-meta"><span><b>${live}</b> live ${live === 1 ? 'token' : 'tokens'}</span>
            <span><b>${a.capabilities.length}</b> ${a.capabilities.length === 1 ? 'capability' : 'capabilities'}</span>
            <span><b>${spendText}</b> tokens/h</span></p>
        </div>`;
      })
      .join('') +
    `<div class="node client anon" data-select="anon" role="button" tabindex="0" aria-label="Unauthenticated requests">
       <div class="port out" data-port="c:${ANON}"></div>
       <div class="node-head"><span class="dot err"></span>
         <div><p class="node-title">Unauthenticated</p><p class="node-id">Unknown or forged credentials</p></div></div>
     </div>`;

  const waiting = new Set(state.approvals.map((a) => toolKey(a.upstream_id, a.tool)));
  $('#upstreams').innerHTML = state.upstreams
    .map((u) => {
      const status = !u.enabled ? 'off' : u.last_error ? 'err' : '';
      return `<div class="node upstream ${u.enabled ? '' : 'disabled'}" data-card="upstream" data-id="${esc(u.id)}">
        <div class="node-head" data-select="upstream" data-id="${esc(u.id)}" role="button" tabindex="0" aria-label="${esc(`${u.name}, ${KIND_LABEL[u.kind]}, ${u.enabled ? 'enabled' : 'disabled'}`)}">
          <span class="dot ${status}"></span>
          <div><p class="node-title">${esc(u.name)}</p><p class="node-id">${esc(u.id)} · ${plural(u.tools.length, 'tool')}</p></div>
          <span class="kind">${esc(KIND_LABEL[u.kind] ?? u.kind)}</span></div>
        <div class="tools">${u.tools
          .map((t) => {
            const key = toolKey(u.id, t.name);
            const st = toolStats.get(key);
            return `<div class="tool${waiting.has(key) ? ' waiting' : ''}" data-select="tool" data-up="${esc(u.id)}" data-tool="${esc(t.name)}" data-key="${esc(key)}" role="button" tabindex="0" aria-label="${esc(`Tool ${t.name} on ${u.name}, ${t.risk}`)}">
              <div class="port in" data-port="${esc(key)}"></div>
              <span title="${esc(t.name)}">${esc(t.name)}</span>
              <span class="meta">${waiting.has(key) ? '<span class="gate">waiting</span>' : ''}<span data-latency="${esc(key)}">${st?.latency != null ? `${st.latency} ms` : ''}</span>${riskTag(t.risk)}</span>
            </div>`;
          })
          .join('')}</div>
      </div>`;
    })
    .join('');

  ports.clear();
  $$('[data-port]').forEach((el) => ports.set(el.dataset.port, el));
  markSelection();
  applyRadius();
  layoutWires();
  renderInspector(false);
}

function renderPending() {
  const n = state.approvals.length;
  $('#m-pending').textContent = n;
  const badge = $('#stage-pending');
  badge.hidden = n === 0;
  badge.textContent = n;
  $('[data-stage="approval"]').classList.toggle('hold', n > 0);

  const box = $('#approvals');
  box.hidden = n === 0;
  if (!n) return (box.innerHTML = '');
  // Keep the queue still while the operator is reading or about to click.
  if (box.contains(document.activeElement) && box.dataset.ids === state.approvals.map((a) => a.id).join()) return;
  box.dataset.ids = state.approvals.map((a) => a.id).join();
  box.innerHTML = `<h2 id="approvals-title">Waiting for approval <span class="stage-count">${n}</span></h2>${state.approvals
    .map(
      (a) => `<article class="approval-card" aria-label="${esc(`${a.agent_id} wants ${a.upstream_id}/${a.tool}`)}">
        <p class="row-title"><span><b>${esc(a.agent_id)}</b> → <code>${esc(a.upstream_id)}/${esc(a.tool)}</code></span>${riskTag(a.risk)}</p>
        <small class="countdown" data-exp="${esc(a.expires_at)}" data-exp-prefix="decide within"></small>
        <pre class="schema">${esc(JSON.stringify(a.arguments, null, 2))}</pre>
        <div class="btn-row">
          <button class="btn btn--approve" data-approve="${esc(a.id)}">Approve call</button>
          <button class="btn btn--danger" data-reject="${esc(a.id)}">Reject call</button>
        </div>
      </article>`,
    )
    .join('')}`;
  updateMetrics();
}

$('#approvals').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const id = b.dataset.approve ?? b.dataset.reject;
  if (!id) return;
  const decision = b.dataset.approve ? 'approve' : 'reject';
  b.closest('.approval-card')?.querySelectorAll('button').forEach((x) => (x.disabled = true));
  act(() => api(`/approvals/${id}`, { method: 'POST', body: { decision } }), decision === 'approve' ? 'Call approved' : 'Call rejected');
});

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

async function loadRadius() {
  if (selected.kind !== 'agent') return (radius = null);
  const id = selected.id;
  try {
    const r = await api(`/agents/${encodeURIComponent(id)}/blast-radius`);
    if (selected.kind === 'agent' && selected.id === id) radius = r;
  } catch {
    radius = null;
  }
}

/** Dims everything the selected agent cannot reach, so its blast radius stands out. */
function applyRadius() {
  const on = selected.kind === 'agent' && radius && radius.agent_id === selected.id;
  const reach = new Set(on ? radius.tools.filter((t) => t.reachable).map((t) => toolKey(t.upstream_id, t.tool)) : []);
  $$('.tool').forEach((el) => el.classList.toggle('out-of-reach', on && !reach.has(el.dataset.key)));
  $$('.client').forEach((el) => el.classList.toggle('out-of-reach', on && el.dataset.id !== selected.id));
  for (const [key, path] of wires) {
    const isAgent = key.startsWith('c:');
    const inRadius = isAgent ? key === `c:${selected.id}` : reach.has(key);
    path.classList.toggle('out', on && !inRadius);
    path.classList.toggle('reach', on && inRadius);
  }
}

async function select(el) {
  const kind = el.dataset.select;
  selected = kind === 'tool' ? { kind, up: el.dataset.up, tool: el.dataset.tool } : { kind, id: el.dataset.id };
  lastSecret = null;
  radius = null;
  markSelection();
  applyRadius();
  renderInspector(true);
  if (kind === 'agent') {
    await loadRadius();
    applyRadius();
    renderInspector(true);
  }
}

$('#stage').addEventListener('click', (e) => {
  const el = e.target.closest('[data-select]');
  if (!el) return;
  e.stopPropagation();
  void select(el);
});
$('#stage').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const el = e.target.closest('[data-select]');
  if (!el || el !== e.target) return;
  e.preventDefault();
  void select(el).then(() => {
    if (!wiresShown() || innerWidth < 1100) $('#inspector').querySelector('h2')?.focus();
  });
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
  const layer = $('#wire-layer');
  const want = new Set();
  const k = killed();
  for (const key of ports.keys()) {
    let cls = 'wire';
    if (key.startsWith('c:')) {
      const a = state.agents.find((x) => `c:${x.id}` === key);
      if (key === `c:${ANON}` || (a && !a.enabled) || k) cls += ' blocked';
      else if (a && tokensFor(a.id).length === 0) cls += ' dim';
    } else {
      const up = state.upstreams.find((u) => key.startsWith(`t:${u.id}/`));
      if (!up?.enabled || k) cls += ' blocked';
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
  lastGeometry = '';
  updateGeometry();
  applyRadius();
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
    if (reducedMotion.matches) return resolve();
    const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    dot.setAttribute('r', r);
    dot.setAttribute('fill', color);
    dot.setAttribute('class', 'pulse');
    $('#pulse-layer').appendChild(dot);
    pulses.push({ key, reverse, start: performance.now(), dur, dot, resolve });
  });
}

/** A short-lived label on a wire: the hop's latency and token spend. */
function wireLabel(key, text) {
  const path = wires.get(key);
  if (!path || !wiresShown()) return;
  updateGeometry();
  const len = path.getTotalLength();
  const pt = path.getPointAtLength(len * 0.55);
  const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  label.setAttribute('x', pt.x);
  label.setAttribute('y', pt.y - 6);
  label.setAttribute('text-anchor', 'middle');
  label.setAttribute('class', `wire-label${reducedMotion.matches ? '' : ' fading'}`);
  label.textContent = text;
  $('#label-layer').appendChild(label);
  setTimeout(() => label.remove(), 1800);
}

function hexA(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

function frame(now) {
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
  const stop = Math.max(0, STAGES.indexOf(upTo));
  items.forEach((li, i) => {
    if (i > stop) return;
    setTimeout(() => {
      const cls = i === stop && !ok ? 'hit-deny' : 'hit-allow';
      li.classList.add(cls);
      setTimeout(() => li.classList.remove(cls), i === stop && !ok ? 900 : 450);
    }, reducedMotion.matches ? 0 : i * 60);
  });
}

async function animate(e) {
  const ck = agentKey(e.agent_id);
  const agentEl = ports.get(ck)?.parentElement;
  const tk = e.upstream_id && e.tool ? toolKey(e.upstream_id, e.tool) : null;
  const toolEl = tk ? ports.get(tk)?.parentElement : null;
  switch (e.event_type) {
    case 'tool.call':
      flash(agentEl, 'allow');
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
      const tokens = (e.tokens_in ?? 0) + (e.tokens_out ?? 0);
      if (tk) {
        wireLabel(tk, `${e.latency_ms ?? '?'} ms · ${kfmt(tokens)} tok`);
        await pulse(tk, { reverse: true, color, dur: 420 });
      }
      await pulse(ck, { reverse: true, color });
      break;
    }
    case 'approval.requested':
      flash(agentEl, 'allow');
      await pulse(ck, { color: COLORS.warn, dur: 480 });
      lightStages('approval', true);
      toast(`${e.agent_id} is waiting for approval: ${e.upstream_id}/${e.tool}`, 'warn');
      break;
    case 'approval.approved':
      lightStages('approval', true);
      break;
    case 'approval.rejected':
    case 'approval.expired':
    case 'approval.cancelled':
      lightStages('approval', false);
      flash($('#gateway'), 'deny');
      await pulse(ck, { reverse: true, color: COLORS.deny });
      break;
    case 'tool.denied':
    case 'auth.denied':
    case 'token.denied':
      flash(agentEl, 'deny');
      await pulse(ck, { color: COLORS.deny, dur: 480 });
      lightStages(e.stage ?? 'token', false);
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
  'admin.agent.created': 'Agent created',
  'admin.agent.updated': 'Agent updated',
  'admin.agent.secret_rotated': 'Agent secret rotated',
  'admin.tokens.revoked': 'Tokens revoked',
  'admin.token.revoked': 'Token revoked',
  'admin.policy.created': 'Rule created',
  'admin.policy.updated': 'Rule updated',
  'admin.policy.deleted': 'Rule deleted',
  'admin.upstream.saved': 'Tool server saved',
  'admin.upstream.updated': 'Tool server updated',
  'admin.kill_switch.engaged': 'Kill switch engaged',
  'admin.kill_switch.released': 'Kill switch released',
};
const adminMessage = (e) => `${ADMIN_WORDS[e.event_type] ?? e.event_type}${e.agent_id || e.upstream_id ? `: ${e.agent_id ?? e.upstream_id}` : ''}`;

// ---------- Feed + metrics ----------
const DECISION_FILTER = { allow: '#f-allow', error: '#f-allow', deny: '#f-deny', pending: '#f-pending', info: '#f-info' };
let freshId = null;
function detail(e) {
  const bits = [e.reason];
  if (e.latency_ms != null) bits.push(`${e.latency_ms} ms`);
  const tokens = (e.tokens_in ?? 0) + (e.tokens_out ?? 0);
  if (e.event_type === 'tool.result' && tokens) bits.push(`${kfmt(tokens)} tok`);
  return bits.filter(Boolean).join(' · ');
}
function renderFeed() {
  const show = (e) => {
    const f = e.event_type.startsWith('approval.') ? '#f-pending' : (DECISION_FILTER[e.decision] ?? '#f-info');
    return $(f).checked;
  };
  const rows = feed.filter(show).slice(0, 200);
  $('#feed').innerHTML = rows.length
    ? rows
        .map((e) => {
          const where = e.upstream_id && e.tool ? `${e.upstream_id}/${e.tool}` : (e.tool ?? '');
          return `<div class="entry${e.id === freshId ? ' fresh' : ''}">
        <span class="t">${esc(new Date(e.ts).toLocaleTimeString([], { hourCycle: 'h23' }))}</span>
        <span class="d-${esc(e.decision)}">${esc(e.decision)}</span>
        <span>${esc(e.event_type)}</span>
        <span data-tool="${esc(where)}">${esc(e.agent_id ?? '—')}</span>
        <span>${esc(where)}</span>
        <span class="r" title="${esc(e.reason)}">${esc(detail(e))}</span>
      </div>`;
        })
        .join('')
    : '<p class="empty">No entries match these filters yet.</p>';
}
['#f-allow', '#f-deny', '#f-pending', '#f-info'].forEach((s) => $(s).addEventListener('change', renderFeed));

function updateMetrics() {
  const cutoff = Date.now() - 60000;
  while (recent.length && recent[0].ts < cutoff) recent.shift();
  $('#m-allow').textContent = recent.filter((r) => r.kind === 'allow').length;
  $('#m-deny').textContent = recent.filter((r) => r.kind === 'deny').length;
  $('#m-spend').textContent = kfmt(recent.reduce((s, r) => s + (r.tokens ?? 0), 0));
  $$('[data-exp]').forEach((el) => {
    const s = Math.max(0, Math.round((new Date(el.dataset.exp) - Date.now()) / 1000));
    const prefix = el.dataset.expPrefix ?? 'expires in';
    el.textContent = s > 0 ? `${prefix} ${s} s` : 'expired';
  });
}
setInterval(updateMetrics, 1000);

function onAudit(e) {
  const now = Date.now();
  if (e.event_type === 'tool.call' && e.decision === 'allow') recent.push({ ts: now, kind: 'allow' });
  if (e.decision === 'deny') recent.push({ ts: now, kind: 'deny' });
  if (e.event_type === 'tool.result') {
    recent.push({ ts: now, kind: 'spend', tokens: (e.tokens_in ?? 0) + (e.tokens_out ?? 0) });
    const k = toolKey(e.upstream_id, e.tool);
    const st = toolStats.get(k) ?? { calls: 0, latency: null };
    st.calls += 1;
    st.latency = e.latency_ms;
    toolStats.set(k, st);
    const el = $(`[data-latency="${CSS.escape(k)}"]`);
    if (el) el.textContent = `${e.latency_ms} ms`;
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

const APPROVAL_WORDS = { risk: 'approval for writes', always: 'approval for every call', never: 'no approval' };
function policyRows(list) {
  if (!list.length) return '<p class="empty">No rules match, so default deny applies.</p>';
  return list
    .map(
      (p) => `<div class="row">
        <div class="grow">
          <p class="row-title"><span class="tag tag--${esc(p.effect)}">${esc(p.effect)}</span>${esc(p.name)}</p>
          <small><code>${esc(p.tool_pattern)}</code> · ${p.agent_id ? esc(p.agent_id) : 'all agents'}${p.rate_limit_per_min ? ` · ${p.rate_limit_per_min} per minute` : ''}${p.effect === 'allow' ? ` · ${APPROVAL_WORDS[p.approval]}` : ''}</small>
          ${p.param_schema ? `<details class="schema-toggle"><summary>Parameter schema</summary><pre class="schema">${esc(JSON.stringify(p.param_schema, null, 2))}</pre></details>` : ''}
        </div>
        ${switchHtml(p.enabled, `data-policy-toggle="${esc(p.id)}"`, `${p.enabled ? 'Disable' : 'Enable'} rule ${p.name}`)}
        <button class="btn btn--quiet btn--sm" data-policy-delete="${esc(p.id)}" aria-label="Delete rule ${esc(p.name)}">Delete</button>
      </div>`,
    )
    .join('');
}

const heading = (title, sub) => `<h2 tabindex="-1">${esc(title)}</h2><p class="sub">${esc(sub)}</p>`;

function radiusHtml() {
  if (!radius) return '<div class="section"><h3>Blast radius</h3><p class="empty">Working it out…</p></div>';
  const s = radius.summary;
  const reach = radius.tools.filter((t) => t.reachable);
  return `<div class="section"><h3>Blast radius</h3>
    ${radius.blocked ? `<p class="warn-line">Nothing is reachable right now: ${esc(radius.blocked)}.</p>` : `<p class="lead">Reaches ${s.reachable} of ${plural(s.total, 'tool')} with any token this agent can mint.</p>`}
    <dl class="radius-summary">
      <div><dt>Read</dt><dd>${s.read}</dd></div>
      <div><dt>Write</dt><dd class="risk--write">${s.write}</dd></div>
      <div><dt>Delete</dt><dd class="risk--delete">${s.delete}</dd></div>
      <div><dt>No approval</dt><dd class="${s.unattended_writes ? 'risk--delete' : ''}">${s.unattended_writes}</dd></div>
    </dl>
    ${s.unattended_writes ? `<p class="warn-line">${plural(s.unattended_writes, 'write or delete tool')} can run without a human approving it.</p>` : ''}
    ${reach
      .map(
        (t) => `<div class="row"><div class="grow"><code>${esc(t.upstream_id)}/${esc(t.tool)}</code><small>${t.approval === 'required' ? 'waits for approval' : t.approval === 'some' ? 'approval depends on the rule' : 'runs without approval'}${t.conditional ? ' · limited by parameter rules' : ''}</small></div>${riskTag(t.risk)}</div>`,
      )
      .join('')}
  </div>`;
}

function renderInspector(force = true) {
  if (!state) return;
  const el = $('#inspector');
  if (!force && (el.contains(document.activeElement) || el.querySelector('details[open]'))) return;
  const s = selected;
  let html = '';

  if (s.kind === 'agent') {
    const a = state.agents.find((x) => x.id === s.id);
    if (!a) return ((selected = { kind: 'gateway' }), renderInspector());
    const toks = tokensFor(a.id);
    html = `${heading(a.name, `agent · ${a.id}`)}
      <div class="row"><span>${a.enabled ? 'Enabled' : 'Disabled'}</span>${switchHtml(a.enabled, `data-agent-toggle="${esc(a.id)}"`, `${a.enabled ? 'Disable' : 'Enable'} agent ${a.name}`)}</div>
      <div class="row"><span>Token spend, last hour</span><small>${kfmt(a.spend_last_hour ?? 0)}${a.spend_cap_per_hour ? ` of ${kfmt(a.spend_cap_per_hour)} cap` : ', no cap'}</small></div>
      ${radiusHtml()}
      <div class="section"><h3>Capability ceiling</h3>${a.capabilities.map((x) => `<span class="tag">${esc(x)}</span>`).join('') || '<p class="empty">No capabilities, so this agent cannot call any tool.</p>'}</div>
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
        <button class="btn btn--danger" data-revoke-all="${esc(a.id)}">Revoke all tokens</button>
        <button class="btn btn--secondary" data-rotate="${esc(a.id)}">Rotate secret</button>
      </div>
      <div class="section"><h3>Rules that apply</h3>${policyRows(policiesFor(a.id))}</div>`;
  } else if (s.kind === 'upstream') {
    const u = state.upstreams.find((x) => x.id === s.id);
    if (!u) return ((selected = { kind: 'gateway' }), renderInspector());
    html = `${heading(u.name, `${KIND_LABEL[u.kind]} tool server · ${u.id}`)}
      <div class="row"><span>${u.enabled ? 'Enabled' : 'Disabled'}</span>${switchHtml(u.enabled, `data-upstream-toggle="${esc(u.id)}"`, `${u.enabled ? 'Disable' : 'Enable'} tool server ${u.name}`)}</div>
      <div class="row"><span>Endpoint</span><code>${esc(u.endpoint)}</code></div>
      <div class="row"><span>Last tool list</span><small>${u.last_seen_at ? esc(new Date(u.last_seen_at).toLocaleString()) : 'Never fetched'}</small></div>
      ${u.last_error ? `<div class="row"><span>Last error</span><small style="color:var(--deny)">${esc(u.last_error)}</small></div>` : ''}
      <div class="btn-row"><button class="btn btn--secondary" data-refresh="${esc(u.id)}">Refresh tool list</button></div>
      <div class="section"><h3>Tools (${u.tools.length})</h3>${u.tools.map((t) => `<div class="row"><div class="grow"><code>${esc(t.name)}</code><small>${esc(t.description)}</small></div>${riskTag(t.risk)}</div>`).join('') || '<p class="empty">No tools listed yet.</p>'}</div>`;
  } else if (s.kind === 'tool') {
    const u = state.upstreams.find((x) => x.id === s.up);
    const t = u?.tools.find((x) => x.name === s.tool);
    if (!t) return ((selected = { kind: 'gateway' }), renderInspector());
    const ref = `${u.id}/${t.name}`;
    const scoped = state.agents.filter((a) => a.capabilities.some((g) => globMatch(g, `tool:${ref}`)));
    const calls = feed.filter((e) => e.upstream_id === u.id && e.tool === t.name).slice(0, 12);
    const st = toolStats.get(toolKey(u.id, t.name));
    html = `${heading(t.name, `${KIND_LABEL[u.kind]} tool · ${u.id}__${t.name}`)}
      <p class="lead">${esc(t.description)}</p>
      <div class="row"><span>Risk</span>${riskTag(t.risk)}</div>
      ${st ? `<div class="row"><span>Last latency</span><small>${st.latency} ms</small></div>` : ''}
      <div class="section"><h3>Input schema the gateway enforces</h3><pre class="schema">${esc(JSON.stringify(t.input_schema, null, 2))}</pre></div>
      <div class="section"><h3>Agents whose ceiling covers it</h3>${scoped.map((a) => `<span class="tag">${esc(a.id)}</span>`).join('') || '<p class="empty">No agent may call it.</p>'}</div>
      <div class="section"><h3>Matching rules</h3>${policyRows(state.policies.filter((p) => globMatch(p.tool_pattern, ref)))}</div>
      <div class="section"><h3>Recent hops</h3>${
        calls
          .map((e) => `<div class="row"><div class="grow"><p class="row-title"><span class="tag tag--${e.decision === 'deny' ? 'deny' : 'allow'}">${esc(e.decision)}</span>${esc(e.agent_id ?? 'unknown')}</p><small>${esc(e.event_type)} · ${esc(detail(e))}</small></div></div>`)
          .join('') || '<p class="empty">No calls seen since this page opened.</p>'
      }</div>`;
  } else if (s.kind === 'anon') {
    html = `${heading('Unauthenticated requests', 'no valid identity')}
      <p class="lead">Requests with a missing, forged, expired or revoked token, and token requests from unknown agents, stop here and never reach policy checks.</p>
      <div class="section"><h3>Recent attempts</h3>${
        feed
          .filter((e) => /^(auth|token)\.denied$/.test(e.event_type))
          .slice(0, 15)
          .map((e) => `<div class="row"><div class="grow"><code>${esc(e.event_type)}</code> ${esc(e.agent_id ?? '')}<small>${esc(e.reason)}</small></div></div>`)
          .join('') || '<p class="empty">No attempts since this page opened.</p>'
      }</div>`;
  } else {
    const agentOpts = state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.id)}</option>`).join('');
    html = `${heading('Policy rules', `${plural(state.policies.length, 'rule')} · deny wins over allow`)}
      ${policyRows(state.policies)}
      <div class="section">
      <details class="form-block"><summary>New rule</summary>
        <form class="form" id="policy-form">
          <label class="field">Name<input name="name" required></label>
          <label class="field">Tool pattern <span class="hint">upstream/tool, * matches anything, e.g. crm/get*</span><input name="tool_pattern" required spellcheck="false"></label>
          <label class="field">Effect<select name="effect"><option value="allow">Allow</option><option value="deny">Deny</option></select></label>
          <label class="field">Agent<select name="agent_id"><option value="">All agents</option>${agentOpts}</select></label>
          <label class="field">Human approval<select name="approval"><option value="risk">For write and delete tools</option><option value="always">For every call</option><option value="never">Never</option></select></label>
          <label class="field">Calls per minute <span class="hint">leave empty for no limit</span><input name="rate_limit_per_min" type="number" min="1" inputmode="numeric"></label>
          <label class="field">Priority<input name="priority" type="number" value="100" inputmode="numeric"></label>
          <label class="field">Parameter schema <span class="hint">JSON Schema the arguments must match, optional</span><textarea name="param_schema" spellcheck="false"></textarea></label>
          <button class="btn btn--primary">Create rule</button>
        </form></details>
      <details class="form-block"><summary>Register an agent</summary>
        <form class="form" id="agent-form">
          <label class="field">Agent id <span class="hint">lowercase letters, digits, - and _</span><input name="id" required pattern="[a-z0-9][a-z0-9_\\-]{1,62}" spellcheck="false"></label>
          <label class="field">Display name<input name="name"></label>
          <label class="field">Capabilities <span class="hint">space separated, e.g. tool:crm/get* tool:docs/*</span><input name="capabilities" spellcheck="false"></label>
          <label class="field">Longest token life in seconds<input name="max_token_ttl" type="number" value="300" min="10" max="3600" inputmode="numeric"></label>
          <label class="field">Token spend cap per hour <span class="hint">leave empty for no cap</span><input name="spend_cap_per_hour" type="number" min="1" inputmode="numeric"></label>
          <button class="btn btn--primary">Create agent</button>
          ${lastSecret ? `<div class="secret">${esc(lastSecret)}</div>` : ''}
        </form></details>
      <details class="form-block"><summary>Register a tool server</summary>
        <form class="form" id="upstream-form">
          <label class="field">Server id <span class="hint">lowercase letters, digits and -</span><input name="id" required pattern="[a-z0-9][a-z0-9\\-]{0,31}" spellcheck="false"></label>
          <label class="field">Name<input name="name"></label>
          <label class="field">Protocol<select name="kind"><option value="mcp">MCP (Streamable HTTP)</option><option value="rest">REST (OpenAPI)</option><option value="grpc">gRPC</option></select></label>
          <label class="field">Endpoint <span class="hint">a URL for MCP and REST, host:port for gRPC</span><input name="endpoint" required spellcheck="false"></label>
          <label class="field">Config <span class="hint">JSON: REST {"openapi": "/openapi.json"}, gRPC {"proto": "…", "service": "pkg.Service"}</span><textarea name="config" spellcheck="false"></textarea></label>
          <label class="field">Credential variable <span class="hint">environment variable holding its Authorization header, optional</span><input name="auth_env" spellcheck="false"></label>
          <button class="btn btn--primary">Register tool server</button>
        </form></details>
      </div>`;
  }
  el.innerHTML = html;
  updateMetrics();
}

$('#inspector').addEventListener('change', (e) => {
  const t = e.target;
  if (t.dataset.policyToggle)
    act(() => api(`/policies/${t.dataset.policyToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Rule enabled' : 'Rule disabled');
  if (t.dataset.agentToggle)
    act(() => api(`/agents/${t.dataset.agentToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Agent enabled' : 'Agent disabled and its tokens revoked');
  if (t.dataset.upstreamToggle)
    act(() => api(`/upstreams/${t.dataset.upstreamToggle}`, { method: 'PATCH', body: { enabled: t.checked } }), t.checked ? 'Tool server enabled' : 'Tool server disabled');
});

$('#inspector').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.revoke) act(() => api(`/tokens/${b.dataset.revoke}/revoke`, { method: 'POST' }), 'Token revoked');
  if (b.dataset.revokeAll) act(() => api(`/agents/${b.dataset.revokeAll}/revoke-tokens`, { method: 'POST' }), (r) => `Revoked ${plural(r.revoked, 'token')}`);
  if (b.dataset.rotate && confirm('Rotate this secret? The agent needs the new secret, and its live tokens are revoked now.')) {
    api(`/agents/${b.dataset.rotate}/rotate-secret`, { method: 'POST' })
      .then(async (r) => {
        await refresh();
        lastSecret = r.client_secret;
        renderInspector();
      })
      .catch((err) => toast(err.message, 'deny'));
  }
  if (b.dataset.refresh) act(() => api(`/upstreams/${b.dataset.refresh}/refresh`, { method: 'POST' }), (r) => `Found ${plural(r.tools, 'tool')}`);
  if (b.dataset.policyDelete && confirm('Delete this rule? Calls it allowed fall back to default deny.'))
    act(() => api(`/policies/${b.dataset.policyDelete}`, { method: 'DELETE' }), 'Rule deleted');
});

function jsonField(raw, label) {
  if (!raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(`${label} is not valid JSON. Check its brackets and quotes.`);
  }
}

$('#inspector').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = Object.fromEntries(new FormData(e.target));
  try {
    if (e.target.id === 'policy-form') {
      const schema = jsonField(f.param_schema, 'The parameter schema');
      act(
        () =>
          api('/policies', {
            method: 'POST',
            body: {
              name: f.name,
              tool_pattern: f.tool_pattern,
              effect: f.effect,
              agent_id: f.agent_id || null,
              approval: f.approval,
              rate_limit_per_min: f.rate_limit_per_min ? Number(f.rate_limit_per_min) : null,
              priority: Number(f.priority || 100),
              param_schema: schema,
            },
          }),
        'Rule created',
      );
    } else if (e.target.id === 'agent-form') {
      api('/agents', {
        method: 'POST',
        body: {
          id: f.id,
          name: f.name || f.id,
          capabilities: f.capabilities.split(/\s+/).filter(Boolean),
          max_token_ttl: Number(f.max_token_ttl),
          spend_cap_per_hour: f.spend_cap_per_hour ? Number(f.spend_cap_per_hour) : null,
        },
      })
        .then(async (r) => {
          await refresh();
          lastSecret = `${r.id}: ${r.client_secret}`;
          renderInspector();
          $('#agent-form')?.closest('details')?.setAttribute('open', '');
        })
        .catch((err) => toast(err.message, 'deny'));
    } else if (e.target.id === 'upstream-form') {
      const config = jsonField(f.config, 'The config') ?? {};
      act(
        () => api('/upstreams', { method: 'POST', body: { id: f.id, name: f.name || f.id, kind: f.kind, endpoint: f.endpoint, config, auth_env: f.auth_env || null } }),
        (r) => (r.discovery_error ? `Registered, but its tool list failed: ${r.discovery_error}` : `Registered with ${plural(r.tools, 'tool')}`),
      );
    }
  } catch (err) {
    toast(err.message, 'deny');
  }
});

// ---------- Top bar actions ----------
$('#kill').addEventListener('click', () => {
  const engage = !killed();
  if (engage && !confirm('Engage the kill switch? Every live token is revoked, every waiting call is refused, in-flight calls are cut, and nothing runs until you release it.')) return;
  act(
    () => api('/kill-switch', { method: 'POST', body: { engaged: engage } }),
    (r) => (engage ? `Kill switch engaged: ${plural(r.revoked, 'token')} revoked, ${plural(r.cancelled, 'waiting call')} refused` : 'Kill switch released'),
  );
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
  if (selected.kind === 'agent') await loadRadius();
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
          else if (event === 'config' || event === 'approval') scheduleRefresh();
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
    for (const s of state.stats) toolStats.set(toolKey(s.upstream_id, s.tool), { calls: s.calls, latency: s.avg_latency_ms });
    const { entries } = await api('/audit?limit=150');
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
