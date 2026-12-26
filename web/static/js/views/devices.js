// Devices: the Overview section listing the computers that report their own problems (EndPlot on
// a Mac), what each one saw and whether pathwatch saw it too. Adding a device shows its key once.
import { h, clear, fmtAgo, fmtDateTime, fmtDuration, fmtHM, plural } from '../util.js';
import { api, serverNow } from '../api.js';
import { panel, confirmDialog } from '../ui.js';

const SHOWN = 3; // problems per device before "Show all"
const LAYER = { system: 'Computer', wifi: 'Wi-Fi', gateway: 'Router', internet: 'Internet', dns: 'DNS', http: 'HTTPS' };
const AWAY = { asleep: 'asleep', paused: 'paused', 'not running': 'not running' };

/** "14:02" today, with the date before that */
function when(ts, now) {
  return new Date(ts).toDateString() === new Date(now).toDateString() ? fmtHM(ts) : fmtDateTime(ts).replace(/:\d\d$/, '');
}

function problemRow(p, d, now) {
  const open = p.ended_at == null;
  const lasted = open
    ? (d.heard ? 'now, for ' + fmtDuration(now - p.started_at) : 'not over when last heard')
    : fmtDuration(p.ended_at - p.started_at);
  const headline = p.headline || (p.kind === 'brief' ? 'Brief dropout' : 'Outage, cause unknown');
  return h('li', { class: 'dev-problem' + (open && d.heard ? ' open' : '') },
    h('span', { class: 'dev-when' }, when(p.started_at, now), h('span', { class: 'muted' }, lasted)),
    h('div', { class: 'dev-what' },
      h('div', null, h('span', { class: 'diag-where' }, LAYER[p.layer] || 'Unknown'), ' ', headline,
        p.status === 'suspect' ? h('span', { class: 'muted' }, ' (likely cause)') : null),
      h('div', { class: 'dev-note ' + p.seen }, p.note, p.target_id != null ? [' ', h('a', { href: targetHref(p, now) }, 'Show')] : null)));
}
function targetHref(p, now) {
  const from = p.started_at - 15 * 60e3, to = Math.min(now, (p.ended_at || now) + 15 * 60e3);
  return `#/target/${p.target_id}?from=${from}&to=${to}`;
}

/** what the device is doing, in a few words */
function state(d, now) {
  if (!d.last_report) return 'waiting for its first report';
  const heard = 'heard from ' + fmtAgo(d.last_report, now);
  const open = d.problems.filter((p) => p.ended_at == null).length;
  const gap = d.gaps.find((g) => g.ended_at == null);
  if (!d.heard) return (gap && AWAY[gap.reason] ? AWAY[gap.reason] + ', ' : '') + heard;
  if (open) return plural(open, 'problem') + ' now, ' + heard;
  return 'no problems now, ' + heard;
}

function deviceRow(d, now, { remove, showAll }) {
  const open = d.heard && d.problems.some((p) => p.ended_at == null);
  return h('section', { class: 'dev' },
    h('header', { class: 'dev-head' },
      h('span', { class: 'pill ' + (open ? 'warn' : d.heard ? 'ok' : '') }, d.name),
      h('span', { class: 'muted small' }, state(d, now)),
      h('span', { class: 'grow' }),
      h('button', { type: 'button', class: 'btn sm', 'aria-label': 'Remove ' + d.name, onclick: () => remove(d) }, 'Remove')),
    d.problems.length
      ? h('ul', { class: 'dev-list' }, d.problems.slice(0, SHOWN).map((p) => problemRow(p, d, now)))
      : d.last_report ? h('p', { class: 'muted small dev-none' }, 'No problems in the last 7 days.') : null,
    d.problems.length > SHOWN
      ? h('button', { type: 'button', class: 'btn sm', onclick: () => showAll(d) }, 'Show all ' + d.problems.length)
      : null);
}

function openAllDialog(d) {
  const now = serverNow();
  const dlg = h('dialog', { class: 'wide', 'aria-label': 'Problems on ' + d.name },
    h('form', { method: 'dialog', class: 'dlg-body' },
      h('div', { class: 'dlg-title' }, h('h3', null, 'Problems on ' + d.name)),
      h('p', { class: 'hint' }, 'The newest 20 of the last 7 days. "Only ' + d.name + ' saw this" means pathwatch was measuring at the time and its targets were fine.'),
      h('ul', { class: 'dev-list' }, d.problems.map((p) => problemRow(p, d, now))),
      h('div', { class: 'actions sticky' }, h('button', { class: 'btn primary', value: 'close' }, 'Close'))));
  dlg.addEventListener('click', (e) => { if (e.target.closest('a')) dlg.close(); });
  dlg.addEventListener('close', () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.showModal();
}

/** Asks for a name, creates the device, then shows its key: the only time it can be seen. */
function openAddDialog(onDone) {
  const err = h('div', { class: 'form-error', hidden: true, role: 'alert' });
  const name = h('input', { type: 'text', id: 'dev-name', maxlength: 60, required: true, placeholder: 'MacBook', autocomplete: 'off' });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, 'Add device');
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault();
    submit.disabled = true; err.hidden = true;
    try { showKey(await api.createDevice(name.value)); onDone(); } catch (x) { err.textContent = x.message; err.hidden = false; submit.disabled = false; }
  } },
  h('h3', null, 'Add device'),
  h('p', null, 'A device tells pathwatch about the network problems it has. Today that is the EndPlot app on a Mac.'),
  err,
  h('div', { class: 'field' }, h('label', { for: 'dev-name' }, 'Name'), name),
  h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'), submit));
  const dlg = h('dialog', { 'aria-label': 'Add device' }, form);

  function showKey(d) {
    const text = '"pathwatch": {\n  "url": ' + JSON.stringify(location.origin) + ',\n  "key": ' + JSON.stringify(d.key) + '\n}';
    const box = h('textarea', { class: 'dev-key', readonly: true, rows: 4, 'aria-label': 'Settings for config.json', onfocus: () => box.select() });
    box.value = text;
    const copy = h('button', { class: 'btn', type: 'button', onclick: async () => {
      box.focus(); box.select();
      let ok = false;
      // the clipboard API needs HTTPS or localhost, which a server on the home network often is not
      try { await navigator.clipboard.writeText(text); ok = true; } catch (e) { ok = document.execCommand('copy'); }
      copy.textContent = ok ? 'Copied' : 'Press Ctrl/⌘ C';
    } }, 'Copy');
    const local = /^(localhost|127\.|\[::1\])/.test(location.host);
    clear(dlg).append(h('form', { method: 'dialog' },
      h('h3', null, d.name + ' is ready to connect'),
      h('p', null, 'In EndPlot on that Mac, open the config file and add this. The key is shown only now.'),
      box,
      h('p', { class: 'hint' }, 'EndPlot also needs home_gateway_mac in that file, so it only reports when it is at home.',
        local ? ' Replace the address with one that works from that Mac.' : ''),
      h('div', { class: 'actions' }, copy, h('button', { class: 'btn primary', value: 'close' }, 'Done'))));
    copy.focus();
  }
  dlg.addEventListener('close', () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.showModal();
}

/** The section: { el, load(), destroy() }. */
export function devicesPanel() {
  const add = h('button', { type: 'button', class: 'btn sm', onclick: () => openAddDialog(load) }, '+ Add device');
  const p = panel('Devices', { actions: add });
  let busy = false, destroyed = false;
  p.showLoading();

  async function remove(d) {
    const ok = await confirmDialog({ title: 'Remove device?', message: `Remove "${d.name}" and the problems it reported? Its key stops working.`, confirmLabel: 'Remove', danger: true });
    if (!ok) return;
    try { await api.deleteDevice(d.id); } catch (e) { alert(e.message); }
    load();
  }
  async function load() {
    if (busy || destroyed) return;
    busy = true;
    try {
      const r = await api.devices({ quiet: true });
      if (destroyed) return;
      const now = serverNow();
      const list = (r && r.devices) || [];
      p.clearStale();
      clear(p.content).append(...(list.length
        ? list.map((d) => deviceRow(d, now, { remove, showAll: openAllDialog }))
        : [h('p', { class: 'muted small dev-none' }, 'No devices yet. EndPlot on a Mac can report its problems here, so you can tell whether it was that Mac or the network.')]));
      p.showContent();
    } catch (e) {
      p.showError(e.message);
    } finally { busy = false; }
  }
  return { el: p.el, load: () => { if (!p.content.contains(document.activeElement)) load(); }, destroy() { destroyed = true; } };
}
