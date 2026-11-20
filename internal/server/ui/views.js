// SPDX-License-Identifier: Apache-2.0. Copyright 2026 Stefanos Flokos.
// The pages that are not the page of one record: the overview with the next step, the lists, the decisions, what is open, the
// calculation, the report, the diagram, the iterations and the files.

import { h, put, clear, plural, debounce, ask, toast, api, plainText, chip, short, firstSentence, upper, when, mod } from './lib.js';
import { icon, KIND_ICON } from './icons.js';
import { S, rec, nameOf, kindName, kindsName, kindTitle, kindOfId, workflow, recordAt } from './data.js';
import { choice } from './form.js';
import { hrefOf, diagnostics, diagnostic, said, diff, effects, conflicts, crumbs, empty, notFound, opened, OPEN_TITLES, noAdvice } from './parts.js';
import { signIteration } from './sign.js';
import { picture, show, opens, pathSwitch, fitSwitch } from './pictures.js';
import { linkButton } from './editor.js';

// ---- doing what a step of the path asks ---------------------------------------------------------------------------------------------
export async function act(action, ui) {
  if (action.go) { ui.go(...action.go); return; }
  if (action.generate) {
    const env = await api('/api/generate?what=' + action.generate, { method: 'POST', body: {} });
    await ui.refresh();
    // what the command said, without the advice that is about the command line
    const raw = (env.text || '').trim();
    let said = noAdvice(raw).split('\n').map((l) => l.trim()).filter(Boolean).join('\n');
    const nothing = /^nothing/i.test(raw) || (env.result || {}).wrote === false; // the command wrote nothing: that is a warning, and not a success
    if (action.generate === 'assets' && /already exists/.test(raw)) said = 'The assets are written already, so nothing was changed.';
    toast(said || (env.ok ? 'Done.' : (env.diagnostics[0] || {}).message || 'It did not work.'), !env.ok ? 'err' : nothing ? 'warn' : 'ok');
    return;
  }
  if (action.finalize) await finalizeDialog(ui);
}

async function finalizeDialog(ui) {
  const assessors = ((S.exp.project || {}).assessors || []).join(', ');
  const note = h('textarea', { rows: 2, 'aria-label': 'What this iteration was', placeholder: 'What this iteration was, in a sentence' });
  const by = h('input', { type: 'text', 'aria-label': 'Who closes it', placeholder: assessors || 'Names, separated by commas' });
  const out = h('div', {});
  const body = h('div', {}, h('div', { class: 'field' }, h('div', { class: 'flabel' }, h('label', { text: 'Note' })), note),
    h('div', { class: 'field' }, h('div', { class: 'flabel' }, h('label', { text: 'By' })), by, h('p', { class: 'doc', text: 'Leave it empty to use the assessors of project.yaml.' })), out);
  const payload = () => ({ note: note.value.trim(), by: by.value.split(',').map((s) => s.trim()).filter(Boolean) });
  body.append(h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', onclick: async () => {
    const env = await api('/api/finalize?dry=1', { method: 'POST', body: payload() });
    clear(out);
    put(out, env.ok ? h('div', { class: 'alert ok', text: 'This is what would be closed:' }) : h('div', { class: 'alert warn', text: 'It cannot be closed yet:' }), said(env), diagnostics((env.diagnostics || []).slice(0, 10)));
  } }, 'Preview')));
  if (!(await ask({ title: 'Close the iteration', body, ok: 'Close iteration' }))) return;
  const env = await api('/api/finalize', { method: 'POST', body: payload() });
  await ui.refresh();
  if (env.ok) toast('Iteration closed.');
  else await ask({ title: 'The iteration was not closed', noCancel: true, body: h('div', {}, said(env), diagnostics((env.diagnostics || []).slice(0, 10))) });
}

// errorsCard lists the errors of the project for a page that cannot do its work while there are any: what waits for them, the first
// few errors with a link to where each one is, and a link to the overview for the rest.
function errorsCard(errors, waits) {
  return h('div', { class: 'card errors' }, h('h2', {}, icon('alert', 18), ' ' + plural(errors.length, 'error') + ' to fix first'),
    h('p', { class: 'muted', text: waits + ' Fix the errors in the files: each one says where it is. The page follows within a few seconds.' }),
    diagnostics(errors.slice(0, 5)),
    errors.length > 5 ? h('p', { class: 'muted small' }, '… and ' + (errors.length - 5) + ' more on the ', h('a', { href: '#/', text: 'overview' }), '.') : null);
}

// errorHref is where the first error can be fixed: the page of the record it is in, or the files page for a plain file.
function errorHref(d) {
  const at = d && d.file ? recordAt(d.file, d.line || 1) : null;
  if (at) return hrefOf('kind', at.kind, at.id);
  return d && ['assess.yaml', 'project.yaml', 'policy.yaml'].includes(d.file) ? '#/files' : '';
}

// ---- the overview ---------------------------------------------------------------------------------------------------------------------
function actionButton(a, ui) {
  const b = h('button', { class: 'btn ' + (a.primary ? 'primary' : ''), type: 'button', onclick: () => {
    b.disabled = true;
    b.textContent = a.go ? a.label : 'Working…';
    act(a, ui).finally(() => { b.disabled = false; b.textContent = a.label; });
  } }, a.label);
  return b;
}

export function overview(ui) {
  const exp = S.exp, p = exp.project || {};
  const results = exp.results;
  const errors = S.diag.filter((d) => d.severity === 'error');
  const path = workflow();
  const next = path.find((s) => s.state === 'now');
  const page = h('div', { class: 'page' });
  page.append(h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: p.name || 'Project' }), p.description ? h('p', { class: 'muted', text: p.description }) : null)));

  if (errors.length) {
    page.append(h('div', { class: 'card errors' }, h('h2', {}, icon('alert', 18), ' ' + plural(errors.length, 'error') + ' to fix first'),
      h('p', { class: 'muted', text: 'The calculation waits for them. Each one says where it is in the files.' }), diagnostics(errors.slice(0, 5)),
      errors.length > 5 ? h('p', { class: 'muted small', text: '… and ' + (errors.length - 5) + ' more below.' }) : null));
  }

  const left = h('div', { class: 'stack' });
  if (errors.length) { // the errors come first: what they touch is not calculated, and a report waits for them
    const href = errorHref(errors[0]);
    left.append(h('div', { class: 'card next' }, h('div', { class: 'label', text: 'Next step' }), h('h2', { text: 'Fix ' + plural(errors.length, 'error') }),
      h('p', { class: 'muted', text: 'A threat scenario that uses a record with an error is not calculated, and the report waits for the project to have none. Each error above says where it is.' }),
      href ? h('div', { class: 'row' }, h('a', { class: 'btn primary', href }, 'Open the first one')) : null));
  } else if (next) {
    left.append(h('div', { class: 'card next' }, h('div', { class: 'label', text: 'Next step, ' + next.n + ' of ' + path.length }),
      h('h2', { text: next.title }), h('p', { class: 'muted', text: next.text }),
      next.action ? h('div', { class: 'row' }, actionButton(Object.assign({}, next.action, { primary: true }), ui)) : h('p', { class: 'muted small', text: 'Finish the steps before it first.' })));
  } else {
    left.append(h('div', { class: 'card next done' }, h('div', { class: 'label', text: 'All seven steps are done' }), h('h2', {}, icon('checkCircle', 22), ' The assessment is closed'),
      h('p', { class: 'muted', text: 'Nothing is open and the last iteration is up to date. Open the report to share it.' }), h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#/report' }, 'Open the report'))));
  }
  left.append(h('div', { class: 'card' }, h('h2', { text: 'Your path' }), h('ol', { class: 'path' }, path.map((s) =>
    h('li', { class: s.state }, h('span', { class: 'num ' + s.state }, s.state === 'done' ? icon('check', 13) : s.n),
      h('div', { class: 'ptext' }, h('strong', { text: s.title }), h('div', { class: 'muted small', text: s.text })),
      s.action && s.state !== 'now' ? h('span', { class: 'pact' }, actionButton(Object.assign({}, s.action, { primary: false }), ui)) : null)))));

  const right = h('div', { class: 'stack' });
  if (results && S.threats.size) {
    const count = (which) => [1, 2, 3, 4, 5].map((n) => [...S.threats.values()].filter((t) => t.risk && t.risk[which] === n).length);
    const before = count('base'), after = count('residual');
    right.append(h('div', { class: 'card' }, h('h2', { text: 'Risk' }),
      h('div', { class: 'row', style: 'margin-bottom: 12px' }, h('span', { class: 'muted', text: 'The item' }), chip(results.item.base, 'Risk of the item before the controls'), h('span', { class: 'faint', text: '→' }), chip(results.item.residual, 'Risk of the item with the controls')),
      h('div', { class: 'bars' }, [0, 1, 2, 3, 4].map((i) => h('div', { class: 'col' }, chip(i + 1), h('div', { class: 'n', title: 'Before the controls', text: before[i] }), h('div', { class: 'n2', title: 'With the controls', text: after[i] })))),
      h('div', { class: 'legend small muted' }, h('span', { text: 'Upper number: before the controls' }), h('span', { text: 'Lower: with them' })),
      h('p', { class: 'muted small', text: plural(S.threats.size, 'threat scenario') + ', one risk each.' })));
  }
  const open = S.open.length;
  right.append(h('div', { class: 'card' }, h('h2', { text: 'What needs you' }),
    open ? h('p', {}, h('strong', { text: plural(open, 'item') }), ' open. ', h('a', { href: '#/open', text: 'See them' }))
      : h('p', { class: 'muted', text: results ? 'Nothing is open.' : errors.length ? 'The errors come first. What is open is worked out once there are none.' : 'Nothing yet.' }),
    S.diag.filter((d) => d.severity !== 'error').length ? h('p', { class: 'muted small', text: plural(S.diag.filter((d) => d.severity !== 'error').length, 'warning') + ' in the files.' }) : null));
  const its = exp.iterations || [];
  if (its.length) {
    const last = its[its.length - 1];
    right.append(h('div', { class: 'card' }, h('h2', { text: 'Last iteration' }), h('p', {}, h('strong', { text: 'Number ' + last.number }), h('span', { class: 'muted', text: ', closed ' + when(last.date) })),
      h('a', { href: '#/iterations', text: 'See the iterations' })));
  }
  const facts = h('dl', { class: 'facts' });
  const add = (k, v) => { if (v) facts.append(h('dt', { text: k }), h('dd', { text: v })); };
  const item = (S.of.item || [])[0];
  add('Item', item ? nameOf('item', item.id) : '');
  add('Standards', (p.standards || []).join(', '));
  add('Assessors', (p.assessors || []).join(', '));
  add('Date', p.date);
  if (facts.children.length) right.append(h('div', { class: 'card' }, h('h2', { text: 'Project' }), facts));

  page.append(h('div', { class: 'cols2' }, left, right));
  const warnings = S.diag.filter((d) => d.severity !== 'error');
  if (warnings.length) page.append(h('div', { class: 'card' }, h('h2', { text: 'Warnings' }), diagnostics(warnings.slice(0, 20)), warnings.length > 20 ? h('p', { class: 'muted small', text: '… and ' + (warnings.length - 20) + ' more. Run assess validate for the whole list.' }) : null));
  return page;
}

// ---- lists ------------------------------------------------------------------------------------------------------------------------------
const initial = { Confidentiality: 'C', Integrity: 'I', Availability: 'A', Authenticity: 'Au', 'Non Repudiation': 'NR' };

// details is the one thing about a record that is worth seeing in a list, besides its name.
function details(kind, r) {
  const a = r.attributes || {};
  if (kind === 'risk') return h('span', { class: 'row tight' }, chip(a.base, 'Before the controls'), h('span', { class: 'faint', text: '→' }), chip(a.residual, 'With the controls'),
    a.treatment ? h('span', { class: 'tag', text: a.treatment }) : h('span', { class: 'tag warn', text: 'Undecided' }));
  if (kind === 'threat') { const t = S.threats.get(r.id); return t && t.risk ? h('span', { class: 'row tight' }, chip(t.risk.base), h('span', { class: 'faint', text: '→' }), chip(t.risk.residual)) : h('span', { class: 'faint small', text: 'Not calculated' }); }
  if (kind === 'asset') return h('span', { class: 'row tight' }, [].concat(a.properties || []).map((p) => h('span', { class: 'tag', title: p, text: initial[p] || p })));
  if (kind === 'step' && a.potential) return h('span', { class: 'mono small muted', text: ['time', 'expertise', 'knowledge', 'window', 'equipment'].map((k) => a.potential[k] || '–').join(' ') });
  return h('span', { class: 'muted small clamp', text: firstSentence(a.description) });
}

// the name of the record that a record is written inside
const parentName = (kind, r) => { const k = r.parent && kindOfId(r.parent, (S.kinds[kind] || {}).parents); return k ? nameOf(k, r.parent) : r.parent || ''; };

// sortable makes the heads of a table that sort it. A head is [key, text] or [key, text, -1]: a head with a key is a button, and -1
// says that it sorts from the highest first, as a risk value is wanted. state keeps the key and the direction, and draw is called after
// a click. order sorts a list by the key of the moment, with value(row, key) as the thing to compare, and mark shows the direction.
function sortable(heads, state, draw) {
  const th = heads.map(([key, text, first]) => h('th', { 'aria-sort': 'none' }, key ? h('button', { type: 'button', class: 'sort', onclick: () => {
    state.dir = state.sort === key ? -state.dir : first || 1;
    state.sort = key;
    draw();
  } }, text, h('span', { class: 'arrow' })) : text));
  const mark = () => th.forEach((el, i) => { const key = heads[i][0]; el.setAttribute('aria-sort', key && key === state.sort ? (state.dir > 0 ? 'ascending' : 'descending') : 'none'); });
  const order = (list, value) => {
    mark();
    if (!state.sort) return list;
    return [...list].sort((a, b) => { const x = value(a, state.sort), y = value(b, state.sort); return (x < y ? -1 : x > y ? 1 : 0) * state.dir; });
  };
  return { th, order };
}

// a value that is not there sorts below every number
const num = (v) => (typeof v === 'number' ? v : -1);
const LEVEL_RANK = { 'Very Low': 1, Low: 2, Medium: 3, High: 4 };

const sortValue = (kind, r, key) => {
  const a = r.attributes || {};
  if (key === 'name') return (a.name || r.id).toLowerCase();
  if (key === 'risk') { const t = S.threats.get(r.id); return kind === 'risk' ? (a.base || 0) : t && t.risk ? t.risk.base || 0 : 0; }
  if (key === 'inside') return parentName(kind, r).toLowerCase();
  return 0;
};

export function list(kind, ui) {
  const info = S.kinds[kind];
  if (!info) return notFound('There is no such kind of record: ' + kind);
  const rows = S.of[kind] || [];
  const state = { sort: '', dir: 1, q: '', only: kind === 'risk' && rows.some((r) => !(r.attributes || {}).treatment) ? 'undecided' : '' };
  const body = h('tbody');
  const count = h('span', { class: 'muted small' });
  const filter = h('input', { class: 'filter', type: 'search', placeholder: 'Filter by name or id', 'aria-label': 'Filter the list', oninput: () => { state.q = filter.value.trim().toLowerCase(); draw(); } });
  const nested = rows.some((r) => r.parent);
  const heads = [['name', 'Name'], [kind === 'risk' || kind === 'threat' ? 'risk' : '', kind === 'risk' || kind === 'threat' ? 'Risk, before → with controls' : 'Details', -1], ...(nested ? [['inside', 'Inside']] : [])];
  const { th, order } = sortable(heads, state, () => draw());

  const draw = () => {
    clear(body);
    let list = rows.filter((r) => {
      const name = ((r.attributes || {}).name || '').toLowerCase();
      if (state.q && !(name.includes(state.q) || r.id.toLowerCase().includes(state.q))) return false;
      if (state.only === 'undecided' && (r.attributes || {}).treatment) return false;
      return true;
    });
    list = order(list, (r, key) => sortValue(kind, r, key));
    for (const r of list) {
      const name = (r.attributes || {}).name || r.id;
      body.append(h('tr', { class: 'row-link', onclick: (e) => { if (!e.target.closest('a')) ui.go('kind', kind, r.id); } },
        h('td', {}, h('a', { class: 'nm', href: hrefOf('kind', kind, r.id), text: name }), h('div', { class: 'faint small mono', text: r.id })),
        h('td', {}, details(kind, r)),
        nested ? h('td', { class: 'muted small', text: parentName(kind, r) }) : null));
    }
    count.textContent = list.length === rows.length ? plural(rows.length, 'record') : list.length + ' of ' + plural(rows.length, 'record');
    if (!list.length) body.append(h('tr', {}, h('td', { colspan: heads.length, class: 'muted center', text: 'Nothing matches.' })));
  };
  draw();

  const page = h('div', { class: 'page' }, crumbs({ text: kindTitle(kind) }),
    h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: kindTitle(kind) }), h('p', { class: 'muted', text: info.doc })),
      h('a', { class: 'btn primary', href: hrefOf('new', kind) }, icon('plus', 15), 'New ' + info.name)));
  if (!rows.length) {
    page.append(h('div', { class: 'card' }, empty(KIND_ICON[kind] || 'circle', 'No ' + kindsName(kind) + ' yet', firstSentence(info.doc) + ' Add the first one.', { label: 'New ' + info.name, href: hrefOf('new', kind) })));
    return page;
  }
  const tools = h('div', { class: 'row', style: 'margin-bottom: 12px' }, filter, count);
  if (kind === 'risk') {
    const undecided = rows.filter((r) => !(r.attributes || {}).treatment).length;
    const seg = choice({ values: ['', 'undecided'], text: (v) => (v ? 'Undecided (' + undecided + ')' : 'All (' + rows.length + ')'), label: 'Which risks', value: state.only, required: true, onChange: () => { state.only = seg.get(); draw(); } });
    tools.append(seg.node, h('a', { class: 'btn', href: '#/decisions' }, 'Decide in a table'));
  }
  page.append(tools, h('div', { class: 'card flush scroll' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, th)), body)));
  return page;
}

// ---- the decisions --------------------------------------------------------------------------------------------------------------------------
// One table for the decision on every risk. A person decides a whole assessment here, and the changes are checked and saved together.
export function decisions(ui) {
  const risks = S.of.risk || [];
  const info = S.kinds.risk;
  const treatments = ((info && info.attributes.find((a) => a.name === 'treatment')) || {}).values || ['Avoid', 'Reduce', 'Share', 'Accept'];
  const page = h('div', { class: 'page wide' }, crumbs({ text: 'Risks', href: hrefOf('kind', 'risk') }, { text: 'Decisions' }));
  page.append(h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Decisions' }),
    h('p', { class: 'muted', text: 'What you do about each risk: avoid it, reduce it, share it or accept it. Changes are checked together and saved together.' }))));
  const errors = S.diag.filter((d) => d.severity === 'error');
  if (errors.length) page.append(errorsCard(errors, 'A decision is saved as long as it adds no error, and the risks of the threat scenarios that use a record with an error are not calculated.'));
  if (!risks.length) {
    page.append(h('div', { class: 'card' }, empty('scale', 'No risks yet', 'assess writes a risk for each threat scenario once it can be calculated.', S.exp.results && S.threats.size ? { label: 'Write the risks', run: () => act({ generate: 'risks' }, ui) } : null)));
    return page;
  }

  const pending = new Map(); // risk id to what changed
  const state = { only: risks.some((r) => !(r.attributes || {}).treatment) ? 'undecided' : '', q: '', type: '', sort: '', dir: 1 };
  const body = h('tbody');
  // the treatment as it is on the page: the one that is chosen and not saved yet, or the one in the file
  const treatmentOf = (r) => { const c = pending.get(r.id) || {}; return c.treatment !== undefined ? c.treatment || '' : (r.attributes || {}).treatment || ''; };
  const { th, order } = sortable([['name', 'Risk'], ['value', 'Value', -1], ['treatment', 'Treatment']], state, () => draw());
  const value = (r, key) => { const a = r.attributes || {}; return key === 'name' ? (a.name || r.id).toLowerCase() : key === 'value' ? (num(a.base) + 1) * 10 + num(a.residual) + 1 : treatmentOf(r); };
  const status = h('div', { 'aria-live': 'polite' });
  const save = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Save');
  let seq = 0;

  // each change expects to find what the page read, so that a decision that someone else made in the meantime is not overwritten
  const changes = () => [...pending.entries()].map(([id, c]) => ({
    op: 'put', kind: 'risk', id, attributes: c,
    was: Object.fromEntries(Object.keys(c).map((k) => [k, (rec('risk', id).attributes || {})[k] === undefined ? null : rec('risk', id).attributes[k]])),
  })).filter((c) => Object.keys(c.attributes).length);
  const clash = (env) => {
    const list = (env.result || {}).conflicts || [];
    if (!list.length) return false;
    clear(status);
    put(status, conflicts(list, { reload: async () => { pending.clear(); ui.setDirty(false); await ui.refresh(); } }));
    return true;
  };
  const check = async () => {
    const mine = ++seq;
    const list = changes();
    clear(status);
    save.disabled = true;
    save.textContent = 'Save';
    if (!list.length) return;
    const env = await api('/api/apply?dry=1', { method: 'POST', body: { apiVersion: S.apiVersion, changes: list } });
    if (mine !== seq) return;
    clear(status);
    if (clash(env)) return;
    if (!env.ok) { status.append(diagnostics((env.diagnostics || []).slice(0, 10))); return; }
    save.textContent = 'Save ' + plural(list.length, 'decision');
    save.disabled = false;
  };
  const checkLater = debounce(check, 350);
  const touch = () => { ui.setDirty(pending.size > 0); clear(status); if (pending.size) status.append(h('p', { class: 'muted small', text: 'Checking…' })); save.disabled = true; recount(); checkLater(); };
  const set = (r, key, value) => {
    const a = r.attributes || {};
    const c = pending.get(r.id) || {};
    if ((value || '') === (a[key] || '')) delete c[key]; else c[key] = value === '' ? null : value;
    if (Object.keys(c).length) pending.set(r.id, c); else pending.delete(r.id);
    touch();
  };

  const draw = () => {
    clear(body);
    const shown = order(risks.filter((r) => {
      const a = r.attributes || {};
      const name = (a.name || '').toLowerCase();
      if (state.q && !(name.includes(state.q) || r.id.toLowerCase().includes(state.q))) return false;
      if (state.type && a.type !== state.type) return false;
      return state.only !== 'undecided' || !treatmentOf(r);
    }), value);
    for (const r of shown) {
      const a = r.attributes || {};
      const t = S.threats.get(r.id);
      const treat = choice({ values: treatments, label: 'Treatment of ' + (a.name || r.id), value: (pending.get(r.id) || {}).treatment !== undefined ? (pending.get(r.id) || {}).treatment : a.treatment, required: false, onChange: () => set(r, 'treatment', treat.get() || '') });
      const why = h('textarea', { rows: 2, placeholder: 'Why this decision', 'aria-label': 'Why this decision for ' + (a.name || r.id), oninput: () => set(r, 'rationale', why.value) });
      why.value = (pending.get(r.id) || {}).rationale !== undefined ? (pending.get(r.id) || {}).rationale || '' : a.rationale || '';
      const wrap = h('div', { hidden: true }, why);
      body.append(h('tr', {},
        h('td', {}, h('a', { class: 'nm', href: hrefOf('kind', 'risk', r.id), text: a.name || r.id }), h('div', { class: 'faint small mono', text: r.id }), linkButton('risk', r)),
        h('td', {}, h('span', { class: 'row tight' }, chip(a.base, 'Before the controls'), h('span', { class: 'faint', text: '→' }), chip(a.residual, 'With the controls'), a.type ? h('span', { class: 'tag', text: a.type }) : null)),
        h('td', {}, treat.node, h('button', { type: 'button', class: 'linkish', title: why.value, onclick: () => { wrap.hidden = !wrap.hidden; if (!wrap.hidden) why.focus(); } }, why.value ? 'Show the reason' : 'Add a reason'), wrap)));
    }
    if (!shown.length) body.append(h('tr', {}, h('td', { colspan: 3, class: 'muted center', text: state.only === 'undecided' ? 'Every risk has a decision.' : 'Nothing matches.' })));
  };
  const undecided = () => risks.filter((r) => !treatmentOf(r)).length;
  const seg = choice({ values: ['', 'undecided'], text: (v) => (v ? 'Undecided (' + undecided() + ')' : 'All (' + risks.length + ')'), label: 'Which risks', value: state.only, required: true, onChange: () => { state.only = seg.get(); draw(); } });
  // the count follows the choices on the page, before they are saved. The row of a risk that was just decided stays until the list is drawn again.
  const recount = () => { const b = seg.node.querySelectorAll('button')[1]; if (b) b.textContent = 'Undecided (' + undecided() + ')'; };
  const type = choice({ values: ['', 'Goal', 'Claim'], text: (v) => (v ? v + 's' : 'All types'), label: 'Which type of risk', value: '', required: true, onChange: () => { state.type = type.get(); draw(); } });
  draw();
  const filter = h('input', { class: 'filter', type: 'search', placeholder: 'Filter by name or id', 'aria-label': 'Filter the risks', oninput: () => { state.q = filter.value.trim().toLowerCase(); draw(); } });

  save.addEventListener('click', async () => {
    const list = changes();
    if (!list.length || save.disabled) return;
    save.disabled = true;
    const env = await api('/api/apply', { method: 'POST', body: { apiVersion: S.apiVersion, changes: list } });
    if (clash(env)) return;
    if (!env.ok) { clear(status); status.append(diagnostics((env.diagnostics || []).slice(0, 10))); return; }
    const back = list.map((c) => ({ op: 'put', kind: 'risk', id: c.id, attributes: c.was, was: c.attributes }));
    pending.clear();
    ui.setDirty(false);
    const news = await ui.refresh();
    toast('Saved ' + plural(list.length, 'decision') + '.', 'ok', { label: 'Undo', run: async () => {
      const undone = await api('/api/apply', { method: 'POST', body: { apiVersion: S.apiVersion, changes: back } });
      await ui.refresh();
      toast(undone.ok ? 'Undone.' : ((undone.result || {}).conflicts || []).length ? 'Someone changed it since. It was not undone.' : 'That could not be undone.', undone.ok ? 'ok' : 'err');
    } });
    opened(news);
  });
  // Ctrl S saves the decisions, for as long as this page is on the screen.
  const keySave = () => save.click();
  window.addEventListener('assess:save', keySave);
  window.addEventListener('assess:leave', () => window.removeEventListener('assess:save', keySave), { once: true });

  page.append(h('div', { class: 'row', style: 'margin-bottom: 12px' }, filter, seg.node, type.node),
    h('div', { class: 'card flush scroll' }, h('table', { class: 't decide' }, h('thead', {}, h('tr', {}, th)), body)),
    h('div', { class: 'sticky' }, status, h('div', { class: 'row' }, save, h('span', { class: 'faint small', text: mod + ' S' }))));
  return page;
}

// ---- what is open --------------------------------------------------------------------------------------------------------------------------

export function openItems(ui) {
  const items = S.open;
  const page = h('div', { class: 'page' }, crumbs({ text: 'Open items' }), h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Open items' }),
    h('p', { class: 'muted', text: 'What is not calculated, what has no decision yet and what the rules found. It is the same list as in the report.' }))));
  const errors = S.diag.filter((d) => d.severity === 'error');
  if (!S.exp.results) page.append(errors.length ? errorsCard(errors, 'The list is worked out once the project has no errors.') : h('div', { class: 'alert warn', text: 'The list is not there yet.' }));
  else if (!items.length) page.append(h('div', { class: 'card' }, empty('checkCircle', 'Nothing is open', 'Every threat scenario is calculated and every risk has its decision.')));
  else page.append(h('div', { class: 'card flush scroll' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['What', 'Where', 'Details'].map((t) => h('th', { text: t })))),
    h('tbody', {}, items.map((it) => h('tr', {},
      h('td', {}, h('span', { class: 'tag info', text: OPEN_TITLES[it.code] || it.code })),
      h('td', {}, it.kind && it.id && rec(it.kind, it.id) ? h('a', { class: 'nm', href: hrefOf('kind', it.kind, it.id), text: nameOf(it.kind, it.id) }) : h('span', { class: 'mono small', text: it.where || '' })),
      h('td', { class: 'muted', text: it.text })))))));
  const write = (title, what, text) => h('div', { class: 'card' }, h('h3', { text: title }), h('p', { class: 'muted small', text }), actionButton({ label: 'Write ' + title.toLowerCase(), generate: what }, ui));
  page.append(h('h2', { class: 'sect', text: 'Let assess write records' }), h('div', { class: 'grid3' },
    write('Assets', 'assets', 'An asset for every element of the architecture, with all five properties. It is written once.'),
    write('Threat scenarios', 'threats', 'One for each asset property that has none. What exists stays as it is.'),
    write('Risks', 'risks', 'The risk of each threat scenario, with its two values. Your decisions stay.')));
  return page;
}

// ---- calculation, report, diagram, iterations, files -----------------------------------------------------------------------------
export function calc() {
  const r = S.exp.results;
  const page = h('div', { class: 'page' }, crumbs({ text: 'Calculation' }), h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Calculation' }),
    h('p', { class: 'muted', text: 'The risk of each threat scenario, before the controls and with them. Open one to see how each number came out.' }))));
  if (!r) {
    const errors = S.diag.filter((d) => d.severity === 'error');
    page.append(errors.length ? errorsCard(errors, 'Nothing is calculated while the project has errors.') : h('div', { class: 'alert warn', text: 'Nothing is calculated yet.' }));
    return page;
  }
  const errs = S.diag.filter((d) => d.severity === 'error');
  if (errs.length) page.append(errorsCard(errs, 'The threat scenarios that use a record with an error are not calculated. The others are.'));
  page.append(h('div', { class: 'card' }, h('div', { class: 'row' }, h('strong', { text: 'The item' }), chip(r.item.base, 'Before the controls'), h('span', { class: 'muted', text: 'before, decided by' }),
    r.item.baseBy ? h('a', { href: hrefOf('kind', 'threat', r.item.baseBy), class: 'cp link', text: nameOf('threat', r.item.baseBy) || r.item.baseBy }) : null,
    chip(r.item.residual, 'With the controls'), h('span', { class: 'muted', text: 'with the controls' }))));
  // The table sorts by any column, the risk values from the highest first, and filters by a word and by the type of the risk.
  const state = { sort: '', dir: 1, q: '', type: '' };
  const body = h('tbody');
  const count = h('span', { class: 'muted small' });
  const { th, order } = sortable([['name', 'Threat scenario'], ['base', 'Before', -1], ['residual', 'With controls', -1], ['type', 'Type'], ['feasibility', 'Feasibility', -1]], state, () => draw());
  const risk = (t, which) => num(t.risk && t.risk[which]) + 1;
  const level = (t, which) => LEVEL_RANK[t[which] && t[which].level] || 0;
  const value = (t, key) => key === 'name' ? (t.name || t.threat).toLowerCase()
    : key === 'base' ? risk(t, 'base') * 10 + risk(t, 'residual') // a tie goes to the higher value with the controls
      : key === 'residual' ? risk(t, 'residual') * 10 + risk(t, 'base')
        : key === 'type' ? (t.risk && t.risk.type) || ''
          : level(t, 'base') * 10 + level(t, 'residual');
  const draw = () => {
    clear(body);
    const list = order(r.threats.filter((t) => (!state.q || (t.name || '').toLowerCase().includes(state.q) || t.threat.toLowerCase().includes(state.q)) &&
      (!state.type || (t.risk && t.risk.type) === state.type)), value);
    for (const t of list) {
      body.append(h('tr', {},
        h('td', {}, h('a', { class: 'nm', href: hrefOf('calc', t.threat), text: t.name || t.threat }), h('div', { class: 'faint small mono', text: t.threat })),
        h('td', {}, chip(t.risk && t.risk.base, 'Before the controls')), h('td', {}, chip(t.risk && t.risk.residual, 'With the controls')),
        h('td', { text: (t.risk && t.risk.type) || '' }),
        h('td', { class: 'small', text: (t.base && t.base.level ? t.base.level : '–') + ' → ' + (t.residual && t.residual.level ? t.residual.level : '–') })));
    }
    if (!list.length) body.append(h('tr', {}, h('td', { colspan: 5, class: 'muted center', text: 'Nothing matches.' })));
    count.textContent = list.length === r.threats.length ? plural(list.length, 'threat scenario') : list.length + ' of ' + plural(r.threats.length, 'threat scenario');
  };
  draw();
  const filter = h('input', { class: 'filter', type: 'search', placeholder: 'Filter by name or id', 'aria-label': 'Filter the threat scenarios', oninput: () => { state.q = filter.value.trim().toLowerCase(); draw(); } });
  const type = choice({ values: ['', 'Goal', 'Claim'], text: (v) => (v ? v + 's' : 'All types'), label: 'Which type of risk', value: '', required: true, onChange: () => { state.type = type.get(); draw(); } });
  page.append(h('div', { class: 'row', style: 'margin-bottom: 12px' }, filter, type.node, count),
    h('div', { class: 'card flush scroll' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, th)), body)));
  return page;
}

export function explain(id) {
  const pre = h('pre', { class: 'plain', text: 'Loading…' });
  plainText('/api/explain-text?id=' + encodeURIComponent(id)).then((t) => { pre.textContent = t; });
  return h('div', { class: 'page' }, crumbs({ text: 'Calculation', href: '#/calc' }, { text: nameOf('threat', id) }),
    h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('div', { class: 'label', text: 'Worksheet' }), h('h1', { text: nameOf('threat', id) }), h('div', { class: 'idline' }, h('code', { text: id }))),
      rec('threat', id) ? h('a', { class: 'btn', href: hrefOf('kind', 'threat', id) }, 'Open the record') : null, h('a', { class: 'btn', href: hrefOf('diagram', id) }, 'Attack tree')), pre);
}

// The report is shown from the other name of this server (localhost and 127.0.0.1 are different origins for a browser), so the page of
// the report cannot read anything that this page keeps. A sandbox attribute would do the same, but a browser may refuse to load a
// sandboxed frame from the local computer.
const otherHost = () => (location.hostname === 'localhost' ? '127.0.0.1' : 'localhost');
// A content policy cannot name [::1], so at that address the report is not framed, and opens in its own tab on the same name.
const framed = () => location.hostname !== '[::1]';
const reportURL = (more) => location.protocol + '//' + (framed() ? otherHost() : location.hostname) + ':' + location.port + '/report?t=' + encodeURIComponent(S.view) + (more || '');

export function reportView() {
  if (!framed()) {
    return h('div', { class: 'page' }, crumbs({ text: 'Report' }), h('div', { class: 'card' }, empty('page', 'The report opens in its own tab',
      'This address, [::1], cannot show the report inside the page. Use http://127.0.0.1 or http://localhost to see it here.', { label: 'Open the report', run: () => window.open(reportURL(), '_blank', 'noopener') })));
  }
  const frame = h('iframe', { class: 'frame', title: 'The report', src: reportURL('&v=' + Date.now()) });
  const building = h('p', { class: 'muted', role: 'status', text: 'Building the report…' });
  frame.addEventListener('load', () => building.remove());
  return h('div', { class: 'page wide' }, crumbs({ text: 'Report' }), h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Report' }),
    h('p', { class: 'muted', text: 'The same page that assess report writes. It is built from the files when you open it.' })),
    h('button', { class: 'btn', type: 'button', onclick: () => { frame.before(building); frame.src = reportURL('&v=' + Date.now()); } }, 'Build again'),
    h('a', { class: 'btn', target: '_blank', rel: 'noopener', href: reportURL() }, icon('external', 15), 'Open in a new tab')), building, frame);
}

// The diagram page shows one picture at a time. The map of the architecture is the start: the parts only. The reader picks the flow of
// a function or a channel to light it up on the map, the picture with every channel at once, or the attack tree of a threat scenario.
//   #/diagram                   the map
//   #/diagram/all               every channel in one picture
//   #/diagram/flow/<function>   the flow on the map, and its chart
//   #/diagram/channel/<channel> the channel on the map
//   #/diagram/path/<threat>     the easiest path of a threat scenario on the map
//   #/diagram/<threat>          the attack tree (also #/diagram/threat/<threat>)
const DIAGRAM_TEXT = {
  map: 'The parts of the item, inside and outside its boundary. The number on a part that is an asset is the highest risk of its threat scenarios with the controls. Pick the flow of a function, a channel or the easiest path of a threat scenario to light it up. Click a part to open it.',
  path: 'The parts that the steps of the easiest path are carried out on, with the controls, numbered in the order of the attacker, with an arrow from each to the next. The part the threat scenario is about is outlined in red.',
  all: 'Every channel at once, as a rail with a line down to each of its ends. An arrow shows which way data travels in a function flow. The map shows one flow or one channel at a time, which is easier to read.',
  flow: 'The parts that the flow passes are numbered in the order they first take part, and each transfer is an arrow. A dashed arrow goes to the next step where the flow names no channel. Below, the same flow as a chart with a row for each step.',
  channel: 'What the channel connects. An arrow head shows where a transfer of a function flow arrives. The data that travels over it has a dashed outline.',
  threat: 'Read it from left to right, in the order an attacker works, up to the goal on the right. A box needs everything that points into it. A control points into the step it guards: the attacker defeats it, or takes a way around it, which points into the control. The easiest path runs in the colours of the logo, from blue to cyan at the goal. The pill on a step is its attack feasibility on its own.',
};

export function diagramView(b, c, ui) {
  let mode = 'map', id = '';
  if (b === 'all') mode = 'all';
  else if ((b === 'flow' || b === 'channel' || b === 'threat' || b === 'path') && c) { mode = b; id = c; }
  else if (b) { mode = 'threat'; id = b; }

  const fns = (S.of.function || []).filter((r) => [].concat((r.attributes || {}).flow || []).length);
  const pick = h('select', { 'aria-label': 'What to draw', onchange: () => ui.go('diagram', ...(pick.value ? pick.value.split('/') : [])) },
    h('optgroup', { label: 'Architecture' }, h('option', { value: '', text: 'The map of the parts' }), h('option', { value: 'all', text: 'Every channel in one picture' })),
    fns.length ? h('optgroup', { label: 'The flow of a function' }, fns.map((r) => h('option', { value: 'flow/' + r.id, text: nameOf('function', r.id) }))) : null,
    (S.of.channel || []).length ? h('optgroup', { label: 'A channel' }, S.of.channel.map((r) => h('option', { value: 'channel/' + r.id, text: nameOf('channel', r.id) }))) : null,
    S.threats.size ? h('optgroup', { label: 'The easiest path of a threat scenario, on the map' }, [...S.threats.keys()].map((t) => h('option', { value: 'path/' + t, text: nameOf('threat', t) }))) : null,
    S.threats.size ? h('optgroup', { label: 'The attack tree of a threat scenario' }, [...S.threats.keys()].map((t) => h('option', { value: 'threat/' + t, text: nameOf('threat', t) }))) : null);
  pick.value = mode === 'map' ? '' : mode === 'all' ? 'all' : mode + '/' + id;

  const frame = h('div', { class: 'diagram' + (mode === 'all' ? ' light' : '') }, h('div', { class: 'skel', style: 'height: 12rem' }));
  const info = h('div', { class: 'row tight grow', 'aria-live': 'polite' });
  const tools = h('div', { class: 'row tight' });
  const below = h('div', {});
  // the line above the title says what the picture is, with the icon of its kind, as the page of a record does
  const what = { map: ['image', 'Map of the parts'], all: ['image', 'Every channel'], flow: [KIND_ICON.function, 'Flow of a function'], channel: [KIND_ICON.channel, 'Channel on the map'],
    path: [KIND_ICON.threat, 'Easiest path on the map'], threat: [KIND_ICON.threat, 'Attack tree'] }[mode];
  const page = h('div', { class: 'page wide' }, crumbs({ text: 'Diagram' }),
    h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('div', { class: 'kindline' }, icon(what[0], 16), h('span', { text: what[1] })),
      h('h1', { text: mode === 'threat' || mode === 'path' ? nameOf('threat', id) : mode === 'flow' ? nameOf('function', id) : mode === 'channel' ? nameOf('channel', id) : 'Diagram' }),
      h('p', { class: 'muted', text: DIAGRAM_TEXT[mode] })), h('div', { class: 'pickwide' }, pick)),
    h('div', { class: 'row dtools' }, info, tools), frame, below);

  const open = (kind, rid, label) => (rec(kind, rid) ? h('a', { class: 'btn small', href: hrefOf('kind', kind, rid) }, label) : null);
  (async () => {
    if (mode === 'all') {
      clear(frame).append(h('img', { alt: 'Every channel of the architecture in one picture', src: '/diagram.svg?t=' + encodeURIComponent(S.view) + '&v=' + Date.now() }));
      return;
    }
    if (mode === 'threat') {
      // a large tree comes as the part that its easiest paths go through first; the whole of it is a click away
      const put = (svg) => {
        clear(frame).append(svg.nodeName === 'svg' ? opens(svg, ui) : svg);
        frame.scrollLeft = frame.scrollWidth; // the goal is on the right
        return svg;
      };
      const svg = put(await picture('threat=' + encodeURIComponent(id) + '&focus=1'));
      if (svg.nodeName === 'svg') {
        const paths = pathSwitch(frame);
        tools.append(paths);
        const hidden = +(svg.getAttribute('data-hidden') || 0);
        if (hidden) {
          const note = h('span', { class: 'muted small', text: 'The easiest paths and what they could take instead; ' + hidden + (hidden === 1 ? ' more step or control is' : ' more steps and controls are') + ' folded.' });
          let all = null;
          const btn = h('button', { class: 'btn small', type: 'button', 'aria-pressed': 'false', onclick: async () => {
            const on = btn.getAttribute('aria-pressed') !== 'true';
            btn.setAttribute('aria-pressed', String(on));
            btn.textContent = on ? 'Show the focus' : 'Show everything';
            note.hidden = on;
            if (on && !all) all = await picture('threat=' + encodeURIComponent(id));
            put(on ? all : svg);
            const which = paths.querySelector('[aria-pressed="true"]');
            if (which) which.click(); // the same path as before
          } }, 'Show everything');
          info.append(note);
          tools.append(btn);
        }
        tools.append(fitSwitch(frame, false));
      }
      const t = S.threats.get(id);
      if (t && t.risk) info.prepend(h('span', { class: 'muted small', text: 'Risk' }), chip(t.risk.base, 'Risk before the controls'), h('span', { class: 'faint', text: '→' }), chip(t.risk.residual, 'Risk with the controls'));
      info.append(open('threat', id, 'Open the threat scenario'), h('a', { class: 'btn small', href: hrefOf('calc', id) }, 'Worksheet'),
        h('a', { class: 'btn small', href: hrefOf('diagram', 'path', id) }, 'Show on the map'));
      return;
    }
    const svg = await picture('map=1');
    clear(frame).append(svg.nodeName === 'svg' ? opens(svg, ui) : svg);
    if (svg.nodeName !== 'svg') return;
    tools.append(fitSwitch(frame, true));
    if (mode === 'map') return;
    const shown = show(svg, { flow: 'fn:', channel: 'ch:', path: 'ts:' }[mode] + id);
    if (!shown) {
      info.append(h('span', { class: 'muted small', text: { flow: 'This function has no flow yet.', channel: 'This channel is not on the map.', path: 'This threat scenario has no easiest path with the controls yet.' }[mode] }));
      return;
    }
    info.append(h('span', { class: 'muted small', text: shown.text }),
      mode === 'path' ? h('a', { class: 'btn small', href: hrefOf('diagram', id) }, 'Open the attack tree') : open(mode === 'flow' ? 'function' : 'channel', id, mode === 'flow' ? 'Open the function' : 'Open the channel'));
    // the first part that takes part comes into view
    const first = svg.querySelector('.el.on');
    if (first) frame.scrollTop += first.getBoundingClientRect().top - frame.getBoundingClientRect().top - 48;
    if (mode === 'flow') {
      const chart = h('div', { class: 'diagram flowchart' }, h('div', { class: 'skel', style: 'height: 8rem' }));
      below.append(h('h2', { class: 'sect', text: 'The flow as a chart' }), h('p', { class: 'muted small', text: 'One row for each step, from the top down. The columns are the parts it passes. An arrow is a step that sends over a channel to the part where the next step is; a box is a step that stays where it is.' }), chart);
      const f = await picture('function=' + encodeURIComponent(id));
      clear(chart).append(f.nodeName === 'svg' ? opens(f, ui) : f);
    }
  })();
  return page;
}

async function signDialog(it, ui) {
  const prefix = ((S.desc || {}).signing || {}).messagePrefix;
  let name = (it.by || [])[0] || ((S.exp.project || {}).assessors || [])[0] || '';
  let problem = '';
  let made;
  // The dialog opens again with the problem in it, so that a wrong file is said where the person is looking.
  for (;;) {
    const file = h('input', { type: 'file', 'aria-label': 'Your private key' });
    const by = h('input', { type: 'text', 'aria-label': 'Your name', value: name });
    const body = h('div', {},
      problem ? h('div', { class: 'alert err', text: problem }) : null,
      h('p', { class: 'muted', text: 'The page makes the signature here, in your browser, with the key that you choose. The key is not sent to the server and it is not kept. The server gets only the signature and the public key, and assess checks them against the iteration.' }),
      h('div', { class: 'field' }, h('div', { class: 'flabel' }, h('label', { text: 'Your private key' })), file,
        h('p', { class: 'doc', text: 'An ed25519 key in PKCS#8 form without a passphrase. OpenSSL 3 makes one with openssl genpkey -algorithm ed25519. The openssl that comes with macOS may not know that algorithm.' })),
      h('div', { class: 'field' }, h('div', { class: 'flabel' }, h('label', { text: 'Your name' })), by));
    if (!(await ask({ title: 'Sign iteration ' + it.number, body, ok: 'Sign' }))) return;
    name = by.value;
    if (!file.files.length) { problem = 'Choose the file of your private key first.'; continue; }
    try {
      made = await signIteration(await file.files[0].text(), prefix, it.hash);
    } catch (e) {
      problem = e.message;
      continue;
    } finally {
      file.value = '';
    }
    break;
  }
  const env = await api('/api/sign', { method: 'POST', body: { iteration: it.number, by: name.trim(), public: made.public, signature: made.signature } });
  await ui.refresh();
  if (env.ok) toast('Signed iteration ' + it.number + '.');
  else await ask({ title: 'The iteration was not signed', noCancel: true, body: h('div', { class: 'alert err', text: (env.diagnostics[0] || {}).message || 'The signature was not accepted.' }) });
}

export function iterations(ui) {
  const its = S.exp.iterations || [];
  const out = h('div', {});
  const check = h('button', { class: 'btn', type: 'button', onclick: async () => {
    const env = await api('/api/verify');
    clear(out);
    const unchecked = (env.result || {}).unchecked || 0;
    const verdict = !env.ok ? 'Something was changed after an iteration was closed.'
      : 'No iteration was changed after it was closed.' + (unchecked ? ' ' + plural(unchecked, 'signature') + (unchecked === 1 ? ' was' : ' were') + ' not checked, because assess.yaml names no public keys.' : '');
    put(out, h('div', { class: 'alert ' + (env.ok ? (unchecked ? 'info' : 'ok') : 'err'), text: verdict }), said(env), diagnostics((env.diagnostics || []).slice(0, 20)));
  } }, 'Check the chain');
  const page = h('div', { class: 'page' }, crumbs({ text: 'Iterations' }), h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Iterations' }),
    h('p', { class: 'muted', text: 'Each closed iteration holds the treatment decisions of one round. They are linked by hashes, so a later change to one is found. A signature says who stands behind a round.' })), check), out);
  if (!its.length) page.append(h('div', { class: 'card' }, empty('clock', 'No iteration is closed yet', 'Close one when every risk has its decision.')));
  else page.append(h('div', { class: 'card flush scroll' }, h('table', { class: 't' },
    h('thead', {}, h('tr', {}, ['No.', 'Date', 'By', 'Note', 'Decisions', 'Hash', 'Signed by', ''].map((t) => h('th', { text: t })))),
    h('tbody', {}, its.map((i) => h('tr', {}, h('td', { class: 'tnum', text: i.number }), h('td', { class: 'small', text: when(i.date) }), h('td', { text: (i.by || []).join(', ') }),
      h('td', { text: i.note || '' }), h('td', { class: 'tnum', text: Object.keys(i.decisions || {}).length }), h('td', { class: 'mono small', text: short(i.hash) }),
      h('td', {}, (i.signatures || []).length ? (i.signatures || []).map((s) => h('div', { class: 'small', title: s.key, text: s.by })) : h('span', { class: 'faint small', text: 'Not signed' })),
      h('td', {}, h('button', { class: 'btn small', type: 'button', onclick: () => signDialog(i, ui) }, icon('pen', 14), 'Sign…'))))))));
  return page;
}

// ---- the plain files ----------------------------------------------------------------------------------------------------------------
// assess.yaml, project.yaml and the policy are written as a whole. The text is checked in a copy first, as a record is: the errors have
// their place in the file, the lines that change are shown as a diff, and the page says which results would move. A change to a number of
// the policy shows which risks it moves.
let openFile = '';

// offsetOf is where a line and a column of a text start, for putting the caret on an error.
function offsetOf(text, line, column) {
  let at = 0;
  for (let i = 1; i < line; i++) { const n = text.indexOf('\n', at); if (n < 0) break; at = n + 1; }
  return Math.min(text.length, at + Math.max((column || 1) - 1, 0));
}

function fileEditor(name, ui) {
  const info = ((S.desc || {}).files || []).find((f) => f.file === name) || {};
  let was = S.exp.texts[name].hash;
  const original = S.exp.texts[name].text;
  const ta = h('textarea', { class: 'filetext mono', rows: 26, spellcheck: 'false', wrap: 'off', 'aria-label': name, oninput: () => changed() });
  ta.value = original;
  const status = h('div', { 'aria-live': 'polite' });
  const save = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Save');
  const discard = h('button', { class: 'btn', type: 'button', onclick: () => { ui.setDirty(false); ui.render(); } }, 'Discard changes');
  let seq = 0, kept = false;

  const set = () => ({ apiVersion: S.apiVersion, changes: [{ op: 'write', file: name, text: ta.value, was }] });
  // an error has a line and a column of this text. A click puts the caret there.
  const errors = (list) => {
    const f = document.createDocumentFragment();
    for (const d of list) {
      f.append(h('div', { class: 'alert ' + (d.severity === 'error' ? 'err' : 'warn') }, h('span', { class: 'code', text: d.code }), d.message,
        d.line ? h('div', { class: 'where' }, h('button', { type: 'button', class: 'linkish', onclick: () => {
          const at = offsetOf(ta.value, d.line, d.column);
          ta.focus();
          ta.setSelectionRange(at, at);
          ta.scrollTop = Math.max(0, (d.line - 4) * (parseFloat(getComputedStyle(ta).lineHeight) || 20));
        } }, name + ':' + d.line + (d.column ? ':' + d.column : ''))) : null));
    }
    return f;
  };
  const clash = (env) => {
    const list = (env.result || {}).conflicts || [];
    if (!list.length) return false;
    clear(status);
    put(status, conflicts(list, {
      keep: () => { was = list[0].now; kept = true; check(); },
      reload: async () => { ui.setDirty(false); await ui.refresh(); },
    }));
    return true;
  };

  const check = async () => {
    const mine = ++seq;
    clear(status);
    save.disabled = true;
    if (ta.value === original) { ui.setDirty(false); status.append(h('p', { class: 'muted small', text: 'No changes yet.' })); return; }
    const env = await api('/api/apply?dry=1', { method: 'POST', body: set() });
    if (mine !== seq) return;
    clear(status);
    if (clash(env)) return;
    const found = (env.diagnostics || []).filter((d) => d.severity === 'error');
    if (!env.ok) { put(status, found.length ? errors(found.slice(0, 20)) : h('div', { class: 'alert err', text: env.text || 'The file cannot be written.' })); return; }
    const r = env.result || {};
    put(status, h('div', { class: 'alert ok', text: 'The file is valid.' }), effects(r.effects), h('details', { class: 'lines', open: true }, h('summary', { text: 'The lines that change' }), diff(r.diff)));
    save.disabled = false;
  };
  const checkLater = debounce(check, 600);
  function changed() { ui.setDirty(true); clear(status); status.append(h('p', { class: 'muted small', text: 'Checking…' })); save.disabled = true; checkLater(); }

  async function doSave() {
    if (save.disabled) return;
    save.disabled = true;
    const env = await api('/api/apply', { method: 'POST', body: set() });
    if (clash(env)) return;
    if (!env.ok) { clear(status); put(status, errors((env.diagnostics || []).slice(0, 20))); return; }
    ui.setDirty(false);
    const news = await ui.refresh();
    // After "Keep my change" the text that was read is not the text that was on disk, and putting it back would remove the other change.
    toast('Saved ' + name + '.', 'ok', kept ? undefined : { label: 'Undo', run: async () => {
      const undone = await api('/api/apply', { method: 'POST', body: { apiVersion: S.apiVersion, changes: [{ op: 'write', file: name, text: original, was: S.exp.texts[name].hash }] } });
      await ui.refresh();
      toast(undone.ok ? 'Undone.' : 'That could not be undone.', undone.ok ? 'ok' : 'err');
    } });
    opened(news);
  }
  save.addEventListener('click', doSave);
  window.addEventListener('assess:save', doSave);
  window.addEventListener('assess:leave', () => window.removeEventListener('assess:save', doSave), { once: true });

  return h('div', {}, info.doc ? h('p', { class: 'muted', text: info.doc }) : null, ta, h('div', { class: 'sticky' }, status, h('div', { class: 'row' }, save, discard, h('span', { class: 'faint small', text: mod + ' S' }))));
}

export function files(ui) {
  const names = Object.keys(S.exp.texts || {});
  if (!names.includes(openFile)) openFile = names[0];
  const panel = h('div', {});
  const draw = () => {
    window.dispatchEvent(new CustomEvent('assess:leave')); // the editor that goes away takes its Ctrl S with it
    clear(panel);
    panel.append(fileEditor(openFile, ui));
  };
  const pick = choice({ values: names, label: 'File', value: openFile, required: true, onChange: () => {
    if (ui.dirty() && !confirm('Leave this file without saving your changes?')) { pick.set(openFile); return; }
    ui.setDirty(false);
    openFile = pick.get();
    draw();
  } });
  draw();
  return h('div', { class: 'page wide' }, crumbs({ text: 'Files' }), h('div', { class: 'phead' }, h('div', { class: 'grow' }, h('h1', { text: 'Files' }),
    h('p', { class: 'muted', text: 'The settings of the project, as they are written. Every change is checked first, with the lines that change and the results that move. Comments stay.' }))),
    h('div', { class: 'row', style: 'margin-bottom: 12px' }, pick.node), panel);
}

// ---- a folder with no project -------------------------------------------------------------------------------------------------------
export function welcome(ui) {
  return h('div', { class: 'page' }, h('div', { class: 'card' }, empty('sparkle', 'There is no project in this folder yet',
    'Create one and assess writes what you need: the folders for the item and the analysis, a policy file with the values that the calculation uses, a few rules and the settings for your editor. Then the page guides you through the steps.',
    { label: 'Create a project here', run: async (e) => {
      const button = e && e.currentTarget;
      if (button) { if (button.disabled) return; button.disabled = true; button.textContent = 'Creating…'; }
      const env = await api('/api/init', { method: 'POST', body: {} });
      if (button) { button.disabled = false; button.textContent = 'Create a project here'; }
      if (!env.ok) { await ask({ title: 'The project was not created', noCancel: true, body: h('div', { class: 'alert err', text: (env.diagnostics[0] || {}).message || 'init failed' }) }); return; }
      toast('Project created.');
      await ui.refresh();
    } })));
}
