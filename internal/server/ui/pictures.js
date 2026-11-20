// SPDX-License-Identifier: Apache-2.0. Copyright 2026 Stefanos Flokos.
// The pictures that assess draws, put into the page: the map of the architecture, the flow chart of a function and the attack tree
// of a threat scenario. They are drawn by the same command as assess diagram and follow the theme of the page. A click on a part opens
// its record.

import { h, tokenValue, plural } from './lib.js';
import { rec } from './data.js';

// picture fetches a picture and gives it as an element of this page. The file brings its own style and a white background for when
// it stands alone. The page has the style already (tokens.css), so both are taken out, and the policy of the page allows no inline style.
export async function picture(query) {
  let text = '';
  try {
    const res = await fetch('/diagram.svg?t=' + encodeURIComponent(tokenValue()) + '&' + query, { cache: 'no-store' });
    text = await res.text();
    if (!res.ok) return h('p', { class: 'muted', text: firstLine(text) || 'The picture could not be drawn.' });
  } catch (e) {
    return h('p', { class: 'muted', text: 'The server does not answer.' });
  }
  // the style of the file goes before the text is read, since even a document that is only parsed must keep to the policy of the page
  const doc = new DOMParser().parseFromString(text.replace(/<style>[\s\S]*?<\/style>/g, ''), 'image/svg+xml');
  const svg = doc.documentElement;
  if (!svg || svg.nodeName !== 'svg' || doc.querySelector('parsererror')) return h('p', { class: 'muted', text: firstLine(text) || 'The picture could not be read.' });
  for (const el of svg.querySelectorAll('style, script, .bg, foreignObject')) el.remove();
  // a file signs itself with the logo in a strip at its bottom. The page has the logo already, so the strip goes too.
  const sig = svg.querySelector(':scope > .sig');
  if (sig) {
    sig.remove();
    const box = (svg.getAttribute('viewBox') || '').split(/\s+/).map(Number);
    if (box.length === 4 && box[3] > SIGN_HEIGHT) {
      box[3] -= SIGN_HEIGHT;
      svg.setAttribute('viewBox', box.join(' '));
      svg.setAttribute('height', String(box[3]));
    }
  }
  return document.importNode(svg, true);
}

// SIGN_HEIGHT is the height of the strip with the logo at the bottom of a file (signHeight in internal/attack and internal/diagram).
const SIGN_HEIGHT = 30;

const firstLine = (text) => {
  try { const j = JSON.parse(text); return ((j.diagnostics || [])[0] || {}).message || j.text || ''; } catch (e) { return String(text || '').split('\n')[0].slice(0, 200); }
};

// ids reads a list of ids that a layer of the map writes into an attribute, separated by spaces.
export const ids = (s) => String(s || '').split(' ').filter(Boolean);

// layerText says what a layer of the map shows.
export function layerText(kind, parts, steps, data) {
  if (kind === 'threat') return plural(steps, 'step') + ' on ' + plural(parts, 'part') + ', up to the goal outlined in red';
  return plural(parts, 'part') + ', ' + plural(steps, kind === 'function' ? 'step' : 'transfer') + ', ' + plural(data, 'data element');
}

// show lights up one layer of the map: the flow of a function (fn:<id>), a channel (ch:<id>) or the easiest path of a threat scenario
// (ts:<id>), whose goal is outlined in red. The rest is dimmed. It gives the layer, or null when the map has no such layer, which shows
// only the parts.
export function show(svg, key) {
  svg.querySelectorAll('.rt.show').forEach((g) => g.classList.remove('show'));
  svg.querySelectorAll('.el.on, .el.dat, .el.goal').forEach((g) => g.classList.remove('on', 'dat', 'goal'));
  const layer = key ? [...svg.querySelectorAll('.rt')].find((g) => g.dataset.k === key) : null;
  svg.classList.toggle('focus', !!layer);
  svg.classList.toggle('atk', !!layer && layer.dataset.kind === 'threat');
  if (!layer) return null;
  layer.classList.add('show');
  const on = ids(layer.dataset.on), data = ids(layer.dataset.data), goal = ids(layer.dataset.goal);
  for (const el of svg.querySelectorAll('.el')) {
    if (on.includes(el.dataset.id)) el.classList.add('on');
    if (data.includes(el.dataset.id)) el.classList.add('dat');
    if (goal.includes(el.dataset.id)) el.classList.add('goal');
  }
  return { kind: layer.dataset.kind, label: layer.dataset.label, text: layerText(layer.dataset.kind, on.length, +layer.dataset.steps || 0, data.length) };
}

// layers lists what the map can show, from the map itself: [{ key, kind, label }].
export const layers = (svg) => [...svg.querySelectorAll('.rt')].map((g) => ({ key: g.dataset.k, kind: g.dataset.kind, label: g.dataset.label }));

// opens makes a click on a part of a picture open its record, when the project has it.
export function opens(svg, ui) {
  svg.addEventListener('click', (e) => {
    const el = e.target.closest('[data-id][data-kind]');
    if (el && el.dataset.id && rec(el.dataset.kind, el.dataset.id)) ui.go('kind', el.dataset.kind, el.dataset.id);
  });
  return svg;
}

// pathSwitch is the choice of the easiest path that an attack tree shows: with the controls (the result) or before them.
export function pathSwitch(holder) {
  const pick = (which) => {
    const svg = holder.querySelector('svg.ag');
    if (svg) { svg.classList.toggle('hl-r', which === 'r'); svg.classList.toggle('hl-b', which === 'b'); }
    for (const b of seg.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.p === which));
  };
  const seg = h('span', { class: 'seg', role: 'group', 'aria-label': 'Which easiest path the tree shows' },
    h('button', { class: 'seg-b', type: 'button', 'data-p': 'r', 'aria-pressed': 'true', onclick: () => pick('r') }, 'Easiest path with the controls'),
    h('button', { class: 'seg-b', type: 'button', 'data-p': 'b', 'aria-pressed': 'false', onclick: () => pick('b') }, 'before the controls'));
  return seg;
}

// fitSwitch fits a picture to the width of its frame, or shows it at its size.
export function fitSwitch(frame, on) {
  frame.classList.toggle('fit', !!on);
  const b = h('button', { class: 'btn small', type: 'button', 'aria-pressed': String(!!on), onclick: () => {
    const now = frame.classList.toggle('fit');
    b.setAttribute('aria-pressed', String(now));
    b.textContent = now ? 'Actual size' : 'Fit to width';
  } }, on ? 'Actual size' : 'Fit to width');
  return b;
}
