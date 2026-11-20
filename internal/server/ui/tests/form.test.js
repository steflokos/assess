// SPDX-License-Identifier: Apache-2.0. Copyright 2026 Stefanos Flokos.
import './setup.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { S, load, drafts, rec } from '../data.js';
import { inSchemaOrder, labelOf, hasValue, readOnly, madeFor, editorOf, blockRows, blockValue } from '../form.js';

await load();

test('a block comes back in the order of the format, as people write it', () => {
  const potential = { equipment: 'Eq1', expertise: 'SE1', knowledge: 'KoIC1', time: 'ET1', window: 'WoO1' }; // sorted, as export gives it
  const def = (name) => S.kinds.step.attributes.find((a) => a.name === name);
  assert.deepEqual(Object.keys(inSchemaOrder('step', def('potential'), potential)), ['time', 'expertise', 'knowledge', 'window', 'equipment']);
  assert.deepEqual(inSchemaOrder('step', def('name'), 'Text'), 'Text', 'a text is as it is');
  const notes = { b: '1', a: '2' };
  assert.deepEqual(Object.keys(inSchemaOrder('step', def('notes'), notes)), ['b', 'a'], 'notes are the person\'s, in the order they wrote them');
});

test('names that are one word in the files read as words', () => {
  assert.equal(labelOf('preparedby'), 'Prepared by');
  assert.equal(labelOf('roaduser'), 'Road user');
  assert.equal(labelOf('name'), 'Name');
});

test('what is empty and what assess writes', () => {
  for (const empty of [undefined, null, '', [], {}]) assert.equal(hasValue(empty), false);
  for (const full of [0, false, 'a', ['a'], { a: 1 }]) assert.equal(hasValue(full), true);
  assert.equal(readOnly('risk', { name: 'base', doc: '' }), true);
  assert.equal(readOnly('risk', { name: 'treatment', doc: 'Your decision.' }), false);
});

test('a list of blocks comes back in the order of the format too', () => {
  const flow = { name: 'flow', type: 'blocks', attributes: [{ name: 'from', type: 'text' }, { name: 'to', type: 'text' }] };
  const out = inSchemaOrder('function', flow, [{ to: 'b', from: 'a' }]);
  assert.deepEqual(Object.keys(out[0]), ['from', 'to']);
});

test('a record made on the way is written with the form only while the form still names it', () => {
  drafts.set('step:fresh-step', { kind: 'step', id: 'fresh-step', attributes: { name: 'Fresh step', scalability: 'Fleet-Wide' } });
  drafts.set('step:dropped-step', { kind: 'step', id: 'dropped-step', attributes: { name: 'Dropped step' } });
  try {
    const attrs = { steps: { and: ['modify-package-in-transit', { or: ['fresh-step', 'other'] }] }, name: 'dropped-step is only text in a name' };
    assert.deepEqual(madeFor(attrs), [{ op: 'put', kind: 'step', id: 'fresh-step', attributes: { name: 'Fresh step', scalability: 'Fleet-Wide' }, new: true }]);
    assert.deepEqual(madeFor({ steps: 'fresh-step' }).map((c) => c.id), ['fresh-step'], 'a path of one step is the id');
    assert.deepEqual(madeFor({ name: 'Other' }), [], 'a step that the path no longer holds is not made');
  } finally { drafts.clear(); }
});

// ---- the flow of a function ------------------------------------------------------------------------------------------------------
const flowDef = () => S.kinds.function.attributes.find((a) => a.name === 'flow');
const flowOf = (id) => rec('function', id).attributes.flow;

test('each attribute gets a control from what describe says, and none of the format is JSON', () => {
  const def = (kind, name) => S.kinds[kind].attributes.find((a) => a.name === name);
  assert.equal(editorOf('function', flowDef()), 'rows', 'a flow is a row for each step');
  assert.deepEqual(flowDef().attributes.map((s) => editorOf('function', s)), ['text', 'pickers', 'pickers', 'pickers'], 'a step has its sentence and the ids of where, what and over which channel');
  assert.equal(editorOf('step', def('step', 'potential')), 'rating');
  assert.equal(editorOf('damage', def('damage', 'impact')), 'impact');
  assert.equal(editorOf('threat', def('threat', 'steps')), 'tree');
  assert.equal(editorOf('step', def('step', 'notes')), 'map');
  assert.equal(editorOf('function', { name: 'x', type: 'blocks' }), 'json', 'a list of blocks that describe says nothing about is still JSON');
  const json = [];
  const walk = (kind, attrs, path) => {
    for (const a of attrs || []) {
      if (editorOf(kind, a) === 'json') json.push(kind + '.' + path + a.name);
      if (editorOf(kind, a) === 'rows') walk(kind, a.attributes, path + a.name + '.');
    }
  };
  for (const k of S.desc.kinds) walk(k.kind, k.attributes, '');
  assert.deepEqual(json, [], 'no attribute of the format is edited as JSON');
});

test('a flow that is not changed is written back as it was', () => {
  const flow = flowOf('update');
  assert.ok(flow.length >= 3, 'the test project has a flow');
  const rows = blockRows(flowDef(), flow);
  assert.deepEqual(rows[0].parts, { step: 'The gateway asks the backend for a package', at: ['gateway'], data: [], over: ['service-link'] }, 'one id is a list of one in the editor');
  assert.deepEqual(blockValue(flowDef(), rows), flow, 'one id stays one id and a list stays a list');
  // what the page sends goes in the order of the format, as people write it
  for (const step of blockValue(flowDef(), rows)) assert.deepEqual(Object.keys(step), ['step', 'at', 'data', 'over'].filter((k) => k in step));
});

test('the steps of a flow are changed without JSON', () => {
  const def = flowDef();
  const flow = flowOf('update');
  const rows = () => blockRows(def, flow);

  const swapped = rows();
  [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
  assert.deepEqual(blockValue(def, swapped), [flow[1], flow[0], ...flow.slice(2)], 'moving a step moves it as it is');

  const more = rows();
  more[0].parts.data = ['update-package'];
  more[0].parts.at = ['gateway', 'api-interface'];
  more[2].parts.data = ['firmware-image'];
  const out = blockValue(def, more);
  assert.deepEqual(out[0], { step: flow[0].step, at: ['gateway', 'api-interface'], data: 'update-package', over: 'service-link' }, 'a new id alone is written alone, and more are a list');
  assert.deepEqual(out[2].data, 'firmware-image', 'a list that is down to one id is that id');
  assert.deepEqual(Object.keys(out[0]), ['step', 'at', 'data', 'over']);

  const added = rows();
  added.splice(1, 0, { was: null, parts: { step: '  The backend signs the answer  ', at: ['api-interface'], data: [], over: [] } });
  added.push({ was: null, parts: { step: '', at: [], data: [], over: [] } });
  const written = blockValue(def, added);
  assert.equal(written.length, flow.length + 1, 'an empty step is left out');
  assert.deepEqual(written[1], { step: 'The backend signs the answer', at: 'api-interface' }, 'what is empty is not written');

  const cleared = rows();
  cleared[1].parts.over = [];
  assert.equal('over' in blockValue(def, cleared)[1], false, 'a part that is emptied is taken out of the step');
  assert.equal(blockValue(def, []), undefined, 'a flow with no steps is no flow');
  assert.equal(blockValue(def, rows().map((r) => ({ was: null, parts: { step: ' ', at: [], data: [], over: [] } }))), undefined);
});

test('what a step has that the format does not know is kept', () => {
  const rows = blockRows(flowDef(), [{ step: 'A', at: 'gateway', note: 'odd' }]);
  rows[0].parts.step = 'B';
  assert.deepEqual(blockValue(flowDef(), rows), [{ step: 'B', at: 'gateway', note: 'odd' }]);
});
