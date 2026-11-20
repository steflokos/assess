// SPDX-License-Identifier: Apache-2.0. Copyright 2026 Stefanos Flokos.
import './setup.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { ids, layerText } from '../pictures.js';

test('a layer of the map lists its ids separated by spaces', () => {
  assert.deepEqual(ids('gateway api-interface'), ['gateway', 'api-interface']);
  assert.deepEqual(ids(''), []);
  assert.deepEqual(ids(undefined), []);
});

test('what a layer of the map shows is said in words', () => {
  assert.equal(layerText('function', 2, 3, 1), '2 parts, 3 steps, 1 data element');
  assert.equal(layerText('channel', 2, 1, 0), '2 parts, 1 transfer, 0 data elements');
  assert.equal(layerText('threat', 3, 4, 0), '4 steps on 3 parts, up to the goal outlined in red');
});
