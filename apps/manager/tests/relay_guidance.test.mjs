import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {relayGuidanceDetails} from '../windows/desktop/src/RelayGuidance.ts';

const base = {hostState: 'checkpoint', request: 'ready', resetState: 'idle'};

test('only a fresh healthy exact mode can remove operator involvement', () => {
  assert.equal(relayGuidanceDetails({...base, health: 'healthy', desiredMode: 'running', appliedMode: 'running'}).participation,
    'relayParticipationNone');
  assert.equal(relayGuidanceDetails({...base, health: undefined, desiredMode: 'running', appliedMode: 'running'}).participation,
    'relayParticipationRecommended');
  assert.equal(relayGuidanceDetails({...base, health: 'healthy', desiredMode: 'running', appliedMode: null}).participation,
    'relayParticipationRecommended');
  assert.equal(relayGuidanceDetails({...base, health: 'healthy', desiredMode: 'running', appliedMode: 'paused-ingress'}).participation,
    'relayParticipationRecommended');
});

test('host quarantine and uncertain reset keep action required', () => {
  const normal = relayGuidanceDetails({...base, hostState: 'quarantined', health: 'healthy',
    desiredMode: 'running', appliedMode: 'running'});
  assert.equal(normal.participation, 'relayParticipationRequired');
  assert.equal(normal.system, 'relaySystemQuarantined');
  assert.equal(relayGuidanceDetails({...base, hostState: 'quarantined', request: 'failed'}).system,
    'relaySystemQuarantined');
  assert.equal(relayGuidanceDetails({...base, hostState: 'quarantined', resetState: 'pending'}).expected,
    'relayExpectedUnknownReset');
  assert.equal(relayGuidanceDetails({...base, hostState: 'transition', resetState: 'pending'}).expected,
    'relayExpectedUnknownReset');
  assert.equal(relayGuidanceDetails({...base, health: 'quarantined'}).system, 'relaySystemQuarantined');
});

test('reading, missing setup and unconfirmed transition never claim delivery', () => {
  const reading = relayGuidanceDetails({...base, request: 'reading'});
  assert.equal(reading.system, 'relaySystemChecking');
  assert.equal(reading.participation, 'relayParticipationRecommended');
  assert.equal(relayGuidanceDetails({...base, hostState: 'not-configured'}).participation,
    'relayParticipationRequired');
  assert.equal(relayGuidanceDetails({...base, hostState: 'transition'}).system, 'relaySystemTransition');
  assert.equal(relayGuidanceDetails({...base, request: 'failed', hostState: undefined}).system,
    'relaySystemUnconfirmed');
  const failedWithOldHealthyObservation = relayGuidanceDetails({...base, request: 'failed', health: 'healthy',
    desiredMode: 'running', appliedMode: 'running'});
  assert.equal(failedWithOldHealthyObservation.system, 'relaySystemUnconfirmed');
  assert.equal(failedWithOldHealthyObservation.participation, 'relayParticipationRecommended');
  assert.equal(relayGuidanceDetails({...base, resetState: 'unavailable', health: 'healthy',
    desiredMode: 'running', appliedMode: 'running'}).expected, 'relayExpectedUnknownReset');
});

test('all displayed guidance has Russian and English text', () => {
  const words = JSON.parse(readFileSync(new URL('../windows/desktop/strings.json', import.meta.url), 'utf8'));
  const inputs = [
    {...base, request: 'reading'}, {...base, hostState: 'quarantined'},
    {...base, hostState: 'quarantined', resetState: 'pending'},
    {...base, hostState: 'not-installed'}, {...base, hostState: 'transition'},
    {...base, resetState: 'unavailable'},
    {...base, health: 'healthy', desiredMode: 'running', appliedMode: 'running'},
    {...base, health: 'healthy', desiredMode: 'paused-ingress', appliedMode: 'paused-ingress'},
    {...base, request: 'failed'},
  ];
  const keys = new Set(['relayParticipation', 'relaySystemAction', 'relayNextStep', 'relayExpectedResult']);
  for (const input of inputs) Object.values(relayGuidanceDetails(input)).forEach(key => keys.add(key));
  for (const key of keys) {
    assert.ok(words.ru[key], `missing Russian ${key}`);
    assert.ok(words.en[key], `missing English ${key}`);
  }
});
