import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreMessage, scorePdf, MODELS } from '../src/lib/learned-models.mjs';

test('results report the version of the model that produced them', () => {
  assert.equal(scoreMessage('Verify your account password now').version, MODELS.message.name);
  assert.equal(scoreMessage('Dear customer, verify your account. '.repeat(20)).version, MODELS.email.name);
  const stats = Object.fromEntries(MODELS.pdf.feature_names.map((k) => [k, 1]));
  assert.equal(scorePdf(stats).version, MODELS.pdf.name);
});
