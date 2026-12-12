import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreHost, scoreImage, scoreMessage, scorePdf, MODELS } from '../src/lib/learned-models.mjs';

test('results report the version of the model that produced them', () => {
  assert.equal(scoreMessage('Verify your account password now'), null);
  assert.equal(Object.hasOwn(MODELS, 'message'), false);
  assert.equal(scoreMessage('Dear customer, verify your account. '.repeat(20)).version, MODELS.email.name);
  const stats = Object.fromEntries(MODELS.pdf.feature_names.map((k) => [k, 1]));
  assert.equal(scorePdf(stats).version, MODELS.pdf.name);
  assert.equal(scoreHost('secure-example.xyz'), null);
  assert.equal(Object.hasOwn(MODELS, 'url'), false);
  const image = { width: 128, height: 128, elaMean: 3, elaStd: 4, elaHighRatio: 0.03,
    lapMean: 10, lapStd: 12, flatRatio: 0.4, satMean: 0.5 };
  assert.equal(scoreImage(image), null);
  assert.equal(Object.hasOwn(MODELS, 'image'), false);
});
