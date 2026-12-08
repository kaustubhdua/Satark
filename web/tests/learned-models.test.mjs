import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MODELS, imageTokens, scoreHost, scoreImage, scoreMessage, scorePdf } from '../src/lib/learned-models.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/model-parity.json', import.meta.url), 'utf8'));

test('JS URL-host scores match the Python reference', () => {
  for (const item of fixture.hosts) {
    const got = scoreHost(item.host);
    if (!/^[a-z0-9._-]+$/.test(item.host.toLowerCase())) { assert.equal(got, null); continue; }
    assert.ok(got, item.host);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `${item.host}: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band, item.host);
  }
});

test('JS message scores match the Python reference, including unicode and empty input', () => {
  for (const item of fixture.messages) {
    const got = scoreMessage(item.text);
    if (!item.text.trim()) { assert.equal(got, null); continue; }
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `${JSON.stringify(item.text.slice(0, 30))}: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
    if (item.model) assert.equal(got.model, item.model);
  }
});

test('email model metadata records disjoint sender-domain/source split', () => {
  assert.equal(
    MODELS.email.training.split,
    'StratifiedGroupKFold 5-fold; disjoint sender-domain/source groups',
  );
});

test('image model artifact copy stays synchronized and discloses its evaluation limit', () => {
  const sourceArtifact = JSON.parse(readFileSync(new URL('../../ml/models/image-v1.json', import.meta.url), 'utf8'));
  const webArtifact = JSON.parse(readFileSync(new URL('../src/lib/models/image-v1.json', import.meta.url), 'utf8'));
  assert.deepEqual(webArtifact, sourceArtifact);
  assert.equal(sourceArtifact.training.examples, 300);
  assert.equal(sourceArtifact.metrics.test_examples, 30);
  assert.match(sourceArtifact.training.source, /dataset card\/license unavailable at audit/);
});

test('JS PDF and image scores match the Python reference', () => {
  for (const item of fixture.pdfs) {
    const got = scorePdf(item.stats);
    assert.ok(got);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `pdf: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
  }
  for (const item of fixture.images) {
    const got = scoreImage(item.stats);
    assert.ok(got);
    assert.ok(Math.abs(got.score - item.score) < 1e-9, `image: ${got.score} vs ${item.score}`);
    assert.equal(got.band, item.band);
  }
});

test('PDF v2 GBDT abstains on incomplete or non-finite structural features', () => {
  assert.equal(scorePdf({}), null);
  assert.equal(scorePdf({ pdfsizeKb: Number.NaN }), null);
  assert.equal(scorePdf({ pdfsizeKb: 12, pages: 1 }), null);
});

test('image model abstains on missing, non-finite, or out-of-range measurements', () => {
  const valid = { width: 128, height: 128, elaMean: 3, elaStd: 4, elaHighRatio: 0.03, lapMean: 10, lapStd: 12, flatRatio: 0.4, satMean: 0.5 };
  assert.equal(scoreImage({}), null);
  assert.equal(scoreImage({ ...valid, lapMean: Number.NaN }), null);
  assert.equal(scoreImage({ ...valid, elaHighRatio: 1.1 }), null);
  assert.equal(scoreImage({ ...valid, width: 0 }), null);
  assert.equal(scoreImage({ ...valid, width: 10_000, height: 10_000 }), null);
  assert.deepEqual(imageTokens({ ...valid, satMean: -0.1 }), new Set());
});

test('shipped model files record their training data and held-out metrics', () => {
  for (const m of Object.values(MODELS)) {
    assert.ok(m.metrics.test_roc_auc > 0.85, `${m.name} ROC-AUC ${m.metrics.test_roc_auc}`);
    assert.ok(m.metrics.at_high_threshold.false_positive_rate <= 0.06, `${m.name} FPR ${m.metrics.at_high_threshold.false_positive_rate}`);
    assert.match(JSON.stringify(m.training), /sha256/);
  }
});

test('analysis adds learned-model signals as advisory evidence and still works for benign text', () => {
  const bad = analyzeLocally('WINNER! You have won a £1000 prize. Claim at http://secure-update-account.xyz/now');
  assert.ok(bad.evidence.some((e) => e.category === 'learned-model'));
  assert.ok(bad.limitations.some((l) => /learned models/i.test(l)));
  const good = analyzeLocally('Lunch at noon? Menu is at https://github.com/');
  assert.ok(!good.evidence.some((e) => e.category === 'learned-model'));
  assert.equal(good.learned_models.length, 5);
});
