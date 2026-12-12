import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeVideoTimeline } from '../src/lib/video-temporal.mjs';

test('analyzeVideoTimeline detects sudden luminance cuts, transient QR injections, and forensic spikes', () => {
  const frames = [
    { index: 1, timestampSeconds: 0.5, meanLuminance: 40, forensicBand: 'low', qrPayload: null },
    { index: 2, timestampSeconds: 2.0, meanLuminance: 42, forensicBand: 'low', qrPayload: null },
    { index: 3, timestampSeconds: 3.5, meanLuminance: 120, forensicBand: 'high', qrPayload: 'https://phish.example/login', qrUrlSummary: 'phish.example — HTTP/login cue' },
    { index: 4, timestampSeconds: 5.0, meanLuminance: 44, forensicBand: 'elevated', qrPayload: null },
  ];
  const res = analyzeVideoTimeline(frames, 6.0);
  assert.equal(res.frameCount, 4);
  assert.equal(res.luminanceStats.suddenCuts.length, 2);
  assert.equal(res.luminanceStats.maxDelta, 78);
  assert.equal(res.qrTimeline.length, 1);
  assert.equal(res.qrTimeline[0].transientInjection, true);
  assert.equal(res.qrTimeline[0].firstSeenSeconds, 3.5);
  assert.equal(res.forensicTrajectory.highCount, 1);
  assert.equal(res.forensicTrajectory.elevatedCount, 1);
  assert.equal(res.forensicTrajectory.peakBand, 'high');
  assert.ok(res.summarySignals.some((s) => /transient single-frame/i.test(s)));
});

test('analyzeVideoTimeline handles empty input safely', () => {
  const res = analyzeVideoTimeline([], 10);
  assert.equal(res.frameCount, 0);
  assert.deepEqual(res.summarySignals, []);
});
