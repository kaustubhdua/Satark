/**
 * Temporal analysis across timestamped video frame samples.
 * Pure, dependency-free analysis of luminance transitions, transient QR/URL
 * injections, and per-frame forensic score trajectories.
 */

export function analyzeVideoTimeline(frames, durationSeconds = 0) {
  const list = Array.isArray(frames) ? [...frames].sort((a, b) => (a.timestampSeconds ?? 0) - (b.timestampSeconds ?? 0)) : [];
  if (!list.length) {
    return {
      frameCount: 0,
      durationSeconds: Number(durationSeconds) || 0,
      luminanceStats: { min: 0, max: 0, mean: 0, maxDelta: 0, suddenCuts: [] },
      qrTimeline: [],
      forensicTrajectory: { elevatedCount: 0, highCount: 0, peakBand: 'unavailable', spikeTimestamps: [] },
      summarySignals: [],
    };
  }

  let minLum = Infinity;
  let maxLum = -Infinity;
  let sumLum = 0;
  let maxDelta = 0;
  const suddenCuts = [];
  const qrMap = new Map();
  let elevatedCount = 0;
  let highCount = 0;
  const spikeTimestamps = [];

  for (let i = 0; i < list.length; i++) {
    const f = list[i];
    const lum = typeof f.meanLuminance === 'number' && Number.isFinite(f.meanLuminance) ? f.meanLuminance : 0;
    const t = typeof f.timestampSeconds === 'number' && Number.isFinite(f.timestampSeconds) ? f.timestampSeconds : 0;
    if (lum < minLum) minLum = lum;
    if (lum > maxLum) maxLum = lum;
    sumLum += lum;

    if (i > 0) {
      const prev = list[i - 1];
      const prevLum = typeof prev.meanLuminance === 'number' && Number.isFinite(prev.meanLuminance) ? prev.meanLuminance : 0;
      const delta = Math.round(Math.abs(lum - prevLum) * 10) / 10;
      if (delta > maxDelta) maxDelta = delta;
      if (delta >= 35) {
        suddenCuts.push({
          fromFrame: prev.index ?? i - 1,
          toFrame: f.index ?? i,
          fromTime: prev.timestampSeconds ?? 0,
          toTime: t,
          delta,
        });
      }
    }

    if (f.qrPayload) {
      const key = String(f.qrPayload);
      const entry = qrMap.get(key) || {
        payload: key,
        urlSummary: f.qrUrlSummary || null,
        firstSeenSeconds: t,
        lastSeenSeconds: t,
        frameIndices: [],
      };
      entry.firstSeenSeconds = Math.min(entry.firstSeenSeconds, t);
      entry.lastSeenSeconds = Math.max(entry.lastSeenSeconds, t);
      entry.frameIndices.push(f.index ?? i);
      if (!entry.urlSummary && f.qrUrlSummary) entry.urlSummary = f.qrUrlSummary;
      qrMap.set(key, entry);
    }

    if (f.forensicBand === 'high') {
      highCount++;
      spikeTimestamps.push(t);
    } else if (f.forensicBand === 'elevated') {
      elevatedCount++;
      spikeTimestamps.push(t);
    }
  }

  const qrTimeline = [...qrMap.values()].map((entry) => ({
    ...entry,
    transientInjection: list.length >= 4 && entry.frameIndices.length === 1,
  }));

  const peakBand = highCount > 0 ? 'high' : elevatedCount > 0 ? 'elevated' : list.some((f) => f.forensicBand === 'low') ? 'low' : 'unavailable';

  const summarySignals = [];
  if (suddenCuts.length > 0) {
    summarySignals.push(`${suddenCuts.length} sharp luminance transition(s) detected (max Δ=${maxDelta}).`);
  }
  for (const q of qrTimeline) {
    summarySignals.push(
      `QR payload "${q.urlSummary || q.payload}" observed from ${q.firstSeenSeconds.toFixed(2)}s to ${q.lastSeenSeconds.toFixed(2)}s across ${q.frameIndices.length} frame(s)${q.transientInjection ? ' [transient single-frame appearance]' : ''}.`,
    );
  }
  if (highCount > 0 || elevatedCount > 0) {
    summarySignals.push(`Forensic frame advisory flagged ${highCount} high and ${elevatedCount} elevated frame(s).`);
  }

  return {
    frameCount: list.length,
    durationSeconds: Number(durationSeconds) || 0,
    luminanceStats: {
      min: Math.round(minLum * 10) / 10,
      max: Math.round(maxLum * 10) / 10,
      mean: Math.round((sumLum / list.length) * 10) / 10,
      maxDelta,
      suddenCuts,
    },
    qrTimeline,
    forensicTrajectory: {
      elevatedCount,
      highCount,
      peakBand,
      spikeTimestamps,
    },
    summarySignals,
  };
}
