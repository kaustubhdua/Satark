import jsQR from 'jsqr';
import { inspectUrl } from './url-inspection.mjs';

/**
 * Detect up to `maxCodes` QR codes in an RGBA ImageData buffer by iteratively
 * masking each found QR bounding box and re-scanning.
 * Returns normalized payloads, bounding boxes, and URL/scheme risk summaries.
 */
export function scanAllQrCodes(pixels, width, height, maxCodes = 4) {
  if (!pixels || !width || !height) return [];
  const working = new Uint8ClampedArray(pixels);
  const found = [];
  const seen = new Set();

  for (let i = 0; i < maxCodes; i++) {
    const qr = jsQR(working, width, height);
    if (!qr || !qr.data) break;

    const payload = String(qr.data).slice(0, 1024);
    const loc = qr.location || null;
    let bounds = null;
    if (loc && loc.topLeftCorner && loc.bottomRightCorner) {
      const xs = [loc.topLeftCorner.x, loc.topRightCorner.x, loc.bottomLeftCorner.x, loc.bottomRightCorner.x];
      const ys = [loc.topLeftCorner.y, loc.topRightCorner.y, loc.bottomLeftCorner.y, loc.bottomRightCorner.y];
      const xMin = Math.max(0, Math.floor(Math.min(...xs)) - 4);
      const yMin = Math.max(0, Math.floor(Math.min(...ys)) - 4);
      const xMax = Math.min(width - 1, Math.ceil(Math.max(...xs)) + 4);
      const yMax = Math.min(height - 1, Math.ceil(Math.max(...ys)) + 4);
      bounds = { x: xMin, y: yMin, width: Math.max(1, xMax - xMin), height: Math.max(1, yMax - yMin) };

      // Mask detected region to neutral mid-gray so the next pass finds any other QR code
      for (let y = yMin; y <= yMax; y++) {
        for (let x = xMin; x <= xMax; x++) {
          const idx = (y * width + x) * 4;
          working[idx] = 128;
          working[idx + 1] = 128;
          working[idx + 2] = 128;
        }
      }
    }

    const dedupKey = `${payload}@${bounds ? `${bounds.x},${bounds.y}` : i}`;
    if (!seen.has(dedupKey)) {
      seen.add(dedupKey);
      let urlInspection = null;
      let schemeRisk = null;
      if (/^[a-z][a-z0-9+.-]*:/i.test(payload)) {
        const scheme = payload.split(':', 1)[0].toLowerCase();
        if (['javascript', 'data', 'vbscript', 'file'].includes(scheme)) {
          schemeRisk = `Dangerous or local-only URI scheme (${scheme}:)`;
        } else if (scheme === 'http' || scheme === 'https') {
          const info = inspectUrl(payload);
          if (info.ok) urlInspection = info;
        }
      }
      found.push({
        payload,
        bounds,
        urlInspection,
        schemeRisk,
        urlSummary: urlInspection ? `${urlInspection.hostname} — ${urlInspection.summary}` : schemeRisk,
      });
    }

    if (!bounds) break;
  }

  return found;
}
