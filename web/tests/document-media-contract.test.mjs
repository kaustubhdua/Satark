import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('document review keeps parsing bounded and in-browser', async () => {
  const source = await readFile(new URL('../src/app/pdf-review/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('MAX_PDF_BYTES = 15 * 1024 * 1024'));
  assert.ok(source.includes('MAX_TEXT_BYTES = 2 * 1024 * 1024'));
  assert.ok(source.includes('MAX_PAGES = 50'));
  assert.ok(source.includes('MAX_TEXT_CHARS = 300_000'));
  assert.ok(source.includes('isEvalSupported: false'));
  assert.ok(source.includes("pdfjs.GlobalWorkerOptions.workerSrc = '/pdf.worker.mjs'"));
  assert.ok(source.includes("crypto.subtle.digest('SHA-256'"));
  assert.ok(!source.includes('fetch('), 'document content must not be sent over the network by this page');
  assert.ok(source.includes('Optional English OCR is available for up to 10 scanned pages.'));
  assert.ok(source.includes('const MAX_OCR_PAGES = 10'));
  assert.ok(source.includes('const MAX_OCR_PIXELS_PER_PAGE = 2_500_000'));
  assert.ok(source.includes("await import('tesseract.js')"));
  assert.ok(source.includes("workerPath: '/satark-ocr/worker.min.js'"));
  assert.ok(source.includes("langPath: '/satark-ocr/lang/4.0.0_best_int'"));
  assert.ok(source.includes('workerBlobURL: false'));
  assert.ok(source.includes('activeOcrWorker.current?.terminate()'));
  assert.ok(source.includes('recognition can be inaccurate'));
  assert.ok(source.includes('not evidence that the document is safe'));
  assert.match(source, /id="document-file"[\s\S]*?disabled=\{busy \|\| ocrBusy\}/, 'file selection must not replace a document during extraction or OCR');
});

test('PDF browser acceptance compares the exact digest value rather than its label', async () => {
  const browserTest = await readFile(new URL('./browser-smoke.mjs', import.meta.url), 'utf8');
  assert.match(browserTest, /locator\('\.local-review-hash code'\)\.innerText\(\), expectedPdfHash/);
  assert.doesNotMatch(browserTest, /locator\('\.local-review-hash'\)\.innerText\(\), expectedPdfHash/);
});

test('media review bounds browser-local sampling and makes no authenticity claim', async () => {
  const source = await readFile(new URL('../src/app/media-review/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('MAX_VIDEO_BYTES = 50 * 1024 * 1024'));
  assert.ok(source.includes('MAX_VIDEO_SECONDS = 120'));
  assert.ok(source.includes('MAX_SAMPLE_COUNT = 6'));
  assert.ok(source.includes('video.currentTime = target'));
  assert.ok(source.includes('video.drawImage') === false);
  assert.ok(source.includes('context.drawImage(video, 0, 0, width, height)'));
  assert.ok(source.includes("crypto.subtle.digest('SHA-256'"));
  assert.ok(!source.includes('fetch('), 'video content must not be uploaded by this page');
  assert.ok(source.includes('not a deepfake'));
  assert.ok(source.includes('No file upload'));
  assert.match(source, /id="media-file"[\s\S]*?disabled=\{busy\}/, 'file selection must not replace a video during sampling');
  assert.ok(source.includes('video.currentSrc !== objectUrl'), 'late metadata/error events from a previous video must be ignored');
  assert.ok(source.includes("extractImageFeatureStats(orig, compressedContext.getImageData(0, 0, grid, grid).data, grid)"));
  assert.ok(!source.includes('elaMean: 3.0'), 'video model input must not use a hard-coded ELA value');
  assert.ok(!source.includes('elaHighRatio: 0.03'), 'video model input must use measured JPEG residuals');
});

test('image review keeps unavailable forensic measurements distinct from zero', async () => {
  const source = await readFile(new URL('../src/app/image-review/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('elaMean: forensics?.elaMean ?? null'));
  assert.ok(source.includes('flatRatio: forensics?.flatRatio ?? null'));
  assert.ok(source.includes("inspection.elaMean === null || inspection.elaStd === null ? 'Unavailable'"));
  assert.ok(source.includes("inspection.lapMean === null ? 'Unavailable'"));
  assert.ok(source.includes("inspection.flatRatio === null ? 'Unavailable'"));
  assert.ok(source.includes('Experimental image-forensic triage signal'));
  assert.ok(source.includes('not a standalone authenticity verdict'));
});

test('PDF marker copy identifies the bounded raw-byte inspection limit', async () => {
  const source = await readFile(new URL('../src/app/pdf-review/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('No recognized markers found in the bounded raw-byte scan; compressed or encoded content can be missed.'));
});

test('capability directory links the implemented local document and media workflows', async () => {
  const source = await readFile(new URL('../src/app/tools/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes("href: '/pdf-review'"));
  assert.ok(source.includes("href: '/media-review'"));
  assert.ok(source.includes('English OCR covers up to 10 low-text pages per run'));
  assert.ok(source.includes('does not analyze audio'));
});
