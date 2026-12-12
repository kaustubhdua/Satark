import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEml, parseEmlWithHashes } from '../src/lib/eml-parser.mjs';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

test('parseEmlWithHashes parses multipart MIME, base64 attachment SHA-256, and header cues', async () => {
  const payloadB64 = Buffer.from('echo harmless test', 'utf8').toString('base64');
  const sample = [
    'From: "alerts@bank.example" <spoof@attacker-relay.test>',
    'Reply-To: attacker@evil-domain.test',
    'Return-Path: <bounce@other-relay.test>',
    'Subject: Urgent account verification',
    'Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail',
    'Content-Type: multipart/mixed; boundary="BOUND42"',
    '',
    '--BOUND42',
    'Content-Type: text/html; charset="utf-8"',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    '<html><body>Please verify at https://evil-domain.test/login=20immediately.</body></html>',
    '--BOUND42',
    'Content-Type: application/octet-stream; name="invoice_update.ps1"',
    'Content-Disposition: attachment; filename="invoice_update.ps1"',
    'Content-Transfer-Encoding: base64',
    '',
    payloadB64,
    '--BOUND42--',
  ].join('\r\n');

  const res = await parseEmlWithHashes(sample);
  assert.equal(res.ok, true);
  assert.equal(res.fromDomain, 'bank.example');
  assert.equal(res.replyToDomain, 'evil-domain.test');
  assert.equal(res.replyToMismatch, true);
  assert.equal(res.returnPathMismatch, true);
  assert.ok(res.displaySpoof);
  assert.deepEqual(res.authResults, { spf: 'fail', dkim: 'fail', dmarc: 'fail' });
  assert.equal(res.attachments.length, 1);
  assert.equal(res.attachments[0].riskyExtension, true);
  assert.equal(res.attachments[0].sizeBytes, 18);
  assert.match(res.attachments[0].sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(res.urls, ['https://evil-domain.test/login']);
  assert.ok(res.cues.length >= 6);
  assert.match(res.authBoundaryNote, /not independently verified/i);
  assert.match(res.bodyText, /Urgent account verification/);
});

test('parseEml rejects empty input', () => {
  const res = parseEml('   ');
  assert.equal(res.ok, false);
});

test('analyzeLocally combines email ML model with MIME auth, Reply-To, and risky attachment signals', () => {
  const rawEml = [
    'From: alerts@bank.example',
    'Reply-To: attacker@evil-domain.test',
    'Subject: Urgent password reset required',
    'Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail',
    'Content-Disposition: attachment; filename="statement.ps1"',
    '',
    'Dear customer, your mailbox and banking account have been suspended due to unusual sign-in activity. '.repeat(4) +
      'Please verify your password immediately at http://secure-update-account.xyz/login or open the attached script.',
  ].join('\r\n');
  const analysis = analyzeLocally(rawEml);
  assert.ok(analysis.evidence.some((e) => e.category === 'learned-model' && /Learned email model/i.test(e.label)));
  assert.equal(analysis.evidence.some((e) => e.category === 'learned-model' && /Learned URL model/i.test(e.label)), false);
  assert.ok(analysis.evidence.some((e) => e.category === 'url' && /does not use HTTPS/i.test(e.label)));
  assert.ok(analysis.evidence.some((e) => e.category === 'email-mime' && /Reply-To/i.test(e.label)));
  assert.ok(analysis.evidence.some((e) => e.category === 'email-mime' && /SPF, DKIM, DMARC/i.test(e.label)));
  assert.ok(analysis.evidence.some((e) => e.category === 'email-mime' && /risky attachment/i.test(e.label)));
  assert.ok(analysis.risk_score >= 60);
});
