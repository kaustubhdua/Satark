import test from 'node:test';
import assert from 'node:assert/strict';
import { correlateEvidence } from '../src/lib/firstlight-correlation.mjs';

test('correlateEvidence links shared indicators across verified items and skips tampered/singletons', () => {
  const items = [
    {
      id: 'E1',
      source: 'email',
      summary: 'Message linking https://evil-portal.example.test/login and 198.51.100.77',
      tampered: false,
      details: { account: 'bob@corp.test' },
    },
    {
      id: 'E2',
      source: 'native-sensor',
      summary: 'Alert for outbound traffic to 198.51.100.77',
      tampered: false,
      details: { domain: 'evil-portal.example.test' },
    },
    {
      id: 'E3',
      source: 'edr',
      summary: 'Tampered item with 198.51.100.77',
      tampered: true,
      details: {},
    },
    {
      id: 'E4',
      source: 'edr',
      summary: 'Singleton digest ' + 'b'.repeat(64),
      tampered: false,
      details: {},
    },
  ];
  const correlated = correlateEvidence(items);
  assert.equal(correlated.length, 2);
  const ip = correlated.find(c => c.indicator_type === 'ipv4');
  assert.ok(ip);
  assert.equal(ip.indicator_value, '198.51.100.77');
  assert.deepEqual(ip.evidence_ids, ['E1', 'E2']);
  assert.equal(ip.cross_source, true);
});
