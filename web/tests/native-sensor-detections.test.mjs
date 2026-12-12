import assert from 'node:assert/strict';
import test from 'node:test';
import { investigateCase, sealEvidence } from '../src/lib/firstlight-engine.mjs';

async function nativeEvent(eventId, kind, eventDetails, minute, summary = kind) {
  return sealEvidence({
    event_id: eventId,
    kind,
    source: 'FIRSTLIGHT native sensor',
    summary,
    timestamp: `2026-12-08T10:${String(minute).padStart(2, '0')}:00Z`,
    details: { provider: 'firstlight-native-sensor', details: eventDetails },
  });
}

const caseRecord = { case_id: 'case-native-fixture', title: 'Native sensor detection fixture' };

test('native authentication burst and following success have distinct versioned findings', async () => {
  const evidence = [];
  for (let i = 0; i < 5; i++) {
    evidence.push(await nativeEvent(`auth-failed-${i}`, 'auth_failed', { source_ip: '8.8.8.8' }, i));
  }
  evidence.push(await nativeEvent('auth-success', 'auth_success', { source_ip: '8.8.8.8' }, 5));
  const result = await investigateCase(caseRecord, evidence);
  const findings = new Map(result.findings.map(item => [item.rule_id, item]));
  assert.ok(findings.has('FL-NATIVE-AUTH-001'));
  assert.ok(findings.has('FL-NATIVE-AUTH-002'));
  assert.equal(findings.get('FL-NATIVE-AUTH-001').evidence_ids.length, 5);
  assert.equal(findings.get('FL-NATIVE-AUTH-002').evidence_ids.length, 6);
  assert.equal(findings.get('FL-NATIVE-AUTH-001').rule_version, '1.2.0');
});

test('native process and network heuristics preserve their limitations and rule provenance', async () => {
  const evidence = [
    await nativeEvent('process-temp', 'process_start', {
      process: 'python3', executable: '/tmp/worker.py', pid: 4242, start_ticks: 12345,
    }, 10),
    await nativeEvent('network-port', 'network_connection', {
      remote_ip: '8.8.8.8', remote_port: 4444, protocol: 'tcp',
    }, 11),
  ];
  const result = await investigateCase(caseRecord, evidence);
  const findings = new Map(result.findings.map(item => [item.rule_id, item]));
  assert.ok(findings.has('FL-NATIVE-PROC-001'));
  assert.ok(findings.has('FL-NATIVE-NET-001'));
  for (const id of ['FL-NATIVE-PROC-001', 'FL-NATIVE-NET-001']) {
    assert.equal(findings.get(id).rule_source, 'FIRSTLIGHT');
    assert.ok(findings.get(id).rule_limitations.length > 0);
    assert.ok(findings.get(id).false_positive_notes.length > 0);
  }
});

test('native port heuristic rejects private and reserved destinations', async () => {
  const evidence = [
    await nativeEvent('network-private', 'network_connection', {
      remote_ip: '10.0.0.5', remote_port: 4444, protocol: 'tcp',
    }, 12),
    await nativeEvent('network-documentation', 'network_connection', {
      remote_ip: '203.0.113.10', remote_port: 4444, protocol: 'tcp',
    }, 13),
  ];
  const result = await investigateCase(caseRecord, evidence);
  assert.equal(result.findings.some(item => item.rule_id === 'FL-NATIVE-NET-001'), false);
});

test('native authentication heuristic does not fire below its four-event threshold', async () => {
  const evidence = [];
  for (let i = 0; i < 3; i++) {
    evidence.push(await nativeEvent(`auth-failed-benign-${i}`, 'auth_failed', { source_ip: '8.8.4.4' }, i));
  }
  const result = await investigateCase(caseRecord, evidence);
  assert.equal(result.findings.some(item => item.rule_id.startsWith('FL-NATIVE-AUTH-')), false);
});
