// The browser causal engine must give the same answers as the Python engine (firstlight_provenance and
// firstlight_prevention) on the shared fixture made by scripts/generate_causal_parity_fixture.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildGraph, analyse, planPrevention, ruleProposals, fromSysmon, fromNativeSensor } from '../src/lib/causal-engine.mjs';

const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/causal-parity.json', import.meta.url), 'utf8'));

function summary(events) {
  const graph = buildGraph(events);
  const result = analyse(graph);
  return {
    chains: result.chains.map(chain => {
      const plan = planPrevention(graph, chain);
      const affected = chain.affected;
      return {
        root: chain.root, confidence: chain.confidence, processes: chain.processes,
        findings: chain.findings.map(f => ({ code: f.code, strength: f.strength, evidence: f.evidence, nodes: f.nodes, title: f.title })),
        affected: { files_changed: affected.filesChanged, files_deleted: affected.filesDeleted, files_read: affected.filesRead,
          programs_run: affected.programsRun, network_peers: affected.networkPeers, startup_locations: affected.startupLocations },
        timeline: chain.timeline.map(row => [row.time, row.eventId, row.what]),
        chosen: plan.chosen.map(o => [o.kind, o.target, o.covers]), uncovered: plan.uncovered, total_cost: plan.totalCost,
        rules: ruleProposals(plan),
      };
    }),
    notable: result.unattributedNotable.map(n => n.path), rejected: result.rejectedEvents, unattributed: result.unattributedEvents,
  };
}

test('the fixture covers every attack and benign family plus Sysmon and native sensor input', () => {
  assert.ok(fixture.cases.length >= 45);
  assert.ok(fixture.cases.some(c => c.format === 'sysmon') && fixture.cases.some(c => c.format === 'native'));
  assert.ok(fixture.cases.filter(c => c.expected.chains.length).length >= 20);
});

for (const item of fixture.cases) {
  test(`same result as Python: ${item.name}`, () => {
    const events = item.format === 'sysmon' ? fromSysmon(item.input) : item.format === 'native' ? fromNativeSensor(item.input) : item.input;
    const actual = summary(events);
    const expected = item.expected;
    assert.equal(actual.chains.length, expected.chains.length, 'number of chains');
    actual.chains.forEach((chain, i) => {
      const want = expected.chains[i];
      for (const key of ['root', 'confidence', 'processes', 'findings', 'affected', 'timeline', 'chosen', 'uncovered', 'rules']) {
        assert.deepEqual(chain[key], want[key], `chain ${i} ${key}`);
      }
      assert.ok(Math.abs(chain.total_cost - want.total_cost) < 1e-9, 'total cost');
    });
    assert.deepEqual(actual.notable, expected.notable);
    assert.equal(actual.rejected, expected.rejected);
    assert.equal(actual.unattributed, expected.unattributed);
  });
}
