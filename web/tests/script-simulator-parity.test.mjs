// The browser script simulator must give exactly the Python simulator's report on the shared fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { simulate, LABEL } from '../src/lib/script-simulator.mjs';

const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/simulator-parity.json', import.meta.url), 'utf8'));

test('every report is labelled as a simulation', () => {
  for (const item of fixture.cases) assert.equal(item.expected.label, LABEL);
});

for (const item of fixture.cases) {
  test(`same report as Python: ${item.name}`, () => {
    const actual = simulate(item.script, { listing: item.listing, home: item.home, asRoot: item.as_root });
    assert.deepEqual(JSON.parse(JSON.stringify(actual)), item.expected);
  });
}
