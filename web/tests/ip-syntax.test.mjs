import test from 'node:test';
import assert from 'node:assert/strict';
import { isIP as nodeIsIP } from 'node:net';
import { isIP } from '../src/lib/ip-syntax.mjs';

const fixed = ['1.2.3.4', '255.255.255.255', '0.0.0.0', '01.2.3.4', '1.2.3', '1.2.3.4.5', '256.1.1.1', '::', '::1', '1::', 'fe80::1', 'fe80::1%eth0',
  '::ffff:1.2.3.4', '::ffff:1.2.3.256', '2001:db8::1', '2001:db8:0:0:0:0:0:1', '2001:db8:::1', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7::',
  '[::1]', ' 1.2.3.4', '1.2.3.4 ', '1.2.3.4\n', '', 'localhost', 'example.com', '1.2.3.4/24', '0x7f.0.0.1', '127.1', '2130706433', '::g', '12345::', ':1', '1:',
  'fe80::1%', 'fe80::1%a', '64:ff9b::1.2.3.4', 'ABCD::EF01', 'abcd::ef01:2345:6789:abcd:ef01:2345', '::1.2.3.4', '::1.2.3'];

test('isIP agrees with node:net on hand-picked tricky strings', () => {
  for (const value of fixed) assert.equal(isIP(value), nodeIsIP(value), JSON.stringify(value));
});

test('isIP agrees with node:net on thousands of generated strings', () => {
  let seed = 20261216; const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const hex = '0123456789abcdefABCDEF'; const alphabet = ['.', ':', ':', ':', '%', '[', ']', '/', ' ', 'g', '-', ...hex.split(''), '0', '1', '2', '5', '255', '25', '256'];
  for (let i = 0; i < 6000; i++) {
    let s = '';
    const mode = i % 4;
    if (mode === 0) { for (let k = 0, n = 1 + Math.floor(rnd() * 24); k < n; k++) s += pick(alphabet); }
    else if (mode === 1) s = Array.from({ length: 4 }, () => String(Math.floor(rnd() * 300))).join('.');
    else if (mode === 2) s = Array.from({ length: 1 + Math.floor(rnd() * 9) }, () => (rnd() < 0.15 ? '' : Math.floor(rnd() * 70000).toString(16))).join(':');
    else s = '::' + Array.from({ length: Math.floor(rnd() * 4) }, () => Math.floor(rnd() * 65536).toString(16)).join(':') + (rnd() < 0.3 ? '%eth0' : '');
    assert.equal(isIP(s), nodeIsIP(s), JSON.stringify(s));
  }
});
