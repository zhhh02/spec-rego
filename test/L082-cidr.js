// L082-cidr: net.cidr_is_valid, net.cidr_contains, net.cidr_intersects. Expected
// outcomes are OPA v1.23.0's over Go's net.ParseCIDR and net.ParseIP: leading
// zeros refused in a dotted octet but free in a hex group and a mask length, a
// mapped address in the 32-bit family, host bits masked away, the families
// never containing each other, and Go's `invalid CIDR address: <text>` error.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';
import { parseCIDR, parseIP } from '../src/builtins/cidr.js';

const bindings = (query, extra = {}) =>
  JSON.parse(rego({ query, ...extra })).map((row) => row.bindings ?? {});
const value = (query, extra) => bindings(`x := ${query}`, extra).map((row) => row.x);
const fails = (query, code, message, extra = {}) => {
  assert.deepEqual(bindings(`x := ${query}`, extra), [], `${query} loose`);
  assert.throws(
    () => rego({ query: `x := ${query}`, strict: true, ...extra }),
    (err) => {
      assert.deepEqual([err.name, err.code, err.message], ['RegoError', code, message]);
      return true;
    },
    query,
  );
};
const q = (s) => JSON.stringify(s);

test('net.cidr_is_valid accepts Go CIDRs', () => {
  for (const s of ['192.168.1.0/24', '0.0.0.0/0', '255.255.255.255/32', '10.1.2.3/24',
    '10.0.0.0/08', '10.0.0.0/000', '::/0', '::1/128', '2001:db8::1/64',
    '2002::1234:abcd:ffff:c0a8:101/64', '1:2:3:4:5:6:7:8/64', '1:2:3:4:5:6:1.2.3.4/120',
    '::ffff:10.0.0.0/24', '::ffff:10.0.0.0/32', '::10.0.0.0/120', '00001::/16',
    'FE80::ABCD/10', '::ffff:0:0/0']) {
    assert.deepEqual(value(`net.cidr_is_valid(${q(s)})`), [true], s);
  }
});

test('net.cidr_is_valid refuses the rest, without erroring', () => {
  for (const s of ['', 'there goes a string', '192.168.1.2', '::1', '10.0.0.0/33',
    '10.0.0.0/-1', '10.0.0.0/+8', '10.0.0.0/8 ', ' 10.0.0.0/8', '10.0.0.0/',
    '10.0.0.0/8/8', '256.0.0.0/8', '010.0.0.0/8', '00.0.0.0/8', '10.0.0/8',
    '10.0.0.0.0/8', '::/129', '1::2::3/64', '12345::/16', 'gggg::/16', 'fe80::1%eth0/64',
    '1:2:3:4:5:6:7:8:9/64', '1:2:3:4:5:6:7/64', '::ffff:10.0.0.0/120',
    '::ffff:10.0.0.0/96', '1.2.3.4::/64', 'ffff:1.2.3.4/64', '10.0.0.0/999999999999999999']) {
    assert.deepEqual(value(`net.cidr_is_valid(${q(s)})`), [false], s);
  }
  assert.deepEqual(bindings('net.cidr_is_valid("10.0.0.0/8", x)'), [{ x: true }]);
  assert.deepEqual(bindings('net.cidr_is_valid("10.0.0.0/8", false)'), []);
});

test('net.cidr_contains over subnets and bare addresses', () => {
  const cases = [
    ['10.0.0.0/8', '10.1.0.0/24', true],
    ['172.17.0.0/24', '172.17.0.0/16', false],
    ['10.0.0.0/8', '10.1.2.3', true],
    ['10.0.0.0/8', '192.168.1.1', false],
    ['10.1.2.3/24', '10.1.2.200', true],
    ['10.1.2.3/24', '10.1.2.0/25', true],
    ['10.1.2.3/24', '10.1.0.0/16', false],
    ['2001:4860::/32', '2001:4860:4860::8888/128', true],
    ['2001:4860::/32', '2001:4860::8888', true],
    ['::/0', 'fd1e:5bfe::/64', true],
    ['::/80', '::/79', false],
    ['0.0.0.0/0', '255.255.255.255', true],
  ];
  for (const [a, b, expected] of cases) {
    assert.deepEqual(value(`net.cidr_contains(${q(a)}, ${q(b)})`), [expected], `${a} ${b}`);
  }
});

test('net.cidr_contains keeps the families apart, mapped addresses aside', () => {
  const cases = [
    ['::/0', '1.2.3.0/24', false],
    ['::/0', '1.2.3.4', false],
    ['0.0.0.0/0', '::/80', false],
    ['0.0.0.0/0', '::1', false],
    ['10.0.0.0/8', '::ffff:10.1.2.3', true],
    ['10.0.0.0/8', '::ffff:10.1.0.0/16', true],
    ['::/0', '::ffff:10.1.2.3', false],
    ['::ffff:10.0.0.0/8', '10.1.2.3', true],
    ['::ffff:10.0.0.0/8', '::ffff:10.1.0.0/16', true],
    ['::ffff:10.0.0.0/8', '::10.1.2.3', false],
  ];
  for (const [a, b, expected] of cases) {
    assert.deepEqual(value(`net.cidr_contains(${q(a)}, ${q(b)})`), [expected], `${a} ${b}`);
  }
});

test('net.cidr_intersects over network addresses, host bits aside', () => {
  const cases = [
    ['192.168.1.0/25', '192.168.1.64/25', true],
    ['192.168.1.0/24', '192.168.2.0/24', false],
    ['10.1.2.3/24', '10.1.0.0/16', true],
    ['192.168.1.77/25', '192.168.1.1/25', true],
    ['192.168.1.77/25', '192.168.1.200/25', false],
    ['fd1e:5bfe:8af3:9ddc::/64', 'fd1e:5bfe:8af3:9ddc:1111::/72', true],
    ['10.1.2.3/8', '::/0', false],
    ['0.0.0.0/0', '::/0', false],
    ['::ffff:10.0.0.0/8', '10.1.0.0/16', true],
    ['::/0', '::ffff:10.0.0.0/8', false],
  ];
  for (const [a, b, expected] of cases) {
    assert.deepEqual(value(`net.cidr_intersects(${q(a)}, ${q(b)})`), [expected], `${a} ${b}`);
  }
});

test('a bad CIDR is Go invalid CIDR address, the whole operand text', () => {
  fails('net.cidr_contains("not-a-cidr", "192.168.1.67")', 'eval_builtin_error',
    'net.cidr_contains: invalid CIDR address: not-a-cidr');
  fails('net.cidr_contains("192.168.1.0/28", "not-a-cidr")', 'eval_builtin_error',
    'net.cidr_contains: invalid CIDR address: not-a-cidr');
  fails('net.cidr_contains("10.1.2.3", "10.1.2.3")', 'eval_builtin_error',
    'net.cidr_contains: invalid CIDR address: 10.1.2.3');
  fails('net.cidr_contains("::1", "::1")', 'eval_builtin_error',
    'net.cidr_contains: invalid CIDR address: ::1');
  fails('net.cidr_intersects("not-a-cidr", "192.168.1.0/24")', 'eval_builtin_error',
    'net.cidr_intersects: invalid CIDR address: not-a-cidr');
  fails('net.cidr_intersects("10.1.2.0/24", "10.1.2.3")', 'eval_builtin_error',
    'net.cidr_intersects: invalid CIDR address: 10.1.2.3');
  fails('net.cidr_intersects("10.1.2.0/24", "::1")', 'eval_builtin_error',
    'net.cidr_intersects: invalid CIDR address: ::1');
});

test('operand types are checked left to right, parsing in between', () => {
  fails('net.cidr_is_valid(input)', 'eval_type_error',
    'net.cidr_is_valid: operand 1 must be string but got number', { input: '42' });
  fails('net.cidr_contains(input, "10.0.0.1")', 'eval_type_error',
    'net.cidr_contains: operand 1 must be string but got boolean', { input: 'true' });
  fails('net.cidr_contains("10.0.0.0/8", input)', 'eval_type_error',
    'net.cidr_contains: operand 2 must be string but got array', { input: '[]' });
  fails('net.cidr_contains("bogus", input)', 'eval_builtin_error',
    'net.cidr_contains: invalid CIDR address: bogus', { input: 'true' });
  fails('net.cidr_intersects("10.0.0.0/8", input)', 'eval_type_error',
    'net.cidr_intersects: operand 2 must be string but got null', { input: 'null' });
});

test('parseCIDR and parseIP exports hold Go byte lengths', () => {
  assert.deepEqual(parseCIDR('10.1.2.3/24'), { ip: Uint8Array.from([10, 1, 2, 0]), bits: 24 });
  assert.deepEqual(parseCIDR('::ffff:10.1.2.3/24'),
    { ip: Uint8Array.from([10, 1, 2, 0]), bits: 24 });
  const v6 = parseCIDR('2001:db8::1/32');
  assert.equal(v6.bits, 32);
  assert.equal(v6.ip.length, 16);
  assert.deepEqual([...v6.ip.slice(0, 4)], [0x20, 0x01, 0x0d, 0xb8]);
  assert.equal(parseCIDR('10.0.0.1'), null);
  assert.equal(parseCIDR('bogus/8'), null);
  assert.deepEqual(parseIP('10.1.2.3'), { bytes: Uint8Array.from([10, 1, 2, 3]) });
  assert.equal(parseIP('::ffff:10.1.2.3').bytes.length, 16);
  assert.deepEqual([...parseIP('::ffff:10.1.2.3').bytes.slice(12)], [10, 1, 2, 3]);
  assert.equal(parseIP('010.1.2.3'), null);
  assert.equal(parseIP('fe80::1%eth0'), null);
});

test('ellipsis must compress at least one group', () => {
  for (const bad of ['::1:2:3:4:5:6:7:8/64', '1:2:3:4:5:6:7:8::/64',
    '1:2:3:4:5:6:7::8/64', '1:2:3:4:5:6::1.2.3.4/64']) {
    assert.deepEqual(value(`net.cidr_is_valid("${bad}")`), [false]);
  }
});
