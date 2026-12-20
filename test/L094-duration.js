// L094-duration: time.parse_duration_ns. Expected outcomes are OPA v1.23.0's: Go's
// time.ParseDuration language and arithmetic, extended with d, w and y, and Go's error words.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const bindings = (query, extra = {}) =>
  JSON.parse(rego({ query, ...extra })).map((row) => row.bindings ?? {});
const value = (s) => bindings(`x := time.parse_duration_ns(${JSON.stringify(s)})`).map((r) => r.x);
const raw = (s) => rego({ query: `x := time.parse_duration_ns(${JSON.stringify(s)})` });
const fails = (s, message) => {
  assert.deepEqual(value(s), [], `${s} loose`);
  assert.throws(
    () => rego({ query: `x := time.parse_duration_ns(${JSON.stringify(s)})`, strict: true }),
    (err) => {
      assert.deepEqual([err.name, err.code, err.message], ['RegoError', 'eval_builtin_error', message]);
      return true;
    },
    s,
  );
};
const invalid = (s) => `time.parse_duration_ns: time: invalid duration "${s}"`;

test('every unit, compound and signed', () => {
  assert.deepEqual(value('1ns'), [1]);
  assert.deepEqual(value('1us'), [1000]);
  assert.deepEqual(value('1µs'), [1000]); // U+00B5
  assert.deepEqual(value('1μs'), [1000]); // U+03BC
  assert.deepEqual(value('100ms'), [100000000]);
  assert.deepEqual(value('1s'), [1000000000]);
  assert.deepEqual(value('1m'), [60000000000]);
  assert.deepEqual(value('1h'), [3600000000000]);
  assert.deepEqual(value('1d'), [86400000000000]);
  assert.deepEqual(value('1w'), [604800000000000]);
  assert.ok(raw('1y').includes('"x":31536000000000000'));
  assert.deepEqual(value('1h30m'), [5400000000000]);
  assert.deepEqual(value('1h30m15.5s'), [5415500000000]);
  assert.deepEqual(value('30m1h30m'), [7200000000000]);
  assert.deepEqual(value('2w3d'), [1468800000000000]);
  assert.deepEqual(value('-1h'), [-3600000000000]);
  assert.deepEqual(value('+1h'), [3600000000000]);
  assert.deepEqual(bindings('time.parse_duration_ns("100ms", x)'), [{ x: 100000000 }]);
});

test('the bare zero, and fractions truncating below a nanosecond', () => {
  assert.deepEqual(value('0'), [0]);
  assert.deepEqual(value('-0'), [0]);
  assert.deepEqual(value('+0'), [0]);
  assert.deepEqual(value('0s'), [0]);
  assert.deepEqual(value('1.5h'), [5400000000000]);
  assert.deepEqual(value('.5s'), [500000000]);
  assert.deepEqual(value('1.s'), [1000000000]);
  assert.deepEqual(value('0.1ns'), [0]);
  assert.deepEqual(value('1.9ns'), [1]);
  assert.deepEqual(value('-1.9ns'), [-1]);
  assert.deepEqual(value('0.123456789123456789s'), [123456789]);
  assert.deepEqual(value('0.5y'), [15768000000000000]);
});

test('the int64 bounds stand, past them is invalid', () => {
  assert.ok(raw('9223372036854775807ns').includes('"x":9223372036854775807'));
  assert.ok(raw('-9223372036854775808ns').includes('"x":-9223372036854775808'));
  assert.ok(raw('9223372036854775807.9ns').includes('"x":9223372036854775807'));
  fails('9223372036854775808ns', invalid('9223372036854775808ns'));
  fails('-9223372036854775809ns', invalid('-9223372036854775809ns'));
  fails('9223372036854775807ns1ns', invalid('9223372036854775807ns1ns'));
  fails('2562048h', invalid('2562048h'));
  fails('1000000y', invalid('1000000y'));
  fails('99999999999999999999ns', invalid('99999999999999999999ns'));
});

test("Go's error words for a bad duration", () => {
  fails('', invalid(''));
  fails('-', invalid('-'));
  fails('.s', invalid('.s'));
  fails('s', invalid('s'));
  fails('1h 30m', 'time.parse_duration_ns: time: unknown unit "h " in duration "1h 30m"');
  fails('1', 'time.parse_duration_ns: time: missing unit in duration "1"');
  fails('00', 'time.parse_duration_ns: time: missing unit in duration "00"');
  fails('1h30', 'time.parse_duration_ns: time: missing unit in duration "1h30"');
  fails('1.5.2s', 'time.parse_duration_ns: time: missing unit in duration "1.5.2s"');
  fails('1x', 'time.parse_duration_ns: time: unknown unit "x" in duration "1x"');
  fails('1h!', 'time.parse_duration_ns: time: unknown unit "h!" in duration "1h!"');
  fails('1 h', 'time.parse_duration_ns: time: unknown unit " h" in duration "1 h"');
  // Go time's quoting: a non-ASCII byte is \xNN.
  fails('1µx', 'time.parse_duration_ns: time: unknown unit "\\xc2\\xb5x" in duration "1\\xc2\\xb5x"');
});

test('a non-string operand is a type error', () => {
  assert.throws(
    () => rego({ query: 'x := time.parse_duration_ns(input)', input: 'true', strict: true }),
    (err) => {
      assert.deepEqual(
        [err.code, err.message],
        ['eval_type_error', 'time.parse_duration_ns: operand 1 must be string but got boolean'],
      );
      return true;
    },
  );
});
