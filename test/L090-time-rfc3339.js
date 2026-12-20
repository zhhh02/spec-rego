// L090-time-rfc3339: time.parse_rfc3339_ns and civilOf. Expected outcomes are OPA v1.23.0's:
// Go's time.Parse(time.RFC3339Nano, s) (its general layout parser, not strict RFC 3339), an
// int64 nanosecond range refused with `time outside of valid range`, and Go's ParseError text.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { civilOf } from '../src/builtins/time-rfc3339.js';
import { rego } from '../src/index.js';

const bindings = (query, extra = {}) =>
  JSON.parse(rego({ query, ...extra })).map((row) => row.bindings ?? {});
const value = (s) => bindings(`x := time.parse_rfc3339_ns(${JSON.stringify(s)})`).map((r) => r.x);
const raw = (s) => rego({ query: `x := time.parse_rfc3339_ns(${JSON.stringify(s)})` });
const fails = (s, message) => {
  assert.deepEqual(value(s), [], `${s} loose`);
  assert.throws(
    () => rego({ query: `x := time.parse_rfc3339_ns(${JSON.stringify(s)})`, strict: true }),
    (err) => {
      assert.deepEqual([err.name, err.code, err.message], ['RegoError', 'eval_builtin_error', message]);
      return true;
    },
    s,
  );
};
const LAYOUT = '2006-01-02T15:04:05.999999999Z07:00';
const cannot = (s, rest, piece) =>
  `time.parse_rfc3339_ns: parsing time "${s}" as "${LAYOUT}": cannot parse "${rest}" as "${piece}"`;
const range = (s, what) => `time.parse_rfc3339_ns: parsing time "${s}": ${what} out of range`;

test('epoch, offsets and fractions', () => {
  assert.deepEqual(value('1970-01-01T00:00:00Z'), [0]);
  assert.deepEqual(value('1970-01-01T00:00:00-00:00'), [0]);
  assert.deepEqual(value('1970-01-01T01:00:00+01:00'), [0]);
  assert.deepEqual(value('2017-06-02T19:00:00-07:00'), [1496455200000000000]);
  assert.deepEqual(value('1969-12-31T23:59:59.999999999Z'), [-1]);
  assert.deepEqual(value('1970-01-01T00:00:00.000000001Z'), [1]);
  assert.deepEqual(value('2000-02-29T12:00:00.1234567899+00:30'), [951823800123456789]);
  assert.deepEqual(bindings('time.parse_rfc3339_ns("1970-01-01T00:00:00Z", x)'), [{ x: 0 }]);
  assert.deepEqual(bindings('time.parse_rfc3339_ns("1970-01-01T00:00:00Z", 1)'), []);
});

test('the int64 nanosecond bounds stand, one past them does not', () => {
  assert.ok(raw('1677-09-21T00:12:43.145224192-00:00').includes('"x":-9223372036854775808'));
  assert.ok(raw('2262-04-11T23:47:16.854775807-00:00').includes('"x":9223372036854775807'));
  const outside = 'time.parse_rfc3339_ns: time outside of valid range';
  fails('1677-09-21T00:12:43.145224191-00:00', outside);
  fails('2262-04-11T23:47:16.854775808-00:00', outside);
  fails('2262-04-11T23:47:16.854775807-00:01', outside);
  fails('1677-09-21T00:12:43.145224192+00:01', outside);
  fails('0000-01-01T00:00:00Z', outside);
  fails('9999-12-31T23:59:59Z', outside);
});

test("Go's general parser accepts what strict RFC 3339 would not", () => {
  assert.deepEqual(value('1970-01-01T3:04:05Z'), [11045000000000]);
  assert.deepEqual(value('1970-01-01T00:00:00,5Z'), [500000000]);
  assert.deepEqual(value('1970-01-02T00:00:00+24:60'), [-3600000000000]);
  assert.deepEqual(value('1970-01-01T00:00:00.123456789012345Z'), [123456789]);
});

test('field ranges are Go range errors', () => {
  fails('2020-13-01T00:00:00Z', range('2020-13-01T00:00:00Z', 'month'));
  fails('2020-00-01T00:00:00Z', range('2020-00-01T00:00:00Z', 'month'));
  fails('2020-01-01T24:00:00Z', range('2020-01-01T24:00:00Z', 'hour'));
  fails('2020-01-01T00:60:00Z', range('2020-01-01T00:60:00Z', 'minute'));
  fails('2020-01-01T00:00:60Z', range('2020-01-01T00:00:60Z', 'second'));
  fails('2020-01-01T00:00:00+25:00', range('2020-01-01T00:00:00+25:00', 'time zone offset hour'));
  fails('2020-01-01T00:00:00+24:61', range('2020-01-01T00:00:00+24:61', 'time zone offset minute'));
  fails('2019-02-29T00:00:00Z', range('2019-02-29T00:00:00Z', 'day'));
  fails('1900-02-29T00:00:00Z', range('1900-02-29T00:00:00Z', 'day'));
  fails('2020-04-31T00:00:00Z', range('2020-04-31T00:00:00Z', 'day'));
  fails('2020-01-00T00:00:00Z', range('2020-01-00T00:00:00Z', 'day'));
});

test('a piece that does not match is a cannot-parse error naming the rest', () => {
  fails('', cannot('', '', '2006'));
  fails('202-01-01T00:00:00Z', cannot('202-01-01T00:00:00Z', '202-01-01T00:00:00Z', '2006'));
  fails('2020-1-01T00:00:00Z', cannot('2020-1-01T00:00:00Z', '1-01T00:00:00Z', '01'));
  fails('2020-01-01 00:00:00Z', cannot('2020-01-01 00:00:00Z', ' 00:00:00Z', 'T'));
  fails('2020-01-01t00:00:00Z', cannot('2020-01-01t00:00:00Z', 't00:00:00Z', 'T'));
  fails('2020-01-01T00:00:00z', cannot('2020-01-01T00:00:00z', 'z', 'Z07:00'));
  fails('2020-01-01T00:00:00', cannot('2020-01-01T00:00:00', '', 'Z07:00'));
  fails('2020-01-01T00:00:00.Z', cannot('2020-01-01T00:00:00.Z', '.Z', 'Z07:00'));
  fails('2020-01-01T00:00:00+0000', cannot('2020-01-01T00:00:00+0000', '+0000', 'Z07:00'));
  fails(
    '2020-01-01T00:00:00Zx',
    'time.parse_rfc3339_ns: parsing time "2020-01-01T00:00:00Zx": extra text: "x"',
  );
});

test('a non-string operand is a type error', () => {
  assert.throws(
    () => rego({ query: 'x := time.parse_rfc3339_ns(input)', input: '42', strict: true }),
    (err) => {
      assert.deepEqual(
        [err.code, err.message],
        ['eval_type_error', 'time.parse_rfc3339_ns: operand 1 must be string but got number'],
      );
      return true;
    },
  );
});

test('civilOf breaks nanoseconds into the UTC civil time', () => {
  assert.deepEqual(civilOf(0n), {
    year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0, nanos: 0, weekday: 4, yday: 1,
  });
  assert.deepEqual(civilOf(-1n), {
    year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59,
    nanos: 999999999, weekday: 3, yday: 365,
  });
  assert.deepEqual(civilOf(951782400000000000n), {
    year: 2000, month: 2, day: 29, hour: 0, minute: 0, second: 0, nanos: 0, weekday: 2, yday: 60,
  });
  assert.deepEqual(civilOf(-9223372036854775808n), {
    year: 1677, month: 9, day: 21, hour: 0, minute: 12, second: 43,
    nanos: 145224192, weekday: 2, yday: 264,
  });
  assert.deepEqual(civilOf(9223372036854775807n), {
    year: 2262, month: 4, day: 11, hour: 23, minute: 47, second: 16,
    nanos: 854775807, weekday: 5, yday: 101,
  });
});
