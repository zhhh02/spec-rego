// L080-units: units.parse, units.parse_bytes. Expected outcomes are OPA v1.23.0's:
// the two share the amount/unit split (quotes dropped, an e/E before a digit is a
// scientific exponent and otherwise the exa unit) and the error words, but
// units.parse multiplies exactly and prints a non-integer with ten decimal places
// (milli being the float64 nearest 0.001, so 1000m prints 1.0000000000), while
// units.parse_bytes lower-cases, multiplies in a 64-bit big.Float and truncates
// toward zero. A magnitude past 10^32768 either way, or a scientific exponent of
// more than six digits, is `exponent too large`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const bindings = (query, extra = {}) =>
  JSON.parse(rego({ query, ...extra })).map((row) => row.bindings ?? {});
const value = (query, extra) => bindings(`x := ${query}`, extra).map((row) => row.x);
// The result text itself, for number spellings JSON.parse would erase.
const raw = (query, extra = {}) => rego({ query: `x := ${query}`, ...extra });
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

test('units.parse of decimal and binary units, m apart from M', () => {
  assert.deepEqual(value('units.parse("42")'), [42]);
  assert.deepEqual(value('units.parse("10K")'), [10000]);
  assert.deepEqual(value('units.parse("10k")'), [10000]);
  assert.deepEqual(value('units.parse("10Ki")'), [10240]);
  assert.deepEqual(value('units.parse("10KI")'), [10240]);
  assert.deepEqual(value('units.parse("100M")'), [100000000]);
  assert.deepEqual(value('units.parse("100mi")'), [104857600]);
  assert.deepEqual(value('units.parse("100g")'), [100000000000]);
  assert.deepEqual(value('units.parse("10e")'), [10000000000000000000]);
  assert.deepEqual(value('units.parse("10Ei")'), [11529215046068469760]);
  assert.ok(raw('units.parse("500m")').includes('"x":0.5000000000'));
  assert.ok(raw('units.parse("1000m")').includes('"x":1.0000000000'));
  assert.ok(raw('units.parse("1m")').includes('"x":0.0010000000'));
  assert.ok(raw('units.parse("-3.5E2m")').includes('"x":-0.3500000000'));
  assert.deepEqual(bindings('units.parse("1K", x)'), [{ x: 1000 }]);
  assert.deepEqual(bindings('units.parse("1K", 1000)'), [{}]);
  assert.deepEqual(bindings('units.parse("1K", 999)'), []);
});

test('units.parse prints a non-integer with ten decimal places', () => {
  assert.ok(raw('units.parse("1.1Ki")').includes('"x":1126.4000000000'));
  assert.ok(raw('units.parse("0.5")').includes('"x":0.5000000000'));
  assert.ok(raw('units.parse("-0.5")').includes('"x":-0.5000000000'));
  // Rounded half away from zero at the tenth place, and under it to zero,
  // a negative result keeping its sign.
  assert.ok(raw('units.parse("0.00000000005")').includes('"x":0.0000000001'));
  assert.ok(raw('units.parse("-0.00000000005")').includes('"x":-0.0000000001'));
  assert.ok(raw('units.parse("0.000000000049")').includes('"x":0.0000000000'));
  assert.ok(raw('units.parse("1e-30000")').includes('"x":0.0000000000'));
  assert.ok(raw('units.parse("-1e-30000")').includes('"x":-0.0000000000'));
  assert.deepEqual(value('units.parse("0")'), [0]);
  assert.deepEqual(value('units.parse("-0.0")'), [0]);
  assert.deepEqual(value('units.parse("0e999999K")'), [0]);
});

test('units.parse_bytes truncates toward zero through a 64-bit float', () => {
  assert.deepEqual(value('units.parse_bytes("1KB")'), [1000]);
  assert.deepEqual(value('units.parse_bytes("1KiB")'), [1024]);
  assert.deepEqual(value('units.parse_bytes("100m")'), [100000000]);
  assert.deepEqual(value('units.parse_bytes("100mi")'), [104857600]);
  assert.deepEqual(value('units.parse_bytes("1.1KiB")'), [1126]);
  assert.deepEqual(value('units.parse_bytes("1.999")'), [1]);
  assert.deepEqual(value('units.parse_bytes("-1.5KB")'), [-1500]);
  assert.deepEqual(value('units.parse_bytes("-0.5")'), [0]);
  // The float lands a hair under the exact thousand, as OPA's does.
  assert.deepEqual(value('units.parse_bytes("0.001mb")'), [999]);
  assert.deepEqual(bindings('units.parse_bytes("1KB", x)'), [{ x: 1000 }]);
});

test('the amount: signs, dots and scientific notation against the exa unit', () => {
  assert.deepEqual(value('units.parse("+1.5K")'), [1500]);
  assert.deepEqual(value('units.parse(".5K")'), [500]);
  assert.deepEqual(value('units.parse("5.K")'), [5000]);
  assert.deepEqual(value('units.parse("1e3K")'), [1000000]);
  assert.deepEqual(value('units.parse("1e+3K")'), [1000000]);
  assert.deepEqual(value('units.parse_bytes("1e+3KB")'), [1000000]);
  assert.deepEqual(value('units.parse_bytes("1e-2KB")'), [10]);
  assert.deepEqual(value('units.parse("5E")'), [5000000000000000000]);
  assert.deepEqual(value('units.parse("1e3e")'), [1000000000000000000000]);
  assert.deepEqual(value('units.parse("\\"100TI\\"")'), [109951162777600]);
  assert.deepEqual(value('units.parse_bytes("\\"100TIB\\"")'), [109951162777600]);
});

test('no amount, a bad amount, spaces and an unknown unit', () => {
  for (const [fn, noAmount, badAmount] of [
    ['units.parse', 'no amount provided', 'could not parse amount to a number'],
    ['units.parse_bytes', 'no byte amount provided', 'could not parse byte amount to a number'],
  ]) {
    for (const s of ['', 'G', 'foo', '-K']) {
      fails(`${fn}("${s}")`, 'eval_builtin_error', `${fn}: ${noAmount}`);
    }
    for (const s of ['0.0.0', '.5.2', '.']) {
      fails(`${fn}("${s}")`, 'eval_builtin_error', `${fn}: ${badAmount}`);
    }
    for (const s of ['100 k', ' 327Mi ']) {
      fails(`${fn}("${s}")`, 'eval_builtin_error',
        `${fn}: spaces not allowed in resource strings`);
    }
  }
  fails('units.parse("1X")', 'eval_builtin_error', 'units.parse: unit X not recognized');
  fails('units.parse("1b")', 'eval_builtin_error', 'units.parse: unit b not recognized');
  fails('units.parse_bytes("1X")', 'eval_builtin_error',
    'units.parse_bytes: byte unit x not recognized');
  fails('units.parse_bytes("1b")', 'eval_builtin_error',
    'units.parse_bytes: byte unit b not recognized');
  // The unit is recognised before the amount is read as a number.
  fails('units.parse("0.0.0X")', 'eval_builtin_error', 'units.parse: unit X not recognized');
});

test('a magnitude past the bound is exponent too large, before expansion', () => {
  assert.deepEqual(value('units.parse("1e30000") > 0'), [true]);
  assert.deepEqual(value('units.parse_bytes("1e30000KB") > 0'), [true]);
  assert.deepEqual(value('units.parse("1e32768") > 0'), [true]);
  assert.ok(raw('units.parse("1e-32768")').includes('"x":0.0000000000'));
  assert.deepEqual(value('units.parse(sprintf("1.%040000d", [0]))'), [1]);
  for (const fn of ['units.parse', 'units.parse_bytes']) {
    for (const s of ['1e999999', '1e-999999', '1e32769', '1e-32769',
      '1e1000000', '0e1000000', '1e0000001']) {
      fails(`${fn}("${s}")`, 'eval_builtin_error', `${fn}: exponent too large`);
    }
    fails(`${fn}(sprintf("1%040000d", [0]))`, 'eval_builtin_error',
      `${fn}: exponent too large`);
  }
});

test('a non-string operand is a type error naming the type', () => {
  for (const fn of ['units.parse', 'units.parse_bytes']) {
    fails(`${fn}(input)`, 'eval_type_error',
      `${fn}: operand 1 must be string but got number`, { input: '1' });
    fails(`${fn}(input)`, 'eval_type_error',
      `${fn}: operand 1 must be string but got null`, { input: 'null' });
    fails(`${fn}(input)`, 'eval_type_error',
      `${fn}: operand 1 must be string but got array`, { input: '[1]' });
  }
});
