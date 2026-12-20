// L081-semver: semver.is_valid, semver.compare. Expected outcomes are OPA
// v1.23.0's: strict SemVer (no leading zeros in the core or in a numeric
// pre-release identifier, no empty pre-release/build section or identifier),
// a single leading lowercase v let through, core numbers bounded by int64,
// build metadata ignored in precedence. is_valid takes any value and answers
// false for a non-string; compare's invalid string is a builtin error naming
// the operand and quoting the string.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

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

test('semver.is_valid of well-formed versions', () => {
  for (const s of ['0.0.0', '1.2.3', '10.20.30', '1.2.3-alpha', '1.2.3-alpha.1',
    '1.2.3-0.3.7', '1.2.3-x-y-z--', '1.2.3-0', '1.2.3-0a', '1.2.3+01',
    '1.2.3+build.5', '1.2.3-rc.1+build-5', 'v1.2.3', 'v1.1.12-rc1+foo',
    '9223372036854775807.0.0']) {
    assert.deepEqual(value(`semver.is_valid("${s}")`), [true], s);
  }
  assert.deepEqual(bindings('semver.is_valid("1.2.3", x)'), [{ x: true }]);
});

test('semver.is_valid refuses the strictness OPA added and the rest', () => {
  for (const s of ['', '1', '1.2', '1.2.3.4', '01.2.3', '1.02.3', '1.2.03',
    '1.2.3-01', '1.2.3-alpha.01', '1.2.3-', '1.2.3+', '1.2.3-a..b',
    '1.2.3-.a', '1.2.3-a.', '1.2.3+a..b', '1.2.3+a+b', '1.2.3-a_b',
    'V1.2.3', 'vv1.2.3', 'v01.2.3', ' 1.2.3', '1.2.3 ', '-1.2.3', '+1.2.3',
    '9223372036854775808.0.0', '1.9223372036854775808.0']) {
    assert.deepEqual(value(`semver.is_valid("${s}")`), [false], s);
  }
});

test('semver.is_valid of a non-string is false, never an error', () => {
  for (const input of ['1', 'true', 'null', '[1]', '{"a":1}']) {
    assert.deepEqual(value('semver.is_valid(input)', { input }), [false], input);
  }
  const modules = ['package test\n\np := semver.is_valid({1, 2})\n'];
  assert.deepEqual(bindings('data.test.p = x', { modules }), [{ x: false }]);
});

test('semver.compare by core, pre-release and build', () => {
  const cases = [
    ['1.0.0', '2.0.0', -1], ['2.0.0', '1.0.0', 1], ['1.0.0', '1.0.0', 0],
    ['1.9.0', '1.10.0', -1], ['1.0.9', '1.0.10', -1],
    ['1.0.0-alpha', '1.0.0', -1], ['1.0.0', '1.0.0-alpha', 1],
    ['1.0.0-alpha', '1.0.0-alpha.1', -1],
    ['1.0.0-alpha.1', '1.0.0-alpha.beta', -1],
    ['1.0.0-alpha.beta', '1.0.0-beta', -1],
    ['1.0.0-beta', '1.0.0-beta.2', -1],
    ['1.0.0-beta.2', '1.0.0-beta.11', -1],
    ['1.0.0-beta.11', '1.0.0-rc.1', -1],
    ['1.0.0-rc.1', '1.0.0', -1],
    ['1.2.3-0', '1.2.3-1', -1], ['1.2.3-2', '1.2.3-10', -1],
    ['1.2.3-1', '1.2.3-a', -1], ['1.2.3-a', '1.2.3-1', 1],
    ['1.2.3+01', '1.2.3+2', 0], ['1.2.3+a', '1.2.3', 0],
    ['v1.2.3', '1.2.3', 0], ['v2.0.0', '1.0.0', 1],
  ];
  for (const [a, b, want] of cases) {
    assert.deepEqual(value(`semver.compare("${a}", "${b}")`), [want], `${a} vs ${b}`);
  }
  assert.deepEqual(bindings('semver.compare("1.0.0", "2.0.0", x)'), [{ x: -1 }]);
  assert.deepEqual(bindings('semver.compare("1.0.0", "2.0.0", -1)'), [{}]);
  assert.deepEqual(bindings('semver.compare("1.0.0", "2.0.0", 1)'), []);
});

test('semver.compare of an invalid string names the operand', () => {
  fails('semver.compare("1", "1.0.0")', 'eval_builtin_error',
    'semver.compare: operand 1: string "1" is not a valid SemVer');
  fails('semver.compare("1.0.0", "1")', 'eval_builtin_error',
    'semver.compare: operand 2: string "1" is not a valid SemVer');
  fails('semver.compare("1.02.3", "1.2.3-01")', 'eval_builtin_error',
    'semver.compare: operand 1: string "1.02.3" is not a valid SemVer');
  fails('semver.compare("1.2.3", "1.2.3-")', 'eval_builtin_error',
    'semver.compare: operand 2: string "1.2.3-" is not a valid SemVer');
  // The string is Go-quoted in the message.
  fails('semver.compare(input, "1.0.0")', 'eval_builtin_error',
    'semver.compare: operand 1: string "a\\"b\\n" is not a valid SemVer',
    { input: '"a\\"b\\n"' });
});

test('semver.compare operand types are checked before either is read', () => {
  fails('semver.compare(input, "1.0.0")', 'eval_type_error',
    'semver.compare: operand 1 must be string but got number', { input: '1' });
  fails('semver.compare("1.0.0", input)', 'eval_type_error',
    'semver.compare: operand 2 must be string but got boolean', { input: 'true' });
  fails('semver.compare("bad", input)', 'eval_type_error',
    'semver.compare: operand 2 must be string but got number', { input: '1' });
});
