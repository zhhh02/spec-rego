// L070-base64-hex: prebuilt tests. Expected outcomes are OPA v1.23.0's (Go's encoding/base64 and encoding/hex).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const bound = (query) => JSON.parse(rego({ query })).map((row) => row.bindings?.x);
// Wrong-typed literals are compile errors in OPA; runtime refusal is tested through input.
const boundIn = (query, input) => JSON.parse(rego({ query, input })).map((row) => row.bindings?.x);
const strictError = (query) => {
  try {
    rego({ query, strict: true });
  } catch (e) {
    return [e.code, e.message];
  }
  throw new Error(`no error from ${query}`);
};

test('base64 encode and decode', () => {
  assert.deepEqual(bound('x := base64.encode("hello")'), ['aGVsbG8=']);
  assert.deepEqual(bound('x := base64.encode("")'), ['']);
  assert.deepEqual(bound('x := base64.encode("subjects?_d")'), ['c3ViamVjdHM/X2Q=']);
  assert.deepEqual(bound('x := base64.encode("é")'), ['w6k=']);
  assert.deepEqual(bound('x := base64.decode("aGVsbG8=")'), ['hello']);
  assert.deepEqual(bound('x := base64.decode("")'), ['']);
  assert.deepEqual(bound('x := base64.decode("w6k=")'), ['é']);
  // Go's decoder skips CR and LF wherever they fall, padding included.
  assert.deepEqual(bound('x := base64.decode("aGVs\\nbG8=")'), ['hello']);
  assert.deepEqual(bound('x := base64.decode("aGVsbG8=\\r\\n")'), ['hello']);
  assert.deepEqual(bound('x := base64.decode("ab\\n==\\n")'), ['i']);
  // Bytes that are not well-formed UTF-8 read back as U+FFFD, one per byte.
  assert.deepEqual(bound('x := base64.decode("/w==")'), ['\uFFFD']);
  assert.deepEqual(bound('x := count(base64.decode("2E84ZuPUd7zfvCZSNEchVpDEIj6PL7JfLpIqyxVG16k="))'), [30]);
  assert.deepEqual(boundIn('x := base64.encode(input)', '1'), []);
  assert.deepEqual(boundIn('x := base64.decode(input)', 'true'), []);
});

test('base64 decode errors name Go\'s corrupt input byte', () => {
  const err = (q, at) => assert.deepEqual(strictError(q),
    ['eval_builtin_error', `base64.decode: illegal base64 data at input byte ${at}`]);
  err('x := base64.decode("abc")', 0); // unpadded tail: the quantum's start
  err('x := base64.decode("abcdabc")', 4);
  err('x := base64.decode("aGVsbG8")', 4);
  err('x := base64.decode("ab=")', 3); // second pad missing: the input's length
  err('x := base64.decode("ab=x")', 2); // second pad wrong: the first pad
  err('x := base64.decode("a===")', 1); // padding after one digit
  err('x := base64.decode("====")', 0);
  err('x := base64.decode("aGVsbG8=\\nx")', 9); // garbage after padding
  err('x := base64.decode("aGVsbG8 ")', 7); // a space is not skipped
  err('x := base64.decode("é")', 0); // byte index, not character index
  assert.deepEqual(bound('x := base64.decode("abc")'), []); // undefined when not strict
});

test('base64.is_valid is whether the padded standard decoding parses', () => {
  assert.deepEqual(bound('x := base64.is_valid("aGVsbG8=")'), [true]);
  assert.deepEqual(bound('x := base64.is_valid("")'), [true]);
  assert.deepEqual(bound('x := base64.is_valid("aGVsbG8=\\n")'), [true]);
  assert.deepEqual(bound('x := base64.is_valid("abc")'), [false]);
  assert.deepEqual(bound('x := base64.is_valid("aGVsbG8")'), [false]);
  assert.deepEqual(bound('x := base64.is_valid("{\'not\':\'base64\'}")'), [false]);
  assert.deepEqual(boundIn('x := base64.is_valid(input)', '1'), []);
});

test('base64url encode, encode_no_pad and decode', () => {
  assert.deepEqual(bound('x := base64url.encode("hello")'), ['aGVsbG8=']);
  assert.deepEqual(bound('x := base64url.encode("subjects?_d")'), ['c3ViamVjdHM_X2Q=']);
  assert.deepEqual(bound('x := base64url.encode_no_pad("hello")'), ['aGVsbG8']);
  assert.deepEqual(bound('x := base64url.encode_no_pad("")'), ['']);
  assert.deepEqual(bound('x := base64url.decode("aGVsbG8=")'), ['hello']);
  assert.deepEqual(bound('x := base64url.decode("aGVsbG8")'), ['hello']);
  assert.deepEqual(bound('x := base64url.decode("-_8")'), ['\uFFFD\uFFFD']);
  assert.deepEqual(bound('x := base64url.decode("aGVsbG8\\n")'), ['hello']);
  assert.deepEqual(strictError('x := base64url.decode("aGVsbG8==")'),
    ['eval_builtin_error', 'base64url.decode: illegal base64 data at input byte 7']);
  assert.deepEqual(strictError('x := base64url.decode("a")'),
    ['eval_builtin_error', 'base64url.decode: illegal base64 data at input byte 0']);
  assert.deepEqual(boundIn('x := base64url.decode(input)', '[]'), []);
});

test('hex encode and decode', () => {
  assert.deepEqual(bound('x := hex.encode("lorem ipsum")'), ['6c6f72656d20697073756d']);
  assert.deepEqual(bound('x := hex.encode("")'), ['']);
  assert.deepEqual(bound('x := hex.encode("é")'), ['c3a9']);
  assert.deepEqual(bound('x := hex.decode("6c6f72656d20697073756d")'), ['lorem ipsum']);
  assert.deepEqual(bound('x := hex.decode("6C6F")'), ['lo']);
  assert.deepEqual(bound('x := hex.decode("")'), ['']);
  assert.deepEqual(bound('x := hex.decode("ff")'), ['\uFFFD']);
  assert.deepEqual(boundIn('x := hex.encode(input)', 'null'), []);
});

test('hex decode errors are Go\'s, invalid byte before odd length', () => {
  const err = (q, message) => assert.deepEqual(strictError(q), ['eval_builtin_error', `hex.decode: ${message}`]);
  err('x := hex.decode("fghijkl")', "encoding/hex: invalid byte: U+0067 'g'");
  err('x := hex.decode("ab\\n")', 'encoding/hex: invalid byte: U+000A');
  err('x := hex.decode("é")', "encoding/hex: invalid byte: U+00C3 'Ã'");
  err('x := hex.decode("a\'")', "encoding/hex: invalid byte: U+0027 '\\''");
  err('x := hex.decode("abc")', 'encoding/hex: odd length hex string');
  err('x := hex.decode("a")', 'encoding/hex: odd length hex string');
  assert.deepEqual(bound('x := hex.decode("zz")'), []);
});
