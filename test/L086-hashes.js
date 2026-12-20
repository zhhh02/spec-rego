// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256. Expected outcomes are
// OPA v1.23.0's: the lowercase hex digest of the operand's UTF-8 bytes, at the
// padding boundaries (55, 56 and 64 bytes) as anywhere else.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';
import { digest } from '../src/builtins/hashes.js';

const bindings = (query, extra = {}) =>
  JSON.parse(rego({ query, ...extra })).map((row) => row.bindings ?? {});
const value = (query, extra) => bindings(`x := ${query}`, extra).map((row) => row.x);
const q = (s) => JSON.stringify(s);

const VECTORS = [
  ['', 'd41d8cd98f00b204e9800998ecf8427e',
    'da39a3ee5e6b4b0d3255bfef95601890afd80709',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['abc', '900150983cd24fb0d6963f7d28e17f72',
    'a9993e364706816aba3e25717850c26c9cd0d89d',
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  ['lorem ipsum', '80a751fde577028640c419000e33eba6',
    'bfb7759a67daeb65410490b4d98bb9da7d1ea2ce',
    '5e2bf57d3f40c4b6df69daf1936cb766f832374b4fc0259a7cbff06e2f70f269'],
  ['The quick brown fox jumps over the lazy dog', '9e107d9d372bb6826bd81d3542a419d6',
    '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12',
    'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592'],
  ['héllo 🌍', 'a4115cc10566f0181d01df50100b37ff',
    '3d100d877e936e4baff8c55a424233d2383c315f',
    'cbbcee01a3fc5f1c0db23e02be25316adf28ede876031fdbabe5f4fabe47ed7f'],
  ['哲瀚', '7106766dd46193b7f28f055083b0e515',
    'ba761da69dec431876803ed6b356e6e606251a82',
    'b1ce7eaa849988840c299bdcb20c35d252881d156e996230e8a1b4e8309fd990'],
  ['a'.repeat(55), 'ef1772b6dff9a122358552954ad0df65',
    'c1c8bbdc22796e28c0e15163d20899b65621d65a',
    '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318'],
  ['a'.repeat(56), '3b0c8ac703f828b04c6c197006d17218',
    'c2db330f6083854c99d4b5bfb6e8f29f201be699',
    'b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a'],
  ['a'.repeat(64), '014842d480b571495a4a0363793f7367',
    '0098ba824b5c16427bd7a1122a5a442a25ec644d',
    'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb'],
  ['a'.repeat(1000), 'cabe45dcc9ae5b66ba86600cca6b8ba8',
    '291e9a6c66994949b57ba5e650361e98fc36b1ba',
    '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3'],
];

test('crypto.md5, crypto.sha1 and crypto.sha256 of known strings', () => {
  for (const [s, md5, sha1, sha256] of VECTORS) {
    assert.deepEqual(value(`crypto.md5(${q(s)})`), [md5], `md5 ${q(s)}`);
    assert.deepEqual(value(`crypto.sha1(${q(s)})`), [sha1], `sha1 ${q(s)}`);
    assert.deepEqual(value(`crypto.sha256(${q(s)})`), [sha256], `sha256 ${q(s)}`);
  }
});

test('the output argument form binds and matches', () => {
  assert.deepEqual(bindings('crypto.md5("lorem ipsum", x)'),
    [{ x: '80a751fde577028640c419000e33eba6' }]);
  const sha256abc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
  assert.deepEqual(bindings(`crypto.sha256("abc", ${q(sha256abc)})`), [{}]);
  assert.deepEqual(bindings('crypto.sha1("abc", "00")'), []);
  assert.deepEqual(value('crypto.md5(input)', { input: '"abc"' }),
    ['900150983cd24fb0d6963f7d28e17f72']);
});

test('a non-string operand is an operand type error', () => {
  for (const [name, input, type] of [
    ['crypto.md5', '42', 'number'],
    ['crypto.sha1', 'true', 'boolean'],
    ['crypto.sha256', '[]', 'array'],
    ['crypto.md5', 'null', 'null'],
    ['crypto.sha256', '{}', 'object'],
  ]) {
    assert.deepEqual(bindings(`x := ${name}(input)`, { input }), [], name);
    assert.throws(
      () => rego({ query: `x := ${name}(input)`, input, strict: true }),
      (err) => {
        assert.deepEqual([err.name, err.code, err.message],
          ['RegoError', 'eval_type_error', `${name}: operand 1 must be string but got ${type}`]);
        return true;
      },
      name,
    );
  }
});

test('digest export digests raw bytes', () => {
  const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  assert.equal(hex(digest('md5', new Uint8Array(0))), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(hex(digest('sha1', Uint8Array.from([0x61, 0x62, 0x63]))),
    'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(digest('sha256', Uint8Array.from([0])).length, 32);
  assert.equal(digest('md5', [0x61, 0x62, 0x63]).length, 16);
  assert.throws(() => digest('sha512', new Uint8Array(0)), /unknown algorithm/);
});
