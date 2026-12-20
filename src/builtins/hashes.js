// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256. Its row is in DESIGN.md
// "Leaves".
//
// OPA v1.23.0's three digest builtins (topdown/crypto.go): the lowercase hex of
// the MD5, SHA-1 or SHA-256 of the operand string's UTF-8 bytes, computed here
// in plain JavaScript (RFC 1321 and FIPS 180-4) -- no host hash function. The
// round constants are the standards' own derivations, taken at load: MD5's are
// floor(|sin(i + 1)| * 2^32), SHA-256's the fractional parts of the cube roots
// of the first 64 primes (its initial state, of the square roots of the first
// 8), each scaled by 2^32; a double holds every one exactly enough that the
// floor is the table's entry. A non-string operand is the usual operand type
// error; the digest itself never fails. Whether an error stops the query or
// only leaves the call undefined is the evaluator's business, as everywhere.

import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const rotl = (x, n) => (x << n) | (x >>> (32 - n));
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

// The message padded as all three digests pad it: a 0x80 byte, zeros to 56 mod
// 64, then the bit length in 64 bits -- little-endian for MD5, big-endian for
// the SHAs, as are the message words each reads.
function padded(bytes, littleEndian) {
  const length = bytes.length;
  const total = length + 9 + ((64 - ((length + 9) % 64)) % 64);
  const out = new Uint8Array(total);
  out.set(bytes);
  out[length] = 0x80;
  const view = new DataView(out.buffer);
  const low = (length % 0x20000000) * 8;
  const high = Math.floor(length / 0x20000000);
  view.setUint32(total - 8, littleEndian ? low : high, littleEndian);
  view.setUint32(total - 4, littleEndian ? high : low, littleEndian);
  return view;
}

function wordsOf(view, offset, count, littleEndian) {
  const words = new Array(count);
  for (let i = 0; i < count; i++) {
    words[i] = view.getUint32(offset + 4 * i, littleEndian) | 0;
  }
  return words;
}

function stateBytes(state, littleEndian) {
  const out = new Uint8Array(4 * state.length);
  const view = new DataView(out.buffer);
  state.forEach((word, i) => view.setUint32(4 * i, word >>> 0, littleEndian));
  return out;
}

const MD5_SHIFTS = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) | 0);

function md5(bytes) {
  const view = padded(bytes, true);
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
  for (let offset = 0; offset < view.byteLength; offset += 64) {
    const m = wordsOf(view, offset, 16, true);
    let [a, b, c, d] = [a0, b0, c0, d0];
    for (let i = 0; i < 64; i++) {
      let f;
      let g;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const next = (b + rotl((a + f + MD5_K[i] + m[g]) | 0, MD5_SHIFTS[i])) | 0;
      [a, b, c, d] = [d, next, b, c];
    }
    a0 = (a0 + a) | 0;
    b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0;
    d0 = (d0 + d) | 0;
  }
  return stateBytes([a0, b0, c0, d0], true);
}

function sha1(bytes) {
  const view = padded(bytes, false);
  let [h0, h1, h2, h3, h4] =
    [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0];
  for (let offset = 0; offset < view.byteLength; offset += 64) {
    const w = wordsOf(view, offset, 16, false);
    for (let i = 16; i < 80; i++) {
      w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    let [a, b, c, d, e] = [h0, h1, h2, h3, h4];
    for (let i = 0; i < 80; i++) {
      let f;
      let k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc | 0;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6 | 0;
      }
      const next = (rotl(a, 5) + f + e + k + w[i]) | 0;
      [a, b, c, d, e] = [next, a, rotl(b, 30), c, d];
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }
  return stateBytes([h0, h1, h2, h3, h4], false);
}

const PRIMES = [];
for (let n = 2; PRIMES.length < 64; n++) {
  if (PRIMES.every((p) => p * p > n || n % p !== 0)) PRIMES.push(n);
}
const frac32 = (x) => Math.floor((x - Math.floor(x)) * 0x100000000) | 0;
const SHA256_H = PRIMES.slice(0, 8).map((p) => frac32(Math.sqrt(p)));
const SHA256_K = PRIMES.map((p) => frac32(Math.cbrt(p)));

function sha256(bytes) {
  const view = padded(bytes, false);
  const h = [...SHA256_H];
  for (let offset = 0; offset < view.byteLength; offset += 64) {
    const w = wordsOf(view, offset, 16, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const sum1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = (hh + sum1 + choose + SHA256_K[i] + w[i]) | 0;
      const sum0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (sum0 + majority) | 0;
      [a, b, c, d, e, f, g, hh] =
        [(temp1 + temp2) | 0, a, b, c, (d + temp1) | 0, e, f, g];
    }
    [a, b, c, d, e, f, g, hh].forEach((word, i) => {
      h[i] = (h[i] + word) | 0;
    });
  }
  return stateBytes(h, false);
}

const DIGESTS = { md5, sha1, sha256 };

// digest(algorithm, bytes): the digest (a Uint8Array) of `bytes` under md5, sha1
// or sha256. `bytes` is a Uint8Array (any array of byte values is taken as one).
export function digest(algorithm, bytes) {
  const fn = DIGESTS[algorithm];
  if (fn === undefined) throw new Error(`digest: unknown algorithm ${algorithm}`);
  return fn(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
}

// The UTF-8 bytes of a string, as Go holds it. A lone surrogate -- no Rego value
// carries one -- encodes as U+FFFD, as Go's conversion of one does.
function utf8(text) {
  const bytes = [];
  for (let i = 0; i < text.length; i++) {
    let cp = text.codePointAt(i);
    if (cp > 0xffff) i++;
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return Uint8Array.from(bytes);
}

const hexOf = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

function hashBuiltin(name, algorithm) {
  return ([value]) => {
    operandOf(name, 1, value, 'string');
    return hexOf(digest(algorithm, utf8(value)));
  };
}

defineBuiltin('crypto.md5', { fn: hashBuiltin('crypto.md5', 'md5') });
defineBuiltin('crypto.sha1', { fn: hashBuiltin('crypto.sha1', 'sha1') });
defineBuiltin('crypto.sha256', { fn: hashBuiltin('crypto.sha256', 'sha256') });
