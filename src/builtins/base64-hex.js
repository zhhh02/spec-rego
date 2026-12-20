// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode, .encode_no_pad, .decode, hex.encode,
// .decode. Its row is in DESIGN.md "Leaves".
//
// OPA's encoding builtins (topdown/encoding.go) are Go's encoding/base64 and encoding/hex over the string's
// UTF-8 bytes. Decoding follows Go's decoder quantum for quantum, so the byte index in `illegal base64 data at
// input byte N` is Go's: CR and LF are skipped wherever they fall, padding must complete the final quantum (the
// standard encoding refuses an unpadded tail, which is also what base64.is_valid reports), and garbage after
// padding is an error at the garbage. base64url.decode accepts the padded and the unpadded spelling, trying
// Go's URLEncoding first and RawURLEncoding second. Decoded bytes that are not well-formed UTF-8 read back
// with each such byte as U+FFFD, as OPA's JSON output writes a Go string holding them; a lone surrogate in an
// operand (which no value here holds) encodes as U+FFFD, the bytes Go would have for it.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const HEX_DIGITS = '0123456789abcdef';

/** The UTF-8 bytes of `s` as an array of numbers. */
function utf8Bytes(s) {
  const bytes = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return bytes;
}

// The second byte of a multi-byte sequence is range-checked by the lead byte (no overlong forms, no
// surrogates, nothing past U+10FFFF); the rest are plain continuation bytes.
const SECOND_BYTE = new Map([
  [0xe0, [0xa0, 0xbf]],
  [0xed, [0x80, 0x9f]],
  [0xf0, [0x90, 0xbf]],
  [0xf4, [0x80, 0x8f]],
]);

/** The length of the well-formed UTF-8 sequence starting at `bytes[i]`, or 0 when there is none. */
function sequenceLength(bytes, i) {
  const lead = bytes[i];
  const length = lead >= 0xc2 && lead <= 0xdf ? 2 : lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 0;
  if (length === 0 || i + length > bytes.length) return 0;
  const [lo, hi] = SECOND_BYTE.get(lead) ?? [0x80, 0xbf];
  if (bytes[i + 1] < lo || bytes[i + 1] > hi) return 0;
  for (let j = 2; j < length; j++) {
    if (bytes[i + j] < 0x80 || bytes[i + j] > 0xbf) return 0;
  }
  return length;
}

/** The text of UTF-8 `bytes`, each byte starting no well-formed sequence read as U+FFFD (Go's utf8.DecodeRune). */
function textOfBytes(bytes) {
  const parts = [];
  for (let i = 0; i < bytes.length;) {
    const length = bytes[i] < 0x80 ? 1 : sequenceLength(bytes, i);
    if (length === 0) {
      parts.push('\uFFFD');
      i += 1;
      continue;
    }
    let cp = bytes[i] & (length === 1 ? 0x7f : 0x7f >> length);
    for (let j = 1; j < length; j++) cp = (cp << 6) | (bytes[i + j] & 0x3f);
    parts.push(String.fromCodePoint(cp));
    i += length;
  }
  return parts.join('');
}

/** Go's EncodeToString: `bytes` in `alphabet`, with `=` padding unless `pad` is false. */
function encode64(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const have = Math.min(3, bytes.length - i);
    const v = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += alphabet[v >> 18] + alphabet[(v >> 12) & 0x3f];
    out += have > 1 ? alphabet[(v >> 6) & 0x3f] : pad ? '=' : '';
    out += have > 2 ? alphabet[v & 0x3f] : pad ? '=' : '';
  }
  return out;
}

const isNewline = (b) => b === 0x0a || b === 0x0d;

/**
 * One quantum of Go's decodeQuantum over `src` from `si`: { si, bytes } for the bytes it yields, or { error }
 * with the input byte index Go's CorruptInputError names. `values` maps an alphabet byte to its 6-bit value;
 * `padded` is false for Go's NoPadding encodings, where `=` is just an illegal byte.
 */
function decodeQuantum(src, si, values, padded) {
  const digits = [0, 0, 0, 0];
  let dlen = 4;
  for (let j = 0; j < 4; j++) {
    if (si === src.length) {
      if (j === 0) return { si, bytes: [] };
      if (j === 1 || padded) return { error: si - j };
      dlen = j;
      break;
    }
    const b = src[si];
    si += 1;
    const v = values.get(b);
    if (v !== undefined) {
      digits[j] = v;
      continue;
    }
    if (isNewline(b)) {
      j -= 1;
      continue;
    }
    if (!padded || b !== 0x3d || j < 2) return { error: si - 1 };
    if (j === 2) {
      while (si < src.length && isNewline(src[si])) si += 1;
      if (si === src.length) return { error: src.length };
      if (src[si] !== 0x3d) return { error: si - 1 };
      si += 1;
    }
    while (si < src.length && isNewline(src[si])) si += 1;
    if (si < src.length) return { error: si };
    dlen = j;
    break;
  }
  const v = (digits[0] << 18) | (digits[1] << 12) | (digits[2] << 6) | digits[3];
  return { si, bytes: [v >> 16, (v >> 8) & 0xff, v & 0xff].slice(0, dlen - 1) };
}

/** Go's DecodeString of `text`: { bytes }, or { error } with Go's corrupt-input byte index. */
function decode64(text, alphabet, padded) {
  const src = utf8Bytes(text);
  const values = new Map([...alphabet].map((c, i) => [c.charCodeAt(0), i]));
  const bytes = [];
  let si = 0;
  while (si < src.length) {
    const quantum = decodeQuantum(src, si, values, padded);
    if (quantum.bytes === undefined) return quantum;
    bytes.push(...quantum.bytes);
    si = quantum.si;
  }
  return { bytes };
}

/** base64url.decode's reading: the padded spelling when it parses, else the unpadded one's outcome. */
function decode64Url(text) {
  const padded = decode64(text, URL_ALPHABET, true);
  return padded.bytes !== undefined ? padded : decode64(text, URL_ALPHABET, false);
}

function decodeOrThrow(name, decoded) {
  if (decoded.bytes === undefined) {
    throw builtinError(name, `illegal base64 data at input byte ${decoded.error}`);
  }
  return textOfBytes(decoded.bytes);
}

/** The value of a hex digit byte, or -1 (Go's hex.fromHex). */
function hexValue(b) {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  return -1;
}

/** Go's hex.DecodeString of `text`: { bytes }, { badByte } for the first non-hex byte, or { odd: true }. */
function decodeHex(text) {
  const src = utf8Bytes(text);
  const bytes = [];
  for (let i = 0; i < src.length; i += 2) {
    const hi = hexValue(src[i]);
    if (hi < 0) return { badByte: src[i] };
    if (i + 1 === src.length) return { odd: true };
    const lo = hexValue(src[i + 1]);
    if (lo < 0) return { badByte: src[i + 1] };
    bytes.push((hi << 4) | lo);
  }
  return { bytes };
}

/** Go's `encoding/hex: invalid byte: %#U` for byte `b`: the quoted character only when Go prints it. */
function hexByteMessage(b) {
  const head = `encoding/hex: invalid byte: U+${b.toString(16).toUpperCase().padStart(4, '0')}`;
  const printable = (b >= 0x20 && b <= 0x7e) || (b >= 0xa1 && b <= 0xac) || b >= 0xae;
  if (!printable) return head;
  const ch = String.fromCodePoint(b);
  return `${head} '${ch === "'" || ch === '\\' ? `\\${ch}` : ch}'`;
}

const stringArg = (name, args) => operandOf(name, 1, args[0], 'string');

defineBuiltin('base64.encode', {
  fn: (args) => encode64(utf8Bytes(stringArg('base64.encode', args)), STD_ALPHABET, true),
});
defineBuiltin('base64.decode', {
  fn: (args) => decodeOrThrow('base64.decode', decode64(stringArg('base64.decode', args), STD_ALPHABET, true)),
});
defineBuiltin('base64.is_valid', {
  fn: (args) => decode64(stringArg('base64.is_valid', args), STD_ALPHABET, true).bytes !== undefined,
});
defineBuiltin('base64url.encode', {
  fn: (args) => encode64(utf8Bytes(stringArg('base64url.encode', args)), URL_ALPHABET, true),
});
defineBuiltin('base64url.encode_no_pad', {
  fn: (args) => encode64(utf8Bytes(stringArg('base64url.encode_no_pad', args)), URL_ALPHABET, false),
});
defineBuiltin('base64url.decode', {
  fn: (args) => decodeOrThrow('base64url.decode', decode64Url(stringArg('base64url.decode', args))),
});
defineBuiltin('hex.encode', {
  fn: (args) => utf8Bytes(stringArg('hex.encode', args)).map((b) => HEX_DIGITS[b >> 4] + HEX_DIGITS[b & 0x0f]).join(''),
});
defineBuiltin('hex.decode', {
  fn: (args) => {
    const decoded = decodeHex(stringArg('hex.decode', args));
    if (decoded.badByte !== undefined) throw builtinError('hex.decode', hexByteMessage(decoded.badByte));
    if (decoded.odd) throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
    return textOfBytes(decoded.bytes);
  },
});

/** The bytes of the base64url `text`, padded or not, or null when it does not parse. */
export function base64UrlDecode(text) {
  const decoded = decode64Url(text);
  return decoded.bytes === undefined ? null : Uint8Array.from(decoded.bytes);
}
