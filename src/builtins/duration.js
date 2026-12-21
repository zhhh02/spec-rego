// L094-duration: time.parse_duration_ns. Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0 reads Go's time.ParseDuration language, extended with `d` (24h), `w` (7d) and
// `y` (365d): an optional sign, then one or more `<number><unit>` pieces (the bare `0`, signed
// or not, is the one number allowed no unit). A number is digits with an optional fraction
// (`.5s` and `1.s` both stand; a piece needs a digit on some side of the point), units are
// `ns`, `us`, `µs` (U+00B5), `μs` (U+03BC), `ms`, `s`, `m`, `h`, `d`, `w`, `y`, and pieces may
// repeat and come in any order. The arithmetic is Go's: the magnitude accumulates unsigned, so
// -9223372036854775808ns stands while the positive twin overflows; a piece's fraction goes
// through float64 exactly as Go's does (`uint64(float64(f) * (float64(unit) / scale))`, with
// the fraction's digits stopping accumulating once they would pass 2^63), which truncates
// below a nanosecond. Errors are Go's words: `time: invalid duration "<s>"` for a bad piece
// and for every overflow, `time: missing unit in duration "<s>"`, and
// `time: unknown unit "<u>" in duration "<s>"`, where a unit is everything up to the next
// digit or point, and quoting is Go time's (a byte past ASCII or below space as \xNN).

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const NAME = 'time.parse_duration_ns';
const LIMIT = 2n ** 63n; // the largest magnitude, reached only by the negative bound

const UNITS = new Map([
  ['ns', 1n],
  ['us', 1_000n],
  ['µs', 1_000n], // U+00B5 micro sign
  ['μs', 1_000n], // U+03BC Greek small mu
  ['ms', 1_000_000n],
  ['s', 1_000_000_000n],
  ['m', 60_000_000_000n],
  ['h', 3_600_000_000_000n],
  ['d', 86_400_000_000_000n],
  ['w', 604_800_000_000_000n],
  ['y', 31_536_000_000_000_000n],
]);

// Go time's quote() of a string: each UTF-8 byte past ASCII, and each byte below space, as
// \xNN; `"` and `\` escaped; anything else itself.
function quote(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x80) {
      const bytes =
        cp < 0x800
          ? [0xc0 | (cp >> 6), 0x80 | (cp & 0x3f)]
          : cp < 0x10000
            ? [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)]
            : [
                0xf0 | (cp >> 18),
                0x80 | ((cp >> 12) & 0x3f),
                0x80 | ((cp >> 6) & 0x3f),
                0x80 | (cp & 0x3f),
              ];
      for (const b of bytes) out += `\\x${b.toString(16).padStart(2, '0')}`;
    } else if (cp < 0x20 || cp === 0x7f) out += `\\x${cp.toString(16).padStart(2, '0')}`;
    else if (ch === '"' || ch === '\\') out += `\\${ch}`;
    else out += ch;
  }
  return `${out}"`;
}

const isDigit = (ch) => ch !== undefined && ch >= '0' && ch <= '9';

// Go's ParseDuration with OPA's extra units, as a signed bigint of nanoseconds.
function parseDuration(orig) {
  const invalid = () => {
    throw builtinError(NAME, `time: invalid duration ${quote(orig)}`);
  };
  let pos = 0;
  let neg = false;
  if (orig[pos] === '-' || orig[pos] === '+') neg = orig[pos++] === '-';
  if (orig.slice(pos) === '0') return 0n;
  if (pos >= orig.length) invalid();

  let total = 0n;
  while (pos < orig.length) {
    if (orig[pos] !== '.' && !isDigit(orig[pos])) invalid();

    // leadingInt: the digits before the point, refusing a magnitude past 2^63 as it goes.
    let value = 0n;
    const intStart = pos;
    while (isDigit(orig[pos])) {
      if (value > LIMIT / 10n) invalid();
      value = value * 10n + BigInt(orig[pos++] - '0');
      if (value > LIMIT) invalid();
    }
    const pre = pos > intStart;

    // leadingFraction: the digits after the point; once they would pass 2^63 they are read
    // but no longer accumulated, and the scale stops with them.
    let fraction = 0n;
    let scale = 1;
    let post = false;
    if (orig[pos] === '.') {
      pos++;
      let overflow = false;
      while (isDigit(orig[pos])) {
        post = true;
        const digit = BigInt(orig[pos++] - '0');
        if (overflow) continue;
        if (fraction > (LIMIT - 1n) / 10n) {
          overflow = true;
          continue;
        }
        const next = fraction * 10n + digit;
        if (next > LIMIT) {
          overflow = true;
          continue;
        }
        fraction = next;
        scale *= 10;
      }
    }
    if (!pre && !post) invalid();

    const unitStart = pos;
    while (pos < orig.length && orig[pos] !== '.' && !isDigit(orig[pos])) pos++;
    if (pos === unitStart) {
      throw builtinError(NAME, `time: missing unit in duration ${quote(orig)}`);
    }
    const unitText = orig.slice(unitStart, pos);
    const unit = UNITS.get(unitText);
    if (unit === undefined) {
      throw builtinError(
        NAME,
        `time: unknown unit ${quote(unitText)} in duration ${quote(orig)}`,
      );
    }

    if (value > LIMIT / unit) invalid();
    value *= unit;
    if (fraction > 0n) {
      value += BigInt(Math.trunc(Number(fraction) * (Number(unit) / scale)));
      if (value > LIMIT) invalid();
    }
    total += value;
    if (total > LIMIT) invalid();
  }

  if (neg) return -total;
  if (total > LIMIT - 1n) invalid();
  return total;
}

function parseDurationNs([value]) {
  operandOf(NAME, 1, value, 'string');
  return num(parseDuration(value));
}

defineBuiltin(NAME, { fn: parseDurationNs });
