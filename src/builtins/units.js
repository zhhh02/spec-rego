// L080-units: units.parse, units.parse_bytes. Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0's two resource-quantity parsers (topdown/parse_units.go and
// topdown/parse_bytes.go), which share the amount/unit split and the error
// words but not the arithmetic:
//
// - The operand must be a string. Double quotes anywhere in it are dropped
//   (`"100TI"` parses); units.parse_bytes also lower-cases the whole string,
//   units.parse does not, because `m` (milli) and `M` (mega) differ. Any
//   remaining space is `spaces not allowed in resource strings`.
// - The amount is a leading signed decimal (digits and dots, `.5` and `5.`
//   included), with a scientific exponent when an `e`/`E` is followed by an
//   optional sign and a digit; an `e`/`E` not so followed starts the unit,
//   so `10e` is ten exa and `1e3K` is a thousand kilo. No amount at all is
//   `no amount provided` / `no byte amount provided`; an amount that is not
//   a decimal (`0.0.0`, `.`) is `could not parse amount to a number` /
//   `could not parse byte amount to a number`; a unit outside the tables
//   below is `unit <unit> not recognized` / `byte unit <unit> not
//   recognized`, the unit as it stands after the quote/case folding. The
//   unit is recognised before the amount is read as a number.
// - A scientific exponent of more than six digits, and a result whose
//   decimal magnitude (floor of log10 of its absolute value) passes 32768
//   in either direction, are `exponent too large`, decided before the
//   result is expanded: `1e30000` and `1.` followed by 40000 zeros parse,
//   `1e999999`, `1e-999999` and a 40001-digit integer do not.
// - units.parse multiplies in exact rationals (OPA's big.Rat), save that
//   milli is the float64 nearest 0.001, as OPA's Rat.SetFloat64 makes it,
//   so `1000m` is a hair over 1. An integer result prints as an integer;
//   any other result prints with exactly ten decimal places, rounded half
//   away from zero (big.Rat.FloatString(10)), trailing zeros kept: `500m`
//   is `0.5000000000`, `1.1Ki` is `1126.4000000000`, and a result too small
//   for ten places, `1e-30000`, is `0.0000000000` (negatively, with its
//   sign). Its units: `` (one), `m` milli, and case-insensitively `k`/`K`,
//   `M`, `g`/`G`, `t`/`T`, `p`/`P`, `e`/`E` for 10^3..10^18 step 10^3, and
//   any of those letters (either case, `m` included) followed by `i`/`I`
//   for 1024^1..1024^6. A bare `b` is no unit here.
// - units.parse_bytes multiplies in a 64-bit big.Float (the amount read at
//   64 bits of mantissa, the product rounded to 64 bits) and truncates
//   toward zero to an integer, so `1.1KiB` is 1126 and the rounding of the
//   float can land a hair under an exact integer, as OPA's does. Its units
//   are the same letters with an optional trailing `b`: `` (one), `k`/`kb`,
//   `m`/`mb`, `g`/`gb`, `t`/`tb`, `p`/`pb`, `e`/`eb` decimal, and `ki`/
//   `kib` .. `ei`/`eib` binary, all case-insensitive, so `100m` is a
//   hundred megabytes here. A bare `b` is no unit here either.
//
// Whether an error stops the query or only leaves the call undefined is the
// evaluator's business, as everywhere.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { fromParts, mul, parseFloat } from './arith/bigfloat.js';

const MAX_EXPONENT_DIGITS = 6;
const MAX_MAGNITUDE = 32768;

// The float64 nearest 0.001 as an exact rational, for milli.
function milliRational() {
  const bits = new DataView(new ArrayBuffer(8));
  bits.setFloat64(0, 0.001);
  const raw = bits.getBigUint64(0);
  const exponent = Number((raw >> 52n) & 0x7ffn) - 1075;
  const mantissa = (raw & ((1n << 52n) - 1n)) | (1n << 52n);
  return exponent >= 0
    ? { numerator: mantissa << BigInt(exponent), denominator: 1n }
    : { numerator: mantissa, denominator: 1n << BigInt(-exponent) };
}

const DECIMAL = [1n, 1000n, 1000000n, 1000000000n, 1000000000000n,
  1000000000000000n, 1000000000000000000n];
const BINARY = DECIMAL.map((_, i) => 1024n ** BigInt(i));
const LETTER_INDEX = { k: 1, m: 2, g: 3, t: 4, p: 5, e: 6 };

// The multiplier of a units.parse unit as a rational, or null. `m` alone is
// milli; every other letter is case-insensitive, and a trailing i/I makes
// any of them binary (`mi` is a mebibyte's worth, not milli-anything).
function parseUnit(unit) {
  if (unit === '') return { numerator: 1n, denominator: 1n };
  if (unit === 'm') return milliRational();
  const binary = unit.length === 2 && (unit[1] === 'i' || unit[1] === 'I');
  if (unit.length !== 1 && !binary) return null;
  const index = LETTER_INDEX[unit[0].toLowerCase()];
  if (index === undefined) return null;
  return { numerator: (binary ? BINARY : DECIMAL)[index], denominator: 1n };
}

// The multiplier of a units.parse_bytes unit (already lower-cased) as an
// integer, or null. The trailing b is optional; a bare b is not a unit.
function bytesUnit(unit) {
  if (unit === '') return 1n;
  const bare = unit.endsWith('b') ? unit.slice(0, -1) : unit;
  const binary = bare.length === 2 && bare[1] === 'i';
  if (bare.length !== 1 && !binary) return null;
  const index = LETTER_INDEX[bare[0]];
  if (index === undefined) return null;
  return (binary ? BINARY : DECIMAL)[index];
}

const isDigit = (ch) => ch !== undefined && /\p{Nd}/u.test(ch);

// Split the folded string into its amount text and unit text. The amount is
// an optional sign (only before a digit or a dot), digits and dots, and a
// scientific exponent when e/E is followed by an optional sign and a digit.
function extract(s) {
  let i = 0;
  if ((s[0] === '+' || s[0] === '-') && (isDigit(s[1]) || s[1] === '.')) i = 1;
  while (i < s.length && (isDigit(s[i]) || s[i] === '.')) i++;
  if (i > 0 && (s[i] === 'e' || s[i] === 'E')) {
    let j = i + 1;
    if (s[j] === '+' || s[j] === '-') j++;
    if (isDigit(s[j])) {
      while (isDigit(s[j])) j++;
      i = j;
    }
  }
  return [s.slice(0, i), s.slice(i)];
}

const AMOUNT = /^([+-]?)(?:([0-9]+)(?:\.([0-9]*))?|\.([0-9]+))(?:[eE]([+-]?[0-9]+))?$/;

// The amount's shape: its sign, its significant digits ('' for zero), the
// power of ten they are scaled by, and its scientific exponent's digit
// count; or null when the amount is not a decimal number.
function amountShape(amount) {
  const m = AMOUNT.exec(amount);
  if (m === null) return null;
  const whole = m[2] ?? '';
  const frac = m[3] ?? m[4] ?? '';
  const exponentText = m[5] ?? '';
  const digits = (whole + frac).replace(/^0+/, '');
  return {
    negative: m[1] === '-',
    digits,
    exp10: (exponentText === '' ? 0 : Number(exponentText)) - frac.length,
    exponentDigits: exponentText.replace(/^[+-]/, '').length,
    // The amount in a spelling the big.Float reader takes.
    floatText: `${m[1] === '-' ? '-' : ''}${whole === '' ? '0' : whole}` +
      `${frac === '' ? '' : `.${frac}`}${exponentText === '' ? '' : `e${exponentText}`}`,
  };
}

// floor(log10(numerator / denominator)) for positive bigints, exactly.
function decimalMagnitude(numerator, denominator) {
  let e = numerator.toString().length - denominator.toString().length;
  const atLeast = e >= 0
    ? numerator >= denominator * 10n ** BigInt(e)
    : numerator * 10n ** BigInt(-e) >= denominator;
  if (!atLeast) e--;
  return e;
}

// The shared front half: fold the string, split it, recognise the unit and
// read the amount's shape, throwing OPA's errors in OPA's order. `kind` is
// 'parse' or 'bytes'; the result carries the shape and the multiplier (a
// rational for parse, an integer for bytes).
function prepare(name, kind, value) {
  const raw = operandOf(name, 1, value, 'string');
  let s = raw.replaceAll('"', '');
  if (kind === 'bytes') s = s.toLowerCase();
  const fail = (message) => { throw builtinError(name, message); };
  if (s.includes(' ')) fail('spaces not allowed in resource strings');
  const [amount, unit] = extract(s);
  if (amount === '') fail(kind === 'bytes' ? 'no byte amount provided' : 'no amount provided');
  const multiplier = kind === 'bytes' ? bytesUnit(unit) : parseUnit(unit);
  if (multiplier === null) {
    fail(kind === 'bytes' ? `byte unit ${unit} not recognized` : `unit ${unit} not recognized`);
  }
  const shape = amountShape(amount);
  if (shape !== null && shape.exponentDigits > MAX_EXPONENT_DIGITS) fail('exponent too large');
  if (shape === null) {
    fail(kind === 'bytes'
      ? 'could not parse byte amount to a number'
      : 'could not parse amount to a number');
  }
  if (shape.digits !== '') {
    // The result's decimal magnitude, estimated first so a huge exponent is
    // refused before anything is expanded, then settled exactly near the
    // bound (where the powers of ten involved are of a manageable size).
    const mult = kind === 'bytes'
      ? { numerator: multiplier, denominator: 1n }
      : multiplier;
    const head = Number(shape.digits.slice(0, 15));
    const estimate = Math.log10(head) + (shape.digits.length - Math.min(15, shape.digits.length)) +
      shape.exp10 + Math.log10(Number(mult.numerator) / Number(mult.denominator));
    if (estimate > MAX_MAGNITUDE + 1 || estimate < -MAX_MAGNITUDE - 1) fail('exponent too large');
    if (estimate > MAX_MAGNITUDE - 1 || estimate < -MAX_MAGNITUDE + 1) {
      let numerator = BigInt(shape.digits) * mult.numerator;
      let denominator = mult.denominator;
      if (shape.exp10 >= 0) numerator *= 10n ** BigInt(shape.exp10);
      else denominator *= 10n ** BigInt(-shape.exp10);
      const magnitude = decimalMagnitude(numerator, denominator);
      if (magnitude > MAX_MAGNITUDE || magnitude < -MAX_MAGNITUDE) fail('exponent too large');
    }
  }
  return { shape, multiplier };
}

// units.parse: the exact rational amount x multiplier, as an integer when
// it is one and with ten decimal places when it is not.
function unitsParse([value]) {
  const { shape, multiplier } = prepare('units.parse', 'parse', value);
  if (shape.digits === '') return num('0');
  let numerator = BigInt(shape.digits) * multiplier.numerator;
  let denominator = multiplier.denominator;
  if (shape.exp10 >= 0) numerator *= 10n ** BigInt(shape.exp10);
  else denominator *= 10n ** BigInt(-shape.exp10);
  const sign = shape.negative ? '-' : '';
  if (numerator % denominator === 0n) return num(sign + (numerator / denominator).toString());
  const scaled = (2n * numerator * 10000000000n + denominator) / (2n * denominator);
  const whole = scaled / 10000000000n;
  const frac = (scaled % 10000000000n).toString().padStart(10, '0');
  return num(`${sign}${whole}.${frac}`);
}

// units.parse_bytes: the amount as a 64-bit big.Float, times the multiplier
// at 64 bits, truncated toward zero.
function unitsParseBytes([value]) {
  const { shape, multiplier } = prepare('units.parse_bytes', 'bytes', value);
  if (shape.digits === '') return num('0');
  const product = mul(parseFloat(shape.floatText), fromParts(multiplier, 0, 64), 64);
  const magnitude = product.e >= 0
    ? product.m << BigInt(product.e)
    : product.m >> BigInt(-product.e);
  return num(product.neg && magnitude !== 0n ? -magnitude : magnitude);
}

defineBuiltin('units.parse', { fn: unitsParse });
defineBuiltin('units.parse_bytes', { fn: unitsParseBytes });
