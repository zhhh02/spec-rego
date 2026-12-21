// L090-time-rfc3339: time.parse_rfc3339_ns in UTC, and civilOf(ns) for the time leaves below it.
// Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0 parses with Go's time.Parse(time.RFC3339Nano, s) and refuses an instant whose
// nanoseconds do not fit an int64 with `time outside of valid range`. Go tries a strict fast
// path first and falls back to its general layout parser, so the accepted language is the
// general parser's: the hour may be one digit (`T3:04:05Z`), the fraction may start with a
// comma and run past nine digits (truncated), and a zone offset of +24:60 stands (the range
// tests are `> 24` and `> 60`). The rest is fixed width: four-digit year, two digits each for
// month, day, minute and second, `T`, then `Z` or a signed `hh:mm` offset. Errors are Go's
// ParseError text: `cannot parse <rest> as <layout piece>`, `<field> out of range` for month,
// hour, minute, second and the zone offset (as each piece is read), `extra text` for a tail,
// and `day out of range` last. Go works on bytes and quotes a byte past ASCII or below space
// as \xNN, so this parser works on the string's UTF-8 bytes too.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const NAME = 'time.parse_rfc3339_ns';
const LAYOUT = '2006-01-02T15:04:05.999999999Z07:00';
const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;
const DAY_NS = 86_400_000_000_000n;

const floorDiv = (a, b) => {
  const q = a / b;
  return a % b !== 0n && (a < 0n) !== (b < 0n) ? q - 1n : q;
};

// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm), all bigint.
function daysFromCivil(year, month, day) {
  const y = BigInt(year) - (month <= 2 ? 1n : 0n);
  const era = floorDiv(y, 400n);
  const yoe = y - era * 400n;
  const mp = BigInt(month) + (month > 2 ? -3n : 9n);
  const doy = (153n * mp + 2n) / 5n + BigInt(day) - 1n;
  const doe = yoe * 365n + yoe / 4n - yoe / 100n + doy;
  return era * 146_097n + doe - 719_468n;
}

function civilFromDays(days) {
  const z = days + 719_468n;
  const era = floorDiv(z, 146_097n);
  const doe = z - era * 146_097n;
  const yoe = (doe - doe / 1460n + doe / 36_524n - doe / 146_096n) / 365n;
  const doy = doe - (365n * yoe + yoe / 4n - yoe / 100n);
  const mp = (5n * doy + 2n) / 153n;
  const day = doy - (153n * mp + 2n) / 5n + 1n;
  const month = mp + (mp < 10n ? 3n : -9n);
  const year = yoe + era * 400n + (month <= 2n ? 1n : 0n);
  return { year: Number(year), month: Number(month), day: Number(day) };
}

const isLeap = (year) => year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
const daysIn = (year, month) =>
  [31, isLeap(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];

/**
 * civilOf(ns): the UTC civil time of the nanoseconds `ns` (a bigint) since the epoch, as
 * {year, month, day, hour, minute, second, nanos, weekday, yday} of plain numbers. Weekday is
 * Go's time.Weekday (Sunday 0), yday Go's YearDay (1-based), nanos the part within the second.
 */
export function civilOf(ns) {
  const days = floorDiv(ns, DAY_NS);
  let rest = ns - days * DAY_NS;
  const hour = Number(rest / 3_600_000_000_000n);
  rest %= 3_600_000_000_000n;
  const minute = Number(rest / 60_000_000_000n);
  rest %= 60_000_000_000n;
  const second = Number(rest / 1_000_000_000n);
  const nanos = Number(rest % 1_000_000_000n);
  const { year, month, day } = civilFromDays(days);
  return {
    year,
    month,
    day,
    hour,
    minute,
    second,
    nanos,
    weekday: Number(((days % 7n) + 11n) % 7n),
    yday: Number(days - daysFromCivil(year, 1, 1) + 1n),
  };
}

// The string's UTF-8 bytes, as Go sees the string.
function utf8Bytes(s) {
  const bytes = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return bytes;
}

// Go time's quote(): a byte past ASCII or below space as \xNN, `"` and `\` escaped, else itself.
function quoteBytes(bytes) {
  let out = '"';
  for (const b of bytes) {
    if (b >= 0x7f || b < 0x20) out += `\\x${b.toString(16).padStart(2, '0')}`;
    else if (b === 0x22 || b === 0x5c) out += `\\${String.fromCharCode(b)}`;
    else out += String.fromCharCode(b);
  }
  return `${out}"`;
}

const isDigit = (b) => b !== undefined && b >= 0x30 && b <= 0x39;

// Go's time.Parse(RFC3339Nano, s), as nanoseconds since the epoch (a bigint, unbounded), or a
// thrown builtin error carrying Go's ParseError text.
function parseRFC3339Nano(s) {
  const bytes = utf8Bytes(s);
  let pos = 0;
  const fail = (message) => {
    throw builtinError(NAME, message);
  };
  const cannot = (layoutElem, from) =>
    fail(
      `parsing time ${quoteBytes(bytes)} as ${quoteBytes(utf8Bytes(LAYOUT))}: ` +
        `cannot parse ${quoteBytes(bytes.slice(from))} as ${quoteBytes(utf8Bytes(layoutElem))}`,
    );
  const outOfRange = (what) => fail(`parsing time ${quoteBytes(bytes)}: ${what} out of range`);
  const prefix = (ch) => {
    if (bytes[pos] !== ch.charCodeAt(0)) cannot(ch, pos);
    pos++;
  };
  // A fixed two-digit field (Go's getnum with fixed), or null when it is not two digits.
  const twoDigits = (at) =>
    isDigit(bytes[at]) && isDigit(bytes[at + 1])
      ? (bytes[at] - 0x30) * 10 + (bytes[at + 1] - 0x30)
      : null;
  const field = (layoutElem) => {
    const value = twoDigits(pos);
    if (value === null) cannot(layoutElem, pos);
    pos += 2;
    return value;
  };

  if (bytes.length < 4 || !isDigit(bytes[0])) cannot('2006', 0);
  let year = 0;
  for (let i = 0; i < 4; i++) {
    if (!isDigit(bytes[i])) cannot('2006', 0);
    year = year * 10 + (bytes[i] - 0x30);
  }
  pos = 4;
  prefix('-');
  const month = field('01');
  if (month < 1 || month > 12) outOfRange('month');
  prefix('-');
  const day = field('02');
  prefix('T');
  // The hour is Go's stdHour: getnum unfixed, one digit or two.
  if (!isDigit(bytes[pos])) cannot('15', pos);
  let hour = bytes[pos++] - 0x30;
  if (isDigit(bytes[pos])) hour = hour * 10 + (bytes[pos++] - 0x30);
  if (hour >= 24) outOfRange('hour');
  prefix(':');
  const minute = field('04');
  if (minute >= 60) outOfRange('minute');
  prefix(':');
  const second = field('05');
  if (second >= 60) outOfRange('second');

  // The fractional second (.999999999): a comma or period and digits, any count, truncated to
  // nanoseconds; anything else is simply absent and left for the zone piece to refuse.
  let nanos = 0;
  if ((bytes[pos] === 0x2e || bytes[pos] === 0x2c) && isDigit(bytes[pos + 1])) {
    pos++;
    let digits = 0;
    while (isDigit(bytes[pos])) {
      if (digits < 9) nanos = nanos * 10 + (bytes[pos] - 0x30);
      digits++;
      pos++;
    }
    for (; digits < 9; digits++) nanos *= 10;
  }

  let offsetSeconds = 0;
  if (bytes[pos] === 0x5a) {
    pos++; // Z
  } else {
    const hold = pos;
    if (bytes.length - pos < 6 || bytes[pos + 3] !== 0x3a) cannot('Z07:00', hold);
    const sign = bytes[pos];
    const zoneHour = twoDigits(pos + 1);
    const zoneMinute = zoneHour === null ? null : twoDigits(pos + 4);
    // Go sets the range error for hour, then minute over it, and reports it ahead of a bad
    // digit or sign in the same piece; the tests are > 24 and > 60, so +24:60 stands.
    if (zoneMinute !== null && zoneMinute > 60) outOfRange('time zone offset minute');
    if (zoneHour !== null && zoneHour > 24) outOfRange('time zone offset hour');
    if (zoneHour === null || zoneMinute === null || (sign !== 0x2b && sign !== 0x2d)) {
      cannot('Z07:00', hold);
    }
    offsetSeconds = (zoneHour * 60 + zoneMinute) * 60 * (sign === 0x2d ? -1 : 1);
    pos += 6;
  }

  if (pos < bytes.length) {
    fail(`parsing time ${quoteBytes(bytes)}: extra text: ${quoteBytes(bytes.slice(pos))}`);
  }
  if (day < 1 || day > daysIn(year, month)) outOfRange('day');

  const seconds =
    daysFromCivil(year, month, day) * 86_400n +
    BigInt(hour * 3600 + minute * 60 + second - offsetSeconds);
  return seconds * 1_000_000_000n + BigInt(nanos);
}

function parseRFC3339([value]) {
  operandOf(NAME, 1, value, 'string');
  const ns = parseRFC3339Nano(value);
  if (ns < INT64_MIN || ns > INT64_MAX) throw builtinError(NAME, 'time outside of valid range');
  return num(ns);
}

defineBuiltin(NAME, { fn: parseRFC3339 });
