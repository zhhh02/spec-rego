// L081-semver: semver.is_valid, semver.compare. Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0's semantic-version builtins (topdown/semver.go over
// internal/semver, the coreos/go-semver descendant): a version is
// MAJOR.MINOR.PATCH with an optional -prerelease and +build, a single
// leading lowercase `v` is let through (`v1.2.3` is valid, `V1.2.3` is
// not), and the three core numbers are signed 64-bit integers, so
// `9223372036854775807.0.0` is valid and one more is not. Since v1.21 the
// reading is strict where the old one was lenient: no leading zero in a
// core number (`01.2.3`, `1.02.3`) or in a numeric pre-release identifier
// (`1.2.3-01`, `1.2.3-alpha.01`), and no empty pre-release or build
// section (`1.2.3-`, `1.2.3+`) or empty identifier inside one
// (`1.2.3-a..b`, `1.2.3+a..b`). Identifiers are ASCII alphanumerics and
// hyphens; a build identifier may carry a leading zero (`1.2.3+01`), and
// an alphanumeric pre-release identifier may start with one (`1.2.3-0a`).
//
// semver.is_valid takes any value: a non-string is false, never an error.
// semver.compare takes two strings (a non-string is the usual operand type
// error, checked for both operands before either is read as a version); a
// string that is not a version is the builtin error
// `semver.compare: operand <n>: string "<s>" is not a valid SemVer`, the
// string Go-quoted, operand 1 read before operand 2. The answer is -1, 0
// or 1 by SemVer precedence: core numbers numerically, a version with a
// pre-release below the same version without, pre-release identifiers left
// to right (numeric below alphanumeric, numeric numerically, alphanumeric
// in ASCII order, a shorter list below a longer one it prefixes), and
// build metadata ignored, so `1.2.3+01` and `1.2.3+2` compare equal.
//
// Whether an error stops the query or only leaves the call undefined is the
// evaluator's business, as everywhere.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { quote } from '../core/text.js';

const INT64_MAX = 9223372036854775807n;
const IDENTIFIER = /^[0-9A-Za-z-]+$/;
const NUMERIC = /^[0-9]+$/;

// The parsed version {core: [major, minor, patch] as bigints, prerelease:
// its identifiers or null}, or null when `s` is not a version OPA accepts.
function parseVersion(s) {
  const text = s.startsWith('v') ? s.slice(1) : s;
  const plus = text.indexOf('+');
  const build = plus < 0 ? null : text.slice(plus + 1);
  const beforeBuild = plus < 0 ? text : text.slice(0, plus);
  const minus = beforeBuild.indexOf('-');
  const prerelease = minus < 0 ? null : beforeBuild.slice(minus + 1);
  const coreText = minus < 0 ? beforeBuild : beforeBuild.slice(0, minus);

  const parts = coreText.split('.');
  if (parts.length !== 3) return null;
  const core = [];
  for (const part of parts) {
    if (!NUMERIC.test(part)) return null;
    if (part.length > 1 && part[0] === '0') return null;
    const value = BigInt(part);
    if (value > INT64_MAX) return null;
    core.push(value);
  }
  let identifiers = null;
  if (prerelease !== null) {
    identifiers = prerelease.split('.');
    for (const id of identifiers) {
      if (!IDENTIFIER.test(id)) return null;
      if (NUMERIC.test(id) && id.length > 1 && id[0] === '0') return null;
    }
  }
  if (build !== null) {
    for (const id of build.split('.')) {
      if (!IDENTIFIER.test(id)) return null;
    }
  }
  return { core, prerelease: identifiers };
}

function compareVersions(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a.core[i] !== b.core[i]) return a.core[i] < b.core[i] ? -1 : 1;
  }
  if (a.prerelease === null || b.prerelease === null) {
    if (a.prerelease === b.prerelease) return 0;
    return a.prerelease === null ? 1 : -1;
  }
  const length = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < length; i++) {
    if (i >= a.prerelease.length) return -1;
    if (i >= b.prerelease.length) return 1;
    const x = a.prerelease[i];
    const y = b.prerelease[i];
    if (x === y) continue;
    const xNumeric = NUMERIC.test(x);
    const yNumeric = NUMERIC.test(y);
    if (xNumeric && yNumeric) {
      // No leading zeros, so the longer digit string is the larger number.
      if (x.length !== y.length) return x.length < y.length ? -1 : 1;
      return x < y ? -1 : 1;
    }
    if (xNumeric !== yNumeric) return xNumeric ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

defineBuiltin('semver.is_valid', {
  fn: ([value]) => typeof value === 'string' && parseVersion(value) !== null,
});

defineBuiltin('semver.compare', {
  fn: ([a, b]) => {
    const left = operandOf('semver.compare', 1, a, 'string');
    const right = operandOf('semver.compare', 2, b, 'string');
    const va = parseVersion(left);
    if (va === null) {
      throw builtinError('semver.compare',
        `operand 1: string ${quote(left)} is not a valid SemVer`);
    }
    const vb = parseVersion(right);
    if (vb === null) {
      throw builtinError('semver.compare',
        `operand 2: string ${quote(right)} is not a valid SemVer`);
    }
    return num(compareVersions(va, vb));
  },
});
