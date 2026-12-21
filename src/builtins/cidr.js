// L082-cidr: net.cidr_is_valid, net.cidr_contains, net.cidr_intersects. Its row is in
// DESIGN.md "Leaves".
//
// OPA v1.23.0's three net builtins (topdown/net.go) over Go's net.ParseCIDR and
// net.ParseIP, with Go's edges kept:
//
// - ParseIP dispatches on the first '.' or ':' in the text. An IPv4 part is four
//   decimal octets, no leading zero on a multi-digit octet ("010.0.0.1" and
//   "00.0.0.1" are refused), each at most 255. An IPv6 part is hex groups of value
//   at most 0xffff -- leading zeros are free, so "00001::" parses -- with at most
//   one "::", and a trailing dotted quad only in the last 32 bits (or after a
//   "::"). A zone ("fe80::1%eth0") is not an address here.
// - ParseCIDR splits at the last '/', parses the address, then a decimal mask
//   length (leading zeros allowed: "/08" is /8). The length is bounded by the
//   address's family as Go's IP.To4 sees it: a dotted quad and an IPv4-mapped
//   IPv6 address ("::ffff:10.0.0.0") are 32-bit, so "::ffff:10.0.0.0/120" is
//   invalid while "::10.0.0.0/120" is not; anything else is 128-bit. The network
//   address is the address masked, four bytes for the 32-bit family (a mapped
//   address masks down to its dotted quad), sixteen otherwise. Host bits may be
//   set: "10.1.2.3/24" is the network 10.1.2.0/24.
// - net.cidr_is_valid answers whether ParseCIDR succeeds; it never errors on the
//   text itself. net.cidr_contains requires its first operand to be a CIDR; the
//   second may be a CIDR (contained when its prefix is at least as long and the
//   first network contains its address) or a bare IP. net.cidr_intersects
//   requires two CIDRs and answers whether either network contains the other's
//   network address, so host bits do not matter there. Containment is Go's
//   IPNet.Contains: a mapped address counts as its dotted quad, so
//   "10.0.0.0/8" contains "::ffff:10.1.2.3" but "::/0" does not, and the two
//   families never contain each other.
// - A bad CIDR is the builtin error `net.cidr_contains: invalid CIDR address:
//   <text>` (Go's ParseError, the whole operand text), likewise for
//   net.cidr_intersects; a non-string operand is the usual operand type error.
//   Operands are checked and parsed left to right: the first operand's CIDR
//   error comes before the second operand's type is looked at.
//
// Whether an error stops the query or only leaves the call undefined is the
// evaluator's business, as everywhere.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const V4_IN_V6_PREFIX = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

// Go's parseIPv4: four decimal octets, a multi-digit octet may not start with 0.
function parseIPv4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const ip = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^[0-9]+$/.test(part)) return null;
    if (part.length > 1 && part[0] === '0') return null;
    const n = Number(part);
    if (n > 255) return null;
    ip[i] = n;
  }
  return ip;
}

// Go's parseIPv6, ellipsis expansion and trailing dotted quad included. A group
// is a run of hex digits whose value fits in 16 bits (xtoi), however many
// leading zeros it carries.
function parseIPv6(s) {
  const ip = new Uint8Array(16);
  let ellipsis = -1;
  let rest = s;
  if (rest.startsWith('::')) {
    ellipsis = 0;
    rest = rest.slice(2);
    if (rest === '') return ip;
  }
  let i = 0;
  while (i < 16) {
    const digits = /^[0-9a-fA-F]+/.exec(rest);
    if (digits === null) return null;
    const significant = digits[0].replace(/^0+/, '');
    if (significant.length > 4) return null;
    const n = significant === '' ? 0 : parseInt(significant, 16);
    const c = digits[0].length;
    if (rest[c] === '.') {
      if (ellipsis < 0 && i !== 12) return null;
      if (i + 4 > 16) return null;
      const ip4 = parseIPv4(rest);
      if (ip4 === null) return null;
      ip.set(ip4, i);
      rest = '';
      i += 4;
      break;
    }
    if (i + 2 > 16) return null;
    ip[i] = n >> 8;
    ip[i + 1] = n & 0xff;
    i += 2;
    rest = rest.slice(c);
    if (rest === '') break;
    if (rest[0] !== ':') return null;
    if (rest.length === 1) return null;
    rest = rest.slice(1);
    if (rest[0] === ':') {
      if (ellipsis >= 0) return null;
      rest = rest.slice(1);
      ellipsis = i;
      if (rest === '') break;
    }
  }
  if (rest !== '') return null;
  if (ellipsis < 0) {
    if (i !== 16) return null;
  } else {
    if (i === 16) return null;
    const shift = 16 - i;
    for (let j = i - 1; j >= ellipsis; j--) ip[j + shift] = ip[j];
    for (let j = ellipsis + shift - 1; j >= ellipsis; j--) ip[j] = 0;
  }
  return ip;
}

// Go's ParseIP: the first '.' or ':' picks the family; the result is 4 bytes for
// a dotted quad, 16 for anything with a colon (mapped addresses included).
function parseIPBytes(text) {
  if (typeof text !== 'string') return null;
  for (const ch of text) {
    if (ch === '.') return parseIPv4(text);
    if (ch === ':') return parseIPv6(text);
  }
  return null;
}

// Go's IP.To4: the dotted quad of a 4-byte address or of a mapped 16-byte one.
function to4(ip) {
  if (ip.length === 4) return ip;
  if (ip.length === 16 && V4_IN_V6_PREFIX.every((byte, i) => ip[i] === byte)) {
    return ip.slice(12);
  }
  return null;
}

function maskBytes(bits, length) {
  const mask = new Uint8Array(length);
  for (let i = 0; i < bits; i++) mask[i >> 3] |= 0x80 >> (i & 7);
  return mask;
}

// Go's IP.Mask: a 4-byte mask over a mapped address masks its dotted quad.
function applyMask(ip, mask) {
  let addr = ip;
  if (mask.length === 4 && ip.length === 16
    && V4_IN_V6_PREFIX.every((byte, i) => ip[i] === byte)) {
    addr = ip.slice(12);
  }
  if (addr.length !== mask.length) return null;
  return addr.map((byte, i) => byte & mask[i]);
}

// Go's ParseCIDR: {ip, network, mask, bits} -- ip the address as written (4 or
// 16 bytes), network the masked address (the IPNet's IP), mask its mask, bits
// the prefix length -- or null.
function parseCIDRFull(text) {
  if (typeof text !== 'string') return null;
  const slash = text.lastIndexOf('/');
  if (slash < 0) return null;
  const ip = parseIPBytes(text.slice(0, slash));
  if (ip === null) return null;
  const maskText = text.slice(slash + 1);
  if (!/^[0-9]+$/.test(maskText)) return null;
  const significant = maskText.replace(/^0+/, '');
  if (significant.length > 3) return null;
  const bits = significant === '' ? 0 : Number(significant);
  const length = to4(ip) === null ? 16 : 4;
  if (bits > 8 * length) return null;
  const mask = maskBytes(bits, length);
  return { ip, network: applyMask(ip, mask), mask, bits };
}

// Go's networkNumberAndMask for a parsed network: a mapped network address
// counts as its dotted quad, with a 16-byte mask only when the mask's first
// twelve bytes are the mapped prefix mask.
function networkNumberAndMask(net) {
  const ip4 = to4(net.network);
  if (ip4 !== null) {
    if (net.mask.length === 4) return [ip4, net.mask];
    if (net.mask.length === 16
      && V4_IN_V6_PREFIX.every((byte, i) => net.mask[i] === byte)) {
      return [ip4, net.mask.slice(12)];
    }
    return null;
  }
  if (net.network.length === 16 && net.mask.length === 16) {
    return [net.network, net.mask];
  }
  return null;
}

// Go's IPNet.Contains: the candidate counts as its dotted quad when it has one,
// and the families must then agree in length.
function contains(net, candidate) {
  const pair = networkNumberAndMask(net);
  if (pair === null) return false;
  const [nn, mask] = pair;
  const ip = to4(candidate) ?? candidate;
  if (nn.length !== ip.length) return false;
  for (let i = 0; i < nn.length; i++) {
    if ((nn[i] & mask[i]) !== (ip[i] & mask[i])) return false;
  }
  return true;
}

function cidrOperand(name, pos, value) {
  operandOf(name, pos, value, 'string');
  const net = parseCIDRFull(value);
  if (net === null) throw builtinError(name, `invalid CIDR address: ${value}`);
  return net;
}

/** `net.cidr_is_valid(s)`: whether Go's ParseCIDR accepts `s`. */
function cidrIsValid([value]) {
  operandOf('net.cidr_is_valid', 1, value, 'string');
  return parseCIDRFull(value) !== null;
}

/** `net.cidr_contains(cidr, cidrOrIP)`: the first network holds the second. */
function cidrContains([a, b]) {
  const net = cidrOperand('net.cidr_contains', 1, a);
  operandOf('net.cidr_contains', 2, b, 'string');
  const other = parseCIDRFull(b);
  if (other === null) {
    const ip = parseIPBytes(b);
    if (ip === null) throw builtinError('net.cidr_contains', `invalid CIDR address: ${b}`);
    return contains(net, ip);
  }
  return net.bits <= other.bits && contains(net, other.ip);
}

/** `net.cidr_intersects(a, b)`: either network holds the other's network address. */
function cidrIntersects([a, b]) {
  const netA = cidrOperand('net.cidr_intersects', 1, a);
  const netB = cidrOperand('net.cidr_intersects', 2, b);
  return contains(netA, netB.network) || contains(netB, netA.network);
}

defineBuiltin('net.cidr_is_valid', { fn: cidrIsValid });
defineBuiltin('net.cidr_contains', { fn: cidrContains });
defineBuiltin('net.cidr_intersects', { fn: cidrIntersects });

// parseCIDR(text): the {ip, bits} prefix of the CIDR `text`, or null. `ip` is the
// masked network address as a Uint8Array -- 4 bytes for a dotted quad or a mapped
// address, 16 otherwise, as Go's IPNet holds it -- and `bits` the prefix length,
// at most 8 * ip.length.
export function parseCIDR(text) {
  const net = parseCIDRFull(text);
  return net === null ? null : { ip: net.network, bits: net.bits };
}

// parseIP(text): the address of the IP `text` ({bytes}), or null. `bytes` is a
// Uint8Array of 4 bytes for a dotted quad, 16 for an IPv6 address (a mapped
// address keeps its 16), as Go's ParseIP returns it.
export function parseIP(text) {
  const bytes = parseIPBytes(text);
  return bytes === null ? null : { bytes };
}
