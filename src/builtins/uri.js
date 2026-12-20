// L072-uri: uri.parse, uri.is_valid (Go's net/url). Its row is in DESIGN.md "Leaves".
//
// OPA's uri builtins are Go's net/url.Parse: uri.parse answers the non-empty components among scheme, hostname,
// port, path, raw_path, raw_query and fragment (userinfo and the opaque part are validated but not reported),
// and uri.is_valid whether the string parses as a URI, scheme and all, so a relative reference and the empty
// string are not valid. The parse follows Go's, quirks included: the fragment is cut before control characters
// are refused (one may sit in the fragment; a parse error quotes the URL without it, a fragment error whole),
// raw_path is Go's RawPath or the path when Go leaves RawPath empty, a host may hold an unmatched `]` but `[`
// only opens an IP-literal netip.ParseAddr must accept as IPv6, and http/https host colons are strict where
// other schemes keep all but the last in the hostname.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { quote } from '../core/text.js';
import { objectOf } from '../core/value.js';

/** A Go url.Error: the URL it quotes (with or without fragment) and the inner error's message. */
class GoUrlError extends Error {
  constructor(url, message) { super(message); this.url = url; }
}
// [code point limit, lead byte, bits of the code point the lead byte carries] per UTF-8 sequence length.
const UTF8_FORMS = [[0x80, 0x00, 7], [0x800, 0xc0, 5], [0x10000, 0xe0, 4], [0x110000, 0xf0, 3]];
const SMALLEST = [0, 0x80, 0x800, 0x10000];
/** The UTF-8 bytes of `s` (a lone surrogate, which no value here holds, as U+FFFD). */
function bytesOf(s) {
  const out = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    const form = UTF8_FORMS.findIndex(([limit]) => cp < limit);
    const [, lead, leadBits] = UTF8_FORMS[form];
    const tail = [];
    for (let j = 0; j < form; j++) { tail.unshift(0x80 | (cp & 0x3f)); cp >>= 6; }
    out.push(lead | (cp & ((1 << leadBits) - 1)), ...tail);
  }
  return out;
}
/** The text of UTF-8 `bytes`, each byte of no well-formed sequence read as U+FFFD. */
function textOfBytes(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const lead = bytes[i];
    if (lead < 0x80) { out += String.fromCodePoint(lead); i += 1; continue; }
    const extra = lead >= 0xc2 && lead <= 0xdf ? 1 : lead >= 0xe0 && lead <= 0xef ? 2 : lead >= 0xf0 && lead <= 0xf4 ? 3 : 0;
    let cp = extra === 0 ? 0 : lead & (0x3f >> extra);
    let whole = extra > 0 && i + extra < bytes.length;
    for (let j = 1; whole && j <= extra; j++) {
      whole = bytes[i + j] >= 0x80 && bytes[i + j] <= 0xbf;
      cp = (cp << 6) | (bytes[i + j] & 0x3f);
    }
    if (!whole || cp < SMALLEST[extra] || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) { out += '\uFFFD'; i += 1; continue; }
    out += String.fromCodePoint(cp); i += extra + 1;
  }
  return out;
}
const alnum = (b) => (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
const byteSet = (chars) => new Set([...chars].map((c) => c.charCodeAt(0)));
// Go's shouldEscape tables, as the bytes each mode leaves alone besides alphanumerics: encodeHost/encodeZone
// and encodePath. Every other byte, non-ASCII included, escapes.
const HOST_BARE = byteSet("!$&'()*+,;=:[]<>\"-_.~");
const PATH_BARE = byteSet('-_.~$&+,/:;=@');
const hostBare = (b) => alnum(b) || HOST_BARE.has(b);
const hexDigit = (b) => (b >= 0x30 && b <= 0x39 ? b - 0x30
  : b >= 0x61 && b <= 0x66 ? b - 0x57 : b >= 0x41 && b <= 0x46 ? b - 0x37 : -1);
const escapeError = (bytes) => new Error(`invalid URL escape ${quote(textOfBytes(bytes))}`);
// Go's unescape of `s` in `mode`, as bytes; only the host modes refuse raw bytes Go would escape there and
// restrict what a percent-escape may spell (non-ASCII, `%25`, and in a zone also space and host bytes).
function unescape(s, mode) {
  const src = bytesOf(s); const out = [];
  for (let i = 0; i < src.length; i++) {
    const b = src[i];
    if (b !== 0x25) {
      if ((mode === 'host' || mode === 'zone') && b < 0x80 && !hostBare(b)) {
        throw new Error(`invalid character ${quote(String.fromCodePoint(b))} in host name`);
      }
      out.push(b);
      continue;
    }
    const hi = hexDigit(src[i + 1]); const lo = hexDigit(src[i + 2]);
    if (hi < 0 || lo < 0) throw escapeError(src.slice(i, i + 3));
    const v = (hi << 4) | lo;
    const spelled = textOfBytes(src.slice(i, i + 3));
    if (mode === 'host' && hi < 8 && spelled !== '%25') throw escapeError(src.slice(i, i + 3));
    if (mode === 'zone' && spelled !== '%25' && v !== 0x20 && !(v < 0x80 && hostBare(v))) {
      throw escapeError(src.slice(i, i + 3));
    }
    out.push(v); i += 2;
  }
  return out;
}
// Go's escape of path `bytes` (encodePath), the default spelling setPath compares the raw path against.
function escapePath(bytes) {
  const hex = '0123456789ABCDEF';
  const bare = (b) => alnum(b) || PATH_BARE.has(b);
  return bytes.map((b) => (bare(b) ? String.fromCodePoint(b) : `%${hex[b >> 4]}${hex[b & 0x0f]}`)).join('');
}
// netip's parseAddrError text, as parseHost wraps it: `invalid host: ParseAddr("..."): ...`.
const addrError = (input, msg, at) =>
  `invalid host: ParseAddr(${quote(input)}): ${msg}${at === undefined ? '' : ` (at ${quote(at)})`}`;
// netip's parseIPv4Fields over the dotted-quad text `s` of address `input`: an error message, or null.
function ipv4Error(input, s) {
  let value = 0; let fields = 0; let digits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c >= '0' && c <= '9') {
      if (digits === 1 && value === 0) return addrError(input, 'IPv4 field has octet with leading zero');
      value = value * 10 + (c.charCodeAt(0) - 0x30); digits += 1;
      if (value > 255) return addrError(input, 'IPv4 field has value >255');
    } else if (c === '.') {
      if (i === 0 || i === s.length - 1 || s[i - 1] === '.') {
        return addrError(input, 'IPv4 field must have at least one digit', s.slice(i));
      }
      if (fields === 3) return addrError(input, 'IPv4 address too long');
      fields += 1; value = 0; digits = 0;
    } else return addrError(input, 'unexpected character', s.slice(i));
  }
  return fields < 3 ? addrError(input, 'IPv4 address too short') : null;
}
// One hex group at the head of `s`: its digit count, or { error } in netip's words.
function ipv6Group(input, s) {
  let digits = 0;
  while (digits < s.length && hexDigit(s.charCodeAt(digits)) >= 0) {
    digits += 1;
    if (digits > 4) return { error: addrError(input, 'each group must have 4 or less digits', s) };
  }
  if (digits === 0) return { error: addrError(input, 'each colon-separated field must have at least one digit', s) };
  return { digits };
}
// netip's parseIPv6 field loop over `s` (zone cut): { filled, rest, ellipsis }, or { error }.
function ipv6Fields(input, s, ellipsis) {
  let filled = 0; let rest = s;
  while (filled < 16) {
    const group = ipv6Group(input, rest);
    if (group.error !== undefined) return group;
    if (rest[group.digits] === '.') {
      if (ellipsis < 0 && filled !== 12) {
        return { error: addrError(input, 'embedded IPv4 address must replace the final 2 fields of the address', rest) };
      }
      if (filled + 4 > 16) {
        return { error: addrError(input, 'too many hex fields to fit an embedded IPv4 at the end of the address', rest) };
      }
      const error = ipv4Error(input, rest);
      return error === null ? { filled: filled + 4, rest: '', ellipsis } : { error };
    }
    filled += 2; rest = rest.slice(group.digits);
    if (rest === '') break;
    if (rest[0] !== ':') return { error: addrError(input, 'unexpected character, want colon', rest) };
    if (rest.length === 1) return { error: addrError(input, 'colon must be followed by more characters', rest) };
    rest = rest.slice(1);
    if (rest[0] === ':') {
      if (ellipsis >= 0) return { error: addrError(input, 'multiple :: in address', rest) };
      ellipsis = filled; rest = rest.slice(1);
      if (rest === '') break;
    }
  }
  return { filled, rest, ellipsis };
}
// netip.ParseAddr(`s`): { is4 } for an address it accepts, else { error } with its message.
function parseAddr(s) {
  for (const c of s) {
    if (c === '.') {
      const error = ipv4Error(s, s);
      return error === null ? { is4: true } : { error };
    }
    if (c === '%') return { error: addrError(s, 'missing IPv6 address') };
    if (c !== ':') continue;
    const zoneAt = s.indexOf('%');
    const addr = zoneAt < 0 ? s : s.slice(0, zoneAt);
    if (zoneAt >= 0 && zoneAt === s.length - 1) return { error: addrError(s, 'zone must be a non-empty string') };
    if (addr === '::') return { is4: false };
    const head = addr.startsWith('::') ? { rest: addr.slice(2), ellipsis: 0 } : { rest: addr, ellipsis: -1 };
    const done = ipv6Fields(s, head.rest, head.ellipsis);
    if (done.error !== undefined) return done;
    if (done.rest !== '') return { error: addrError(s, 'trailing garbage after address', done.rest) };
    if (done.filled < 16 && done.ellipsis < 0) return { error: addrError(s, 'address string too short') };
    if (done.filled >= 16 && done.ellipsis >= 0) {
      return { error: addrError(s, 'the :: must expand to at least one field of zeros') };
    }
    return { is4: false };
  }
  return { error: addrError(s, 'unable to parse IP') };
}
const validOptionalPort = (port) => port === '' || (port[0] === ':' && /^[0-9]*$/.test(port.slice(1)));
const validUserinfo = (s) => /^[A-Za-z0-9\-._:~!$&'()*+,;=%@]*$/.test(s);
// Go's parseHost: the host text as stored (unescaped, brackets kept), or a throw in Go's words.
function parseHost(scheme, host) {
  const open = host.lastIndexOf('[');
  if (open > 0) throw new Error('invalid IP-literal');
  if (open === 0) {
    const close = host.lastIndexOf(']');
    if (close < 0) throw new Error("missing ']' in host");
    const colonPort = host.slice(close + 1);
    if (!validOptionalPort(colonPort)) throw new Error(`invalid port ${quote(colonPort)} after host`);
    const hostname = host.slice(1, close);
    const zoneAt = hostname.indexOf('%25');
    const bytes = zoneAt < 0
      ? unescape(hostname, 'host')
      : [...unescape(hostname.slice(0, zoneAt), 'host'), ...unescape(hostname.slice(zoneAt), 'zone')];
    const unescaped = textOfBytes(bytes);
    const addr = parseAddr(unescaped);
    if (addr.error !== undefined) throw new Error(addr.error);
    if (addr.is4) throw new Error('invalid IP-literal');
    return `[${unescaped}]${textOfBytes(unescape(colonPort, 'host'))}`;
  }
  const firstColon = host.indexOf(':');
  if (firstColon >= 0) {
    const lastColon = host.lastIndexOf(':');
    const at = lastColon !== firstColon && scheme !== 'http' && scheme !== 'https' ? lastColon : firstColon;
    if (!validOptionalPort(host.slice(at))) throw new Error(`invalid port ${quote(host.slice(at))} after host`);
  }
  return textOfBytes(unescape(host, 'host'));
}
// Go's parseAuthority: the host it stores, the userinfo validated (then dropped, as uri.parse drops it).
function parseAuthority(scheme, authority) {
  const at = authority.lastIndexOf('@');
  const host = parseHost(scheme, at < 0 ? authority : authority.slice(at + 1));
  if (at < 0) return host;
  const userinfo = authority.slice(0, at);
  if (!validUserinfo(userinfo)) throw new Error('net/url: invalid userinfo');
  const colon = userinfo.indexOf(':');
  if (colon < 0) unescape(userinfo, 'userinfo');
  else { unescape(userinfo.slice(0, colon), 'userinfo'); unescape(userinfo.slice(colon + 1), 'userinfo'); }
  return host;
}
// Go's getScheme: [scheme, rest], the scheme empty when there is none.
function getScheme(u) {
  const m = /^([a-zA-Z][a-zA-Z0-9+\-.]*):/.exec(u);
  if (m) return [m[1], u.slice(m[0].length)];
  if (u.startsWith(':')) throw new Error('missing protocol scheme');
  return ['', u];
}
// Go's parse of the part before any fragment: scheme, host, path, RawPath and RawQuery as Go stores them.
function parse(u) {
  if (/[\u0000-\u001F\u007F]/.test(u)) throw new Error('net/url: invalid control character in URL');
  const out = { scheme: '', host: '', path: '', rawPath: '', rawQuery: '', fragment: '' };
  if (u === '*') { out.path = '*'; return out; }
  let [scheme, rest] = getScheme(u);
  out.scheme = scheme.toLowerCase();
  if (rest.endsWith('?') && rest.indexOf('?') === rest.length - 1) rest = rest.slice(0, -1);
  else {
    const q = rest.indexOf('?');
    if (q >= 0) { out.rawQuery = rest.slice(q + 1); rest = rest.slice(0, q); }
  }
  if (!rest.startsWith('/')) {
    if (out.scheme !== '') return out;
    if (rest.split('/')[0].includes(':')) throw new Error('first path segment in URL cannot contain colon');
  }
  if ((out.scheme !== '' || !rest.startsWith('///')) && rest.startsWith('//')) {
    let authority = rest.slice(2);
    rest = '';
    const slash = authority.indexOf('/');
    if (slash >= 0) { rest = authority.slice(slash); authority = authority.slice(0, slash); }
    out.host = parseAuthority(out.scheme, authority);
  }
  const pathBytes = unescape(rest, 'path');
  out.path = textOfBytes(pathBytes);
  out.rawPath = escapePath(pathBytes) === rest ? '' : rest;
  return out;
}
// Go's url.Parse: parse() plus the fragment, each error quoting the URL Go quotes for it.
function parseURL(raw) {
  const hash = raw.indexOf('#'); const u = hash < 0 ? raw : raw.slice(0, hash);
  const frag = hash < 0 ? '' : raw.slice(hash + 1);
  let parsed;
  try { parsed = parse(u); } catch (e) { throw new GoUrlError(u, e.message); }
  if (frag !== '') {
    try { parsed.fragment = textOfBytes(unescape(frag, 'fragment')); } catch (e) { throw new GoUrlError(raw, e.message); }
  }
  return parsed;
}
// uri.parse's object: the non-empty components (Go's splitHostPort for hostname/port), raw_path falling
// back to the path as Go's RawPath does.
function components(parsed) {
  const colon = parsed.host.lastIndexOf(':');
  let hostname = parsed.host; let port = '';
  if (colon >= 0 && validOptionalPort(parsed.host.slice(colon))) {
    hostname = parsed.host.slice(0, colon); port = parsed.host.slice(colon + 1);
  }
  if (hostname.startsWith('[') && hostname.endsWith(']')) hostname = hostname.slice(1, -1);
  const all = [['scheme', parsed.scheme], ['hostname', hostname], ['port', port], ['path', parsed.path],
    ['raw_path', parsed.rawPath || parsed.path], ['raw_query', parsed.rawQuery], ['fragment', parsed.fragment]];
  return objectOf(all.filter(([, value]) => value !== ''));
}
defineBuiltin('uri.parse', {
  fn: (args) => {
    const s = operandOf('uri.parse', 1, args[0], 'string');
    try {
      return components(parseURL(s));
    } catch (e) {
      throw builtinError('uri.parse', `parse ${quote(e.url)}: ${e.message}`);
    }
  },
});
defineBuiltin('uri.is_valid', {
  fn: (args) => {
    const s = operandOf('uri.is_valid', 1, args[0], 'string');
    try { return parseURL(s).scheme !== ''; } catch { return false; }
  },
});
