// L072-uri: prebuilt tests. Expected outcomes are OPA v1.23.0's (Go's net/url.Parse).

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
const parse = (s) => bound(`x := uri.parse(${JSON.stringify(s)})`);
const valid = (s) => bound(`x := uri.is_valid(${JSON.stringify(s)})`);

test('uri.parse reports the non-empty components', () => {
  assert.deepEqual(parse('https://example.com:8080/api?q=1#top'), [{
    scheme: 'https', hostname: 'example.com', port: '8080', path: '/api', raw_path: '/api',
    raw_query: 'q=1', fragment: 'top',
  }]);
  assert.deepEqual(parse('https://example.com/path'), [{
    scheme: 'https', hostname: 'example.com', path: '/path', raw_path: '/path',
  }]);
  assert.deepEqual(parse(''), [{}]);
  assert.deepEqual(parse('mailto:user@example.com'), [{ scheme: 'mailto' }]);
  assert.deepEqual(parse('mailto:user@example.com?subject=x#frag'),
    [{ scheme: 'mailto', raw_query: 'subject=x', fragment: 'frag' }]);
  assert.deepEqual(parse('HTTP://EXAMPLE.COM/Path'),
    [{ scheme: 'http', hostname: 'EXAMPLE.COM', path: '/Path', raw_path: '/Path' }]);
  assert.deepEqual(parse('http://user:pass@example.com/'),
    [{ scheme: 'http', hostname: 'example.com', path: '/', raw_path: '/' }]);
  assert.deepEqual(parse('file:///path'), [{ scheme: 'file', path: '/path', raw_path: '/path' }]);
  assert.deepEqual(parse('http://:8080/'), [{ scheme: 'http', port: '8080', path: '/', raw_path: '/' }]);
  assert.deepEqual(parse('http://example.com:/'),
    [{ scheme: 'http', hostname: 'example.com', path: '/', raw_path: '/' }]);
  assert.deepEqual(parse('/rel/path?x=1#f'),
    [{ path: '/rel/path', raw_path: '/rel/path', raw_query: 'x=1', fragment: 'f' }]);
  assert.deepEqual(parse('///path'), [{ path: '///path', raw_path: '///path' }]);
  assert.deepEqual(parse('*'), [{ path: '*', raw_path: '*' }]);
  assert.deepEqual(boundIn('x := uri.parse(input)', '1'), []);
});

test('uri.parse path, raw_path and fragment decoding', () => {
  assert.deepEqual(parse('https://example.com/path%2Fwith%2Fslashes'), [{
    scheme: 'https', hostname: 'example.com',
    path: '/path/with/slashes', raw_path: '/path%2Fwith%2Fslashes',
  }]);
  // Escapes Go's default path escaping also writes leave RawPath empty, so raw_path is the decoded path.
  for (const [raw, decoded] of [['%21', '!'], ['%27', "'"], ['%2A', '*'], ['%28b%29', '(b)']]) {
    assert.deepEqual(parse(`https://example.com/a${raw}b`)[0].raw_path, `/a${decoded}b`);
  }
  assert.deepEqual(parse('https://example.com/a b')[0].path, '/a b');
  assert.deepEqual(parse('https://example.com/%FF')[0].path, '/\uFFFD');
  assert.deepEqual(parse('https://example.com/p#frag%20ment')[0].fragment, 'frag ment');
  assert.deepEqual(parse('https://example.com/p#'), [{
    scheme: 'https', hostname: 'example.com', path: '/p', raw_path: '/p',
  }]);
  assert.deepEqual(parse('https://example.com/p?'), [{
    scheme: 'https', hostname: 'example.com', path: '/p', raw_path: '/p',
  }]);
  assert.deepEqual(parse('https://example.com/p?a?b')[0].raw_query, 'a?b');
});

test('uri.parse hosts: IP-literals, zones, escapes and colons', () => {
  assert.deepEqual(parse('http://[::1]:8080/path'),
    [{ scheme: 'http', hostname: '::1', port: '8080', path: '/path', raw_path: '/path' }]);
  assert.deepEqual(parse('http://[::ffff:1.2.3.4]/')[0].hostname, '::ffff:1.2.3.4');
  assert.deepEqual(parse('http://[fe80::1%25en0]/')[0].hostname, 'fe80::1%en0');
  assert.deepEqual(parse('http://foo]bar/'),
    [{ scheme: 'http', hostname: 'foo]bar', path: '/', raw_path: '/' }]);
  assert.deepEqual(parse('http://%C3%A9.com/')[0].hostname, 'é.com');
  assert.deepEqual(parse('http://exa%25mple.com/')[0].hostname, 'exa%mple.com');
  assert.deepEqual(parse('foo://a:b:123/'),
    [{ scheme: 'foo', hostname: 'a:b', port: '123', path: '/', raw_path: '/' }]);
});

test('uri.is_valid needs a scheme and a parseable URI', () => {
  assert.deepEqual(valid('https://example.com/path?q=1'), [true]);
  assert.deepEqual(valid('mailto:user@example.com'), [true]);
  assert.deepEqual(valid(''), [false]);
  assert.deepEqual(valid('/rel/path'), [false]);
  assert.deepEqual(valid('//example.com/path'), [false]);
  assert.deepEqual(valid('http://[invalid'), [false]);
  assert.deepEqual(valid('http://exa%6dple.com/'), [false]);
  assert.deepEqual(valid('http://a<b@example.com/'), [false]);
  assert.deepEqual(valid('http://user name@example.com/'), [false]);
  assert.deepEqual(valid('http://example.com:٣٤/'), [false]);
  assert.deepEqual(valid('http://foo]bar/'), [true]);
  assert.deepEqual(boundIn('x := uri.is_valid(input)', '1'), []);
});

test('uri.parse errors are Go\'s, quoting the URL Go quotes', () => {
  const err = (s, message) => assert.deepEqual(strictError(`x := uri.parse(${JSON.stringify(s)})`),
    ['eval_builtin_error', `uri.parse: parse ${JSON.stringify(s.split('#')[0])}: ${message}`]);
  err('http://exa%6dple.com/', 'invalid URL escape "%6d"');
  err('http://a<b@example.com/', 'net/url: invalid userinfo');
  err('http://example.com:٣٤/', 'invalid port ":٣٤" after host');
  err('http://example.com:80:90/', 'invalid port ":80:90" after host');
  err('foo://a:b:c/', 'invalid port ":c" after host');
  err('http://[1.2.3.4]/', 'invalid IP-literal');
  err('http://foo[bar/', 'invalid IP-literal');
  err('http://[::1/', "missing ']' in host");
  err('http://[example.com]/', 'invalid host: ParseAddr("example.com"): unexpected character (at "example.com")');
  err(':foo', 'missing protocol scheme');
  err('1foo:bar', 'first path segment in URL cannot contain colon');
  err('http://exam ple.com/', 'invalid character " " in host name');
  // A fragment error quotes the whole URL, fragment included.
  assert.deepEqual(strictError('x := uri.parse("http://example.com/path#%zz")'),
    ['eval_builtin_error', 'uri.parse: parse "http://example.com/path#%zz": invalid URL escape "%zz"']);
  // A control character before the fragment is refused; in the fragment it stands.
  assert.deepEqual(strictError('x := uri.parse("http://example.com/pa\\u0001th#frag")'),
    ['eval_builtin_error', 'uri.parse: parse "http://example.com/pa\\x01th": net/url: invalid control character in URL']);
  assert.deepEqual(parse('http://example.com/#\u0001')[0].fragment, '\u0001');
  assert.deepEqual(bound('x := uri.parse("http://[invalid")'), []);
});
