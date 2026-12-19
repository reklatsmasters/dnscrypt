import assert from 'node:assert';
import RuntimeProcess from 'node:process';
import { before, beforeEach, describe, mock, test } from 'node:test';
import { DNSStamp } from 'dnsstamp';

const ownSdns = 'sdns://1a2b3c4d5e6f';
let closeCalls = 0;

const resolveCases = [
  ['resolve4', '1.2.3.4'],
  ['resolve6', '2002::1'],
  ['resolveCname', 'cname.example.com'],
  ['resolveNs', 'ns.example.com'],
  ['resolvePtr', 'ptr.example.com'],
  ['resolveMx', 'mx.example.com'],
  ['resolveSoa', 'soa.example.com'],
  ['resolveSrv', 'srv.example.com'],
  ['resolveTxt', 'txt.example.com'],
  ['resolve', '1.example.com'],
];

const responses = Object.fromEntries(resolveCases);
const resolveMethods = resolveCases.filter(([method]) => method !== 'resolve');

function close() {
  closeCalls += 1;
}

class DNSCryptMock {
  constructor() {
    Object.assign(this, {
      session: {
        sdns: ownSdns,
      },
      close,
      resolve4: (host, options, callback) => callback(null, responses.resolve4),
      resolve6: (host, options, callback) => callback(null, responses.resolve6),
      resolveCname: (host, callback) => callback(null, responses.resolveCname),
      resolveNs: (host, callback) => callback(null, responses.resolveNs),
      resolvePtr: (host, callback) => callback(null, responses.resolvePtr),
      resolveMx: (host, callback) => callback(null, responses.resolveMx),
      resolveSoa: (host, callback) => callback(null, responses.resolveSoa),
      resolveSrv: (host, callback) => callback(null, responses.resolveSrv),
      resolveTxt: (host, callback) => callback(null, responses.resolveTxt),
      resolve: (host, rrtype, callback) => callback(null, responses.resolve),
    });
  }
}

const nodeMajor = Number(RuntimeProcess.versions.node.split('.')[0]);
mock.module(
  '../src/dnscrypt.js',
  nodeMajor >= 24
    ? { cache: true, exports: { default: DNSCryptMock } }
    : { cache: true, defaultExport: DNSCryptMock },
);
mock.method(DNSStamp, 'parse', (value) => value);

const dnscrypt = await import('../src/index.js');
const { DEFAULT_RESOLVER } = await import('../src/session.js');
const { createResolver } = dnscrypt;

describe('public api: test global methods', () => {
  for (const [method, response] of resolveMethods) {
    test(method, async () => {
      const addr = await dnscrypt[method]('example.com');
      assert.strictEqual(addr, response);
    });
  }

  describe('resolve', () => {
    test('should work', async () => {
      const addr = await dnscrypt.resolve('example.com');
      assert.strictEqual(addr, responses.resolve);
    });

    test('should work with rrtype', async () => {
      const addr = await dnscrypt.resolve('example.com', 'A');
      assert.strictEqual(addr, responses.resolve);
    });
  });
});

test('getServers', () => {
  const response = dnscrypt.getServers();
  assert.deepStrictEqual(response, [DEFAULT_RESOLVER]);
});

describe('public api: test custom resolver', () => {
  let resolver;

  before(() => {
    resolver = createResolver();
  });

  beforeEach(() => {
    closeCalls = 0;
  });

  for (const [method, response] of resolveCases) {
    test(method, async () => {
      const result = await resolver[method]('example.com');
      assert.strictEqual(result, response);
    });
  }

  test('close', () => {
    const rslv = createResolver();
    rslv.close();

    assert.strictEqual(closeCalls, 1);
  });

  test('getServers', () => {
    const sdns = resolver.getServers();
    assert.deepStrictEqual(sdns, [ownSdns]);
  });
});
