/*
 * TODO: rewrite module mocks using mock.module() and re-enable.
 *
'use strict';

const assert = require('node:assert');
const { before, beforeEach, describe, test } = require('node:test');

const ownSdns = 'sdns://1a2b3c4d5e6f';
let closeCalls = 0;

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
      resolve4: (host, options, callback) => callback(null, '1.2.3.4'),
      resolve6: (host, options, callback) => callback(null, '2002::1'),
      resolveCname: (host, callback) => callback(null, 'cname.example.com'),
      resolveNs: (host, callback) => callback(null, 'ns.example.com'),
      resolvePtr: (host, callback) => callback(null, 'ptr.example.com'),
      resolveMx: (host, callback) => callback(null, 'mx.example.com'),
      resolveSoa: (host, callback) => callback(null, 'soa.example.com'),
      resolveSrv: (host, callback) => callback(null, 'srv.example.com'),
      resolveTxt: (host, callback) => callback(null, 'txt.example.com'),
      resolve: (host, rrtype, callback) => callback(null, '1.example.com'),
    });
  }
}

const dnscryptPath = require.resolve('../src/dnscrypt');
require.cache[dnscryptPath] = {
  id: dnscryptPath,
  filename: dnscryptPath,
  loaded: true,
  exports: DNSCryptMock,
  children: [],
  paths: [],
};

const dnsstampPath = require.resolve('dnsstamp');
require.cache[dnsstampPath] = {
  id: dnsstampPath,
  filename: dnsstampPath,
  loaded: true,
  exports: {
    DNSStamp: {
      parse: (value) => value,
    },
  },
  children: [],
  paths: [],
};

function loadModules() {
  return {
    createResolver: require('..').createResolver,
  };
}

const { createResolver } = loadModules();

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

describe('test custom resolver', () => {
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
*/
