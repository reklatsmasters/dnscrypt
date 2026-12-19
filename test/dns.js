/*
 * TODO: rewrite module mocks using mock.module() and re-enable.
 *
'use strict';

const assert = require('node:assert');
const { describe, test } = require('node:test');

class DNSCryptMock {
  constructor() {
    Object.assign(this, {
      close() {},
      resolve4: (host, options, callback) => callback(null, '1.2.3.4'),
      resolve6: (host, options, callback) => callback(null, '2002::1'),
      resolveCname: (host, callback) => callback(null, 'myhost.name'),
      resolveNs: (host, callback) => callback(null, 'mynshost.name'),
      resolvePtr: (host, callback) => callback(null, 'mynshost.name'),
      resolveMx: (host, callback) => callback(null, 'mynshost.name'),
      resolveSoa: (host, callback) => callback(null, 'mynshost.name'),
      resolveSrv: (host, callback) => callback(null, 'mynshost.name'),
      resolveTxt: (host, callback) => callback(null, 'mynshost.name'),
      resolve: (host, rrtype, callback) => callback(null, 'mynshost.name'),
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
    dnscrypt: require('..'),
    DEFAULT_RESOLVER: require('../src/session').DEFAULT_RESOLVER,
  };
}

const { dnscrypt, DEFAULT_RESOLVER } = loadModules();

const resolveCases = [
  ['resolve4', '1.2.3.4'],
  ['resolve6', '2002::1'],
  ['resolveCname', 'myhost.name'],
  ['resolveNs', 'mynshost.name'],
  ['resolvePtr', 'mynshost.name'],
  ['resolveMx', 'mynshost.name'],
  ['resolveSoa', 'mynshost.name'],
  ['resolveSrv', 'mynshost.name'],
  ['resolveTxt', 'mynshost.name'],
];

describe('should resolve', () => {
  for (const [method, response] of resolveCases) {
    describe(method, () => {
      test('should work', async () => {
        const addr = await dnscrypt[method]('example.com');
        assert.strictEqual(addr, response);
      });
    });
  }

  describe('resolve', () => {
    test('should work', async () => {
      const addr = await dnscrypt.resolve('example.com');
      assert.strictEqual(addr, 'mynshost.name');
    });

    test('should work with rrtype', async () => {
      const addr = await dnscrypt.resolve('example.com', 'A');
      assert.strictEqual(addr, 'mynshost.name');
    });
  });
});

test('getServers', () => {
  const response = dnscrypt.getServers();
  assert.deepStrictEqual(response, [DEFAULT_RESOLVER]);
});
*/
