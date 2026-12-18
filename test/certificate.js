'use strict';

const assert = require('node:assert');
const { describe, test } = require('node:test');
const dgram = require('dgram');
const packet = require('dns-packet');
const nacl = require('tweetnacl');
const { parse, validate } = require('../src/certificate');

/**
 * Convert a tweetnacl public key to a Buffer.
 * @param {Uint8Array} publicKey
 * @returns {Buffer}
 */
function publicKeyToBuffer(publicKey) {
  return Buffer.from(
    publicKey.buffer,
    publicKey.byteOffset,
    publicKey.byteLength,
  );
}

/**
 * Create a valid certificate with optional overrides.
 * @param {Object} [overrides]
 * @returns {Object}
 */
function createCertificate(overrides = {}) {
  const { publicKey } = nacl.sign.keyPair();
  const pubkey = publicKeyToBuffer(publicKey);

  return {
    certMagic: Buffer.from('DNSC').readUInt32BE(),
    minProtocol: 0,
    esVersion: 1,
    signature: null,
    resolverPk: pubkey,
    clientMagic: pubkey.subarray(0, 8),
    serial: Math.trunc(Math.random() * 1e3),
    ts: {
      start: Math.trunc((Date.now() - 60e3) / 1e3),
      end: Math.trunc((Date.now() + 60e3) / 1e3),
    },
    ...overrides,
  };
}

/**
 * Get certificate.
 * @param {string} host
 * @param {number} port
 * @param {string} provider
 * @returns {Promise<Buffer[]>}
 */
function requestCertificate(host, port, provider) {
  const query = packet.encode({
    id: 1,
    type: 'query',
    questions: [
      {
        type: 'TXT',
        name: provider,
      },
    ],
  });

  const socket = dgram.createSocket('udp4').unref();

  return new Promise((resolve, reject) => {
    socket.send(query, port, host, (error) => {
      if (error) {
        reject(error);
      }
    });

    socket.once('message', (message) => {
      socket.close();

      const response = packet.decode(message);

      const record = response.answers.find(
        (answer) => answer.type === 'TXT' && answer.name === provider,
      );

      const certificates = Array.isArray(record.data)
        ? record.data
        : [record.data];
      resolve(certificates);
    });
  });
}

// Docker run --name=dnscrypt-server -p 443:443/udp -p 443:443/tcp --ulimit nofile=90000:90000 --restart=unless-stopped -v ${PWD}/keys:/opt/encrypted-dns/etc/keys jedisct1/dnscrypt-server init -N example.com -E 192.168.1.1:443

test('should parse', { skip: true, timeout: 10_000 }, async () => {
  const certificates = await requestCertificate(
    '9.9.9.10',
    8443,
    '2.dnscrypt-cert.quad9.net',
  );

  const encodedCertificate = parse(certificates[0]);
  assert.notStrictEqual(encodedCertificate, null);

  assert.ok(encodedCertificate.certMagic > 0);
  assert.ok(encodedCertificate.esVersion > 0);
  assert.strictEqual(encodedCertificate.minProtocol, 0);
  assert.ok(encodedCertificate.signature instanceof Buffer);
  assert.ok(encodedCertificate.resolverPk instanceof Buffer);
  assert.ok(encodedCertificate.clientMagic instanceof Buffer);
  assert.ok(encodedCertificate.serial > 0);
  assert.ok(encodedCertificate.ts.start < Math.trunc(Date.now() / 1e3));
  assert.ok(encodedCertificate.ts.end > Math.trunc(Date.now() / 1e3));
});

test('should not parse', () => {
  const cert = Buffer.allocUnsafe(10);

  assert.strictEqual(parse(cert), null);
  assert.strictEqual(parse([cert]), null);
});

describe('validate certificate', () => {
  test('check magic', () => {
    const certificate = createCertificate({
      certMagic: Buffer.from('DNSC').readUInt32BE() + 1,
    });

    assert.strictEqual(validate(certificate), false);
  });

  test('check protocol', () => {
    const certificate = createCertificate({
      minProtocol: 1,
    });

    assert.strictEqual(validate(certificate), false);
  });

  test('check es version', () => {
    const certificate = createCertificate({
      esVersion: 0,
    });

    assert.strictEqual(validate(certificate), false);
  });

  test('check pk', () => {
    const certificate = createCertificate({
      clientMagic: Buffer.allocUnsafe(8),
    });

    assert.strictEqual(validate(certificate), false);
  });

  test('check ts', () => {
    const certificate = createCertificate({
      ts: {
        start: Math.trunc((Date.now() + 60e3) / 1e3),
        end: Math.trunc((Date.now() - 60e3) / 1e3),
      },
    });

    assert.strictEqual(validate(certificate), false);
  });

  test('should be valid', () => {
    const { publicKey, secretKey } = nacl.sign.keyPair();
    const pubkey = publicKeyToBuffer(publicKey);
    const signature = Buffer.alloc(32 + 8 + 4 + 4 + 4);
    const certificate = createCertificate({
      resolverPk: pubkey,
      clientMagic: pubkey.subarray(0, 8),
    });

    certificate.resolverPk.copy(signature, 0);
    certificate.clientMagic.copy(signature, 32);
    signature.writeUInt32BE(certificate.serial, 40);
    signature.writeUInt32BE(certificate.ts.start, 44);
    signature.writeUInt32BE(certificate.ts.end, 48);

    certificate.signature = nacl.sign.detached(signature, secretKey);

    assert.strictEqual(publicKey.byteLength, 32);
    assert.strictEqual(certificate.signature.byteLength, 64);
    assert.strictEqual(validate(certificate, signature, pubkey), true);
  });
});
