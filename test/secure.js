import assert from 'node:assert';
import { describe, test } from 'node:test';
import { DecodeError } from '../src/binary-reader.js';
import * as secure from '../src/secure.js';

// Classical response test vector from Appendix B of the DNSCrypt protocol.
const ENCODED_ANSWER = Buffer.from(
  '7236666e76576a38' +
    'a0a1a2a3a4a5a6a7a8a9aaab' +
    'c0c1c2c3c4c5c6c7c8c9cacb' +
    'f2670995c6d37c2f8d2016029dd5970b893de83c02815ece9b48d9fd0b0dca87' +
    '41674142fbd8e12c1120b111f366326aa71c89823a2931ac5c860dad49685ed6' +
    'cc22cc13e829d2e51d1c00ea64d1d39d',
  'hex',
);
const ANSWER_NONCE = Buffer.from(
  'a0a1a2a3a4a5a6a7a8a9aaabc0c1c2c3c4c5c6c7c8c9cacb',
  'hex',
);
const CLIENT_NONCE = ANSWER_NONCE.subarray(0, 12);
const HEADER_LENGTH = 32;

test('should parse response header', () => {
  const answer = secure.decode(ENCODED_ANSWER);

  assert(answer instanceof secure.EncryptedAnswer);
  assert.deepStrictEqual(answer.nonce, ANSWER_NONCE);
  assert.deepStrictEqual(answer.clientNonce, CLIENT_NONCE);
  assert.deepStrictEqual(
    answer.message,
    ENCODED_ANSWER.subarray(HEADER_LENGTH),
  );
  assert.strictEqual(answer.message.length, 80);
});

describe('invalid magic', () => {
  test('should reject wrong high half', () => {
    const packet = Buffer.from(ENCODED_ANSWER);

    packet[0] = 0;

    assert.throws(() => secure.decode(packet), /Invalid magic header/);
  });

  test('should reject wrong low half', () => {
    const packet = Buffer.from(ENCODED_ANSWER);

    packet[4] = 0;

    assert.throws(() => secure.decode(packet), /Invalid magic header/);
  });

  test('should reject both halves wrong', () => {
    const packet = Buffer.from(ENCODED_ANSWER);

    packet[0] = 0;
    packet[4] = 0;

    assert.throws(() => secure.decode(packet), /Invalid magic header/);
  });
});

describe('truncated packet', () => {
  const cases = [
    ['empty', Buffer.alloc(0)],
    ['shorter than header', ENCODED_ANSWER.subarray(0, HEADER_LENGTH - 1)],
    ['header only', ENCODED_ANSWER.subarray(0, HEADER_LENGTH)],
    ['incomplete tag', ENCODED_ANSWER.subarray(0, HEADER_LENGTH + 15)],
    ['too big answer', Buffer.allocUnsafe(4096)],
  ];

  for (const [name, packet] of cases) {
    test(`should reject ${name}`, () => {
      assert.throws(() => secure.decode(packet), DecodeError);
    });
  }
});

test('should reject non-buffer input', () => {
  assert.throws(() => secure.decode(null));
  assert.throws(() => secure.decode('not a buffer'));
  assert.throws(() => secure.decode([ENCODED_ANSWER]));
});
