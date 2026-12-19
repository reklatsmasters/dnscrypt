import assert from 'node:assert';
import { test } from 'node:test';
import { padLength, padRight, unpadRight } from '../src/utils.js';

test('pad length', () => {
  assert.strictEqual(padLength(Buffer.allocUnsafe(5), 5, 5), 0);
  assert.strictEqual(padLength(Buffer.allocUnsafe(5), 5, 9), 4);
  assert.strictEqual(padLength(Buffer.allocUnsafe(11), 5, 2), 4);
});

test('pad right', () => {
  const buf = Buffer.allocUnsafe(5);

  assert.strictEqual(padRight(buf, 5, 5), buf);
  assert.strictEqual(padRight(buf, 5, 9).length, buf.length + 4);
  assert.notStrictEqual(padRight(buf, 5, 9), buf);
});

test('unpad right', () => {
  const buf = Buffer.alloc(10, 1);
  buf[8] = 0x80;
  buf[9] = 0;

  assert.deepStrictEqual(unpadRight(buf), buf.subarray(0, 8));

  const buf2 = Buffer.alloc(10, 1);
  assert.strictEqual(unpadRight(buf2), buf2);
});
