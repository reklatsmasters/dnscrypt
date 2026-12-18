'use strict';

const assert = require('node:assert');
const { test } = require('node:test');
const { TimedQueue } = require('../src/timed-queue');

test('should add data', () => {
  const storage = new TimedQueue(1e3);

  storage.push(5);
  assert.strictEqual(storage.queue.length, 1);
  assert.notStrictEqual(storage.timer, null);

  clearTimeout(storage.timer);
});

test('should drop data', () => {
  const storage = new TimedQueue(1e3);

  for (const value of [4, 8, 15]) {
    storage.push(value);
  }

  const result = storage.drop((value) => value === 15);
  assert.strictEqual(result, 15);
  assert.strictEqual(storage.queue.length, 2);
  assert.notStrictEqual(storage.timer, null);

  clearTimeout(storage.timer);
});

test('should drop last data', () => {
  const storage = new TimedQueue(1e3);

  storage.push(15);

  const result = storage.drop((value) => value === 15);
  assert.strictEqual(result, 15);
  assert.strictEqual(storage.queue.length, 0);
  assert.strictEqual(storage.timer, null);
});

test('should drop unknown data', () => {
  const storage = new TimedQueue(1e3);

  const result = storage.drop((value) => value === 15);
  assert.strictEqual(result, undefined);
  assert.strictEqual(storage.queue.length, 0);
  assert.strictEqual(storage.timer, null);
});

test('should clear', () => {
  const storage = new TimedQueue(1e3);

  for (const value of [4, 8]) {
    storage.push(value);
  }

  const result = storage.clear();
  assert.strictEqual(storage.queue.length, 0);
  assert.strictEqual(storage.timer, null);
  assert.deepStrictEqual(result, [4, 8]);
});

test('should handle time outs', async () => {
  const storage = new TimedQueue(1e3);
  const calls = [];

  storage.on('timeout', (...timeoutArguments) => calls.push(timeoutArguments));
  storage.push(4);

  setTimeout(() => {
    storage.push(8);
  }, 300);

  await new Promise((resolve) => {
    setTimeout(resolve, 1010);
  });

  assert.strictEqual(calls.length, 1);
  assert.deepStrictEqual(calls[0], [4]);
  assert.strictEqual(storage.queue.length, 1);
  assert.notStrictEqual(storage.timer, null);

  storage.clear();
});

test('test predicate', () => {
  const storage = new TimedQueue(1e3);

  assert.throws(
    () => storage.drop(null),
    /Argument "predicate" should be a function/,
  );
});
