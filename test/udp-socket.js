'use strict';

const assert = require('node:assert');
const dgram = require('node:dgram');
const { after, before, describe, it } = require('node:test');
const UDPSocket = require('../src/transport/udp-socket');

describe('udp socket', () => {
  const target = dgram.createSocket('udp4');

  before(async () => {
    await new Promise((resolve, reject) => {
      target.once('error', reject);
      target.bind(0, 'localhost', () => {
        target.off('error', reject);
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve) => {
      target.close(resolve);
    });
  });

  it('should work', async () => {
    const socket = new UDPSocket(target.address());
    const data = Buffer.allocUnsafe(10);

    const received = new Promise((resolve, reject) => {
      target.once('message', (message) => {
        try {
          assert.deepStrictEqual(message, data);
        } catch (error) {
          reject(error);
          return;
        }

        resolve();
      });
    });

    const sent = new Promise((resolve, reject) => {
      socket.write(data, (error, bytes) => {
        if (error) {
          reject(error);
          return;
        }

        try {
          assert.strictEqual(bytes, data.length);
        } catch (error_) {
          reject(error_);
          return;
        }

        socket.close((closeError) => {
          if (closeError) {
            reject(closeError);
          } else {
            resolve();
          }
        });
      });
    });

    await Promise.all([sent, received]);
  });
});
