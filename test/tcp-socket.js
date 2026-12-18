'use strict';

const assert = require('node:assert');
const net = require('node:net');
const { after, before, describe, it } = require('node:test');
const TCPSocket = require('../src/transport/tcp-socket');

describe('tcp socket', () => {
  const target = net.createServer();

  before(async () => {
    await new Promise((resolve, reject) => {
      target.once('error', reject);
      target.listen(0, 'localhost', () => {
        target.off('error', reject);
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve, reject) => {
      target.close((error) => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });
  });

  it('should work', async () => {
    const socket = new TCPSocket(target.address());
    const data = Buffer.allocUnsafe(10);

    const received = new Promise((resolve, reject) => {
      target.once('connection', (connection) => {
        connection.once('data', (message) => {
          try {
            assert.deepStrictEqual(message, data);
          } catch (error) {
            reject(error);
            return;
          }

          resolve();
        });
      });
    });

    const written = new Promise((resolve, reject) => {
      socket.write(data, (error) => {
        if (error) {
          reject(error);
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

    await Promise.all([received, written]);
  });
});
