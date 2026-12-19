import assert from 'node:assert';
import { test } from 'node:test';
import UDPClient from '../src/transport/udp-client.js';
import { Session } from '../src/session.js';

test('should work', { timeout: 10_000 }, async () => {
  const session = new Session();
  const client = new UDPClient({
    session,
  });

  await new Promise((resolve, reject) => {
    client.open((error) => {
      if (error) {
        reject(error);
        return;
      }

      try {
        assert.notStrictEqual(session.certificate, null);
      } catch (error_) {
        reject(error_);
        return;
      }

      client.close((closeError) => {
        if (closeError) {
          reject(closeError);
        } else {
          resolve();
        }
      });
    });
  });
});
