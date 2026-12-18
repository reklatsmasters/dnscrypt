'use strict';

const nanoresource = require('nanoresource/emitter');
const dns = require('dns-packet');
const { AsyncQuery, random } = require('../utils');
const secure = require('../secure');
const { TimedQueue } = require('../timed-queue');
const TCPSocket = require('./tcp-socket');

/**
 * @typedef {Object} TCPClientOptions
 * @property {Session} session Instance of dnscrypt session.
 */

/**
 * After having received a response from the resolver, the client and the
 * resolver must close the TCP connection. Multiple transactions over the
 * same TCP connections are not allowed by this revision of the protocol.
 */

/**
 * DNSCrypt TCP client abstraction.
 */
module.exports = class TCPClient extends nanoresource {
  /**
   * @class {TCPClient}
   * @param {TCPClientOptions} options
   */
  constructor(options = {}) {
    super();

    this.session = options.session;
    this.socket = new TCPSocket({
      port: options.session.serverPort,
      address: options.session.serverAddress,
    });
    this.queue = new TimedQueue(this.session.queryTimeout);

    this._chunks = [];
    this._chunksLength = 0;
    this._packetSize = 0;
  }

  /**
   * @private
   * @param {Function} callback
   */
  _close(callback) {
    this.socket.close(callback);
  }

  /**
   * @private
   * @param {Function} callback
   */
  _open(callback) {
    // Certificate got by UDP.
    if (
      this.session.certificate === null ||
      this.session.certificate === undefined
    ) {
      callback(new Error('Missing certificate'));
      return;
    }

    this.socket.open((error) => {
      if (error) {
        callback(error);
        return;
      }

      this._follow();
      callback(null);
    });
  }

  /**
   * Start listening for internal events.
   * @private
   */
  _follow() {
    this.queue.on('timeout', (query) => query.callback(new Error('ETIMEDOUT')));

    this.socket.on('data', (data) => {
      this._chunks.push(data);
      this._chunksLength += data.length;

      if (
        this._packetSize === 0 &&
        this._chunksLength >= 2 &&
        this._chunks.length > 0
      ) {
        const chunk =
          this._chunks[0].length >= 2
            ? this._chunks[0]
            : Buffer.concat(this._chunks);
        this._packetSize = chunk.readUInt16BE(0);
      }

      if (this._chunksLength < this._packetSize + 2) {
        return;
      }

      const packet = Buffer.concat(this._chunks).subarray(
        2,
        this._packetSize + 2,
      );
      this.emit('encryptedPacket', packet);
    });

    this.on('encryptedPacket', (encryptedPacket) => {
      let response;

      try {
        response = secure.decode(encryptedPacket);
      } catch (error) {
        console.error('decrypt error', error);
        return;
      }

      /** @type {AsyncQuery} */
      const box = this.queue.drop(
        (asyncQuery) =>
          Buffer.compare(response.clientNonce, asyncQuery.query.clientNonce) ===
          0,
      );

      if (box === null || box === undefined) {
        return;
      }

      let decrypted;

      try {
        decrypted = secure.decrypt(box.query, response);
      } catch (error) {
        return box.callback(error);
      }

      // TODO: on decryption error we should continue waiting for valid answer.

      box.callback(null, decrypted);
    });
  }

  /**
   * Make DNSCrypt query.
   * @param {string} hostname
   * @param {Object} [options]
   * @param {Function} callback
   */
  lookup(hostname, options, callback) {
    if (typeof hostname !== 'string') {
      throw new TypeError('Argument "hostname" must be a String');
    }

    if (typeof callback !== 'function') {
      throw new TypeError('Argument "callback" must be a Function');
    }

    // eslint-disable-next-line no-bitwise
    let flags = dns.RECURSION_DESIRED | dns.RECURSION_AVAILABLE;
    let rrtype;

    if (typeof options === 'string') {
      rrtype = options;
    } else if (options !== null && typeof options === 'object') {
      if (typeof options.rrtype === 'string') {
        rrtype = options.rrtype;
      }

      if (typeof options.flags === 'number') {
        flags = options.flags;
      }
    }

    const query = dns.encode({
      id: random(1, 0xff_ff),
      type: 'query',
      flags,
      questions: [
        {
          type: rrtype,
          name: hostname,
        },
      ],
    });

    this.open((error) => {
      if (error) {
        return callback(error);
      }

      if (!this.active(callback)) {
        return;
      }

      this._enqueue(query, (error, response) => {
        if (error) {
          return this.inactive(callback, error);
        }

        try {
          const answer = dns.decode(response);

          return this.inactive(callback, null, answer);
        } catch (error_) {
          return this.inactive(callback, error_);
        }
      });
    });
  }

  /**
   * @private
   * @param {Buffer} query
   * @param {Function} callback
   */
  _enqueue(query, callback) {
    let request;

    try {
      request = secure.encrypt(
        query,
        this.session.certificate,
        secure.PROTOCOL_TCP,
      );
    } catch (error) {
      callback(error);
      return;
    }

    const chunk = Buffer.allocUnsafe(request.message.length + 2);
    chunk.writeUInt16BE(request.message.length, 0);
    request.message.copy(chunk, 2);

    this.socket.write(chunk, (error) => {
      if (error) {
        return callback(error);
      }

      this.queue.push(new AsyncQuery(request, callback));
    });
  }
};
