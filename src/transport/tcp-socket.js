'use strict';

const net = require('net');
const nanoresource = require('nanoresource/emitter');
const { isLegalPort } = require('../utils');

/**
 * @typedef {Object} TCPSocketOptions
 * @property {number} port Target port.
 * @property {string} address Target IP address.
 */

/**
 * TCP socket abstraction.
 */
module.exports = class TCPSocket extends nanoresource {
  /**
   * @class {TCPSocket}
   * @param {TCPSocketOptions} options
   */
  constructor(options = {}) {
    super();

    const { port, address } = options;

    if (!net.isIP(address)) {
      throw new Error('Invalid ip address');
    }

    if (!isLegalPort(port)) {
      throw new Error('Invalid port');
    }

    this.port = port;
    this.address = address;
    this.socket = null;
  }

  /**
   * @private
   * @param {Function} callback
   */
  _open(callback) {
    const errorHandler = (error) => {
      socket.off('connection', connectHandler);
      callback(error);
    };

    const connectHandler = () => {
      socket.off('error', errorHandler);

      socket.on('data', (data) => this.emit('data', data));
      socket.on('error', (error) => this.emit('error', error));

      callback(null);
    };

    const socket = net.connect(this.port, this.address, connectHandler);
    socket.once('error', errorHandler);

    this.socket = socket;
  }

  /**
   * @private
   * @param {Function} callback
   */
  _close(callback) {
    this.socket.end(callback);
    this.socket = null;
  }

  /**
   * Send data.
   * @param {Buffer} data Data to send.
   * @param {Function} callback
   */
  write(data, callback) {
    this.open((error) => {
      if (error) {
        return callback(error);
      }

      if (!this.active(callback)) {
        return;
      }

      this.socket.write(data, (error_) => {
        if (error_) {
          return this.inactive(callback, error_);
        }

        this.inactive(callback, null);
      });
    });
  }
};
