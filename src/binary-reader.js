/**
 * Error thrown when the buffer does not contain enough data.
 */
export class DecodeError extends Error {}

/**
 * Sequential reader for binary data.
 */
export class BinaryReader {
  /**
   * @param {Buffer} buffer Buffer to read from.
   */
  constructor(buffer) {
    if (!Buffer.isBuffer(buffer)) {
      throw new TypeError('Expected a Buffer');
    }

    this.buffer = buffer;
    this.offset = 0;
  }

  /**
   * Number of unread bytes.
   * @returns {number}
   */
  get remaining() {
    return this.buffer.length - this.offset;
  }

  /**
   * Check if the whole buffer has been read.
   * @returns {boolean}
   */
  isEof() {
    return this.offset === this.buffer.length;
  }

  /**
   * Ensure that the buffer has at least the given number of unread bytes.
   * @param {number} length Number of bytes required.
   * @throws {DecodeError} If there is not enough data.
   */
  ensure(length) {
    if (length < 0 || this.remaining < length) {
      throw new DecodeError('Unexpected end of data');
    }
  }

  /**
   * Read an unsigned 16-bit big-endian integer.
   * @returns {number}
   * @throws {DecodeError} If there is not enough data.
   */
  u16be() {
    this.ensure(2);
    const value = this.buffer.readUInt16BE(this.offset);
    this.offset += 2;
    return value;
  }

  /**
   * Read an unsigned 32-bit big-endian integer.
   * @returns {number}
   * @throws {DecodeError} If there is not enough data.
   */
  u32be() {
    this.ensure(4);
    const value = this.buffer.readUInt32BE(this.offset);
    this.offset += 4;
    return value;
  }

  /**
   * Read the specified number of bytes.
   * @param {number} length Number of bytes to read.
   * @returns {Buffer} A view of the read bytes.
   * @throws {DecodeError} If there is not enough data.
   */
  bytes(length) {
    this.ensure(length);
    const value = this.buffer.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  /**
   * Read all remaining bytes.
   * @returns {Buffer} A view of the remaining bytes.
   */
  rest() {
    const value = this.buffer.subarray(this.offset);
    this.offset = this.buffer.length;
    return value;
  }
}
