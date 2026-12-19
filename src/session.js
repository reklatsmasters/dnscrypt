import { EventEmitter as Emitter } from 'node:events';
import RuntimeProcess from 'node:process';
import { debuglog } from 'node:util';
import { DNSStamp } from 'dnsstamp';

const debug = debuglog('dnscrypt');

const { DNSCRYPT_RESOLVER } = RuntimeProcess.env;

// Default is quad9 - no-dnssec, no-log, no-filter resolver.
const QUAD9_RESOLVER =
  'sdns://AQYAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA';
let MAIN_RESOLVER = QUAD9_RESOLVER;

const DEFAULT_TIMEOUT = 2e3;

// Set up resolver from env.
if (typeof DNSCRYPT_RESOLVER === 'string') {
  try {
    DNSStamp.parse(DNSCRYPT_RESOLVER);
    MAIN_RESOLVER = DNSCRYPT_RESOLVER;
    debug('set up resolver from env');
  } catch (error) {
    debug('unable to parse DNSCRYPT_RESOLVER env', error);
  }
}

/**
 * This class implements DNSCrypt session.
 */
class Session extends Emitter {
  /**
   * @class {Session}
   */
  constructor() {
    super();
    this.setResolver(MAIN_RESOLVER);

    this.certificate = null; // Resolver certificate.
    this.certificateTimeout = DEFAULT_TIMEOUT;
    this.queryTimeout = DEFAULT_TIMEOUT;
  }

  /**
   * Set sdns resolver.
   * @param {string} sdns Base64 string.
   */
  setResolver(sdns) {
    this.sdns = sdns;
    this.resolver = DNSStamp.parse(sdns);

    const [address, port = 443] = this.resolver.addr.split(':');
    this.serverAddress = address;
    this.serverPort = Number(port);

    debug('use resolver', this.resolver);
  }
}

const DEFAULT_RESOLVER = MAIN_RESOLVER;

export { Session, DEFAULT_RESOLVER, DEFAULT_TIMEOUT };
