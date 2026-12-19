import { DNSStamp } from 'dnsstamp';
import { fromCallback } from 'universalify';
import { DEFAULT_RESOLVER } from './session.js';
import { Resolver } from './resolver.js';

export const resolve = fromCallback((hostname, rrtype, callback) => {
  const resolver = new Resolver();
  resolver.resolve(hostname, rrtype, createCallback(resolver, callback));
});

export const resolve4 = fromCallback((hostname, options, callback) => {
  const resolver = new Resolver();
  resolver.resolve4(hostname, options, createCallback(resolver, callback));
});

export const resolve6 = fromCallback((hostname, options, callback) => {
  const resolver = new Resolver();
  resolver.resolve6(hostname, options, createCallback(resolver, callback));
});

export const resolveCname = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveCname(hostname, createCallback(resolver, callback));
});

export const resolveNs = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveNs(hostname, createCallback(resolver, callback));
});

export const resolvePtr = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolvePtr(hostname, createCallback(resolver, callback));
});

export const resolveMx = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveMx(hostname, createCallback(resolver, callback));
});

export const resolveSoa = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveSoa(hostname, createCallback(resolver, callback));
});

export const resolveSrv = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveSrv(hostname, createCallback(resolver, callback));
});

export const resolveTxt = fromCallback((hostname, callback) => {
  const resolver = new Resolver();
  resolver.resolveTxt(hostname, createCallback(resolver, callback));
});

/**
 * Create wrapper for callback.
 * @param {Resolver} resolver
 * @param {Function} callback
 * @returns {Function}
 */
function createCallback(resolver, callback) {
  return (error, data) => {
    resolver.close();

    if (error) {
      callback(error);
    } else {
      callback(null, data);
    }
  };
}

/**
 * Returns an array of active DNS servers.
 * @returns {DNSStamp[]}
 */
export function getServers() {
  return [DNSStamp.parse(DEFAULT_RESOLVER)];
}
