import * as dnscrypt from './src/index.js';

// PTR -> IP(google.com).in-addr.arpa
// NAPTR -> digitoffice.ru
// CAA -> google.com
// SRV -> _sip._udp.sip.voice.google.com

const answer = await dnscrypt.resolve('example.com', 'A');
console.log(answer);
