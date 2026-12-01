// Special-use DNS names and common private namespaces.
// https://www.iana.org/assignments/special-use-domain-names/
const reservedDomains = [
  'alt', 'arpa', 'example', 'example.com', 'example.net', 'example.org',
  'home', 'internal', 'invalid', 'lan', 'local', 'localdomain', 'localhost', 'onion', 'test',
];

export function isPublicDNSName(hostname) {
  const name = hostname.toLowerCase().replace(/\.$/, '');
  return name.includes('.') && !reservedDomains.some(domain => name === domain || name.endsWith('.' + domain));
}
