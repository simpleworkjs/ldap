'use strict';

// Escape a value being interpolated into an LDAP search filter (RFC 4515).
// Without this, a username containing `*` / `(` / `)` / `\` / NUL can break or
// broaden a filter — the proxy's User.get interpolated `data.username` raw,
// which is the latent injection this package exists to close.
function escapeFilter(value) {
	return String(value).replace(/[\\*()\0]/g, (ch) => ({
		'\\': '\\5c', '*': '\\2a', '(': '\\28', ')': '\\29', '\0': '\\00',
	}[ch]));
}

// Escape a value being interpolated into an LDAP DN (RFC 4514). Byte-identical
// to sso-manager-node's escapeLDAPDNValue. jump-host never builds a DN by
// interpolation so it didn't have this; it's here for sso + any future caller.
function escapeDN(value) {
	return String(value)
		.replace(/\\/g, '\\\\')
		.replace(/,/g, '\\,')
		.replace(/\+/g, '\\+')
		.replace(/"/g, '\\"')
		.replace(/</g, '\\<')
		.replace(/>/g, '\\>')
		.replace(/;/g, '\\;')
		.replace(/=/g, '\\=')
		.replace(/^\s|\s$/g, (match) => (match === ' ' ? '\\ ' : match));
}

module.exports = { escapeFilter, escapeDN };