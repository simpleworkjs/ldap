'use strict';

// Connection helpers. Both take the conf.ldap block (and an injectable
// ldapts Client class for testing). makeClient passes tlsOptions through as-is:
// it does NOT default to { rejectUnauthorized: false }, because sso's client
// omits tlsOptions and relies on ldapts' default (cert validation enforced).
// Jump-host preserves its own looser default in its app-local wrapper.

// ldapts treats a non-empty `tlsOptions` as "use implicit TLS", regardless of
// the URL scheme (it does `secure = isSecureProtocol || hasTlsOptions`) — so
// `ldap://host:389` + tlsOptions opens a raw TLS handshake against a server
// that's listening for plaintext LDAP on that port. The server just drops the
// connection (no LDAP message ever parses), which surfaces as "Client network
// socket disconnected before secure TLS connection was established" and,
// upstream of that, as every single LDAP-backed operation failing identically
// — indistinguishable from a wrong password if the caller only checks a
// boolean result. This client never calls the separate `.startTLS()` upgrade
// method, so a plain `ldap://` URL is never actually a valid way to get TLS
// here: any caller wanting TLS must use `ldaps://` (usually :636).
function makeClient(conf, { Client } = {}) {
	const LdapClient = Client || require('ldapts').Client;
	const c = conf || {};
	const hasTlsOptions = !!c.tlsOptions && Object.values(c.tlsOptions).some((v) => v !== undefined);
	if (hasTlsOptions && /^ldap:\/\//i.test(String(c.url || ''))) {
		throw new Error(
			`@simpleworkjs/ldap: conf.ldap.url is "${c.url}" (plain ldap://) but tlsOptions is set — ` +
			`ldapts will attempt implicit TLS on that port and the server will silently drop every ` +
			`connection. Use an ldaps:// URL (typically :636) instead, or omit tlsOptions.`
		);
	}
	return new LdapClient({
		url: c.url,
		tlsOptions: c.tlsOptions,
	});
}

// Admin-bind, run fn(client), always unbind. fn receives a bound client.
async function withClient(conf, fn, { Client } = {}) {
	const client = makeClient(conf, { Client });
	try {
		await client.bind(conf.bindDN, conf.bindPassword);
		return await fn(client);
	} finally {
		await client.unbind().catch(() => {});
	}
}

module.exports = { makeClient, withClient };