'use strict';

// Connection helpers. Both take the conf.ldap block (and an injectable
// ldapts Client class for testing). makeClient passes tlsOptions through as-is:
// it does NOT default to { rejectUnauthorized: false }, because sso's client
// omits tlsOptions and relies on ldapts' default (cert validation enforced).
// Jump-host preserves its own looser default in its app-local wrapper.

function makeClient(conf, { Client } = {}) {
	const LdapClient = Client || require('ldapts').Client;
	const c = conf || {};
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