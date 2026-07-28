'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { makeClient, withClient } = require('..');

// A fake ldapts Client that records what was called.
function fakeClient({ bindOk = true, searchEntries = [] } = {}) {
	const calls = { bindArgs: null, unbound: 0, searchArgs: null };
	class FakeClient {
		constructor(opts) { this.opts = opts; }
		async bind(dn, pw) { calls.bindArgs = [dn, pw]; if (!bindOk) throw new Error('bind failed'); }
		async search(base, opts) { calls.searchArgs = [base, opts]; return { searchEntries }; }
		async modify() {}
		async unbind() { calls.unbound++; }
	}
	return { Fakeclient: FakeClient, calls };
}

test('makeClient passes url and forwards tlsOptions as-is (no weakening default)', () => {
	const { Fakeclient } = fakeClient();
	const client = makeClient({ url: 'ldap://x' }, { Client: Fakeclient });
	assert.equal(client.opts.url, 'ldap://x');
	assert.equal(client.opts.tlsOptions, undefined, 'must not default to rejectUnauthorized:false — sso relies on ldapts default');
});

test('makeClient preserves an explicit tlsOptions', () => {
	const { Fakeclient } = fakeClient();
	const tls = { rejectUnauthorized: true, ca: '...' };
	// ldaps://, not ldap:// — see the guard test below for why pairing
	// tlsOptions with a plain ldap:// URL is rejected instead of silently
	// producing a connection ldapts will drop.
	const client = makeClient({ url: 'ldaps://x', tlsOptions: tls }, { Client: Fakeclient });
	assert.equal(client.opts.tlsOptions, tls);
});

test('makeClient rejects tlsOptions paired with a plain ldap:// URL', () => {
	const { Fakeclient } = fakeClient();
	assert.throws(
		() => makeClient({ url: 'ldap://x:389', tlsOptions: { rejectUnauthorized: false } }, { Client: Fakeclient }),
		/implicit TLS/
	);
});

test('makeClient allows tlsOptions with every key undefined against a plain ldap:// URL', () => {
	// { rejectUnauthorized: ldapConf.tlsOptions || {...} } style defaults can
	// end up passing an object that's present but empty/all-undefined —
	// that's not a real TLS request, so it must not trip the guard.
	const { Fakeclient } = fakeClient();
	const client = makeClient({ url: 'ldap://x:389', tlsOptions: { rejectUnauthorized: undefined } }, { Client: Fakeclient });
	assert.equal(client.opts.url, 'ldap://x:389');
});

test('withClient admin-binds, runs fn, and always unbinds', async () => {
	const { Fakeclient, calls } = fakeClient();
	const result = await withClient(
		{ url: 'ldap://x', bindDN: 'cn=admin', bindPassword: 'secret' },
		async (client) => 'ran',
		{ Client: Fakeclient }
	);
	assert.equal(result, 'ran');
	assert.deepEqual(calls.bindArgs, ['cn=admin', 'secret']);
	assert.equal(calls.unbound, 1);
});

test('withClient unbinds even if fn throws', async () => {
	const { Fakeclient, calls } = fakeClient();
	await assert.rejects(() =>
		withClient({ url: 'ldap://x', bindDN: 'a', bindPassword: 'b' }, async () => { throw new Error('boom'); }, { Client: Fakeclient }),
		/boom/
	);
	assert.equal(calls.unbound, 1, 'unbind must run in finally');
});

test('withClient propagates a bind failure (and still unbinds)', async () => {
	const { Fakeclient, calls } = fakeClient({ bindOk: false });
	await assert.rejects(() =>
		withClient({ url: 'ldap://x', bindDN: 'a', bindPassword: 'b' }, async () => 'x', { Client: Fakeclient }),
		/bind failed/
	);
	assert.equal(calls.unbound, 1);
});