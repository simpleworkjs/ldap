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
	const client = makeClient({ url: 'ldap://x', tlsOptions: tls }, { Client: Fakeclient });
	assert.equal(client.opts.tlsOptions, tls);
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