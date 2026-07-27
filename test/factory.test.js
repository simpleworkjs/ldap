'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createLdapClient } = require('..');

// Fake ldapts Client + Change + Attribute so the read queries are unit-testable
// without a directory (or even the ldapts package installed).
function fakes({ searchEntries = [], modifyOk = true, modifyError = null, modifyImpl = null } = {}) {
	const calls = { search: [], modify: [], bind: [] };
	class FakeClient {
		constructor(opts) { this.opts = opts; }
		async bind(dn, pw) { calls.bind.push([dn, pw]); }
		async search(base, opts) { calls.search.push([base, opts]); return { searchEntries }; }
		async modify(dn, changes) {
			calls.modify.push([dn, changes]);
			if (modifyImpl) return modifyImpl();
			if (!modifyOk) throw modifyError || new Error('modify failed');
		}
		async unbind() {}
	}
	class FakeChange { constructor(o) { this.o = o; } }
	class FakeAttribute { constructor(o) { this.o = o; } }
	return { Client: FakeClient, Change: FakeChange, Attribute: FakeAttribute, calls };
}

const CONF = {
	url: 'ldap://dir', bindDN: 'cn=admin', bindPassword: 'pw',
	userBase: 'ou=people', groupBase: 'ou=groups', userNameAttribute: 'uid',
};

test('getUser returns {dn,uid,sshPublicKeys} and escapes the uid in the filter', async () => {
	const { Client, Change, Attribute, calls } = fakes({
		searchEntries: [{ dn: 'uid=alice,ou=people', uid: 'alice', sshPublicKey: ['ssh-ed25519 AAAA', 'ssh-rsa BBBB'] }],
	});
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	const out = await ldap.getUser('al*ice');
	assert.deepEqual(out, { dn: 'uid=alice,ou=people', uid: 'alice', sshPublicKeys: ['ssh-ed25519 AAAA', 'ssh-rsa BBBB'] });
	// The `*` must be escaped — never an open match.
	assert.match(calls.search[0][1].filter, /uid=al\\2aice/);
	assert.equal(calls.search[0][0], 'ou=people');
});

test('getUser returns null when nothing matches', async () => {
	const { Client, Change, Attribute } = fakes({ searchEntries: [] });
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	assert.equal(await ldap.getUser('nobody'), null);
});

test('getUser coerces a single sshPublicKey (non-array) into a list', async () => {
	const { Client, Change, Attribute } = fakes({
		searchEntries: [{ dn: 'uid=bob,ou=people', uid: 'bob', sshPublicKey: 'ssh-ed25519 AAAA' }],
	});
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	assert.deepEqual((await ldap.getUser('bob')).sshPublicKeys, ['ssh-ed25519 AAAA']);
});

test('getUser uses conf.userFilter (posixAccount default) + searchBase alias', async () => {
	const { Client, Change, Attribute, calls } = fakes({
		searchEntries: [{ dn: 'cn=x', cn: 'x' }],
	});
	// proxy shape: searchBase instead of userBase, inetOrgPerson filter.
	const ldap = createLdapClient(
		{ url: 'ldap://x', bindDN: 'a', bindPassword: 'b', searchBase: 'ou=people', userFilter: '(objectClass=inetOrgPerson)' },
		{ Client, Change, Attribute }
	);
	await ldap.getUser('x');
	assert.equal(calls.search[0][0], 'ou=people', 'searchBase aliases userBase');
	assert.equal(calls.search[0][1].filter, '(&(objectClass=inetOrgPerson)(uid=x))');
});

test('getGroups escapes the member DN and returns cn list', async () => {
	const { Client, Change, Attribute, calls } = fakes({
		searchEntries: [{ cn: 'host_web01_access' }, { cn: 'host_db_access' }],
	});
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	const groups = await ldap.getGroups('uid=alice,ou=people');
	assert.deepEqual(groups, ['host_web01_access', 'host_db_access']);
	assert.equal(calls.search[0][0], 'ou=groups');
	assert.match(calls.search[0][1].filter, /member=uid=alice,ou=people/);
});

test('checkPassword returns true on a successful user bind, false otherwise', async () => {
	function bindClient(allow) {
		class C {
			constructor() {}
			async bind(dn, pw) { if (!allow) throw new Error('auth fail'); }
			async unbind() {}
		}
		return C;
	}
	const ok = createLdapClient(CONF, { Client: bindClient(true) });
	const bad = createLdapClient(CONF, { Client: bindClient(false) });
	assert.equal(await ok.checkPassword('uid=alice,ou=people', 'pw'), true);
	assert.equal(await bad.checkPassword('uid=alice,ou=people', 'pw'), false);
});

test('checkPassword returns false for an empty password without binding', async () => {
	let bound = false;
	class C { async bind() { bound = true; } async unbind() {} }
	const ldap = createLdapClient(CONF, { Client: C });
	assert.equal(await ldap.checkPassword('uid=alice,ou=people', ''), false);
	assert.equal(bound, false, 'must not attempt a bind with an empty password');
});

test('addSshKey ensures the ldapPublicKey objectClass, then issues an add modify, idempotent on TypeOrValueExists', async () => {
	const { Client, Change, Attribute, calls } = fakes();
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	await ldap.addSshKey('uid=alice,ou=people', 'ssh-ed25519 AAAA');
	assert.equal(calls.modify.length, 2);
	assert.equal(calls.modify[0][0], 'uid=alice,ou=people');
	assert.equal(calls.modify[0][1][0].o.operation, 'add');
	assert.equal(calls.modify[0][1][0].o.modification.o.type, 'objectClass');
	assert.deepEqual(calls.modify[0][1][0].o.modification.o.values, ['ldapPublicKey']);
	assert.equal(calls.modify[1][0], 'uid=alice,ou=people');
	assert.equal(calls.modify[1][1][0].o.operation, 'add');
	assert.equal(calls.modify[1][1][0].o.modification.o.type, 'sshPublicKey');
	assert.deepEqual(calls.modify[1][1][0].o.modification.o.values, ['ssh-ed25519 AAAA']);
});

test('addSshKey proceeds to sshPublicKey even if the objectClass already exists', async () => {
	const err = new Error('dup'); err.name = 'TypeOrValueExistsError';
	let call = 0;
	const { Client, Change, Attribute, calls } = fakes({
		modifyImpl: async () => {
			call++;
			if (call === 1) throw err; // objectClass add: already present
		},
	});
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	await ldap.addSshKey('uid=alice,ou=people', 'ssh-ed25519 AAAA');
	assert.equal(calls.modify.length, 2);
	assert.equal(calls.modify[1][1][0].o.modification.o.type, 'sshPublicKey');
});

test('addSshKey swallows TypeOrValueExistsError (key already present)', async () => {
	const err = new Error('dup'); err.name = 'TypeOrValueExistsError';
	const { Client, Change, Attribute } = fakes({ modifyOk: false, modifyError: err });
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	await ldap.addSshKey('uid=alice,ou=people', 'ssh-ed25519 AAAA'); // does not throw
});

test('addSshKey rethrows non-duplicate modify errors', async () => {
	const err = new Error('other'); err.name = 'OtherError';
	const { Client, Change, Attribute } = fakes({ modifyOk: false, modifyError: err });
	const ldap = createLdapClient(CONF, { Client, Change, Attribute });
	await assert.rejects(() => ldap.addSshKey('uid=alice,ou=people', 'k'), /other/);
});

test('factory exposes the pure escape helpers', () => {
	const ldap = createLdapClient(CONF, { Client: class { async unbind(){} }, Change: class{}, Attribute: class{} });
	assert.equal(ldap.escapeFilter('a*b'), 'a\\2ab');
	assert.equal(ldap.escapeDN('a,b'), 'a\\,b');
});