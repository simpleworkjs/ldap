'use strict';

const { makeClient: _makeClient, withClient: _withClient } = require('./client');
const { escapeFilter, escapeDN } = require('./escape');

// Normalize the per-app conf.ldap shapes:
//   - proxy calls the user base `searchBase`; sso + jump-host call it `userBase`.
//   - jump-host hardcodes (objectClass=posixAccount); sso sets conf.userFilter;
//     proxy sets conf.userFilter to (objectClass=inetOrgPerson). Default to
//     posixAccount so jump-host's behavior is unchanged when it omits userFilter.
function resolveConf(conf) {
	const c = conf || {};
	return {
		...c,
		userBase: c.userBase || c.searchBase,
		userNameAttribute: c.userNameAttribute || 'uid',
		userFilter: c.userFilter || '(objectClass=posixAccount)',
		groupBase: c.groupBase,
	};
}

// Bind the read queries to a conf.ldap block. Returns the jump-host API shape
// plus escapeDN and the connection helpers:
//   { makeClient, withClient, getUser, getGroups, checkPassword, addSshKey, escapeFilter, escapeDN }
//
// `opts.Client` lets tests inject a fake ldapts Client.
function createLdapClient(conf, opts = {}) {
	const c = resolveConf(conf);
	const Client = opts.Client;

	const makeClient = () => _makeClient(c, { Client });
	const withClient = (fn) => _withClient(c, fn, { Client });

	// getUser(uid) -> { dn, uid, sshPublicKeys: [] } | null
	async function getUser(uid) {
		const attr = c.userNameAttribute;
		return withClient(async (client) => {
			const { searchEntries } = await client.search(c.userBase, {
				scope: 'sub',
				filter: `(&${c.userFilter}(${attr}=${escapeFilter(uid)}))`,
				attributes: ['dn', attr, 'cn', 'sshPublicKey'],
			});
			if (!searchEntries.length) return null;
			const e = searchEntries[0];
			let keys = e.sshPublicKey || [];
			if (!Array.isArray(keys)) keys = [keys];
			return {
				dn: e.dn,
				uid: String(e[attr]),
				sshPublicKeys: keys.map(String),
			};
		});
	}

	// getGroups(dn) -> [cn, ...]  (groupOfNames membership)
	async function getGroups(dn) {
		return withClient(async (client) => {
			const { searchEntries } = await client.search(c.groupBase, {
				scope: 'sub',
				filter: `(&(objectClass=groupOfNames)(member=${escapeFilter(dn)}))`,
				attributes: ['cn'],
			});
			return searchEntries.map((e) => String(e.cn));
		});
	}

	// checkPassword(dn, password) -> bool  (simple bind as the user)
	async function checkPassword(dn, password) {
		if (!password) return false;
		const client = makeClient();
		try {
			await client.bind(dn, password);
			return true;
		} catch (_) {
			return false;
		} finally {
			await client.unbind().catch(() => {});
		}
	}

	// addSshKey(dn, keyLine) -> void  (idempotent multi-value add)
	async function addSshKey(dn, keyLine) {
		// Lazily resolved so callers that only use the read queries never need
		// ldapts installed (and tests can inject fakes).
		const Change = opts.Change || require('ldapts').Change;
		const Attribute = opts.Attribute || require('ldapts').Attribute;
		return withClient(async (client) => {
			// Ensure the auxiliary objectClass that permits sshPublicKey is present
			// before setting the attribute -- accounts created before ldapPublicKey
			// was added to the user objectclass list (e.g. a bootstrap admin) won't
			// have it yet, and setting sshPublicKey without it is an
			// ObjectClassViolationError (0x41).
			try {
				await client.modify(dn, [
					new Change({
						operation: 'add',
						modification: new Attribute({ type: 'objectClass', values: ['ldapPublicKey'] }),
					}),
				]);
			} catch (error) {
				if (error.name !== 'TypeOrValueExistsError') throw error;
			}
			try {
				await client.modify(dn, [
					new Change({
						operation: 'add',
						modification: new Attribute({ type: 'sshPublicKey', values: [keyLine] }),
					}),
				]);
			} catch (error) {
				// Same de-dup semantics as sso's User.addSSHkey.
				if (error.name === 'TypeOrValueExistsError') return;
				throw error;
			}
		});
	}

	return { makeClient, withClient, getUser, getGroups, checkPassword, addSshKey, escapeFilter, escapeDN };
}

module.exports = { createLdapClient, resolveConf };