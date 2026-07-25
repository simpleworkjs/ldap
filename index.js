'use strict';

// Shared LDAP surface for the theta42 apps: connection helpers, RFC 4515/4514
// escaping, and the read queries (getUser / getGroups / checkPassword /
// addSshKey) that jump-host, proxy, and sso-manager-node all need. Write-side
// and posix logic stays app-local (sso owns it).
//
// conf is injected, not read from @simpleworkjs/conf here, so the package is
// unit-testable with a plain object + a fake Client. Apps pass their
// conf.ldap block: createLdapClient(require('@simpleworkjs/conf').ldap).

const { escapeFilter, escapeDN } = require('./lib/escape');
const { makeClient, withClient } = require('./lib/client');
const { createLdapClient } = require('./lib/factory');

module.exports = {
	escapeFilter,
	escapeDN,
	makeClient,
	withClient,
	createLdapClient,
};