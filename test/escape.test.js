'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { escapeFilter, escapeDN } = require('..');

test('escapeFilter (RFC 4515) escapes the five special chars', () => {
	assert.equal(escapeFilter('a*b(c)d\\e'), 'a\\2ab\\28c\\29d\\5ce');
	assert.equal(escapeFilter('x\0y'), 'x\\00y');
});

test('escapeFilter leaves ordinary values untouched', () => {
	assert.equal(escapeFilter('alice'), 'alice');
	assert.equal(escapeFilter('uid=alice,ou=people'), 'uid=alice,ou=people');
});

test('escapeFilter coerces non-strings', () => {
	assert.equal(escapeFilter(42), '42');
	assert.equal(escapeFilter(null), 'null');
});

test('escapeFilter neutralizes a wildcard injection attempt', () => {
	// A username of `*` must never become an open `(uid=*)` match.
	assert.equal(escapeFilter('*'), '\\2a');
});

test('escapeDN (RFC 4514) escapes the reserved DN chars', () => {
	assert.equal(escapeDN('a,b+c=d;e<f>g"h\\i'), 'a\\,b\\+c\\=d\\;e\\<f\\>g\\"h\\\\i');
});

test('escapeDN escapes leading/trailing spaces', () => {
	assert.equal(escapeDN(' name '), '\\ name\\ ');
	assert.equal(escapeDN('name'), 'name');
});

test('escapeDN coerces non-strings', () => {
	assert.equal(escapeDN(7), '7');
});