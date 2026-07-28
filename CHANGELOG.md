# Changelog

Follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] — 2026-07-27

### Fixed
- **`makeClient` now rejects `tlsOptions` paired with a plain `ldap://` URL** instead of silently constructing a client that will fail every operation. `ldapts` treats a non-empty `tlsOptions` as "use implicit TLS" regardless of URL scheme, and this client never calls the separate `.startTLS()` upgrade method — so `ldap://host:389` + `tlsOptions` opened a raw TLS handshake against a plaintext-LDAP port, which the server silently drops before any LDAP message parses. Every operation (`getUser`, `checkPassword`, ...) then failed identically, indistinguishable from a wrong password. Found via jump-host, where it broke every SSH password login. Use `ldaps://` (typically `:636`) when `tlsOptions` is set.

## [1.0.1] — 2026-07-27

### Fixed
- **`addSshKey` threw `ObjectClassViolationError` (LDAP code `0x41`) on accounts predating the `ldapPublicKey` auxiliary objectClass** — e.g. a bootstrap admin created before a consuming app added that objectClass to its user-creation entry. `addSshKey` now adds `ldapPublicKey` to the entry's `objectClass` first (ignoring `TypeOrValueExistsError` if it's already present) before writing `sshPublicKey`, the same pattern sso-manager-node's own `dateOfBirth`/`theta42Person` handling already used.

## [1.0.0] — 2026-07-25

Initial release. The shared ldapts connection + read-query + escaping surface for the theta42 apps, extracted from sso-manager-node and jump-host (and adopted by proxy to close a filter-injection gap).

### Added
- `escapeFilter(value)` — RFC 4515 filter-value escaping (`* \ ( ) NUL` → `\2a \5c \28 \29 \00`).
- `escapeDN(value)` — RFC 4514 DN-value escaping (byte-identical to sso's `escapeLDAPDNValue`).
- `makeClient(conf, {Client?})` / `withClient(conf, fn, {Client?})` — connection helpers. `makeClient` forwards `tlsOptions` as-is (no default, so sso's cert validation is preserved); `withClient` guarantees `unbind()` in finally.
- `createLdapClient(conf, {Client?, Change?, Attribute?})` — factory binding `getUser` / `getGroups` / `checkPassword` / `addSshKey` to a `conf.ldap` block. Normalizes the per-app conf-shape divergence (`searchBase` aliases `userBase`; `userFilter` defaults to `(objectClass=posixAccount)`).
- `node --test` suite: pure escape tests + a fake-Client harness covering `getUser` (incl. wildcard-escape + `searchBase` alias + `inetOrgPerson` filter), `getGroups`, `checkPassword` (success/failure/empty-password), `addSshKey` (add + idempotent `TypeOrValueExistsError` + rethrow), and the connection helpers (bind/unbind/finally-on-throw).

### Security
- Closes the proxy's latent LDAP filter injection (`User.get` interpolated `data.username` raw) by routing through `escapeFilter`.