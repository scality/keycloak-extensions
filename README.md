# Scality Keycloak Extensions

## Hostname provider based on the request

We set the default hsotname provider back to the one from Keycloak versions prior to the 20th.
This hostname provider define the hostname based on the incoming authentication request and then enables us to deploy the same keycloak for different network planes.


## Truststore Provider and SPI

We built an extension to keyclaok Admin API that allows keycloak Admins to upload CA certificates to trust.
This enables full API driven integration with external providers (such as LDAP over TLS using STARTTLS, or SMTP using STARTTLS).
It removes the needs of updating the truststore and having to restart keycloak services.


## Brute force protection for LDAP, AD, OIDC and SAML users

Keycloak's brute force protection applies to every user of a realm. This extension replaces it with one that counts wrong passwords only for the users who have a password in Keycloak. The passwords of the other users are checked by their LDAP or AD directory, or by their OIDC or SAML identity provider. Wrong second factors asked by Keycloak (OTP and recovery codes) still count and can lock every user. Local users keep Keycloak's behaviour and the settings of the realm (*Realm settings → Security defenses → Brute force detection*).

- Nothing to configure: Keycloak selects this provider (`scality-brute-force-detector`) over its default one.
- Since Keycloak 26.8, failed logins are stored in the database, so a lock survives a restart, and the `allowConcurrentRequests` option has no effect. It only applies with the deprecated feature `login-failures:v1`, and must then be set on this provider: `spi-brute-force-protector--scality-brute-force-detector--allow-concurrent-requests`.
- Wrong passwords of users without a password in Keycloak are limited only by the lockout policy of their directory or identity provider. If a password was set in Keycloak for such a user (for LDAP and AD, with the edit mode `UNSYNCED`), Keycloak checks it, so it follows the settings of the realm.
- Without this extension, anyone could lock an OIDC or SAML user by typing their username and wrong passwords on Keycloak's login page, and Keycloak would then refuse their login through the identity provider too.
- The failed logins of these users are still recorded in the realm's events, but wrong passwords no longer trigger a lockout event.


## Long-lived tokens

An admin can issue an access token for the service account of a client with a lifespan of up to a year, for tools that cannot renew a token:
`POST /admin/realms/{realm}/long-lived-tokens/clients/{client-uuid}` with `{"lifespan": "30d", "label": "..."}`.
The token is returned once and recorded in the `LONG_LIVED_TOKEN` registry.
A client receives long-lived tokens only once an admin sets its `scality.sa.longLivedTokens` attribute to `true`; otherwise issuing answers 400. Turning it off blocks new tokens only: tokens already issued stay valid until they expire or are revoked. On upgrade, every client that already has a token in the registry gets the attribute, unless it is already set.

Each token is signed with a key pair of its own, whose key id is the token's `jti`. The private key is dropped once the token is signed. The public key is published in the realm JWKS by the `long-lived-tokens` key provider (*Realm settings → Keys*), which Keycloak creates on the first issuance.

- `POST /admin/realms/{realm}/long-lived-tokens/{jti}/revoke` revokes a token: its key leaves the JWKS, so Keycloak refuses it at once. A verifier that cached the JWKS keeps accepting it until it fetches the JWKS again.
- `GET /admin/realms/{realm}/long-lived-tokens/clients/{client-uuid}` lists a client's tokens, never the tokens themselves, and `DELETE /admin/realms/{realm}/long-lived-tokens/{jti}` removes an expired one from the registry.
- A realm holds at most 20 active (neither revoked nor expired) long-lived tokens, since every client of the realm downloads their keys, and a client at most 2, enough to rotate: issue the next token, revoke the old one, then switch the tool to the new one. A verifier that caches the JWKS fetches it again when the new token arrives; revoking first makes it drop the old key at that point. Set `spi-admin-realm-restapi-extension--long-lived-tokens--max-active-tokens` and `spi-admin-realm-restapi-extension--long-lived-tokens--max-active-tokens-per-client` to change them. Issuing beyond a limit answers 409.
- With metrics enabled, `keycloak_long_lived_token_expiry_timestamp_seconds` exposes the expiry (epoch seconds) of each active token, labelled with `realm`, `client_id` and `jti`, never the token or its label. The replica that issues or revokes a token updates it at once; every replica also reloads it from the database every minute, which catches expiries and changes made on other replicas. Set `spi-admin-realm-restapi-extension--long-lived-tokens--metric-refresh-interval` (for example `30s`) to change that interval. Every replica exports the same series, so an alert rule aggregates them, for example with `max by (realm, client_id, jti)`.
- A rotation of the realm keys does not affect long-lived tokens.
- Disabling the `long-lived-tokens` key provider makes every long-lived token of the realm unverifiable until it is enabled again. Use it as an emergency switch only. A deleted provider is created again on the next issuance, and the tokens come back with it.
- The client must sign its access tokens with an asymmetric algorithm (RS, PS or ES). A client set to HS256 cannot get one.
