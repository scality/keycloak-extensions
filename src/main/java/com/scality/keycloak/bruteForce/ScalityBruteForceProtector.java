package com.scality.keycloak.bruteForce;

import java.util.Set;

import org.keycloak.common.ClientConnection;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.managers.BruteForceProtector;

import jakarta.ws.rs.core.UriInfo;

/**
 * Keycloak's brute force protection, except for the wrong passwords of users who have no password in Keycloak.
 *
 * The password of these users is checked by their directory (LDAP, AD) or identity provider (OIDC, SAML), which limits
 * the wrong attempts. Keycloak checks the second factors it asks for, so these lock every user.
 */
public class ScalityBruteForceProtector implements BruteForceProtector {

    private static final Set<String> PASSWORD_ONLY = Set.of(PasswordCredentialModel.TYPE);

    private final BruteForceProtector delegate;

    public ScalityBruteForceProtector(BruteForceProtector delegate) {
        this.delegate = delegate;
    }

    private static boolean hasPasswordInKeycloak(UserModel user) {
        return user.credentialManager().isConfiguredLocally(PasswordCredentialModel.TYPE);
    }

    @Override
    public void failedLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo,
            Set<String> authenticationCategories) {
        if (PASSWORD_ONLY.equals(authenticationCategories) && !hasPasswordInKeycloak(user)) {
            return;
        }
        delegate.failedLogin(realm, user, clientConnection, uriInfo, authenticationCategories);
    }

    @Override
    public void successfulLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo,
            Set<String> authenticationCategories) {
        delegate.successfulLogin(realm, user, clientConnection, uriInfo, authenticationCategories);
    }

    @Override
    public boolean isTemporarilyDisabled(KeycloakSession session, RealmModel realm, UserModel user) {
        return delegate.isTemporarilyDisabled(session, realm, user);
    }

    @Override
    public boolean isPermanentlyLockedOut(KeycloakSession session, RealmModel realm, UserModel user) {
        return delegate.isPermanentlyLockedOut(session, realm, user);
    }

    @Override
    public void cleanUpPermanentLockout(KeycloakSession session, RealmModel realm, UserModel user) {
        delegate.cleanUpPermanentLockout(session, realm, user);
    }

    @Override
    public void close() {
    }
}
