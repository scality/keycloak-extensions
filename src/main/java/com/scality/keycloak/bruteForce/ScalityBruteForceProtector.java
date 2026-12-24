package com.scality.keycloak.bruteForce;

import java.util.Set;

import org.keycloak.common.ClientConnection;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.storage.StorageId;

import jakarta.ws.rs.core.UriInfo;

/**
 * Keycloak's brute force protection, for local users only.
 *
 * Users of an LDAP or AD directory are never locked, whatever they get wrong: password or second factor.
 * Their directory applies its own lockout policy to passwords. Nothing limits wrong second factors for them.
 */
public class ScalityBruteForceProtector implements BruteForceProtector {

    private final BruteForceProtector delegate;

    public ScalityBruteForceProtector(BruteForceProtector delegate) {
        this.delegate = delegate;
    }

    private static boolean isFederated(UserModel user) {
        return user.getFederationLink() != null || !StorageId.isLocalStorage(user.getId());
    }

    @Override
    public void failedLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo,
            Set<String> authenticationCategories) {
        if (isFederated(user)) {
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
        return !isFederated(user) && delegate.isTemporarilyDisabled(session, realm, user);
    }

    @Override
    public boolean isPermanentlyLockedOut(KeycloakSession session, RealmModel realm, UserModel user) {
        return !isFederated(user) && delegate.isPermanentlyLockedOut(session, realm, user);
    }

    @Override
    public void cleanUpPermanentLockout(KeycloakSession session, RealmModel realm, UserModel user) {
        delegate.cleanUpPermanentLockout(session, realm, user);
    }

    @Override
    public void close() {
    }
}
