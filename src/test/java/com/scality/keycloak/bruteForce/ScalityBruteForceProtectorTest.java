package com.scality.keycloak.bruteForce;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Set;

import org.junit.jupiter.api.Test;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.managers.BruteForceProtector;

public class ScalityBruteForceProtectorTest {

    private final BruteForceProtector delegate = mock(BruteForceProtector.class);
    private final ScalityBruteForceProtector protector = new ScalityBruteForceProtector(delegate);

    @Test
    void a_wrong_password_of_a_user_without_password_in_keycloak_is_not_counted() {
        protector.failedLogin(null, userWithoutPassword(), null, null, Set.of(PasswordCredentialModel.TYPE));

        verify(delegate, never()).failedLogin(any(), any(), any(), any(), any());
    }

    /** Keycloak gives no category when the authenticator that failed does not declare one. */
    @Test
    void a_failure_without_category_of_a_user_without_password_in_keycloak_is_counted() {
        UserModel user = userWithoutPassword();

        protector.failedLogin(null, user, null, null, null);

        verify(delegate).failedLogin(null, user, null, null, null);
    }

    private static UserModel userWithoutPassword() {
        UserModel user = mock(UserModel.class);
        SubjectCredentialManager credentials = mock(SubjectCredentialManager.class);
        when(user.credentialManager()).thenReturn(credentials);
        return user;
    }
}
