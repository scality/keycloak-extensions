package com.scality.keycloak;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.images.builder.Transferable;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import jakarta.ws.rs.core.Response;

/** Brute force protection locks local users, and never the users of an LDAP or AD directory. */
public class BruteForceFederatedUserTest {
    private static final String CLIENT = "login-test";
    private static final String LDAP_USER = "ldap-user";
    private static final String LOCAL_USER = "local-user";
    private static final String PASSWORD = "Correct-Passw0rd";
    private static final String OTP_SECRET = "otp-secret-of-the-test";
    private static final int FAILURE_FACTOR = 10;

    private static final String LDIF = """
            dn: ou=people,dc=ldap,dc=local
            changetype: add
            objectClass: organizationalUnit
            ou: people

            dn: uid=%1$s,ou=people,dc=ldap,dc=local
            changetype: add
            objectClass: inetOrgPerson
            uid: %1$s
            cn: %1$s
            givenName: Ldap
            sn: User
            mail: ldap-user@example.com
            userPassword: %2$s
            """.formatted(LDAP_USER, PASSWORD);

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static Network network;
    private static GenericContainer<?> openldap;
    private static KeycloakContainer keycloak;

    @BeforeAll
    static void start() throws Exception {
        network = Network.newNetwork();
        openldap = new GenericContainer<>("osixia/openldap:1.5.0")
                .withCreateContainerCmdModifier(it -> it.withHostName("ldap.local"))
                .withNetwork(network)
                .withNetworkAliases("ldap.local")
                .withEnv("LDAP_DOMAIN", "ldap.local")
                .withEnv("LDAP_ADMIN_PASSWORD", "password")
                .withCopyToContainer(Transferable.of(LDIF), "/users.ldif")
                .withExposedPorts(389, 636);
        openldap.start();
        ExecResult result = openldap.execInContainer("ldapmodify", "-x", "-D", "cn=admin,dc=ldap,dc=local",
                "-w", "password", "-H", "ldap://ldap.local", "-f", "/users.ldif");
        assertEquals(0, result.getExitCode(), result.getStderr());

        keycloak = FullImageName.createContainer()
                .withNetwork(network)
                .withStartupTimeout(Duration.ofMinutes(5))
                .withProviderClassesFrom("target/classes");
        keycloak.start();
        allowHttp();
    }

    /** Docker Desktop hides the caller behind an address that Keycloak treats as external, and refuses over HTTP. */
    private static void allowHttp() throws Exception {
        ExecResult result = keycloak.execInContainer("/bin/sh", "-c",
                "cd /opt/keycloak/bin && ./kcadm.sh config credentials --config /tmp/kcadm --server http://localhost:8080"
                        + " --realm master --user \"$0\" --password \"$1\""
                        + " && ./kcadm.sh update realms/master --config /tmp/kcadm -s sslRequired=NONE",
                keycloak.getAdminUsername(), keycloak.getAdminPassword());
        assertEquals(0, result.getExitCode(), result.getStderr());
    }

    @AfterAll
    static void stop() {
        if (keycloak != null) {
            keycloak.stop();
        }
        if (openldap != null) {
            openldap.stop();
        }
        if (network != null) {
            network.close();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "other", "ad" })
    void wrong_passwords_do_not_lock_a_directory_user(String vendor) throws Exception {
        RealmResource realm = createRealm(vendor, FAILURE_FACTOR, 0);
        assertNotNull(user(realm, LDAP_USER).getFederationLink());
        assertTrue(login(realm, LDAP_USER, PASSWORD, null));

        for (int i = 0; i < FAILURE_FACTOR + 2; i++) {
            assertFalse(login(realm, LDAP_USER, "wrong", null));
        }
        letFailuresBeProcessed();

        assertTrue(login(realm, LDAP_USER, PASSWORD, null));
        assertEquals(false, bruteForceStatus(realm, LDAP_USER).get("disabled"));
    }

    @Test
    void quick_wrong_passwords_do_not_lock_a_directory_user() throws Exception {
        RealmResource realm = createRealm("other", 1000, 30_000);

        assertFalse(login(realm, LDAP_USER, "wrong", null));
        letFailuresBeProcessed();
        assertFalse(login(realm, LDAP_USER, "wrong", null));
        letFailuresBeProcessed();

        assertTrue(login(realm, LDAP_USER, PASSWORD, null));
    }

    @Test
    void wrong_otp_codes_do_not_lock_a_directory_user() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addOtp(realm, LDAP_USER);
        assertFalse(login(realm, LDAP_USER, PASSWORD, null), "the code must be required");
        assertTrue(login(realm, LDAP_USER, PASSWORD, validOtp()));

        for (int i = 0; i < FAILURE_FACTOR + 2; i++) {
            assertFalse(login(realm, LDAP_USER, PASSWORD, "wrong"));
        }
        letFailuresBeProcessed();

        assertTrue(login(realm, LDAP_USER, PASSWORD, validOtp()));
        assertEquals(false, bruteForceStatus(realm, LDAP_USER).get("disabled"));
    }

    @Test
    void permanent_lockout_does_not_lock_a_directory_user() throws Exception {
        RealmResource realm = createRealm("other", 3, 0);
        RealmRepresentation settings = realm.toRepresentation();
        settings.setPermanentLockout(true);
        realm.update(settings);

        for (int i = 0; i < 5; i++) {
            assertFalse(login(realm, LDAP_USER, "wrong", null));
        }
        letFailuresBeProcessed();

        assertTrue(login(realm, LDAP_USER, PASSWORD, null));
        assertTrue(user(realm, LDAP_USER).isEnabled());
    }

    @Test
    void wrong_passwords_lock_a_local_user() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        assertNull(user(realm, LOCAL_USER).getFederationLink());

        failUntil(realm, LOCAL_USER, FAILURE_FACTOR - 1, "wrong", null);
        assertEquals(false, bruteForceStatus(realm, LOCAL_USER).get("disabled"));
        failUntil(realm, LOCAL_USER, FAILURE_FACTOR, "wrong", null);

        assertEquals(true, bruteForceStatus(realm, LOCAL_USER).get("disabled"));
        assertFalse(login(realm, LOCAL_USER, PASSWORD, null));
    }

    @Test
    void quick_wrong_passwords_lock_a_local_user() throws Exception {
        RealmResource realm = createRealm("other", 1000, 30_000);

        failUntil(realm, LOCAL_USER, 2, "wrong", null);

        assertFalse(login(realm, LOCAL_USER, PASSWORD, null));
    }

    @Test
    void wrong_otp_codes_lock_a_local_user() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addOtp(realm, LOCAL_USER);
        assertTrue(login(realm, LOCAL_USER, PASSWORD, validOtp()));

        failUntil(realm, LOCAL_USER, FAILURE_FACTOR, PASSWORD, "wrong");

        assertEquals(true, bruteForceStatus(realm, LOCAL_USER).get("disabled"));
        assertFalse(login(realm, LOCAL_USER, PASSWORD, validOtp()));
    }

    private static RealmResource createRealm(String vendor, int failureFactor, long quickLoginCheckMilliSeconds) {
        String name = "test-" + UUID.randomUUID();
        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(name);
        rep.setEnabled(true);
        rep.setSslRequired("none");
        rep.setBruteForceProtected(true);
        rep.setPermanentLockout(false);
        rep.setMaxTemporaryLockouts(0);
        rep.setBruteForceStrategy(RealmRepresentation.BruteForceStrategy.MULTIPLE);
        rep.setFailureFactor(failureFactor);
        rep.setWaitIncrementSeconds(600);
        rep.setMaxFailureWaitSeconds(900);
        rep.setMaxDeltaTimeSeconds(43200);
        rep.setQuickLoginCheckMilliSeconds(quickLoginCheckMilliSeconds);
        rep.setMinimumQuickLoginWaitSeconds(600);

        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(CLIENT);
        client.setPublicClient(true);
        client.setDirectAccessGrantsEnabled(true);
        rep.setClients(List.of(client));

        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue(PASSWORD);
        password.setTemporary(false);
        UserRepresentation local = new UserRepresentation();
        local.setUsername(LOCAL_USER);
        local.setEnabled(true);
        local.setEmail("local-user@example.com");
        local.setFirstName("Local");
        local.setLastName("User");
        local.setCredentials(List.of(password));
        rep.setUsers(List.of(local));

        keycloak.getKeycloakAdminClient().realms().create(rep);
        RealmResource realm = keycloak.getKeycloakAdminClient().realm(name);

        String ldapId = createComponent(realm, "ldap", realm.toRepresentation().getId(), "ldap-without-mappers",
                "org.keycloak.storage.UserStorageProvider",
                Map.ofEntries(Map.entry("enabled", "true"), Map.entry("vendor", vendor),
                        Map.entry("connectionUrl", "ldap://ldap.local"),
                        Map.entry("bindDn", "cn=admin,dc=ldap,dc=local"), Map.entry("bindCredential", "password"),
                        Map.entry("authType", "simple"), Map.entry("startTls", "false"),
                        Map.entry("usersDn", "ou=people,dc=ldap,dc=local"),
                        Map.entry("usernameLDAPAttribute", "uid"), Map.entry("rdnLDAPAttribute", "uid"),
                        Map.entry("uuidLDAPAttribute", "entryUUID"),
                        Map.entry("userObjectClasses", "inetOrgPerson"), Map.entry("editMode", "UNSYNCED"),
                        Map.entry("importEnabled", "true"), Map.entry("pagination", "false")));
        Map.of("username", "uid", "firstName", "givenName", "lastName", "sn", "email", "mail")
                .forEach((attribute, ldapAttribute) -> createComponent(realm, attribute, ldapId,
                        "user-attribute-ldap-mapper", "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
                        Map.of("ldap.attribute", ldapAttribute, "user.model.attribute", attribute,
                                "read.only", "true", "always.read.value.from.ldap", "false",
                                "is.mandatory.in.ldap", "false")));
        return realm;
    }

    private static String createComponent(RealmResource realm, String name, String parentId, String providerId,
            String providerType, Map<String, String> config) {
        ComponentRepresentation component = new ComponentRepresentation();
        component.setName(name);
        component.setParentId(parentId);
        component.setProviderId(providerId);
        component.setProviderType(providerType);
        component.setConfig(new MultivaluedHashMap<>());
        config.forEach(component.getConfig()::putSingle);
        try (Response response = realm.components().add(component)) {
            assertEquals(201, response.getStatus());
            String location = response.getLocation().getPath();
            return location.substring(location.lastIndexOf('/') + 1);
        }
    }

    private static UserRepresentation user(RealmResource realm, String username) {
        List<UserRepresentation> users = realm.users().searchByUsername(username, true);
        assertEquals(1, users.size());
        return users.get(0);
    }

    private static void addOtp(RealmResource realm, String username) {
        // Several logins of a test use the same code. Keycloak ignores this setting when it creates a realm.
        RealmRepresentation settings = realm.toRepresentation();
        settings.setOtpPolicyCodeReusable(true);
        realm.update(settings);
        assertTrue(realm.toRepresentation().isOtpPolicyCodeReusable());

        CredentialRepresentation otp = new CredentialRepresentation();
        otp.setType("otp");
        otp.setSecretData("{\"value\":\"" + OTP_SECRET + "\"}");
        otp.setCredentialData("{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}");
        UserRepresentation user = user(realm, username);
        user.setCredentials(List.of(otp));
        realm.users().get(user.getId()).update(user);
    }

    private static String validOtp() {
        return new TimeBasedOTP().generateTOTP(OTP_SECRET);
    }

    private static boolean login(RealmResource realm, String username, String password, String otp)
            throws IOException, InterruptedException {
        String form = "grant_type=password&client_id=" + CLIENT + "&username=" + username + "&password="
                + URLEncoder.encode(password, StandardCharsets.UTF_8) + (otp == null ? "" : "&otp=" + otp + "&totp=" + otp);
        HttpRequest request = HttpRequest
                .newBuilder(URI.create(keycloak.getAuthServerUrl() + "/realms/" + realm.toRepresentation().getRealm()
                        + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertTrue(response.statusCode() < 500, response.body());
        return response.statusCode() == 200;
    }

    private static Map<String, Object> bruteForceStatus(RealmResource realm, String username) {
        return realm.attackDetection().bruteForceUserStatus(user(realm, username).getId());
    }

    /** Keycloak counts failures in the background, so wait for each one before the next attempt. */
    private static void failUntil(RealmResource realm, String username, int failures, String password, String otp)
            throws Exception {
        int counted = ((Number) bruteForceStatus(realm, username).get("numFailures")).intValue();
        while (counted < failures) {
            assertFalse(login(realm, username, password, otp));
            counted++;
            long deadline = System.currentTimeMillis() + 10_000;
            while (((Number) bruteForceStatus(realm, username).get("numFailures")).intValue() < counted) {
                assertTrue(System.currentTimeMillis() < deadline, "failure " + counted + " was not counted");
                Thread.sleep(50);
            }
        }
    }

    /** Leaves time for a failure that should not be counted to show up if it is. */
    private static void letFailuresBeProcessed() throws InterruptedException {
        Thread.sleep(1000);
    }
}
