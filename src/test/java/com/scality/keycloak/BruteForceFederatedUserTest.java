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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.images.builder.Transferable;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import jakarta.ws.rs.core.Response;

/** Wrong passwords lock only the users who have a password in Keycloak. Wrong second factors lock every user. */
public class BruteForceFederatedUserTest {
    private static final String CLIENT = "login-test";
    private static final String LDAP_USER = "ldap-user";
    private static final String LOCAL_USER = "local-user";
    private static final String SSO_USER = "sso-user";
    private static final String CALLBACK = "http://localhost/callback";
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

    /** With the edit mode UNSYNCED, such a password is checked by Keycloak and never by the directory. */
    @Test
    void wrong_passwords_lock_a_directory_user_whose_password_was_set_in_keycloak() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        realm.users().get(user(realm, LDAP_USER).getId()).resetPassword(password("Set-In-Keycloak-1"));
        assertTrue(login(realm, LDAP_USER, "Set-In-Keycloak-1", null));
        assertFalse(login(realm, LDAP_USER, PASSWORD, null), "the directory must not check the password anymore");

        failUntil(realm, LDAP_USER, FAILURE_FACTOR, "wrong", null);

        assertEquals(true, bruteForceStatus(realm, LDAP_USER).get("disabled"));
        assertFalse(login(realm, LDAP_USER, "Set-In-Keycloak-1", null));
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

    @ParameterizedTest
    @ValueSource(strings = { "other", "ad" })
    void wrong_otp_codes_lock_a_directory_user(String vendor) throws Exception {
        RealmResource realm = createRealm(vendor, FAILURE_FACTOR, 0);
        addOtp(realm, LDAP_USER);
        assertFalse(login(realm, LDAP_USER, PASSWORD, null), "the code must be required");
        assertTrue(login(realm, LDAP_USER, PASSWORD, validOtp()));

        failUntil(realm, LDAP_USER, FAILURE_FACTOR - 1, PASSWORD, "wrong");
        assertEquals(false, bruteForceStatus(realm, LDAP_USER).get("disabled"));
        failUntil(realm, LDAP_USER, FAILURE_FACTOR, PASSWORD, "wrong");

        assertEquals(true, bruteForceStatus(realm, LDAP_USER).get("disabled"));
        assertFalse(login(realm, LDAP_USER, PASSWORD, validOtp()));
    }

    @Test
    void wrong_passwords_do_not_count_with_the_wrong_otp_codes_of_a_directory_user() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addOtp(realm, LDAP_USER);

        for (int i = 0; i < FAILURE_FACTOR; i++) {
            assertFalse(login(realm, LDAP_USER, "wrong", null));
        }
        letFailuresBeProcessed();
        assertEquals(0, bruteForceStatus(realm, LDAP_USER).get("numFailures"));
        failUntil(realm, LDAP_USER, FAILURE_FACTOR - 1, PASSWORD, "wrong");

        assertTrue(login(realm, LDAP_USER, PASSWORD, validOtp()));
    }

    @Test
    void wrong_passwords_do_not_permanently_lock_a_directory_user() throws Exception {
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

    @ParameterizedTest
    @ValueSource(strings = { "oidc", "saml" })
    void wrong_passwords_do_not_lock_an_identity_provider_user(String protocol) throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addIdentityProvider(realm, protocol);
        assertTrue(new Browser(realm).loginWithIdentityProvider());
        assertNull(user(realm, SSO_USER).getFederationLink());

        for (int i = 0; i < FAILURE_FACTOR + 2; i++) {
            assertFalse(new Browser(realm).loginWithPassword(SSO_USER, "wrong"));
        }
        letFailuresBeProcessed();

        assertEquals(0, bruteForceStatus(realm, SSO_USER).get("numFailures"));
        assertTrue(new Browser(realm).loginWithIdentityProvider());
    }

    @Test
    void wrong_passwords_lock_an_identity_provider_user_who_has_a_password_in_keycloak() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addIdentityProvider(realm, "oidc");
        assertTrue(new Browser(realm).loginWithIdentityProvider());
        realm.users().get(user(realm, SSO_USER).getId()).resetPassword(password("Set-In-Keycloak-1"));
        assertTrue(new Browser(realm).loginWithPassword(SSO_USER, "Set-In-Keycloak-1"));

        failUntil(realm, SSO_USER, FAILURE_FACTOR, "wrong", null);

        assertEquals(true, bruteForceStatus(realm, SSO_USER).get("disabled"));
        assertFalse(new Browser(realm).loginWithIdentityProvider());
    }

    @Test
    void wrong_otp_codes_lock_an_identity_provider_user() throws Exception {
        RealmResource realm = createRealm("other", FAILURE_FACTOR, 0);
        addIdentityProvider(realm, "oidc");
        assertTrue(new Browser(realm).loginWithIdentityProvider());
        askOtpAfterIdentityProvider(realm);
        addOtp(realm, SSO_USER);
        Browser valid = new Browser(realm);
        assertFalse(valid.loginWithIdentityProvider(), "the code must be required");
        assertTrue(valid.submit(Map.of("otp", validOtp())));

        Browser wrong = new Browser(realm);
        assertFalse(wrong.loginWithIdentityProvider());
        for (int i = 1; i <= FAILURE_FACTOR; i++) {
            assertFalse(wrong.submit(Map.of("otp", "000000".equals(validOtp()) ? "111111" : "000000")));
            waitForFailures(realm, SSO_USER, i);
        }

        assertEquals(true, bruteForceStatus(realm, SSO_USER).get("disabled"));
        assertFalse(new Browser(realm).loginWithIdentityProvider());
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
        client.setRedirectUris(List.of(CALLBACK));
        rep.setClients(List.of(client));

        rep.setUsers(List.of(userWithPassword(LOCAL_USER)));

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

    private static UserRepresentation userWithPassword(String username) {
        UserRepresentation user = new UserRepresentation();
        user.setUsername(username);
        user.setEnabled(true);
        user.setEmail(username + "@example.com");
        user.setFirstName("Test");
        user.setLastName("User");
        user.setCredentials(List.of(password(PASSWORD)));
        return user;
    }

    private static CredentialRepresentation password(String value) {
        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue(value);
        password.setTemporary(false);
        return password;
    }

    /** Another realm of the same Keycloak plays the identity provider. */
    private static void addIdentityProvider(RealmResource realm, String protocol) {
        String name = realm.toRepresentation().getRealm();
        String realmUrl = keycloak.getAuthServerUrl() + "/realms/" + name;
        String providerRealm = name + "-idp";
        String providerUrl = keycloak.getAuthServerUrl() + "/realms/" + providerRealm + "/protocol/";

        ClientRepresentation client = new ClientRepresentation();
        client.setProtocol(protocol.equals("oidc") ? "openid-connect" : "saml");
        client.setRedirectUris(List.of(realmUrl + "/broker/idp/endpoint"));
        IdentityProviderRepresentation provider = new IdentityProviderRepresentation();
        provider.setAlias("idp");
        provider.setProviderId(protocol);
        provider.setEnabled(true);
        if (protocol.equals("oidc")) {
            client.setClientId("broker");
            client.setSecret("secret");
            provider.setConfig(Map.of("clientId", "broker", "clientSecret", "secret",
                    "clientAuthMethod", "client_secret_post", "defaultScope", "openid profile email",
                    "authorizationUrl", providerUrl + "openid-connect/auth",
                    // Keycloak calls this one itself, from inside its container.
                    "tokenUrl", "http://localhost:8080/realms/" + providerRealm + "/protocol/openid-connect/token"));
        } else {
            client.setClientId(realmUrl);
            client.setAttributes(Map.of("saml.client.signature", "false", "saml_name_id_format", "username",
                    "saml_force_name_id_format", "true", "saml.force.post.binding", "true"));
            provider.setConfig(Map.of("singleSignOnServiceUrl", providerUrl + "saml", "postBindingAuthnRequest", "true",
                    "postBindingResponse", "true", "validateSignature", "false", "principalType", "SUBJECT",
                    "nameIDPolicyFormat", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"));
        }

        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(providerRealm);
        rep.setEnabled(true);
        rep.setSslRequired("none");
        rep.setClients(List.of(client));
        rep.setUsers(List.of(userWithPassword(SSO_USER)));
        keycloak.getKeycloakAdminClient().realms().create(rep);
        try (Response response = realm.identityProviders().create(provider)) {
            assertEquals(201, response.getStatus());
        }
    }

    private static void askOtpAfterIdentityProvider(RealmResource realm) {
        AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
        flow.setAlias("otp-after-idp");
        flow.setProviderId("basic-flow");
        flow.setTopLevel(true);
        flow.setBuiltIn(false);
        try (Response response = realm.flows().createFlow(flow)) {
            assertEquals(201, response.getStatus());
        }
        realm.flows().addExecution(flow.getAlias(), Map.of("provider", "auth-otp-form"));
        AuthenticationExecutionInfoRepresentation otp = realm.flows().getExecutions(flow.getAlias()).get(0);
        otp.setRequirement("REQUIRED");
        realm.flows().updateExecutions(flow.getAlias(), otp);
        IdentityProviderRepresentation provider = realm.identityProviders().get("idp").toRepresentation();
        provider.setPostBrokerLoginFlowAlias(flow.getAlias());
        realm.identityProviders().get("idp").update(provider);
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
            waitForFailures(realm, username, ++counted);
        }
    }

    private static void waitForFailures(RealmResource realm, String username, int failures) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (((Number) bruteForceStatus(realm, username).get("numFailures")).intValue() < failures) {
            assertTrue(System.currentTimeMillis() < deadline, "failure " + failures + " was not counted");
            Thread.sleep(50);
        }
    }

    /** Leaves time for a failure that should not be counted to show up if it is. */
    private static void letFailuresBeProcessed() throws InterruptedException {
        Thread.sleep(1000);
    }

    /** Goes through the login pages. Each login method returns whether the user ends up logged in to the client. */
    private static class Browser {
        private static final Pattern FORM = Pattern.compile("<form[^>]*?action=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
        private static final Pattern INPUT = Pattern.compile("<input[^>]*>", Pattern.CASE_INSENSITIVE);
        private static final Pattern NAME = Pattern.compile("\\sname=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
        private static final Pattern VALUE = Pattern.compile("\\svalue=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);

        private final String loginUrl;
        // By path, then by name. Java's own cookie store does not send Keycloak's secure cookies over HTTP.
        private final Map<String, Map<String, String>> cookies = new HashMap<>();
        private String page;

        Browser(RealmResource realm) {
            loginUrl = keycloak.getAuthServerUrl() + "/realms/" + realm.toRepresentation().getRealm()
                    + "/protocol/openid-connect/auth?response_type=code&scope=openid&client_id=" + CLIENT
                    + "&redirect_uri=" + encode(CALLBACK);
        }

        boolean loginWithPassword(String username, String password) throws Exception {
            assertFalse(open(loginUrl, null));
            return submit(Map.of("username", username, "password", password));
        }

        boolean loginWithIdentityProvider() throws Exception {
            assertFalse(open(loginUrl + "&kc_idp_hint=idp", null));
            boolean loggedIn = submit(Map.of("username", SSO_USER, "password", PASSWORD));
            if (!loggedIn && page.contains("name=\"firstName\"")) {
                // The first login asks for what the identity provider did not send.
                return submit(Map.of("username", SSO_USER, "email", SSO_USER + "@example.com",
                        "firstName", "Test", "lastName", "User"));
            }
            return loggedIn;
        }

        boolean submit(Map<String, String> values) throws Exception {
            Matcher form = FORM.matcher(page);
            assertTrue(form.find(), page);
            Map<String, String> fields = new HashMap<>();
            Matcher inputs = INPUT.matcher(page);
            while (inputs.find()) {
                Matcher name = NAME.matcher(inputs.group());
                Matcher value = VALUE.matcher(inputs.group());
                if (inputs.group().toLowerCase().contains("hidden") && name.find()) {
                    fields.put(name.group(1), value.find() ? unescape(value.group(1)) : "");
                }
            }
            fields.putAll(values);
            return open(unescape(form.group(1)), fields);
        }

        private boolean open(String url, Map<String, String> form) throws Exception {
            URI uri = URI.create(url);
            HttpRequest.Builder request = HttpRequest.newBuilder(uri);
            String cookie = cookies.entrySet().stream().filter(it -> uri.getPath().startsWith(it.getKey()))
                    .flatMap(it -> it.getValue().entrySet().stream()).map(it -> it.getKey() + "=" + it.getValue())
                    .collect(Collectors.joining("; "));
            if (!cookie.isEmpty()) {
                request.header("Cookie", cookie);
            }
            if (form != null) {
                request.header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(form.entrySet().stream()
                                .map(it -> encode(it.getKey()) + "=" + encode(it.getValue()))
                                .collect(Collectors.joining("&"))));
            }
            HttpResponse<String> response = HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(response.statusCode() < 500, response.body());
            response.headers().allValues("Set-Cookie").forEach(this::store);
            page = response.body();

            String location = response.headers().firstValue("Location").orElse(null);
            if (location != null) {
                return location.startsWith(CALLBACK) ? location.contains("code=")
                        : open(uri.resolve(location).toString(), null);
            }
            // A page that a real browser submits by itself.
            return page.contains("name=\"SAMLRe") || page.contains("NAME=\"SAMLRe") ? submit(Map.of()) : false;
        }

        private void store(String header) {
            String[] parts = header.split(";\\s*");
            String[] cookie = parts[0].split("=", 2);
            String path = "/";
            boolean expired = false;
            for (String part : parts) {
                if (part.toLowerCase().startsWith("path=")) {
                    path = part.substring(5);
                }
                expired |= part.equalsIgnoreCase("Max-Age=0");
            }
            Map<String, String> samePath = cookies.computeIfAbsent(path, it -> new HashMap<>());
            if (expired) {
                samePath.remove(cookie[0]);
            } else {
                samePath.put(cookie[0], cookie[1]);
            }
        }

        private static String encode(String value) {
            return URLEncoder.encode(value, StandardCharsets.UTF_8);
        }

        private static String unescape(String value) {
            return value.replace("&#x2b;", "+").replace("&#43;", "+").replace("&#x3d;", "=").replace("&#61;", "=")
                    .replace("&#x2f;", "/").replace("&#47;", "/").replace("&amp;", "&");
        }
    }
}
