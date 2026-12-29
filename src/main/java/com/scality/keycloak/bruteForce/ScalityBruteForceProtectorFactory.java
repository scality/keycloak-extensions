package com.scality.keycloak.bruteForce;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.managers.BruteForceProtectorFactory;
import org.keycloak.services.managers.DefaultBruteForceProtectorFactory;

public class ScalityBruteForceProtectorFactory implements BruteForceProtectorFactory {

    private final DefaultBruteForceProtectorFactory delegate = new DefaultBruteForceProtectorFactory();

    @Override
    public BruteForceProtector create(KeycloakSession session) {
        return new ScalityBruteForceProtector(delegate.create(session));
    }

    @Override
    public void init(Config.Scope config) {
        delegate.init(config);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        delegate.postInit(factory);
    }

    @Override
    public void close() {
        delegate.close();
    }

    @Override
    public String getId() {
        return "scality-brute-force-detector";
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return delegate.getConfigMetadata();
    }

    /** Above 0, so that Keycloak picks this one over its default. */
    @Override
    public int order() {
        return 100;
    }
}
