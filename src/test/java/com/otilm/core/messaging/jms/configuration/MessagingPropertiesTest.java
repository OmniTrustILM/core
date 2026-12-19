package com.otilm.core.messaging.jms.configuration;

import com.otilm.core.messaging.jms.configuration.MessagingProperties.AadAuth;
import com.otilm.core.messaging.jms.configuration.MessagingProperties.CredentialType;
import java.util.Map;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MessagingPropertiesTest {

    @Test
    void defaultsToClientSecret_whenSecretIsConfiguredWithoutType() {
        // given
        var unsetType = "";
        var legacySecretConfig = Map
                .of("credential-type", unsetType, "tenant-id", "tenant", "client-id", "client", "client-secret",
                        "secret");

        // when
        AadAuth aadAuth = bindAadAuth(legacySecretConfig);

        // then
        assertThat(aadAuth.credentialType()).isEqualTo(CredentialType.CLIENT_SECRET);
        assertThat(aadAuth.isEnabled()).isTrue();
    }

    @Test
    void staysDisabled_whenSecretIsMissingWithoutType() {
        // given
        var withoutSecret = Map.of("credential-type", "", "tenant-id", "tenant", "client-id", "client");

        // when
        AadAuth aadAuth = bindAadAuth(withoutSecret);

        // then
        assertThat(aadAuth.isEnabled()).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "client-secret, CLIENT_SECRET",
            "workload-identity, WORKLOAD_IDENTITY",
            "managed-identity, MANAGED_IDENTITY"})
    void bindsCredentialType_whenValueIsKebabCase(String configuredValue, CredentialType expectedType) {
        // given
        var withType = Map.of("credential-type", configuredValue);

        // when
        AadAuth aadAuth = bindAadAuth(withType);

        // then
        assertThat(aadAuth.credentialType()).isEqualTo(expectedType);
    }

    @ParameterizedTest
    @EnumSource(value = CredentialType.class, names = {"WORKLOAD_IDENTITY", "MANAGED_IDENTITY"})
    void enablesEntraId_whenSecretlessTypeIsSelected(CredentialType secretlessType) {
        // given — no tenant, client or secret configured

        // when
        AadAuth aadAuth = new AadAuth(secretlessType, null, null, null, 300, 30);

        // then
        assertThat(aadAuth.isEnabled()).isTrue();
    }

    @Test
    void keepsSelectedType_whenLegacySecretIsStillConfigured() {
        // given
        var migratingToWorkloadIdentity = Map
                .of("credential-type", "workload-identity", "tenant-id", "tenant", "client-id", "client",
                        "client-secret", "secret");

        // when
        AadAuth aadAuth = bindAadAuth(migratingToWorkloadIdentity);

        // then
        assertThat(aadAuth.credentialType()).isEqualTo(CredentialType.WORKLOAD_IDENTITY);
    }

    @Test
    void rejectsServiceBusNamingCredentialType_whenNeitherSasNorEntraIdIsConfigured() {
        // given
        var noAuthentication = new AadAuth(null, null, null, null, 300, 30);

        // when
        ThrowingCallable createProperties = () -> new MessagingProperties(MessagingProperties.BrokerType.SERVICEBUS,
                "amqps://ns.servicebus.windows.net", null, null, "ilm", null, null, null, null, null, noAuthentication,
                null, null, null, null, null);

        // then
        assertThatThrownBy(createProperties)
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("BROKER_AZURE_CREDENTIAL_TYPE");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static AadAuth bindAadAuth(Map<String, String> aadAuthProperties) {
        var source = new MapConfigurationPropertySource();
        aadAuthProperties.forEach((name, value) -> source.put("spring.messaging.aad-auth." + name, value));
        return new Binder(source).bind("spring.messaging.aad-auth", AadAuth.class).get();
    }
}
