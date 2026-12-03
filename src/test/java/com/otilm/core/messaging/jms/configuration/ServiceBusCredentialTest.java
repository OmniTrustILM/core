package com.otilm.core.messaging.jms.configuration;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientSecretCredential;
import com.azure.identity.ManagedIdentityCredential;
import com.azure.identity.WorkloadIdentityCredential;
import com.otilm.core.messaging.jms.configuration.MessagingProperties.AadAuth;
import com.otilm.core.messaging.jms.configuration.MessagingProperties.CredentialType;
import com.otilm.core.messaging.jms.configuration.ServiceBusCredential.ClientSecret;
import com.otilm.core.messaging.jms.configuration.ServiceBusCredential.ManagedIdentity;
import com.otilm.core.messaging.jms.configuration.ServiceBusCredential.WorkloadIdentity;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.jupiter.api.Named.named;

class ServiceBusCredentialTest {

    // ── Select ────────────────────────────────────────────────────────────────

    @Nested
    class Select {

        private static final UnaryOperator<String> NO_ENVIRONMENT = name -> null;

        @TempDir
        Path tempDir;

        private String tokenFile;

        @BeforeEach
        void createProjectedTokenFile() throws Exception {
            tokenFile = Files.writeString(tempDir.resolve("azure-identity-token"), "projected-token").toString();
        }

        @Test
        void selectsClientSecret_whenSecretIsConfiguredWithoutType() {
            // given
            var legacySecretConfig = createAadAuth(null, "tenant", "client", "secret");

            // when
            ServiceBusCredential credential = ServiceBusCredential.select(legacySecretConfig, NO_ENVIRONMENT);

            // then
            assertThat(credential).isEqualTo(new ClientSecret("tenant", "client", "secret"));
        }

        @Test
        void throwsNamingSecretVariable_whenClientSecretTypeHasNoSecret() {
            // given
            var withoutSecret = createAadAuth(CredentialType.CLIENT_SECRET, "tenant", "client", null);

            // when
            ThrowingCallable select = () -> ServiceBusCredential.select(withoutSecret, NO_ENVIRONMENT);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("BROKER_AZURE_CLIENT_SECRET");
        }

        @Test
        void selectsWorkloadIdentityFromWebhookVariables_whenTenantAndClientAreNotConfigured() {
            // given
            var unset = "";
            var webhookInjected = createEnvironment(Map
                    .of("AZURE_TENANT_ID", "webhook-tenant", "AZURE_CLIENT_ID", "webhook-client",
                            "AZURE_FEDERATED_TOKEN_FILE", tokenFile));

            // when
            ServiceBusCredential credential = ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, unset, unset, unset), webhookInjected);

            // then
            assertThat(credential).isEqualTo(new WorkloadIdentity("webhook-tenant", "webhook-client", tokenFile));
        }

        @Test
        void prefersConfiguredTenantAndClient_whenWorkloadIdentityConfiguresThem() {
            // given
            var webhookInjected = createEnvironment(Map
                    .of("AZURE_TENANT_ID", "webhook-tenant", "AZURE_CLIENT_ID", "webhook-client",
                            "AZURE_FEDERATED_TOKEN_FILE", tokenFile));
            var configured = createAadAuth(CredentialType.WORKLOAD_IDENTITY, "configured-tenant", "configured-client",
                    null);

            // when
            ServiceBusCredential credential = ServiceBusCredential.select(configured, webhookInjected);

            // then
            assertThat(credential).isEqualTo(new WorkloadIdentity("configured-tenant", "configured-client", tokenFile));
        }

        @Test
        void throwsNamingTokenFileVariable_whenWorkloadIdentityHasNoTokenFile() {
            // given
            var withoutTokenFile = createEnvironment(Map.of("AZURE_TENANT_ID", "tenant", "AZURE_CLIENT_ID", "client"));

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null), withoutTokenFile);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("AZURE_FEDERATED_TOKEN_FILE");
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("tokenFilesThatAreNotFiles")
        void throwsNamingTokenFileVariable_whenTokenFileIsNotAFile(Function<Path, Path> tokenFileIn) {
            // given
            var pointingAtNoFile = createWebhookEnvironment(tokenFileIn.apply(tempDir).toString());

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null), pointingAtNoFile);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("cannot read")
                    .hasMessageContaining("AZURE_FEDERATED_TOKEN_FILE");
        }

        @Test
        void throwsNamingTokenFileVariable_whenTokenFileIsNotReadable() throws Exception {
            // given
            Path unreadable = Path.of(tokenFile);
            assumeTrue(unreadable.getFileSystem().supportedFileAttributeViews().contains("posix"),
                    "needs POSIX file permissions");
            Files.setPosixFilePermissions(unreadable, PosixFilePermissions.fromString("-w-------"));
            assumeFalse(Files.isReadable(unreadable), "the user reads past file permissions, as root does");
            var pointingAtUnreadableFile = createWebhookEnvironment(tokenFile);

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null),
                            pointingAtUnreadableFile);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("cannot read")
                    .hasMessageContaining("AZURE_FEDERATED_TOKEN_FILE");
        }

        @Test
        void leavesTheValueOutOfTheMessage_whenTheTokenFileVariableHoldsATokenInsteadOfAPath() {
            // given
            var pastedToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6aWxtIn0.c2lnbmF0dXJl";
            var holdingAToken = createWebhookEnvironment(pastedToken);

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null), holdingAToken);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("AZURE_FEDERATED_TOKEN_FILE")
                    .hasMessageNotContaining(pastedToken);
        }

        @Test
        void throwsNamingBothTenantVariables_whenWorkloadIdentityHasNoTenant() {
            // given
            var withoutTenant = createEnvironment(
                    Map.of("AZURE_CLIENT_ID", "client", "AZURE_FEDERATED_TOKEN_FILE", tokenFile));

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null), withoutTenant);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("BROKER_AZURE_TENANT_ID or AZURE_TENANT_ID");
        }

        @Test
        void throwsNamingBothClientVariables_whenWorkloadIdentityHasNoClient() {
            // given
            var withoutClient = createEnvironment(
                    Map.of("AZURE_TENANT_ID", "tenant", "AZURE_FEDERATED_TOKEN_FILE", tokenFile));

            // when
            ThrowingCallable select = () -> ServiceBusCredential
                    .select(createAadAuth(CredentialType.WORKLOAD_IDENTITY, null, null, null), withoutClient);

            // then
            assertThatThrownBy(select)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("BROKER_AZURE_CLIENT_ID or AZURE_CLIENT_ID");
        }

        @Test
        void selectsManagedIdentityWithoutClientId_whenOnlyTheWebhookSetsOne() {
            // given
            var unsetClientId = "";
            var webhookClientId = createEnvironment(Map.of("AZURE_CLIENT_ID", "webhook-client"));

            // when
            ServiceBusCredential credential = ServiceBusCredential
                    .select(createAadAuth(CredentialType.MANAGED_IDENTITY, null, unsetClientId, null), webhookClientId);

            // then
            assertThat(credential).isEqualTo(new ManagedIdentity(null));
        }

        @Test
        void selectsUserAssignedManagedIdentity_whenClientIdIsConfigured() {
            // given
            var userAssignedClientId = "user-assigned-client";

            // when
            ServiceBusCredential credential = ServiceBusCredential
                    .select(createAadAuth(CredentialType.MANAGED_IDENTITY, null, userAssignedClientId, null),
                            NO_ENVIRONMENT);

            // then
            assertThat(credential).isEqualTo(new ManagedIdentity(userAssignedClientId));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static AadAuth createAadAuth(CredentialType credentialType, String tenantId, String clientId,
                String clientSecret) {
            return new AadAuth(credentialType, tenantId, clientId, clientSecret, 300, 30);
        }

        private static UnaryOperator<String> createEnvironment(Map<String, String> variables) {
            return variables::get;
        }

        private static UnaryOperator<String> createWebhookEnvironment(String tokenFile) {
            return createEnvironment(Map
                    .of("AZURE_TENANT_ID", "tenant", "AZURE_CLIENT_ID", "client", "AZURE_FEDERATED_TOKEN_FILE",
                            tokenFile));
        }

        static Stream<Arguments> tokenFilesThatAreNotFiles() {
            return Stream
                    .of(Arguments.of(named("missing", (Function<Path, Path>) dir -> dir.resolve("not-projected"))),
                            Arguments.of(named("directory", (Function<Path, Path>) dir -> dir)));
        }
    }

    // ── Description ───────────────────────────────────────────────────────────

    @Nested
    class Description {

        @Test
        void omitsClientSecret_whenRenderingClientSecretCredential() {
            // given
            var clientSecret = "do-not-log-me";
            var credential = new ClientSecret("tenant", "client", clientSecret);

            // when
            String description = credential.toString();

            // then
            assertThat(description).doesNotContain(clientSecret);
        }
    }

    // ── Build ─────────────────────────────────────────────────────────────────

    @Nested
    class Build {

        @ParameterizedTest(name = "{0}")
        @MethodSource("selectedCredentialsWithTheirTypes")
        void buildsCredentialOfSelectedType_whenAllInputsAreProvided(ServiceBusCredential credential,
                Class<? extends TokenCredential> expectedType) {
            // given — a selected credential with all its inputs

            // when
            TokenCredential built = credential.build();

            // then
            assertThat(built).isInstanceOf(expectedType);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("selectedCredentials")
        void buildsNewCredential_whenCalledAgain(ServiceBusCredential credential) {
            // given
            TokenCredential first = credential.build();

            // when
            TokenCredential second = credential.build();

            // then
            assertThat(second).isNotSameAs(first);
        }

        @Test
        void passesClientIdToCredential_whenManagedIdentityIsUserAssigned() {
            // given
            var userAssignedClientId = "user-assigned-client";

            // when
            TokenCredential built = new ManagedIdentity(userAssignedClientId).build();

            // then
            assertThat(built)
                    .isInstanceOfSatisfying(ManagedIdentityCredential.class,
                            credential -> assertThat(credential.getClientId()).isEqualTo(userAssignedClientId));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        static Stream<Arguments> selectedCredentials() {
            return selectedCredentialsWithTheirTypes()
                    .map(credentialWithType -> Arguments.of(credentialWithType.get()[0]));
        }

        static Stream<Arguments> selectedCredentialsWithTheirTypes() {
            return Stream
                    .of(Arguments
                            .of(named("client secret", new ClientSecret("tenant", "client", "secret")),
                                    ClientSecretCredential.class),
                            Arguments
                                    .of(named("workload identity",
                                            new WorkloadIdentity("tenant", "client",
                                                    "/var/run/secrets/azure/tokens/token")),
                                            WorkloadIdentityCredential.class),
                            Arguments
                                    .of(named("system-assigned managed identity", new ManagedIdentity(null)),
                                            ManagedIdentityCredential.class),
                            Arguments
                                    .of(named("user-assigned managed identity", new ManagedIdentity("client")),
                                            ManagedIdentityCredential.class));
        }
    }
}
