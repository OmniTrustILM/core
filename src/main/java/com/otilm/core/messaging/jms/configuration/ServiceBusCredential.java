package com.otilm.core.messaging.jms.configuration;

import com.azure.core.credential.TokenCredential;
import com.azure.core.http.policy.HttpLogDetailLevel;
import com.azure.core.http.policy.HttpLogOptions;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.azure.identity.ManagedIdentityCredentialBuilder;
import com.azure.identity.WorkloadIdentityCredentialBuilder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.UnaryOperator;
import org.apache.commons.lang3.StringUtils;

/**
 * The Entra ID credential Core requests ServiceBus tokens with, of the type {@code aad-auth} selects.
 * <p>
 * The type is explicit rather than {@code DefaultAzureCredential}, so a missing input fails start-up instead of falling
 * through to another credential source; {@link ManagedIdentity} names the one case where azure-identity picks the
 * source itself. {@link #build()} returns a new credential on every call, for {@link AadTokenProvider} to get past a
 * credential's own token cache.
 */
sealed interface ServiceBusCredential {

    TokenCredential build();

    /**
     * @param environment looks up the variables the AKS workload identity webhook injects
     * @throws IllegalArgumentException if the selected type is missing an input
     */
    static ServiceBusCredential select(MessagingProperties.AadAuth aadAuth, UnaryOperator<String> environment) {
        return switch (aadAuth.credentialType()) {
            case CLIENT_SECRET -> ClientSecret.of(aadAuth);
            case WORKLOAD_IDENTITY -> WorkloadIdentity.of(aadAuth, environment);
            case MANAGED_IDENTITY -> new ManagedIdentity(StringUtils.trimToNull(aadAuth.clientId()));
        };
    }

    /**
     * {@code AZURE_HTTP_LOG_DETAIL_LEVEL} would otherwise log token request and response bodies: the client secret, the
     * projected service account token and the access tokens.
     */
    private static HttpLogOptions withoutHttpLogging() {
        return new HttpLogOptions().setLogLevel(HttpLogDetailLevel.NONE);
    }

    record ClientSecret(String tenantId, String clientId, String clientSecret) implements ServiceBusCredential {

        private static ClientSecret of(MessagingProperties.AadAuth aadAuth) {
            if (StringUtils.isAnyBlank(aadAuth.tenantId(), aadAuth.clientId(), aadAuth.clientSecret())) {
                throw new IllegalArgumentException("The ServiceBus client-secret credential requires "
                        + "BROKER_AZURE_TENANT_ID, BROKER_AZURE_CLIENT_ID and BROKER_AZURE_CLIENT_SECRET");
            }
            return new ClientSecret(aadAuth.tenantId(), aadAuth.clientId(), aadAuth.clientSecret());
        }

        @Override
        public String toString() {
            return "ClientSecret[tenantId=" + tenantId + ", clientId=" + clientId + "]";
        }

        @Override
        public TokenCredential build() {
            return new ClientSecretCredentialBuilder()
                    .httpLogOptions(withoutHttpLogging())
                    .tenantId(tenantId)
                    .clientId(clientId)
                    .clientSecret(clientSecret)
                    .build();
        }
    }

    record WorkloadIdentity(String tenantId, String clientId, String tokenFilePath) implements ServiceBusCredential {

        private static final String TOKEN_FILE_VARIABLE = "AZURE_FEDERATED_TOKEN_FILE";

        private static WorkloadIdentity of(MessagingProperties.AadAuth aadAuth, UnaryOperator<String> environment) {
            String tenantId = configuredOrInjected(aadAuth.tenantId(), "BROKER_AZURE_TENANT_ID", "AZURE_TENANT_ID",
                    environment);
            String clientId = configuredOrInjected(aadAuth.clientId(), "BROKER_AZURE_CLIENT_ID", "AZURE_CLIENT_ID",
                    environment);
            String tokenFilePath = readableTokenFile(environment.apply(TOKEN_FILE_VARIABLE));
            return new WorkloadIdentity(tenantId, clientId, tokenFilePath);
        }

        private static String configuredOrInjected(String configured, String configuredVariable,
                String injectedVariable, UnaryOperator<String> environment) {
            if (StringUtils.isNotBlank(configured)) {
                return configured;
            }
            String injected = environment.apply(injectedVariable);
            if (StringUtils.isBlank(injected)) {
                throw new IllegalArgumentException(
                        "The ServiceBus workload-identity credential requires " + configuredVariable + " or "
                                + injectedVariable + ", which the AKS workload identity webhook injects");
            }
            return injected;
        }

        private static String readableTokenFile(String tokenFilePath) {
            if (StringUtils.isBlank(tokenFilePath)) {
                throw new IllegalArgumentException("The ServiceBus workload-identity credential requires "
                        + TOKEN_FILE_VARIABLE + ", which the AKS workload identity webhook injects into a pod "
                        + "that opts in to workload identity");
            }
            Path tokenFile = Path.of(tokenFilePath);
            // The value stays out of the message: set by mistake to the token itself, it would end up in the log
            if (!Files.isRegularFile(tokenFile) || !Files.isReadable(tokenFile)) {
                throw new IllegalArgumentException("The ServiceBus workload-identity credential cannot read "
                        + "the token file that " + TOKEN_FILE_VARIABLE + " names");
            }
            return tokenFilePath;
        }

        @Override
        public TokenCredential build() {
            return new WorkloadIdentityCredentialBuilder()
                    .httpLogOptions(withoutHttpLogging())
                    .tenantId(tenantId)
                    .clientId(clientId)
                    .tokenFilePath(tokenFilePath)
                    .build();
        }
    }

    /**
     * In a pod the AKS workload identity webhook injects {@code AZURE_TENANT_ID} and {@code AZURE_FEDERATED_TOKEN_FILE}
     * into, azure-identity exchanges the pod's federated token instead, for {@code clientId} or else
     * {@code AZURE_CLIENT_ID}, so such a pod selects workload-identity. Elsewhere, MSAL keeps managed identity tokens
     * in one cache for all credentials, so a new credential gets the cached token until MSAL renews it: after half its
     * lifetime when that exceeds two hours, and otherwise shortly before expiry.
     *
     * @param clientId the client ID of a user-assigned identity, or {@code null} for the host's default managed
     * identity
     */
    record ManagedIdentity(String clientId) implements ServiceBusCredential {

        @Override
        public TokenCredential build() {
            return new ManagedIdentityCredentialBuilder()
                    .httpLogOptions(withoutHttpLogging())
                    .clientId(clientId)
                    .build();
        }
    }
}
