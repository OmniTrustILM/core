package com.otilm.core.security.authn.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.core.auth.RoleRequestDto;
import com.otilm.api.model.core.logging.enums.AuthMethod;
import com.otilm.core.security.authn.PlatformAuthenticationException;
import com.otilm.core.security.exception.AuthenticationServiceException;
import com.otilm.core.service.AuditLogInternalService;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.security.authn.ForwardedCertificateFixtures.captureLogs;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(MockitoExtension.class)
class PlatformBaseAuthenticationClientTest {

    @Mock
    private AuditLogInternalService auditLogService;

    @Mock
    private AuthenticationCache authenticationCache;

    private MockWebServer authService;
    private String authServiceUrl;

    @BeforeEach
    void startAuthService() throws IOException {
        authService = new MockWebServer();
        authService.start();
        authServiceUrl = authService.url("/").toString();
    }

    @AfterEach
    void stopAuthService() throws IOException {
        authService.shutdown();
    }

    @Test
    void throwsRefusalOfAuthService_whenRoleNameIsTaken() {
        // given
        var nameIsTaken = "Role with name 'operator' already exists";
        refuse(400, "ENTITY_NOT_UNIQUE", nameIsTaken);
        var client = new RoleManagementApiClient(authServiceUrl, null);

        // when
        ThrowingCallable createRole = () -> client.createRole(new RoleRequestDto());

        // then
        assertThatThrownBy(createRole).isInstanceOfSatisfying(AuthenticationServiceException.class, refusal -> {
            assertThat(refusal.getException().getStatusCode()).isEqualTo(400);
            assertThat(refusal.getException().getCode()).isEqualTo("ENTITY_NOT_UNIQUE");
            assertThat(refusal.getException().getMessage()).isEqualTo(nameIsTaken);
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {500, 502, 503})
    void hidesAnswerOfAuthService_whenItFails(int serverError) {
        // given
        var internalDetail = "auth-db.internal is unavailable";
        refuse(serverError, "APPLICATION_ERROR", internalDetail);
        var client = new UserManagementApiClient(authServiceUrl, null);

        // when
        ThrowingCallable listUsers = client::getUsers;

        // then
        assertThatThrownBy(listUsers).isInstanceOfSatisfying(AuthenticationServiceException.class, failure -> {
            assertThat(failure.getException().getStatusCode()).isEqualTo(serverError);
            assertThat(failure.getException().getMessage()).doesNotContain(internalDetail);
        });
    }

    @Test
    void logsRefusalOnOneLine_whenItsMessageHasLineBreaks() throws Throwable {
        // given
        refuse(404, "ENTITY_NOT_FOUND", "Cannot find\\nentity User");
        var client = new UserManagementApiClient(authServiceUrl, null);
        var missingUser = UUID.randomUUID().toString();

        // when
        List<String> messages = captureLogs(PlatformBaseAuthenticationClient.class,
                () -> assertThatThrownBy(() -> client.getUserDetail(missingUser))
                        .isInstanceOf(AuthenticationServiceException.class));

        // then
        assertThat(messages)
                .containsExactly("Authentication service answered 404 ENTITY_NOT_FOUND: Cannot find entity User");
    }

    @Test
    void leavesLoggingToTheLoginClient_whenALoginIsRefused() throws Throwable {
        // given
        refuse(401, "UNAUTHORIZED", "private upstream detail");
        var client = new PlatformAuthenticationClient(auditLogService, new ObjectMapper(), authenticationCache,
                authServiceUrl);
        var refusedUser = UUID.randomUUID();

        // when
        List<String> messages = captureLogs(PlatformBaseAuthenticationClient.class,
                () -> assertThatThrownBy(() -> client.authenticate(AuthMethod.USER_PROXY, refusedUser, false))
                        .isInstanceOf(PlatformAuthenticationException.class)
                        .hasCauseInstanceOf(AuthenticationServiceException.class));

        // then
        assertThat(messages).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void refuse(int status, String code, String message) {
        authService
                .enqueue(new MockResponse()
                        .setResponseCode(status)
                        .setHeader("Content-Type", "application/json")
                        .setBody("{\"statusCode\":%d,\"code\":\"%s\",\"message\":\"%s\"}"
                                .formatted(status, code, message)));
    }
}
