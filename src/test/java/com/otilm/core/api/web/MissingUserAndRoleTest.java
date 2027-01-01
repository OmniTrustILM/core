package com.otilm.core.api.web;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.core.api.ExceptionHandlingAdvice;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.security.authn.client.RoleManagementApiClient;
import com.otilm.core.security.authn.client.UserManagementApiClient;
import com.otilm.core.security.authz.RoleAssignmentGuard;
import com.otilm.core.security.exception.AuthenticationServiceException;
import com.otilm.core.service.impl.RoleManagementServiceImpl;
import com.otilm.core.service.impl.UserManagementServiceImpl;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.http.HttpMethod.DELETE;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.PATCH;
import static org.springframework.http.HttpMethod.POST;
import static org.springframework.http.HttpMethod.PUT;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

/** Runs the user and role endpoints down to the HTTP calls they make to an Auth service double. */
@ExtendWith(MockitoExtension.class)
class MissingUserAndRoleTest {

    private static final String USER = "00000000-0000-4000-8000-000000000001";
    private static final String ROLE = "00000000-0000-4000-8000-000000000002";
    private static final String MISSING_USER = "00000000-0000-4000-8000-0000000000a1";
    private static final String MISSING_ROLE = "00000000-0000-4000-8000-0000000000a2";
    private static final String UNREADABLE = "00000000-0000-4000-8000-0000000000a3";
    private static final String OTHER = "00000000-0000-4000-8000-0000000000b1";

    private static final String NO_BODY = "";
    private static final String NO_USERNAME_IN_TOKEN = "Username not found in authentication token claims.";
    private static final String STACK_TRACE = "at Auth.Common.Data.Repositories.BaseRepository";

    @Mock
    private AttributeEngine attributeEngine;

    @Mock
    private AuthenticationCache authenticationCache;

    private MockWebServer authService;
    private UserManagementServiceImpl userService;
    private RoleManagementServiceImpl roleService;
    private MockMvc mvc;

    @BeforeEach
    void wireEndpointsToAuthService() throws IOException {
        authService = new MockWebServer();
        authService.setDispatcher(new AuthServiceDouble());
        authService.start();

        var authServiceUrl = authService.url("/").toString();
        var userClient = new UserManagementApiClient(authServiceUrl, null);
        var roleClient = new RoleManagementApiClient(authServiceUrl, null);
        var guard = new RoleAssignmentGuard();
        guard.setUserManagementApiClient(userClient);
        guard.setRoleManagementApiClient(roleClient);

        userService = new UserManagementServiceImpl();
        userService.setUserManagementApiClient(userClient);
        userService.setRoleAssignmentGuard(guard);
        userService.setAttributeEngine(attributeEngine);
        userService.setAuthenticationCache(authenticationCache);
        var userController = new UserManagementControllerImpl();
        userController.setUserManagementService(userService);

        roleService = new RoleManagementServiceImpl();
        roleService.setRoleManagementApiClient(roleClient);
        roleService.setRoleAssignmentGuard(guard);
        roleService.setAttributeEngine(attributeEngine);
        var roleController = new RoleManagementControllerImpl();
        roleController.setRoleManagementService(roleService);

        mvc = MockMvcBuilders
                .standaloneSetup(userController, roleController)
                .setControllerAdvice(new ExceptionHandlingAdvice())
                .build();
    }

    @AfterEach
    void stopAuthService() throws IOException {
        authService.shutdown();
    }

    @ParameterizedTest(name = "{0} {1} {2}")
    @MethodSource("requestsNamingAMissingUser")
    void returnsNotFoundNamingTheUser_whenUserDoesNotExist(HttpMethod method, String path, String body)
            throws Exception {
        // given — no user with MISSING_USER

        // when
        MockHttpServletResponse response = send(method, path, body);

        // then
        assertNotFound(response, "User", MISSING_USER);
    }

    @ParameterizedTest(name = "{0} {1} {2}")
    @MethodSource("requestsNamingAMissingRole")
    void returnsNotFoundNamingTheRole_whenRoleDoesNotExist(HttpMethod method, String path, String body)
            throws Exception {
        // given — no role with MISSING_ROLE

        // when
        MockHttpServletResponse response = send(method, path, body);

        // then
        assertNotFound(response, "Role", MISSING_ROLE);
    }

    @Test
    void throwsNotFound_whenResolvingNameOfMissingUser() {
        // given — no user with MISSING_USER

        // when
        ThrowingCallable resolveName = () -> userService.getResourceObjectInternal(UUID.fromString(MISSING_USER));

        // then
        assertThatThrownBy(resolveName).isInstanceOf(NotFoundException.class).hasMessageContaining(MISSING_USER);
    }

    @Test
    void throwsNotFound_whenResolvingNameOfMissingRole() {
        // given — no role with MISSING_ROLE

        // when
        ThrowingCallable resolveName = () -> roleService.getResourceObjectInternal(UUID.fromString(MISSING_ROLE));

        // then
        assertThatThrownBy(resolveName).isInstanceOf(NotFoundException.class).hasMessageContaining(MISSING_ROLE);
    }

    @Test
    void throwsNotFound_whenReadingMissingUser() {
        // given — no user with MISSING_USER

        // when
        ThrowingCallable getUser = () -> userService.getUser(MISSING_USER);

        // then
        assertThatThrownBy(getUser).isInstanceOf(NotFoundException.class).hasMessageContaining(MISSING_USER);
    }

    @Test
    void returnsUnprocessable_whenTokenToIdentifyHasNoUsername() throws Exception {
        // given
        var tokenWithoutUsername = jwt("{\"sub\":\"1234\"}");

        // when
        MockHttpServletResponse response = identify(tokenWithoutUsername);

        // then
        assertThat(response.getStatus()).isEqualTo(422);
        assertThat(response.getContentAsString()).contains(NO_USERNAME_IN_TOKEN);
    }

    @Test
    void returnsNotFound_whenNoUserMatchesTokenToIdentify() throws Exception {
        // given
        var tokenOfUnknownUser = jwt("{\"username\":\"bob\"}");

        // when
        MockHttpServletResponse response = identify(tokenOfUnknownUser);

        // then
        assertThat(response.getStatus()).isEqualTo(404);
    }

    @Test
    void returnsUser_whenTokenToIdentifyNamesOne() throws Exception {
        // given
        var tokenOfUser = jwt("{\"username\":\"alice\"}");

        // when
        MockHttpServletResponse response = identify(tokenOfUser);

        // then
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentAsString()).contains(USER);
    }

    @Test
    void returnsNameOfUser_whenUserExists() throws Exception {
        // given — USER is named alice

        // when
        NameAndUuidDto user = userService.getResourceObjectInternal(UUID.fromString(USER));

        // then
        assertThat(user.getName()).isEqualTo("alice");
    }

    @Test
    void returnsNameOfRole_whenRoleExists() throws Exception {
        // given — ROLE is named operator

        // when
        NameAndUuidDto role = roleService.getResourceObjectInternal(UUID.fromString(ROLE));

        // then
        assertThat(role.getName()).isEqualTo("operator");
    }

    @Test
    void passesOnFailure_whenAuthServiceFailsToReadUser() {
        // given
        var unreadableUser = UUID.fromString(UNREADABLE);

        // when
        ThrowingCallable resolveName = () -> userService.getResourceObjectInternal(unreadableUser);

        // then
        assertThatThrownBy(resolveName).isInstanceOf(AuthenticationServiceException.class);
    }

    @Test
    void passesOnFailure_whenAuthServiceFailsToReadRole() {
        // given
        var unreadableRole = UUID.fromString(UNREADABLE);

        // when
        ThrowingCallable resolveName = () -> roleService.getResourceObjectInternal(unreadableRole);

        // then
        assertThatThrownBy(resolveName).isInstanceOf(AuthenticationServiceException.class);
    }

    @Test
    void returnsRolesOfUser_whenUserExists() throws Exception {
        // given — USER holds ROLE

        // when
        MockHttpServletResponse response = send(GET, "/v1/users/" + USER + "/roles", NO_BODY);

        // then
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentAsString()).startsWith("[").contains(ROLE);
    }

    @Test
    void returnsUsersOfRole_whenRoleExists() throws Exception {
        // given — ROLE is held by USER

        // when
        MockHttpServletResponse response = send(GET, "/v1/roles/" + ROLE + "/users", NO_BODY);

        // then
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentAsString()).startsWith("[").contains(USER);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> requestsNamingAMissingUser() {
        var user = "/v1/users/" + MISSING_USER;
        return Stream
                .of(arguments(GET, user, NO_BODY), arguments(PUT, user, "{}"), arguments(DELETE, user, NO_BODY),
                        arguments(PATCH, user + "/enable", NO_BODY), arguments(PATCH, user + "/disable", NO_BODY),
                        arguments(GET, user + "/permissions", NO_BODY), arguments(GET, user + "/roles", NO_BODY),
                        arguments(PATCH, user + "/roles", jsonArray(ROLE)),
                        arguments(PUT, user + "/roles/" + ROLE, NO_BODY),
                        arguments(DELETE, user + "/roles/" + ROLE, NO_BODY),
                        arguments(PATCH, "/v1/roles/" + ROLE + "/users", jsonArray(MISSING_USER)));
    }

    private static Stream<Arguments> requestsNamingAMissingRole() {
        var role = "/v1/roles/" + MISSING_ROLE;
        var permissions = role + "/permissions";
        var objects = permissions + "/" + OTHER + "/objects";
        return Stream
                .of(arguments(GET, role, NO_BODY), arguments(PUT, role, "{\"name\":\"operator\"}"),
                        arguments(DELETE, role, NO_BODY), arguments(GET, role + "/users", NO_BODY),
                        arguments(PATCH, role + "/users", jsonArray(USER)), arguments(GET, permissions, NO_BODY),
                        arguments(POST, permissions, "{\"allowAllResources\":false}"),
                        arguments(GET, permissions + "/" + OTHER, NO_BODY), arguments(GET, objects, NO_BODY),
                        arguments(POST, objects, "[]"), arguments(PUT, objects + "/" + OTHER, "{}"),
                        arguments(DELETE, objects + "/" + OTHER, NO_BODY),
                        arguments(PATCH, "/v1/users/" + USER + "/roles", jsonArray(MISSING_ROLE)),
                        arguments(PUT, "/v1/users/" + USER + "/roles/" + MISSING_ROLE, NO_BODY),
                        arguments(DELETE, "/v1/users/" + USER + "/roles/" + MISSING_ROLE, NO_BODY));
    }

    private static String jsonArray(String uuid) {
        return "[\"" + uuid + "\"]";
    }

    private static String jwt(String claims) {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        return Stream
                .of("{\"alg\":\"HS256\"}", claims, "signature")
                .map(part -> encoder.encodeToString(part.getBytes(StandardCharsets.UTF_8)))
                .collect(Collectors.joining("."));
    }

    private MockHttpServletResponse identify(String token) throws Exception {
        return send(POST, "/v1/users/identify", "{\"authenticationToken\":\"%s\"}".formatted(token));
    }

    private MockHttpServletResponse send(HttpMethod method, String path, String body) throws Exception {
        return mvc
                .perform(request(method, path).contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn()
                .getResponse();
    }

    private static void assertNotFound(MockHttpServletResponse response, String entity, String uuid)
            throws IOException {
        assertThat(response.getStatus()).isEqualTo(404);
        assertThat(response.getContentAsString()).contains(entity, uuid).doesNotContain(STACK_TRACE);
    }

    /**
     * Answers as the Auth service does: 404 with a stack trace for a missing user or role, except for the two list
     * calls, which answer an empty list. Fails for UNREADABLE.
     */
    private static final class AuthServiceDouble extends Dispatcher {

        @Override
        public MockResponse dispatch(RecordedRequest request) {
            var path = request.getPath();
            if (path.endsWith(MISSING_USER + "/roles") || path.endsWith(MISSING_ROLE + "/users")) {
                return "GET".equals(request.getMethod()) ? json(200, "[]") : notFound(path);
            }
            if (path.contains(MISSING_USER) || path.contains(MISSING_ROLE)) {
                return notFound(path);
            }
            if (path.endsWith("/auth/users/identify")) {
                return identified(request.getBody().readUtf8());
            }
            if (path.contains(UNREADABLE)) {
                return json(503, "{}");
            }
            if (path.endsWith("/auth/users/" + USER)) {
                return user();
            }
            if (path.endsWith("/auth/roles/" + ROLE)) {
                return json(200,
                        "{\"uuid\":\"%s\",\"name\":\"operator\",\"users\":[{\"uuid\":\"%s\"}]}".formatted(ROLE, USER));
            }
            if (path.endsWith("/auth/users/" + USER + "/roles") && "GET".equals(request.getMethod())) {
                return json(200, "[{\"uuid\":\"%s\"}]".formatted(ROLE));
            }
            if (path.endsWith("/auth/roles/" + ROLE + "/users") && "GET".equals(request.getMethod())) {
                return json(200, "[{\"uuid\":\"%s\"}]".formatted(USER));
            }
            return json(200, "{}");
        }

        private static MockResponse identified(String request) {
            if (request.contains("alice")) {
                return user();
            }
            return request.contains("bob")
                    ? json(404, "{\"statusCode\":404,\"message\":\"User to identify not found\"}")
                    : json(401, "{\"statusCode\":401,\"message\":\"%s\"}".formatted(NO_USERNAME_IN_TOKEN));
        }

        private static MockResponse user() {
            return json(200,
                    "{\"uuid\":\"%s\",\"username\":\"alice\",\"roles\":[{\"uuid\":\"%s\"}]}".formatted(USER, ROLE));
        }

        private static MockResponse notFound(String path) {
            var missing = path.contains(MISSING_USER) ? "User with id " + MISSING_USER : "Role with id " + MISSING_ROLE;
            return json(404, """
                    {"statusCode":404,"code":"ENTITY_NOT_FOUND","message":"Cannot find entity %s",
                     "url":"%s","service":"auth","exception":["%s"]}
                    """.formatted(missing, path, STACK_TRACE));
        }

        private static MockResponse json(int status, String body) {
            return new MockResponse()
                    .setResponseCode(status)
                    .setHeader("Content-Type", "application/json")
                    .setBody(body);
        }
    }
}
