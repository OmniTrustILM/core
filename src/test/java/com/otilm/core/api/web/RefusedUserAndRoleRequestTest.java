package com.otilm.core.api.web;

import com.otilm.core.api.ExceptionHandlingAdvice;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.security.authn.client.RoleManagementApiClient;
import com.otilm.core.security.authn.client.UserManagementApiClient;
import com.otilm.core.security.authz.opa.AuthorizationCache;
import com.otilm.core.service.impl.RoleManagementServiceImpl;
import com.otilm.core.service.impl.UserManagementServiceImpl;
import java.io.IOException;
import java.util.UUID;
import java.util.stream.Stream;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.QueueDispatcher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** Runs the user and role endpoints down to the HTTP calls they make to an Auth service double. */
@ExtendWith(MockitoExtension.class)
class RefusedUserAndRoleRequestTest {

    private static final String PERMISSIONS = "/v1/roles/00000000-0000-4000-8000-000000000002/permissions";
    private static final String AUTH_TEXT = "text of the Auth service";

    @Mock
    private AttributeEngine attributeEngine;

    @Mock
    private AuthenticationCache authenticationCache;

    @Mock
    private AuthorizationCache authorizationCache;

    private MockWebServer authService;
    private MockMvc mvc;

    @BeforeEach
    void wireEndpointsToAuthService() throws IOException {
        authService = new MockWebServer();
        var answers = new QueueDispatcher();
        answers.setFailFast(true);
        authService.setDispatcher(answers);
        authService.start();
        var authServiceUrl = authService.url("/").toString();

        var userService = new UserManagementServiceImpl();
        userService.setUserManagementApiClient(new UserManagementApiClient(authServiceUrl, null));
        userService.setAttributeEngine(attributeEngine);
        var userController = new UserManagementControllerImpl();
        userController.setUserManagementService(userService);

        var roleService = new RoleManagementServiceImpl();
        roleService.setRoleManagementApiClient(new RoleManagementApiClient(authServiceUrl, null));
        roleService.setAttributeEngine(attributeEngine);
        roleService.setAuthenticationCache(authenticationCache);
        roleService.setAuthorizationCache(authorizationCache);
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

    @Test
    void returnsConflictNamingTheRole_whenRoleNameIsTaken() throws Exception {
        // given
        var takenName = "operator";
        answer(400, buildRefusal(400, "ENTITY_NOT_UNIQUE"));

        // when
        MockHttpServletResponse response = send("/v1/roles", "{\"name\":\"%s\"}".formatted(takenName));

        // then
        assertThat(response.getStatus()).isEqualTo(409);
        assertThat(response.getContentAsString())
                .contains("Role with name '" + takenName + "' already exists")
                .doesNotContain(AUTH_TEXT);
    }

    @Test
    void returnsConflictNamingTheUser_whenUsernameIsTaken() throws Exception {
        // given
        var takenUsername = "alice";
        answer(400, buildRefusal(400, "ENTITY_NOT_UNIQUE"));

        // when
        MockHttpServletResponse response = send("/v1/users", "{\"username\":\"%s\"}".formatted(takenUsername));

        // then
        assertThat(response.getStatus()).isEqualTo(409);
        assertThat(response.getContentAsString())
                .contains("User with username '" + takenUsername + "' already exists")
                .doesNotContain(AUTH_TEXT);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("requestsToCreate")
    void keepsStatusOfAuthService_whenCreationIsRefusedForAnotherReason(String path, String body) throws Exception {
        // given
        var otherRefusal = 403;
        answer(otherRefusal, buildRefusal(otherRefusal, "FORBIDDEN"));

        // when
        MockHttpServletResponse response = send(path, body);

        // then
        assertThat(response.getStatus()).isEqualTo(otherRefusal);
    }

    @ParameterizedTest(name = "{1}")
    @MethodSource("permissionsWithoutARequiredField")
    void returnsUnprocessableNamingTheField_whenPermissionsLackIt(String permissions, String missingField)
            throws Exception {
        // given
        answer(200, "{}");

        // when
        MockHttpServletResponse response = send(PERMISSIONS, permissions);

        // then
        assertThat(response.getStatus()).isEqualTo(422);
        assertThat(response.getContentAsString()).isEqualTo("[\"Field '%s' is required\"]".formatted(missingField));
        assertThat(authService.getRequestCount()).as("only the role is read, nothing is saved").isEqualTo(1);
    }

    @Test
    void namesEveryMissingField_whenPermissionsLackSeveral() throws Exception {
        // given
        var withoutAnyRequiredField = "{\"resources\":[{\"objects\":[{}]}]}";
        answer(200, "{}");

        // when
        MockHttpServletResponse response = send(PERMISSIONS, withoutAnyRequiredField);

        // then
        assertThat(response.getStatus()).isEqualTo(422);
        assertThat(response.getContentAsString())
                .isEqualTo("[\"Field 'allowAllResources' is required\",\"Field 'resources[0].name' is required\","
                        + "\"Field 'resources[0].allowAllActions' is required\","
                        + "\"Field 'resources[0].objects[0].uuid' is required\","
                        + "\"Field 'resources[0].objects[0].name' is required\"]");
        assertThat(authService.getRequestCount()).as("only the role is read, nothing is saved").isEqualTo(1);
    }

    @ParameterizedTest
    @MethodSource("completePermissions")
    void savesPermissions_whenRequiredFieldsAreSet(String permissions) throws Exception {
        // given
        answer(200, "{}");
        answer(200, "{\"allowAllResources\":false}");

        // when
        MockHttpServletResponse response = send(PERMISSIONS, permissions);

        // then
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(authService.getRequestCount()).as("the role is read and its permissions saved").isEqualTo(2);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> requestsToCreate() {
        return Stream
                .of(arguments("/v1/roles", "{\"name\":\"operator\"}"),
                        arguments("/v1/users", "{\"username\":\"alice\"}"));
    }

    private static Stream<Arguments> permissionsWithoutARequiredField() {
        var complete = "{\"name\":\"keys\",\"allowAllActions\":true}";
        return Stream
                .of(arguments("{}", "allowAllResources"),
                        arguments(buildPermissionsWithResources("{\"name\":\"certificates\",\"actions\":[\"list\"]}"),
                                "resources[0].allowAllActions"),
                        arguments(buildPermissionsWithResources(complete + ",{\"allowAllActions\":true}"),
                                "resources[1].name"),
                        arguments(buildPermissionsWithResources("{\"name\":\" \",\"allowAllActions\":true}"),
                                "resources[0].name"),
                        arguments(buildPermissionsWithResources("null"), "resources[0]"),
                        arguments(buildPermissionsWithObjects("{\"name\":\"first\"}"), "resources[0].objects[0].uuid"),
                        arguments(buildPermissionsWithObjects("{\"uuid\":\"%s\"}".formatted(UUID.randomUUID())),
                                "resources[0].objects[0].name"),
                        arguments(buildPermissionsWithObjects("null"), "resources[0].objects[0]"));
    }

    private static Stream<String> completePermissions() {
        return Stream
                .of("{\"allowAllResources\":true}",
                        buildPermissionsWithResources(
                                "{\"name\":\"certificates\",\"allowAllActions\":false,\"actions\":[\"list\"]}"),
                        buildPermissionsWithObjects(
                                "{\"uuid\":\"%s\",\"name\":\"first\"}".formatted(UUID.randomUUID())));
    }

    private static String buildPermissionsWithResources(String resources) {
        return "{\"allowAllResources\":false,\"resources\":[%s]}".formatted(resources);
    }

    private static String buildPermissionsWithObjects(String objects) {
        return buildPermissionsWithResources(
                "{\"name\":\"raProfiles\",\"allowAllActions\":true,\"objects\":[%s]}".formatted(objects));
    }

    private static String buildRefusal(int status, String code) {
        return "{\"statusCode\":%d,\"code\":\"%s\",\"message\":\"%s\"}".formatted(status, code, AUTH_TEXT);
    }

    private void answer(int status, String body) {
        authService
                .enqueue(new MockResponse()
                        .setResponseCode(status)
                        .setHeader("Content-Type", "application/json")
                        .setBody(body));
    }

    private MockHttpServletResponse send(String path, String body) throws Exception {
        return mvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(body)).andReturn().getResponse();
    }
}
