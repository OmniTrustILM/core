package com.otilm.core.integration.service;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.custom.CustomAttributeCreateRequestDto;
import com.otilm.api.model.client.auth.RoleRequestDto;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.core.auth.ObjectPermissionsRequestDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.RoleDetailDto;
import com.otilm.api.model.core.auth.RolePermissionsRequestDto;
import com.otilm.api.model.core.auth.SubjectPermissionsDto;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.security.authn.client.RoleManagementApiClient;
import com.otilm.core.service.AttributeExternalService;
import com.otilm.core.service.RoleManagementExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.mockbeans.ManagementApiMocks;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@Import(ManagementApiMocks.class)
class RoleManagementServiceITest extends BaseSpringBootTest {

    @Autowired
    private RoleManagementExternalService roleManagementService;

    @Autowired
    private RoleManagementApiClient roleManagementApiClient;

    @Autowired
    private AttributeExternalService attributeService;

    @MockitoBean
    private AuthenticationCache authenticationCache;

    @Test
    void updateRole_evictsEntireCache() throws Exception {
        // given
        String roleUuid = UUID.randomUUID().toString();
        RoleDetailDto roleDetailDto = roleDetailDto(roleUuid, false);
        when(roleManagementApiClient.updateRole(eq(roleUuid), any())).thenReturn(roleDetailDto);

        RoleRequestDto request = new RoleRequestDto();
        request.setName("test-role");
        request.setCustomAttributes(List.of());

        // when
        roleManagementService.updateRole(roleUuid, request);

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void deleteRole_evictsEntireCache() {
        // given
        String roleUuid = UUID.randomUUID().toString();

        // when
        roleManagementService.deleteRole(roleUuid);

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void evictsEntireCache_whenPermissionsAreAdded() {
        // given
        String roleUuid = UUID.randomUUID().toString();
        when(roleManagementApiClient.getRoleDetail(roleUuid)).thenReturn(roleDetailDto(roleUuid, false));
        when(roleManagementApiClient.savePermissions(eq(roleUuid), any())).thenReturn(new SubjectPermissionsDto());
        var permissions = new RolePermissionsRequestDto();
        permissions.setAllowAllResources(false);

        // when
        roleManagementService.addPermissions(roleUuid, permissions);

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void addResourcePermissionObjects_evictsEntireCache() {
        // given
        String roleUuid = UUID.randomUUID().toString();
        String resourceUuid = UUID.randomUUID().toString();
        when(roleManagementApiClient.getRoleDetail(roleUuid)).thenReturn(roleDetailDto(roleUuid, false));

        // when
        roleManagementService.addResourcePermissionObjects(roleUuid, resourceUuid, List.of());

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void updateResourcePermissionObjects_evictsEntireCache() {
        // given
        String roleUuid = UUID.randomUUID().toString();
        String resourceUuid = UUID.randomUUID().toString();
        String objectUuid = UUID.randomUUID().toString();
        when(roleManagementApiClient.getRoleDetail(roleUuid)).thenReturn(roleDetailDto(roleUuid, false));

        // when
        roleManagementService
                .updateResourcePermissionObjects(roleUuid, resourceUuid, objectUuid, new ObjectPermissionsRequestDto());

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void removeResourcePermissionObjects_evictsEntireCache() {
        // given
        String roleUuid = UUID.randomUUID().toString();
        String resourceUuid = UUID.randomUUID().toString();
        String objectUuid = UUID.randomUUID().toString();
        when(roleManagementApiClient.getRoleDetail(roleUuid)).thenReturn(roleDetailDto(roleUuid, false));

        // when
        roleManagementService.removeResourcePermissionObjects(roleUuid, resourceUuid, objectUuid);

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void updateUsers_evictsEntireCache() {
        // given
        String roleUuid = UUID.randomUUID().toString();
        when(roleManagementApiClient.getRoleDetail(roleUuid)).thenReturn(roleDetailDto(roleUuid, false));
        when(roleManagementApiClient.updateUsers(eq(roleUuid), any())).thenReturn(roleDetailDto(roleUuid, false));

        // when
        roleManagementService.updateUsers(roleUuid, List.of());

        // then
        verify(authenticationCache).evictAll();
    }

    @Test
    void refusesBeforeCallingAuthService_whenCreatedRoleCarriesForbiddenAttribute() throws Exception {
        // given
        var forbiddenName = "roleAttributeForbiddenOnCreate";
        RoleRequestDto request = createRoleRequest(registerForbiddenRoleAttribute(forbiddenName));
        when(roleManagementApiClient.createRole(any())).thenReturn(roleDetailDto(UUID.randomUUID().toString(), false));

        // when
        ThrowingCallable createRole = () -> roleManagementService.createRole(request);

        // then
        assertThatThrownBy(createRole)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Not allowed to set custom attributes: " + forbiddenName);
        verifyNoInteractions(roleManagementApiClient);
    }

    @Test
    void refusesBeforeCallingAuthService_whenUpdatedRoleCarriesForbiddenAttribute() throws Exception {
        // given
        var forbiddenName = "roleAttributeForbiddenOnUpdate";
        String roleUuid = UUID.randomUUID().toString();
        RoleRequestDto request = createRoleRequest(registerForbiddenRoleAttribute(forbiddenName));
        when(roleManagementApiClient.updateRole(eq(roleUuid), any())).thenReturn(roleDetailDto(roleUuid, false));

        // when
        ThrowingCallable updateRole = () -> roleManagementService.updateRole(roleUuid, request);

        // then
        assertThatThrownBy(updateRole)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Not allowed to set custom attributes: " + forbiddenName);
        verifyNoInteractions(roleManagementApiClient);
    }

    @Test
    void namesAttributeInProblemCause_whenRolesDoNotHaveIt() {
        // given
        var unknownName = "attributeUnknownToRoles";
        RoleRequestDto request = createRoleRequest(
                aCustomAttribute().withUuid(UUID.randomUUID()).withName(unknownName).withStringContent("x").build());

        // when
        ThrowingCallable createRole = () -> roleManagementService.createRole(request);

        // then
        assertThatThrownBy(createRole)
                .isInstanceOfSatisfying(ValidationException.class,
                        e -> assertThat(e.getErrors())
                                .singleElement()
                                .isInstanceOfSatisfying(ValidationErrorWithProblemCause.class,
                                        error -> assertThat(error.cause().getName()).isEqualTo(unknownName)));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private RequestAttribute registerForbiddenRoleAttribute(String name) throws Exception {
        var definition = new CustomAttributeCreateRequestDto();
        definition.setName(name);
        definition.setLabel(name);
        definition.setResources(List.of(Resource.ROLE));
        definition.setContentType(AttributeContentType.STRING);
        String uuid = attributeService.createCustomAttribute(definition).getUuid();
        forbidObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS, List.of(UUID.fromString(uuid)));
        return aCustomAttribute().withUuid(uuid).withName(name).withStringContent("value").build();
    }

    private static RoleRequestDto createRoleRequest(RequestAttribute customAttribute) {
        RoleRequestDto request = new RoleRequestDto();
        request.setName("test-role");
        request.setCustomAttributes(List.of(customAttribute));
        return request;
    }

    private static RoleDetailDto roleDetailDto(String uuid, boolean systemRole) {
        RoleDetailDto dto = new RoleDetailDto();
        dto.setUuid(uuid);
        dto.setName("role-" + uuid);
        dto.setSystemRole(systemRole);
        return dto;
    }
}
