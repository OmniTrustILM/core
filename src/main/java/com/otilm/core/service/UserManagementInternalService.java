package com.otilm.core.service;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.auth.UpdateUserRequestDto;
import com.otilm.api.model.core.auth.UserDetailDto;

import java.security.cert.CertificateException;

public interface UserManagementInternalService extends ResourceExtensionService {

    /**
     * Updates the user's own profile. The user's groups and, unless the request names a new one, certificate are
     * carried over from {@code user}; {@code groupUuids} in the request is ignored.
     */
    UserDetailDto updateUserInternal(UserDetailDto user, UpdateUserRequestDto request)
            throws NotFoundException, CertificateException;

    /**
     * Assigns a role without consulting {@link com.otilm.core.security.authz.RoleAssignmentGuard}. Reserved for the
     * first-administrator bootstrap, which grants {@code superadmin} as the {@code localhost} system user — a caller
     * that by definition cannot already hold it.
     */
    UserDetailDto updateRoleInternal(String userUuid, String roleUuid);
}
