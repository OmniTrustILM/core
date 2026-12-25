package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialCreateRequestDto;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.core.config.cache.CacheEvictor;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.dao.repository.signing.TspProfileRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.service.SecretExternalService;
import com.otilm.core.service.SecretInternalService;
import com.otilm.core.service.UserManagementExternalService;
import com.otilm.core.service.VaultProfileInternalService;
import com.otilm.core.service.writer.signing.TspProfileBasicCredentialWriter;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TspProfileBasicCredentialServiceImplCreateTest {

    @Mock
    private TspProfileRepository tspProfileRepository;
    @Mock
    private TspProfileBasicCredentialRepository credentialRepository;
    @Mock
    private TspProfileBasicCredentialWriter credentialWriter;
    @Mock
    private VaultProfileInternalService vaultProfileService;
    @Mock
    private SecretExternalService secretExternalService;
    @Mock
    private SecretInternalService secretInternalService;
    @Mock
    private UserManagementExternalService userManagementService;
    @Mock
    private CacheEvictor cacheEvictor;
    @InjectMocks
    private TspProfileBasicCredentialServiceImpl service;

    @Test
    void refusesTheCreateBeforeAnyWrite_whenTheUsernameIsTaken() throws Exception {
        // given
        var takenUsername = "tsa-client";
        var tspProfile = new TspProfile();
        tspProfile.setUuid(UUID.randomUUID());
        tspProfile.setVaultProfileUuid(UUID.randomUUID());
        var vaultProfile = new VaultProfile();
        vaultProfile.setUuid(tspProfile.getVaultProfileUuid());
        vaultProfile.setVaultInstanceUuid(UUID.randomUUID());
        when(tspProfileRepository.findByUuid(any())).thenReturn(Optional.of(tspProfile));
        when(vaultProfileService.getVaultProfileEntity(any())).thenReturn(vaultProfile);
        when(userManagementService.getUser(any())).thenReturn(new UserDetailDto());
        when(credentialRepository.findByTspProfileUuidAndUsername(tspProfile.getUuid(), takenUsername))
                .thenReturn(Optional.of(new TspProfileBasicCredential()));
        var request = new TspBasicCredentialCreateRequestDto();
        request.setUsername(takenUsername);
        request.setPassword("secret");
        request.setMappedUserUuid(UUID.randomUUID());
        SecuredParentUUID tspProfileUuid = SecuredParentUUID.fromUUID(tspProfile.getUuid());

        // when
        ThrowingCallable createDuplicate = () -> service.create(tspProfileUuid, request);

        // then
        assertThatThrownBy(createDuplicate).isInstanceOf(AlreadyExistException.class);
        verifyNoInteractions(credentialWriter, secretInternalService);
    }
}
