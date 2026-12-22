package com.otilm.core.integration.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialCreateRequestDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialUpdateRequestDto;
import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.dao.entity.VaultInstance;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.repository.VaultInstanceRepository;
import com.otilm.core.dao.repository.VaultProfileRepository;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.dao.repository.signing.TspProfileRepository;
import com.otilm.core.reference.ObjectRef;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.PreparedSecret;
import com.otilm.core.service.TspProfileBasicCredentialExternalService;
import com.otilm.core.service.impl.SecretServiceImpl;
import com.otilm.core.service.impl.UserManagementServiceImpl;
import com.otilm.core.service.store.NewSecret;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TspProfileBasicCredentialServiceImplITest extends BaseSpringBootTest {

    @Autowired
    private TspProfileBasicCredentialExternalService service;

    @Autowired
    private TspProfileRepository tspProfileRepository;
    @Autowired
    private VaultProfileRepository vaultProfileRepository;
    @Autowired
    private VaultInstanceRepository vaultInstanceRepository;

    @Autowired
    private TspProfileBasicCredentialRepository credentialRepository;

    @MockitoBean
    private SecretServiceImpl secretService;
    @MockitoBean
    private UserManagementServiceImpl userManagementService;
    @Autowired
    private CacheManager cacheManager;

    private TspProfile profileWithVault;
    private TspProfile profileNoVault;
    private UUID mappedUserUuid;

    @BeforeEach
    void createProfilesAndStubCollaborators() throws Exception {
        VaultInstance vaultInstance = new VaultInstance();
        vaultInstance.setName("testInstance");
        vaultInstanceRepository.save(vaultInstance);

        VaultProfile vaultProfile = new VaultProfile();
        vaultProfile.setName("testVaultProfile");
        vaultProfile.setVaultInstance(vaultInstance);
        vaultProfile.setVaultInstanceUuid(vaultInstance.getUuid());
        vaultProfileRepository.save(vaultProfile);

        profileWithVault = new TspProfile();
        profileWithVault.setName("tsp-with-vault");
        profileWithVault.setVaultProfileUuid(vaultProfile.getUuid());
        profileWithVault = tspProfileRepository.save(profileWithVault);

        profileNoVault = new TspProfile();
        profileNoVault.setName("tsp-no-vault");
        profileNoVault = tspProfileRepository.save(profileNoVault);

        mappedUserUuid = UUID.randomUUID();

        UserDetailDto user = new UserDetailDto();
        user.setUuid(mappedUserUuid.toString());
        user.setUsername("mapped-user");
        when(userManagementService.getUser(anyString())).thenReturn(user);

        var newSecret = new NewSecret("tsp-basic", SecretType.BASIC_AUTH, "fingerprint", vaultProfile.getUuid(),
                UUID.randomUUID(), "owner");
        when(secretService.prepareOwnedSecret(any(), any(), any(), any()))
                .thenReturn(new PreparedSecret(newSecret, "encrypted"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private UUID secretUuidOf(TspBasicCredentialDto credential) {
        return credentialRepository.findById(credential.getUuid()).orElseThrow().getSecretUuid();
    }

    private TspBasicCredentialCreateRequestDto createRequest(String username, String password) {
        TspBasicCredentialCreateRequestDto request = new TspBasicCredentialCreateRequestDto();
        request.setUsername(username);
        request.setPassword(password);
        request.setMappedUserUuid(mappedUserUuid);
        return request;
    }

    private TspBasicCredentialUpdateRequestDto updateRequest(String username, String password) {
        TspBasicCredentialUpdateRequestDto request = new TspBasicCredentialUpdateRequestDto();
        request.setUsername(username);
        request.setPassword(password);
        request.setMappedUserUuid(mappedUserUuid);
        return request;
    }

    // ── Create ────────────────────────────────────────────────────────────────

    @Nested
    class Create {

        @Test
        void throwsValidation_whenProfileHasNoVault() {
            // given — profileNoVault has no vault profile configured

            // when / then
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileNoVault.getUuid());
            TspBasicCredentialCreateRequestDto req = createRequest("svc", "secret");
            assertThatThrownBy(() -> service.create(parent, req)).isInstanceOf(ValidationException.class);
        }

        @Test
        void persistsAndIsListable() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            // when
            TspBasicCredentialDto created = service.create(parent, createRequest("svc-account", "secret"));

            // then
            assertThat(created).isNotNull();
            assertThat(created.getUuid()).isNotNull();
            assertThat(created.getUsername()).isEqualTo("svc-account");
            assertThat(created.getMappedUser()).isNotNull();
            assertThat(created.getMappedUser().getUuid()).isEqualTo(mappedUserUuid.toString());

            verify(secretService, times(1)).prepareOwnedSecret(any(), any(), any(), any());

            List<TspBasicCredentialDto> listed = service.list(parent);
            assertThat(listed).hasSize(1);
            assertThat(listed.getFirst().getUuid()).isEqualTo(created.getUuid());
            assertThat(listed.getFirst().getUsername()).isEqualTo("svc-account");
        }

        @Test
        void throwsValidationAndCreatesNoSecret_whenMappedToSystemUser() throws Exception {
            // given — the mapped user resolves to a system user
            UserDetailDto systemUser = new UserDetailDto();
            systemUser.setUuid(mappedUserUuid.toString());
            systemUser.setUsername("acme");
            systemUser.setSystemUser(true);
            when(userManagementService.getUser(anyString())).thenReturn(systemUser);
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());
            var request = createRequest("svc", "secret");

            // when
            ThrowingCallable createForSystemUser = () -> service.create(parent, request);

            // then — guard runs before any vault secret is provisioned
            assertThatThrownBy(createForSystemUser).isInstanceOf(ValidationException.class);
            verify(secretService, never()).prepareOwnedSecret(any(), any(), any(), any());
        }
    }

    // ── Update ────────────────────────────────────────────────────────────────

    @Nested
    class Update {

        @Test
        void rotatesVaultSecret_whenPasswordProvided() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());

            // when
            service.update(parent, credentialUuid, updateRequest("svc-renamed", "newsecret"));

            // then
            verify(secretService, times(1)).updateSecret(eq(secretUuidOf(created)), any());
        }

        @Test
        void evictsTheProfileModel_whenMappedUserChangedWithoutRotation() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());
            Cache modelCache = cacheManager.getCache(CacheConfig.TSP_PROFILE_CACHE);
            modelCache.get(profileWithVault.getName(), () -> "cached-tsp-profile-model");

            // when — remap to a different user, no password change
            TspBasicCredentialUpdateRequestDto remap = updateRequest("svc", null);
            remap.setMappedUserUuid(UUID.randomUUID());
            service.update(parent, credentialUuid, remap);

            // then
            verify(secretService, never()).updateSecret(any(), any());
            assertThat(modelCache.get(profileWithVault.getName())).isNull();
        }

        @Test
        void rejectsUsernameChange_whenPasswordAbsent() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());

            TspBasicCredentialUpdateRequestDto nullPassword = updateRequest("svc-renamed", null);
            TspBasicCredentialUpdateRequestDto blankPassword = updateRequest("svc-renamed", "  ");

            // when
            ThrowingCallable renameWithNullPassword = () -> service.update(parent, credentialUuid, nullPassword);
            ThrowingCallable renameWithBlankPassword = () -> service.update(parent, credentialUuid, blankPassword);

            // then — a username change without a new password is rejected: the stored verification
            // fingerprint encodes the username, so it can only be regenerated by rotating the secret.
            assertThatThrownBy(renameWithNullPassword)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("requires providing a new password");
            assertThatThrownBy(renameWithBlankPassword)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("requires providing a new password");
            verify(secretService, never()).updateSecret(any(), any());
        }

        @Test
        void updatesMappedUser_withoutRotation_whenUsernameUnchanged() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());

            // when — same username, no password, only the mapped user changes
            TspBasicCredentialUpdateRequestDto request = updateRequest("svc", null);
            request.setMappedUserUuid(UUID.randomUUID());
            service.update(parent, credentialUuid, request);

            // then — no secret rotation is triggered for a mapped-user-only change
            verify(secretService, never()).updateSecret(any(), any());
        }

        @Test
        void surfacesConnectorUnavailable_whenRotationFails() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());
            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());
            when(secretService.updateSecret(eq(secretUuidOf(created)), any()))
                    .thenThrow(new ConnectorCommunicationException("vault timeout", null));

            // when
            ThrowingCallable rotatePassword = () -> service
                    .update(parent, credentialUuid, updateRequest("svc", "newsecret"));

            // then — rotation against an unreachable vault surfaces as a connector exception (HTTP 503)
            assertThatThrownBy(rotatePassword).isInstanceOf(ConnectorCommunicationException.class);
        }

        @Test
        void rejectsDuplicateUsernameBeforeRotatingVault() throws Exception {
            // given two credentials on the same profile
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());
            service.create(parent, createRequest("svc-a", "secret"));
            TspBasicCredentialDto credentialB = service.create(parent, createRequest("svc-b", "secret"));
            SecuredUUID credentialBUuid = SecuredUUID.fromUUID(credentialB.getUuid());

            // when — renaming B onto A's username while also rotating its password
            ThrowingCallable renameToTakenUsername = () -> service
                    .update(parent, credentialBUuid, updateRequest("svc-a", "newsecret"));

            // then — the collision is rejected BEFORE the vault is touched, so vault and DB stay aligned
            assertThatThrownBy(renameToTakenUsername).isInstanceOf(AlreadyExistException.class);
            verify(secretService, never()).updateSecret(any(), any());
        }

        @Test
        void throwsValidation_whenRemappedToSystemUser() throws Exception {
            // given — an existing credential mapped to a regular user
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());
            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());

            // when the update remaps it to a system user
            UserDetailDto systemUser = new UserDetailDto();
            systemUser.setUuid(mappedUserUuid.toString());
            systemUser.setUsername("acme");
            systemUser.setSystemUser(true);
            when(userManagementService.getUser(anyString())).thenReturn(systemUser);

            // then — rejected, and no secret rotation is attempted
            var request = updateRequest("svc", "newsecret");
            assertThatThrownBy(() -> service.update(parent, credentialUuid, request))
                    .isInstanceOf(ValidationException.class);
            verify(secretService, never()).updateSecret(any(), any());
        }
    }

    // ── Delete ────────────────────────────────────────────────────────────────

    @Nested
    class Delete {

        @Test
        void deletesSecretRemovesRowAndEvicts() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());

            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());
            UUID secretUuid = secretUuidOf(created);

            // when
            service.delete(parent, credentialUuid);

            // then
            verify(secretService, times(1))
                    .deleteOwnedSecret(secretUuid,
                            new ObjectRef(Resource.TSP_PROFILE_BASIC_CREDENTIAL, created.getUuid()));
            assertThat(service.list(parent)).isEmpty();
        }
    }

    // ── GetAndList ────────────────────────────────────────────────────────────

    @Nested
    class GetAndList {

        @Test
        void scopesToParent() throws Exception {
            // given
            SecuredParentUUID parent = SecuredParentUUID.fromUUID(profileWithVault.getUuid());
            TspBasicCredentialDto created = service.create(parent, createRequest("svc", "secret"));
            SecuredUUID credentialUuid = SecuredUUID.fromUUID(created.getUuid());
            SecuredParentUUID otherParent = SecuredParentUUID.fromUUID(profileNoVault.getUuid());

            // when / then — not reachable through a different parent
            assertThatThrownBy(() -> service.get(otherParent, credentialUuid)).isInstanceOf(NotFoundException.class);
            assertThat(service.list(otherParent)).isEmpty();

            // then — reachable through its own parent
            assertThat(service.get(parent, credentialUuid).getUuid()).isEqualTo(created.getUuid());
        }
    }
}
