package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialCreateRequestDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialUpdateRequestDto;
import com.otilm.api.model.connector.secrets.content.BasicAuthSecretContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.api.model.core.secret.SecretUpdateRequestDto;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.config.cache.CacheEvictor;
import com.otilm.core.dao.CryptoAssetConstraintTranslator;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.dao.repository.signing.TspProfileRepository;
import com.otilm.core.mapper.signing.TspProfileBasicCredentialMapper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.reference.ObjectRef;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.PreparedSecret;
import com.otilm.core.service.SecretExternalService;
import com.otilm.core.service.SecretInternalService;
import com.otilm.core.service.TspProfileBasicCredentialExternalService;
import com.otilm.core.service.TspProfileBasicCredentialInternalService;
import com.otilm.core.service.UserManagementExternalService;
import com.otilm.core.service.VaultProfileInternalService;
import com.otilm.core.service.store.NewSecret;
import com.otilm.core.service.writer.signing.CreatedBasicCredential;
import com.otilm.core.service.writer.signing.NewBasicCredential;
import com.otilm.core.service.writer.signing.TspProfileBasicCredentialWriter;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service(Resource.Codes.TSP_PROFILE_BASIC_CREDENTIAL)
@Slf4j
public class TspProfileBasicCredentialServiceImpl
        implements
            TspProfileBasicCredentialExternalService,
            TspProfileBasicCredentialInternalService {

    private TspProfileRepository tspProfileRepository;
    private TspProfileBasicCredentialRepository credentialRepository;
    private TspProfileBasicCredentialWriter credentialWriter;
    private VaultProfileInternalService vaultProfileService;
    private SecretExternalService secretExternalService;
    private SecretInternalService secretInternalService;
    private UserManagementExternalService userManagementService;
    private CacheEvictor cacheEvictor;

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE_BASIC_CREDENTIAL, action = ResourceAction.LIST,
            parentResource = Resource.TSP_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public List<TspBasicCredentialDto> list(SecuredParentUUID tspProfileUuid) throws NotFoundException {
        TspProfile profile = getTspProfile(tspProfileUuid);
        return credentialRepository
                .findByTspProfileUuid(profile.getUuid())
                .stream()
                .map(c -> TspProfileBasicCredentialMapper.mapToDto(c, resolveUserName(c.getMappedUserUuid())))
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE_BASIC_CREDENTIAL, action = ResourceAction.DETAIL,
            parentResource = Resource.TSP_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public TspBasicCredentialDto get(SecuredParentUUID tspProfileUuid, SecuredUUID uuid) throws NotFoundException {
        TspProfileBasicCredential row = getCredentialScoped(tspProfileUuid, uuid);
        return TspProfileBasicCredentialMapper.mapToDto(row, resolveUserName(row.getMappedUserUuid()));
    }

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE_BASIC_CREDENTIAL, action = ResourceAction.CREATE,
            parentResource = Resource.TSP_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public TspBasicCredentialDto create(SecuredParentUUID tspProfileUuid, TspBasicCredentialCreateRequestDto request)
            throws AlreadyExistException, NotFoundException {
        TspProfile profile = getTspProfile(tspProfileUuid);
        if (profile.getVaultProfileUuid() == null) {
            throw new ValidationException(
                    "A vault profile is required on the TSP profile before adding Basic credentials.");
        }
        if (request.getPassword() == null || request.getPassword().isBlank()) {
            throw new ValidationException("Password is required when creating a Basic credential.");
        }
        UserDetailDto mappedUser = getMappableUser(request.getMappedUserUuid());
        // Preparing checks the caller's permissions, so a refused caller never learns that a username is taken.
        PreparedSecret preparedSecret = prepareSecret(profile, request);
        ensureUsernameAvailable(profile.getUuid(), request.getUsername());

        NewBasicCredential newCredential = new NewBasicCredential(profile.getUuid(), request.getUsername(),
                request.getMappedUserUuid());
        CreatedBasicCredential created = saveWithSecret(newCredential, preparedSecret.secret());
        evictProfileModel(profile);
        secretInternalService.publishOwnedSecretCreationBestEffort(created.secretUuid(), preparedSecret);

        return TspProfileBasicCredentialMapper
                .mapToDto(created.credentialUuid(), request.getUsername(), request.getMappedUserUuid(),
                        mappedUser.getUsername());
    }

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE_BASIC_CREDENTIAL, action = ResourceAction.UPDATE,
            parentResource = Resource.TSP_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public TspBasicCredentialDto update(SecuredParentUUID tspProfileUuid, SecuredUUID uuid,
            TspBasicCredentialUpdateRequestDto request)
            throws AlreadyExistException, AttributeException, ConnectorCommunicationException, NotFoundException {
        TspProfile profile = getTspProfile(tspProfileUuid);
        TspProfileBasicCredential credential = getCredentialScoped(tspProfileUuid, uuid);
        ensureUsernameAvailable(profile.getUuid(), request.getUsername(), credential.getUuid());
        getMappableUser(request.getMappedUserUuid());

        boolean rotate = request.getPassword() != null && !request.getPassword().isBlank();
        boolean usernameChanged = !Objects.equals(credential.getUsername(), request.getUsername());
        if (usernameChanged && !rotate) {
            throw new ValidationException(
                    "Changing the username requires providing a new password so the backing secret can be rotated.");
        }
        if (rotate) {
            rotateVaultSecret(credential.getSecretUuid(), request.getUsername(), request.getPassword());
        }
        credential.setUsername(request.getUsername());
        credential.setMappedUserUuid(request.getMappedUserUuid());
        try {
            credential = credentialWriter.update(credential);
        } catch (DataIntegrityViolationException e) {
            throw usernameTaken(request.getUsername());
        }

        evictProfileModel(profile);
        return TspProfileBasicCredentialMapper.mapToDto(credential, resolveUserName(credential.getMappedUserUuid()));
    }

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE_BASIC_CREDENTIAL, action = ResourceAction.DELETE,
            parentResource = Resource.TSP_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void delete(SecuredParentUUID tspProfileUuid, SecuredUUID uuid)
            throws AttributeException, ConnectorCommunicationException, NotFoundException {
        TspProfile profile = getTspProfile(tspProfileUuid);
        TspProfileBasicCredential credential = getCredentialScoped(tspProfileUuid, uuid);
        deleteOwnedVaultSecret(credential);
        credentialWriter.deleteByUuid(credential.getUuid());
        evictProfileModel(profile);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void deleteSecretsForProfile(UUID tspProfileUuid) {
        List<TspProfileBasicCredential> credentials = credentialRepository.findByTspProfileUuid(tspProfileUuid);
        checkSecretDeletions(credentials);
        for (TspProfileBasicCredential credential : credentials) {
            UUID secretUuid = credential.getSecretUuid();
            try {
                deleteOwnedVaultSecret(credential);
            } catch (AttributeException | ConnectorCommunicationException | ValidationException e) {
                log
                        .warn("Could not delete vault secret {} during TSP profile {} teardown; manual reconciliation may be needed.",
                                secretUuid, tspProfileUuid, e);
            }
        }
    }

    @Override
    @Transactional(readOnly = true)
    public void evictProfileModelForSecret(UUID secretUuid) {
        credentialRepository
                .findBySecretUuid(secretUuid)
                .ifPresent(credential -> evictProfileModel(credential.getTspProfile()));
    }

    private TspProfile getTspProfile(SecuredParentUUID tspProfileUuid) throws NotFoundException {
        return tspProfileRepository
                .findByUuid(SecuredUUID.fromUUID(tspProfileUuid.getValue()))
                .orElseThrow(() -> new NotFoundException("TSP Profile not found: " + tspProfileUuid));
    }

    private TspProfileBasicCredential getCredentialScoped(SecuredParentUUID tspProfileUuid, SecuredUUID uuid)
            throws NotFoundException {
        TspProfileBasicCredential row = credentialRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException("Basic credential not found: " + uuid));
        if (!row.getTspProfileUuid().equals(tspProfileUuid.getValue())) {
            throw new NotFoundException(
                    "Basic credential " + uuid + " does not belong to TSP profile " + tspProfileUuid);
        }
        return row;
    }

    private void ensureUsernameAvailable(UUID tspProfileUuid, String username) throws AlreadyExistException {
        if (credentialRepository.findByTspProfileUuidAndUsername(tspProfileUuid, username).isPresent()) {
            throw usernameTaken(username);
        }
    }

    /**
     * Rejects a username already taken by a different credential on the same profile, BEFORE any vault rotation runs.
     */
    private void ensureUsernameAvailable(UUID tspProfileUuid, String username, UUID excludeCredentialUuid)
            throws AlreadyExistException {
        Optional<TspProfileBasicCredential> existing = credentialRepository
                .findByTspProfileUuidAndUsername(tspProfileUuid, username);
        if (existing.isPresent() && !existing.get().getUuid().equals(excludeCredentialUuid)) {
            throw usernameTaken(username);
        }
    }

    private static AlreadyExistException usernameTaken(String username) {
        return new AlreadyExistException(
                "A Basic credential with username '" + username + "' already exists on this profile.");
    }

    private PreparedSecret prepareSecret(TspProfile profile, TspBasicCredentialCreateRequestDto request)
            throws AlreadyExistException, NotFoundException {
        VaultProfile vaultProfile = resolveVaultProfile(profile.getVaultProfileUuid());
        String secretName = secretNameWithRandomSuffix(profile, request.getUsername());
        BasicAuthSecretContent content = new BasicAuthSecretContent(request.getUsername(), request.getPassword());
        return secretExternalService
                .prepareOwnedSecret(secretName, content,
                        SecuredParentUUID.fromUUID(vaultProfile.getVaultInstanceUuid()), vaultProfile.getUuid());
    }

    private static String secretNameWithRandomSuffix(TspProfile profile, String username) {
        String randomSuffix = UUID.randomUUID().toString().substring(0, 8);
        return "tsp-basic-" + profile.getUuid() + "-" + username + "-" + randomSuffix;
    }

    /** The unique constraint refuses the insert when a concurrent create took the username after the check. */
    private CreatedBasicCredential saveWithSecret(NewBasicCredential newCredential, NewSecret newSecret)
            throws AlreadyExistException {
        try {
            return credentialWriter.create(newCredential, newSecret);
        } catch (DataIntegrityViolationException e) {
            if (isUsernameCollision(e)) {
                throw usernameTaken(newCredential.username());
            }
            throw e;
        }
    }

    private static boolean isUsernameCollision(DataIntegrityViolationException e) {
        return CryptoAssetConstraintTranslator
                .constraintNameOf(e)
                .filter(TspProfileBasicCredential.UNIQUE_USERNAME_CONSTRAINT::equals)
                .isPresent();
    }

    private void rotateVaultSecret(UUID secretUuid, String username, String password)
            throws AttributeException, ConnectorCommunicationException, NotFoundException {
        SecretUpdateRequestDto updateRequest = new SecretUpdateRequestDto();
        updateRequest.setSecret(new BasicAuthSecretContent(username, password));
        try {
            secretExternalService.updateSecret(secretUuid, updateRequest);
        } catch (ConnectorException e) {
            throw vaultUnavailable("rotate", secretUuid.toString(), e);
        }
    }

    /** A refusal after the first secret went would leave the profile in place with some of its secrets deleted. */
    private void checkSecretDeletions(List<TspProfileBasicCredential> credentials) {
        for (TspProfileBasicCredential credential : credentials) {
            try {
                secretExternalService.checkOwnedSecretDeletion(credential.getSecretUuid(), asOwner(credential));
            } catch (NotFoundException e) {
                log
                        .debug("Basic credential secret {} already absent; nothing refuses its delete.",
                                credential.getSecretUuid());
            }
        }
    }

    private void deleteOwnedVaultSecret(TspProfileBasicCredential credential)
            throws AttributeException, ConnectorCommunicationException {
        UUID secretUuid = credential.getSecretUuid();
        try {
            secretExternalService.deleteOwnedSecret(secretUuid, asOwner(credential));
        } catch (NotFoundException e) {
            log.info("Basic credential secret {} already absent in vault; treating delete as idempotent.", secretUuid);
        } catch (ConnectorException e) {
            throw vaultUnavailable("delete", secretUuid.toString(), e);
        }
    }

    private static ObjectRef asOwner(TspProfileBasicCredential credential) {
        return new ObjectRef(Resource.TSP_PROFILE_BASIC_CREDENTIAL, credential.getUuid());
    }

    private ConnectorCommunicationException vaultUnavailable(String operation, String reference,
            ConnectorException cause) {
        log
                .warn("Vault connector unavailable while trying to {} Basic credential secret (ref={})", operation,
                        reference, cause);
        return new ConnectorCommunicationException("The vault connector is currently unavailable.", null);
    }

    private VaultProfile resolveVaultProfile(UUID vaultProfileUuid) {
        if (vaultProfileUuid == null) {
            throw new ValidationException("A vault profile is required when Basic credentials are configured.");
        }
        try {
            return vaultProfileService.getVaultProfileEntity(SecuredUUID.fromUUID(vaultProfileUuid));
        } catch (NotFoundException e) {
            throw new ValidationException("Vault profile does not exist: " + vaultProfileUuid);
        }
    }

    private UserDetailDto getMappableUser(UUID mappedUserUuid) throws NotFoundException {
        UserDetailDto user = userManagementService.getUser(mappedUserUuid.toString());
        if (user == null) {
            throw new NotFoundException("Mapped user does not exist: " + mappedUserUuid);
        }
        if (Boolean.TRUE.equals(user.getSystemUser())) {
            throw new ValidationException(
                    "A Basic credential cannot be mapped to a system user: " + user.getUsername());
        }
        return user;
    }

    private String resolveUserName(UUID mappedUserUuid) {
        try {
            UserDetailDto user = userManagementService.getUser(mappedUserUuid.toString());
            return user != null ? user.getUsername() : null;
        } catch (NotFoundException e) {
            // Best-effort display-name lookup: a mapped user that no longer exists resolves to null.
            return null;
        }
    }

    private void evictProfileModel(TspProfile profile) {
        cacheEvictor.evict(CacheConfig.TSP_PROFILE_CACHE, profile.getUuid());
        cacheEvictor.evict(CacheConfig.TSP_PROFILE_CACHE, profile.getName());
    }

    @Autowired
    public void setTspProfileRepository(TspProfileRepository tspProfileRepository) {
        this.tspProfileRepository = tspProfileRepository;
    }

    @Autowired
    public void setCredentialRepository(TspProfileBasicCredentialRepository credentialRepository) {
        this.credentialRepository = credentialRepository;
    }

    @Autowired
    public void setCredentialWriter(TspProfileBasicCredentialWriter credentialWriter) {
        this.credentialWriter = credentialWriter;
    }

    @Autowired
    public void setVaultProfileService(VaultProfileInternalService vaultProfileService) {
        this.vaultProfileService = vaultProfileService;
    }

    @Autowired
    public void setSecretExternalService(SecretExternalService secretExternalService) {
        this.secretExternalService = secretExternalService;
    }

    @Autowired
    public void setSecretInternalService(SecretInternalService secretInternalService) {
        this.secretInternalService = secretInternalService;
    }

    @Autowired
    public void setUserManagementExternalService(UserManagementExternalService userManagementService) {
        this.userManagementService = userManagementService;
    }

    @Autowired
    public void setCacheEvictor(CacheEvictor cacheEvictor) {
        this.cacheEvictor = cacheEvictor;
    }
}
