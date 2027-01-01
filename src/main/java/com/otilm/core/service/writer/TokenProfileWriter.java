package com.otilm.core.service.writer;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.cryptography.tokenprofile.AddTokenProfileRequestDto;
import com.otilm.api.model.client.cryptography.tokenprofile.EditTokenProfileRequestDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.model.crypto.ImmutableTokenProfileFullModel;
import com.otilm.core.model.crypto.TokenProfileFullModel;
import com.otilm.core.reference.ObjectRef;
import com.otilm.core.reference.ObjectReferenceGuard;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.handler.key.KeyOperationCache;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;

@Writer
public class TokenProfileWriter {

    private final TokenProfileRepository tokenProfileRepository;
    private final TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    private final AttributeEngine attributeEngine;
    private final CommentInternalService commentService;
    private final CryptographicKeyRepository cryptographicKeyRepository;
    private final SigningProfileVersionRepository signingProfileVersionRepository;
    private final EntityManager entityManager;
    private final ComplianceProfileAssociationWriter complianceProfileAssociationWriter;
    private final KeyOperationCache keyOperationCache;
    private final ObjectReferenceGuard referenceGuard;

    // S107: one collaborator per kind of dependent object and per write the profile needs.
    @SuppressWarnings("java:S107")
    public TokenProfileWriter(TokenProfileRepository tokenProfileRepository,
            TokenInstanceReferenceRepository tokenInstanceReferenceRepository, AttributeEngine attributeEngine,
            CommentInternalService commentService, CryptographicKeyRepository cryptographicKeyRepository,
            SigningProfileVersionRepository signingProfileVersionRepository, EntityManager entityManager,
            ComplianceProfileAssociationWriter complianceProfileAssociationWriter, KeyOperationCache keyOperationCache,
            ObjectReferenceGuard referenceGuard) {
        this.tokenProfileRepository = tokenProfileRepository;
        this.tokenInstanceReferenceRepository = tokenInstanceReferenceRepository;
        this.attributeEngine = attributeEngine;
        this.commentService = commentService;
        this.cryptographicKeyRepository = cryptographicKeyRepository;
        this.signingProfileVersionRepository = signingProfileVersionRepository;
        this.entityManager = entityManager;
        this.complianceProfileAssociationWriter = complianceProfileAssociationWriter;
        this.keyOperationCache = keyOperationCache;
        this.referenceGuard = referenceGuard;
    }

    @Transactional(rollbackFor = Exception.class)
    public TokenProfileFullModel create(UUID tokenInstanceUuid, @Sensitive AddTokenProfileRequestDto request)
            throws NotFoundException, AttributeException {
        TokenInstanceReference parent = tokenInstanceReferenceRepository
                .findByUuid(tokenInstanceUuid)
                .orElseThrow(() -> new NotFoundException(TokenInstanceReference.class, tokenInstanceUuid));

        TokenProfile profile = new TokenProfile();
        profile.setName(request.getName());
        profile.setDescription(request.getDescription());
        profile.setEnabled(request.isEnabled());
        profile.setTokenInstanceName(parent.getName());
        profile.setTokenInstanceReference(parent);
        if (request.getUsage() != null) {
            profile.setUsage(request.getUsage());
        }

        profile = tokenProfileRepository.save(profile);

        updateAttributes(profile.getUuid(), parent.getConnectorUuid(), request.getCustomAttributes(),
                request.getAttributes());
        return ImmutableTokenProfileFullModel.from(profile);
    }

    @Transactional(rollbackFor = Exception.class)
    public TokenProfileFullModel update(UUID tokenInstanceUuid, UUID tokenProfileUuid,
            @Sensitive EditTokenProfileRequestDto request) throws NotFoundException, AttributeException {
        TokenProfile profile = findScopedLocked(tokenInstanceUuid, tokenProfileUuid);
        if (request.getDescription() != null) {
            profile.setDescription(request.getDescription());
        }
        if (request.getEnabled() != null) {
            changeEnabled(profile, request.getEnabled());
        }
        if (request.getUsage() != null) {
            profile.setUsage(request.getUsage());
        }
        profile.forgetKeyTypes();
        UUID connectorUuid = profile.getTokenInstanceReference().getConnectorUuid();
        updateAttributes(tokenProfileUuid, connectorUuid, request.getCustomAttributes(), request.getAttributes());
        return ImmutableTokenProfileFullModel.from(profile);
    }

    @Transactional(rollbackFor = Exception.class)
    public void setEnabled(UUID profileUuid, boolean enabled) throws NotFoundException {
        changeEnabled(findLocked(profileUuid), enabled);
    }

    @Transactional(rollbackFor = Exception.class)
    public void setEnabledScoped(UUID parentUuid, UUID profileUuid, boolean enabled) throws NotFoundException {
        changeEnabled(findScopedLocked(parentUuid, profileUuid), enabled);
    }

    @Transactional(rollbackFor = Exception.class)
    public void setUsages(UUID profileUuid, List<KeyUsage> usages) throws NotFoundException {
        changeUsages(findLocked(profileUuid), usages);
    }

    @Transactional(rollbackFor = Exception.class)
    public void setUsagesScoped(UUID parentUuid, UUID profileUuid, List<KeyUsage> usages) throws NotFoundException {
        changeUsages(findScopedLocked(parentUuid, profileUuid), usages);
    }

    private void changeEnabled(TokenProfile profile, boolean enabled) {
        if (!enabled && Boolean.TRUE.equals(profile.getEnabled())) {
            referenceGuard
                    .refuseDisableWhileReferenced(new ObjectRef(Resource.TOKEN_PROFILE, profile.getUuid()),
                            profile.getName());
        }
        profile.setEnabled(enabled);
    }

    private static void changeUsages(TokenProfile profile, List<KeyUsage> usages) {
        profile.setUsage(usages);
        profile.forgetKeyTypes();
    }

    @Transactional(rollbackFor = Exception.class)
    public void deleteScoped(UUID parentUuid, UUID profileUuid) throws NotFoundException {
        delete(findScopedLocked(parentUuid, profileUuid));
    }

    @Transactional(rollbackFor = Exception.class)
    public void deleteUnassociated(UUID profileUuid) throws NotFoundException {
        TokenProfile profile = findLocked(profileUuid);
        if (profile.getTokenInstanceReferenceUuid() != null) {
            throw new ValidationException(ValidationError
                    .create("Token Profile has associated Token Instance. Use the token instance scoped API to delete the Token Profile."));
        }
        delete(profile);
    }

    @Transactional(rollbackFor = Exception.class)
    public void deleteForBulk(UUID profileUuid) throws NotFoundException {
        delete(findLocked(profileUuid));
    }

    private void updateAttributes(UUID profileUuid, UUID connectorUuid, List<RequestAttribute> customAttributes,
            List<RequestAttribute> attributes) throws AttributeException, NotFoundException {
        attributeEngine.updateObjectCustomAttributesContent(Resource.TOKEN_PROFILE, profileUuid, customAttributes);
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.TOKEN_PROFILE, profileUuid)
                        .connector(connectorUuid)
                        .build(), attributes);
        keyOperationCache.forgetAttributesOf(Resource.TOKEN_PROFILE, profileUuid, connectorUuid);
    }

    private TokenProfile findLocked(UUID profileUuid) throws NotFoundException {
        return current(tokenProfileRepository
                .findWithLockByUuid(profileUuid)
                .orElseThrow(() -> new NotFoundException(TokenProfile.class, profileUuid)));
    }

    private TokenProfile findScopedLocked(UUID parentUuid, UUID profileUuid) throws NotFoundException {
        // The locked entity is managed by this transaction; Hibernate persists mutations at commit by dirty checking.
        return current(tokenProfileRepository
                .findWithLockByUuidAndTokenInstanceReferenceUuid(profileUuid, parentUuid)
                .orElseThrow(() -> new NotFoundException(TokenProfile.class, profileUuid)));
    }

    /**
     * The locked profile as its row now stands. With open-in-view the request may have loaded the profile before the
     * lock was taken, and the locked read hands back that same instance with the state it had then. TokenProfile is not
     * {@code @DynamicUpdate}, so a write from it would put back every column changed since.
     */
    private TokenProfile current(TokenProfile locked) {
        entityManager.refresh(locked);
        return locked;
    }

    private void delete(TokenProfile profile) {
        referenceGuard
                .refuseWhileReferenced(new ObjectRef(Resource.TOKEN_PROFILE, profile.getUuid()), profile.getName(),
                        null);
        validateNoDependentObjects(profile);
        // Capture diagnostic data before the flush; a constraint failure aborts the transaction,
        // so the catch path must not depend on further database access.
        String profileName = profile.getName();
        attributeEngine.deleteObjectAttributeContent(Resource.TOKEN_PROFILE, profile.getUuid());
        commentService.removeObjectComments(Resource.TOKEN_PROFILE, profile.getUuid());
        complianceProfileAssociationWriter.deleteAllForObject(Resource.TOKEN_PROFILE, profile.getUuid());
        try {
            tokenProfileRepository.delete(profile);
            // Force the DELETE to execute here; without the flush it runs at commit,
            // outside this try, and a concurrent FK violation would surface as HTTP 500.
            tokenProfileRepository.flush();
        } catch (DataIntegrityViolationException e) {
            throw new ValidationException(ValidationError
                    .create("Cannot delete Token Profile {}: a dependent Key, Signing Profile or EST Profile was created concurrently. Retry to see current dependencies.",
                            profileName));
        }
    }

    private void validateNoDependentObjects(TokenProfile profile) {
        List<String> blockers = new ArrayList<>();
        long keyCount = cryptographicKeyRepository.countByTokenProfileUuid(profile.getUuid());
        if (keyCount > 0) {
            blockers.add(keyCount + " dependent Key(s)");
        }
        List<String> latestVersionNames = signingProfileVersionRepository
                .findSigningProfileNamesUsingTokenProfileInLatestVersion(profile.getUuid());
        if (!latestVersionNames.isEmpty()) {
            blockers.add("dependent Signing Profile(s): " + String.join(", ", latestVersionNames));
        }
        // Superseded versions are retained for audit and cannot be edited, so these references
        // can only be released by deleting the Signing Profile itself.
        List<String> supersededOnlyNames = new ArrayList<>(
                signingProfileVersionRepository.findDistinctSigningProfileNamesByTokenProfileUuid(profile.getUuid()));
        supersededOnlyNames.removeAll(latestVersionNames);
        if (!supersededOnlyNames.isEmpty()) {
            blockers
                    .add("Signing Profile(s) referencing it only in superseded versions (released only by deleting the Signing Profile): "
                            + String.join(", ", supersededOnlyNames));
        }
        if (!blockers.isEmpty()) {
            // Single placeholder: sequential {} substitution would garble the message when the
            // profile name itself contains a literal "{}".
            throw new ValidationException(ValidationError
                    .create("Cannot delete Token Profile {}", profile.getName() + ": " + String.join("; ", blockers)));
        }
    }
}
