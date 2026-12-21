package com.otilm.core.service.writer;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.PlatformException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.ImportOutcome;
import com.otilm.api.model.client.cryptography.key.EditKeyItemDto;
import com.otilm.api.model.client.cryptography.key.EditKeyRequestDto;
import com.otilm.api.model.client.cryptography.key.KeyCompromiseReason;
import com.otilm.api.model.client.cryptography.key.KeyRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.KeyImport;
import com.otilm.core.dao.entity.KeyImportState;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.UniquelyIdentified;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.KeyImportRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.model.crypto.CryptographicKeyBasicModel;
import com.otilm.core.model.crypto.CryptographicKeyFullModel;
import com.otilm.core.model.crypto.CryptographicKeyItemBasicModel;
import com.otilm.core.model.crypto.HandleHolderSummary;
import com.otilm.core.model.crypto.ImmutableCryptographicKeyBasicModel;
import com.otilm.core.model.crypto.ImmutableCryptographicKeyFullModel;
import com.otilm.core.model.crypto.ImportedKeyRegistration;
import com.otilm.core.model.crypto.KeyImportMetadata;
import com.otilm.core.model.crypto.ProviderKeyItem;
import com.otilm.core.model.crypto.PublicKeyHolder;
import com.otilm.core.model.crypto.PublicKeyHolder.Holding;
import com.otilm.core.model.crypto.PublicKeyHolderSummary;
import com.otilm.core.model.crypto.RegisteredKey;
import com.otilm.core.model.crypto.RemoteKeyReference;
import com.otilm.core.model.crypto.TokenInstanceBasicModel;
import com.otilm.core.model.crypto.TokenProfileBasicModel;
import com.otilm.core.model.crypto.TokenProfileFullModel;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CryptographicKeyEventHistoryService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.util.CryptographyUtil;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import static java.util.function.Predicate.not;

@Service
public class CryptographicKeyWriter {

    private static final Logger logger = LoggerFactory.getLogger(CryptographicKeyWriter.class);

    /** The refusal of a key whose name another key has. */
    public static final String NAME_TAKEN = "A key '%s' already exists.";

    /** The refusal of a key whose public key another key holds. */
    public static final String KEY_ALREADY_HELD = "A key with the same public key already exists.";

    /** The refusal of an import into a public-key-only record that is no longer active. */
    private static final String KEY_CHANGED = "Key %s changed meanwhile. Try again.";

    /** An onboarded key may come from outside the platform, so Core withholds export from it. */
    private static final boolean ONBOARDED_EXPORTABLE = false;

    /** Enabling a key requires its own permission, so an onboarded key starts disabled, as an imported one does. */
    private static final boolean ONBOARDED_ENABLED = false;

    public static final String KEY_NOT_ACTIVE = "A key with the same public key exists but is not active, so the key cannot be imported into it.";

    private final CryptographicKeyRepository cryptographicKeyRepository;
    private final CryptographicKeyItemRepository cryptographicKeyItemRepository;
    private final TokenProfileRepository tokenProfileRepository;
    private final ResourceObjectAssociationService objectAssociationService;
    private final AttributeEngine attributeEngine;
    private final EntityManager entityManager;
    private final CertificateRepository certificateRepository;
    private final CommentWriter commentWriter;
    private final CryptographicKeyEventHistoryService keyEventHistoryService;
    private final CertificateInternalService certificateService;
    private final KeyImportRepository keyImportRepository;
    private final ComplianceProfileAssociationWriter complianceProfileAssociationWriter;

    public CryptographicKeyWriter(CryptographicKeyRepository cryptographicKeyRepository,
            CryptographicKeyItemRepository cryptographicKeyItemRepository,
            TokenProfileRepository tokenProfileRepository, ResourceObjectAssociationService objectAssociationService,
            AttributeEngine attributeEngine, EntityManager entityManager, CertificateRepository certificateRepository,
            CommentWriter commentWriter, CryptographicKeyEventHistoryService keyEventHistoryService,
            @Lazy CertificateInternalService certificateService, KeyImportRepository keyImportRepository,
            ComplianceProfileAssociationWriter complianceProfileAssociationWriter) {
        this.cryptographicKeyRepository = cryptographicKeyRepository;
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
        this.tokenProfileRepository = tokenProfileRepository;
        this.objectAssociationService = objectAssociationService;
        this.attributeEngine = attributeEngine;
        this.entityManager = entityManager;
        this.certificateRepository = certificateRepository;
        this.commentWriter = commentWriter;
        this.keyEventHistoryService = keyEventHistoryService;
        this.certificateService = certificateService;
        this.keyImportRepository = keyImportRepository;
        this.complianceProfileAssociationWriter = complianceProfileAssociationWriter;
    }

    /**
     * Creates a parent key and all its items, metadata, creation history, and matching certificate associations. All
     * changes are committed together and rolled back if any step fails.
     *
     * @param request request supplying the key's name and description
     * @param tokenProfile profile associated with the key and supplying usages; may be null for discovery
     * @param tokenInstance token instance containing the key
     * @param items non-null list of provider items to persist
     * @param isDiscovered whether the items were discovered rather than created
     * @param enabled initial enabled state of all items
     * @return immutable basic model of the saved parent key
     * @throws AttributeException if any item's metadata cannot be stored
     */
    @Transactional(rollbackFor = Exception.class)
    public CryptographicKeyBasicModel createKeyWithItems(KeyRequestDto request, TokenProfileBasicModel tokenProfile,
            TokenInstanceBasicModel tokenInstance, List<ProviderKeyItem> items, boolean isDiscovered, boolean enabled)
            throws AttributeException {
        UUID tokenProfileUuid = tokenProfile == null ? null : tokenProfile.uuid();
        CryptographicKeyBasicModel savedKey = save(request.getName(), request.getDescription(), tokenProfileUuid,
                tokenInstance.uuid(), privateKeyHandleDigestOf(items));
        // Core owns the permission: nothing reported by a connector may grant it, whatever the request states.
        boolean exportable = !isDiscovered && Boolean.TRUE.equals(request.getExportable());
        KeyItemOrigin origin = creationOrigin(tokenProfile, tokenInstance, isDiscovered);
        for (ProviderKeyItem item : items) {
            createKeyContent(tokenProfile, tokenInstance, item, savedKey, enabled, exportable, origin);
        }
        return savedKey;
    }

    /**
     * Registers an onboarded key pair as a key of its own, owned by the caller, with the custom attributes the
     * onboarding states, and links it to the certificates carrying its public key. An unsettled import may yet register
     * or destroy the key pair, so its attempt is locked and refuses the onboarding.
     *
     * @param spkiFingerprint the fingerprint of the key pair's public key, or null for a private key alone
     * @param items the key pair's items, as the connector listed them
     * @param keyAttributes the key's Key Attributes, well formed and with stored definitions; empty for none
     * @param customAttributes the key's custom attributes, validated already, or {@code null} for none
     * @param customAttributePermissions permissions applied to the custom attributes, resolved before the transaction
     * since resolving them may ask the policy engine
     * @return the onboarded key, or nothing while an unsettled import may hold the key pair
     * @throws AttributeException if storing an item's metadata, the Key Attributes or the custom attributes fails
     * @throws NotFoundException if a custom attribute's definition no longer exists
     */
    @Transactional(rollbackFor = Exception.class)
    public Optional<CryptographicKeyBasicModel> onboardUnlessImporting(String name, TokenProfileFullModel profile,
            String spkiFingerprint, List<ProviderKeyItem> items, List<RequestAttribute> keyAttributes,
            List<RequestAttribute> customAttributes, SecurityResourceFilter customAttributePermissions)
            throws AttributeException, NotFoundException {
        if (!lockUnsettledImportsThatMayHold(spkiFingerprint, profile.tokenInstanceReferenceUuid()).isEmpty()) {
            return Optional.empty();
        }
        CryptographicKeyBasicModel key = save(name, null, profile.uuid(), profile.tokenInstanceReferenceUuid(),
                privateKeyHandleDigestOf(items));
        KeyItemOrigin origin = onboardingOrigin(profile);
        for (ProviderKeyItem item : items) {
            createKeyContent(profile, profile.tokenInstance(), item, key, ONBOARDED_ENABLED, ONBOARDED_EXPORTABLE,
                    origin);
        }
        storeKeyAttributes(profile, key.uuid(), keyAttributes);
        if (customAttributes != null) {
            attributeEngine
                    .updateObjectCustomAttributesContent(Resource.CRYPTOGRAPHIC_KEY, key.uuid(), customAttributes,
                            customAttributePermissions);
        }
        objectAssociationService.setOwnerFromProfile(Resource.CRYPTOGRAPHIC_KEY, key.uuid());
        failIfAKeyWasRegisteredMeanwhile();
        return Optional.of(key);
    }

    /**
     * Onboards a key pair into the public-key-only record that holds its public key, which the caller was shown to be
     * allowed to update. The record gains the token profile and the private key, as when an import adopts it. An
     * unsettled import may yet register or destroy the key pair, so its attempt is locked and refuses the onboarding.
     *
     * @param recordUuid UUID of the record
     * @param spkiFingerprint the fingerprint of the key pair's public key
     * @param items the key pair's items, as the connector listed them
     * @param keyAttributes the record's Key Attributes, well formed and with stored definitions; empty for none
     * @return the record, or nothing while an unsettled import holds its public key
     * @throws ValidationException when the record gained a token or a private key meanwhile, or is no longer active
     * @throws AttributeException if storing an item's metadata or the Key Attributes fails
     */
    @Transactional(rollbackFor = Exception.class)
    public Optional<CryptographicKeyBasicModel> onboardIntoRecordUnlessImporting(UUID recordUuid,
            TokenProfileFullModel profile, String spkiFingerprint, List<ProviderKeyItem> items,
            List<RequestAttribute> keyAttributes) throws AttributeException {
        if (!lockUnsettledImportsOf(spkiFingerprint).isEmpty()) {
            return Optional.empty();
        }
        CryptographicKey publicKeyRecord = lockAdoptableRecord(recordUuid);
        CryptographicKeyBasicModel key = joinRecord(publicKeyRecord, profile, items, ONBOARDED_ENABLED,
                ONBOARDED_EXPORTABLE, onboardingOrigin(profile));
        storeKeyAttributes(profile, key.uuid(), keyAttributes);
        failIfAKeyWasRegisteredMeanwhile();
        return Optional.of(key);
    }

    private void storeKeyAttributes(TokenProfileFullModel profile, UUID keyUuid, List<RequestAttribute> keyAttributes)
            throws AttributeException {
        if (keyAttributes.isEmpty()) {
            return;
        }
        attributeEngine
                .updateObjectReportedDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CRYPTOGRAPHIC_KEY, keyUuid)
                        .connector(profile.connectorUuid())
                        .build(), keyAttributes);
    }

    /**
     * Flushes the writes through a repository. A unique fingerprint or handle digest that a key registered meanwhile
     * holds then fails here as a data integrity violation.
     */
    private void failIfAKeyWasRegisteredMeanwhile() {
        cryptographicKeyRepository.flush();
    }

    private static KeyItemOrigin onboardingOrigin(TokenProfileFullModel profile) {
        return new KeyItemOrigin(KeyEvent.ONBOARD, "Key Onboarded to Token Profile " + profile.name()
                + " from Token Instance " + profile.tokenInstance().name(), null);
    }

    /**
     * The unsettled import attempts that may hold the key pair, locked until the transaction ends. A private key alone
     * has no public key to match an attempt by, so every key-pair import on its token may hold it.
     */
    private List<KeyImport> lockUnsettledImportsThatMayHold(String spkiFingerprint, UUID tokenInstanceUuid) {
        if (spkiFingerprint == null) {
            return keyImportRepository
                    .findForUpdateByTokenInstanceUuidAndSpkiFingerprintIsNotNullAndStateIn(tokenInstanceUuid,
                            KeyImportState.UNSETTLED);
        }
        return lockUnsettledImportsOf(spkiFingerprint);
    }

    /** The unsettled import attempts holding the public key, locked until the transaction ends. */
    private List<KeyImport> lockUnsettledImportsOf(String spkiFingerprint) {
        return keyImportRepository.findForUpdateBySpkiFingerprintAndStateIn(spkiFingerprint, KeyImportState.UNSETTLED);
    }

    private static KeyItemOrigin creationOrigin(TokenProfileBasicModel tokenProfile,
            TokenInstanceBasicModel tokenInstance, boolean isDiscovered) {
        if (isDiscovered) {
            return new KeyItemOrigin(KeyEvent.CREATE, "Key Discovered from Token Instance " + tokenInstance.name(),
                    null);
        }
        assert tokenProfile != null;
        return new KeyItemOrigin(KeyEvent.CREATE,
                "Key Created from Token Profile " + tokenProfile.name() + " on Token Instance " + tokenInstance.name(),
                null);
    }

    /**
     * Registers an imported key: as a key of its own, or by adopting the public-key-only record that holds its public
     * key, which the registration was told its requester may update. The adopted record gains the token profile and the
     * private key, and keeps its certificates. Whose it is, its groups, its custom attributes, its name and its
     * description stay as they are. A key of its own is owned by the requester, and registered with the name,
     * description, groups and custom attributes the import states. A secret key has no public key, so it is always a
     * key of its own, and no certificate is linked to it. A quarantined key's items are registered deactivated, except
     * an adopted public key, which keeps its state.
     *
     * @return the registered key, and whether it is a key of its own or the record the import adopted
     * @throws ValidationException when the platform holds the public key otherwise than as a public-key-only record, or
     * another key has the name of a key of its own
     * @throws UncheckedRecordException when a public-key-only record holds the public key that the registration was not
     * told its requester may update
     * @throws NotFoundException when a group no longer exists
     */
    @Transactional(rollbackFor = Exception.class)
    public RegisteredKey registerImportedKey(ImportedKeyRegistration registration)
            throws AttributeException, NotFoundException {
        // A lookup by a null fingerprint would match every item that has none.
        Optional<CryptographicKeyItem> held = registration.spkiFingerprint() == null
                ? Optional.empty()
                : cryptographicKeyItemRepository.findByFingerprint(registration.spkiFingerprint());
        RegisteredKey registered = held.isPresent()
                ? new RegisteredKey(adoptPublicKeyRecord(held.get().getKeyUuid(), registration), ImportOutcome.ADOPTED)
                : new RegisteredKey(registerNewImportedKey(registration), ImportOutcome.CREATED);
        // The unique fingerprint is the last guard against a key registered meanwhile; flushing through the
        // repository reports it as a data integrity violation.
        cryptographicKeyItemRepository.flush();
        return registered;
    }

    /**
     * The name was checked before the connector was asked, so a key registered under it since, a connector round trip
     * ago, refuses the new key.
     */
    private UUID registerNewImportedKey(ImportedKeyRegistration registration)
            throws AttributeException, NotFoundException {
        TokenProfileFullModel profile = registration.profile();
        KeyImportMetadata metadata = registration.metadata();
        if (cryptographicKeyRepository.existsByName(metadata.name())) {
            throw new ValidationException(ValidationError.create(NAME_TAKEN.formatted(metadata.name())));
        }
        CryptographicKeyBasicModel key = save(metadata.name(), metadata.description(), profile.uuid(),
                profile.tokenInstanceReferenceUuid(), privateKeyHandleDigestOf(registration.items()));
        KeyItemOrigin origin = importOrigin(profile, registration.keyReference(), registration.quarantined());
        for (ProviderKeyItem item : registration.items()) {
            createKeyContent(profile, profile.tokenInstance(), item, key, false, registration.exportable(), origin);
        }
        NameAndUuidDto owner = registration.owner();
        objectAssociationService
                .setOwner(Resource.CRYPTOGRAPHIC_KEY, key.uuid(), UUID.fromString(owner.getUuid()), owner.getName());
        for (UUID groupUuid : metadata.groupUuids()) {
            objectAssociationService.addGroup(Resource.CRYPTOGRAPHIC_KEY, key.uuid(), groupUuid);
        }
        List<RequestAttribute> customAttributes = metadata.customAttributes();
        if (customAttributes != null) {
            attributeEngine
                    .updateObjectCustomAttributesContent(Resource.CRYPTOGRAPHIC_KEY, key.uuid(), customAttributes);
        }
        return key.uuid();
    }

    /**
     * The active public-key-only record that holds the public key, which a registration of the imported key may adopt.
     * A key that holds the public key otherwise is left to the registration, which refuses it under its lock.
     *
     * @return the record, or nothing when no such record holds the public key
     */
    @Transactional
    public Optional<UUID> adoptableRecord(String spkiFingerprint) {
        return publicKeyItem(spkiFingerprint)
                .map(CryptographicKeyItem::getKey)
                .filter(holder -> holder.isPublicKeyOnly() && holder.isActive())
                .map(CryptographicKey::getUuid);
    }

    /**
     * The key holding the public key an import brings: a key of its own, which holds the private key too, a
     * public-key-only record the import may adopt, or a key a token holds the public key in without its private key.
     *
     * @return the key, or nothing for a public key the platform does not hold
     * @throws ValidationException when the key is no longer active
     */
    @Transactional
    public Optional<PublicKeyHolder> publicKeyHolder(String spkiFingerprint) {
        Optional<CryptographicKeyItem> held = publicKeyItem(spkiFingerprint);
        held.ifPresent(publicKey -> requireActive(publicKey.getKey()));
        return held.map(CryptographicKeyWriter::toHolder);
    }

    /** The keys holding the public keys, in any state, by the fingerprint of the public key each holds. */
    @Transactional(readOnly = true)
    public Map<String, PublicKeyHolderSummary> holdersOf(Collection<String> spkiFingerprints) {
        if (spkiFingerprints.isEmpty()) {
            return Map.of();
        }
        return cryptographicKeyRepository
                .findWithAllItemsByItemFingerprintIn(spkiFingerprints)
                .stream()
                .flatMap(holder -> holder.getItems().stream())
                .filter(item -> item.getFingerprint() != null && spkiFingerprints.contains(item.getFingerprint()))
                .collect(Collectors
                        .toMap(CryptographicKeyItem::getFingerprint, CryptographicKeyWriter::toHolderSummary));
    }

    /** The keys on the token instance that hold the given private key handles, in any state, by handle digest. */
    @Transactional(readOnly = true)
    public Map<String, HandleHolderSummary> holdersOfHandles(UUID tokenInstanceUuid, Collection<String> handleDigests) {
        if (handleDigests.isEmpty()) {
            return Map.of();
        }
        return cryptographicKeyRepository
                .findWithAllItemsByTokenInstanceAndHandleDigestIn(tokenInstanceUuid, handleDigests)
                .stream()
                .collect(Collectors
                        .toMap(CryptographicKey::getHandleDigest, CryptographicKeyWriter::toHandleHolderSummary));
    }

    private static HandleHolderSummary toHandleHolderSummary(CryptographicKey holder) {
        CryptographicKeyItem privateKey = itemOfType(holder, KeyType.PRIVATE_KEY)
                .orElseThrow(() -> new IllegalStateException("A key holding a handle holds no private key"));
        String publicKeyFingerprint = itemOfType(holder, KeyType.PUBLIC_KEY)
                .map(CryptographicKeyItem::getFingerprint)
                .orElse(null);
        return new HandleHolderSummary(holder.getUuid(), holder.getName(), holder.getTokenInstanceReferenceUuid(),
                privateKey.getKeyAlgorithm(), privateKey.getParameterSet(), privateKey.getLength(),
                publicKeyFingerprint, holder.isActive());
    }

    private static Optional<CryptographicKeyItem> itemOfType(CryptographicKey key, KeyType type) {
        return key.getItems().stream().filter(item -> item.getType() == type).findFirst();
    }

    private static PublicKeyHolderSummary toHolderSummary(CryptographicKeyItem publicKey) {
        CryptographicKey holder = publicKey.getKey();
        return new PublicKeyHolderSummary(holder.getUuid(), holder.getName(), holder.getTokenInstanceReferenceUuid(),
                holdingOf(holder), holder.isActive());
    }

    private static PublicKeyHolder toHolder(CryptographicKeyItem publicKey) {
        CryptographicKey holder = publicKey.getKey();
        return new PublicKeyHolder(ImmutableCryptographicKeyFullModel.from(holder), publicKey.getUuid(),
                holdingOf(holder));
    }

    private static Holding holdingOf(CryptographicKey holder) {
        if (holder.isPublicKeyOnly()) {
            return Holding.PUBLIC_KEY_ONLY;
        }
        return holder.holdsPrivateKey() ? Holding.KEY_PAIR : Holding.PUBLIC_KEY_IN_TOKEN;
    }

    /**
     * The item that is the public key, with its key read afresh: an earlier read in the request may have left an older
     * copy.
     */
    private Optional<CryptographicKeyItem> publicKeyItem(String spkiFingerprint) {
        Optional<CryptographicKeyItem> held = cryptographicKeyItemRepository.findByFingerprint(spkiFingerprint);
        held.ifPresent(item -> entityManager.refresh(item.getKey()));
        return held;
    }

    /**
     * Adopts the record read afresh under its lock, and under the locks of its items, since an operator changes an item
     * under the item's own lock; a record that gained a token or a private key, or is no longer active, is refused, and
     * so is one the registration was not told its requester may update.
     */
    private UUID adoptPublicKeyRecord(UUID recordUuid, ImportedKeyRegistration registration) throws AttributeException {
        CryptographicKey adopted = lockAdoptableRecord(recordUuid);
        if (!recordUuid.equals(registration.adoptableRecord())) {
            throw new UncheckedRecordException();
        }
        TokenProfileFullModel profile = registration.profile();
        KeyItemOrigin origin = importOrigin(profile, registration.keyReference(), registration.quarantined());
        joinRecord(adopted, profile, registration.items(), false, registration.exportable(), origin);
        return adopted.getUuid();
    }

    /** The public-key-only record read afresh under its lock and the locks of its items, refused unless adoptable. */
    private CryptographicKey lockAdoptableRecord(UUID recordUuid) {
        CryptographicKey publicKeyRecord = cryptographicKeyRepository
                .findForUpdateByUuid(recordUuid)
                .orElseThrow(() -> new ValidationException(ValidationError.create(KEY_ALREADY_HELD)));
        entityManager.refresh(publicKeyRecord);
        publicKeyRecord.getItems().forEach(item -> entityManager.refresh(item, LockModeType.PESSIMISTIC_WRITE));
        requireAdoptable(publicKeyRecord);
        return publicKeyRecord;
    }

    /**
     * Gives the record the token profile and the key pair's other items; its public key gains the token's reference to
     * it and the profile's usages.
     */
    private CryptographicKeyBasicModel joinRecord(CryptographicKey publicKeyRecord, TokenProfileFullModel profile,
            List<ProviderKeyItem> items, boolean enabled, boolean exportable, KeyItemOrigin origin)
            throws AttributeException {
        CryptographicKeyItem publicKey = publicKeyRecord.solePublicKeyItem();
        publicKeyRecord.setTokenProfileUuid(profile.uuid());
        publicKeyRecord.setTokenInstanceReferenceUuid(profile.tokenInstanceReferenceUuid());
        publicKeyRecord.setHandleDigest(privateKeyHandleDigestOf(items));
        CryptographicKeyBasicModel key = ImmutableCryptographicKeyBasicModel.from(publicKeyRecord);
        for (ProviderKeyItem item : items) {
            if (item.type() == KeyType.PUBLIC_KEY) {
                adoptPublicKeyItem(publicKey, item, profile, key, origin);
            } else {
                createKeyContent(profile, profile.tokenInstance(), item, key, enabled, exportable, origin);
            }
        }
        return key;
    }

    /**
     * Locks the key and reads it afresh, refusing one that no longer has the token the caller read: an import adopted
     * it meanwhile, so what the caller decided about destroying its items through a token no longer holds.
     */
    private void requireTokenAsRead(CryptographicKeyBasicModel keyRead) {
        cryptographicKeyRepository.findForUpdateByUuid(keyRead.uuid()).ifPresent(locked -> {
            entityManager.refresh(locked);
            if (!Objects.equals(locked.getTokenInstanceReferenceUuid(), keyRead.tokenInstanceReferenceUuid())) {
                throw new ValidationException(ValidationError.create(KEY_CHANGED.formatted(keyRead.uuid())));
            }
        });
    }

    private static void requireAdoptable(CryptographicKey held) {
        requireActive(held);
        if (!held.isPublicKeyOnly()) {
            throw new ValidationException(ValidationError.create(KEY_ALREADY_HELD));
        }
    }

    private static void requireActive(CryptographicKey held) {
        if (!held.isActive()) {
            throw new ValidationException(ValidationError.create(KEY_NOT_ACTIVE));
        }
    }

    private void adoptPublicKeyItem(CryptographicKeyItem publicKey, ProviderKeyItem item, TokenProfileFullModel profile,
            CryptographicKeyBasicModel key, KeyItemOrigin origin) throws AttributeException {
        if (item.reference() instanceof RemoteKeyReference.MetadataReference(List<MetadataAttribute> keyMeta)) {
            publicKey.setKeyMeta(keyMeta);
        }
        publicKey.setUsage(usagesFor(profile, KeyType.PUBLIC_KEY, publicKey.getKeyAlgorithm()));
        keyEventHistoryService
                .addEventHistory(origin.event(), origin.status(), origin.historyMessage(), null, publicKey.getUuid());
        storeItemMetadata(item, publicKey.getUuid(), profile.tokenInstance(), key);
        certificateService.updateCertificateKeys(key.uuid(), publicKey.getFingerprint());
    }

    private static KeyItemOrigin importOrigin(TokenProfileFullModel profile, UUID keyReference, boolean quarantined) {
        String imported = "Key Imported to Token Profile " + profile.name() + " on Token Instance "
                + profile.tokenInstance().name();
        return quarantined
                ? new KeyItemOrigin(KeyEvent.IMPORT,
                        imported + " without confirmation; the connector refused to destroy it", keyReference,
                        KeyState.DEACTIVATED, KeyEventStatus.FAILED)
                : new KeyItemOrigin(KeyEvent.IMPORT, imported, keyReference);
    }

    /** Only the halves Core would ever hand out carry the permission; a public key is readable regardless. */
    private static boolean holdsPrivateMaterial(KeyType type) {
        return type == KeyType.PRIVATE_KEY || type == KeyType.SECRET_KEY;
    }

    private void createKeyContent(TokenProfileBasicModel tokenProfile, TokenInstanceBasicModel tokenInstance,
            ProviderKeyItem item, CryptographicKeyBasicModel cryptographicKey, boolean enabled, boolean exportable,
            KeyItemOrigin origin) throws AttributeException {
        logger.atDebug().addArgument(cryptographicKey::toIdentifierString).log("Creating the Key Content for {}");
        CryptographicKeyItem keyItem = new CryptographicKeyItem();
        keyItem.setName(item.name());
        keyItem.setKeyUuid(cryptographicKey.uuid());
        keyItem.setType(item.type());
        keyItem.setKeyAlgorithm(item.algorithm());
        if (item.material() != null) {
            keyItem.setKeyData(item.material().serializedValue());
            keyItem.setFormat(item.material().format());
        }
        String fingerprint = CryptographyUtil.calculateKeyFingerprint(item.material());
        keyItem.setFingerprint(fingerprint);

        keyItem.setParameterSet(item.parameterSet());
        keyItem.setLength(item.length());
        if (item.reference() instanceof RemoteKeyReference.UuidReference(UUID uuid)) {
            keyItem.setKeyReferenceUuid(uuid);
        } else if (item.reference() instanceof RemoteKeyReference.MetadataReference(List<MetadataAttribute> keyMeta)) {
            keyItem.setKeyMeta(keyMeta);
        }
        if (origin.keyReference() != null && holdsPrivateMaterial(item.type())) {
            keyItem.setKeyReferenceUuid(origin.keyReference());
        }
        keyItem.setState(origin.state());
        keyItem.setEnabled(enabled);
        keyItem.setExportable(exportable && holdsPrivateMaterial(item.type()));
        if (tokenProfile != null) {
            keyItem.setUsage(usagesFor(tokenProfile, item.type(), item.algorithm()));
        }

        // The history names the item as an entity, so the ordered batch inserts put the item's row before its history's
        // even when an earlier history row of the same flush, such as an adopted public key's, came first.
        CryptographicKeyItem saved = cryptographicKeyItemRepository.save(keyItem);
        keyEventHistoryService.addEventHistory(origin.event(), origin.status(), origin.historyMessage(), null, saved);
        storeItemMetadata(item, saved.getUuid(), tokenInstance, cryptographicKey);
        if (item.type().equals(KeyType.PUBLIC_KEY)) {
            certificateService.updateCertificateKeys(cryptographicKey.uuid(), keyItem.getFingerprint());
        }
    }

    /** The profile's usages the key type and algorithm may carry. */
    private static List<KeyUsage> usagesFor(TokenProfileBasicModel tokenProfile, KeyType type, KeyAlgorithm algorithm) {
        return tokenProfile
                .usages()
                .stream()
                .filter(not(CryptographyUtil.getForbiddenUsages(type, algorithm)::contains))
                .toList();
    }

    private void storeItemMetadata(ProviderKeyItem item, UUID keyItemUuid, TokenInstanceBasicModel tokenInstance,
            CryptographicKeyBasicModel cryptographicKey) throws AttributeException {
        attributeEngine
                .updateMetadataAttributes(item.metadata(),
                        ObjectAttributeContentInfo
                                .builder(Resource.CRYPTOGRAPHIC_KEY, keyItemUuid)
                                .connector(tokenInstance.connectorUuid())
                                .source(Resource.CRYPTOGRAPHIC_KEY, cryptographicKey.uuid())
                                .sourceName(cryptographicKey.name())
                                .build());
    }

    /**
     * Deletes a local key and its associations in one transaction.
     *
     * <p>
     * Certificate references are cleared, and key and item attributes, owner/group and compliance profile associations,
     * and key comments are removed. JPA deletion cascades from the key to its items and their event histories.
     *
     * @param key model identifying the parent key to delete
     */
    @Transactional
    public void deleteKeyWithAssociations(CryptographicKeyBasicModel key) {
        removeKeyWithAssociations(key.uuid());
    }

    /**
     * Deletes a local key the caller read, with its remaining items and its associations, in one transaction. An item
     * the caller did not read was added since, by an import adopting the key, so the deletion stops rather than take
     * that item along.
     *
     * @param key model identifying the parent key to delete
     * @param itemsRead the key's items as the caller read them
     * @throws ValidationException when the key holds an item the caller did not read
     */
    @Transactional
    public void deleteKeyWithAssociations(CryptographicKeyBasicModel key, Set<UUID> itemsRead) {
        Optional<CryptographicKey> locked = cryptographicKeyRepository.findForUpdateByUuid(key.uuid());
        if (locked.isPresent()) {
            entityManager.refresh(locked.get());
            boolean added = locked.get().getItems().stream().anyMatch(item -> !itemsRead.contains(item.getUuid()));
            if (added) {
                throw new ValidationException(ValidationError.create(KEY_CHANGED.formatted(key.uuid())));
            }
        }
        removeKeyWithAssociations(key.uuid());
    }

    /**
     * Deletes a key the caller judged removable from the inventory, unless its items changed since the caller read
     * them. The items are read afresh under their locks, since an operator compromises or destroys an item under the
     * item's own lock, and a key compromised meanwhile must stay in the inventory.
     *
     * @param key model identifying the key to delete
     * @param itemStatesRead the state of each of the key's items as the caller read it
     * @throws ValidationException when an item was added, removed or changed its state since
     */
    @Transactional
    public void removeFromInventoryAsRead(CryptographicKeyBasicModel key, Map<UUID, KeyState> itemStatesRead) {
        Optional<CryptographicKey> locked = cryptographicKeyRepository.findForUpdateByUuid(key.uuid());
        if (locked.isEmpty()) {
            return;
        }
        entityManager.refresh(locked.get());
        locked.get().getItems().forEach(item -> entityManager.refresh(item, LockModeType.PESSIMISTIC_WRITE));
        Map<UUID, KeyState> itemStates = locked
                .get()
                .getItems()
                .stream()
                .collect(Collectors.toMap(UniquelyIdentified::getUuid, CryptographicKeyItem::getState));
        if (!itemStates.equals(itemStatesRead)) {
            throw new ValidationException(ValidationError.create(KEY_CHANGED.formatted(key.uuid())));
        }
        removeKeyWithAssociations(key.uuid());
    }

    private void removeKeyWithAssociations(UUID keyUuid) {
        List<UUID> itemUuids = cryptographicKeyItemRepository
                .findByKeyUuidIn(List.of(keyUuid))
                .stream()
                .map(UniquelyIdentified::getUuid)
                .toList();
        certificateRepository.clearKeyAssociations(keyUuid);
        certificateRepository.clearAltKeyAssociations(keyUuid);
        attributeEngine.bulkDeleteObjectAttributeContent(Resource.CRYPTOGRAPHIC_KEY, itemUuids);
        attributeEngine.deleteObjectAttributeContent(Resource.CRYPTOGRAPHIC_KEY, keyUuid);
        objectAssociationService.removeObjectAssociations(Resource.CRYPTOGRAPHIC_KEY, keyUuid);
        commentWriter.deleteAllForObject(Resource.CRYPTOGRAPHIC_KEY, keyUuid);
        complianceProfileAssociationWriter.deleteAllForObjects(Resource.CRYPTOGRAPHIC_KEY_ITEM, itemUuids);
        complianceProfileAssociationWriter.deleteAllForObject(Resource.CRYPTOGRAPHIC_KEY, keyUuid);
        cryptographicKeyRepository.deleteById(keyUuid);
    }

    /**
     * Deletes a parent and its associations only if no key items remain. Missing parents are ignored.
     *
     * @param key model identifying the parent key to check
     */
    @Transactional
    public void deleteKeyIfEmpty(CryptographicKeyBasicModel key) {
        Optional<CryptographicKey> lockedKey = cryptographicKeyRepository.findForUpdateByUuid(key.uuid());
        if (lockedKey.isPresent() && !cryptographicKeyItemRepository.existsByKeyUuid(key.uuid())) {
            // Association deletion must not leave references to removed entities in the persistence context.
            lockedKey.get().setOwner(null);
            lockedKey.get().getGroups().clear();
            deleteKeyWithAssociations(key);
        }
    }

    /**
     * Deletes selected local key items and their attributes, compliance profile associations and history. Parents left
     * without items are deleted with their certificate references, attributes, owner/group and compliance profile
     * associations, and comments. All changes commit or roll back together; parents with remaining items are preserved.
     * Parent rows are locked in UUID order before loading items so concurrent sibling deletions cannot both leave the
     * parent behind.
     *
     * @param keyItemUuids non-null list of item UUIDs to delete; missing items are ignored
     * @param parentsRead the parents as the caller read them, locked to serialize concurrent sibling deletions; must
     * contain the parent of every selected item
     * @return number of existing items deleted, counting duplicate UUIDs only once
     * @throws ValidationException when a parent gained a token since the caller read it
     */
    @Transactional
    public int deleteKeyItemsWithAssociations(List<UUID> keyItemUuids,
            List<? extends CryptographicKeyBasicModel> parentsRead) {
        if (keyItemUuids.isEmpty()) {
            return 0;
        }
        parentsRead
                .stream()
                .sorted(Comparator.comparing(CryptographicKeyBasicModel::uuid))
                .forEach(this::requireTokenAsRead);
        List<CryptographicKeyItem> keyItems = cryptographicKeyItemRepository.findByUuidIn(keyItemUuids);
        if (keyItems.isEmpty()) {
            return 0;
        }

        List<UUID> emptyKeyUuids = new ArrayList<>();
        for (CryptographicKeyItem keyItem : keyItems) {
            CryptographicKey key = keyItem.getKey();
            key.getItems().remove(keyItem);
            if (keyItem.getType() == KeyType.PRIVATE_KEY) {
                key.setHandleDigest(null);
            }
            if (key.getItems().isEmpty()) {
                key.setOwner(null);
                key.getGroups().clear();
                emptyKeyUuids.add(key.getUuid());
            }
        }

        List<UUID> existingItemUuids = keyItems.stream().map(UniquelyIdentified::getUuid).toList();
        attributeEngine.bulkDeleteObjectAttributeContent(Resource.CRYPTOGRAPHIC_KEY, existingItemUuids);
        complianceProfileAssociationWriter.deleteAllForObjects(Resource.CRYPTOGRAPHIC_KEY_ITEM, existingItemUuids);
        cryptographicKeyItemRepository.deleteAll(keyItems);

        if (!emptyKeyUuids.isEmpty()) {
            certificateRepository.clearKeyAssociationsIn(emptyKeyUuids);
            certificateRepository.clearAltKeyAssociationsIn(emptyKeyUuids);
            attributeEngine.bulkDeleteObjectAttributeContent(Resource.CRYPTOGRAPHIC_KEY, emptyKeyUuids);
            objectAssociationService.bulkRemoveObjectAssociations(Resource.CRYPTOGRAPHIC_KEY, emptyKeyUuids);
            commentWriter.deleteAllForObjects(Resource.CRYPTOGRAPHIC_KEY, emptyKeyUuids);
            complianceProfileAssociationWriter.deleteAllForObjects(Resource.CRYPTOGRAPHIC_KEY, emptyKeyUuids);
            cryptographicKeyRepository.deleteAllById(emptyKeyUuids);
        }
        return keyItems.size();
    }

    /**
     * Deletes a local key item with its attribute links, compliance profile associations and event history without
     * loading the item.
     *
     * <p>
     * Event history is removed by the database foreign key cascade.
     * </p>
     *
     * @param keyRead the item's key as the caller read it
     * @param keyItemUuid UUID of the key item to delete
     * @return {@code true} if the item was deleted; {@code false} if it did not exist
     * @throws ValidationException when the key gained a token since the caller read it
     */
    @Transactional
    public boolean deleteKeyItem(CryptographicKeyBasicModel keyRead, UUID keyItemUuid) {
        requireTokenAsRead(keyRead);
        attributeEngine.deleteObjectAttributeContent(Resource.CRYPTOGRAPHIC_KEY, keyItemUuid);
        complianceProfileAssociationWriter.deleteAllForObject(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItemUuid);
        cryptographicKeyRepository.clearHandleDigestOfPrivateKey(keyItemUuid);
        return cryptographicKeyItemRepository.deleteItemByUuid(keyItemUuid) > 0;
    }

    /**
     * Updates a key item's enabled state and update timestamp only when its stored state differs.
     *
     * <p>
     * The conditional update joins the current transaction or starts one if none exists. Pending changes are flushed
     * before the update, and the persistence context is cleared afterward. Event history and cache invalidation are the
     * caller's responsibility.
     *
     * @param uuid UUID of the key item to update
     * @param enabled requested enabled state
     * @return {@code true} if the item changed; {@code false} if it does not exist or already has the requested state
     */
    @Transactional
    public boolean setKeyItemEnabled(UUID uuid, boolean enabled) {
        boolean hasChanged = cryptographicKeyItemRepository.updateEnabledIfChanged(uuid, enabled) > 0;
        if (hasChanged) {
            keyEventHistoryService
                    .addEventHistory(enabled ? KeyEvent.ENABLE : KeyEvent.DISABLE, KeyEventStatus.SUCCESS,
                            "Key " + (enabled ? "enabled." : "disabled."), null, uuid);
        }
        return hasChanged;
    }

    /**
     * Deactivates the key's items when no certificate uses the key, deciding under the key's row lock. A certificate
     * request that uses the key holds that lock in share mode until it commits (see
     * {@link #lockKeyForCertificateRequest}), so the check waits for it and sees its certificate, and a request that
     * comes later finds the key deactivated. A deactivated item is never made active again.
     *
     * @param keyUuid UUID of the key
     * @param keyItemUuids UUIDs of the key's items
     * @return {@code true} if no certificate uses the key and its items are now deactivated; {@code false} if a
     * certificate uses it, in which case nothing changed
     * @throws NotFoundException if the key does not exist
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean deactivateUnusedKey(UUID keyUuid, Collection<UUID> keyItemUuids) throws NotFoundException {
        cryptographicKeyRepository
                .findForUpdateByUuid(keyUuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKey.class, keyUuid));
        if (certificateRepository.existsUsingKey(keyUuid)) {
            return false;
        }
        for (UUID keyItemUuid : keyItemUuids) {
            if (cryptographicKeyItemRepository.deactivateIfUsable(keyItemUuid) > 0) {
                keyEventHistoryService
                        .addEventHistory(KeyEvent.DISABLE, KeyEventStatus.SUCCESS,
                                "Key deactivated to be destroyed: no certificate uses it.", null, keyItemUuid);
            }
        }
        return true;
    }

    /**
     * Holds the key in share mode until the caller's transaction ends, so that {@link #deactivateUnusedKey} waits for
     * the certificate request the caller stores in it. Call it in the transaction that links the key to that request. A
     * key that does not exist is left to the caller. It is reached only through
     * {@code CryptographicKeyInternalService.lockKeyForCertificateRequest}, which refuses to run outside a transaction.
     *
     * @param keyUuid UUID of the key the request uses
     * @throws ValidationException if an item of the key is deactivated or destroyed
     */
    @Transactional
    public void lockKeyForCertificateRequest(UUID keyUuid) {
        if (cryptographicKeyRepository.findForShareByUuid(keyUuid).isEmpty()) {
            return;
        }
        if (cryptographicKeyItemRepository.existsDeactivatedOrDestroyedItemOfKey(keyUuid)) {
            throw new ValidationException(ValidationError
                    .create("Key %s cannot be used for a new certificate request: it is deactivated or destroyed."
                            .formatted(keyUuid)));
        }
    }

    /**
     * Withdraws the export permission from a key item and records the change in its history.
     *
     * @param keyItemUuid UUID of the key item
     * @return {@code true} if the item was exportable and is no longer
     */
    @Transactional
    public boolean disableKeyItemExport(UUID keyItemUuid) {
        boolean hasChanged = cryptographicKeyItemRepository.clearExportableIfSet(keyItemUuid) > 0;
        if (hasChanged) {
            keyEventHistoryService
                    .addEventHistory(KeyEvent.EXPORT_DISABLED, KeyEventStatus.SUCCESS, "Key export disabled.", null,
                            keyItemUuid);
        }
        return hasChanged;
    }

    /**
     * Marks a pre-active, active, or deactivated key item as compromised and replaces its compromise reason. The state,
     * reason, and success event are saved atomically. An invalid state leaves the item unchanged and records a failed
     * event instead.
     *
     * @param keyItemUuid UUID of the item to mark as compromised
     * @param reason compromise reason, or {@code null} if none is supplied
     * @return an empty optional on success, or a message identifying the item and its invalid state
     * @throws NotFoundException if the item does not exist
     */
    @Transactional(rollbackFor = Exception.class)
    public Optional<String> setKeyItemCompromised(UUID keyItemUuid, KeyCompromiseReason reason)
            throws NotFoundException {
        CryptographicKeyItem keyItem = cryptographicKeyItemRepository
                .findForUpdateByUuid(keyItemUuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKeyItem.class, keyItemUuid));
        KeyState currentState = keyItem.getState();
        if (currentState != KeyState.PRE_ACTIVE && currentState != KeyState.ACTIVE
                && currentState != KeyState.DEACTIVATED) {
            String message = "Key item %s cannot be marked as compromised: its current state is %s."
                    .formatted(keyItemUuid, currentState.getLabel());
            keyEventHistoryService
                    .addEventHistory(KeyEvent.COMPROMISED, KeyEventStatus.FAILED, message, null, keyItemUuid);
            return Optional.of(message);
        }
        keyItem.setState(KeyState.COMPROMISED);
        keyItem.setReason(reason);
        cryptographicKeyItemRepository.save(keyItem);
        keyEventHistoryService
                .addEventHistory(KeyEvent.COMPROMISED, KeyEventStatus.SUCCESS,
                        "Key compromised. Reason: " + reason + ".", null, keyItemUuid);
        return Optional.empty();
    }

    /**
     * Replaces a key item's usages and records the change in one transaction. Unsupported usages leave the item
     * unchanged and produce a failed event.
     *
     * @param keyItemUuid UUID of the item to update
     * @param usages non-null list of requested usages; an empty list clears the usages
     * @return an empty optional on success, or a message identifying the item and its unsupported usages
     * @throws NotFoundException if the item does not exist
     */
    @Transactional(rollbackFor = Exception.class)
    public Optional<String> updateUsage(UUID keyItemUuid, List<KeyUsage> usages) throws NotFoundException {
        CryptographicKeyItem keyItem = cryptographicKeyItemRepository
                .findForUpdateByUuid(keyItemUuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKeyItem.class, keyItemUuid));
        List<KeyUsage> forbiddenUsages = CryptographyUtil
                .getForbiddenUsages(keyItem.getType(), keyItem.getKeyAlgorithm())
                .stream()
                .filter(usages::contains)
                .toList();
        if (!forbiddenUsages.isEmpty()) {
            String nonAllowedUsages = forbiddenUsages.stream().map(KeyUsage::getCode).collect(Collectors.joining(", "));
            String message = "Unsupported usages of key " + keyItemUuid + ": " + nonAllowedUsages + ".";
            keyEventHistoryService
                    .addEventHistory(KeyEvent.UPDATE_USAGE, KeyEventStatus.FAILED, message, null, keyItemUuid);
            return Optional.of(message);
        }
        String oldUsage = keyItem.getUsage().stream().map(KeyUsage::getCode).collect(Collectors.joining(", "));
        keyItem.setUsage(usages);
        cryptographicKeyItemRepository.save(keyItem);
        String newUsage = usages.stream().map(KeyUsage::getCode).collect(Collectors.joining(", "));
        keyEventHistoryService
                .addEventHistory(KeyEvent.UPDATE_USAGE, KeyEventStatus.SUCCESS,
                        "Key usages updated from " + oldUsage + " to " + newUsage + ".", null, keyItemUuid);
        return Optional.empty();
    }

    /**
     * Clears local key material and marks the item destroyed, preserving its current compromise classification and
     * reason. Updates the audit timestamp and records a successful destruction event, including on repeated calls.
     *
     * @param keyRead the item's key as the caller read it
     * @param keyItemUuid non-null UUID of the key item to finalize
     * @throws NotFoundException if the item no longer exists
     * @throws ValidationException when the key gained a token since the caller read it
     */
    @Transactional(rollbackFor = NotFoundException.class)
    public void finalizeKeyItemDestruction(CryptographicKeyBasicModel keyRead, UUID keyItemUuid)
            throws NotFoundException {
        requireTokenAsRead(keyRead);
        if (cryptographicKeyItemRepository.finalizeKeyItemDestruction(keyItemUuid) == 0) {
            throw new NotFoundException(CryptographicKeyItem.class, keyItemUuid);
        }
        cryptographicKeyRepository.clearHandleDigestOfPrivateKey(keyItemUuid);
        keyEventHistoryService
                .addEventHistory(KeyEvent.DESTROY, KeyEventStatus.SUCCESS, "Key destroyed.", null, keyItemUuid);
    }

    /**
     * Creates a parent key record with the requested name, description, and token associations.
     *
     * @param name the key's name
     * @param description the key's description, or {@code null}
     * @param tokenProfileUuid UUID of the associated token profile, or {@code null} if unassigned
     * @param tokenInstanceReferenceUuid UUID of the associated token instance, or {@code null} if unassigned
     * @param handleDigest the digest of the private key's handle, or {@code null} without one
     * @return immutable basic model of the saved key
     */
    private CryptographicKeyBasicModel save(String name, String description, UUID tokenProfileUuid,
            UUID tokenInstanceReferenceUuid, String handleDigest) {
        CryptographicKey key = new CryptographicKey();
        key.setName(name);
        key.setDescription(description);
        key.setTokenProfileUuid(tokenProfileUuid);
        key.setTokenInstanceReferenceUuid(tokenInstanceReferenceUuid);
        key.setHandleDigest(handleDigest);

        CryptographicKey savedKey = cryptographicKeyRepository.save(key);
        logger.atDebug().addArgument(savedKey::toIdentifierString).log("Cryptographic Key saved: {}");
        return ImmutableCryptographicKeyBasicModel.from(savedKey);
    }

    /** The digest of the private key's handle, or null for items without a private key or a handle. */
    private static String privateKeyHandleDigestOf(List<ProviderKeyItem> items) {
        return items
                .stream()
                .filter(item -> item.type() == KeyType.PRIVATE_KEY)
                .findFirst()
                .map(ProviderKeyItem::handleDigest)
                .orElse(null);
    }

    /**
     * Attempts to assign the current user as owner and updates the requested group associations, returning the key's
     * full model with the resulting associations.
     *
     * @param key model identifying the key to update
     * @param groupUuids UUIDs of the groups to associate with the key; null preserves groups, and an empty set clears
     * them
     * @return immutable full model of the key after updating its owner and group associations
     * @throws NotFoundException if the key or a required association target cannot be found
     */
    @Transactional(rollbackFor = Exception.class)
    public CryptographicKeyFullModel updateOwnerAndGroups(CryptographicKeyBasicModel key, Set<UUID> groupUuids)
            throws NotFoundException {
        objectAssociationService.setOwnerFromProfile(Resource.CRYPTOGRAPHIC_KEY, key.uuid());
        if (groupUuids != null) {
            objectAssociationService.setGroups(Resource.CRYPTOGRAPHIC_KEY, key.uuid(), groupUuids);
        }
        CryptographicKey updatedKey = cryptographicKeyRepository
                .findByUuid(key.uuid())
                .orElseThrow(() -> new NotFoundException(CryptographicKey.class.getSimpleName(), key.uuid()));
        entityManager.flush();
        entityManager.refresh(updatedKey);
        return ImmutableCryptographicKeyFullModel.from(updatedKey);
    }

    /**
     * Updates a key's details, associations, and custom attributes in one transaction.
     *
     * <p>
     * A null or empty name preserves the current name. Null description, token profile, group list, and owner values
     * preserve their respective current values. Custom attributes are processed by the attribute engine using the
     * supplied permissions. The saved key is flushed and refreshed before its full model is built. Any exception rolls
     * back the transaction.
     *
     * @param uuid UUID of the parent key to update
     * @param request requested detail, group, and custom attribute changes
     * @param owner owner to assign, or {@code null} to preserve the current owner
     * @param customAttributePermissions permissions applied to custom attribute changes
     * @return immutable full model of the refreshed key
     * @throws NotFoundException if the key or a required association target cannot be found
     * @throws AttributeException if custom attribute processing fails
     */
    @Transactional(rollbackFor = Exception.class)
    public CryptographicKeyFullModel update(UUID uuid, EditKeyRequestDto request, NameAndUuidDto owner,
            SecurityResourceFilter customAttributePermissions) throws NotFoundException, AttributeException {
        CryptographicKey key = cryptographicKeyRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKey.class, uuid));
        if (request.getName() != null && !request.getName().isEmpty()) {
            key.setName(request.getName());
        }
        if (request.getDescription() != null) {
            key.setDescription(request.getDescription());
        }
        if (request.getTokenProfileUuid() != null) {
            UUID tokenProfileUuid = UUID.fromString(request.getTokenProfileUuid());
            TokenProfile tokenProfile = tokenProfileRepository.getReferenceById(tokenProfileUuid);
            key.setTokenProfile(tokenProfile);
        }
        CryptographicKey savedKey = cryptographicKeyRepository.save(key);

        if (request.getGroupUuids() != null) {
            Set<UUID> groupUuids = request.getGroupUuids().stream().map(UUID::fromString).collect(Collectors.toSet());
            objectAssociationService.setGroups(Resource.CRYPTOGRAPHIC_KEY, uuid, groupUuids);
        }
        if (owner != null) {
            objectAssociationService
                    .setOwner(Resource.CRYPTOGRAPHIC_KEY, uuid, UUID.fromString(owner.getUuid()), owner.getName());
        }
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CRYPTOGRAPHIC_KEY, uuid, request.getCustomAttributes(),
                        customAttributePermissions);
        entityManager.flush();
        entityManager.refresh(savedKey);
        return ImmutableCryptographicKeyFullModel.from(savedKey);
    }

    /**
     * Updates the name of an item belonging to the specified key.
     *
     * @param keyUuid UUID of the parent key
     * @param keyItemUuid UUID of the item to edit
     * @param request requested item name, which replaces the current name
     * @return immutable model of the updated item
     * @throws NotFoundException if the item does not exist or belongs to another key
     */
    @Transactional(rollbackFor = Exception.class)
    public CryptographicKeyItemBasicModel editKeyItem(UUID keyUuid, UUID keyItemUuid, EditKeyItemDto request)
            throws NotFoundException {
        CryptographicKeyItem keyItem = cryptographicKeyItemRepository
                .findForUpdateByUuidAndKeyUuid(keyItemUuid, keyUuid)
                .orElseThrow(() -> new NotFoundException(
                        "Key Item has not been found for Key with UUID %s.".formatted(keyUuid)));
        keyItem.setName(request.getName());
        CryptographicKeyItem savedItem = cryptographicKeyItemRepository.save(keyItem);
        return CryptographicKeyItemBasicModel.from(savedItem);
    }

    /**
     * What brought a key item into the inventory: the history event, message and status it is recorded with, the
     * platform's own reference for the private half of an imported key, and the state the item starts in.
     */
    private record KeyItemOrigin(KeyEvent event, String historyMessage, UUID keyReference, KeyState state,
            KeyEventStatus status) {

        /** An origin whose items start active, recorded as a success. */
        KeyItemOrigin(KeyEvent event, String historyMessage, UUID keyReference) {
            this(event, historyMessage, keyReference, KeyState.ACTIVE, KeyEventStatus.SUCCESS);
        }
    }

    /**
     * A public-key-only record holds the imported key's public key that the registration was not told its requester may
     * update: it came to hold it after the requester's right was checked. Its words are those of the refusal of a key
     * held otherwise.
     */
    public static final class UncheckedRecordException extends RuntimeException implements PlatformException {

        public UncheckedRecordException() {
            super(KEY_ALREADY_HELD);
        }
    }
}
