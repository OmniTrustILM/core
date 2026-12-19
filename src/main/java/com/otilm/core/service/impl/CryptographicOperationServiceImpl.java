package com.otilm.core.service.impl;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.cryptography.operations.CipherDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.DecryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.EncryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.RandomDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.RandomDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.VerifyDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.VerifyDataResponseDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.certificate.type.cvc.CvcFormatException;
import com.otilm.core.certificate.type.cvc.CvcPublicKey;
import com.otilm.core.certificate.type.cvc.CvcRequestBuilder;
import com.otilm.core.certificate.type.cvc.CvcSignatureAlgorithm;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.config.TokenContentSigner;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.crypto.AttributesWithOwner;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.crypto.TokenInstanceBasicModel;
import com.otilm.core.model.crypto.TokenProfileBasicModel;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CryptographicKeyEventHistoryService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.CryptographicOperationExternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.handler.DataDigestSigningCapability;
import com.otilm.core.service.handler.DataDigestSigningCapability.Support;
import com.otilm.core.service.handler.key.KeyProviderAdapter;
import com.otilm.core.service.handler.key.KeyProviderAdapterFactory;
import com.otilm.core.service.handler.key.KeyProviderV1Adapter;
import com.otilm.core.service.handler.token.TokenProviderAdapterFactory;
import com.otilm.core.util.CertificateRequestUtils;
import com.otilm.core.util.CryptographyUtil;
import java.io.IOException;
import java.io.OutputStream;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.service.handler.key.KeyOperationValidator.requireActive;
import static com.otilm.core.service.handler.key.KeyOperationValidator.requireUsage;
import static com.otilm.core.service.handler.key.KeyOperationValidator.verifyActive;

/**
 * Validates cryptographic request associations before inspecting key state or invoking providers.
 */
@Service
public class CryptographicOperationServiceImpl
        implements
            CryptographicOperationExternalService,
            CryptographicOperationInternalService {

    private static final Logger logger = LoggerFactory.getLogger(CryptographicOperationServiceImpl.class);

    static final String VERIFICATION_NEEDS_PUBLIC_KEY = "Key item '%s' is a private key. Verification needs a public "
            + "key.";
    static final String ENCRYPTION_NEEDS_PUBLIC_KEY = "Key item '%s' is a private key. Encryption needs a public key.";

    // --------------------------------------------------------------------------------
    // Services & API Clients
    // --------------------------------------------------------------------------------
    private CryptographicKeyEventHistoryService eventHistoryService;
    private AuthorizationEnforcer authorizationEnforcer;
    private CryptographicKeyInternalService cryptographicKeyService;

    // --------------------------------------------------------------------------------
    // Repositories
    // --------------------------------------------------------------------------------
    private CryptographicKeyRepository cryptographicKeyRepository;
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    private TokenProfileRepository tokenProfileRepository;

    private KeyProviderAdapterFactory keyProviderAdapterFactory;
    private TokenProviderAdapterFactory tokenProviderAdapterFactory;
    private DataDigestSigningCapability dataDigestSigningCapability;

    // Setters

    @Autowired
    public void setDataDigestSigningCapability(DataDigestSigningCapability dataDigestSigningCapability) {
        this.dataDigestSigningCapability = dataDigestSigningCapability;
    }

    @Autowired
    public void setKeyProviderAdapterFactory(KeyProviderAdapterFactory keyProviderAdapterFactory) {
        this.keyProviderAdapterFactory = keyProviderAdapterFactory;
    }

    @Autowired
    public void setTokenProviderAdapterFactory(TokenProviderAdapterFactory tokenProviderAdapterFactory) {
        this.tokenProviderAdapterFactory = tokenProviderAdapterFactory;
    }

    @Autowired
    public void setTokenInstanceReferenceRepository(TokenInstanceReferenceRepository tokenInstanceReferenceRepository) {
        this.tokenInstanceReferenceRepository = tokenInstanceReferenceRepository;
    }

    @Autowired
    public void setTokenProfileRepository(TokenProfileRepository tokenProfileRepository) {
        this.tokenProfileRepository = tokenProfileRepository;
    }

    @Autowired
    public void setEventHistoryService(CryptographicKeyEventHistoryService eventHistoryService) {
        this.eventHistoryService = eventHistoryService;
    }

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setCryptographicKeyRepository(CryptographicKeyRepository cryptographicKeyRepository) {
        this.cryptographicKeyRepository = cryptographicKeyRepository;
    }

    @Autowired
    public void setCryptographicKeyInternalService(CryptographicKeyInternalService cryptographicKeyService) {
        this.cryptographicKeyService = cryptographicKeyService;
    }

    // ----------------------------------------------------------------------------------------------
    // Service Implementations
    // ----------------------------------------------------------------------------------------------

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listCipherAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid, KeyAlgorithm keyAlgorithm) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting to list cipher attributes for Key: {} and Algorithm {}", keyItemUuid, keyAlgorithm);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        requireLegacyProvider(keyItem);
        return KeyProviderV1Adapter.cipherAttributes(keyAlgorithm);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listEncryptAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting to list encryption attributes for Key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        rejectPrivateKeyItem(keyItem, ENCRYPTION_NEEDS_PUBLIC_KEY);
        KeyProviderAdapter adapter = adapterInUnchangedScopeFor(keyItem);
        return adapter.listEncryptAttributes(keyItem);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listDecryptAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting to list decryption attributes for Key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        KeyProviderAdapter adapter = adapterInUnchangedScopeFor(keyItem);
        return adapter.listDecryptAttributes(keyItem);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ENCRYPT,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public EncryptDataResponseDto encryptData(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid, CipherDataRequestDto request) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Request to encrypt data using key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        rejectPrivateKeyItem(keyItem, ENCRYPTION_NEEDS_PUBLIC_KEY);
        requireActive(keyItem);
        if (request.getCipherData() == null) {
            throw new ValidationException(ValidationError.create("Cannot encrypt null data"));
        }
        requireUsage(keyItem, KeyUsage.ENCRYPT);
        KeyProviderAdapter adapter = adapterInUnchangedScopeFor(keyItem);
        return recordEvent(keyItem, KeyEvent.ENCRYPT, "Encryption of data success ", "Encryption of data failed ",
                () -> adapter.encryptData(keyItem, request));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.DECRYPT,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public DecryptDataResponseDto decryptData(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid, CipherDataRequestDto request) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Decrypting using key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        requireActive(keyItem);
        if (request.getCipherData() == null) {
            throw new ValidationException(ValidationError.create("Cannot decrypt null data"));
        }
        requireUsage(keyItem, KeyUsage.DECRYPT);
        KeyProviderAdapter adapter = adapterInUnchangedScopeFor(keyItem);
        return recordEvent(keyItem, KeyEvent.DECRYPT, "Decryption of data success ", "Decryption of data failed ",
                () -> adapter.decryptData(keyItem, request));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listSignatureAttributes(SecuredParentUUID tokenInstanceUuid,
            SecuredUUID tokenProfileUuid, UUID uuid, UUID keyItemUuid, KeyAlgorithm keyAlgorithm)
            throws NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger
                .info("Requesting to list the Signature Attributes for key: {} and Algorithm: {}", keyItemUuid,
                        keyAlgorithm);
        CryptographicKeyItemOperationModel key = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(key, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        requireLegacyProvider(key);
        return KeyProviderV1Adapter.signatureAttributes(key.keyAlgorithm());
    }

    private static void requireLegacyProvider(CryptographicKeyItemOperationModel key) {
        if (key.hasConnectorInterface()) {
            throw new NotSupportedException(
                    "Legacy attribute listing is not available for keys on a cryptography provider v2; use the per-operation attribute endpoints.");
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listSignAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting to list signing attributes for Key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        KeyProviderAdapter adapter = adapterFor(keyItem);
        return adapter.listSignAttributes(keyItem);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.ANY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listVerifyAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting to list verification attributes for Key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        rejectPrivateKeyItem(keyItem, VERIFICATION_NEEDS_PUBLIC_KEY);
        KeyProviderAdapter adapter = adapterFor(keyItem);
        return adapter.listVerifyAttributes(keyItem);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.SIGN,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public SignDataResponseDto signData(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid, UUID uuid,
            UUID keyItemUuid, SignDataRequestDto request) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Signing data using key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        KeyProviderAdapter adapter = adapterFor(keyItem);
        return recordEvent(keyItem, KeyEvent.SIGN, "Signing data success ", "Signing of data failed ",
                () -> executeSignData(adapter, keyItem, request, SignatureInputMode.DATA));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.SIGN,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public SignDataResponseDto signDataWithoutEventHistory(SecuredParentUUID tokenInstanceUuid,
            SecuredUUID tokenProfileUuid, UUID uuid, UUID keyItemUuid, SignDataRequestDto request)
            throws ConnectorException, NotFoundException {
        return signWithoutEventHistory(tokenInstanceUuid, tokenProfileUuid, uuid, keyItemUuid, request,
                SignatureInputMode.DATA);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.SIGN,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public SignDataResponseDto signDataWithoutEventHistory(SecuredParentUUID tokenInstanceUuid,
            SecuredUUID tokenProfileUuid, UUID uuid, UUID keyItemUuid, @Sensitive SignDataRequestDto request,
            SignatureInputMode inputMode) throws ConnectorException, NotFoundException {
        return signWithoutEventHistory(tokenInstanceUuid, tokenProfileUuid, uuid, keyItemUuid, request, inputMode);
    }

    private SignDataResponseDto signWithoutEventHistory(SecuredParentUUID tokenInstanceUuid,
            SecuredUUID tokenProfileUuid, UUID uuid, UUID keyItemUuid, SignDataRequestDto request,
            SignatureInputMode inputMode) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Signing data (no event history) using key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        SignatureInputMode mode = inputMode == null ? SignatureInputMode.DATA : inputMode;
        boolean dataDigest = switch (mode) {
            case DATA -> false;
            case DATA_DIGEST -> true;
        };
        if (dataDigest) {
            requireDataDigestSigning(keyItem);
        }
        KeyProviderAdapter adapter = adapterFor(keyItem);
        return executeSignData(adapter, keyItem, request, mode);
    }

    // The raw run refuses such a key before it gets here, and within its request this read returns what that check
    // read, so a provider that loses the capability in between is not refused here. A conforming provider then refuses
    // the mode itself; the signer's check of each signature against its digest catches only one that signs the wrong
    // bytes, such as a digest it hashed again. Anything but SUPPORTED is refused, so a Support value added later cannot
    // let a digest through.
    private void requireDataDigestSigning(CryptographicKeyItemOperationModel keyItem) throws NotFoundException {
        Support support = dataDigestSigningCapability.of(keyItem);
        if (support == Support.SUPPORTED) {
            return;
        }
        String refusal = support == Support.VERSION_1_PROVIDER
                ? "Key item " + keyItem.keyItemUuid()
                        + " is served by a version 1 cryptography provider, which cannot sign data digests."
                : "The cryptography provider of key item " + keyItem.keyItemUuid()
                        + " does not support data digest signing.";
        throw new ValidationException(refusal);
    }

    private SignDataResponseDto executeSignData(KeyProviderAdapter adapter, CryptographicKeyItemOperationModel keyItem,
            SignDataRequestDto request, SignatureInputMode inputMode) throws ConnectorException, NotFoundException {
        requireActive(keyItem);
        if (request.getData() == null) {
            throw new ValidationException(ValidationError.create("Cannot sign empty data"));
        }
        requireUsage(keyItem, KeyUsage.SIGN);
        return adapter.signData(keyItem, request, inputMode);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CRYPTOGRAPHIC_KEY, action = ResourceAction.VERIFY,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public VerifyDataResponseDto verifyData(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            UUID uuid, UUID keyItemUuid, VerifyDataRequestDto request) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Request to verify data for key: {}", keyItemUuid);
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getKeyItemModel(keyItemUuid);
        requirePathAssociation(keyItem, tokenInstanceUuid.getValue(), tokenProfileUuid.getValue(), uuid);
        rejectPrivateKeyItem(keyItem, VERIFICATION_NEEDS_PUBLIC_KEY);
        requireActive(keyItem);
        if (request.getSignatures() == null) {
            throw new ValidationException(ValidationError.create("Cannot verify empty data"));
        }
        requireUsage(keyItem, KeyUsage.VERIFY);
        KeyProviderAdapter adapter = adapterFor(keyItem);
        return recordEvent(keyItem, KeyEvent.VERIFY, "Verification of data completed ", "Verification of data failed ",
                () -> adapter.verifyData(keyItem, request));
    }

    /**
     * Rejects request paths outside the loaded item's key, token and profile before state checks or event recording.
     */
    private static void requirePathAssociation(CryptographicKeyItemOperationModel keyItem, UUID tokenInstanceUuid,
            UUID tokenProfileUuid, UUID keyUuid) {
        if (!Objects.equals(keyItem.keyUuid(), keyUuid) || !Objects.equals(keyItem.tokenProfileUuid(), tokenProfileUuid)
                || !Objects.equals(keyItem.tokenInstanceReferenceUuid(), tokenInstanceUuid)) {
            throw new ValidationException("Token, token profile, key and key item in the request are not associated.");
        }
    }

    private static void rejectPrivateKeyItem(CryptographicKeyItemOperationModel keyItem, String refusalTemplate) {
        if (keyItem.keyType() == KeyType.PRIVATE_KEY) {
            throw new ValidationException(
                    ValidationError.create(refusalTemplate.formatted(keyItem.toIdentifierString())));
        }
    }

    private KeyProviderAdapter adapterFor(CryptographicKeyItemOperationModel keyItem) throws NotFoundException {
        return keyProviderAdapterFactory.forKeyItem(keyItem);
    }

    /**
     * Encryption and decryption pay a read of the key's row to refuse a moved key at once; signing and verification
     * take the scope from the cached item.
     */
    private KeyProviderAdapter adapterInUnchangedScopeFor(CryptographicKeyItemOperationModel keyItem)
            throws NotFoundException {
        return keyProviderAdapterFactory.forKeyItemInUnchangedScope(keyItem);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public AttributesWithOwner listSignAttributeSchema(UUID keyUuid) throws NotFoundException, ConnectorException {
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getPrivateKeyItemModel(keyUuid);
        List<BaseAttribute> definitions = adapterFor(keyItem).listSignAttributes(keyItem);
        return new AttributesWithOwner(keyItem.operationAttributeOwner(), definitions);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public AttributesWithOwner validateAttributesAndGetSchema(UUID keyUuid, List<RequestAttribute> signatureAttributes)
            throws NotFoundException, ConnectorException {
        Objects.requireNonNull(keyUuid, "keyUuid must not be null");
        Objects.requireNonNull(signatureAttributes, "signatureAttributes must not be null");
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getPrivateKeyItemModel(keyUuid);
        List<BaseAttribute> definitions = adapterFor(keyItem).listValidatedSignAttributes(keyItem, signatureAttributes);
        return new AttributesWithOwner(keyItem.operationAttributeOwner(), definitions);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public boolean areSignatureAttributesSupportedByKey(List<RequestAttribute> signatureAttributes, UUID keyUuid)
            throws NotFoundException, ConnectorException {
        CryptographicKeyItemOperationModel keyItem = cryptographicKeyService.getPrivateKeyItemModel(keyUuid);
        return adapterFor(keyItem).areSignatureAttributesSupportedByKey(keyItem, signatureAttributes);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public SignatureAlgorithm resolveSignatureAlgorithm(CryptographicKeyItemOperationModel privateKeyItem,
            CryptographicKeyItemOperationModel publicKeyItem, List<RequestAttribute> signatureAttributes)
            throws NotFoundException {
        return keyProviderAdapterFactory
                .forKeyItem(privateKeyItem)
                .resolveSignatureAlgorithm(privateKeyItem, publicKeyItem, signatureAttributes)
                .requirePlatformAlgorithm();
    }

    private <T> T recordEvent(CryptographicKeyItemOperationModel key, KeyEvent event, String successMessage,
            String failureMessage, ConnectorOperation<T> operation) throws ConnectorException, NotFoundException {
        T result;
        try {
            result = operation.execute();
        } catch (Exception e) {
            eventHistoryService
                    .addEventHistory(event, KeyEventStatus.FAILED, failureMessage,
                            Collections.singletonMap("exception", e.getLocalizedMessage()), key.keyItemUuid());
            throw e;
        }
        eventHistoryService.addEventHistory(event, KeyEventStatus.SUCCESS, successMessage, null, key.keyItemUuid());
        return result;
    }

    @FunctionalInterface
    private interface ConnectorOperation<T> {
        T execute() throws ConnectorException, NotFoundException;
    }

    @Override
    @ExternalAuthorization(resource = Resource.TOKEN, action = ResourceAction.ANY)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listRandomAttributes(SecuredUUID tokenInstanceUuid)
            throws ConnectorException, NotFoundException {
        logger.info("Requesting attributes for random generation for token Instance: {}", tokenInstanceUuid);
        TokenInstanceBasicModel token = getTokenInstanceModel(tokenInstanceUuid);
        requireLegacyToken(token);
        return tokenProviderAdapterFactory.forToken(token).listRandomAttributes(token, null);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TOKEN_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listRandomAttributes(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid)
            throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting attributes for random generation for token profile: {}", tokenProfileUuid);
        TokenInstanceBasicModel token = getTokenInstanceModel(tokenInstanceUuid);
        TokenProfileBasicModel profile = getTokenProfileModel(tokenProfileUuid);
        requireProfileAssociatedWithToken(token, profile);
        return tokenProviderAdapterFactory.forToken(token).listRandomAttributes(token, profile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TOKEN, action = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public RandomDataResponseDto randomData(SecuredUUID tokenInstanceUuid, RandomDataRequestDto request)
            throws ConnectorException, NotFoundException {
        logger.info("Requesting random data generation for token Instance: {}", tokenInstanceUuid);
        TokenInstanceBasicModel token = getTokenInstanceModel(tokenInstanceUuid);
        requireLegacyToken(token);
        logger.atDebug().addArgument(token::toIdentifierString).log("Sending random generation request for token: {}");
        return tokenProviderAdapterFactory.forToken(token).randomData(token, null, request);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TOKEN_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.TOKEN, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public RandomDataResponseDto randomData(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid,
            RandomDataRequestDto request) throws ConnectorException, NotFoundException {
        authorizationEnforcer.enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, tokenProfileUuid);
        logger.info("Requesting random data generation for token profile: {}", tokenProfileUuid);
        TokenInstanceBasicModel token = getTokenInstanceModel(tokenInstanceUuid);
        TokenProfileBasicModel profile = getTokenProfileModel(tokenProfileUuid);
        requireProfileAssociatedWithToken(token, profile);
        logger.atDebug().addArgument(token::toIdentifierString).log("Sending random generation request for token: {}");
        return tokenProviderAdapterFactory.forToken(token).randomData(token, profile, request);
    }

    private TokenInstanceBasicModel getTokenInstanceModel(SecuredUUID uuid) throws NotFoundException {
        return tokenInstanceReferenceRepository
                .findBasicModelByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(TokenInstanceReference.class, uuid.getValue()));
    }

    private TokenProfileBasicModel getTokenProfileModel(SecuredUUID uuid) throws NotFoundException {
        return tokenProfileRepository
                .findBasicModelByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(TokenProfile.class, uuid.getValue()));
    }

    private static void requireProfileAssociatedWithToken(TokenInstanceBasicModel token,
            TokenProfileBasicModel profile) {
        if (!profile.tokenInstanceReferenceUuid().equals(token.uuid())) {
            throw new ValidationException(ValidationError.create("Token profile is not associated with the token."));
        }
    }

    private static void requireLegacyToken(TokenInstanceBasicModel token) {
        if (token.connectorInterfaceCode() != null) {
            throw new NotSupportedException(
                    "Random-data generation on a cryptography provider v2 token requires a token profile; use the "
                            + "token-profile form of this endpoint.");
        }
    }

    @Override
    // Read-only (key reads + connector signing over HTTP); NOT_SUPPORTED keeps the DB connection out of the
    // crypto-connector round-trip so it is not held while signing (certificate key-generation path).
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public String generateCsr(UUID keyUuid, UUID tokenProfileUuid, X500Principal principal, Extensions extensions,
            List<RequestAttribute> signatureAttributes, UUID altKeyUUid, UUID altTokenProfileUuid,
            List<RequestAttribute> altSignatureAttributes)
            throws NotFoundException, NoSuchAlgorithmException, InvalidKeySpecException, IOException {
        if (keyUuid == null) {
            throw new ValidationException(ValidationError.create("Key UUID Cannot be empty"));
        }
        if (tokenProfileUuid == null) {
            throw new ValidationException(ValidationError.create("Token Profile UUID Cannot be empty"));
        }

        CsrKeyPair keyPair = getPublicAndPrivateKey(tokenProfileUuid, keyUuid);
        CsrKeyPair altKeyPair = null;
        if (altKeyUUid != null && altTokenProfileUuid != null) {
            altKeyPair = getPublicAndPrivateKey(altTokenProfileUuid, altKeyUUid);
        }

        return generateCsr(X500Name.getInstance(principal.getEncoded()), extensions, keyPair, signatureAttributes,
                altKeyPair, altSignatureAttributes);
    }

    @Override
    // Reaches the crypto connector, so the DB connection is not held while it answers, like generateCsr.
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public CvcSigningKey resolveCvcSigningKey(UUID keyUuid, UUID tokenProfileUuid,
            List<RequestAttribute> signatureAttributes) throws NotFoundException {
        CsrKeyPair keyPair = getPublicAndPrivateKey(tokenProfileUuid, keyUuid);
        requireUsage(keyPair.privateKeyItem(), KeyUsage.SIGN);
        AlgorithmIdentifier algorithm = adapterFor(keyPair.privateKeyItem())
                .resolveSignatureAlgorithm(keyPair.privateKeyItem(), keyPair.publicKeyItem(), signatureAttributes)
                .algorithmIdentifier();
        try {
            byte[] publicKeyInfo = Base64.getDecoder().decode(keyPair.publicKey());
            CvcSignatureAlgorithm cvcAlgorithm = CvcRequestBuilder.algorithmOf(algorithm);
            CvcRequestBuilder.keyOf(publicKeyInfo, cvcAlgorithm);
            return new CvcSigningKey(publicKeyInfo, cvcAlgorithm);
        } catch (CvcFormatException e) {
            throw new ValidationException(ValidationError.create(e.getMessage()));
        }
    }

    @Override
    // Reaches the crypto connector, so the DB connection is not held while it signs, like generateCsr.
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public byte[] signCvcRequestBody(UUID keyUuid, UUID tokenProfileUuid, List<RequestAttribute> signatureAttributes,
            byte[] body) throws NotFoundException {
        CsrKeyPair keyPair = getPublicAndPrivateKey(tokenProfileUuid, keyUuid);
        requireUsage(keyPair.privateKeyItem(), KeyUsage.SIGN);
        ContentSigner signer = csrSigner(keyPair, signatureAttributes);
        try {
            CvcPublicKey key = CvcRequestBuilder
                    .keyOf(Base64.getDecoder().decode(keyPair.publicKey()),
                            CvcRequestBuilder.algorithmOf(signer.getAlgorithmIdentifier()));
            try (OutputStream out = signer.getOutputStream()) {
                out.write(body);
            }
            return CvcRequestBuilder.plainSignature(signer.getSignature(), key);
        } catch (CvcFormatException e) {
            throw new ValidationException(ValidationError.create(e.getMessage()));
        } catch (IOException e) {
            throw new ValidationException(ValidationError.create("Failed to sign the CVC request: " + e.getMessage()));
        }
    }

    /**
     * A key pair to put in a certificate request: its public key and the operation snapshots of both items.
     */
    private record CsrKeyPair(String publicKey, CryptographicKeyItemOperationModel privateKeyItem,
            CryptographicKeyItemOperationModel publicKeyItem) {
    }

    /**
     * Requires both item snapshots to remain associated with the authorized CSR key and profile.
     */
    // Access to the token profile is enough to sign a certificate request with its keys, for every certificate type.
    private CsrKeyPair getPublicAndPrivateKey(UUID tokenProfileUuid, UUID keyUuid) throws NotFoundException {
        authorizationEnforcer
                .enforce(Resource.TOKEN_PROFILE, ResourceAction.DETAIL, SecuredUUID.fromUUID(tokenProfileUuid));
        // Eager-fetch the profile, key items and token instance reference: the only caller signs outside a
        // transaction, so these traversals must not rely on open-session-in-view.
        CryptographicKey key = cryptographicKeyRepository
                .findWithKeyItemsAndTokenByUuid(keyUuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKey.class, keyUuid));

        // a key known only by its public key has no token profile
        if (!tokenProfileUuid.equals(key.getTokenProfileUuid())) {
            throw new ValidationException(
                    ValidationError.create("Key and Token Profile are not associated to each other"));
        }
        if (!Boolean.TRUE.equals(key.getTokenProfile().getEnabled())) {
            throw new ValidationException(ValidationError.create("Token Profile is disabled"));
        }
        CryptographicKeyItem privateKeyItem = null;
        CryptographicKeyItem publicKeyItem = null;

        // Iterate through the items inside the key and assign the private and public Key
        for (CryptographicKeyItem item : key.getItems()) {
            if (item.getType().equals(KeyType.PRIVATE_KEY)) {
                privateKeyItem = item;
            } else if (item.getType().equals(KeyType.PUBLIC_KEY)) {
                publicKeyItem = item;
            } else {
                // do nothing
            }
        }
        if (privateKeyItem == null) {
            throw new ValidationException(ValidationError
                    .create("Key {} holds no private key to sign a certificate request.", key.getName()));
        }
        if (publicKeyItem == null || publicKeyItem.getKeyData() == null) {
            throw new ValidationException(ValidationError
                    .create("Key {} holds no public key to put in a certificate request.", key.getName()));
        }
        verifyActive(privateKeyItem.getState(), privateKeyItem.isEnabled());
        verifyActive(publicKeyItem.getState(), publicKeyItem.isEnabled());

        CryptographicKeyItemOperationModel privateKeyModel = cryptographicKeyService
                .getKeyItemModel(privateKeyItem.getUuid());
        CryptographicKeyItemOperationModel publicKeyModel = cryptographicKeyService
                .getKeyItemModel(publicKeyItem.getUuid());
        requirePathAssociation(privateKeyModel, key.getTokenInstanceReferenceUuid(), tokenProfileUuid, keyUuid);
        requirePathAssociation(publicKeyModel, key.getTokenInstanceReferenceUuid(), tokenProfileUuid, keyUuid);
        return new CsrKeyPair(publicKeyItem.getKeyData(), privateKeyModel, publicKeyModel);
    }

    private String generateCsr(X500Name subject, Extensions extensions, CsrKeyPair keyPair,
            List<RequestAttribute> signatureAttributes, CsrKeyPair altKeyPair,
            List<RequestAttribute> altSignatureAttributes)
            throws NoSuchAlgorithmException, InvalidKeySpecException, IOException, NotFoundException {
        var publicKey = CryptographyUtil.decodePublicKey(Base64.getDecoder().decode(keyPair.publicKey()));
        PKCS10CertificationRequestBuilder p10Builder = new JcaPKCS10CertificationRequestBuilder(subject, publicKey);

        if (altKeyPair != null) {
            ContentSigner altSigner = csrSigner(altKeyPair, altSignatureAttributes);

            OutputStream sOut = altSigner.getOutputStream();
            sOut.write(altKeyPair.publicKey().getBytes());
            sOut.close();
            SubjectPublicKeyInfo altPublicKeyInfo = SubjectPublicKeyInfo
                    .getInstance(Base64.getDecoder().decode(altKeyPair.publicKey()));
            p10Builder.addAttribute(Extension.subjectAltPublicKeyInfo, altPublicKeyInfo);
            p10Builder.addAttribute(Extension.altSignatureValue, new DERBitString(altSigner.getSignature()));
            p10Builder.addAttribute(Extension.altSignatureAlgorithm, altSigner.getAlgorithmIdentifier());
        }

        // Assign the custom signer to sign the CSR with the private key from the cryptography provider
        ContentSigner signer = csrSigner(keyPair, signatureAttributes);

        if (extensions != null) {
            p10Builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions);
        }

        // Build the CSR with the DN generated and the signer
        PKCS10CertificationRequest csr = p10Builder.build(signer);

        // Convert the data from byte array to string
        return CertificateRequestUtils.byteArrayCsrToString(csr.getEncoded());
    }

    /**
     * Signs through the key's own provider, under the algorithm its signature attributes select. A legacy provider
     * verifies its own signature, as it always has. A v2 signature is verified here against the public key the request
     * carries, which also catches a provider that signed under another algorithm than the selected one.
     */
    private ContentSigner csrSigner(CsrKeyPair keyPair, List<RequestAttribute> signatureAttributes)
            throws NotFoundException {
        // A v1 CSR has never checked usage, and existing v1 keys keep that.
        if (keyPair.privateKeyItem().hasConnectorInterface()) {
            requireUsage(keyPair.privateKeyItem(), KeyUsage.SIGN);
        }
        CryptographicKeyItemOperationModel signingKey = keyPair.privateKeyItem();
        KeyProviderAdapter keyProvider = adapterFor(signingKey);
        AlgorithmIdentifier algorithm = keyProvider
                .resolveSignatureAlgorithm(keyPair.privateKeyItem(), keyPair.publicKeyItem(), signatureAttributes)
                .algorithmIdentifier();
        TokenContentSigner.SignatureCheck signatureCheck = keyPair.privateKeyItem().hasConnectorInterface()
                ? TokenContentSigner
                        .verifiedAgainst(
                                SubjectPublicKeyInfo.getInstance(Base64.getDecoder().decode(keyPair.publicKey())),
                                algorithm)
                : TokenContentSigner.verifiedByProvider(keyProvider, keyPair.publicKeyItem(), signatureAttributes);
        return new TokenContentSigner(keyProvider, signingKey, signatureAttributes, algorithm, signatureCheck);
    }
}
