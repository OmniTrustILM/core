package com.otilm.core.service.handler.key;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v2.CryptographicOperationsSyncApiClient;
import com.otilm.api.interfaces.client.v2.KeySyncApiClient;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.cryptography.key.KeyRequestType;
import com.otilm.api.model.client.cryptography.operations.CipherDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.CipherRequestData;
import com.otilm.api.model.client.cryptography.operations.CipherResponseData;
import com.otilm.api.model.client.cryptography.operations.DecryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.EncryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignatureRequestData;
import com.otilm.api.model.client.cryptography.operations.SignatureResponseData;
import com.otilm.api.model.client.cryptography.operations.VerificationResponseData;
import com.otilm.api.model.client.cryptography.operations.VerifyDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.VerifyDataResponseDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.enums.cryptography.EncryptionAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.common.v2.OperationExecutionMode;
import com.otilm.api.model.connector.common.v2.OperationStatus;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.v2.KeyScopedRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.OperationResponseValidator;
import com.otilm.api.model.connector.cryptography.v2.OperationTrackingRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.TokenProfileScopedRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.CreateKeyAttributesRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.CreateKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.DestroyKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ExportKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ExportKeyResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportKeyAttributesRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportKeyResultRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyCreationResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyCreationStatusResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyEntryV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyExportableAttribute;
import com.otilm.api.model.connector.cryptography.v2.key.KeyHandleV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyOperationResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyPairDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyPairOperationStatusResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyResolutionV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListedKeyPairV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.SecretKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.SecretKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.SecretKeyOperationStatusResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.TransferableKeyTypeV2Dto;
import com.otilm.api.model.connector.cryptography.v2.material.EncryptedKeyMaterialV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.CipherDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.SignDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.SignDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.VerifyDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.VerifyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.CipherDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.SignatureDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.SignatureResponseItemV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.VerificationResponseItemV2Dto;
import com.otilm.api.model.core.secret.Passphrase;
import com.otilm.core.attribute.EncryptionAlgorithmMapping;
import com.otilm.core.attribute.EncryptionAlgorithmUtils;
import com.otilm.core.attribute.EncryptionOperationAttributes;
import com.otilm.core.attribute.SignatureAlgorithmMapping;
import com.otilm.core.attribute.SignatureAlgorithmUtils;
import com.otilm.core.attribute.SignatureOperationAttributes;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.attribute.engine.OutboundSecretContainment;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.client.CryptographyV2ApiClients;
import com.otilm.core.key.description.KeyParameters;
import com.otilm.core.key.description.ProviderKeyItems;
import com.otilm.core.key.description.ProviderKeyItems.DescribedPair;
import com.otilm.core.key.normalization.NormalizedKey;
import com.otilm.core.model.crypto.CryptographicKeyFullModel;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.crypto.KeyImportAttempt;
import com.otilm.core.model.crypto.KeyImportTerms;
import com.otilm.core.model.crypto.KeyMaterial;
import com.otilm.core.model.crypto.KeyOperationScope;
import com.otilm.core.model.crypto.ProviderKeyEntry;
import com.otilm.core.model.crypto.ProviderKeyEntryPage;
import com.otilm.core.model.crypto.ProviderKeyItem;
import com.otilm.core.model.crypto.ProviderKeyPair;
import com.otilm.core.model.crypto.RemoteKeyReference;
import com.otilm.core.model.crypto.TokenInstanceBasicModel;
import com.otilm.core.model.crypto.TokenProfileBasicModel;
import com.otilm.core.model.crypto.TokenProfileFullModel;
import com.otilm.core.model.crypto.TransferableKeyType;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.OperationAttributeResolver;
import com.otilm.core.service.handler.key.KeyOperationCache.ScopeRows;
import com.otilm.core.util.AttributeDefinitionUtils;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiFunction;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * Synchronous stateless cryptography-provider v2 key management.
 */
@Slf4j
public class KeyProviderV2Adapter implements KeyProviderAdapter {

    private static final String IMPORT_REFUSED = "The connector refused to import the key (%s).";
    private static final String DESTROY_REFUSED = "The connector refused to destroy the imported key (%s).";
    private static final String DESTROY_FAILED = "The connector failed to destroy the imported key.";
    private static final String NO_DESTROY_HANDLE = "V2 key destruction requires a non-empty metadata handle.";
    private static final String IMPORT_FAILED = "The connector failed to import the key.";
    private static final String IMPORT_UNREPORTED = "The connector failed to report on the key import.";
    private static final String LIST_REFUSED = "The connector refused to list the key pairs (%s).";
    private static final String LIST_FAILED = "The connector failed to list the key pairs.";
    private static final String RESOLVE_REFUSED = "The connector refused to resolve the key pairs (%s).";
    private static final String RESOLVE_FAILED = "The connector failed to resolve the key pairs.";
    private static final String SIGN_REFUSED = "signing request";
    private static final String SIGN_SCHEMA_REFUSED = "request for the signature attributes";
    private static final String NAMED_ON_ONBOARDING = null;
    private static final KeyMaterial KEPT_ON_TOKEN = null;
    private static final String IDENTIFIED_BY_POSITION = null;

    private final KeyOperationScopeSource scopeSource;
    private final KeyOperationCache operationCache;
    private final ApiClientConnectorInfo connectorInfo;
    private final KeySyncApiClient keyManagementSyncApiClient;
    private final AttributeEngine attributeEngine;
    private final OperationAttributeResolver operationAttributeResolver;
    private final OutboundSecretContainment outboundSecretContainment;
    private final CryptographicOperationsSyncApiClient operationsApiClient;
    private final ConnectorCapabilityService connectorCapabilityService;
    private final OperationResponseValidator responseValidator;

    public KeyProviderV2Adapter(CryptographyV2ApiClients apiClients, ApiClientConnectorInfo connectorInfo,
            AttributeEngine attributeEngine, OperationAttributeResolver operationAttributeResolver,
            OutboundSecretContainment outboundSecretContainment, ConnectorCapabilityService connectorCapabilityService,
            OperationResponseValidator responseValidator, KeyOperationScopeSource scopeSource,
            KeyOperationCache operationCache) {
        this.scopeSource = scopeSource;
        this.operationCache = operationCache;
        this.connectorInfo = connectorInfo;
        this.attributeEngine = attributeEngine;
        this.operationAttributeResolver = operationAttributeResolver;
        this.outboundSecretContainment = outboundSecretContainment;
        this.connectorCapabilityService = connectorCapabilityService;
        this.responseValidator = responseValidator;
        this.keyManagementSyncApiClient = apiClients.getKeyManagementApiClient(connectorInfo);
        this.operationsApiClient = apiClients.getCryptographicOperationsApiClient(connectorInfo);
    }

    @Override
    public List<ProviderKeyItem> listKeys(TokenInstanceBasicModel tokenInstance) {
        throw new UnsupportedOperationException("Stateless provider key listing is not implemented.");
    }

    @Override
    public void destroyKeyItem(CryptographicKeyFullModel cryptographicKey, RemoteKeyReference reference)
            throws ConnectorException {
        if (!(reference instanceof RemoteKeyReference.MetadataReference(List<MetadataAttribute> keyMeta))
                || keyMeta == null || keyMeta.isEmpty()) {
            throw new IllegalArgumentException(NO_DESTROY_HANDLE);
        }
        DestroyKeyRequestV2Dto request = destroyRequest(tokenProfileScopedRequest(cryptographicKey.tokenProfile()),
                keyMeta);

        try {
            ResponseEntity<KeyOperationResponseV2Dto> response = keyManagementSyncApiClient
                    .destroyKey(connectorInfo, request);
            KeyOperationResponseV2Dto body = response.getBody();
            if (response.getStatusCode().value() != 200 || body == null || body.getOperationMeta() != null) {
                throw new ConnectorException("Connector did not confirm synchronous key destruction.");
            }
        } catch (ConnectorException e) {
            if (isAlreadyGone(e)) {
                log
                        .info("Key item '{}' for key {} was not found on the remote token; treating destruction as successful",
                                reference.toIdentifierString(), cryptographicKey.toIdentifierString());
            } else if (TokenInstanceStatus.DEACTIVATED.equals(cryptographicKey.tokenInstance().status())) {
                log
                        .warn("Key item '{}' destruction failed; allowing local cleanup because Token '{}' is DEACTIVATED.",
                                reference.toIdentifierString(), cryptographicKey.tokenInstance().toIdentifierString());
            } else {
                throw e;
            }
        }
    }

    @Override
    public List<ProviderKeyItem> createKey(TokenProfileFullModel tokenProfile, KeyRequestType type,
            List<RequestAttribute> attributes, String keyName, boolean exportable) throws ConnectorException {
        CreateKeyRequestV2Dto request = createKeyRequest(tokenProfile, type, attributes, exportable);
        ResponseEntity<KeyCreationResponseV2Dto> response = keyManagementSyncApiClient
                .createKey(connectorInfo, request);
        KeyCreationResponseV2Dto body = response.getBody();
        if (response.getStatusCode().value() != 200 || body == null || body.getKeyRequestType() != type) {
            throw new ConnectorException("Connector did not return the requested synchronous key creation result.");
        }

        if (body instanceof KeyPairDataResponseV2Dto keyPair) {
            List<ProviderKeyItem> keyItems = toCreatedKeyPair(keyPair, keyName);
            List<String> keyReferences = keyItems
                    .stream()
                    .map(ProviderKeyItem::reference)
                    .map(RemoteKeyReference::toIdentifierString)
                    .toList();
            log
                    .info("A key pair has been created for token profile {} through connector {}; Key references: {}",
                            tokenProfile.toIdentifierString(), connectorInfo.getUuid(), keyReferences);
            return keyItems;
        }
        if (body instanceof SecretKeyDataResponseV2Dto secretKey) {
            ProviderKeyItem secretKeyItem = toSecretKeyItem(keyName, secretKey);
            log
                    .info("A secret key has been created for token profile {} through connector {}; Key reference: {}",
                            tokenProfile.toIdentifierString(), connectorInfo.getUuid(),
                            secretKeyItem.reference().toIdentifierString());
            return List.of(secretKeyItem);
        }
        throw new ConnectorException("Connector returned an unsupported key creation result.");
    }

    private CreateKeyRequestV2Dto createKeyRequest(TokenProfileFullModel tokenProfile, KeyRequestType type,
            List<RequestAttribute> attributes, boolean exportable) throws ConnectorException {
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(tokenProfile);
        String keyCreationId = UUID.randomUUID().toString();
        CreateKeyRequestV2Dto request = new CreateKeyRequestV2Dto();
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setTokenProfileAttributes(scope.getTokenProfileAttributes());
        request.setKeyRequestType(type);
        request.setExecutionMode(OperationExecutionMode.SYNCHRONOUS);
        request.setKeyCreationId(keyCreationId);
        request.setCreateKeyAttributes(withExportableIntent(tokenProfile, attributes, exportable));
        return request;
    }

    /**
     * The create attributes with the contract-reserved exportable intent stated on them, for a connector that declares
     * key export. A connector that does not has no term for the attribute and receives none, whatever the caller
     * stated. The intent travels as an attribute so that a replay under the same {@code keyCreationId} carries
     * identical terms.
     */
    private List<RequestAttribute> withExportableIntent(TokenProfileFullModel tokenProfile,
            List<RequestAttribute> attributes, boolean exportable) {
        List<RequestAttribute> stated = new ArrayList<>(attributes == null ? List.of() : attributes);
        stated.removeIf(attribute -> KeyExportableAttribute.NAME.equals(attribute.getName()));
        if (!connectorCapabilityService
                .supports(tokenProfile.tokenInstance().connectorInterface(), FeatureFlag.KEY_EXPORT)) {
            return stated;
        }
        stated.add(KeyExportableAttribute.request(exportable));
        return stated;
    }

    private List<ProviderKeyItem> toCreatedKeyPair(KeyPairDataResponseV2Dto response, String keyName) {
        PublicKeyDataResponseV2Dto publicKey = response.getPublicKeyData();
        String publicKeyName = ProviderKeyPair.publicKeyName(keyName);
        ProviderKeyItem publicKeyItem = toKeyItem(publicKeyName, publicKey.getKeyData(), publicKey.getKeyMeta(),
                spkiMaterial(publicKey));

        PrivateKeyDataResponseV2Dto privateKey = response.getPrivateKeyData();
        String privateKeyName = ProviderKeyPair.privateKeyName(keyName);
        ProviderKeyItem privateKeyItem = toKeyItem(privateKeyName, privateKey.getKeyData(), privateKey.getKeyMeta(),
                storedIdentifier(privateKey, publicKey));
        DescribedPair described = ProviderKeyItems.describedPair(publicKeyItem, privateKeyItem);
        return List.of(described.publicKey(), described.privateKey());
    }

    private static KeyMaterial spkiMaterial(PublicKeyDataResponseV2Dto publicKey) {
        byte[] publicKeySpki = publicKey.getKeyData().getPublicKeySpki();
        return new KeyMaterial(KeyFormat.SPKI, Base64.getEncoder().encodeToString(publicKeySpki));
    }

    private static KeyMaterial storedIdentifier(PrivateKeyDataResponseV2Dto privateKey,
            PublicKeyDataResponseV2Dto publicKey) {
        byte[] ownIdentifier = privateKey.getKeyData().getAlgorithmIdentifier();
        if (ownIdentifier != null) {
            return new KeyMaterial(KeyFormat.ALGORITHM_IDENTIFIER, Base64.getEncoder().encodeToString(ownIdentifier));
        }
        if (publicKey == null) {
            return KEPT_ON_TOKEN;
        }
        return KeyParameters
                .ofSpki(publicKey.getKeyData().getPublicKeySpki())
                .map(parameters -> new KeyMaterial(KeyFormat.ALGORITHM_IDENTIFIER, parameters.base64Identifier()))
                .orElse(KEPT_ON_TOKEN);
    }

    private ProviderKeyItem toKeyItem(String name, KeyDataV2Dto data, List<MetadataAttribute> keyMeta,
            KeyMaterial material) {
        KeyType type = switch (data.getType()) {
            case PUBLIC -> KeyType.PUBLIC_KEY;
            case PRIVATE -> KeyType.PRIVATE_KEY;
            case SECRET -> KeyType.SECRET_KEY;
        };
        RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(keyMeta);
        return new ProviderKeyItem(name, type, data.getAlgorithm(), statedLength(data), reference, material,
                data.getMetadata());
    }

    private ProviderKeyItem toSecretKeyItem(String keyName, SecretKeyDataResponseV2Dto secretKey) {
        ProviderKeyItem stated = toKeyItem(keyName, secretKey.getKeyData(), secretKey.getKeyMeta(), KEPT_ON_TOKEN);
        return ProviderKeyItems.described(stated);
    }

    private static Integer statedLength(KeyDataV2Dto data) {
        return switch (data) {
            case SecretKeyDataV2Dto secretKey -> secretKey.getLength();
            case PrivateKeyDataV2Dto privateKey -> privateKey.getLength();
            case PublicKeyDataV2Dto sizedBySpki -> null;
        };
    }

    @Override
    public List<TransferableKeyType> listExportableKeyTypes(TokenProfileFullModel tokenProfile)
            throws ConnectorException {
        return transferable(keyManagementSyncApiClient
                .listExportableKeyTypes(connectorInfo, tokenProfileScopedRequest(tokenProfile)));
    }

    @Override
    public ProviderKeyEntryPage listKeyPairs(TokenProfileFullModel tokenProfile, int offset, int limit)
            throws ConnectorException {
        ScopeRows scopeRows = scopeRowsOf(tokenProfile);
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(scopeRows);
        ListKeysRequestV2Dto request = ListKeysRequestV2Dto
                .builder()
                .scope(scope)
                .keyRequestType(KeyRequestType.KEY_PAIR)
                .offset(offset)
                .limit(limit)
                .build();
        ListKeysResponseV2Dto page = sendWithTokenSecrets(
                listing -> keyManagementSyncApiClient.listKeys(connectorInfo, listing), request, LIST_REFUSED,
                LIST_FAILED);
        // The listed metadata reaches the caller and the inventory, so it gets the same containment as a schema.
        Set<String> secrets = scopeSecrets(scopeRows, scope);
        withholdDiagnosticsQuotingASecret(page.getItems(), secrets);
        outboundSecretContainment.assertNoExpandedSecretOutbound(page, secrets);
        List<ProviderKeyEntry> entries = page.getItems().stream().map(this::toKeyPairEntry).toList();
        return new ProviderKeyEntryPage(entries, page.getTotalItems());
    }

    /** The client refuses an entry holding a key of another type than the request names. */
    private ProviderKeyEntry toKeyPairEntry(KeyEntryV2Dto entry) {
        ProviderKeyPair keyPair = entry.getKey() == null ? null : toListedKeyPair((ListedKeyPairV2Dto) entry.getKey());
        KeyDataV2Dto keyData = entry.getKeyData();
        KeyAlgorithm algorithm = keyData == null ? null : keyData.getAlgorithm();
        Integer length = keyData == null ? null : statedLength(keyData);
        return new ProviderKeyEntry(entry.getStatus(), entry.getDiagnostic(), entry.getStorageName(), keyPair,
                algorithm, length, identifierOf(keyData));
    }

    private ProviderKeyEntry toResolvedKeyPairEntry(KeyResolutionV2Dto resolution) {
        return toKeyPairEntry(resolution).withCreateKeyAttributes(resolution.getCreateKeyAttributes());
    }

    private static AlgorithmIdentifier identifierOf(KeyDataV2Dto keyData) {
        if (!(keyData instanceof PrivateKeyDataV2Dto privateKey) || privateKey.getAlgorithmIdentifier() == null) {
            return null;
        }
        return AlgorithmIdentifier.getInstance(privateKey.getAlgorithmIdentifier());
    }

    /**
     * A diagnostic quoting a secret loses its text alone, before the echo check, so the rest of the answer still
     * reaches the caller. A short secret may occur in a diagnostic by chance.
     */
    private static void withholdDiagnosticsQuotingASecret(List<? extends KeyEntryV2Dto> entries, Set<String> secrets) {
        for (KeyEntryV2Dto entry : entries) {
            String diagnostic = entry.getDiagnostic();
            if (diagnostic != null
                    && secrets.stream().anyMatch(secret -> !secret.isEmpty() && diagnostic.contains(secret))) {
                entry.setDiagnostic(null);
            }
        }
    }

    /**
     * The request carries the token's and the profile's secrets, so the connector's words are replaced when the call
     * does not succeed, while the verdict callers classify the failure by (type, status, error code) is kept.
     */
    private <S, T> T sendKeepingTheVerdict(ConnectorCall<S, T> call, S request, String refused)
            throws ConnectorException {
        try {
            return call.call(request);
        } catch (ConnectorException e) {
            throw outboundSecretContainment.withoutWords(e, refused);
        } catch (ValidationException e) {
            throw outboundSecretContainment.validationRefusalWithoutWords(refused);
        }
    }

    /**
     * The request carries the token's and the profile's secrets, so the connector's words are dropped when the call
     * does not succeed: a refusal is named by its error code, anything else is a failure.
     */
    private <S, T> T sendWithTokenSecrets(ConnectorCall<S, T> call, S request, String refusedFormat,
            String failedMessage) throws ConnectorServerException {
        try {
            return call.call(request);
        } catch (ConnectorException | RuntimeException e) {
            if (e instanceof ConnectorProblemException problem && isRefusal(problem.getProblemDetail())) {
                throw new ValidationException(ValidationError
                        .create(refusedFormat.formatted(problem.getProblemDetail().getErrorCode().name())));
            }
            throw connectorFault(failedMessage);
        }
    }

    private ProviderKeyPair toListedKeyPair(ListedKeyPairV2Dto listed) {
        PrivateKeyDataResponseV2Dto privateKey = listed.getPrivateKeyData();
        PublicKeyDataResponseV2Dto publicKey = listed.getPublicKeyData();
        ProviderKeyItem privateKeyItem = toKeyItem(NAMED_ON_ONBOARDING, privateKey.getKeyData(),
                privateKey.getKeyMeta(), storedIdentifier(privateKey, publicKey));
        if (publicKey == null) {
            return new ProviderKeyPair(listed.getKeyPairMeta(), ProviderKeyItems.described(privateKeyItem), null);
        }
        ProviderKeyItem publicKeyItem = toKeyItem(NAMED_ON_ONBOARDING, publicKey.getKeyData(), publicKey.getKeyMeta(),
                spkiMaterial(publicKey));
        DescribedPair described = ProviderKeyItems.describedPair(publicKeyItem, privateKeyItem);
        return new ProviderKeyPair(listed.getKeyPairMeta(), described.privateKey(), described.publicKey());
    }

    @Override
    public List<ProviderKeyEntry> resolveKeyPairs(TokenProfileFullModel tokenProfile,
            List<List<MetadataAttribute>> keyPairMetas) throws ConnectorException {
        ScopeRows scopeRows = scopeRowsOf(tokenProfile);
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(scopeRows);
        IdentifiedBatch<KeyHandleV2Dto> batch = IdentifiedBatch
                .of(keyPairMetas, handle -> IDENTIFIED_BY_POSITION,
                        (handle, identifier) -> new KeyHandleV2Dto(identifier, handle));
        ResolveKeysRequestV2Dto request = ResolveKeysRequestV2Dto
                .builder()
                .scope(scope)
                .keyRequestType(KeyRequestType.KEY_PAIR)
                .keys(batch.items())
                .build();
        ResolveKeysResponseV2Dto response = sendWithTokenSecrets(
                resolution -> keyManagementSyncApiClient.resolveKeys(connectorInfo, resolution), request,
                RESOLVE_REFUSED, RESOLVE_FAILED);
        // The found pairs reach the caller and the inventory, as a listed page does.
        Set<String> secrets = scopeSecrets(scopeRows, scope);
        withholdDiagnosticsQuotingASecret(response.getResults(), secrets);
        outboundSecretContainment.assertNoExpandedSecretOutbound(response, secrets);
        return inRequestOrder(response.getResults(), batch, KeyResolutionV2Dto::getIdentifier,
                (result, callerIdentifier) -> toResolvedKeyPairEntry(result));
    }

    @Override
    public List<TransferableKeyType> listImportableKeyTypes(TokenProfileFullModel tokenProfile)
            throws ConnectorException {
        return transferable(keyManagementSyncApiClient
                .listImportableKeyTypes(connectorInfo, tokenProfileScopedRequest(tokenProfile)));
    }

    private static List<TransferableKeyType> transferable(List<? extends TransferableKeyTypeV2Dto> declared) {
        return declared
                .stream()
                .map(type -> new TransferableKeyType(type.getKeyRequestType(), type.getAlgorithms()))
                .toList();
    }

    @Override
    public List<BaseAttribute> listCreateKeyAttributes(TokenProfileFullModel tokenProfile, KeyRequestType type)
            throws ConnectorException {
        TokenProfileScopedRequestV2Dto tokenProfileScopedRequest = tokenProfileScopedRequest(tokenProfile);
        CreateKeyAttributesRequestV2Dto attributes = CreateKeyAttributesRequestV2Dto
                .fromTokenProfileScopedRequest(tokenProfileScopedRequest, type);
        Set<String> expandedSecrets = new HashSet<>();
        outboundSecretContainment.recordExpandedSecretsFromRequest(attributes.getTokenAttributes(), expandedSecrets);
        outboundSecretContainment
                .recordExpandedSecretsFromRequest(attributes.getTokenProfileAttributes(), expandedSecrets);
        List<BaseAttribute> definitions = keyManagementSyncApiClient.listCreateKeyAttributes(connectorInfo, attributes);
        outboundSecretContainment.assertNoExpandedSecretOutbound(definitions, expandedSecrets);
        return withoutReservedExportable(definitions);
    }

    @Override
    public List<BaseAttribute> listImportKeyAttributes(TokenProfileFullModel tokenProfile, KeyRequestType type)
            throws ConnectorException {
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(tokenProfile);
        ImportKeyAttributesRequestV2Dto request = new ImportKeyAttributesRequestV2Dto();
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setTokenProfileAttributes(scope.getTokenProfileAttributes());
        request.setKeyRequestType(type);
        return publishDefinitions(request,
                withoutReservedExportable(keyManagementSyncApiClient.listImportKeyAttributes(connectorInfo, request)));
    }

    /**
     * The schema without the contract-reserved exportable attribute. Core takes the intent from the request's own field
     * and states it to the connector itself, so offering the attribute as well would give a caller a second control
     * that the stated intent then overrides.
     */
    private static List<BaseAttribute> withoutReservedExportable(List<BaseAttribute> definitions) {
        return definitions
                .stream()
                .filter(definition -> !KeyExportableAttribute.NAME.equals(definition.getName()))
                .toList();
    }

    private TokenProfileScopedRequestV2Dto tokenProfileScopedRequest(TokenProfileBasicModel tokenProfile)
            throws ConnectorException {
        return tokenProfileScopedRequest(scopeRowsOf(tokenProfile));
    }

    private TokenProfileScopedRequestV2Dto tokenProfileScopedRequest(KeyOperationScope scope)
            throws ConnectorException {
        return tokenProfileScopedRequest(scopeRowsOf(scope));
    }

    private TokenProfileScopedRequestV2Dto tokenProfileScopedRequest(ScopeRows scopeRows) throws ConnectorException {
        List<RequestAttribute> resolvedTokenAttributes = resolved(scopeRows.tokenRows());
        List<RequestAttribute> resolvedTokenProfileAttributes = resolved(scopeRows.tokenProfileRows());

        TokenProfileScopedRequestV2Dto request = new TokenProfileScopedRequestV2Dto();
        request.setTokenAttributes(resolvedTokenAttributes);
        request.setTokenProfileAttributes(resolvedTokenProfileAttributes);
        return request;
    }

    private ScopeRows scopeRowsOf(TokenProfileBasicModel tokenProfile) {
        return scopeRowsOf(new KeyOperationScope(tokenProfile.uuid(), tokenProfile.tokenInstanceReferenceUuid()));
    }

    private ScopeRows scopeRowsOf(KeyOperationScope scope) {
        return operationCache.scopeRows(scope, UUID.fromString(connectorInfo.getUuid()));
    }

    /** Only the stored rows are cached. Secrets are decrypted and references resolved for every request. */
    private List<RequestAttribute> resolved(List<ObjectAttributeContent> storedRows) throws ConnectorException {
        List<RequestAttribute> storedAttributes = AttributeVersionHelper.toRequestAttributes(storedRows);
        return operationAttributeResolver
                .resolveForConnectorRequestAsSystem(UUID.fromString(connectorInfo.getUuid()), storedAttributes);
    }

    @Override
    public List<RequestAttribute> signatureAttributesFor(String algorithm) {
        Objects.requireNonNull(algorithm, "algorithm must not be null");
        String canonicalName = algorithm.replace("/PSS", "andMGF1");
        SignatureAlgorithm selection = SignatureAlgorithm
                .lookupByCode(canonicalName)
                .orElseThrow(() -> new NotSupportedException(
                        "Signature algorithm is not supported by the cryptography v2 contract: " + algorithm));
        return SignatureAlgorithmMapping.toAttributes(selection);
    }

    @Override
    public List<RequestAttribute> cipherAttributesFor(String cipherAlgorithm) {
        Objects.requireNonNull(cipherAlgorithm, "cipherAlgorithm must not be null");
        EncryptionAlgorithm selection = EncryptionAlgorithm
                .lookupByJcaName(cipherAlgorithm)
                .orElseThrow(() -> new NotSupportedException(
                        "Cipher algorithm is not supported by the cryptography v2 contract: " + cipherAlgorithm));
        return EncryptionAlgorithmMapping.toAttributes(selection);
    }

    @Override
    public boolean areSignatureAttributesSupportedByKey(CryptographicKeyItemOperationModel keyItem,
            List<RequestAttribute> signatureAttributes) throws ConnectorException, NotFoundException {
        List<RequestAttribute> submittedAttributes = orEmpty(signatureAttributes);
        SignatureAlgorithm selectedAlgorithm = SignatureOperationAttributes.resolveAlgorithm(submittedAttributes);
        TokenProfileScopedRequestV2Dto scope = keyOperationScoped(keyItem);
        KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, scope);
        List<BaseAttribute> connectorDefinitions = checkedSchema(
                schemaRequest -> operationsApiClient.listSignAttributes(connectorInfo, schemaRequest), request);
        return isSignatureAlgorithmSupported(connectorDefinitions, selectedAlgorithm);
    }

    /**
     * Checks the advertised offer and identifies the connector responsible for a malformed schema.
     */
    private boolean isSignatureAlgorithmSupported(List<BaseAttribute> connectorDefinitions,
            SignatureAlgorithm selectedAlgorithm) throws ConnectorException {
        try {
            List<SignatureAlgorithm> supportedAlgorithms = SignatureAlgorithmUtils
                    .extractSupportedSignatureAlgorithms(connectorDefinitions);
            return supportedAlgorithms.contains(selectedAlgorithm);
        } catch (ConnectorException e) {
            e.setConnector(connectorInfo);
            throw e;
        }
    }

    @Override
    public EncryptDataResponseDto encryptData(CryptographicKeyItemOperationModel keyItem, CipherDataRequestDto request)
            throws ConnectorException, NotFoundException {
        EncryptDataResponseDto result = new EncryptDataResponseDto();
        result
                .setEncryptedData(cipherData(keyItem, request,
                        schemaRequest -> operationsApiClient.listEncryptAttributes(connectorInfo, schemaRequest),
                        body -> operationsApiClient.encryptData(connectorInfo, body).getEncryptedData()));
        return result;
    }

    @Override
    public DecryptDataResponseDto decryptData(CryptographicKeyItemOperationModel keyItem, CipherDataRequestDto request)
            throws ConnectorException, NotFoundException {
        DecryptDataResponseDto result = new DecryptDataResponseDto();
        result
                .setDecryptedData(cipherData(keyItem, request,
                        schemaRequest -> operationsApiClient.listDecryptAttributes(connectorInfo, schemaRequest),
                        body -> operationsApiClient.decryptData(connectorInfo, body).getDecryptedData()));
        return result;
    }

    /**
     * Converts split cipher fields with {@link EncryptionOperationAttributes#toConnector} before
     * {@link #validatedScope} checks connector schema. Sends joint {@code encryptionAlgorithm}; restores batch order
     * with {@link #inRequestOrder}.
     */
    private List<CipherResponseData> cipherData(CryptographicKeyItemOperationModel keyItem,
            CipherDataRequestDto request, ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall,
            ConnectorCall<CipherDataRequestV2Dto, List<CipherDataV2Dto>> operationCall)
            throws ConnectorException, NotFoundException {
        List<RequestAttribute> submittedAttributes = orEmpty(request.getCipherAttributes());
        List<RequestAttribute> connectorAttributes = EncryptionOperationAttributes.toConnector(submittedAttributes);
        TokenProfileScopedRequestV2Dto scope = validatedScope(keyItem, schemaCall, connectorAttributes);
        IdentifiedBatch<CipherDataV2Dto> batch = cipherBatch(request.getCipherData());
        CipherDataRequestV2Dto body = keyScoped(new CipherDataRequestV2Dto(), keyItem, scope);
        body.setCipherAttributes(connectorAttributes);
        body.setCipherData(batch.items());
        return inRequestOrder(operationCall.call(body), batch, CipherDataV2Dto::getIdentifier, (item, identifier) -> {
            CipherResponseData data = new CipherResponseData();
            data.setData(encodeRequired(item.getData()));
            data.setIdentifier(identifier);
            return data;
        });
    }

    /**
     * Reads the algorithm from split fields or the original selector, without asking the connector. Execution checks
     * the converted selection against the connector's key-specific schema.
     */
    @Override
    public ResolvedSignatureAlgorithm resolveSignatureAlgorithm(CryptographicKeyItemOperationModel privateKeyItem,
            CryptographicKeyItemOperationModel publicKeyItem, List<RequestAttribute> signatureAttributes) {
        List<RequestAttribute> submittedAttributes = orEmpty(signatureAttributes);
        SignatureAlgorithm algorithm = SignatureOperationAttributes.resolveAlgorithm(submittedAttributes);
        if (!signsWith(algorithm, privateKeyItem.keyAlgorithm(), publicKeyItem.pqcParameterSpecName())) {
            String signingKey = publicKeyItem.pqcParameterSpecName() == null
                    ? privateKeyItem.keyAlgorithm().getCode()
                    : publicKeyItem.pqcParameterSpecName();
            throw new ValidationException(ValidationError
                    .create("Signature algorithm {} does not fit the signing key ({}).", algorithm.getCode(),
                            signingKey));
        }
        return ResolvedSignatureAlgorithm.of(algorithm);
    }

    /** A post-quantum algorithm is its key's parameter set, so it must name the one the key was generated with. */
    private static boolean signsWith(SignatureAlgorithm algorithm, KeyAlgorithm keyAlgorithm,
            String pqcParameterSpecName) {
        return switch (algorithm) {
            case SHA256_WITH_RSA, SHA384_WITH_RSA, SHA512_WITH_RSA, SHA256_WITH_RSA_PSS, SHA384_WITH_RSA_PSS,
                    SHA512_WITH_RSA_PSS ->
                keyAlgorithm == KeyAlgorithm.RSA;
            case SHA256_WITH_ECDSA, SHA384_WITH_ECDSA, SHA512_WITH_ECDSA -> keyAlgorithm == KeyAlgorithm.ECDSA;
            case ED25519, ED448 -> false;
            case FALCON_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_192S,
                    SLH_DSA_SHA2_192F, SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256F ->
                algorithm.getCode().equalsIgnoreCase(pqcParameterSpecName);
        };
    }

    @Override
    public SignDataResponseDto signData(CryptographicKeyItemOperationModel keyItem, SignDataRequestDto request)
            throws ConnectorException, NotFoundException {
        return signData(keyItem, request, SignatureInputMode.DATA);
    }

    @Override
    public SignDataResponseDto signData(CryptographicKeyItemOperationModel keyItem, SignDataRequestDto request,
            SignatureInputMode inputMode) throws ConnectorException, NotFoundException {
        List<RequestAttribute> submittedAttributes = orEmpty(request.getSignatureAttributes());
        List<RequestAttribute> connectorAttributes = SignatureOperationAttributes.toConnector(submittedAttributes);
        TokenProfileScopedRequestV2Dto scope = validatedSignScope(keyItem, connectorAttributes);
        IdentifiedBatch<SignatureDataV2Dto> batch = signatureBatch(request.getData());
        SignDataRequestV2Dto body = keyScoped(new SignDataRequestV2Dto(), keyItem, scope);
        body.setExecutionMode(OperationExecutionMode.SYNCHRONOUS);
        body.setSignatureAttributes(connectorAttributes);
        body.setData(batch.items());
        body.setSignatureInputMode(inputMode);
        ResponseEntity<SignDataResponseV2Dto> response = sendKeepingTheVerdict(
                signing -> operationsApiClient.signData(connectorInfo, signing), body, SIGN_REFUSED);
        SignDataResponseV2Dto responseBody = response.getBody();
        if (response.getStatusCode().value() != 200 || responseBody == null || responseBody.getSignatures() == null
                || responseBody.getSignatures().isEmpty() || responseBody.getOperationMeta() != null) {
            throw new ConnectorException("Connector did not return a synchronous signing result.");
        }
        SignDataResponseDto result = new SignDataResponseDto();
        result
                .setSignatures(inRequestOrder(responseBody.getSignatures(), batch,
                        SignatureResponseItemV2Dto::getIdentifier, (item, identifier) -> {
                            SignatureResponseData data = new SignatureResponseData();
                            data.setData(encodeRequired(item.getData()));
                            data.setIdentifier(identifier);
                            return data;
                        }));
        return result;
    }

    @Override
    public VerifyDataResponseDto verifyData(CryptographicKeyItemOperationModel keyItem, VerifyDataRequestDto request)
            throws ConnectorException, NotFoundException {
        if (request.getData() == null || request.getSignatures() == null
                || request.getData().size() != request.getSignatures().size()) {
            throw new ValidationException(ValidationError.create("Verification requires one signature per data item."));
        }
        requireAlignedIdentifiers(request.getData(), request.getSignatures());
        List<RequestAttribute> submittedAttributes = orEmpty(request.getSignatureAttributes());
        List<RequestAttribute> connectorAttributes = SignatureOperationAttributes.toConnector(submittedAttributes);
        TokenProfileScopedRequestV2Dto scope = validatedScope(keyItem,
                verifyRequest -> operationsApiClient.listVerifyAttributes(connectorInfo, verifyRequest),
                connectorAttributes);
        IdentifiedBatch<SignatureDataV2Dto> data = signatureBatch(request.getData());
        IdentifiedBatch<SignatureDataV2Dto> signatures = signatureBatch(request.getSignatures());
        VerifyDataRequestV2Dto body = keyScoped(new VerifyDataRequestV2Dto(), keyItem, scope);
        body.setSignatureAttributes(connectorAttributes);
        body.setData(data.items());
        body.setSignatures(signatures.items());
        VerifyDataResponseV2Dto response = operationsApiClient.verifyData(connectorInfo, body);
        if (response == null || response.getVerifications() == null) {
            throw new ConnectorException("Connector returned no verification result.", connectorInfo);
        }
        // The connector's free-form details reach the caller, so they get the same containment as a schema.
        assertNoExpandedSecretEchoed(scope, response);
        VerifyDataResponseDto result = new VerifyDataResponseDto();
        result
                .setVerifications(inRequestOrder(response.getVerifications(), data,
                        VerificationResponseItemV2Dto::getIdentifier, (item, identifier) -> {
                            VerificationResponseData verification = new VerificationResponseData();
                            verification.setResult(Boolean.TRUE.equals(item.getResult()));
                            verification.setIdentifier(identifier);
                            verification.setDetails(item.getDetails());
                            return verification;
                        }));
        return result;
    }

    /**
     * Publishes encrypt definitions through {@link EncryptionAlgorithmUtils#expandEncryptionAlgorithmDefinition}.
     * Checks raw connector definitions for secret echoes before replacing {@code encryptionAlgorithm} with RSA fields.
     */
    @Override
    public List<BaseAttribute> listEncryptAttributes(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return listOperationAttributes(keyItem,
                request -> operationsApiClient.listEncryptAttributes(connectorInfo, request),
                EncryptionAlgorithmUtils::expandEncryptionAlgorithmDefinition);
    }

    /** Publishes decrypt definitions with same RSA expansion and secret checks as {@link #listEncryptAttributes}. */
    @Override
    public List<BaseAttribute> listDecryptAttributes(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return listOperationAttributes(keyItem,
                request -> operationsApiClient.listDecryptAttributes(connectorInfo, request),
                EncryptionAlgorithmUtils::expandEncryptionAlgorithmDefinition);
    }

    @Override
    public List<BaseAttribute> listSignAttributes(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return listOperationAttributes(keyItem,
                request -> operationsApiClient.listSignAttributes(connectorInfo, request),
                SignatureAlgorithmUtils::expandSignatureAlgorithmDefinition);
    }

    @Override
    public List<BaseAttribute> listValidatedSignAttributes(CryptographicKeyItemOperationModel keyItem,
            List<RequestAttribute> signatureAttributes) throws ConnectorException, NotFoundException {
        Objects.requireNonNull(keyItem, "keyItem must not be null");
        Objects.requireNonNull(signatureAttributes, "signatureAttributes must not be null");
        SignatureAlgorithm selectedAlgorithm = SignatureOperationAttributes.resolveAlgorithm(signatureAttributes);
        ScopeRows scopeRows = scopeRowsOf(scopeSource.scopeOf(keyItem));
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(scopeRows);
        KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, scope);
        List<BaseAttribute> connectorDefinitions = checkedSchema(schemaRequest -> sendKeepingTheVerdict(
                listing -> operationsApiClient.listSignAttributes(connectorInfo, listing), schemaRequest,
                SIGN_SCHEMA_REFUSED), request);
        assertNoProtectedValueEchoed(scopeRows, scope, connectorDefinitions);
        if (!isSignatureAlgorithmSupported(connectorDefinitions, selectedAlgorithm)) {
            throw new ValidationException(
                    "The signature attribute values or their combination are not supported by the key.");
        }
        List<BaseAttribute> presentedDefinitions = expandOperationDefinitions(connectorDefinitions,
                SignatureAlgorithmUtils::expandSignatureAlgorithmDefinition);
        return publishDefinitions(request, presentedDefinitions);
    }

    @Override
    public List<BaseAttribute> listVerifyAttributes(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return listOperationAttributes(keyItem,
                request -> operationsApiClient.listVerifyAttributes(connectorInfo, request),
                SignatureAlgorithmUtils::expandSignatureAlgorithmDefinition);
    }

    @Override
    public List<BaseAttribute> listExportKeyAttributes(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return listOperationAttributes(keyItem,
                request -> keyManagementSyncApiClient.listExportKeyAttributes(connectorInfo, request));
    }

    /**
     * The connector's answer is checked twice before the envelope is handed on: it must echo no secret the request
     * carried, the passphrase included, and its descriptor must be the key the platform holds. The envelope itself is
     * never opened.
     */
    @Override
    public byte[] exportKey(CryptographicKeyItemOperationModel keyItem, HeldKey heldKey, Passphrase passphrase,
            List<RequestAttribute> attributes) throws ConnectorException, NotFoundException {
        List<RequestAttribute> stated = orEmpty(attributes);
        TokenProfileScopedRequestV2Dto scope = validatedScope(keyItem,
                exportRequest -> keyManagementSyncApiClient.listExportKeyAttributes(connectorInfo, exportRequest),
                stated);
        ExportKeyRequestV2Dto request = keyScoped(new ExportKeyRequestV2Dto(), keyItem, scope);
        request.setKeyRequestType(heldKey.type());
        request.setKeyReference(heldKey.keyReference() == null ? null : heldKey.keyReference().toString());
        request.setExportKeyAttributes(stated);
        String sentPassphrase = new String(passphrase.characters());
        request.setPassphrase(sentPassphrase);
        ExportKeyResponseV2Dto response = sendExport(request, keyItem.keyItemUuid());

        Set<String> sentSecrets = new HashSet<>();
        sentSecrets.add(sentPassphrase);
        outboundSecretContainment.recordExpandedSecretsFromRequest(scope.getTokenAttributes(), sentSecrets);
        outboundSecretContainment.recordExpandedSecretsFromRequest(scope.getTokenProfileAttributes(), sentSecrets);
        outboundSecretContainment.assertNoExpandedSecretOutbound(response, sentSecrets);
        if (!responseValidator.keyTransfer().validateExportedKeyDescriptor(descriptorOf(heldKey), response).isValid()) {
            throw connectorFault("Connector described a key other than the one the platform holds.");
        }
        return response.getMaterial().getEncryptedPrivateKeyInfo();
    }

    /**
     * The request carries the passphrase, so whatever the connector answers when the export does not succeed may carry
     * it back. Its words are dropped: a refusal is named by its error code, anything else is a failure.
     */
    private ExportKeyResponseV2Dto sendExport(ExportKeyRequestV2Dto request, UUID keyItemUuid)
            throws ConnectorServerException {
        try {
            return keyManagementSyncApiClient.exportKey(connectorInfo, request);
        } catch (ConnectorException | RuntimeException e) {
            if (e instanceof ConnectorProblemException problem && isRefusal(problem.getProblemDetail())) {
                throw new ValidationException(ValidationError
                        .create("The connector refused to export key item %s (%s)."
                                .formatted(keyItemUuid, problem.getProblemDetail().getErrorCode().name())));
            }
            throw connectorFault("The connector failed to export key item %s.".formatted(keyItemUuid));
        }
    }

    /**
     * The request carries the envelope and the passphrase that opens it, so the connector's answer is checked to echo
     * neither, and its words are dropped when the import does not succeed.
     */
    @Override
    public ImportAnswer importKey(KeyImportTerms terms, KeyImportAttempt attempt, NormalizedKey key, String keyName)
            throws ConnectorException {
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(terms.profile());
        ImportKeyRequestV2Dto request = importRequest(terms, attempt, key, scope);
        ResponseEntity<KeyCreationResponseV2Dto> response = sendImport(request);
        Set<String> sentSecrets = scopeSecrets(scope);
        sentSecrets.addAll(key.transportSecrets());
        KeyCreationResponseV2Dto body = response.getBody();
        if (body == null) {
            throw connectorFault(IMPORT_FAILED);
        }
        outboundSecretContainment.assertNoExpandedSecretOutbound(body, sentSecrets, attempt.secretDigests());
        if (response.getStatusCode().value() == HttpStatus.ACCEPTED.value()) {
            return new ImportAnswer.Running(body.getOperationMeta());
        }
        return imported(body, keyName);
    }

    private ImportKeyRequestV2Dto importRequest(KeyImportTerms terms, KeyImportAttempt attempt, NormalizedKey key,
            TokenProfileScopedRequestV2Dto scope) {
        ImportKeyRequestV2Dto request = new ImportKeyRequestV2Dto();
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setTokenProfileAttributes(scope.getTokenProfileAttributes());
        request.setKeyImportId(attempt.uuid().toString());
        request.setKeyReference(attempt.keyReference().toString());
        request
                .setExecutionMode(connectorCapabilityService
                        .supports(terms.profile().tokenInstance().connectorInterface(), FeatureFlag.ASYNCHRONOUS)
                                ? OperationExecutionMode.ASYNCHRONOUS
                                : OperationExecutionMode.SYNCHRONOUS);
        request.setKeyRequestType(terms.type());
        request.setImportKeyAttributes(orEmpty(terms.importAttributes()));
        EncryptedKeyMaterialV2Dto material = new EncryptedKeyMaterialV2Dto();
        material.setEncryptedPrivateKeyInfo(key.encryptedPrivateKeyInfo());
        request.setMaterial(material);
        char[] passphrase = key.transportPassphrase().characters();
        request.setPassphrase(new String(passphrase));
        Arrays.fill(passphrase, '\0');
        request.setExportable(terms.exportable());
        return request;
    }

    /**
     * A refusal is named by its error code, anything else is a failure. A connector that reports the import identifier
     * taken holds an import under it, so what it holds is still to be learned rather than refused.
     */
    private ResponseEntity<KeyCreationResponseV2Dto> sendImport(ImportKeyRequestV2Dto request)
            throws ConnectorServerException {
        try {
            return keyManagementSyncApiClient.importKey(connectorInfo, request);
        } catch (ConnectorException | RuntimeException e) {
            if (e instanceof ConnectorProblemException problem && isRefusal(problem.getProblemDetail())
                    && problem.getProblemDetail().getErrorCode() != ErrorCode.RESOURCE_ALREADY_EXISTS) {
                throw new ValidationException(ValidationError
                        .create(IMPORT_REFUSED.formatted(problem.getProblemDetail().getErrorCode().name())));
            }
            throw connectorFault(IMPORT_FAILED);
        }
    }

    @Override
    public ImportAnswer importKeyStatus(TokenProfileFullModel tokenProfile, List<MetadataAttribute> operationMeta,
            List<String> secretDigests, String keyName) throws ConnectorException {
        OperationTrackingRequestV2Dto request = new OperationTrackingRequestV2Dto();
        request.setOperationMeta(operationMeta);
        KeyCreationStatusResponseV2Dto status;
        try {
            status = keyManagementSyncApiClient.getImportKeyStatus(connectorInfo, request);
        } catch (ConnectorException | RuntimeException e) {
            throw connectorFault(IMPORT_UNREPORTED);
        }
        // Only a completed answer is stored, as the key it describes, so only then are the credentials looked up.
        Set<String> withheld = status.getStatus() == OperationStatus.COMPLETED
                ? scopeSecrets(tokenProfileScopedRequest(tokenProfile))
                : Set.of();
        outboundSecretContainment.assertNoExpandedSecretOutbound(status, withheld, secretDigests);
        return answerOf(status, operationMeta, keyName);
    }

    @Override
    public ImportAnswer importKeyResult(TokenProfileFullModel tokenProfile, UUID keyImportId,
            List<String> secretDigests, String keyName) throws ConnectorException {
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(tokenProfile);
        ImportKeyResultRequestV2Dto request = new ImportKeyResultRequestV2Dto();
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setKeyImportId(keyImportId.toString());
        KeyCreationStatusResponseV2Dto status;
        try {
            status = keyManagementSyncApiClient.getImportKeyResult(connectorInfo, request);
        } catch (ConnectorException | RuntimeException e) {
            if (isNotTracked(e)) {
                return new ImportAnswer.NotAccepted();
            }
            throw connectorFault(IMPORT_UNREPORTED);
        }
        outboundSecretContainment.assertNoExpandedSecretOutbound(status, scopeSecrets(scope), secretDigests);
        return answerOf(status, null, keyName);
    }

    /** The credentials of the token and the token profile, which no answer about an import may carry back. */
    private Set<String> scopeSecrets(TokenProfileScopedRequestV2Dto scope) {
        Set<String> secrets = new HashSet<>();
        outboundSecretContainment.recordExpandedSecretsFromRequest(scope.getTokenAttributes(), secrets);
        outboundSecretContainment.recordExpandedSecretsFromRequest(scope.getTokenProfileAttributes(), secrets);
        return secrets;
    }

    /** Resolution sends a value the scope stores encrypted as plain content, so only its stored row marks it secret. */
    private Set<String> scopeSecrets(ScopeRows scopeRows, TokenProfileScopedRequestV2Dto sentScope) {
        Set<String> secrets = scopeSecrets(sentScope);
        secrets.addAll(protectedValuesOf(scopeRows, sentScope));
        return secrets;
    }

    @Override
    public void destroyImportedKeyItem(TokenProfileFullModel tokenProfile, List<MetadataAttribute> keyMeta)
            throws ConnectorException {
        if (keyMeta == null || keyMeta.isEmpty()) {
            throw new IllegalArgumentException(NO_DESTROY_HANDLE);
        }
        ResponseEntity<KeyOperationResponseV2Dto> response;
        try {
            DestroyKeyRequestV2Dto request = destroyRequest(tokenProfileScopedRequest(tokenProfile), keyMeta);
            response = keyManagementSyncApiClient.destroyKey(connectorInfo, request);
        } catch (ConnectorException | RuntimeException e) {
            // A connector that knows no such key may have destroyed it, or may no longer reach its token: no refusal.
            if (e instanceof ConnectorProblemException problem && isRefusal(problem.getProblemDetail())
                    && problem.getProblemDetail().getStatus() != HttpStatus.NOT_FOUND.value()) {
                throw new ValidationException(ValidationError
                        .create(DESTROY_REFUSED.formatted(problem.getProblemDetail().getErrorCode().name())));
            }
            throw connectorFault(DESTROY_FAILED);
        }
        KeyOperationResponseV2Dto body = response.getBody();
        if (response.getStatusCode().value() != HttpStatus.OK.value() || body == null
                || body.getOperationMeta() != null) {
            throw connectorFault(DESTROY_FAILED);
        }
    }

    private static DestroyKeyRequestV2Dto destroyRequest(TokenProfileScopedRequestV2Dto scope,
            List<MetadataAttribute> keyMeta) {
        DestroyKeyRequestV2Dto request = new DestroyKeyRequestV2Dto();
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setTokenProfileAttributes(scope.getTokenProfileAttributes());
        request.setKeyMeta(keyMeta);
        request.setExecutionMode(OperationExecutionMode.SYNCHRONOUS);
        return request;
    }

    @Override
    public boolean cancelImportKey(List<MetadataAttribute> operationMeta) {
        OperationTrackingRequestV2Dto request = new OperationTrackingRequestV2Dto();
        request.setOperationMeta(operationMeta);
        try {
            ResponseEntity<Void> response = keyManagementSyncApiClient.cancelImportKey(connectorInfo, request);
            return response != null && response.getStatusCode().value() == HttpStatus.NO_CONTENT.value();
        } catch (ConnectorException | RuntimeException e) {
            log
                    .info("Connector {} did not abort a key import: {}", connectorInfo.getUuid(),
                            e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * A connector with no record of the import says so with {@code OPERATION_NOT_TRACKED}, or answers 404 without a
     * problem document, as it arrives when the transport drops the document.
     */
    private static boolean isNotTracked(Exception e) {
        return e instanceof ConnectorEntityNotFoundException || e instanceof ConnectorProblemException problem
                && problem.getProblemDetail().getErrorCode() == ErrorCode.OPERATION_NOT_TRACKED;
    }

    /**
     * The connector answered 404, with or without the code of a missing resource: another status with that code, as a
     * gateway's problem document on a 503, says nothing about the key.
     */
    private static boolean isAlreadyGone(ConnectorException e) {
        return e instanceof ConnectorEntityNotFoundException || e instanceof ConnectorProblemException problem
                && problem.getProblemDetail().getStatus() == HttpStatus.NOT_FOUND.value()
                && problem.getProblemDetail().getErrorCode() == ErrorCode.RESOURCE_NOT_FOUND;
    }

    private ImportAnswer answerOf(KeyCreationStatusResponseV2Dto status, List<MetadataAttribute> operationMeta,
            String keyName) {
        return switch (status.getStatus()) {
            case IN_PROGRESS -> new ImportAnswer.Running(operationMeta);
            case COMPLETED -> imported(resultOf(status), keyName);
            case FAILED, CANCELLED -> new ImportAnswer.NotImported();
        };
    }

    private static KeyCreationResponseV2Dto resultOf(KeyCreationStatusResponseV2Dto status) {
        return switch (status) {
            case KeyPairOperationStatusResponseV2Dto keyPair -> keyPair.getResult();
            case SecretKeyOperationStatusResponseV2Dto secretKey -> secretKey.getResult();
        };
    }

    private ImportAnswer imported(KeyCreationResponseV2Dto body, String keyName) {
        List<ProviderKeyItem> items = switch (body) {
            case KeyPairDataResponseV2Dto keyPair -> toCreatedKeyPair(keyPair, keyName);
            case SecretKeyDataResponseV2Dto secretKey -> List.of(toSecretKeyItem(keyName, secretKey));
        };
        return new ImportAnswer.Imported(body.getKeyRequestType(), items);
    }

    /**
     * A client error the connector named with a code; 401 and 403 turn away the platform's credentials, not the key.
     */
    private static boolean isRefusal(ProblemDetailExtended problem) {
        int status = problem.getStatus();
        return problem.getErrorCode() != null && HttpStatus.Series.resolve(status) == HttpStatus.Series.CLIENT_ERROR
                && status != HttpStatus.UNAUTHORIZED.value() && status != HttpStatus.FORBIDDEN.value();
    }

    private ConnectorServerException connectorFault(String message) {
        ConnectorServerException fault = new ConnectorServerException(message, HttpStatus.BAD_GATEWAY);
        fault.setConnector(connectorInfo);
        return fault;
    }

    private static KeyDataV2Dto descriptorOf(HeldKey heldKey) {
        if (heldKey.type() == KeyRequestType.SECRET) {
            SecretKeyDataV2Dto secretKey = new SecretKeyDataV2Dto();
            secretKey.setAlgorithm(heldKey.algorithm());
            secretKey.setLength(heldKey.secretKeyLength());
            return secretKey;
        }
        PublicKeyDataV2Dto publicKey = new PublicKeyDataV2Dto();
        publicKey.setAlgorithm(heldKey.algorithm());
        publicKey.setPublicKeySpki(heldKey.publicKeySpki());
        return publicKey;
    }

    private List<BaseAttribute> listOperationAttributes(CryptographicKeyItemOperationModel keyItem,
            ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall)
            throws ConnectorException, NotFoundException {
        KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, keyOperationScoped(keyItem));
        return publishDefinitions(request, fetchSchema(schemaCall, request));
    }

    /**
     * Checks {@link #fetchSchema} result for secret echoes before applying RSA field expansion.
     * {@link #publishDefinitions} stores expanded definitions for attribute callbacks.
     */
    private List<BaseAttribute> listOperationAttributes(CryptographicKeyItemOperationModel keyItem,
            ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall,
            ConnectorCall<List<BaseAttribute>, List<BaseAttribute>> presentation)
            throws ConnectorException, NotFoundException {
        KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, keyOperationScoped(keyItem));
        List<BaseAttribute> connectorDefinitions = checkedSchema(schemaCall, request);
        List<BaseAttribute> presentedDefinitions = expandOperationDefinitions(connectorDefinitions, presentation);
        return publishDefinitions(request, presentedDefinitions);
    }

    /**
     * Adds connector identity to faults classified by the schema mapper without changing their type or cause.
     */
    private List<BaseAttribute> expandOperationDefinitions(List<BaseAttribute> connectorDefinitions,
            ConnectorCall<List<BaseAttribute>, List<BaseAttribute>> presentation) throws ConnectorException {
        try {
            return presentation.call(connectorDefinitions);
        } catch (ConnectorException e) {
            e.setConnector(connectorInfo);
            throw e;
        }
    }

    private <T extends KeyScopedRequestV2Dto> T keyScoped(T request, CryptographicKeyItemOperationModel keyItem,
            TokenProfileScopedRequestV2Dto scope) {
        if (!(keyItem.reference() instanceof RemoteKeyReference.MetadataReference(List<MetadataAttribute> keyMeta))
                || keyMeta == null || keyMeta.isEmpty()) {
            throw new ValidationException(
                    ValidationError.create("V2 cryptographic operations require a non-empty metadata handle."));
        }
        request.setTokenAttributes(scope.getTokenAttributes());
        request.setTokenProfileAttributes(scope.getTokenProfileAttributes());
        request.setKeyMeta(keyMeta);
        return request;
    }

    /** Resolves the profile only for stateless operations; callers need only identify the key item. */
    private TokenProfileScopedRequestV2Dto keyOperationScoped(CryptographicKeyItemOperationModel keyItem)
            throws ConnectorException, NotFoundException {
        return tokenProfileScopedRequest(scopeSource.scopeOf(keyItem));
    }

    private List<BaseAttribute> fetchSchema(ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall,
            KeyScopedRequestV2Dto request) throws ConnectorException {
        List<BaseAttribute> definitions = schemaCall.call(request);
        if (definitions == null) {
            throw new ConnectorException("Connector returned no attribute schema", connectorInfo);
        }
        return definitions;
    }

    /** A schema echoing a secret from the request is refused before anything reads it. */
    private List<BaseAttribute> checkedSchema(ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall,
            KeyScopedRequestV2Dto request) throws ConnectorException {
        List<BaseAttribute> definitions = fetchSchema(schemaCall, request);
        assertNoExpandedSecretEchoed(request, definitions);
        return definitions;
    }

    /**
     * Resolves the scope once from the rows its sign definitions are cached for, so the signature sends the attributes
     * the connector's schema was asked with.
     */
    private TokenProfileScopedRequestV2Dto validatedSignScope(CryptographicKeyItemOperationModel keyItem,
            List<RequestAttribute> attributes) throws ConnectorException, NotFoundException {
        ScopeRows scopeRows = scopeRowsOf(scopeSource.scopeOf(keyItem));
        TokenProfileScopedRequestV2Dto scope = tokenProfileScopedRequest(scopeRows);
        List<BaseAttribute> definitions = operationCache
                .signAttributeDefinitions(keyItem.keyItemUuid(), connectorInfo, scopeRows, () -> {
                    KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, scope);
                    List<BaseAttribute> answer = checkedSchema(schemaRequest -> sendKeepingTheVerdict(
                            listing -> operationsApiClient.listSignAttributes(connectorInfo, listing), schemaRequest,
                            SIGN_SCHEMA_REFUSED), request);
                    assertNoProtectedValueEchoed(scopeRows, scope, answer);
                    return answer;
                });
        AttributeDefinitionUtils.validateAttributes(definitions, attributes);
        return scope;
    }

    /** The cache keeps the answer for its TTL, so it must not hold a value the scope stores encrypted either. */
    private void assertNoProtectedValueEchoed(ScopeRows scopeRows, TokenProfileScopedRequestV2Dto sentScope,
            List<BaseAttribute> definitions) {
        outboundSecretContainment.assertNoExpandedSecretOutbound(definitions, protectedValuesOf(scopeRows, sentScope));
    }

    private Set<String> protectedValuesOf(ScopeRows scopeRows, TokenProfileScopedRequestV2Dto sentScope) {
        Set<String> protectedValues = new HashSet<>();
        outboundSecretContainment
                .recordProtectedValuesFromRequest(scopeRows.tokenRows(), sentScope.getTokenAttributes(),
                        protectedValues);
        outboundSecretContainment
                .recordProtectedValuesFromRequest(scopeRows.tokenProfileRows(), sentScope.getTokenProfileAttributes(),
                        protectedValues);
        return protectedValues;
    }

    private void assertNoExpandedSecretEchoed(TokenProfileScopedRequestV2Dto sentScope, Object payload) {
        outboundSecretContainment.assertNoExpandedSecretOutbound(payload, scopeSecrets(sentScope));
    }

    /** Guards expanded secrets and persists the schema so attribute callbacks can resolve against it. */
    private List<BaseAttribute> publishDefinitions(TokenProfileScopedRequestV2Dto request,
            List<BaseAttribute> definitions) throws ConnectorException {
        assertNoExpandedSecretEchoed(request, definitions);
        try {
            attributeEngine.updateDataAttributeDefinitions(UUID.fromString(connectorInfo.getUuid()), null, definitions);
        } catch (AttributeException e) {
            throw new ConnectorException("Unable to persist operation attributes returned by connector", e,
                    connectorInfo);
        }
        return definitions;
    }

    /**
     * Resolves the token-profile scope once. The submitted attributes are validated in memory against its checked
     * operation schema.
     */
    private TokenProfileScopedRequestV2Dto validatedScope(CryptographicKeyItemOperationModel keyItem,
            ConnectorCall<KeyScopedRequestV2Dto, List<BaseAttribute>> schemaCall, List<RequestAttribute> attributes)
            throws ConnectorException, NotFoundException {
        TokenProfileScopedRequestV2Dto scope = keyOperationScoped(keyItem);
        KeyScopedRequestV2Dto request = keyScoped(new KeyScopedRequestV2Dto(), keyItem, scope);
        List<BaseAttribute> definitions = checkedSchema(schemaCall, request);
        AttributeDefinitionUtils.validateAttributes(definitions, attributes);
        return scope;
    }

    /**
     * Restores the order Core sent from the positional identifiers it assigned, so a connector that correlates by
     * identifier and reorders the batch cannot hand the caller a silently permuted result.
     */
    private <S, R> List<R> inRequestOrder(List<S> items, IdentifiedBatch<?> batch, Function<S, String> identifierOf,
            ResultMapper<S, R> toResult) throws ConnectorException {
        List<String> callerIdentifiers = batch.callerIdentifiers();
        if (items.size() != callerIdentifiers.size()) {
            throw new ConnectorException("Connector returned " + items.size() + " results for "
                    + callerIdentifiers.size() + " request items.", connectorInfo);
        }
        List<S> ordered = new ArrayList<>(Collections.nCopies(callerIdentifiers.size(), null));
        for (S item : items) {
            int position = batch.position(identifierOf.apply(item), connectorInfo);
            if (ordered.get(position) != null) {
                throw new ConnectorException("Connector returned the same identifier twice.", connectorInfo);
            }
            ordered.set(position, item);
        }
        List<R> results = new ArrayList<>(ordered.size());
        for (int index = 0; index < ordered.size(); index++) {
            results.add(toResult.map(ordered.get(index), callerIdentifiers.get(index)));
        }
        return results;
    }

    /**
     * Core pairs data with signatures by position, so identifiers the caller sent on both lists must agree there;
     * otherwise each item would be verified against the signature the caller meant for another one.
     */
    private static void requireAlignedIdentifiers(List<SignatureRequestData> data,
            List<SignatureRequestData> signatures) {
        for (int index = 0; index < data.size(); index++) {
            String dataIdentifier = data.get(index).getIdentifier();
            String signatureIdentifier = signatures.get(index).getIdentifier();
            if (dataIdentifier != null && signatureIdentifier != null && !dataIdentifier.equals(signatureIdentifier)) {
                throw new ValidationException(
                        ValidationError.create("Data and signature identifiers must be sent in the same order."));
            }
        }
    }

    private static <T> List<T> orEmpty(List<T> listed) {
        return listed == null ? List.of() : listed;
    }

    private static IdentifiedBatch<CipherDataV2Dto> cipherBatch(List<CipherRequestData> items) {
        return IdentifiedBatch
                .of(items, CipherRequestData::getIdentifier,
                        (item, identifier) -> new CipherDataV2Dto(decode(item.getData()), identifier));
    }

    private static IdentifiedBatch<SignatureDataV2Dto> signatureBatch(List<SignatureRequestData> items) {
        return IdentifiedBatch
                .of(items, SignatureRequestData::getIdentifier,
                        (item, identifier) -> new SignatureDataV2Dto(decode(item.getData()), identifier));
    }

    private static byte[] decode(String base64) {
        if (base64 == null || base64.isEmpty()) {
            throw new ValidationException(ValidationError.create("Every batch item must carry data."));
        }
        return Base64.getDecoder().decode(base64);
    }

    private String encodeRequired(byte[] data) throws ConnectorException {
        if (data == null || data.length == 0) {
            throw new ConnectorException("Connector returned a batch item without data.", connectorInfo);
        }
        return Base64.getEncoder().encodeToString(data);
    }

    /** Sends every item under its position; the caller's identifiers (possibly null) come back by position. */
    private record IdentifiedBatch<T>(List<T> items, List<String> callerIdentifiers) {

        static <S, T> IdentifiedBatch<T> of(List<S> source, Function<S, String> identifierOf,
                BiFunction<S, String, T> toItem) {
            List<T> items = new ArrayList<>(source.size());
            List<String> callerIdentifiers = new ArrayList<>(source.size());
            for (int index = 0; index < source.size(); index++) {
                S item = source.get(index);
                callerIdentifiers.add(identifierOf.apply(item));
                items.add(toItem.apply(item, Integer.toString(index)));
            }
            return new IdentifiedBatch<>(List.copyOf(items), Collections.unmodifiableList(callerIdentifiers));
        }

        /** Resolves the position the connector echoed back, which is the position Core sent the item at. */
        int position(String positionalIdentifier, ApiClientConnectorInfo connector) throws ConnectorException {
            int position;
            try {
                position = Integer.parseInt(positionalIdentifier);
            } catch (NumberFormatException e) {
                throw new ConnectorException("Connector returned an identifier that was not part of the request.", e,
                        connector);
            }
            // parseInt also reads "+1", "01" and non-ASCII digits, none of which Core sent.
            boolean sent = position >= 0 && position < callerIdentifiers.size()
                    && Integer.toString(position).equals(positionalIdentifier);
            if (!sent) {
                throw new ConnectorException("Connector returned an identifier that was not part of the request.",
                        connector);
            }
            return position;
        }
    }

    @FunctionalInterface
    private interface ConnectorCall<S, T> {
        T call(S request) throws ConnectorException;
    }

    @FunctionalInterface
    private interface ResultMapper<S, R> {
        R map(S item, String callerIdentifier) throws ConnectorException;
    }

}
