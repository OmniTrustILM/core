package com.otilm.core.service.handler.key;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v2.CryptographicOperationsSyncApiClient;
import com.otilm.api.interfaces.client.v2.KeySyncApiClient;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.cryptography.key.KeyRequestType;
import com.otilm.api.model.client.cryptography.operations.CipherDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.CipherRequestData;
import com.otilm.api.model.client.cryptography.operations.DecryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.EncryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignatureRequestData;
import com.otilm.api.model.client.cryptography.operations.VerifyDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.VerifyDataResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.FileAttributeContentData;
import com.otilm.api.model.common.attribute.common.content.data.SecretAttributeContentData;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.BooleanAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.FileAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.SecretAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.IntegerAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.EncryptionAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.common.v2.OperationExecutionMode;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.v2.KeyScopedRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.OperationResponseValidator;
import com.otilm.api.model.connector.cryptography.v2.key.CreateKeyAttributesRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.CreateKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.DestroyKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ExportKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ExportKeyResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportKeyAttributesRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportableKeyTypeV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyCreationResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyEntryStatus;
import com.otilm.api.model.connector.cryptography.v2.key.KeyExportableAttribute;
import com.otilm.api.model.connector.cryptography.v2.key.KeyHandleV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyOperationResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyPairDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyResolutionV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListedKeyEntryV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListedKeyPairV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.SecretKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.SecretKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.material.EncryptedKeyMaterialV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.CipherDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.DecryptDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.EncryptDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.EncryptionAlgorithmAttribute;
import com.otilm.api.model.connector.cryptography.v2.operations.SignDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.SignDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.SignatureAlgorithmAttribute;
import com.otilm.api.model.connector.cryptography.v2.operations.VerifyDataRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.VerifyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.CipherDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.SignatureDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.SignatureResponseItemV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.data.VerificationResponseItemV2Dto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.secret.Passphrase;
import com.otilm.core.attribute.EncryptionAlgorithmMapping;
import com.otilm.core.attribute.RsaEncryptionAttributes;
import com.otilm.core.attribute.RsaSignatureAttributes;
import com.otilm.core.attribute.SignatureAlgorithmMapping;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.OutboundSecretContainment;
import com.otilm.core.attribute.engine.OutboundSecretLeakException;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.client.CryptographyV2ApiClients;
import com.otilm.core.model.connector.ImmutableConnectorFullModel;
import com.otilm.core.model.connector.ImmutableConnectorInterface;
import com.otilm.core.model.crypto.CryptographicKeyItemModelFixtures;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.crypto.ImmutableCryptographicKeyFullModel;
import com.otilm.core.model.crypto.ImmutableTokenInstanceFullModel;
import com.otilm.core.model.crypto.ImmutableTokenProfileFullModel;
import com.otilm.core.model.crypto.KeyMaterial;
import com.otilm.core.model.crypto.KeyOperationScope;
import com.otilm.core.model.crypto.ProviderKeyEntry;
import com.otilm.core.model.crypto.ProviderKeyEntryPage;
import com.otilm.core.model.crypto.ProviderKeyItem;
import com.otilm.core.model.crypto.ProviderKeyPair;
import com.otilm.core.model.crypto.RemoteKeyReference;
import com.otilm.core.model.crypto.TokenInstanceBasicModel;
import com.otilm.core.model.crypto.TransferableKeyType;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.OperationAttributeResolver;
import com.otilm.core.util.ExportEnvelopeFixtures;
import com.otilm.core.util.PqcKeyFixtures;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import jakarta.validation.Validation;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatcher;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import static com.otilm.core.util.builders.ListKeysResponseV2DtoBuilder.aKeyListing;
import static com.otilm.core.util.builders.ListedKeyEntryV2DtoBuilder.aListedKeyPair;
import static com.otilm.core.util.builders.ListedKeyEntryV2DtoBuilder.anUnusableKey;
import static com.otilm.core.util.builders.ListedKeyEntryV2DtoBuilder.keyPairMetaOf;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static com.otilm.core.util.builders.ResolveKeysResponseV2DtoBuilder.aKeyResolutionResponse;
import static com.otilm.core.util.builders.ResolveKeysResponseV2DtoBuilder.answered;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * Verifies scoped V2 key operations and containment of malformed or secret-bearing connector responses.
 */
class KeyProviderV2AdapterTest {

    private static final String TOKEN_SECRET = "resolved-provider-password";
    private static final char[] PASSPHRASE = "correct horse battery staple".toCharArray();
    private static final List<RequestAttribute> NO_ATTRIBUTES = List.of();
    /** The key Spring tests configure, so they still read their rows when they share this JVM. */
    private static final String TEST_APPLICATION_ENCRYPTION_KEY = "test123";

    private final KeyOperationScopeSource scopeSource = mock(KeyOperationScopeSource.class);
    private KeySyncApiClient client;
    private CryptographicOperationsSyncApiClient operationsClient;
    private KeyProviderV2Adapter adapter;
    private ImmutableTokenProfileFullModel profile;
    private ImmutableCryptographicKeyFullModel cryptographicKey;
    private AttributeEngine attributes;
    private OperationAttributeResolver resolver;
    private KeyOperationCache operationCache;

    @BeforeEach
    void wireAdapter() throws Exception {
        UUID connectorUuid = UUID.randomUUID();
        ImmutableConnectorFullModel connector = new ImmutableConnectorFullModel(connectorUuid, "connector",
                ConnectorVersion.V2, "http://connector.test", null, List.of(), ConnectorStatus.CONNECTED, null,
                List.of(), List.of());
        var token = new ImmutableTokenInstanceFullModel(UUID.randomUUID(), null, "token", TokenInstanceStatus.ACTIVATED,
                null, connectorUuid, connector.name(), null, null, Set.of());
        profile = new ImmutableTokenProfileFullModel(UUID.randomUUID(), "profile", null, token.name(), token.uuid(),
                true, List.of(KeyUsage.SIGN), token, connectorUuid, Map.of(), null, 0);
        cryptographicKey = new ImmutableCryptographicKeyFullModel(UUID.randomUUID(), "key", null, profile.uuid(),
                profile.tokenInstanceReferenceUuid(), profile, profile.tokenInstance(), Set.of(), null, null, null,
                List.of(), List.of());
        CryptographyV2ApiClients apiClients = mock(CryptographyV2ApiClients.class);
        attributes = mock(AttributeEngine.class);
        resolver = mock(OperationAttributeResolver.class);
        client = mock(KeySyncApiClient.class);
        operationsClient = mock(CryptographicOperationsSyncApiClient.class);
        when(apiClients.getKeyManagementApiClient(connector)).thenReturn(client);
        when(apiClients.getCryptographicOperationsApiClient(connector)).thenReturn(operationsClient);
        when(attributes.getStoredObjectDataAttributesContent(any())).thenReturn(List.of());
        when(resolver.resolveForConnectorRequestAsSystem(connectorUuid, List.of())).thenReturn(List.of());
        when(scopeSource.scopeOf(any()))
                .thenReturn(new KeyOperationScope(profile.uuid(), profile.tokenInstanceReferenceUuid()));
        operationCache = KeyOperationCacheFixtures.keyOperationCache(attributes);
        adapter = new KeyProviderV2Adapter(apiClients, connector, attributes, resolver,
                new OutboundSecretContainment(new ObjectMapper()), new ConnectorCapabilityService(),
                new OperationResponseValidator(Validation.buildDefaultValidatorFactory().getValidator()), scopeSource,
                operationCache);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private CryptographicKeyItemOperationModel v2KeyItem(List<MetadataAttribute> keyMeta) {
        return v2KeyItem(keyMeta, KeyAlgorithm.RSA);
    }

    private CryptographicKeyItemOperationModel v2KeyItem(List<MetadataAttribute> keyMeta, KeyAlgorithm keyAlgorithm) {
        return new CryptographicKeyItemOperationModel(UUID.randomUUID(), true, keyAlgorithm, KeyState.ACTIVE,
                KeyType.PRIVATE_KEY, List.of(KeyUsage.SIGN, KeyUsage.ENCRYPT), null,
                new RemoteKeyReference.MetadataReference(keyMeta), profile.connectorUuid(), null, UUID.randomUUID(),
                ConnectorInterface.CRYPTOGRAPHY, "v2", profile.tokenInstanceReferenceUuid(), profile.uuid());
    }

    private static CipherDataRequestDto standardCipherRequest() {
        CipherDataRequestDto request = new CipherDataRequestDto();
        request.setCipherAttributes(List.of(EncryptionAlgorithmAttribute.request(EncryptionAlgorithm.RSA_OAEP_SHA256)));
        CipherRequestData data = new CipherRequestData();
        data.setData("AQ==");
        request.setCipherData(List.of(data));
        return request;
    }

    static Stream<Arguments> supportedSignatureSelections() {
        return Stream
                .of(Arguments.of(KeyAlgorithm.RSA, SignatureAlgorithm.SHA256_WITH_RSA),
                        Arguments.of(KeyAlgorithm.RSA, SignatureAlgorithm.SHA384_WITH_RSA_PSS),
                        Arguments.of(KeyAlgorithm.ECDSA, SignatureAlgorithm.SHA256_WITH_ECDSA),
                        Arguments.of(KeyAlgorithm.MLDSA, SignatureAlgorithm.ML_DSA_65));
    }

    static Stream<Named<List<BaseAttribute>>> schemasOfferingNoAlgorithm() {
        return Stream
                .of(named("no algorithm definition", List.of()),
                        named("no algorithm choices", List.of(SignatureAlgorithmAttribute.definition(List.of()))));
    }

    static Stream<Arguments> invalidSignatureOffers() {
        DataAttributeV3 missingContent = SignatureAlgorithmAttribute.definition(List.of());
        missingContent.setContent(null);
        DataAttributeV3 numericCode = SignatureAlgorithmAttribute.definition(List.of());
        numericCode.setContent(List.of(new IntegerAttributeContentV3(256)));
        DataAttributeV3 unknownCodeAfterMatch = SignatureAlgorithmAttribute
                .definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA));
        unknownCodeAfterMatch
                .setContent(List
                        .of(new StringAttributeContentV3(SignatureAlgorithm.SHA256_WITH_RSA.getCode()),
                                new StringAttributeContentV3("UNKNOWN")));
        return Stream
                .of(Arguments
                        .of(named("duplicate definitions", List
                                .of(SignatureAlgorithmAttribute.definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA)),
                                        SignatureAlgorithmAttribute
                                                .definition(List.of(SignatureAlgorithm.SHA384_WITH_RSA)))),
                                "Connector publishes more than one signatureAlgorithm attribute definition."),
                        Arguments
                                .of(named("missing content", List.of(missingContent)),
                                        "Connector signatureAlgorithm definition must contain a list of algorithm codes."),
                        Arguments
                                .of(named("numeric code", List.of(numericCode)),
                                        "Connector signatureAlgorithm choices must contain string algorithm codes."),
                        Arguments
                                .of(named("unknown code after matching choice", List.of(unknownCodeAfterMatch)),
                                        "Connector signatureAlgorithm definition contains an unknown algorithm code."));
    }

    private static Stream<Exception> failuresEchoing(String echoed) {
        ProblemDetailExtended withoutCode = new ProblemDetailExtended();
        withoutCode.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
        withoutCode.setDetail(echoed);
        return Stream
                .of(new ConnectorProblemException(
                        ProblemDetailExtended.fromErrorCode(ErrorCode.INTERNAL_SERVER_ERROR, echoed, null, null)),
                        new ConnectorProblemException(
                                ProblemDetailExtended.fromErrorCode(ErrorCode.FORBIDDEN, echoed, null, null)),
                        new ConnectorProblemException(withoutCode),
                        new ConnectorServerException(echoed, HttpStatus.INTERNAL_SERVER_ERROR),
                        new ValidationException(echoed), new IllegalStateException(echoed));
    }

    private static DataAttributeV2 dataAttributeDefinition(String name, boolean required) {
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel(name);
        properties.setRequired(required);
        DataAttributeV2 definition = new DataAttributeV2();
        definition.setUuid(UUID.randomUUID().toString());
        definition.setName(name);
        definition.setContentType(AttributeContentType.STRING);
        definition.setProperties(properties);
        return definition;
    }

    /** The profile on a token whose cryptography interface declares the given features. */
    private ImmutableTokenProfileFullModel profileDeclaring(FeatureFlag... features) {
        ImmutableConnectorInterface cryptography = new ImmutableConnectorInterface(UUID.randomUUID(),
                ConnectorInterface.CRYPTOGRAPHY, "v2", List.of(features));
        var token = new ImmutableTokenInstanceFullModel(UUID.randomUUID(), null, "token", TokenInstanceStatus.ACTIVATED,
                null, profile.connectorUuid(), "connector", cryptography.uuid(), cryptography, Set.of());
        return new ImmutableTokenProfileFullModel(UUID.randomUUID(), "profile", null, token.name(), token.uuid(), true,
                List.of(KeyUsage.SIGN), token, profile.connectorUuid(), Map.of(), null, 0);
    }

    private static RequestAttribute stringAttribute(String name, String value) {
        RequestAttributeV2 attribute = new RequestAttributeV2();
        attribute.setName(name);
        attribute.setContent(List.of(new StringAttributeContentV2(value)));
        return attribute;
    }

    /** A resolved attribute as decryption gives a protected SECRET row, with the secret in a base content. */
    private static RequestAttribute decryptedSecretAttribute(String name, String secret) {
        RequestAttributeV2 attribute = new RequestAttributeV2();
        attribute.setName(name);
        attribute.setContent(List.of(new BaseAttributeContentV2<>(null, new SecretAttributeContentData(secret))));
        return attribute;
    }

    private static FileAttributeContentV2 keystoreFile(String body) {
        FileAttributeContentData file = new FileAttributeContentData();
        file.setContent(body);
        file.setFileName("token.p12");
        file.setMimeType("application/x-pkcs12");
        return new FileAttributeContentV2(null, file);
    }

    /** The attribute that resolving a stored row sends, which keeps the row's definition UUID and name. */
    private static RequestAttribute resolvedFrom(ObjectAttributeContent row, BaseAttributeContentV2<?> content) {
        RequestAttributeV2 attribute = new RequestAttributeV2();
        attribute.setUuid(row.uuid());
        attribute.setName(row.name());
        attribute.setContent(List.of(content));
        return attribute;
    }

    private static RequestAttribute requestAttribute(String name) {
        RequestAttributeV2 attribute = new RequestAttributeV2();
        attribute.setName(name);
        return attribute;
    }

    private static ObjectAttributeContent storedRow(String name) {
        return new ObjectAttributeContent(UUID.randomUUID(), name, name, AttributeType.DATA,
                AttributeContentType.STRING, new StringAttributeContentV2(name), 2, null);
    }

    /** A row as the attribute engine stores a protected value, sealed under the test application's key. */
    private static ObjectAttributeContent sealedRow(String name, String value) {
        Security.addProvider(new BouncyCastleProvider());
        new SecretsUtil().setEncryptionKeyStatic(TEST_APPLICATION_ENCRYPTION_KEY);
        String sealed = SecretsUtil.encryptAndEncodeSecretString(value, SecretEncodingVersion.V1);
        return new ObjectAttributeContent(UUID.randomUUID(), name, name, AttributeType.DATA,
                AttributeContentType.STRING, new StringAttributeContentV2(), 2, sealed);
    }

    private static SignatureRequestData signatureItem(String base64, String identifier) {
        SignatureRequestData item = new SignatureRequestData();
        item.setData(base64);
        item.setIdentifier(identifier);
        return item;
    }

    private static SignDataRequestDto signRequest(List<RequestAttribute> signatureAttributes) {
        SignDataRequestDto request = new SignDataRequestDto();
        request.setSignatureAttributes(signatureAttributes);
        request.setData(List.of(signatureItem("AQ==", null)));
        return request;
    }

    private static VerifyDataRequestDto verifyRequest(List<RequestAttribute> signatureAttributes) {
        VerifyDataRequestDto request = new VerifyDataRequestDto();
        request.setSignatureAttributes(signatureAttributes);
        request.setData(List.of(signatureItem("AQ==", null)));
        request.setSignatures(List.of(signatureItem("Ag==", null)));
        return request;
    }

    private static List<String> sentIdentifiers(List<SignatureDataV2Dto> items) {
        return items.stream().map(SignatureDataV2Dto::getIdentifier).toList();
    }

    private ObjectAttributeContentInfo attributeScope(Resource resource, UUID uuid) {
        return ObjectAttributeContentInfo.builder(resource, uuid).connector(profile.connectorUuid()).build();
    }

    private void stubAttributes(Resource resource, UUID uuid, List<ObjectAttributeContent> storedRows,
            List<RequestAttribute> resolved) throws ConnectorException {
        ObjectAttributeContentInfo info = attributeScope(resource, uuid);
        when(attributes.getStoredObjectDataAttributesContent(info)).thenReturn(storedRows);
        when(resolver.resolveForConnectorRequestAsSystem(eq(profile.connectorUuid()), argThat(mappedFrom(storedRows))))
                .thenReturn(resolved);
    }

    private static ArgumentMatcher<List<RequestAttribute>> mappedFrom(List<ObjectAttributeContent> storedRows) {
        List<String> storedNames = storedRows.stream().map(ObjectAttributeContent::name).sorted().toList();
        return requestAttributes -> requestAttributes != null
                && requestAttributes.stream().map(RequestAttribute::getName).sorted().toList().equals(storedNames);
    }

    private void stubExpandedSecret(Resource resource, String secret) throws Exception {
        RequestAttributeV2 resolved = new RequestAttributeV2();
        resolved.setName("credential");
        resolved
                .setContent(List
                        .of(new SecretAttributeContentV2("credential-reference",
                                new SecretAttributeContentData(secret))));
        UUID resourceUuid = resource == Resource.TOKEN ? profile.tokenInstanceReferenceUuid() : profile.uuid();
        stubAttributes(resource, resourceUuid, List.of(storedRow(resource.name())), List.of(resolved));
    }

    private static List<BaseAttribute> definitionsWithDefault(String value) {
        DataAttributeV2 definition = new DataAttributeV2();
        definition.setName("algorithm");
        definition.setContent(List.of(new StringAttributeContentV2(value)));
        return List.of(definition);
    }

    private ImmutableCryptographicKeyFullModel keyWithTokenStatus(TokenInstanceStatus status) {
        var currentToken = profile.tokenInstance();
        var token = new ImmutableTokenInstanceFullModel(currentToken.uuid(), currentToken.tokenInstanceUuid(),
                currentToken.name(), status, currentToken.kind(), currentToken.connectorUuid(),
                currentToken.connectorName(), null, null, Set.of());
        return new ImmutableCryptographicKeyFullModel(cryptographicKey.uuid(), cryptographicKey.name(), null,
                profile.uuid(), token.uuid(), profile, token, Set.of(), null, null, null, List.of(), List.of());
    }

    private static SecretKeyDataResponseV2Dto secretKeyResponse() {
        SecretKeyDataV2Dto data = new SecretKeyDataV2Dto();
        data.setAlgorithm(KeyAlgorithm.UNKNOWN);
        data.setLength(256);
        data.setMetadata(metadata("description"));
        SecretKeyDataResponseV2Dto response = new SecretKeyDataResponseV2Dto();
        response.setKeyData(data);
        response.setKeyMeta(metadata("secret-handle"));
        return response;
    }

    private static KeyPairDataResponseV2Dto keyPairResponse() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        byte[] publicKeySpki = generator.generateKeyPair().getPublic().getEncoded();
        PublicKeyDataV2Dto publicData = new PublicKeyDataV2Dto();
        publicData.setAlgorithm(KeyAlgorithm.RSA);
        publicData.setPublicKeySpki(publicKeySpki);
        PublicKeyDataResponseV2Dto publicKey = new PublicKeyDataResponseV2Dto();
        publicKey.setKeyData(publicData);
        publicKey.setKeyMeta(metadata("public-handle"));
        PrivateKeyDataV2Dto privateData = new PrivateKeyDataV2Dto();
        privateData.setAlgorithm(KeyAlgorithm.RSA);
        privateData.setLength(2048);
        PrivateKeyDataResponseV2Dto privateKey = new PrivateKeyDataResponseV2Dto();
        privateKey.setKeyData(privateData);
        privateKey.setKeyMeta(metadata("private-handle"));
        KeyPairDataResponseV2Dto response = new KeyPairDataResponseV2Dto();
        response.setPublicKeyData(publicKey);
        response.setPrivateKeyData(privateKey);
        response.setKeyPairMeta(metadata("pair-handle"));
        return response;
    }

    private static Passphrase passphrase() {
        return new Passphrase(PASSPHRASE);
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static HeldKey heldKey(PublicKey publicKey) {
        return new HeldKey(KeyRequestType.KEY_PAIR, KeyAlgorithm.RSA, null, publicKey.getEncoded(), null);
    }

    private static HeldKey heldSecret(int length) {
        return new HeldKey(KeyRequestType.SECRET, KeyAlgorithm.RSA, length, null, null);
    }

    private static ExportKeyResponseV2Dto secretExportResponse(byte[] envelope, int length) {
        EncryptedKeyMaterialV2Dto material = new EncryptedKeyMaterialV2Dto();
        material.setEncryptedPrivateKeyInfo(envelope);
        SecretKeyDataV2Dto descriptor = new SecretKeyDataV2Dto();
        descriptor.setAlgorithm(KeyAlgorithm.RSA);
        descriptor.setLength(length);
        ExportKeyResponseV2Dto response = new ExportKeyResponseV2Dto();
        response.setMaterial(material);
        response.setKeyData(descriptor);
        return response;
    }

    private static ExportKeyResponseV2Dto exportResponse(byte[] envelope, PublicKey publicKey) {
        EncryptedKeyMaterialV2Dto material = new EncryptedKeyMaterialV2Dto();
        material.setEncryptedPrivateKeyInfo(envelope);
        PublicKeyDataV2Dto descriptor = new PublicKeyDataV2Dto();
        descriptor.setAlgorithm(KeyAlgorithm.RSA);
        descriptor.setPublicKeySpki(publicKey.getEncoded());
        ExportKeyResponseV2Dto response = new ExportKeyResponseV2Dto();
        response.setMaterial(material);
        response.setKeyData(descriptor);
        return response;
    }

    private static MetadataAttribute metadataCarrying(String value) {
        MetadataAttributeV3 attribute = new MetadataAttributeV3();
        attribute.setName("note");
        attribute.setContent(List.of(new StringAttributeContentV3(value)));
        return attribute;
    }

    private static List<MetadataAttribute> metadata(String name) {
        MetadataAttributeV2 attribute = new MetadataAttributeV2();
        attribute.setName(name);
        return List.of(attribute);
    }

    // ── Creation ──────────────────────────────────────────────────────────────

    @Nested
    class Creation {

        @Test
        void preservesSeparateHandlesAndPublicMaterial_forKeyPair() throws Exception {
            // given
            KeyPairDataResponseV2Dto response = keyPairResponse();
            String wrapperName = "Signing";
            byte[] expectedSpki = response.getPublicKeyData().getKeyData().getPublicKeySpki();
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(response));

            // when
            List<ProviderKeyItem> items = adapter
                    .createKey(profile, KeyRequestType.KEY_PAIR, List.of(), wrapperName, false);

            // then
            assertThat(items).hasSize(2);
            ProviderKeyItem publicKey = items.get(0);
            ProviderKeyItem privateKey = items.get(1);
            assertThat(publicKey.name()).isEqualTo(wrapperName + " public key");
            assertThat(privateKey.name()).isEqualTo(wrapperName + " private key");
            assertThat(publicKey.type()).isEqualTo(KeyType.PUBLIC_KEY);
            assertThat(publicKey.material().format()).isEqualTo(KeyFormat.SPKI);
            assertThat(Base64.getDecoder().decode(publicKey.material().serializedValue())).isEqualTo(expectedSpki);
            assertThat(publicKey.reference())
                    .isEqualTo(new RemoteKeyReference.MetadataReference(response.getPublicKeyData().getKeyMeta()));
            assertThat(privateKey.type()).isEqualTo(KeyType.PRIVATE_KEY);
            assertThat(privateKey.reference())
                    .isEqualTo(new RemoteKeyReference.MetadataReference(response.getPrivateKeyData().getKeyMeta()));
        }

        @Test
        void sizesEachHalfByItsParameterSet_whenThePairIsPostQuantum() throws Exception {
            // given
            KeyPairDataResponseV2Dto response = PqcKeyFixtures.response(PqcKeyFixtures.keyPair());
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(response));

            // when
            List<ProviderKeyItem> items = adapter.createKey(profile, KeyRequestType.KEY_PAIR, List.of(), "pqc", false);

            // then
            assertThat(items)
                    .extracting(ProviderKeyItem::algorithm, ProviderKeyItem::parameterSet, ProviderKeyItem::length)
                    .containsExactly(
                            tuple(KeyAlgorithm.MLDSA, PqcKeyFixtures.ML_DSA_PARAMETER_SET,
                                    PqcKeyFixtures.ML_DSA_PUBLIC_KEY_BITS),
                            tuple(KeyAlgorithm.MLDSA, PqcKeyFixtures.ML_DSA_PARAMETER_SET,
                                    PqcKeyFixtures.ML_DSA_PRIVATE_KEY_BITS));
        }

        @Test
        void storesTheSpkisIdentifierForThePrivateHalf_whenTheConnectorSentNone() throws Exception {
            // given
            KeyPairDataResponseV2Dto response = keyPairResponse();
            byte[] spki = response.getPublicKeyData().getKeyData().getPublicKeySpki();
            byte[] spkiIdentifier = SubjectPublicKeyInfo.getInstance(spki).getAlgorithm().getEncoded();
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(response));

            // when
            List<ProviderKeyItem> items = adapter.createKey(profile, KeyRequestType.KEY_PAIR, List.of(), "rsa", false);

            // then
            KeyMaterial privateMaterial = items.get(1).material();
            assertThat(privateMaterial.format()).isEqualTo(KeyFormat.ALGORITHM_IDENTIFIER);
            assertThat(Base64.getDecoder().decode(privateMaterial.serializedValue())).isEqualTo(spkiIdentifier);
        }

        @Test
        void storesTheConnectorsOwnIdentifierForThePrivateHalf_whenTheConnectorSendsOne() throws Exception {
            // given
            KeyPairDataResponseV2Dto response = keyPairResponse();
            byte[] identifierWithoutTheSpkisNull = new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption)
                    .getEncoded();
            response.getPrivateKeyData().getKeyData().setAlgorithmIdentifier(identifierWithoutTheSpkisNull);
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(response));

            // when
            List<ProviderKeyItem> items = adapter.createKey(profile, KeyRequestType.KEY_PAIR, List.of(), "rsa", false);

            // then
            KeyMaterial privateMaterial = items.get(1).material();
            assertThat(Base64.getDecoder().decode(privateMaterial.serializedValue()))
                    .isEqualTo(identifierWithoutTheSpkisNull);
        }

        @Test
        void preservesSecretDescriptorAndRequestsSynchronousExecution() throws Exception {
            // given
            SecretKeyDataResponseV2Dto response = secretKeyResponse();
            String wrapperName = "Encryption";
            RequestAttribute creationAttribute = new RequestAttributeV2();
            List<RequestAttribute> creationAttributes = List.of(creationAttribute);
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(response));

            // when
            List<ProviderKeyItem> items = adapter
                    .createKey(profile, KeyRequestType.SECRET, creationAttributes, wrapperName, false);

            // then
            assertThat(items).hasSize(1);
            ProviderKeyItem key = items.getFirst();
            assertThat(key.type()).isEqualTo(KeyType.SECRET_KEY);
            assertThat(key.algorithm()).isEqualTo(response.getKeyData().getAlgorithm());
            assertThat(key.length()).isEqualTo(response.getKeyData().getLength().intValue());
            assertThat(key.metadata()).isEqualTo(response.getKeyData().getMetadata());
            assertThat(key.reference()).isEqualTo(new RemoteKeyReference.MetadataReference(response.getKeyMeta()));
            assertThat(key.material()).isNull();
            assertThat(key.name()).isEqualTo(wrapperName);
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(request.getValue().getExecutionMode()).isEqualTo(OperationExecutionMode.SYNCHRONOUS);
            assertThat(request.getValue().getKeyRequestType()).isEqualTo(KeyRequestType.SECRET);
            assertThat(request.getValue().getCreateKeyAttributes()).containsAll(creationAttributes);
            assertThatCode(() -> UUID.fromString(request.getValue().getKeyCreationId())).doesNotThrowAnyException();
        }

        @Test
        void statesTheExportableIntentAsTheReservedAttribute() throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));

            // when
            adapter
                    .createKey(profileDeclaring(FeatureFlag.KEY_EXPORT), KeyRequestType.SECRET, List.of(),
                            profile.name(), true);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            RequestAttribute intent = request.getValue().getCreateKeyAttributes().getFirst();
            assertThat(intent).isInstanceOf(RequestAttributeV3.class);
            assertThat(intent.getUuid()).isEqualTo(KeyExportableAttribute.ATTRIBUTE_UUID);
            assertThat(intent.getName()).isEqualTo(KeyExportableAttribute.NAME);
            assertThat(intent.getContentType()).isEqualTo(AttributeContentType.BOOLEAN);
            assertThat(KeyExportableAttribute.isRequested(request.getValue().getCreateKeyAttributes())).isTrue();
        }

        @Test
        void statesANonExportableIntentToo() throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));

            // when
            adapter
                    .createKey(profileDeclaring(FeatureFlag.KEY_EXPORT), KeyRequestType.SECRET, List.of(),
                            profile.name(), false);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(KeyExportableAttribute.isRequested(request.getValue().getCreateKeyAttributes())).isFalse();
            assertThat(request.getValue().getCreateKeyAttributes()).hasSize(1);
        }

        @Test
        void statesTheExportableIntentWhenTheRequestCarriesNoAttributes() throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));

            // when
            adapter
                    .createKey(profileDeclaring(FeatureFlag.KEY_EXPORT), KeyRequestType.SECRET, null, profile.name(),
                            true);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(KeyExportableAttribute.isRequested(request.getValue().getCreateKeyAttributes())).isTrue();
            assertThat(request.getValue().getCreateKeyAttributes()).hasSize(1);
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void statesNoExportableIntentToAConnectorWithoutKeyExport(boolean exportable) throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));
            RequestAttribute label = requestAttribute("keyLabel");

            // when
            adapter
                    .createKey(profileDeclaring(FeatureFlag.STATELESS), KeyRequestType.SECRET,
                            List.of(label, requestAttribute(KeyExportableAttribute.NAME)), profile.name(), exportable);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(request.getValue().getCreateKeyAttributes()).isEqualTo(List.of(label));
        }

        @Test
        void statesItsOwnIntentInPlaceOfOneTheCallerStated() throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));
            RequestAttributeV2 statedByTheCaller = new RequestAttributeV2();
            statedByTheCaller.setUuid(KeyExportableAttribute.ATTRIBUTE_UUID);
            statedByTheCaller.setName(KeyExportableAttribute.NAME);
            statedByTheCaller.setContentType(AttributeContentType.BOOLEAN);
            statedByTheCaller.setContent(List.of(new BooleanAttributeContentV2(true)));

            // when
            adapter
                    .createKey(profileDeclaring(FeatureFlag.KEY_EXPORT), KeyRequestType.SECRET,
                            List.of(statedByTheCaller), profile.name(), false);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(request.getValue().getCreateKeyAttributes()).hasSize(1);
            assertThat(KeyExportableAttribute.isRequested(request.getValue().getCreateKeyAttributes())).isFalse();
        }

        @Test
        void rejectsAsynchronousAcceptance() throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.accepted().build());

            // when
            ThrowingCallable createKey = () -> adapter
                    .createKey(profile, KeyRequestType.SECRET, List.of(), profile.name(), false);

            // then
            ConnectorException exception = catchThrowableOfType(ConnectorException.class, createKey);
            assertThat(exception).hasMessageContaining("synchronous key creation result");
        }

        @Test
        void resolvesTokenAndProfileContext() throws Exception {
            // given
            List<RequestAttribute> resolvedToken = List.of(requestAttribute("resolved-token"));
            List<RequestAttribute> resolvedProfile = List.of(requestAttribute("resolved-profile"));
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(storedRow("stored-token")),
                    resolvedToken);
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), List.of(storedRow("stored-profile")),
                    resolvedProfile);
            when(client.createKey(any(), any())).thenReturn(ResponseEntity.ok(secretKeyResponse()));

            // when
            adapter.createKey(profile, KeyRequestType.SECRET, List.of(), profile.name(), false);

            // then
            ArgumentCaptor<CreateKeyRequestV2Dto> request = ArgumentCaptor.forClass(CreateKeyRequestV2Dto.class);
            verify(client).createKey(any(), request.capture());
            assertThat(request.getValue().getTokenAttributes()).isEqualTo(resolvedToken);
            assertThat(request.getValue().getTokenProfileAttributes()).isEqualTo(resolvedProfile);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("invalidCreationResults")
        void rejectsInvalidSynchronousResult(ResponseEntity<KeyCreationResponseV2Dto> response) throws Exception {
            // given
            when(client.createKey(any(), any())).thenReturn(response);

            // when
            ThrowingCallable create = () -> adapter
                    .createKey(profile, KeyRequestType.SECRET, List.of(), profile.name(), false);

            // then
            ConnectorException exception = catchThrowableOfType(ConnectorException.class, create);
            assertThat(exception).hasMessage("Connector did not return the requested synchronous key creation result.");
        }

        @Test
        void propagatesConnectorFailure() throws Exception {
            // given
            ConnectorException failure = new ConnectorException("Key creation failed");
            when(client.createKey(any(), any())).thenThrow(failure);

            // when
            ThrowingCallable create = () -> adapter
                    .createKey(profile, KeyRequestType.SECRET, List.of(), profile.name(), false);

            // then
            assertThatThrownBy(create).isSameAs(failure);
        }

        private static Stream<Arguments> invalidCreationResults() {
            return Stream
                    .of(arguments(named("successful HTTP response without body", ResponseEntity.ok().build())),
                            arguments(named("pair returned for secret request",
                                    ResponseEntity.ok(new KeyPairDataResponseV2Dto()))));
        }
    }

    // ── CreationAttributes ────────────────────────────────────────────────────

    @Nested
    class CreationAttributes {

        @ParameterizedTest
        @EnumSource(KeyRequestType.class)
        void resolvesContextAndPreservesRequestType(KeyRequestType type) throws Exception {
            // given
            List<RequestAttribute> resolvedToken = List.of(requestAttribute("resolved-token"));
            List<RequestAttribute> resolvedProfile = List.of(requestAttribute("resolved-profile"));
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(storedRow("stored-token")),
                    resolvedToken);
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), List.of(storedRow("stored-profile")),
                    resolvedProfile);
            List<BaseAttribute> expectedDefinitions = List.of(new DataAttributeV2());
            when(client.listCreateKeyAttributes(any(), any())).thenReturn(expectedDefinitions);

            // when
            List<BaseAttribute> definitions = adapter.listCreateKeyAttributes(profile, type);

            // then
            assertThat(definitions).isEqualTo(expectedDefinitions);
            ArgumentCaptor<CreateKeyAttributesRequestV2Dto> request = ArgumentCaptor
                    .forClass(CreateKeyAttributesRequestV2Dto.class);
            verify(client).listCreateKeyAttributes(any(), request.capture());
            assertThat(request.getValue().getKeyRequestType()).isEqualTo(type);
            assertThat(request.getValue().getTokenAttributes()).isEqualTo(resolvedToken);
            assertThat(request.getValue().getTokenProfileAttributes()).isEqualTo(resolvedProfile);
        }

        @Test
        void stopsWhenAttributeResolutionFails() throws Exception {
            // given
            ConnectorException failure = new ConnectorException("Stored credential cannot be resolved");
            when(resolver.resolveForConnectorRequestAsSystem(profile.connectorUuid(), List.of())).thenThrow(failure);

            // when
            ThrowingCallable listDefinitions = () -> adapter.listCreateKeyAttributes(profile, KeyRequestType.SECRET);

            // then
            assertThatThrownBy(listDefinitions).isSameAs(failure);
            verifyNoInteractions(client);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void rejectsSecretEchoFromEitherScope(Resource secretScope) throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(secretScope, expandedSecret);
            List<BaseAttribute> echoedDefinitions = definitionsWithDefault(expandedSecret);
            when(client.listCreateKeyAttributes(any(), any())).thenReturn(echoedDefinitions);

            // when
            ThrowingCallable listDefinitions = () -> adapter.listCreateKeyAttributes(profile, KeyRequestType.SECRET);

            // then
            assertThatThrownBy(listDefinitions).isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void leavesTheReservedExportableAttributeOut() throws Exception {
            // given
            DataAttributeV2 keySize = new DataAttributeV2();
            keySize.setName("key-size");
            when(client.listCreateKeyAttributes(any(), any()))
                    .thenReturn(List.of(keySize, KeyExportableAttribute.definition()));

            // when
            List<BaseAttribute> definitions = adapter.listCreateKeyAttributes(profile, KeyRequestType.SECRET);

            // then
            assertThat(definitions).isEqualTo(List.of(keySize));
        }

        @Test
        void allowsOrdinaryDefaultsAfterSecretExpansion() throws Exception {
            // given
            stubExpandedSecret(Resource.TOKEN, "resolved-token-password");
            stubExpandedSecret(Resource.TOKEN_PROFILE, "resolved-profile-password");
            List<BaseAttribute> expectedDefinitions = definitionsWithDefault("RSA");
            when(client.listCreateKeyAttributes(any(), any())).thenReturn(expectedDefinitions);

            // when
            List<BaseAttribute> definitions = adapter.listCreateKeyAttributes(profile, KeyRequestType.KEY_PAIR);

            // then
            assertThat(definitions).isEqualTo(expectedDefinitions);
        }
    }

    // ── Import ────────────────────────────────────────────────────────────────

    @Nested
    class Import {

        @Test
        void returnsTheKeyTypesTheConnectorImports() throws Exception {
            // given
            ImportableKeyTypeV2Dto declared = new ImportableKeyTypeV2Dto();
            declared.setKeyRequestType(KeyRequestType.KEY_PAIR);
            declared.setAlgorithms(Set.of(KeyAlgorithm.RSA, KeyAlgorithm.ECDSA));
            when(client.listImportableKeyTypes(any(), any())).thenReturn(List.of(declared));

            // when
            List<TransferableKeyType> importable = adapter.listImportableKeyTypes(profile);

            // then
            assertThat(importable)
                    .isEqualTo(List
                            .of(new TransferableKeyType(KeyRequestType.KEY_PAIR,
                                    Set.of(KeyAlgorithm.RSA, KeyAlgorithm.ECDSA))));
        }

        @Test
        void asksForTheTypesSchemaInTheProfileScopeAndPublishesIt() throws Exception {
            // given
            List<BaseAttribute> schema = List.of(dataAttributeDefinition("importLabel", false));
            ArgumentCaptor<ImportKeyAttributesRequestV2Dto> sent = ArgumentCaptor
                    .forClass(ImportKeyAttributesRequestV2Dto.class);
            when(client.listImportKeyAttributes(any(), sent.capture())).thenReturn(schema);

            // when
            List<BaseAttribute> listed = adapter.listImportKeyAttributes(profile, KeyRequestType.SECRET);

            // then
            assertThat(listed).isEqualTo(schema);
            assertThat(sent.getValue().getKeyRequestType()).isEqualTo(KeyRequestType.SECRET);
            assertThat(sent.getValue().getTokenAttributes()).isEqualTo(List.of());
            assertThat(sent.getValue().getTokenProfileAttributes()).isEqualTo(List.of());
            verify(attributes).updateDataAttributeDefinitions(profile.connectorUuid(), null, schema);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void rejectsASchemaEchoingAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(secretScope, expandedSecret);
            when(client.listImportKeyAttributes(any(), any())).thenReturn(definitionsWithDefault(expandedSecret));

            // when
            ThrowingCallable listDefinitions = () -> adapter.listImportKeyAttributes(profile, KeyRequestType.KEY_PAIR);

            // then
            assertThatThrownBy(listDefinitions).isInstanceOf(OutboundSecretLeakException.class);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void leavesTheReservedExportableAttributeOut() throws Exception {
            // given
            BaseAttribute label = dataAttributeDefinition("importLabel", false);
            when(client.listImportKeyAttributes(any(), any()))
                    .thenReturn(List.of(label, KeyExportableAttribute.definition()));

            // when
            List<BaseAttribute> listed = adapter.listImportKeyAttributes(profile, KeyRequestType.KEY_PAIR);

            // then
            assertThat(listed).isEqualTo(List.of(label));
            verify(attributes).updateDataAttributeDefinitions(profile.connectorUuid(), null, List.of(label));
        }
    }

    // ── KeyListing ────────────────────────────────────────────────────────────

    @Nested
    class KeyListing {

        @Test
        void refusesToListTheWholeToken_withoutCallingConnector() {
            // given
            TokenInstanceBasicModel token = mock(TokenInstanceBasicModel.class);

            // when
            ThrowingCallable listKeys = () -> adapter.listKeys(token);

            // then
            assertThatThrownBy(listKeys).isInstanceOf(UnsupportedOperationException.class);
            verifyNoInteractions(client, attributes, resolver, token);
        }

        @Test
        void sendsThePageItIsAskedFor() throws Exception {
            // given
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().build());

            // when
            adapter.listKeyPairs(profile, 20, 10);

            // then
            ArgumentCaptor<ListKeysRequestV2Dto> sent = ArgumentCaptor.forClass(ListKeysRequestV2Dto.class);
            verify(client).listKeys(any(), sent.capture());
            assertThat(sent.getValue().getOffset()).isEqualTo(20);
            assertThat(sent.getValue().getLimit()).isEqualTo(10);
            assertThat(sent.getValue().getKeyRequestType()).isEqualTo(KeyRequestType.KEY_PAIR);
            assertThat(sent.getValue().getTokenProfileAttributes()).isNotNull();
        }

        @Test
        void mapsEachListedPair() throws Exception {
            // given
            var storageName = "signer";
            ListedKeyEntryV2Dto signer = aListedKeyPair().withStorageName(storageName).build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(signer).withTotalItems(7).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.totalItems()).isEqualTo(7L);
            ProviderKeyEntry entry = listed.entries().getFirst();
            assertThat(listed.entries()).hasSize(1);
            assertThat(entry.status()).isEqualTo(KeyEntryStatus.AVAILABLE);
            ProviderKeyPair pair = entry.keyPair();
            assertThat(entry.storageName()).isEqualTo(storageName);
            assertThat(pair.publicKey().material().format()).isEqualTo(KeyFormat.SPKI);
            assertThat(pair.privateKey().reference())
                    .isEqualTo(new RemoteKeyReference.MetadataReference(
                            ((ListedKeyPairV2Dto) signer.getKey()).getPrivateKeyData().getKeyMeta()));
        }

        @Test
        void mapsAPairListedWithoutAPublicKey() throws Exception {
            // given
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing().withEntries(aListedKeyPair().withoutPublicKey().build()).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries())
                    .singleElement()
                    .extracting(ProviderKeyEntry::keyPair)
                    .returns(null, ProviderKeyPair::publicKey);
        }

        @Test
        void namesARefusalByItsCodeAlone() throws Exception {
            // given
            when(client.listKeys(any(), any()))
                    .thenThrow(new ConnectorProblemException(ProblemDetailExtended
                            .fromErrorCode(ErrorCode.VALIDATION_FAILED, "refused for " + TOKEN_SECRET, null, null)));

            // when / then
            assertThatThrownBy(() -> adapter.listKeyPairs(profile, 0, 10))
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(ErrorCode.VALIDATION_FAILED.name())
                    .hasMessageNotContaining(TOKEN_SECRET);
        }

        /**
         * The request carried the token's and the profile's secrets, so nothing the connector answered may travel on.
         */
        @ParameterizedTest
        @MethodSource("failedListings")
        void dropsTheConnectorsWordsWhenTheListingFails(Exception failure) throws Exception {
            // given
            when(client.listKeys(any(), any())).thenThrow(failure);

            // when
            ConnectorServerException failed = catchThrowableOfType(ConnectorServerException.class,
                    () -> adapter.listKeyPairs(profile, 0, 10));

            // then
            assertThat(failed.getHttpStatus()).isEqualTo(HttpStatus.BAD_GATEWAY);
            assertThat(failed.getMessage()).doesNotContain(TOKEN_SECRET);
            assertThat(failed.getCause()).isNull();
        }

        private static Stream<Exception> failedListings() {
            return failuresEchoing("failed for " + TOKEN_SECRET);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void rejectsAPageEchoingAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            stubExpandedSecret(secretScope, TOKEN_SECRET);
            ListedKeyEntryV2Dto echoing = aListedKeyPair().withStorageName(TOKEN_SECRET).withoutPublicKey().build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(echoing).build());

            // when
            ThrowingCallable listKeyPairs = () -> adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThatThrownBy(listKeyPairs).isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void keepsTheConnectorsDiagnostic_whenItQuotesNoExpandedSecret() throws Exception {
            // given
            stubExpandedSecret(Resource.TOKEN, TOKEN_SECRET);
            var noKeyId = "The private key has no CKA_ID, by which this connector addresses a key.";
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing().withEntries(anUnusableKey().withDiagnostic(noKeyId).build()).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries().getFirst().diagnostic()).isEqualTo(noKeyId);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void withholdsTheConnectorsDiagnostic_whenItQuotesAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            stubExpandedSecret(secretScope, TOKEN_SECRET);
            var quotingTheSecret = "C_Login failed with the PIN " + TOKEN_SECRET + ".";
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing()
                            .withEntries(anUnusableKey().withDiagnostic(quotingTheSecret).build())
                            .build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries().getFirst().diagnostic()).isNull();
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void withholdsTheConnectorsDiagnostic_whenItIsAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            stubExpandedSecret(secretScope, TOKEN_SECRET);
            var storageName = "legacy";
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing()
                            .withEntries(
                                    anUnusableKey().withStorageName(storageName).withDiagnostic(TOKEN_SECRET).build())
                            .build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries())
                    .singleElement()
                    .returns(null, ProviderKeyEntry::diagnostic)
                    .returns(storageName, ProviderKeyEntry::storageName);
        }

        @Test
        void withholdsTheConnectorsDiagnostic_whenItQuotesATokenSecretStoredEncrypted() throws Exception {
            // given
            var pin = "4711-0815";
            var pinRow = sealedRow("token-pin", pin);
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(pinRow),
                    List.of(resolvedFrom(pinRow, new StringAttributeContentV2(pin))));
            var quotingThePin = "C_Login failed with the PIN " + pin + ".";
            when(client.listKeys(any(), any()))
                    .thenReturn(
                            aKeyListing().withEntries(anUnusableKey().withDiagnostic(quotingThePin).build()).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries().getFirst().diagnostic()).isNull();
        }

        @Test
        void rejectsAPageEchoingATokenSecretStoredEncrypted() throws Exception {
            // given
            var pin = "4711-0815";
            var pinRow = sealedRow("token-pin", pin);
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(pinRow),
                    List.of(resolvedFrom(pinRow, new StringAttributeContentV2(pin))));
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing().withEntries(anUnusableKey().withStorageName(pin).build()).build());

            // when
            ThrowingCallable listKeyPairs = () -> adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThatThrownBy(listKeyPairs).isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void mapsTheUnusableKeysWithTheirStatuses() throws Exception {
            // given
            when(client.listKeys(any(), any()))
                    .thenReturn(aKeyListing()
                            .withEntries(anUnusableKey().withStorageName("legacy").build(),
                                    anUnusableKey()
                                            .withStorageName(null)
                                            .withStatus(KeyEntryStatus.UNSUPPORTED_TYPE)
                                            .build(),
                                    anUnusableKey()
                                            .withStorageName("damaged")
                                            .withStatus(KeyEntryStatus.UNREADABLE)
                                            .build(),
                                    anUnusableKey()
                                            .withStorageName("vanished")
                                            .withStatus(KeyEntryStatus.NOT_FOUND)
                                            .build())
                            .build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries())
                    .containsExactly(unusable(KeyEntryStatus.UNADDRESSABLE, "legacy", KeyAlgorithm.RSA, 2048),
                            unusable(KeyEntryStatus.UNSUPPORTED_TYPE, null, KeyAlgorithm.RSA, 2048),
                            unusable(KeyEntryStatus.UNREADABLE, "damaged", KeyAlgorithm.RSA, 2048),
                            unusable(KeyEntryStatus.NOT_FOUND, "vanished", null, null));
            assertThat(listed.totalItems()).isEqualTo(4L);
        }

        @Test
        void mapsAnUnusableKeyListedWithoutKeyData() throws Exception {
            // given
            ListedKeyEntryV2Dto unread = anUnusableKey().withStorageName("legacy").withoutKeyData().build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(unread).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries()).containsExactly(unusable(KeyEntryStatus.UNADDRESSABLE, "legacy", null, null));
        }

        @Test
        void mapsAnUnusableKeyListedWithoutALength() throws Exception {
            // given
            ListedKeyEntryV2Dto mlDsa = anUnusableKey().withAlgorithm(KeyAlgorithm.MLDSA).withLength(null).build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(mlDsa).build());

            // when
            ProviderKeyEntryPage listed = adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThat(listed.entries())
                    .singleElement()
                    .returns(KeyAlgorithm.MLDSA, ProviderKeyEntry::algorithm)
                    .returns(null, ProviderKeyEntry::length);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void rejectsAnUnusableKeyStoredAsAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            stubExpandedSecret(secretScope, TOKEN_SECRET);
            when(client.listKeys(any(), any()))
                    .thenReturn(
                            aKeyListing().withEntries(anUnusableKey().withStorageName(TOKEN_SECRET).build()).build());

            // when
            ThrowingCallable listKeyPairs = () -> adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThatThrownBy(listKeyPairs).isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void rejectsAnUnusableKeyDescribedWithAnExpandedSecret() throws Exception {
            // given
            stubExpandedSecret(Resource.TOKEN, TOKEN_SECRET);
            MetadataAttributeV2 echoing = new MetadataAttributeV2();
            echoing.setName("note");
            echoing.setContent(List.of(new StringAttributeContentV2(TOKEN_SECRET)));
            ListedKeyEntryV2Dto described = anUnusableKey().withMetadata(List.of(echoing)).build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(described).build());

            // when
            ThrowingCallable listKeyPairs = () -> adapter.listKeyPairs(profile, 0, 10);

            // then
            assertThatThrownBy(listKeyPairs).isInstanceOf(OutboundSecretLeakException.class);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static ProviderKeyEntry unusable(KeyEntryStatus status, String storageName, KeyAlgorithm algorithm,
                Integer length) {
            return new ProviderKeyEntry(status, null, storageName, null, algorithm, length);
        }
    }

    // ── KeyResolution ─────────────────────────────────────────────────────────

    @Nested
    class KeyResolution {

        @Test
        void sendsEachHandleUnderItsPosition() throws Exception {
            // given
            List<MetadataAttribute> signer = metadata("signer-handle");
            List<MetadataAttribute> archive = metadata("archive-handle");
            when(client.resolveKeys(any(), any()))
                    .thenReturn(aKeyResolutionResponse()
                            .withAnswers(answered(KeyEntryStatus.NOT_FOUND), answered(KeyEntryStatus.NOT_FOUND))
                            .build());

            // when
            adapter.resolveKeyPairs(profile, List.of(signer, archive));

            // then
            ArgumentCaptor<ResolveKeysRequestV2Dto> sent = ArgumentCaptor.forClass(ResolveKeysRequestV2Dto.class);
            verify(client).resolveKeys(any(), sent.capture());
            assertThat(sent.getValue().getKeyRequestType()).isEqualTo(KeyRequestType.KEY_PAIR);
            assertThat(sent.getValue().getKeys())
                    .extracting(KeyHandleV2Dto::getIdentifier, KeyHandleV2Dto::getKeyMeta)
                    .containsExactly(tuple("0", signer), tuple("1", archive));
            assertThat(sent.getValue().getTokenProfileAttributes()).isNotNull();
        }

        @Test
        void returnsTheAnswersInHandleOrder_whenTheConnectorAnswersOutOfOrder() throws Exception {
            // given
            var storageName = "signer";
            ListedKeyEntryV2Dto signer = aListedKeyPair().withStorageName(storageName).build();
            List<KeyResolutionV2Dto> inOrder = aKeyResolutionResponse()
                    .withAnswers(answered(KeyEntryStatus.NOT_FOUND), signer)
                    .build()
                    .getResults();
            when(client.resolveKeys(any(), any())).thenReturn(new ResolveKeysResponseV2Dto(inOrder.reversed()));

            // when
            List<ProviderKeyEntry> resolved = adapter
                    .resolveKeyPairs(profile, List.of(metadata("gone-handle"), keyPairMetaOf(signer)));

            // then
            assertThat(resolved)
                    .extracting(ProviderKeyEntry::status)
                    .containsExactly(KeyEntryStatus.NOT_FOUND, KeyEntryStatus.AVAILABLE);
            assertThat(resolved.getLast().storageName()).isEqualTo(storageName);
        }

        @Test
        void mapsAFoundKeyPair() throws Exception {
            // given
            ListedKeyEntryV2Dto signer = aListedKeyPair().withStorageName("signer").build();
            when(client.listKeys(any(), any())).thenReturn(aKeyListing().withEntries(signer).build());
            when(client.resolveKeys(any(), any())).thenReturn(aKeyResolutionResponse().withAnswers(signer).build());
            ProviderKeyEntry listed = adapter.listKeyPairs(profile, 0, 10).entries().getFirst();

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(keyPairMetaOf(signer)));

            // then
            assertThat(resolved).singleElement().usingRecursiveComparison().isEqualTo(listed);
        }

        @Test
        void carriesTheCreateFormValues_whenAKeyPairIsFound() throws Exception {
            // given
            ListedKeyEntryV2Dto signer = aListedKeyPair().build();
            ResolveKeysResponseV2Dto response = aKeyResolutionResponse().withAnswers(signer).build();
            List<RequestAttribute> values = createRsaKeySizeValues(8192);
            response.getResults().getFirst().setCreateKeyAttributes(values);
            when(client.resolveKeys(any(), any())).thenReturn(response);

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(keyPairMetaOf(signer)));

            // then
            assertThat(resolved.getFirst().createKeyAttributes()).isEqualTo(values);
        }

        @Test
        void keepsEachKeysOwnCreateFormValues_whenTheConnectorAnswersOutOfOrder() throws Exception {
            // given
            ListedKeyEntryV2Dto smaller = aListedKeyPair().withStorageName("rsa-2048").build();
            ListedKeyEntryV2Dto larger = aListedKeyPair().withStorageName("rsa-4096").build();
            List<KeyResolutionV2Dto> inOrder = aKeyResolutionResponse()
                    .withAnswers(smaller, larger)
                    .build()
                    .getResults();
            List<RequestAttribute> smallerSize = createRsaKeySizeValues(2048);
            List<RequestAttribute> largerSize = createRsaKeySizeValues(4096);
            inOrder.getFirst().setCreateKeyAttributes(smallerSize);
            inOrder.getLast().setCreateKeyAttributes(largerSize);
            when(client.resolveKeys(any(), any())).thenReturn(new ResolveKeysResponseV2Dto(inOrder.reversed()));

            // when
            List<ProviderKeyEntry> resolved = adapter
                    .resolveKeyPairs(profile, List.of(keyPairMetaOf(smaller), keyPairMetaOf(larger)));

            // then
            assertThat(resolved)
                    .extracting(ProviderKeyEntry::createKeyAttributes)
                    .containsExactly(smallerSize, largerSize);
        }

        @ParameterizedTest
        @EnumSource(value = KeyEntryStatus.class,
                names = {"NOT_FOUND", "UNADDRESSABLE", "UNREADABLE", "INVALID_HANDLE"})
        void mapsEachStatusWithoutAKeyPair(KeyEntryStatus status) throws Exception {
            // given
            when(client.resolveKeys(any(), any()))
                    .thenReturn(aKeyResolutionResponse().withAnswers(answered(status)).build());

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(metadata("pair-handle")));

            // then
            assertThat(resolved).containsExactly(new ProviderKeyEntry(status, null, null, null, null, null));
        }

        @Test
        void refusesTheResolution_whenTheConnectorRefusesIt() throws Exception {
            // given
            var handles = List.of(metadata("pair-handle"));
            when(client.resolveKeys(any(), any()))
                    .thenThrow(new ConnectorProblemException(ProblemDetailExtended
                            .fromErrorCode(ErrorCode.KEY_TYPE_NOT_LISTABLE, "refused for " + TOKEN_SECRET, null,
                                    null)));

            // when / then
            assertThatThrownBy(() -> adapter.resolveKeyPairs(profile, handles))
                    .isInstanceOf(ValidationException.class)
                    .hasMessage("The connector refused to resolve the key pairs (KEY_TYPE_NOT_LISTABLE).");
        }

        /**
         * The request carried the token's and the profile's secrets, so nothing the connector answered may travel on.
         */
        @ParameterizedTest
        @MethodSource("failedResolutions")
        void dropsTheConnectorsWordsWhenTheResolutionFails(Exception failure) throws Exception {
            // given
            when(client.resolveKeys(any(), any())).thenThrow(failure);

            // when
            ConnectorServerException failed = catchThrowableOfType(ConnectorServerException.class,
                    () -> adapter.resolveKeyPairs(profile, List.of(metadata("pair-handle"))));

            // then
            assertThat(failed.getHttpStatus()).isEqualTo(HttpStatus.BAD_GATEWAY);
            assertThat(failed.getMessage()).isEqualTo("The connector failed to resolve the key pairs.");
            assertThat(failed.getCause()).isNull();
        }

        private static Stream<Exception> failedResolutions() {
            return failuresEchoing("failed for " + TOKEN_SECRET);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void refusesAnAnswerEchoingAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            stubExpandedSecret(secretScope, TOKEN_SECRET);
            ListedKeyEntryV2Dto echoing = aListedKeyPair().withStorageName(TOKEN_SECRET).withoutPublicKey().build();
            var handles = List.of(keyPairMetaOf(echoing));
            when(client.resolveKeys(any(), any())).thenReturn(aKeyResolutionResponse().withAnswers(echoing).build());

            // when
            ThrowingCallable resolveKeyPairs = () -> adapter.resolveKeyPairs(profile, handles);

            // then
            assertThatThrownBy(resolveKeyPairs).isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void withholdsTheConnectorsDiagnostic_whenItQuotesAnExpandedSecret() throws Exception {
            // given
            stubExpandedSecret(Resource.TOKEN, TOKEN_SECRET);
            var gone = aListedKeyPair().withStatus(KeyEntryStatus.NOT_FOUND).build();
            gone.setDiagnostic("No private key under the PIN " + TOKEN_SECRET + ".");
            when(client.resolveKeys(any(), any())).thenReturn(aKeyResolutionResponse().withAnswers(gone).build());

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(metadata("gone-handle")));

            // then
            assertThat(resolved.getFirst().diagnostic()).isNull();
        }

        @Test
        void withholdsTheConnectorsDiagnostic_whenItIsAnExpandedSecret() throws Exception {
            // given
            stubExpandedSecret(Resource.TOKEN_PROFILE, TOKEN_SECRET);
            var gone = answered(KeyEntryStatus.NOT_FOUND);
            gone.setDiagnostic(TOKEN_SECRET);
            when(client.resolveKeys(any(), any())).thenReturn(aKeyResolutionResponse().withAnswers(gone).build());

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(metadata("gone-handle")));

            // then
            assertThat(resolved)
                    .singleElement()
                    .returns(KeyEntryStatus.NOT_FOUND, ProviderKeyEntry::status)
                    .returns(null, ProviderKeyEntry::diagnostic);
        }

        @Test
        void withholdsTheConnectorsDiagnostic_whenItQuotesATokenProfileSecretStoredEncrypted() throws Exception {
            // given
            var password = "slot-password-7";
            var passwordRow = sealedRow("slot-password", password);
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), List.of(passwordRow),
                    List.of(resolvedFrom(passwordRow, new StringAttributeContentV2(password))));
            var gone = answered(KeyEntryStatus.NOT_FOUND);
            gone.setDiagnostic("No private key under the password " + password + ".");
            when(client.resolveKeys(any(), any())).thenReturn(aKeyResolutionResponse().withAnswers(gone).build());

            // when
            List<ProviderKeyEntry> resolved = adapter.resolveKeyPairs(profile, List.of(metadata("gone-handle")));

            // then
            assertThat(resolved.getFirst().diagnostic()).isNull();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static List<RequestAttribute> createRsaKeySizeValues(int bits) {
            RequestAttribute keySize = aDataAttributeValue()
                    .withUuid(UUID.randomUUID())
                    .withName("rsaKeySize")
                    .withIntegerContent(bits)
                    .build();
            return List.of(keySize);
        }
    }

    // ── Export ────────────────────────────────────────────────────────────────

    @Nested
    class Export {

        @Test
        void asksForTheKeysExportSchemaAndPublishesIt() throws Exception {
            // given
            List<BaseAttribute> schema = List.of(dataAttributeDefinition("exportLabel", false));
            when(client.listExportKeyAttributes(any(), any())).thenReturn(schema);

            // when
            List<BaseAttribute> listed = adapter.listExportKeyAttributes(v2KeyItem(metadata("handle")));

            // then
            assertThat(listed).isEqualTo(schema);
            verify(attributes).updateDataAttributeDefinitions(any(), isNull(), eq(schema));
        }

        @Test
        void sendsTheScopeHandleAndPassphraseAndReturnsTheEnvelope() throws Exception {
            // given
            KeyPair pair = rsaKeyPair();
            byte[] envelope = ExportEnvelopeFixtures.pinnedEnvelope(pair.getPrivate(), PASSPHRASE);
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenReturn(exportResponse(envelope, pair.getPublic()));

            // when
            byte[] exported = adapter
                    .exportKey(v2KeyItem(metadata("handle")), heldKey(pair.getPublic()), passphrase(), List.of());

            // then
            assertThat(exported).isEqualTo(envelope);
            ArgumentCaptor<ExportKeyRequestV2Dto> sent = ArgumentCaptor.forClass(ExportKeyRequestV2Dto.class);
            verify(client).exportKey(any(), sent.capture());
            assertThat(sent.getValue().getKeyRequestType()).isEqualTo(KeyRequestType.KEY_PAIR);
            assertThat(sent.getValue().getPassphrase()).isEqualTo(new String(PASSPHRASE));
            assertThat(sent.getValue().getExportKeyAttributes()).isEqualTo(List.of());
            assertThat(sent.getValue().getKeyMeta().getFirst().getName())
                    .isEqualTo(metadata("handle").getFirst().getName());
            assertThat(sent.getValue().getKeyReference())
                    .as("a key with no reference of Core's own is exported by its handle")
                    .isNull();
        }

        @Test
        void validatesPqcPair_withoutLength() throws Exception {
            // given
            KeyPair pair = PqcKeyFixtures.keyPair();
            byte[] envelope = ExportEnvelopeFixtures.pinnedEnvelope(pair.getPrivate(), PASSPHRASE);
            ExportKeyResponseV2Dto response = exportResponse(envelope, pair.getPublic());
            response.setKeyData(PqcKeyFixtures.response(pair).getPublicKeyData().getKeyData());
            HeldKey held = new HeldKey(KeyRequestType.KEY_PAIR, KeyAlgorithm.MLDSA, null, pair.getPublic().getEncoded(),
                    null);
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenReturn(response);

            // when
            byte[] exported = adapter.exportKey(v2KeyItem(metadata("handle")), held, passphrase(), List.of());

            // then
            assertThat(exported).isEqualTo(envelope);
        }

        @Test
        void statesTheKeysReferenceWhenCoreHoldsOne() throws Exception {
            // given
            KeyPair pair = rsaKeyPair();
            UUID reference = UUID.randomUUID();
            ExportKeyResponseV2Dto response = exportResponse(
                    ExportEnvelopeFixtures.pinnedEnvelope(pair.getPrivate(), PASSPHRASE), pair.getPublic());
            response.setKeyReference(reference.toString());
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenReturn(response);
            HeldKey held = new HeldKey(KeyRequestType.KEY_PAIR, KeyAlgorithm.RSA, null, pair.getPublic().getEncoded(),
                    reference);

            // when
            adapter.exportKey(v2KeyItem(metadata("handle")), held, passphrase(), List.of());

            // then
            ArgumentCaptor<ExportKeyRequestV2Dto> sent = ArgumentCaptor.forClass(ExportKeyRequestV2Dto.class);
            verify(client).exportKey(any(), sent.capture());
            assertThat(sent.getValue().getKeyReference()).isEqualTo(reference.toString());
        }

        @Test
        void refusesAnAnswerDescribingAnotherKey() throws Exception {
            // given
            KeyPair asked = rsaKeyPair();
            KeyPair other = rsaKeyPair();
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any()))
                    .thenReturn(exportResponse(ExportEnvelopeFixtures.pinnedEnvelope(other.getPrivate(), PASSPHRASE),
                            other.getPublic()));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldKey(asked.getPublic());
            Passphrase passphrase = passphrase();

            // when
            ConnectorServerException refused = catchThrowableOfType(ConnectorServerException.class,
                    () -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES));

            // then
            assertThat(refused.getHttpStatus()).isEqualTo(HttpStatus.BAD_GATEWAY);
        }

        @Test
        void refusesAResponseEchoingThePassphrase() throws Exception {
            // given
            KeyPair pair = rsaKeyPair();
            ExportKeyResponseV2Dto echoing = exportResponse(
                    ExportEnvelopeFixtures.pinnedEnvelope(pair.getPrivate(), PASSPHRASE), pair.getPublic());
            echoing.getKeyData().setMetadata(List.of(metadataCarrying(new String(PASSPHRASE))));
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenReturn(echoing);
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldKey(pair.getPublic());
            Passphrase passphrase = passphrase();

            // when
            // then
            assertThatThrownBy(() -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES))
                    .isInstanceOf(OutboundSecretLeakException.class);
        }

        @Test
        void refusesAttributesTheSchemaDoesNotAccept() throws Exception {
            // given
            when(client.listExportKeyAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("exportLabel", true)));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldKey(rsaKeyPair().getPublic());
            Passphrase passphrase = passphrase();

            // when
            // then
            assertThatThrownBy(() -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES))
                    .isInstanceOf(ValidationException.class);
            verify(client, never()).exportKey(any(), any());
        }

        /**
         * Only key-pair algorithms exist, so the secret is described with one; type, algorithm and length are compared.
         */
        @Test
        void returnsASecretKeyItsConnectorDescribesAsHeld() throws Exception {
            // given
            byte[] envelope = ExportEnvelopeFixtures.pinnedEnvelope(rsaKeyPair().getPrivate(), PASSPHRASE);
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenReturn(secretExportResponse(envelope, 256));

            // when
            byte[] exported = adapter
                    .exportKey(v2KeyItem(metadata("handle")), heldSecret(256), passphrase(), List.of());

            // then
            assertThat(exported).isEqualTo(envelope);
        }

        @Test
        void refusesASecretKeyOfAnotherLength() throws Exception {
            // given
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any()))
                    .thenReturn(secretExportResponse(
                            ExportEnvelopeFixtures.pinnedEnvelope(rsaKeyPair().getPrivate(), PASSPHRASE), 128));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldSecret(256);
            Passphrase passphrase = passphrase();

            // when
            ConnectorServerException refused = catchThrowableOfType(ConnectorServerException.class,
                    () -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES));

            // then
            assertThat(refused.getHttpStatus()).isEqualTo(HttpStatus.BAD_GATEWAY);
        }

        @Test
        void namesARefusalByItsCodeAlone() throws Exception {
            // given
            String echoed = new String(PASSPHRASE);
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any()))
                    .thenThrow(new ConnectorProblemException(ProblemDetailExtended
                            .fromErrorCode(ErrorCode.KEY_NOT_EXPORTABLE, "refused for " + echoed, null, null)));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldKey(rsaKeyPair().getPublic());
            Passphrase passphrase = passphrase();

            // when
            ValidationException refused = catchThrowableOfType(ValidationException.class,
                    () -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES));

            // then
            assertThat(refused)
                    .hasMessageContaining(ErrorCode.KEY_NOT_EXPORTABLE.name())
                    .hasMessageNotContaining(echoed);
        }

        /** The request carried the passphrase, so nothing the connector answered may travel on. */
        @ParameterizedTest
        @MethodSource("failedExports")
        void dropsTheConnectorsWordsWhenTheExportFails(Exception failure) throws Exception {
            // given
            when(client.listExportKeyAttributes(any(), any())).thenReturn(List.of());
            when(client.exportKey(any(), any())).thenThrow(failure);
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            HeldKey held = heldKey(rsaKeyPair().getPublic());
            Passphrase passphrase = passphrase();

            // when
            ConnectorServerException failed = catchThrowableOfType(ConnectorServerException.class,
                    () -> adapter.exportKey(keyItem, held, passphrase, NO_ATTRIBUTES));

            // then
            assertThat(failed.getHttpStatus()).isEqualTo(HttpStatus.BAD_GATEWAY);
            assertThat(failed).hasMessageNotContaining(new String(PASSPHRASE));
            assertThat(failed.getCause()).isNull();
        }

        private static Stream<Exception> failedExports() {
            return failuresEchoing("failed for " + new String(PASSPHRASE));
        }
    }

    // ── Destruction ───────────────────────────────────────────────────────────

    @Nested
    class Destruction {

        @Test
        void preservesMetadataAndResolvesContext_forSynchronousRequest() throws Exception {
            // given
            List<MetadataAttribute> keyMeta = metadata("durable-key-handle");
            List<ObjectAttributeContent> storedToken = List.of(storedRow("stored-token"));
            List<ObjectAttributeContent> storedProfile = List.of(storedRow("stored-profile"));
            List<RequestAttribute> resolvedToken = List.of(requestAttribute("resolved-token"));
            List<RequestAttribute> resolvedProfile = List.of(requestAttribute("resolved-profile"));
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), storedToken, resolvedToken);
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), storedProfile, resolvedProfile);
            when(client.destroyKey(any(), any())).thenReturn(ResponseEntity.ok(new KeyOperationResponseV2Dto()));

            // when
            adapter.destroyKeyItem(cryptographicKey, new RemoteKeyReference.MetadataReference(keyMeta));

            // then
            ArgumentCaptor<DestroyKeyRequestV2Dto> request = ArgumentCaptor.forClass(DestroyKeyRequestV2Dto.class);
            verify(client).destroyKey(any(), request.capture());
            assertThat(request.getValue().getKeyMeta()).isSameAs(keyMeta);
            assertThat(request.getValue().getTokenAttributes()).isSameAs(resolvedToken);
            assertThat(request.getValue().getTokenProfileAttributes()).isSameAs(resolvedProfile);
            assertThat(request.getValue().getExecutionMode()).isEqualTo(OperationExecutionMode.SYNCHRONOUS);
        }

        @ParameterizedTest
        @MethodSource("incompleteDestructionResponses")
        void rejectsUnconfirmedCompletion(ResponseEntity<KeyOperationResponseV2Dto> response) throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("key-handle"));
            when(client.destroyKey(any(), any())).thenReturn(response);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(cryptographicKey, reference);

            // then
            ConnectorException exception = catchThrowableOfType(ConnectorException.class, destroy);
            assertThat(exception).hasMessage("Connector did not confirm synchronous key destruction.");
        }

        @ParameterizedTest
        @MethodSource("invalidDestructionReferences")
        void rejectsInvalidReference_withoutCallingConnector(RemoteKeyReference reference) {
            // given
            RemoteKeyReference invalidReference = reference;

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(cryptographicKey, invalidReference);

            // then
            assertThatThrownBy(destroy).isInstanceOf(IllegalArgumentException.class);
            verifyNoInteractions(client);
        }

        @Test
        void propagatesConnectorFailure() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("key-handle"));
            ConnectorException failure = new ConnectorException("Destruction failed");
            when(client.destroyKey(any(), any())).thenThrow(failure);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(cryptographicKey, reference);

            // then
            assertThatThrownBy(destroy).isSameAs(failure);
        }

        @ParameterizedTest
        @EnumSource(value = TokenInstanceStatus.class, names = {"ACTIVATED", "DEACTIVATED"})
        void succeeds_whenRemoteKeyIsAlreadyAbsent(TokenInstanceStatus status) throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("deleted-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(status);
            when(client.destroyKey(any(), any()))
                    .thenThrow(new ConnectorEntityNotFoundException("Key was already deleted"));

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatCode(destroy).doesNotThrowAnyException();
            verify(client).destroyKey(any(), any());
        }

        @ParameterizedTest
        @EnumSource(value = TokenInstanceStatus.class, names = {"ACTIVATED", "DISCONNECTED"})
        void succeeds_whenConnectorReportsResourceNotFound(TokenInstanceStatus status) throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("deleted-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(status);
            when(client.destroyKey(any(), any())).thenThrow(destroyProblem(ErrorCode.RESOURCE_NOT_FOUND));

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatCode(destroy).doesNotThrowAnyException();
            verify(client).destroyKey(any(), any());
        }

        @Test
        void propagatesTheProblem_whenResourceNotFoundComesWithAnotherStatusThanNotFound() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("key-handle"));
            ConnectorProblemException gatewayFailure = destroyProblem(ErrorCode.RESOURCE_NOT_FOUND);
            gatewayFailure.getProblemDetail().setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            when(client.destroyKey(any(), any())).thenThrow(gatewayFailure);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(cryptographicKey, reference);

            // then
            assertThatThrownBy(destroy).isSameAs(gatewayFailure);
        }

        @Test
        void propagatesTheProblem_whenConnectorAnswersOtherThanNotFound() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("key-handle"));
            ConnectorProblemException failure = destroyProblem(ErrorCode.FORBIDDEN);
            when(client.destroyKey(any(), any())).thenThrow(failure);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(cryptographicKey, reference);

            // then
            assertThatThrownBy(destroy).isSameAs(failure);
        }

        @Test
        void toleratesOtherConnectorProblem_whenTokenIsDeactivated() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("offline-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(TokenInstanceStatus.DEACTIVATED);
            when(client.destroyKey(any(), any())).thenThrow(destroyProblem(ErrorCode.FORBIDDEN));

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatCode(destroy).doesNotThrowAnyException();
            verify(client).destroyKey(any(), any());
        }

        @Test
        void toleratesConnectorFailure_forDeactivatedToken() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("offline-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(TokenInstanceStatus.DEACTIVATED);
            ConnectorException failure = new ConnectorException("Token is offline");
            when(client.destroyKey(any(), any())).thenThrow(failure);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatCode(destroy).doesNotThrowAnyException();
            verify(client).destroyKey(any(), any());
        }

        @ParameterizedTest
        @MethodSource("incompleteDestructionResponses")
        void toleratesUnconfirmedCompletion_forDeactivatedToken(ResponseEntity<KeyOperationResponseV2Dto> response)
                throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("offline-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(TokenInstanceStatus.DEACTIVATED);
            when(client.destroyKey(any(), any())).thenReturn(response);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatCode(destroy).doesNotThrowAnyException();
            verify(client).destroyKey(any(), any());
        }

        @Test
        void propagatesRuntimeFailure_forDeactivatedToken() throws Exception {
            // given
            RemoteKeyReference reference = new RemoteKeyReference.MetadataReference(metadata("offline-key-handle"));
            ImmutableCryptographicKeyFullModel key = keyWithTokenStatus(TokenInstanceStatus.DEACTIVATED);
            RuntimeException failure = new IllegalStateException("Unexpected connector client failure");
            when(client.destroyKey(any(), any())).thenThrow(failure);

            // when
            ThrowingCallable destroy = () -> adapter.destroyKeyItem(key, reference);

            // then
            assertThatThrownBy(destroy).isSameAs(failure);
        }

        private static Stream<ResponseEntity<KeyOperationResponseV2Dto>> incompleteDestructionResponses() {
            KeyOperationResponseV2Dto trackingResponse = new KeyOperationResponseV2Dto();
            trackingResponse.setOperationMeta(metadata("operation-handle"));
            return Stream
                    .of(ResponseEntity.accepted().body(trackingResponse), ResponseEntity.ok().build(),
                            ResponseEntity.ok(trackingResponse));
        }

        private static Stream<RemoteKeyReference> invalidDestructionReferences() {
            return Stream
                    .of(null, new RemoteKeyReference.UuidReference(UUID.randomUUID()),
                            new RemoteKeyReference.MetadataReference(null),
                            new RemoteKeyReference.MetadataReference(List.of()));
        }

        private static ConnectorProblemException destroyProblem(ErrorCode errorCode) {
            return new ConnectorProblemException(
                    ProblemDetailExtended.fromErrorCode(errorCode, "Key destruction answered", null, null));
        }
    }

    // ── OperationScope ────────────────────────────────────────────────────────

    @Nested
    class OperationScope {

        @ParameterizedTest
        @MethodSource("scopedOperations")
        void rejectsMissingScope_beforeCallingConnector(ScopedOperation operation) throws Exception {
            // given
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            NotFoundException missing = new NotFoundException(KeyOperationScope.class, keyItem.keyUuid());
            when(scopeSource.scopeOf(keyItem)).thenThrow(missing);

            // when
            ThrowingCallable execute = () -> operation.run(adapter, keyItem);

            // then
            assertThatThrownBy(execute).isSameAs(missing);
            verifyNoInteractions(client, operationsClient);
        }

        @ParameterizedTest
        @MethodSource("scopedOperations")
        void rejectsUnauthorizedScope_beforeResolvingAttributes(ScopedOperation operation) throws Exception {
            // given
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            ValidationException denied = new ValidationException(
                    "Token profile no longer matches the authorized scope.");
            when(scopeSource.scopeOf(keyItem)).thenThrow(denied);
            clearInvocations(attributes, resolver);

            // when
            ThrowingCallable execute = () -> operation.run(adapter, keyItem);

            // then
            assertThatThrownBy(execute).isSameAs(denied);
            verifyNoInteractions(attributes, resolver, client, operationsClient);
        }

        private static Stream<Named<ScopedOperation>> scopedOperations() {
            return Stream
                    .of(named("encrypt", (adapter, item) -> adapter.encryptData(item, new CipherDataRequestDto())),
                            named("decrypt", (adapter, item) -> adapter.decryptData(item, new CipherDataRequestDto())),
                            named("sign", (adapter, item) -> adapter.signData(item, new SignDataRequestDto())),
                            named("verify", (adapter, item) -> {
                                VerifyDataRequestDto request = new VerifyDataRequestDto();
                                request.setData(List.of());
                                request.setSignatures(List.of());
                                adapter.verifyData(item, request);
                            }), named("encrypt attributes", KeyProviderV2Adapter::listEncryptAttributes),
                            named("decrypt attributes", KeyProviderV2Adapter::listDecryptAttributes),
                            named("sign attributes", KeyProviderV2Adapter::listSignAttributes),
                            named("verify attributes", KeyProviderV2Adapter::listVerifyAttributes),
                            named("export attributes", KeyProviderV2Adapter::listExportKeyAttributes),
                            named("export", (adapter, item) -> adapter
                                    .exportKey(item, heldKey(rsaKeyPair().getPublic()), passphrase(), NO_ATTRIBUTES)));
        }

        @FunctionalInterface
        private interface ScopedOperation {
            void run(KeyProviderV2Adapter adapter, CryptographicKeyItemOperationModel item) throws Exception;
        }
    }

    // ── SignatureSelection ────────────────────────────────────────────────────

    @Nested
    class SignatureSelection {

        @Test
        void mapsPssToCoreSignatureFields() {
            // given
            String algorithm = "SHA256withRSA/PSS";
            List<String> expectedAttributeNames = List
                    .of(RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME,
                            RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST);

            // when
            List<RequestAttribute> selected = adapter.signatureAttributesFor(algorithm);

            // then
            assertThat(selected.stream().map(RequestAttribute::getName).toList()).isEqualTo(expectedAttributeNames);
            assertThat(SignatureAlgorithmMapping.toAlgorithm(selected))
                    .isEqualTo(SignatureAlgorithm.SHA256_WITH_RSA_PSS);
        }

        @Test
        void readsTheSelection_withoutTouchingTheConnector() {
            // given
            List<RequestAttribute> signatureAttributes = List
                    .of(stringAttribute("keyLabel", "tsa-key"),
                            SignatureAlgorithmAttribute.request(SignatureAlgorithm.SHA384_WITH_RSA_PSS));

            // when
            ResolvedSignatureAlgorithm resolved = adapter
                    .resolveSignatureAlgorithm(
                            CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                            CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA), signatureAttributes);

            // then
            assertThat(resolved.platformAlgorithm()).isEqualTo(SignatureAlgorithm.SHA384_WITH_RSA_PSS);
            verifyNoInteractions(operationsClient);
        }

        @Test
        void acceptsThePostQuantumParameterSetOfTheKey() {
            // when
            ResolvedSignatureAlgorithm resolved = adapter
                    .resolveSignatureAlgorithm(
                            CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.MLDSA),
                            CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.MLDSA, "ML-DSA-65"),
                            List.of(SignatureAlgorithmAttribute.request(SignatureAlgorithm.ML_DSA_65)));

            // then
            assertThat(resolved.platformAlgorithm()).isEqualTo(SignatureAlgorithm.ML_DSA_65);
        }

        @Test
        void refusesAMissingSelection() {
            // when
            ThrowingCallable resolve = () -> adapter
                    .resolveSignatureAlgorithm(
                            CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                            CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA),
                            List.of(stringAttribute("signatureScheme", "PKCS1-v1_5")));

            // then
            assertThatThrownBy(resolve).isInstanceOf(ValidationException.class);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("selectionsTheKeyCannotSignWith")
        void refusesAnAlgorithmTheKeyCannotSignWith(UnfitSelection selection) {
            // when
            ThrowingCallable resolve = () -> adapter
                    .resolveSignatureAlgorithm(selection.privateKey(), selection.publicKey(),
                            List.of(SignatureAlgorithmAttribute.request(selection.algorithm())));

            // then
            ValidationException failure = catchThrowableOfType(ValidationException.class, resolve);
            assertThat(failure).hasMessageContaining(selection.algorithm().getCode());
        }

        private static Stream<Named<UnfitSelection>> selectionsTheKeyCannotSignWith() {
            return Stream
                    .of(named("ECDSA on an RSA key",
                            new UnfitSelection(
                                    CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                                    CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA),
                                    SignatureAlgorithm.SHA256_WITH_ECDSA)),
                            named("ML-DSA on an RSA key",
                                    new UnfitSelection(
                                            CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                                            CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA),
                                            SignatureAlgorithm.ML_DSA_65)),
                            named("another ML-DSA parameter set", new UnfitSelection(
                                    CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.MLDSA),
                                    CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.MLDSA, "ML-DSA-65"),
                                    SignatureAlgorithm.ML_DSA_44)),
                            named("Ed25519, which no platform key algorithm signs with",
                                    new UnfitSelection(
                                            CryptographicKeyItemModelFixtures
                                                    .activeSigningPrivateKey(KeyAlgorithm.ECDSA),
                                            CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.ECDSA),
                                            SignatureAlgorithm.ED25519)));
        }

        record UnfitSelection(CryptographicKeyItemOperationModel privateKey,
                CryptographicKeyItemOperationModel publicKey, SignatureAlgorithm algorithm) {
        }
    }

    // ── SignatureSupport ──────────────────────────────────────────────────────

    @Nested
    class SignatureSupport {

        @ParameterizedTest(name = "{0}: {1}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#supportedSignatureSelections")
        void acceptsOfferedAlgorithms_withoutPersistingSchema(KeyAlgorithm keyAlgorithm, SignatureAlgorithm algorithm)
                throws Exception {
            // given
            List<MetadataAttribute> keyMeta = metadata("support-check-handle");
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(keyMeta, keyAlgorithm);
            List<RequestAttribute> selection = SignatureAlgorithmMapping.toAttributes(algorithm);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(SignatureAlgorithmAttribute.definition(List.of(algorithm))));

            // when
            boolean supported = adapter.areSignatureAttributesSupportedByKey(keyItem, selection);

            // then
            assertThat(supported).isTrue();
            ArgumentCaptor<KeyScopedRequestV2Dto> sent = ArgumentCaptor.forClass(KeyScopedRequestV2Dto.class);
            verify(operationsClient).listSignAttributes(any(), sent.capture());
            assertThat(sent.getValue().getKeyMeta()).isSameAs(keyMeta);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void refusesACombinationNotOfferedTogether() throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA_PSS);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List
                            .of(SignatureAlgorithmAttribute
                                    .definition(List
                                            .of(SignatureAlgorithm.SHA256_WITH_RSA,
                                                    SignatureAlgorithm.SHA384_WITH_RSA_PSS))));

            // when
            boolean supported = adapter.areSignatureAttributesSupportedByKey(v2KeyItem(metadata("handle")), selection);

            // then
            assertThat(supported).isFalse();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#schemasOfferingNoAlgorithm")
        void returnsFalse_whenNoAlgorithmIsOffered(List<BaseAttribute> schema) throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(schema);

            // when
            boolean supported = adapter.areSignatureAttributesSupportedByKey(v2KeyItem(metadata("handle")), selection);

            // then
            assertThat(supported).isFalse();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#invalidSignatureOffers")
        void refusesInvalidConnectorSchemas(List<BaseAttribute> schema, String expectedMessage) throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(schema);

            // when
            ThrowingCallable check = () -> adapter
                    .areSignatureAttributesSupportedByKey(v2KeyItem(metadata("handle")), selection);

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, check);
            assertThat(failure).hasMessage(expectedMessage);
            assertThat(failure.getConnector().getUuid()).isEqualTo(profile.connectorUuid().toString());
        }

        @Test
        void propagatesConnectorFailure() throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            ConnectorException expectedFailure = new ConnectorException("Provider unavailable");
            when(operationsClient.listSignAttributes(any(), any())).thenThrow(expectedFailure);

            // when
            ThrowingCallable check = () -> adapter
                    .areSignatureAttributesSupportedByKey(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(check).isSameAs(expectedFailure);
        }

        @Test
        void rejectsSecretEcho_beforeReadingTheOffer() throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(Resource.TOKEN, expandedSecret);
            DataAttributeV3 original = SignatureAlgorithmAttribute
                    .definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA));
            original
                    .setContent(List
                            .of(new StringAttributeContentV3(expandedSecret,
                                    SignatureAlgorithm.SHA256_WITH_RSA.getCode())));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of(original));
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);

            // when
            ThrowingCallable check = () -> adapter
                    .areSignatureAttributesSupportedByKey(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(check).isInstanceOf(OutboundSecretLeakException.class);
        }
    }

    // ── ValidatedSignAttributes ───────────────────────────────────────────────

    @Nested
    class ValidatedSignAttributes {

        @ParameterizedTest(name = "{0}: {1}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#supportedSignatureSelections")
        void checksSupportAndPublishesDefinitions_fromOneResponse(KeyAlgorithm keyAlgorithm,
                SignatureAlgorithm algorithm) throws Exception {
            // given
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"), keyAlgorithm);
            List<RequestAttribute> selection = SignatureAlgorithmMapping.toAttributes(algorithm);
            List<BaseAttribute> connectorDefinitions = List
                    .of(SignatureAlgorithmAttribute.definition(List.of(algorithm)));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(connectorDefinitions);

            // when
            List<BaseAttribute> definitions = adapter.listValidatedSignAttributes(keyItem, selection);

            // then
            assertThat(definitions.stream().map(BaseAttribute::getUuid).toList())
                    .isEqualTo(selection.stream().map(attribute -> attribute.getUuid().toString()).toList());
            verify(operationsClient).listSignAttributes(any(), any());
            verify(attributes).updateDataAttributeDefinitions(any(), any(), eq(definitions));
        }

        @Test
        void rejectsUnsupportedSelection_withoutPublishingDefinitions() throws Exception {
            // given
            SignatureAlgorithm offeredAlgorithm = SignatureAlgorithm.SHA256_WITH_RSA;
            SignatureAlgorithm unsupportedAlgorithm = SignatureAlgorithm.SHA256_WITH_RSA_PSS;
            List<RequestAttribute> selection = SignatureAlgorithmMapping.toAttributes(unsupportedAlgorithm);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(SignatureAlgorithmAttribute.definition(List.of(offeredAlgorithm))));

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            ValidationException failure = catchThrowableOfType(ValidationException.class, list);
            assertThat(failure)
                    .hasMessage("The signature attribute values or their combination are not supported by the key.");
            verify(operationsClient).listSignAttributes(any(), any());
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#schemasOfferingNoAlgorithm")
        void rejectsSchemasOfferingNoAlgorithm(List<BaseAttribute> schema) throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(schema);

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            ValidationException failure = catchThrowableOfType(ValidationException.class, list);
            assertThat(failure)
                    .hasMessage("The signature attribute values or their combination are not supported by the key.");
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void replacesTheConnectorsWords_whenTheSchemaRequestFails() throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            var connectorsWords = "failed for " + TOKEN_SECRET;
            when(operationsClient.listSignAttributes(any(), any())).thenThrow(new ConnectorException(connectorsWords));

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(list).isInstanceOf(ConnectorException.class).hasMessageNotContaining(TOKEN_SECRET);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void replacesTheConnectorsWords_whenTheSchemaRequestIsRefusedAsInvalid() throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            var connectorsWords = "refused for " + TOKEN_SECRET;
            when(operationsClient.listSignAttributes(any(), any())).thenThrow(new ValidationException(connectorsWords));

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(list).isInstanceOf(ValidationException.class).hasMessageNotContaining(TOKEN_SECRET);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void refusesDefinitions_whenTheyEchoATokenValueStoredEncrypted() throws Exception {
            // given
            var tokenPin = "4815162342";
            var pinRow = sealedRow("token-pin", tokenPin);
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(pinRow),
                    List.of(resolvedFrom(pinRow, new StringAttributeContentV2(tokenPin))));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(tokenPin));
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(list).isInstanceOf(OutboundSecretLeakException.class);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("com.otilm.core.service.handler.key.KeyProviderV2AdapterTest#invalidSignatureOffers")
        void rejectsInvalidSchemas_withoutPublishingDefinitions(List<BaseAttribute> schema, String expectedMessage)
                throws Exception {
            // given
            List<RequestAttribute> selection = SignatureAlgorithmMapping
                    .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(schema);

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, list);
            assertThat(failure).hasMessage(expectedMessage);
            assertThat(failure.getConnector().getUuid()).isEqualTo(profile.connectorUuid().toString());
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @Test
        void rejectsSecretEcho_beforeExpandingDefinitions() throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            SignatureAlgorithm offeredAlgorithm = SignatureAlgorithm.SHA256_WITH_RSA;
            stubExpandedSecret(Resource.TOKEN, expandedSecret);
            DataAttributeV3 original = SignatureAlgorithmAttribute.definition(List.of(offeredAlgorithm));
            original.setContent(List.of(new StringAttributeContentV3(expandedSecret, offeredAlgorithm.getCode())));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of(original));
            List<RequestAttribute> selection = SignatureAlgorithmMapping.toAttributes(offeredAlgorithm);

            // when
            ThrowingCallable list = () -> adapter.listValidatedSignAttributes(v2KeyItem(metadata("handle")), selection);

            // then
            assertThatThrownBy(list).isInstanceOf(OutboundSecretLeakException.class);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }
    }

    // ── AttributeListing ──────────────────────────────────────────────────────

    @Nested
    class AttributeListing {

        @ParameterizedTest(name = "{0}")
        @MethodSource("operationAttributeListings")
        void persistsDefinitionsFromTheOperationsOwnConnectorEndpoint(String operation, ClientListing clientListing,
                AdapterListing adapterListing) throws Exception {
            // given
            List<BaseAttribute> schema = List.of(new DataAttributeV2());
            when(clientListing.list(operationsClient)).thenReturn(schema);

            // when
            List<BaseAttribute> result = adapterListing.list(adapter, v2KeyItem(metadata("handle")));

            // then
            assertThat(result).isSameAs(schema);
            verify(attributes).updateDataAttributeDefinitions(profile.connectorUuid(), null, schema);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("operationAttributeListings")
        void classifiesDuplicateSelectorsAsConnectorFaults(String operation, ClientListing clientListing,
                AdapterListing adapterListing) throws Exception {
            // given
            boolean encryption = operation.equals("encrypt") || operation.equals("decrypt");
            BaseAttribute selector = encryption
                    ? EncryptionAlgorithmAttribute.definition(List.of(EncryptionAlgorithm.RSA_OAEP_SHA256))
                    : SignatureAlgorithmAttribute.definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA));
            String selectorName = selector.getName();
            String expectedMessage = "Connector publishes more than one " + selectorName + " attribute definition.";
            when(clientListing.list(operationsClient)).thenReturn(List.of(selector, selector));

            // when
            ThrowingCallable list = () -> adapterListing.list(adapter, v2KeyItem(metadata("handle")));

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, list);
            assertThat(failure).hasMessage(expectedMessage);
            assertThat(failure.getConnector().getUuid()).isEqualTo(profile.connectorUuid().toString());
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("signatureAttributeListings")
        void classifiesExpansionCollisionAsConnectorFault(ClientListing clientListing, AdapterListing adapterListing)
                throws Exception {
            // given
            String expectedMessage = "Connector publishes conflicting signature attribute UUIDs or names.";
            BaseAttribute selector = SignatureAlgorithmAttribute
                    .definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA));
            DataAttributeV2 conflictingDefinition = dataAttributeDefinition(
                    RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST, false);
            when(clientListing.list(operationsClient)).thenReturn(List.of(selector, conflictingDefinition));

            // when
            ThrowingCallable list = () -> adapterListing.list(adapter, v2KeyItem(metadata("handle")));

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, list);
            assertThat(failure).hasMessage(expectedMessage);
            assertThat(failure.getConnector().getUuid()).isEqualTo(profile.connectorUuid().toString());
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("signatureAttributeListings")
        void persistsTheConvertedSignatureDefinitions(ClientListing clientListing, AdapterListing adapterListing)
                throws Exception {
            // given
            List<BaseAttribute> schema = List
                    .of(SignatureAlgorithmAttribute
                            .definition(List
                                    .of(SignatureAlgorithm.SHA256_WITH_RSA, SignatureAlgorithm.SHA384_WITH_RSA_PSS)));
            when(clientListing.list(operationsClient)).thenReturn(schema);

            // when
            List<BaseAttribute> presented = adapterListing.list(adapter, v2KeyItem(metadata("handle")));

            // then
            assertThat(presented.stream().map(BaseAttribute::getName).toList())
                    .isEqualTo(List
                            .of(RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME,
                                    RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST));
            verify(attributes).updateDataAttributeDefinitions(profile.connectorUuid(), null, presented);
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void checksOriginalAlgorithmLabelsForSecretEchoes_beforeReplacingThem(Resource secretScope) throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(secretScope, expandedSecret);
            DataAttributeV3 original = SignatureAlgorithmAttribute
                    .definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA));
            original
                    .setContent(List
                            .of(new StringAttributeContentV3(expandedSecret,
                                    SignatureAlgorithm.SHA256_WITH_RSA.getCode())));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of(original));

            // when
            ThrowingCallable listDefinitions = () -> adapter.listSignAttributes(v2KeyItem(metadata("handle")));

            // then
            assertThatThrownBy(listDefinitions).isInstanceOf(OutboundSecretLeakException.class);
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
        }

        @ParameterizedTest
        @EnumSource(value = Resource.class, names = {"TOKEN", "TOKEN_PROFILE"})
        void rejectsASignSchemaEchoingAnExpandedSecret(Resource secretScope) throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(secretScope, expandedSecret);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(expandedSecret));

            // when
            ThrowingCallable listDefinitions = () -> adapter.listSignAttributes(v2KeyItem(metadata("handle")));

            // then
            assertThatThrownBy(listDefinitions).isInstanceOf(OutboundSecretLeakException.class);
        }

        private static Stream<Arguments> operationAttributeListings() {
            return Stream
                    .of(Arguments
                            .of("encrypt", (ClientListing) client -> client.listEncryptAttributes(any(), any()),
                                    (AdapterListing) KeyProviderV2Adapter::listEncryptAttributes),
                            Arguments
                                    .of("decrypt", (ClientListing) client -> client.listDecryptAttributes(any(), any()),
                                            (AdapterListing) KeyProviderV2Adapter::listDecryptAttributes),
                            Arguments
                                    .of("sign", (ClientListing) client -> client.listSignAttributes(any(), any()),
                                            (AdapterListing) KeyProviderV2Adapter::listSignAttributes),
                            Arguments
                                    .of("verify", (ClientListing) client -> client.listVerifyAttributes(any(), any()),
                                            (AdapterListing) KeyProviderV2Adapter::listVerifyAttributes));
        }

        private static Stream<Arguments> signatureAttributeListings() {
            return Stream
                    .of(Arguments
                            .of(named("validated sign",
                                    (ClientListing) client -> client.listSignAttributes(any(), any())),
                                    (AdapterListing) (adapter, keyItem) -> adapter
                                            .listValidatedSignAttributes(keyItem,
                                                    SignatureAlgorithmMapping
                                                            .toAttributes(SignatureAlgorithm.SHA256_WITH_RSA))),
                            Arguments
                                    .of(named("sign",
                                            (ClientListing) client -> client.listSignAttributes(any(), any())),
                                            (AdapterListing) KeyProviderV2Adapter::listSignAttributes),
                            Arguments
                                    .of(named("verify",
                                            (ClientListing) client -> client.listVerifyAttributes(any(), any())),
                                            (AdapterListing) KeyProviderV2Adapter::listVerifyAttributes));
        }

        @FunctionalInterface
        interface ClientListing {
            List<BaseAttribute> list(CryptographicOperationsSyncApiClient client) throws ConnectorException;
        }

        @FunctionalInterface
        interface AdapterListing {
            List<BaseAttribute> list(KeyProviderV2Adapter adapter, CryptographicKeyItemOperationModel keyItem)
                    throws ConnectorException, NotFoundException;
        }
    }

    // ── Signing ───────────────────────────────────────────────────────────────

    @Nested
    class Signing {

        @Test
        void sendsKeyScope_validatesAttributes_andMapsSynchronousResult() throws Exception {
            // given
            List<MetadataAttribute> keyMeta = metadata("durable-key-handle");
            List<RequestAttribute> resolvedToken = List.of(requestAttribute("resolved-token"));
            List<RequestAttribute> resolvedProfile = List.of(requestAttribute("resolved-profile"));
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(storedRow("stored-token")),
                    resolvedToken);
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), List.of(storedRow("stored-profile")),
                    resolvedProfile);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", true)));
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of(stringAttribute("digest", "SHA256")));
            SignatureRequestData item = new SignatureRequestData();
            item.setData(Base64.getEncoder().encodeToString(new byte[]{1}));
            request.setData(List.of(item));

            // when
            SignDataResponseDto response = adapter.signData(v2KeyItem(keyMeta), request);

            // then
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient).signData(any(), sent.capture());
            assertThat(sent.getValue().getKeyMeta()).isSameAs(keyMeta);
            assertThat(sent.getValue().getTokenAttributes()).isSameAs(resolvedToken);
            assertThat(sent.getValue().getTokenProfileAttributes()).isSameAs(resolvedProfile);
            assertThat(sent.getValue().getExecutionMode()).isEqualTo(OperationExecutionMode.SYNCHRONOUS);
            assertThat(sent.getValue().getData().get(0).getIdentifier()).isEqualTo("0");
            assertThat(response.getSignatures().get(0).getIdentifier()).isNull();
            assertThat(response.getSignatures().get(0).getData())
                    .isEqualTo(Base64.getEncoder().encodeToString(new byte[]{7}));
        }

        @Test
        void keepsTheErrorCodeOfARefusal_andDropsItsWords_whenTheConnectorRefusesToSign() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", true)));
            when(operationsClient.signData(any(), any()))
                    .thenThrow(new ConnectorProblemException(ProblemDetailExtended
                            .fromErrorCode(ErrorCode.ATTRIBUTES_REJECTED, "refused for " + TOKEN_SECRET, null, null)));

            // when
            ThrowingCallable signing = () -> adapter
                    .signData(v2KeyItem(metadata("handle")), signRequest(List.of(stringAttribute("digest", "SHA256"))));

            // then
            assertThatThrownBy(signing)
                    .isInstanceOfSatisfying(ConnectorProblemException.class,
                            refused -> assertThat(refused.getProblemDetail().getErrorCode())
                                    .isEqualTo(ErrorCode.ATTRIBUTES_REJECTED))
                    .hasMessageNotContaining(TOKEN_SECRET);
        }

        @Test
        void keepsTheErrorCodeOfARefusal_andDropsItsWords_whenTheConnectorRefusesTheSignatureSchema() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenThrow(new ConnectorProblemException(ProblemDetailExtended
                            .fromErrorCode(ErrorCode.VALIDATION_FAILED, "refused for " + TOKEN_SECRET, null, null)));

            // when
            ThrowingCallable signing = () -> adapter
                    .signData(v2KeyItem(metadata("handle")), signRequest(List.of(stringAttribute("digest", "SHA256"))));

            // then
            assertThatThrownBy(signing)
                    .isInstanceOfSatisfying(ConnectorProblemException.class,
                            refused -> assertThat(refused.getProblemDetail().getErrorCode())
                                    .isEqualTo(ErrorCode.VALIDATION_FAILED))
                    .hasMessageNotContaining(TOKEN_SECRET);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void readsStoredAttributesOnce_andResolvesThemForEachSignature() throws Exception {
            // given
            List<ObjectAttributeContent> tokenRows = List.of(storedRow("stored-token"));
            List<ObjectAttributeContent> profileRows = List.of(storedRow("stored-profile"));
            List<RequestAttribute> resolvedProfile = List.of(requestAttribute("resolved-profile"));
            when(attributes
                    .getStoredObjectDataAttributesContent(
                            attributeScope(Resource.TOKEN, profile.tokenInstanceReferenceUuid())))
                    .thenReturn(tokenRows);
            when(resolver
                    .resolveForConnectorRequestAsSystem(eq(profile.connectorUuid()), argThat(mappedFrom(tokenRows))))
                    .thenAnswer(resolution -> List.of(requestAttribute("resolved-token")));
            stubAttributes(Resource.TOKEN_PROFILE, profile.uuid(), profileRows, resolvedProfile);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));

            // when
            adapter.signData(keyItem, signRequest(List.of()));
            adapter.signData(keyItem, signRequest(List.of()));

            // then
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient, times(2)).signData(any(), sent.capture());
            List<List<RequestAttribute>> sentTokenAttributes = sent
                    .getAllValues()
                    .stream()
                    .map(SignDataRequestV2Dto::getTokenAttributes)
                    .toList();
            assertThat(sentTokenAttributes.get(0)).isNotSameAs(sentTokenAttributes.get(1));
            verify(attributes)
                    .getStoredObjectDataAttributesContent(
                            attributeScope(Resource.TOKEN, profile.tokenInstanceReferenceUuid()));
            verify(attributes)
                    .getStoredObjectDataAttributesContent(attributeScope(Resource.TOKEN_PROFILE, profile.uuid()));
        }

        @Test
        void sendsTheTokenAttributesItsSchemaWasAskedWith_whenTheyChangeDuringTheSchemaCall() throws Exception {
            // given
            UUID tokenUuid = profile.tokenInstanceReferenceUuid();
            List<ObjectAttributeContent> earlierRows = List.of(storedRow("earlier-token"));
            List<RequestAttribute> resolvedEarlier = List.of(requestAttribute("resolved-earlier-token"));
            AtomicReference<List<ObjectAttributeContent>> storedTokenRows = new AtomicReference<>(earlierRows);
            when(attributes.getStoredObjectDataAttributesContent(attributeScope(Resource.TOKEN, tokenUuid)))
                    .thenAnswer(read -> storedTokenRows.get());
            when(resolver
                    .resolveForConnectorRequestAsSystem(eq(profile.connectorUuid()), argThat(mappedFrom(earlierRows))))
                    .thenReturn(resolvedEarlier);
            when(operationsClient.listSignAttributes(any(), any())).thenAnswer(schemaCall -> {
                storedTokenRows.set(List.of(storedRow("committed-token")));
                operationCache.forgetAttributesOf(Resource.TOKEN, tokenUuid, profile.connectorUuid());
                return List.of();
            });
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));

            // when
            adapter.signData(v2KeyItem(metadata("handle")), signRequest(List.of()));

            // then
            ArgumentCaptor<KeyScopedRequestV2Dto> asked = ArgumentCaptor.forClass(KeyScopedRequestV2Dto.class);
            verify(operationsClient).listSignAttributes(any(), asked.capture());
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient).signData(any(), sent.capture());
            assertThat(asked.getValue().getTokenAttributes()).isSameAs(resolvedEarlier);
            assertThat(sent.getValue().getTokenAttributes()).isSameAs(resolvedEarlier);
        }

        @Test
        void sendsDataDigest_whenModeIsDataDigest() throws Exception {
            // given
            stubSynchronousSigning();
            SignatureInputMode dataDigest = SignatureInputMode.DATA_DIGEST;

            // when
            adapter.signData(v2KeyItem(metadata("handle")), signRequest(List.of()), dataDigest);

            // then
            assertThat(captureSentSignBody().getSignatureInputMode()).isEqualTo(dataDigest);
        }

        @Test
        void sendsNoMode_whenModeIsData() throws Exception {
            // given
            stubSynchronousSigning();

            // when
            adapter.signData(v2KeyItem(metadata("handle")), signRequest(List.of()), SignatureInputMode.DATA);

            // then
            assertThat(captureSentSignBody().getSignatureInputMode()).isNull();
        }

        @Test
        void asksForSignDefinitionsOnce_acrossSignaturesWithTheKeyItem() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", true)));
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            SignDataRequestDto request = signRequest(List.of(stringAttribute("digest", "SHA256")));

            // when
            adapter.signData(keyItem, request);
            adapter.signData(keyItem, request);

            // then
            verify(operationsClient).listSignAttributes(any(), any());
            verify(operationsClient, times(2)).signData(any(), any());
        }

        @Test
        void validatesEachSignature_againstTheKeptSignDefinitions() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", true)));
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            adapter.signData(keyItem, signRequest(List.of(stringAttribute("digest", "SHA256"))));

            // when
            ThrowingCallable signWithoutDigest = () -> adapter.signData(keyItem, signRequest(List.of()));

            // then
            assertThatThrownBy(signWithoutDigest).isInstanceOf(ValidationException.class);
            verify(operationsClient).listSignAttributes(any(), any());
            verify(operationsClient).signData(any(), any());
        }

        @Test
        void asksForSignDefinitionsAgain_afterRefusingAnEchoedSecret() throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(Resource.TOKEN, expandedSecret);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(definitionsWithDefault(expandedSecret), List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));
            OutboundSecretLeakException refusal = catchThrowableOfType(OutboundSecretLeakException.class,
                    () -> adapter.signData(keyItem, signRequest(List.of())));

            // when
            adapter.signData(keyItem, signRequest(List.of()));

            // then
            assertThat(refusal).isNotNull();
            verify(operationsClient, times(2)).listSignAttributes(any(), any());
            verify(operationsClient).signData(any(), any());
        }

        @Test
        void refusesSignDefinitions_echoingATokenValueStoredEncrypted() throws Exception {
            // given
            var tokenPin = "4815162342";
            var pinRow = sealedRow("token-pin", tokenPin);
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(pinRow),
                    List.of(resolvedFrom(pinRow, new StringAttributeContentV2(tokenPin))));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(tokenPin));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));

            // when
            ThrowingCallable sign = () -> adapter.signData(keyItem, signRequest(List.of()));

            // then
            assertThatThrownBy(sign).isInstanceOf(OutboundSecretLeakException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void refusesSignDefinitions_echoingATokenSecretStoredEncrypted() throws Exception {
            // given
            var tokenPassword = "correct-horse-battery-staple";
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(),
                    List.of(sealedRow("token-password", tokenPassword)),
                    List.of(decryptedSecretAttribute("token-password", tokenPassword)));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(tokenPassword));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));

            // when
            ThrowingCallable sign = () -> adapter.signData(keyItem, signRequest(List.of()));

            // then
            assertThatThrownBy(sign).isInstanceOf(OutboundSecretLeakException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void refusesSignDefinitions_echoingATokenFileStoredEncrypted() throws Exception {
            // given
            var keystoreBody = "MIIKPAIBAzCCCfYGCSqGSIb3DQEHAaCC";
            var keystoreRow = sealedRow("token-keystore", keystoreBody);
            stubAttributes(Resource.TOKEN, profile.tokenInstanceReferenceUuid(), List.of(keystoreRow),
                    List.of(resolvedFrom(keystoreRow, keystoreFile(keystoreBody))));
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(keystoreBody));
            CryptographicKeyItemOperationModel keyItem = v2KeyItem(metadata("handle"));

            // when
            ThrowingCallable sign = () -> adapter.signData(keyItem, signRequest(List.of()));

            // then
            assertThatThrownBy(sign).isInstanceOf(OutboundSecretLeakException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void sendsOneAlgorithmSelector_inPlaceOfSplitAttributes() throws Exception {
            // given
            SignatureAlgorithm algorithm = SignatureAlgorithm.SHA384_WITH_RSA_PSS;
            RequestAttribute parameter = stringAttribute("context", "signing-context");
            List<RequestAttribute> submitted = new ArrayList<>(SignatureAlgorithmMapping.toAttributes(algorithm));
            submitted.add(parameter);
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List
                            .of(SignatureAlgorithmAttribute.definition(List.of(algorithm)),
                                    dataAttributeDefinition("context", false)));
            SignDataResponseV2Dto response = new SignDataResponseV2Dto();
            response.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(response));
            SignDataRequestDto request = signRequest(submitted);

            // when
            adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient).signData(any(), sent.capture());
            List<RequestAttribute> connectorAttributes = sent.getValue().getSignatureAttributes();
            assertThat(connectorAttributes.stream().map(RequestAttribute::getName).toList())
                    .isEqualTo(List.of("context", SignatureAlgorithmAttribute.NAME));
            assertThat(connectorAttributes.getFirst()).isSameAs(parameter);
            assertThat(SignatureAlgorithmAttribute.selectedAlgorithm(connectorAttributes)).isEqualTo(algorithm);
            assertThat(request.getSignatureAttributes()).isEqualTo(submitted);
        }

        @ParameterizedTest
        @MethodSource("nonSynchronousSignResponses")
        void rejectsResponseWithoutSynchronousResult(ResponseEntity<SignDataResponseV2Dto> response) throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            when(operationsClient.signData(any(), any())).thenReturn(response);
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            SignatureRequestData item = new SignatureRequestData();
            item.setData("AQ==");
            request.setData(List.of(item));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, sign);
            assertThat(failure).hasMessage("Connector did not return a synchronous signing result.");
        }

        private static Stream<ResponseEntity<SignDataResponseV2Dto>> nonSynchronousSignResponses() {
            SignDataResponseV2Dto tracking = new SignDataResponseV2Dto();
            tracking.setOperationMeta(metadata("operation-handle"));
            SignDataResponseV2Dto empty = new SignDataResponseV2Dto();
            SignDataResponseV2Dto withSignaturesAndOperationMeta = new SignDataResponseV2Dto();
            withSignaturesAndOperationMeta.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            withSignaturesAndOperationMeta.setOperationMeta(metadata("operation-handle"));
            SignDataResponseV2Dto withEmptySignatureList = new SignDataResponseV2Dto();
            withEmptySignatureList.setSignatures(List.of());
            return Stream
                    .of(ResponseEntity.accepted().body(tracking), ResponseEntity.ok(empty), ResponseEntity.ok(null),
                            ResponseEntity.ok(withSignaturesAndOperationMeta),
                            ResponseEntity.ok(withEmptySignatureList));
        }

        @Test
        void rejectsInvalidAttributes_beforeCallingConnector() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", true)));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            SignatureRequestData item = new SignatureRequestData();
            item.setData("AQ==");
            request.setData(List.of(item));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ValidationException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void rejectsEmptyMetadataHandle_beforeCallingConnector() {
            // given
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of());

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(List.of()), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ValidationException.class);
            verifyNoInteractions(operationsClient);
        }

        @Test
        void numbersEveryItemPositionally_andRestoresCallerIdentifiers() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body
                    .setSignatures(List
                            .of(new SignatureResponseItemV2Dto(new byte[]{1}, "0"),
                                    new SignatureResponseItemV2Dto(new byte[]{2}, "1"),
                                    new SignatureResponseItemV2Dto(new byte[]{3}, "2")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request
                    .setData(List
                            .of(signatureItem("AQ==", "custom"), signatureItem("Ag==", null),
                                    signatureItem("Aw==", "1")));

            // when
            SignDataResponseDto response = adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient).signData(any(), sent.capture());
            assertThat(sentIdentifiers(sent.getValue().getData())).isEqualTo(List.of("0", "1", "2"));
            assertThat(response.getSignatures().get(0).getIdentifier()).isEqualTo("custom");
            assertThat(response.getSignatures().get(1).getIdentifier()).isNull();
            assertThat(response.getSignatures().get(2).getIdentifier()).isEqualTo("1");
        }

        @Test
        void restoresRequestOrder_whenConnectorReordersTheBatch() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body
                    .setSignatures(List
                            .of(new SignatureResponseItemV2Dto(new byte[]{2}, "1"),
                                    new SignatureResponseItemV2Dto(new byte[]{1}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", "first"), signatureItem("Ag==", "second")));

            // when
            SignDataResponseDto response = adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThat(response.getSignatures().get(0).getIdentifier()).isEqualTo("first");
            assertThat(response.getSignatures().get(0).getData())
                    .isEqualTo(Base64.getEncoder().encodeToString(new byte[]{1}));
            assertThat(response.getSignatures().get(1).getIdentifier()).isEqualTo("second");
            assertThat(response.getSignatures().get(1).getData())
                    .isEqualTo(Base64.getEncoder().encodeToString(new byte[]{2}));
        }

        @Test
        void rejectsRepeatedPosition() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body
                    .setSignatures(List
                            .of(new SignatureResponseItemV2Dto(new byte[]{1}, "0"),
                                    new SignatureResponseItemV2Dto(new byte[]{2}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null), signatureItem("Ag==", null)));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ConnectorException.class);
        }

        @Test
        void rejectsResultWithFewerItemsThanTheRequest() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{1}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null), signatureItem("Ag==", null)));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ConnectorException.class);
        }

        @Test
        void resolvesScopeOnce_andNeverTouchesTheAttributeEngineForTheSchema() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any()))
                    .thenReturn(List.of(dataAttributeDefinition("digest", false)));
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null)));

            // when
            adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            verify(attributes)
                    .getStoredObjectDataAttributesContent(
                            attributeScope(Resource.TOKEN, profile.tokenInstanceReferenceUuid()));
            verify(attributes)
                    .getStoredObjectDataAttributesContent(attributeScope(Resource.TOKEN_PROFILE, profile.uuid()));
            verify(attributes, never()).updateDataAttributeDefinitions(any(), any(), any());
            verify(attributes, never()).validateUpdateDataAttributes(any(), any(), any(), any());
            verifyNoMoreInteractions(attributes);
        }

        @ParameterizedTest
        @ValueSource(strings = {"not-a-position", "1", "-1"})
        void rejectsIdentifierThatWasNotPartOfTheRequest(String returnedIdentifier) throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, returnedIdentifier)));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", "caller")));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            ConnectorException failure = catchThrowableOfType(ConnectorException.class, sign);
            assertThat(failure).hasMessage("Connector returned an identifier that was not part of the request.");
        }

        @ParameterizedTest
        @MethodSource("provideRespelledPositionOne")
        void throwsConnectorException_whenIdentifierIsNotSpelledAsSent(String respelledPositionOne) throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body
                    .setSignatures(List
                            .of(new SignatureResponseItemV2Dto(new byte[]{1}, "0"),
                                    new SignatureResponseItemV2Dto(new byte[]{2}, respelledPositionOne)));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", "first"), signatureItem("Ag==", "second")));

            // when
            ThrowingCallable signTwoItems = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(signTwoItems)
                    .isInstanceOf(ConnectorException.class)
                    .hasMessageContaining("Connector returned an identifier that was not part of the request.");
        }

        @Test
        void rejectsOperationSchemaEchoingAnExpandedSecret() throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(Resource.TOKEN, expandedSecret);
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(definitionsWithDefault(expandedSecret));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null)));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(OutboundSecretLeakException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @ParameterizedTest
        @NullAndEmptySource
        void rejectsItemWithoutData_beforeCallingConnector(String data) throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem(data, null)));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ValidationException.class);
            verify(operationsClient, never()).signData(any(), any());
        }

        @Test
        void rejectsSignatureWithoutData() throws Exception {
            // given
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[0], "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
            SignDataRequestDto request = new SignDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null)));

            // when
            ThrowingCallable sign = () -> adapter.signData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(sign).isInstanceOf(ConnectorException.class);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Named<String>> provideRespelledPositionOne() {
            return Stream
                    .of(named("leading zero", "01"), named("explicit plus sign", "+1"),
                            named("Arabic-Indic digit one", "\u0661"));
        }

        private void stubSynchronousSigning() throws Exception {
            when(operationsClient.listSignAttributes(any(), any())).thenReturn(List.of());
            SignDataResponseV2Dto body = new SignDataResponseV2Dto();
            body.setSignatures(List.of(new SignatureResponseItemV2Dto(new byte[]{7}, "0")));
            when(operationsClient.signData(any(), any())).thenReturn(ResponseEntity.ok(body));
        }

        private SignDataRequestV2Dto captureSentSignBody() throws Exception {
            ArgumentCaptor<SignDataRequestV2Dto> sent = ArgumentCaptor.forClass(SignDataRequestV2Dto.class);
            verify(operationsClient).signData(any(), sent.capture());
            return sent.getValue();
        }
    }

    // ── Verification ──────────────────────────────────────────────────────────

    @Nested
    class Verification {

        @Test
        void sendsOneAlgorithmSelector_inPlaceOfSplitAttributes() throws Exception {
            // given
            SignatureAlgorithm algorithm = SignatureAlgorithm.SHA256_WITH_RSA_PSS;
            RequestAttribute parameter = stringAttribute("context", "verification-context");
            List<RequestAttribute> submitted = new ArrayList<>(SignatureAlgorithmMapping.toAttributes(algorithm));
            submitted.add(parameter);
            when(operationsClient.listVerifyAttributes(any(), any()))
                    .thenReturn(List
                            .of(SignatureAlgorithmAttribute.definition(List.of(algorithm)),
                                    dataAttributeDefinition("context", false)));
            VerifyDataResponseV2Dto response = new VerifyDataResponseV2Dto();
            response.setVerifications(List.of(new VerificationResponseItemV2Dto(true, "0", null)));
            when(operationsClient.verifyData(any(), any())).thenReturn(response);
            VerifyDataRequestDto request = verifyRequest(submitted);

            // when
            adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            ArgumentCaptor<VerifyDataRequestV2Dto> sent = ArgumentCaptor.forClass(VerifyDataRequestV2Dto.class);
            verify(operationsClient).verifyData(any(), sent.capture());
            List<RequestAttribute> connectorAttributes = sent.getValue().getSignatureAttributes();
            assertThat(connectorAttributes.stream().map(RequestAttribute::getName).toList())
                    .isEqualTo(List.of("context", SignatureAlgorithmAttribute.NAME));
            assertThat(connectorAttributes.getFirst()).isSameAs(parameter);
            assertThat(SignatureAlgorithmAttribute.selectedAlgorithm(connectorAttributes)).isEqualTo(algorithm);
            assertThat(request.getSignatureAttributes()).isEqualTo(submitted);
        }

        @Test
        void pairsDataAndSignaturesByPosition_andRestoresIdentifiers() throws Exception {
            // given
            when(operationsClient.listVerifyAttributes(any(), any())).thenReturn(List.of());
            VerifyDataResponseV2Dto body = new VerifyDataResponseV2Dto();
            body.setVerifications(List.of(new VerificationResponseItemV2Dto(true, "0", null)));
            when(operationsClient.verifyData(any(), any())).thenReturn(body);
            VerifyDataRequestDto request = new VerifyDataRequestDto();
            request.setSignatureAttributes(List.of());
            SignatureRequestData data = new SignatureRequestData();
            data.setData("AQ==");
            SignatureRequestData signature = new SignatureRequestData();
            signature.setData("Ag==");
            request.setData(List.of(data));
            request.setSignatures(List.of(signature));

            // when
            VerifyDataResponseDto response = adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            ArgumentCaptor<VerifyDataRequestV2Dto> sent = ArgumentCaptor.forClass(VerifyDataRequestV2Dto.class);
            verify(operationsClient).verifyData(any(), sent.capture());
            assertThat(sent.getValue().getData().get(0).getIdentifier()).isEqualTo("0");
            assertThat(sent.getValue().getSignatures().get(0).getIdentifier()).isEqualTo("0");
            assertThat(response.getVerifications().get(0).isResult()).isTrue();
            assertThat(response.getVerifications().get(0).getIdentifier()).isNull();
        }

        @Test
        void rejectsMismatchedBatchSizes() throws Exception {
            // given
            when(operationsClient.listVerifyAttributes(any(), any())).thenReturn(List.of());
            VerifyDataRequestDto request = new VerifyDataRequestDto();
            request.setSignatureAttributes(List.of());
            SignatureRequestData one = new SignatureRequestData();
            one.setData("AQ==");
            request.setData(List.of(one));
            request.setSignatures(List.of());

            // when
            ThrowingCallable verifyCall = () -> adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            ValidationException failure = catchThrowableOfType(ValidationException.class, verifyCall);
            assertThat(failure).hasMessageContaining("one signature per data item");
            verify(operationsClient, never()).verifyData(any(), any());
        }

        @Test
        void sendsMatchingIdentifierSets_whenOnlyDataIsIdentified() throws Exception {
            // given
            when(operationsClient.listVerifyAttributes(any(), any())).thenReturn(List.of());
            VerifyDataResponseV2Dto body = new VerifyDataResponseV2Dto();
            body
                    .setVerifications(List
                            .of(new VerificationResponseItemV2Dto(true, "0", null),
                                    new VerificationResponseItemV2Dto(false, "1", null)));
            when(operationsClient.verifyData(any(), any())).thenReturn(body);
            VerifyDataRequestDto request = new VerifyDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", "a"), signatureItem("Ag==", "b")));
            request.setSignatures(List.of(signatureItem("Aw==", null), signatureItem("BA==", null)));

            // when
            VerifyDataResponseDto response = adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            ArgumentCaptor<VerifyDataRequestV2Dto> sent = ArgumentCaptor.forClass(VerifyDataRequestV2Dto.class);
            verify(operationsClient).verifyData(any(), sent.capture());
            assertThat(sentIdentifiers(sent.getValue().getData())).isEqualTo(List.of("0", "1"));
            assertThat(sentIdentifiers(sent.getValue().getSignatures())).isEqualTo(List.of("0", "1"));
            assertThat(response.getVerifications().get(0).getIdentifier()).isEqualTo("a");
            assertThat(response.getVerifications().get(1).getIdentifier()).isEqualTo("b");
        }

        @Test
        void rejectsCallerIdentifiersThatDoNotLineUp_beforeCallingConnector() {
            // given
            VerifyDataRequestDto request = new VerifyDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", "a"), signatureItem("Ag==", "b")));
            request.setSignatures(List.of(signatureItem("Aw==", "b"), signatureItem("BA==", "a")));

            // when
            ThrowingCallable verify = () -> adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(verify).isInstanceOf(ValidationException.class);
            verifyNoInteractions(operationsClient);
        }

        @Test
        void rejectsResultEchoingAnExpandedSecret() throws Exception {
            // given
            String expandedSecret = "resolved-provider-password";
            stubExpandedSecret(Resource.TOKEN, expandedSecret);
            when(operationsClient.listVerifyAttributes(any(), any())).thenReturn(List.of());
            VerifyDataResponseV2Dto response = new VerifyDataResponseV2Dto();
            response.setVerifications(List.of(new VerificationResponseItemV2Dto(false, "0", expandedSecret)));
            when(operationsClient.verifyData(any(), any())).thenReturn(response);
            VerifyDataRequestDto request = new VerifyDataRequestDto();
            request.setSignatureAttributes(List.of());
            request.setData(List.of(signatureItem("AQ==", null)));
            request.setSignatures(List.of(signatureItem("Ag==", null)));

            // when
            ThrowingCallable verify = () -> adapter.verifyData(v2KeyItem(metadata("handle")), request);

            // then
            assertThatThrownBy(verify).isInstanceOf(OutboundSecretLeakException.class);
        }
    }

    // ── Encryption ────────────────────────────────────────────────────────────

    @Nested
    class Encryption {

        @ParameterizedTest
        @EnumSource(EncryptionAlgorithm.class)
        void constructsTheStandardSelection_withoutLoadingKeyScope(EncryptionAlgorithm algorithm) {
            // given
            String cipherAlgorithm = algorithm.getCode();

            // when
            List<RequestAttribute> selected = adapter.cipherAttributesFor(cipherAlgorithm);

            // then
            assertThat(EncryptionAlgorithmMapping.toAlgorithm(selected)).isEqualTo(algorithm);
            verifyNoInteractions(scopeSource, operationsClient, attributes, resolver);
        }

        @Test
        void rejectsAnAlgorithmOutsideTheContract() {
            // given
            String unsupportedAlgorithm = "AES/GCM/NoPadding";

            // when
            ThrowingCallable select = () -> adapter.cipherAttributesFor(unsupportedAlgorithm);

            // then
            assertThatThrownBy(select).isInstanceOf(NotSupportedException.class);
            verifyNoInteractions(scopeSource, operationsClient);
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void expandsAdvertisedAlgorithm_forEncryptAndDecrypt(boolean encrypt) throws Exception {
            // given
            CryptographicKeyItemOperationModel item = v2KeyItem(metadata("handle"));
            List<BaseAttribute> schema = List
                    .of(EncryptionAlgorithmAttribute.definition(List.of(EncryptionAlgorithm.RSA_OAEP_SHA256)));
            if (encrypt) {
                when(operationsClient.listEncryptAttributes(any(), any())).thenReturn(schema);
            } else {
                when(operationsClient.listDecryptAttributes(any(), any())).thenReturn(schema);
            }

            // when
            List<BaseAttribute> presented = encrypt
                    ? adapter.listEncryptAttributes(item)
                    : adapter.listDecryptAttributes(item);

            // then
            assertThat(presented.stream().map(BaseAttribute::getName).toList())
                    .isEqualTo(List
                            .of(RsaEncryptionAttributes.ATTRIBUTE_DATA_RSA_ENC_SCHEME_NAME,
                                    RsaEncryptionAttributes.ATTRIBUTE_DATA_RSA_OAEP_HASH_NAME,
                                    RsaEncryptionAttributes.ATTRIBUTE_DATA_RSA_OAEP_USE_MGF_NAME));
            assertThat(((DataAttributeV3) presented.getLast()).getContentType())
                    .isEqualTo(AttributeContentType.BOOLEAN);
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void acceptsTheAdvertisedStandardSelection_withoutAnotherSchemaLookup(boolean encrypt) throws Exception {
            // given
            CryptographicKeyItemOperationModel item = v2KeyItem(metadata("handle"));
            List<BaseAttribute> schema = List
                    .of(EncryptionAlgorithmAttribute.definition(List.of(EncryptionAlgorithm.RSA_OAEP_SHA256)));
            List<CipherDataV2Dto> result = List.of(new CipherDataV2Dto(new byte[]{5}, "0"));
            if (encrypt) {
                when(operationsClient.listEncryptAttributes(any(), any())).thenReturn(schema);
                EncryptDataResponseV2Dto body = new EncryptDataResponseV2Dto();
                body.setEncryptedData(result);
                when(operationsClient.encryptData(any(), any())).thenReturn(body);
            } else {
                when(operationsClient.listDecryptAttributes(any(), any())).thenReturn(schema);
                DecryptDataResponseV2Dto body = new DecryptDataResponseV2Dto();
                body.setDecryptedData(result);
                when(operationsClient.decryptData(any(), any())).thenReturn(body);
            }

            // when
            if (encrypt) {
                adapter.encryptData(item, standardCipherRequest());
            } else {
                adapter.decryptData(item, standardCipherRequest());
            }

            // then
            if (encrypt) {
                verify(operationsClient).listEncryptAttributes(any(), any());
                verify(operationsClient).encryptData(any(), any());
            } else {
                verify(operationsClient).listDecryptAttributes(any(), any());
                verify(operationsClient).decryptData(any(), any());
            }
            verify(scopeSource).scopeOf(item);
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void convertsSplitSelection_beforeSchemaValidationAndConnectorCall(boolean encrypt) throws Exception {
            // given
            CryptographicKeyItemOperationModel item = v2KeyItem(metadata("handle"));
            EncryptionAlgorithm algorithm = EncryptionAlgorithm.RSA_OAEP_SHA256;
            CipherDataRequestDto request = standardCipherRequest();
            List<RequestAttribute> splitSelection = EncryptionAlgorithmMapping.toAttributes(algorithm);
            request.setCipherAttributes(splitSelection);
            List<BaseAttribute> schema = List.of(EncryptionAlgorithmAttribute.definition(List.of(algorithm)));
            List<CipherDataV2Dto> result = List.of(new CipherDataV2Dto(new byte[]{5}, "0"));
            if (encrypt) {
                when(operationsClient.listEncryptAttributes(any(), any())).thenReturn(schema);
                EncryptDataResponseV2Dto response = new EncryptDataResponseV2Dto();
                response.setEncryptedData(result);
                when(operationsClient.encryptData(any(), any())).thenReturn(response);
            } else {
                when(operationsClient.listDecryptAttributes(any(), any())).thenReturn(schema);
                DecryptDataResponseV2Dto response = new DecryptDataResponseV2Dto();
                response.setDecryptedData(result);
                when(operationsClient.decryptData(any(), any())).thenReturn(response);
            }

            // when
            if (encrypt) {
                adapter.encryptData(item, request);
            } else {
                adapter.decryptData(item, request);
            }

            // then
            ArgumentCaptor<CipherDataRequestV2Dto> sent = ArgumentCaptor.forClass(CipherDataRequestV2Dto.class);
            if (encrypt) {
                verify(operationsClient).encryptData(any(), sent.capture());
            } else {
                verify(operationsClient).decryptData(any(), sent.capture());
            }
            assertThat(EncryptionAlgorithmAttribute.selectedAlgorithm(sent.getValue().getCipherAttributes()))
                    .isEqualTo(algorithm);
            assertThat(request.getCipherAttributes()).isSameAs(splitSelection);
        }

        @Test
        void mapsAnEncryptionBatch_andKeepsCallerIdentifiers() throws Exception {
            // given
            when(operationsClient.listEncryptAttributes(any(), any())).thenReturn(List.of());
            EncryptDataResponseV2Dto body = new EncryptDataResponseV2Dto();
            body.setEncryptedData(List.of(new CipherDataV2Dto(new byte[]{5}, "0")));
            when(operationsClient.encryptData(any(), any())).thenReturn(body);
            CipherDataRequestDto request = new CipherDataRequestDto();
            request.setCipherAttributes(List.of());
            CipherRequestData item = new CipherRequestData();
            item.setData("AQ==");
            item.setIdentifier("custom");
            request.setCipherData(List.of(item));

            // when
            EncryptDataResponseDto response = adapter.encryptData(v2KeyItem(metadata("handle")), request);

            // then
            assertThat(response.getEncryptedData().get(0).getIdentifier()).isEqualTo("custom");
            assertThat(response.getEncryptedData().get(0).getData())
                    .isEqualTo(Base64.getEncoder().encodeToString(new byte[]{5}));
        }

        @Test
        void mapsADecryptionBatch_andKeepsCallerIdentifiers() throws Exception {
            // given
            when(operationsClient.listDecryptAttributes(any(), any())).thenReturn(List.of());
            DecryptDataResponseV2Dto body = new DecryptDataResponseV2Dto();
            body.setDecryptedData(List.of(new CipherDataV2Dto(new byte[]{9}, "0")));
            when(operationsClient.decryptData(any(), any())).thenReturn(body);
            CipherDataRequestDto request = new CipherDataRequestDto();
            request.setCipherAttributes(List.of());
            CipherRequestData item = new CipherRequestData();
            item.setData("AQ==");
            item.setIdentifier("custom");
            request.setCipherData(List.of(item));

            // when
            DecryptDataResponseDto response = adapter.decryptData(v2KeyItem(metadata("handle")), request);

            // then
            assertThat(response.getDecryptedData().get(0).getIdentifier()).isEqualTo("custom");
            assertThat(response.getDecryptedData().get(0).getData())
                    .isEqualTo(Base64.getEncoder().encodeToString(new byte[]{9}));
        }
    }
}
