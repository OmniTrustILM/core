package com.otilm.core.integration.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.connector.ConnectRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.cryptography.key.KeyRequestType;
import com.otilm.api.model.client.signing.profile.SigningProfileDto;
import com.otilm.api.model.client.signing.profile.SigningProfileListDto;
import com.otilm.api.model.client.signing.profile.SigningProfileRequestDto;
import com.otilm.api.model.client.signing.profile.SimplifiedSigningProfileDto;
import com.otilm.api.model.client.signing.profile.scheme.DelegatedSigningDto;
import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningType;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.scheme.StaticKeyManagedSigningDto;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.RawSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.signing.profile.workflow.TimestampingWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.TimestampingWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.timestamp.InternalTimestampSourceDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspActivationDetailDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspProfileDto;
import com.otilm.api.model.client.signing.timequality.TimeQualityConfigurationDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.constraint.RegexpAttributeConstraint;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.RsaSignatureScheme;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.signature.DocumentTransferMode;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.v2.operations.SignatureAlgorithmAttribute;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingAttributesDto;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingOperation;
import com.otilm.api.model.connector.signatures.formatting.v2.SigningProfileAttributeErrorDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.connector.AuthType;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.v2.ConnectInfo;
import com.otilm.api.model.core.connector.v2.ConnectInfoV2;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.cryptography.key.KeyDetailDto;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.cryptography.token.TokenInstanceDetailDto;
import com.otilm.api.model.core.cryptography.tokenprofile.TokenProfileDetailDto;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.attribute.RsaSignatureAttributes;
import com.otilm.core.attribute.SignatureAlgorithmMapping;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.AttributeRelation;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorContentSigningDeclaration;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.AttributeRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorContentSigningDeclarationRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.TestCertificateAuthority;
import com.otilm.core.integration.service.V2TokenFixture.V2Token;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.model.signing.workflow.ManagedContentSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedRawSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedTimestampingWorkflow;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CryptographicKeyExternalService;
import com.otilm.core.service.SigningProfileExternalService;
import com.otilm.core.service.SigningProfileInternalService;
import com.otilm.core.service.TimeQualityConfigurationExternalService;
import com.otilm.core.service.TokenInstanceExternalService;
import com.otilm.core.service.TokenProfileExternalService;
import com.otilm.core.service.TspProfileExternalService;
import com.otilm.core.service.v2.ConnectorExternalService;
import com.otilm.core.service.writer.signingrecord.SigningRecordWriter;
import com.otilm.core.signing.nativesigning.IlmNativeProfileResolver;
import com.otilm.core.signing.nativesigning.NativeOperation;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.PqcKeyFixtures;
import com.otilm.core.util.SignatureFamilyFixtures;
import com.otilm.core.util.builders.ContentSigningWorkflowRequestDtoBuilder;
import com.otilm.core.util.builders.DataAttributeV3Builder;
import com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder;
import com.otilm.core.util.builders.SigningProfileRequestDtoBuilder;
import com.otilm.core.util.mocks.ConnectorMockFactory;
import com.otilm.core.util.mocks.ContentSigningFormattingMock;
import com.otilm.core.util.mocks.CryptographyProviderConnectorMock;
import com.otilm.core.util.mocks.CryptographyProviderV2ConnectorMock;
import com.otilm.core.util.mocks.SignerConnectorMock;
import com.otilm.core.util.mocks.TimestampingFormattingConnectorMock;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.CertificateTestData.DOCUMENT_SIGNING_OID;
import static com.otilm.core.util.builders.ConnectorRequestDtoBuilder.aV1ConnectorRequest;
import static com.otilm.core.util.builders.ConnectorRequestDtoBuilder.aV2ConnectorRequest;
import static com.otilm.core.util.builders.ContentSigningWorkflowRequestDtoBuilder.aContentSigningWorkflow;
import static com.otilm.core.util.builders.KeyPairRequestDtoBuilder.aKeyPairRequest;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static com.otilm.core.util.builders.RsaSignatureAttributesBuilder.rsaSignatureAttributes;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEqualsFilter;
import static com.otilm.core.util.builders.SearchRequestDtoBuilder.aSearchRequest;
import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static com.otilm.core.util.builders.SigningProfileRequestDtoBuilder.aSigningProfileRequest;
import static com.otilm.core.util.builders.SigningProfileRequestDtoBuilder.aSigningProfileRequestFromExistingProfile;
import static com.otilm.core.util.builders.SigningRecordEntityBuilder.aSigningRecord;
import static com.otilm.core.util.builders.SigningRecordPolicyRequestDtoBuilder.aSigningRecordPolicyRequest;
import static com.otilm.core.util.builders.TimeQualityConfigurationRequestDtoBuilder.aTimeQualityConfigurationRequest;
import static com.otilm.core.util.builders.TimestampingWorkflowRequestDtoBuilder.aTimestampingWorkflow;
import static com.otilm.core.util.builders.TokenInstanceRequestDtoBuilder.aTokenInstanceRequest;
import static com.otilm.core.util.builders.TokenProfileRequestDtoBuilder.aTokenProfileRequest;
import static com.otilm.core.util.builders.TspProfileRequestDtoBuilder.aTspProfileRequest;
import static com.otilm.core.util.mocks.ContentSigningFormattingMock.signingRequestAttributeDefinition;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SigningProfileServiceImplITest extends BaseSpringBootTest {

    private static final String CUSTOM_ATTR_UUID = "c1d2e3f4-0001-0002-0003-000000000004";
    private static final String CUSTOM_ATTR_NAME = "signingProfileTestAttribute";
    private static final String BASE_URL = "http://localhost";

    @Autowired
    private SigningProfileExternalService signingProfileService;

    @Autowired
    private SigningProfileInternalService signingProfileInternalService;

    @Autowired
    private CertificateInternalService certificateInternalService;

    @Autowired
    private TspProfileExternalService tspProfileService;

    @Autowired
    private ConnectorExternalService connectorService;

    @Autowired
    private TokenInstanceExternalService tokenInstanceService;

    @Autowired
    private TokenProfileExternalService tokenProfileService;

    @Autowired
    private CryptographicKeyExternalService cryptographicKeyService;

    @Autowired
    private TimeQualityConfigurationExternalService timeQualityConfigurationService;

    @Autowired
    private ConnectorMockFactory connectorMockFactory;

    @Autowired
    private TestCertificateAuthority testCertificateAuthority;

    @Autowired
    private V2TokenFixture v2TokenFixture;

    private ContentSigningFormattingMock contentSigningFormattingMock;
    private TimestampingFormattingConnectorMock timestampingFormattingMock;
    private CryptographyProviderConnectorMock cryptographyProviderServerMock;
    private SignerConnectorMock signerConnectorServerMock;
    private V2Token dataDigestSigningProvider;
    private ConnectorDetailDto contentSigningFormattingConnector;
    private ConnectorDetailDto timestampingFormattingConnector;
    private ConnectorDetailDto cryptographyProviderConnector;
    private ConnectorDetailDto signerConnector;
    private TokenInstanceDetailDto tokenInstance;
    private TokenProfileDetailDto defaultTokenProfile;
    private KeyPair keyPair;
    private KeyPair rawSigningKeyPair;
    private KeyPair timestampingKeyPair;
    private KeyDetailDto key;
    private Certificate defaultSigningCertificate;
    private Certificate defaultRawSigningCertificate;
    private Certificate defaultTimestampingCertificate;
    private SigningProfileDto defaultDelegatedSigningProfile;
    private SigningProfileDto defaultManagedStaticKeySigningProfile;
    private SigningProfileDto defaultContentSigningProfile;
    private SigningProfileDto defaultTimestampingProfile;
    private SigningProfileDto defaultRawSigningProfile;

    private TspProfileDto defaultTspProtocol;
    @Autowired
    private SigningRecordWriter signingRecordWriter;

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;

    @Autowired
    private AttributeRelationRepository attributeRelationRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;

    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;

    @Autowired
    private TokenProfileRepository tokenProfileRepository;

    @Autowired
    private CryptographicKeyRepository cryptographicKeyRepository;

    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;

    @Autowired
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;

    @Autowired
    private SigningProfileRepository signingProfileRepository;

    @Autowired
    private SigningProfileVersionRepository signingProfileVersionRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    @Autowired
    private ConnectorContentSigningDeclarationRepository declarationRepository;

    @Autowired
    private Validator beanValidator;

    private ConnectorDetailDto registerTimestampedRungConnector(ContentSigningFormattingMock mock, String name)
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        mock.stubAdesFamiliesUpTo(SignatureLevel.TIMESTAMPED).stubPerOperationFormattingAttributes();
        return connectorService.createConnector(aV2ConnectorRequest().withName(name).withUrl(mock.getUrl()).build());
    }

    private SigningProfileDto createProfileNamingTimestampSource(String name, ConnectorDetailDto connector,
            UUID timestampSourceProfileUuid)
            throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
        return signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName(name)
                        .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                        .withContentSigning(aContentSigningWorkflow()
                                .withSignatureFormattingConnector(UUID.fromString(connector.getUuid()))
                                .withFamily(SignatureFamilyFixtures.PADES)
                                .withLevel(SignatureLevel.TIMESTAMPED)
                                .withInternalTimestampSource(timestampSourceProfileUuid)
                                .build())
                        .build());
    }

    private static String firstErrorMessage(ValidationException ex) {
        return ex.getErrors().stream().map(ValidationError::getErrorDescription).findFirst().orElse("");
    }

    private static String extractStringAttrValue(List<ResponseAttribute> attrs, String name) {
        ResponseAttribute attr = attrs
                .stream()
                .filter(a -> name.equals(a.getName()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Attribute '" + name + "' not found in: " + attrs));
        List<? extends AttributeContent> content = attr.getContent();
        return content.getFirst().getData().toString();
    }

    private static RequestAttribute aStringAttribute(UUID uuid, String name, String value) {
        return aCustomAttribute().withUuid(uuid).withName(name).withStringContent(value).build();
    }

    private Connector persistV2Connector(String url) {
        Connector value = new Connector();
        value.setName("pkcs11-like-provider-v2");
        value.setUrl(url);
        value.setVersion(ConnectorVersion.V2);
        value.setStatus(ConnectorStatus.CONNECTED);
        return connectorRepository.save(value);
    }

    private ConnectorInterfaceEntity persistCryptographyInterface(Connector owner) {
        ConnectorInterfaceEntity value = new ConnectorInterfaceEntity();
        value.setConnector(owner);
        value.setConnectorUuid(owner.getUuid());
        value.setInterfaceCode(ConnectorInterface.CRYPTOGRAPHY);
        value.setVersion("v2");
        value.setFeatures(List.of(FeatureFlag.STATELESS, FeatureFlag.DATA_DIGEST_SIGNING));
        value = connectorInterfaceRepository.save(value);
        owner.getInterfaces().add(value);
        return value;
    }

    private TokenInstanceReference persistV2Token(ConnectorInterfaceEntity iface) {
        TokenInstanceReference value = new TokenInstanceReference();
        value.setName("v2-token");
        value.setConnector(iface.getConnector());
        value.setConnectorUuid(iface.getConnectorUuid());
        value.setConnectorInterface(iface);
        value.setKind("HSM");
        value.setStatus(TokenInstanceStatus.ACTIVATED);
        return tokenInstanceReferenceRepository.save(value);
    }

    private TokenProfile persistV2Profile(TokenInstanceReference token) {
        TokenProfile value = new TokenProfile();
        value.setName("v2-token-profile");
        value.setTokenInstanceReference(token);
        value.setTokenInstanceName(token.getName());
        value.setEnabled(true);
        value.setUsage(List.of(KeyUsage.SIGN, KeyUsage.VERIFY));
        return tokenProfileRepository.save(value);
    }

    private CryptographicKey persistV2KeyPair(TokenInstanceReference token, TokenProfile profile, KeyPair keyPair)
            throws NoSuchAlgorithmException {
        return persistV2KeyPair(token, profile, keyPair, KeyAlgorithm.RSA);
    }

    private CryptographicKey persistV2KeyPair(TokenInstanceReference token, TokenProfile profile, KeyPair keyPair,
            KeyAlgorithm algorithm) throws NoSuchAlgorithmException {
        CryptographicKey v2Key = new CryptographicKey();
        v2Key.setName("v2-key");
        v2Key.setTokenProfile(profile);
        v2Key.setTokenInstanceReference(token);
        v2Key = cryptographicKeyRepository.save(v2Key);
        String publicKeyData = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
        persistV2KeyItem(v2Key, algorithm, KeyType.PRIVATE_KEY, null, null, null);
        persistV2KeyItem(v2Key, algorithm, KeyType.PUBLIC_KEY, publicKeyData,
                CertificateUtil.getThumbprint(publicKeyData.getBytes(StandardCharsets.UTF_8)), null);
        return v2Key;
    }

    private void persistV2KeyItem(CryptographicKey key, KeyType type, String keyData, String fingerprint) {
        persistV2KeyItem(key, type, keyData, fingerprint, null);
    }

    private void persistV2KeyItem(CryptographicKey key, KeyType type, String keyData, String fingerprint, UUID uuid) {
        persistV2KeyItem(key, KeyAlgorithm.RSA, type, keyData, fingerprint, uuid);
    }

    private void persistV2KeyItem(CryptographicKey key, KeyAlgorithm algorithm, KeyType type, String keyData,
            String fingerprint, UUID uuid) {
        MetadataAttributeV3 handle = new MetadataAttributeV3();
        handle.setUuid(UUID.randomUUID().toString());
        handle.setName("provider-handle");
        handle.setType(AttributeType.META);
        handle.setContentType(AttributeContentType.STRING);
        handle.setProperties(new MetadataAttributeProperties());
        handle.setContent(List.of(new StringAttributeContentV3("hsm-" + type)));
        CryptographicKeyItem value = new CryptographicKeyItem();
        value.setUuid(uuid);
        value.setKey(key);
        value.setKeyUuid(key.getUuid());
        value.setType(type);
        value.setKeyAlgorithm(algorithm);
        value.setFormat(type == KeyType.PUBLIC_KEY ? KeyFormat.SPKI : KeyFormat.PRKI);
        value.setLength(2048);
        value.setState(KeyState.ACTIVE);
        value.setEnabled(true);
        value.setUsage(List.of(type == KeyType.PUBLIC_KEY ? KeyUsage.VERIFY : KeyUsage.SIGN));
        value.setKeyMeta(List.of(handle));
        value.setKeyData(keyData);
        value.setFingerprint(fingerprint);
        cryptographicKeyItemRepository.save(value);
    }

    @BeforeEach
    void seedSigningInfrastructureAndDefaultProfiles() throws Exception {

        // Set up mocks of connectors (the servers to call); the cryptography-provider mock also seeds
        // the function-group reference data normally provided by Flyway (wiped by per-test truncation)
        cryptographyProviderServerMock = connectorMockFactory.startCryptographyProvider();
        contentSigningFormattingMock = connectorMockFactory.startContentSigningFormatting();
        timestampingFormattingMock = connectorMockFactory.startTimestampingFormatting();
        signerConnectorServerMock = connectorMockFactory.startSigner();

        // Register the connectors to ILM
        cryptographyProviderConnector = connectorService
                .createConnector(aV1ConnectorRequest()
                        .withName("soft-cryptography-provider")
                        .withUrl(this.cryptographyProviderServerMock.getUrl())
                        .build());
        contentSigningFormattingConnector = connectorService
                .createConnector(aV2ConnectorRequest()
                        .withName("content-signing-formatting")
                        .withUrl(this.contentSigningFormattingMock.getUrl())
                        .build());
        timestampingFormattingConnector = connectorService
                .createConnector(aV2ConnectorRequest()
                        .withName("timestamping-formatting")
                        .withUrl(this.timestampingFormattingMock.getUrl())
                        .build());
        signerConnector = connectorService
                .createConnector(aV2ConnectorRequest()
                        .withName("delegated-signer")
                        .withUrl(this.signerConnectorServerMock.getUrl())
                        .build());

        // Create a token instance backed by the cryptography provider
        cryptographyProviderServerMock.stubTokenInstanceCreation(UUID.randomUUID());
        tokenInstance = tokenInstanceService
                .createTokenInstance(aTokenInstanceRequest()
                        .withName("soft-token")
                        .withConnector(cryptographyProviderConnector.getUuid())
                        .build());

        // Create a token profile on the token instance
        cryptographyProviderServerMock.stubTokenProfileCreation();
        defaultTokenProfile = tokenProfileService
                .createTokenProfile(SecuredParentUUID.fromString(tokenInstance.getUuid()),
                        aTokenProfileRequest().withName("soft-token-profile").build());

        // Create a key pair on the token profile, reporting a real public key the certificate will reuse
        keyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        String base64Spki = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());

        cryptographyProviderServerMock.stubKeyPairCreation(base64Spki);
        key = cryptographicKeyService
                .createKey(UUID.fromString(tokenInstance.getUuid()),
                        SecuredParentUUID.fromString(defaultTokenProfile.getUuid()), KeyRequestType.KEY_PAIR,
                        aKeyPairRequest().withName("soft-key-pair").build());
        // Raw signing shares its key with no other workflow, so the raw and timestamping defaults each sign with one
        // of their own. A raw key needs a provider that signs data digests, which a version 1 provider cannot.
        rawSigningKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        dataDigestSigningProvider = v2TokenFixture.start();
        offerDataDigestSigning(dataDigestSigningProvider);
        persistV2KeyPair(dataDigestSigningProvider.token(), dataDigestSigningProvider.profile(), rawSigningKeyPair);
        timestampingKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        createTokenKey(timestampingKeyPair, KeyAlgorithm.RSA, "soft-timestamping-key-pair");

        // Establish a trusted root CA, then leaves signed by it and built from the token key pair.
        // Uploading a leaf associates it (by public-key fingerprint) with the token-backed key.
        TestCertificateAuthority.TrustedCa trustedCa = testCertificateAuthority.createTrustedCa("CN=Test Root CA");
        defaultSigningCertificate = trustedCa.issueSigningCertificate(keyPair, "CN=Test Signing");
        defaultRawSigningCertificate = trustedCa.issueSigningCertificate(rawSigningKeyPair, "CN=Test Raw Signing");
        defaultTimestampingCertificate = trustedCa.issueTimestampingCertificate(timestampingKeyPair, "CN=Test TSA");

        // Create signing profiles
        defaultDelegatedSigningProfile = signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName("default-delegated-signing-profile")
                        .withDelegatedSigning(signerConnector.getUuid())
                        .withRawSigning()
                        .build());

        defaultManagedStaticKeySigningProfile = signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName("default-managed-static-key-signing-profile")
                        .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                buildRawKeySigningAttributes())
                        .withRawSigning()
                        .build());

        contentSigningFormattingMock.stubPerOperationFormattingAttributes();
        defaultContentSigningProfile = signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName("default-content-signing-profile")
                        .withDelegatedSigning(signerConnector.getUuid())
                        .withDelegatedContentSigning()
                        .build());

        timestampingFormattingMock.stubFormattingAttributes();
        defaultTimestampingProfile = signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName("default-timestamping-profile")
                        .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                        .withTimestamping(aTimestampingWorkflow()
                                .withSignatureFormattingConnector(
                                        UUID.fromString(timestampingFormattingConnector.getUuid()))
                                .withDefaultPolicyId("1.2.3.4.5")
                                .build())
                        .build());
        signingProfileService.enableSigningProfile(SecuredUUID.fromString(defaultTimestampingProfile.getUuid()));

        defaultRawSigningProfile = signingProfileService
                .createSigningProfile(aSigningProfileRequest()
                        .withName("default-raw-signing-profile")
                        .withDelegatedSigning(signerConnector.getUuid())
                        .withRawSigning()
                        .build());

        // Create default TSP protocol
        defaultTspProtocol = tspProfileService
                .createTspProfile(aTspProfileRequest().withName("default-tsp-protocol").build(), BASE_URL);
    }

    @AfterEach
    void tearDown() {
        if (contentSigningFormattingMock != null) {
            contentSigningFormattingMock.stop();
        }
        if (timestampingFormattingMock != null) {
            timestampingFormattingMock.stop();
        }
        if (cryptographyProviderServerMock != null) {
            cryptographyProviderServerMock.stop();
        }
        if (signerConnectorServerMock != null) {
            signerConnectorServerMock.stop();
        }
        if (dataDigestSigningProvider != null) {
            dataDigestSigningProvider.connectorMock().stop();
        }
    }

    @Test
    void deniedCert_throwsAccessDeniedException() {
        // given: OPA mock configured to deny certificate DETAIL access
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL);

        UUID rsaCertificateUuid = defaultSigningCertificate.getUuid();

        // when
        Executable listAttributes = () -> signingProfileService
                .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(rsaCertificateUuid));

        // then
        assertThrows(AccessDeniedException.class, listAttributes);
    }

    @Test
    void persistsEmptySigningAttributes_whenIntrinsicAlgorithmProfileIsCreated() throws Exception {
        // given
        SigningProfileRequestDto request = buildIntrinsicAlgorithmRequestWithOmittedAttributes();

        // when
        SigningProfileDto created = signingProfileService.createSigningProfile(request);

        // then
        assertThat(created.getSigningScheme())
                .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class,
                        scheme -> assertThat(scheme.getSigningOperationAttributes()).isEmpty());
        assertThat(signingProfileService.getSigningProfile(SecuredUUID.fromString(created.getUuid()), null))
                .isEqualTo(created);
    }

    @Test
    void persistsEmptySigningAttributes_whenIntrinsicAlgorithmProfileIsUpdated() throws Exception {
        // given
        SigningProfileRequestDto request = buildIntrinsicAlgorithmRequestWithOmittedAttributes();
        SecuredUUID profileUuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());
        createSigningRecordFor(defaultManagedStaticKeySigningProfile);
        int expectedVersion = defaultManagedStaticKeySigningProfile.getVersion() + 1;

        // when
        SigningProfileDto updated = signingProfileService.updateSigningProfile(profileUuid, request);

        // then
        assertThat(updated.getSigningScheme())
                .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class,
                        scheme -> assertThat(scheme.getSigningOperationAttributes()).isEmpty());
        assertThat(updated.getVersion()).isEqualTo(expectedVersion);
        assertThat(signingProfileService.getSigningProfile(profileUuid, null)).isEqualTo(updated);
    }

    @Nested
    class ListTests {

        @Test
        void emptyWhenNoneExistAndNoFilteringApplied() {
            // given: no profiles (delete all from setUp)
            signingProfileService
                    .bulkDeleteSigningProfiles(SecuredUUID
                            .asList(defaultDelegatedSigningProfile.getUuid(),
                                    defaultManagedStaticKeySigningProfile.getUuid(),
                                    defaultContentSigningProfile.getUuid(), defaultTimestampingProfile.getUuid(),
                                    defaultRawSigningProfile.getUuid()));
            var searchRequest = aSearchRequest().build();
            SecurityFilter filter = new SecurityFilter();

            // when
            PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                    .listSigningProfiles(searchRequest, filter);

            // then
            assertNotNull(response);
            assertEquals(0, response.getTotalItems());
            assertTrue(response.getItems().isEmpty());
        }

        @Test
        void returnsAllExistingEntriesWhenNoFilteringApplied() {
            // given: five profiles created in setUp (raw ×3, content signing ×1, timestamping ×1), no filters
            var searchRequest = aSearchRequest().build();
            SecurityFilter filter = new SecurityFilter();

            // when
            PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                    .listSigningProfiles(searchRequest, filter);

            // then
            assertNotNull(response);
            assertEquals(5, response.getTotalItems());
        }

        @Test
        void filtersByName() {
            // given: filter matching only "default-delegated-signing-profile" by exact name
            var searchRequest = aSearchRequest()
                    .withFilters(aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_NAME,
                            "default-delegated-signing-profile"))
                    .build();
            SecurityFilter filter = new SecurityFilter();

            // when
            PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                    .listSigningProfiles(searchRequest, filter);

            // then
            assertEquals(1, response.getTotalItems());
            assertEquals("default-delegated-signing-profile", response.getItems().getFirst().getName());
        }

        @Test
        void filtersBySigningScheme() {
            // given: filter matching only a delegated signing scheme (default-delegated-signing-profile +
            // default-content-signing-profile + default-raw-signing-profile)
            var searchRequest = aSearchRequest()
                    .withFilters(aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_SIGNING_SCHEME,
                            SigningScheme.DELEGATED.getCode()))
                    .build();
            SecurityFilter filter = new SecurityFilter();

            // when
            PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                    .listSigningProfiles(searchRequest, filter);

            // then
            assertEquals(3, response.getTotalItems());
        }

        @Test
        void filtersByWorkflowType() {
            // given: filter matching only TIMESTAMPING workflow
            var searchRequest = aSearchRequest()
                    .withFilters(aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_WORKFLOW_TYPE,
                            SigningWorkflowType.TIMESTAMPING.getCode()))
                    .build();
            SecurityFilter filter = new SecurityFilter();

            // when
            PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                    .listSigningProfiles(searchRequest, filter);

            // then
            assertEquals(1, response.getTotalItems());
            assertEquals("default-timestamping-profile", response.getItems().getFirst().getName());
        }
    }

    // ── ListSigningCertificatesTests ──────────────────────────────────────────

    @Nested
    class ListSigningCertificatesTests {

        private V2Token providerWithoutDataDigestSigning;

        @AfterEach
        void stopProviderWithoutDataDigestSigning() {
            if (providerWithoutDataDigestSigning != null) {
                providerWithoutDataDigestSigning.connectorMock().stop();
            }
        }

        @Test
        void listsRawCertificate_whenKeysProviderSignsDataDigests() {
            // given — the key of defaultRawSigningCertificate sits on a v2 provider that signs data digests
            String certificateOnDataDigestSigningProvider = defaultRawSigningCertificate.getUuid().toString();

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.RAW_SIGNING);

            // then
            assertThat(listed).contains(certificateOnDataDigestSigningProvider);
        }

        @Test
        void leavesOutRawCertificate_whenKeysProviderIsVersion1() {
            // given — the key of defaultSigningCertificate sits on the version 1 provider
            String certificateOnVersion1Provider = defaultSigningCertificate.getUuid().toString();
            assertThat(listSigningCertificateUuids(SigningWorkflowType.DOCUMENT_SIGNING))
                    .contains(certificateOnVersion1Provider);

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.RAW_SIGNING);

            // then
            assertThat(listed).isNotEmpty().doesNotContain(certificateOnVersion1Provider);
        }

        @Test
        void listsRawCertificate_whenVersion1TokenHasOpaqueIdentifier() {
            // given — a version 1 connector names its tokens as it likes, and Core stores the name as given
            var opaqueTokenIdentifier = "slot-7";
            setVersion1TokenIdentifier(opaqueTokenIdentifier);
            String certificateOnDataDigestSigningProvider = defaultRawSigningCertificate.getUuid().toString();

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.RAW_SIGNING);

            // then
            assertThat(listed).contains(certificateOnDataDigestSigningProvider);
        }

        @Test
        void leavesOutRawCertificate_whenKeysProviderDoesNotAdvertiseDataDigestSigning() throws Exception {
            // given — the fixture's provider declares key import but not data digest signing
            providerWithoutDataDigestSigning = v2TokenFixture.start();
            KeyPair keyPairWithoutDataDigestSigning = CertificateGeneratorHelper
                    .generateKeyPair(KeyAlgorithm.RSA, null);
            persistV2KeyPair(providerWithoutDataDigestSigning.token(), providerWithoutDataDigestSigning.profile(),
                    keyPairWithoutDataDigestSigning);
            String certificateOnProviderWithoutDataDigestSigning = issueSigningCertificate(
                    keyPairWithoutDataDigestSigning, "Signing Without Data Digests").getUuid().toString();
            assertThat(listSigningCertificateUuids(SigningWorkflowType.DOCUMENT_SIGNING))
                    .contains(certificateOnProviderWithoutDataDigestSigning);

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.RAW_SIGNING);

            // then
            assertThat(listed).isNotEmpty().doesNotContain(certificateOnProviderWithoutDataDigestSigning);
        }

        @Test
        void leavesOutRawCertificate_whenKeyIsMlDsa() throws Exception {
            // given — the key's provider signs data digests, so only the ML-DSA algorithm disqualifies it
            KeyPair mlDsaKeyPair = PqcKeyFixtures.keyPair();
            persistV2KeyPair(dataDigestSigningProvider.token(), dataDigestSigningProvider.profile(), mlDsaKeyPair,
                    KeyAlgorithm.MLDSA);
            String mlDsaCertificate = issueSigningCertificate(mlDsaKeyPair, "ML-DSA Signing").getUuid().toString();
            assertThat(listSigningCertificateUuids(SigningWorkflowType.DOCUMENT_SIGNING)).contains(mlDsaCertificate);

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.RAW_SIGNING);

            // then
            assertThat(listed).isNotEmpty().doesNotContain(mlDsaCertificate);
        }

        @Test
        void listsCertificateOnVersion1Provider_whenWorkflowIsContentSigning() {
            // given — the key of defaultSigningCertificate sits on the version 1 provider
            String certificateOnVersion1Provider = defaultSigningCertificate.getUuid().toString();

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.DOCUMENT_SIGNING);

            // then
            assertThat(listed).contains(certificateOnVersion1Provider);
        }

        @Test
        void listsCertificateOnVersion1Provider_whenWorkflowIsTimestamping() {
            // given — the key of defaultTimestampingCertificate sits on the version 1 provider
            String certificateOnVersion1Provider = defaultTimestampingCertificate.getUuid().toString();

            // when
            List<String> listed = listSigningCertificateUuids(SigningWorkflowType.TIMESTAMPING);

            // then
            assertThat(listed).contains(certificateOnVersion1Provider);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private List<String> listSigningCertificateUuids(SigningWorkflowType workflowType) {
            return signingProfileService
                    .listSigningCertificates(workflowType, false, false, Set.of())
                    .stream()
                    .map(CertificateDto::getUuid)
                    .toList();
        }

        private void setVersion1TokenIdentifier(String remoteIdentifier) {
            TokenInstanceReference version1Token = tokenInstanceReferenceRepository
                    .findByUuid(UUID.fromString(tokenInstance.getUuid()))
                    .orElseThrow();
            version1Token.setTokenInstanceUuid(remoteIdentifier);
            tokenInstanceReferenceRepository.save(version1Token);
        }
    }

    @Nested
    class ListSignatureAttributesTests {

        @Test
        void allowedCert_returnsAttributes() throws Exception {
            // given: signingCertificate from setUp (access allowed by default)

            // when
            List<BaseAttribute> attrs = signingProfileService
                    .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(defaultSigningCertificate.getUuid()));

            // then
            assertNotNull(attrs);
            assertFalse(attrs.isEmpty(), "RSA certificate should produce non-empty signature attributes");
        }

        @Test
        void certWithoutAPrivateKey_returnsNoAttributes() throws Exception {
            // given: an uploaded certificate, whose key holds only the public half
            Certificate publicOnly = testCertificateAuthority.issueUntrustedCertificate();

            // when
            List<BaseAttribute> attrs = signingProfileService
                    .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(publicOnly.getUuid()));

            // then
            assertTrue(attrs.isEmpty());
        }

        @Test
        void deniedCert_throwsAccessDeniedException() {
            // given: OPA mock configured to deny certificate DETAIL access
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL);
            UUID rsaCertificateUuid = defaultSigningCertificate.getUuid();

            // when
            Executable listAttributes = () -> signingProfileService
                    .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(rsaCertificateUuid));

            // then
            assertThrows(AccessDeniedException.class, listAttributes);
        }
    }

    @Nested
    class V2KeySigningAttributes {

        private static final UUID SCHEME_UUID = UUID.fromString("0b6f2a5e-2317-4c1e-9d11-000000000001");
        private static final UUID DIGEST_UUID = UUID.fromString("0b6f2a5e-2317-4c1e-9d11-000000000002");
        private static final UUID SALT_LENGTH_UUID = UUID.fromString("0b6f2a5e-2317-4c1e-9d11-000000000003");
        private static final Set<String> CONNECTORS_OWN = Set.of("signatureScheme", "digestAlgorithm");
        private static final List<String> SIGNING_FORM = List
                .of(RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME,
                        RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST, "signatureScheme", "digestAlgorithm");

        private CryptographyProviderV2ConnectorMock v2Mock;
        private Connector v2Connector;
        private CryptographicKey v2Key;
        private Certificate v2SigningCertificate;
        private Certificate v2TimestampingCertificate;

        @BeforeEach
        void setUpV2Key() throws Exception {
            v2Mock = connectorMockFactory.startCryptographyProviderV2();
            v2Mock.stubOperationAttributes("sign", pkcs11Schema());
            v2Connector = persistV2Connector(v2Mock.getUrl());
            TokenInstanceReference token = persistV2Token(persistCryptographyInterface(v2Connector));
            TokenProfile profile = persistV2Profile(token);
            KeyPair v2KeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
            v2Key = persistV2KeyPair(token, profile, v2KeyPair);
            TestCertificateAuthority.TrustedCa ca = testCertificateAuthority.createTrustedCa("CN=V2 Root CA");
            v2SigningCertificate = ca.issueSigningCertificate(v2KeyPair, "CN=V2 Signing");
            v2TimestampingCertificate = ca.issueTimestampingCertificate(v2KeyPair, "CN=V2 TSA");
        }

        @AfterEach
        void stopV2Mock() {
            v2Mock.stop();
        }

        @Test
        void create_connectorSchemaFailure_doesNotPersistProfileOrVersion() {
            // given
            String profileName = "v2-failed-create";
            SigningProfileRequestDto request = v2SigningRequest(profileName);
            long versionCount = signingProfileVersionRepository.count();
            v2Mock.stubOperationError("sign/attributes");

            // when
            Executable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThrows(ConnectorException.class, create);
            assertTrue(signingProfileRepository.findByName(profileName).isEmpty());
            assertEquals(versionCount, signingProfileVersionRepository.count());
        }

        @Test
        void update_connectorSchemaFailure_preservesProfileAndSigningAttributes() throws Exception {
            // given
            SigningProfileDto existing = signingProfileService
                    .createSigningProfile(v2SigningRequest("v2-failed-update"));
            SecuredUUID profileUuid = SecuredUUID.fromString(existing.getUuid());
            String changedName = "v2-failed-update-renamed";
            SigningProfileRequestDto request = aSigningProfileRequestFromExistingProfile(existing)
                    .withName(changedName)
                    .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                            signingAttributes(RsaSignatureScheme.PKCS1_v1_5, DigestAlgorithm.SHA_256))
                    .build();
            long versionCount = signingProfileVersionRepository.count();
            v2Mock.stubOperationError("sign/attributes");

            // when
            Executable update = () -> signingProfileService.updateSigningProfile(profileUuid, request);

            // then
            assertThrows(ConnectorException.class, update);
            assertEquals(existing, signingProfileService.getSigningProfile(profileUuid, null));
            assertTrue(signingProfileRepository.findByName(changedName).isEmpty());
            assertEquals(versionCount, signingProfileVersionRepository.count());
        }

        @Test
        void update_fetchesSchemaOnce_withoutHoldingProfileLock() throws Exception {
            // given
            SigningProfileDto existing = signingProfileService
                    .createSigningProfile(v2SigningRequest("v2-unlocked-update"));
            SecuredUUID profileUuid = SecuredUUID.fromString(existing.getUuid());
            SigningProfileRequestDto request = aSigningProfileRequestFromExistingProfile(existing).build();
            List<Boolean> lockAvailableDuringHttp = new CopyOnWriteArrayList<>();
            String lockKey = "signing-profile:" + existing.getUuid();
            v2Mock
                    .onOperationAttributesRequest("sign",
                            () -> lockAvailableDuringHttp
                                    .add(jdbcTemplate
                                            .queryForObject("SELECT pg_try_advisory_xact_lock(hashtext(?))",
                                                    Boolean.class, lockKey)));

            // when
            SigningProfileDto updated = signingProfileService.updateSigningProfile(profileUuid, request);

            // then
            assertEquals(existing, updated);
            assertEquals(List.of(true), lockAvailableDuringHttp);
            int schemaRequestsForCreateAndUpdate = 2;
            v2Mock.verifyOperationAttributesRequests("sign", schemaRequestsForCreateAndUpdate);
        }

        private SigningProfileRequestDto v2SigningRequest(String name) {
            return aSigningProfileRequest()
                    .withName(name)
                    .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                            signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_256))
                    .withRawSigning()
                    .build();
        }

        @Test
        void listSignatureAttributesForCertificate_asksCoresFields_besideTheConnectorsOwn() throws Exception {
            // when
            List<BaseAttribute> attributes = signingProfileService
                    .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(v2SigningCertificate.getUuid()));

            // then
            assertEquals(SIGNING_FORM, attributes.stream().map(BaseAttribute::getName).toList());
        }

        @Test
        void listSignatureAttributesForCertificate_keyWithTwoPrivateItems_asksCoresFields_besideTheConnectorsOwn()
                throws Exception {
            // given
            persistV2KeyItem(v2Key, KeyType.PRIVATE_KEY, null, null);

            // when
            List<BaseAttribute> attributes = signingProfileService
                    .listSignatureAttributesForCertificate(SecuredUUID.fromUUID(v2SigningCertificate.getUuid()));

            // then
            assertEquals(SIGNING_FORM, attributes.stream().map(BaseAttribute::getName).toList());
        }

        @Test
        void findPrivateOperationRowByKeyUuid_picksThePrivateItemTheSignerUses() throws Exception {
            // given: PostgreSQL orders 00000000-… first, while Java's signed UUID order puts 80000000-… first
            persistV2KeyItem(v2Key, KeyType.PRIVATE_KEY, null, null,
                    UUID.fromString("00000000-0000-4000-8000-000000000000"));
            persistV2KeyItem(v2Key, KeyType.PRIVATE_KEY, null, null,
                    UUID.fromString("80000000-0000-4000-8000-000000000000"));
            UUID signerItemUuid = certificateInternalService
                    .getSigningCertificate(v2SigningCertificate.getUuid())
                    .keyItemUuids()
                    .stream()
                    .filter(uuid -> cryptographicKeyItemRepository
                            .findByUuid(uuid)
                            .orElseThrow()
                            .getType() == KeyType.PRIVATE_KEY)
                    .findFirst()
                    .orElseThrow();

            // when
            UUID schemaItemUuid = cryptographicKeyItemRepository
                    .findPrivateOperationRowByKeyUuid(v2Key.getUuid())
                    .orElseThrow()
                    .keyItemUuid();

            // then
            assertEquals(signerItemUuid, schemaItemUuid);
        }

        @Test
        void storesTheSigningAttributesWithoutAnOwner_whenTheKeyIsOnAVersion1Provider() throws Exception {
            // given — content signing, since raw signing refuses a version 1 provider
            SigningProfileDto onTheVersion1Key = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v1-static-key")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());

            // when
            List<?> ownerless = attributeContent2ObjectRepository
                    .getObjectDataAttributesContentNoConnector(AttributeType.DATA, AttributeOperation.SIGN, null,
                            Resource.SIGNING_PROFILE, UUID.fromString(onTheVersion1Key.getUuid()),
                            onTheVersion1Key.getVersion());

            // then
            assertThat(ownerless).hasSize(2);
        }

        @Test
        void create_v2Key_persistsTheConnectorsAttributes_andReadsThemBack() throws Exception {
            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v2-static-key")
                            .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                                    signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_256))
                            .withRawSigning()
                            .build());

            // then
            List<ResponseAttribute> stored = assertInstanceOf(StaticKeyManagedSigningDto.class,
                    created.getSigningScheme()).getSigningOperationAttributes();
            assertEquals("PSS", extractStringAttrValue(stored, RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME));
            assertEquals("SHA-256", extractStringAttrValue(stored, RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST));
            assertEquals("PSS", extractStringAttrValue(stored, "signatureScheme"));
            assertEquals(created,
                    signingProfileService.getSigningProfile(SecuredUUID.fromString(created.getUuid()), null));
        }

        @Test
        void loadSigningProfileModel_v2Key_carriesTheConnectorsAttributes() throws Exception {
            // given
            timestampingFormattingMock.stubFormattingAttributes();
            signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v2-timestamping")
                            .withStaticKeyManagedSigning(v2TimestampingCertificate.getUuid(),
                                    signingAttributes(RsaSignatureScheme.PKCS1_v1_5, DigestAlgorithm.SHA_256))
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build())
                            .build());

            // when
            SigningProfileModel<?, ?> model = signingProfileInternalService.loadSigningProfileModel("v2-timestamping");

            // then: read back in the definition's schema version, which pkcs11 requires of its own
            StaticKeyManagedSigning scheme = assertInstanceOf(StaticKeyManagedSigning.class, model.signingScheme());
            assertEquals(Set.copyOf(SIGNING_FORM),
                    scheme
                            .signingOperationAttributes()
                            .stream()
                            .map(RequestAttribute::getName)
                            .collect(Collectors.toSet()));
            scheme
                    .signingOperationAttributes()
                    .stream()
                    .filter(attribute -> CONNECTORS_OWN.contains(attribute.getName()))
                    .forEach(attribute -> assertInstanceOf(RequestAttributeV3.class, attribute));
        }

        @Test
        void create_v2Key_persistsAnAttributeAGroupCallbackDelivered() throws Exception {
            // given: a group callback delivered this child, so Core stored its definition without an operation
            DataAttributeV3 saltLength = DataAttributeV3Builder
                    .aDataAttribute()
                    .withUuid(SALT_LENGTH_UUID)
                    .withName("pssSaltLength")
                    .build();
            attributeEngine.updateDataAttributeDefinitions(v2Connector.getUuid(), null, List.of(saltLength));
            List<RequestAttribute> attributes = new ArrayList<>(
                    signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_256));
            attributes.add(aStringAttribute(SALT_LENGTH_UUID, "pssSaltLength", "32"));

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v2-callback-child")
                            .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(), attributes)
                            .withRawSigning()
                            .build());

            // then
            assertThat(created.getSigningScheme())
                    .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class,
                            scheme -> assertThat(
                                    extractStringAttrValue(scheme.getSigningOperationAttributes(), "pssSaltLength"))
                                    .isEqualTo("32"));
        }

        @Test
        void create_v2Key_rejectsAnAttributeTheConnectorDoesNotOffer() {
            // given
            List<RequestAttribute> attributes = new ArrayList<>(
                    signingAttributes(RsaSignatureScheme.PKCS1_v1_5, DigestAlgorithm.SHA_256));
            attributes.add(aStringAttribute(UUID.randomUUID(), "unpublished", "value"));
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("v2-unpublished")
                    .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(), attributes)
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class,
                            failure -> assertThat(firstErrorMessage(failure)).contains("unpublished"));
        }

        @Test
        void create_v2Key_refusesASchemeAndDigestTheKeyDoesNotOfferTogether() {
            // given: the key offers PSS and SHA-384, each with another partner
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("v2-unoffered-pair")
                    .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                            signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_384))
                    .withRawSigning()
                    .build();

            // when
            Executable create = () -> signingProfileService.createSigningProfile(request);

            // then
            ValidationException failure = assertThrows(ValidationException.class, create);
            assertTrue(firstErrorMessage(failure).contains("not supported by the key"), firstErrorMessage(failure));
        }

        @Test
        void refusesASignatureAlgorithmStatedBesideTheFields_whenTimestampingProfileIsCreated() throws Exception {
            // given
            List<RequestAttribute> attributes = stateTheSignatureAlgorithmBesideTheFields();
            // Raw and content-signing saves resolve the algorithm before the attributes are validated, so this
            // profile timestamps.
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("v2-direct")
                    .withStaticKeyManagedSigning(v2TimestampingCertificate.getUuid(), attributes)
                    .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Signature attributes must contain one or two attributes.");
        }

        @Test
        void refusesTimestampingProfile_whenItsFormatterAdvertisesTimestampingOnlyOnV2() {
            // given — a row stored before registration checked the version
            var storedOnV2 = "v2";
            UUID formatterUuid = UUID.fromString(timestampingFormattingConnector.getUuid());
            connectorInterfaceRepository
                    .findByConnectorUuidAndInterfaceCode(formatterUuid, ConnectorInterface.SIGNATURE_FORMATTING)
                    .forEach(formatting -> {
                        formatting.setVersion(storedOnV2);
                        connectorInterfaceRepository.save(formatting);
                    });
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("timestamping-on-v2")
                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                    .withTimestamping(formatterUuid)
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("requires the 'timestamping' feature on signatureFormatting v1");
        }

        @Test
        void refusesRawProfile_whenItsAttributesResolveNoSignatureAlgorithm() throws Exception {
            // given
            List<RequestAttribute> attributes = stateTheSignatureAlgorithmBesideTheFields();
            UUID certificateUuid = v2SigningCertificate.getUuid();
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("v2-raw-direct")
                    .withStaticKeyManagedSigning(certificateUuid, attributes)
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then — a raw save resolves the algorithm as signing does, and these attributes resolve none
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Signature algorithm cannot be resolved for certificate " + certificateUuid)
                    .hasMessageContaining(": Signing configuration is not supported.");
        }

        @Test
        void replacesTheSigningAttributes_whenAnUpdateSwapsAVersion1KeyForAV2Key() throws Exception {
            // given — a v1-backed profile holding Core's RSA attributes; content signing, since raw signing refuses a
            // version 1 provider
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v1-then-v2")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());

            // when — moved onto the v2-backed certificate, which writes a new version because the key changes
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(created.getUuid()),
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                                            signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_256))
                                    .build());

            // then
            assertThat(updated.getSigningScheme())
                    .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class,
                            scheme -> assertThat(scheme.getSigningOperationAttributes())
                                    .extracting(ResponseAttribute::getName)
                                    .containsExactlyInAnyOrderElementsOf(SIGNING_FORM));
            assertThat(signingProfileService.getSigningProfile(SecuredUUID.fromString(created.getUuid()), null))
                    .isEqualTo(updated);
            assertThat(attributeContent2ObjectRepository
                    .getObjectDataAttributesContentNoConnector(AttributeType.DATA, AttributeOperation.SIGN, null,
                            Resource.SIGNING_PROFILE, UUID.fromString(created.getUuid()), updated.getVersion()))
                    .isEmpty();
        }

        @Test
        void update_v2KeyToNonStaticScheme_clearsTheConnectorOwnedAttributes() throws Exception {
            // given
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("v2-then-delegated")
                            .withStaticKeyManagedSigning(v2SigningCertificate.getUuid(),
                                    signingAttributes(RsaSignatureScheme.PSS, DigestAlgorithm.SHA_256))
                            .withRawSigning()
                            .build());

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(created.getUuid()),
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .build());

            // then
            assertTrue(attributeContent2ObjectRepository
                    .getObjectDataAttributesContent(AttributeType.DATA, v2Connector.getUuid(), AttributeOperation.SIGN,
                            null, Resource.SIGNING_PROFILE, UUID.fromString(created.getUuid()), updated.getVersion())
                    .isEmpty());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        /**
         * Stores a definition of the connector's signature algorithm attribute as it was before Core presented the
         * fields, and states that algorithm beside them.
         */
        private List<RequestAttribute> stateTheSignatureAlgorithmBesideTheFields() throws AttributeException {
            attributeEngine
                    .updateDataAttributeDefinitions(v2Connector.getUuid(), AttributeOperation.SIGN, List
                            .of(SignatureAlgorithmAttribute.definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA))));
            List<RequestAttribute> attributes = new ArrayList<>(
                    signingAttributes(RsaSignatureScheme.PKCS1_v1_5, DigestAlgorithm.SHA_256));
            attributes.add(SignatureAlgorithmAttribute.request(SignatureAlgorithm.SHA256_WITH_RSA));
            return attributes;
        }

        /** Core's fields choose the signature algorithm, and the connector's own attributes repeat the choice. */
        private static List<RequestAttribute> signingAttributes(RsaSignatureScheme scheme, DigestAlgorithm digest) {
            return List
                    .of(aStringAttribute(UUID.fromString(RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME_UUID),
                            RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME, scheme.getCode()),
                            aStringAttribute(UUID.fromString(RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST_UUID),
                                    RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST, digest.getCode()),
                            aStringAttribute(SCHEME_UUID, "signatureScheme", scheme.getCode()),
                            aStringAttribute(DIGEST_UUID, "digestAlgorithm", digest.getCode()));
        }

        /** A v2 provider publishes the reserved signature algorithm attribute beside its own. */
        private static String pkcs11Schema() throws JsonProcessingException {
            String signatureAlgorithm = ObjectMapperFactory
                    .wire()
                    .writeValueAsString(SignatureAlgorithmAttribute
                            .definition(List
                                    .of(SignatureAlgorithm.SHA256_WITH_RSA_PSS, SignatureAlgorithm.SHA256_WITH_RSA,
                                            SignatureAlgorithm.SHA384_WITH_RSA)));
            return "[" + signatureAlgorithm + "," + stringAttribute(SCHEME_UUID, "signatureScheme") + ","
                    + stringAttribute(DIGEST_UUID, "digestAlgorithm") + "]";
        }

        private static String stringAttribute(UUID uuid, String name) {
            return "{\"uuid\":\"" + uuid + "\",\"name\":\"" + name + "\",\"type\":\"data\",\"contentType\":\"string\","
                    + "\"version\":3,\"properties\":{\"label\":\"" + name + "\",\"visible\":true,\"required\":true,"
                    + "\"readOnly\":false,\"list\":false,\"multiSelect\":false}}";
        }
    }

    @Nested
    class GetTests {

        @Test
        void returnsLatestVersionByDefault()
                throws NotFoundException, ConnectorException, AlreadyExistException, AttributeException {
            // given: profile with multiple versions
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
            createSigningRecordFor(defaultDelegatedSigningProfile);
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withName("a-new-name")
                                    .build());

            // when
            SigningProfileDto dto = signingProfileService.getSigningProfile(profileUuid, null);

            // then
            assertNotNull(dto);
            assertEquals(defaultDelegatedSigningProfile.getUuid(), dto.getUuid());
            assertEquals("a-new-name", dto.getName());
            assertEquals(2, dto.getVersion());
        }

        @Test
        void returnsTheVersionAsItWas_whenAnEarlierVersionIsRequested() throws Exception {
            // given — a delegated profile with a record on version 1, moved to a static key in version 2
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
            createSigningRecordFor(defaultDelegatedSigningProfile);
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                            buildRawKeySigningAttributes())
                                    .build());

            // when
            SigningProfileDto versionOne = signingProfileService.getSigningProfile(profileUuid, 1);

            // then
            assertThat(versionOne).isNotNull();
            assertThat(versionOne.getUuid()).isEqualTo(defaultDelegatedSigningProfile.getUuid());
            assertThat(versionOne.getSigningScheme()).isInstanceOf(DelegatedSigningDto.class);
            assertThat(versionOne.getVersion()).isEqualTo(1);
        }

        @Test
        void nonExistentVersion_throwsNotFoundException() {
            // given: a profile with only version 1
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
            int nonExistentVersion = 99;

            // when
            Executable get = () -> signingProfileService.getSigningProfile(profileUuid, nonExistentVersion);

            // then: version 99 does not exist
            assertThrows(NotFoundException.class, get);
        }

        @Test
        void afterVersionBump_oldVersionPreservesOriginalWorkflowType()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: profile with signing record (without the record, a new version will not be created)
            SigningProfileDto existingProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("workflow-update")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(existingProfile.getUuid());
            createSigningRecordFor(existingProfile);

            // when: the profile is updated to use a different workflow type (timestamping)
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(existingProfile)
                                    .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build());

            // then: version 1 still has the original RAW workflow
            SigningProfileDto previousProfileVersion = signingProfileService.getSigningProfile(profileUuid, 1);
            assertInstanceOf(RawSigningWorkflowDto.class, previousProfileVersion.getWorkflow());

            // and: version 2 has the new TIMESTAMPING workflow
            SigningProfileDto updatedProfile = signingProfileService.getSigningProfile(profileUuid, 2);
            assertInstanceOf(TimestampingWorkflowDto.class, updatedProfile.getWorkflow());
        }

        @Test
        void noProtocolsLinked_enabledProtocolsIsEmpty()
                throws NotFoundException, ConnectorException, AlreadyExistException, AttributeException {
            // when: after creation, no protocols are linked
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("no-protocols-linked")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .build());

            // then
            assertNotNull(createdProfile.getEnabledProtocols());
            assertTrue(createdProfile.getEnabledProtocols().isEmpty(),
                    "No protocols should be enabled when none are linked");
        }

        @Test
        void withTspLinked_enabledProtocolsContainsTsp()
                throws NotFoundException, ConnectorException, AlreadyExistException, AttributeException {
            // given
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("some protocols-linked")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .build());

            // when: link a TSP protocol to the profile
            signingProfileService
                    .activateTsp(SecuredUUID.fromString(createdProfile.getUuid()),
                            SecuredUUID.fromString(defaultTspProtocol.getUuid()), BASE_URL);

            // then
            SigningProfileDto updatedProfile = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);
            assertNotNull(updatedProfile.getEnabledProtocols());
            assertEquals(1, updatedProfile.getEnabledProtocols().size());
            assertTrue(updatedProfile.getEnabledProtocols().contains(SigningProtocol.TSP),
                    "TSP protocol should be enabled when linked to the profile");
        }

        @Test
        void entity_returnsCorrectEntity() throws NotFoundException {
            // given
            SigningProfileDto existingProfile = defaultTimestampingProfile;
            SecuredUUID existingProfileUuid = SecuredUUID.fromString(existingProfile.getUuid());

            // when
            SigningProfile entity = signingProfileInternalService.getSigningProfileEntity(existingProfileUuid);

            // then
            assertNotNull(entity);
            assertEquals(existingProfile.getUuid(), entity.getUuid().toString());
            assertEquals(existingProfile.getName(), entity.getName());
        }
    }

    @Nested
    class FindAllNamesTests {

        @Test
        void returnsExistingNames() {
            // when
            List<String> names = signingProfileInternalService.findAllNames();

            // then
            assertNotNull(names);
            assertEquals(5, names.size());
            assertTrue(names.contains(defaultDelegatedSigningProfile.getName()));
            assertTrue(names.contains(defaultManagedStaticKeySigningProfile.getName()));
            assertTrue(names.contains(defaultContentSigningProfile.getName()));
            assertTrue(names.contains(defaultTimestampingProfile.getName()));
            assertTrue(names.contains(defaultRawSigningProfile.getName()));
        }
    }

    @Nested
    class CreateTests {

        @Test
        void contentSigningWorkflow_returnsTheTimestampSourceByName() throws Exception {
            // given
            ContentSigningFormattingMock formattingMock = connectorMockFactory.startContentSigningFormatting();
            try {
                ConnectorDetailDto connector = registerTimestampedRungConnector(formattingMock,
                        "content-signing-formatting-named-source");

                // when
                SigningProfileDto created = createProfileNamingTimestampSource("named-timestamp-source-profile",
                        connector, UUID.fromString(defaultTimestampingProfile.getUuid()));

                // then
                assertThat(((ContentSigningWorkflowDto) created.getWorkflow()).getTimestampSource())
                        .isInstanceOfSatisfying(InternalTimestampSourceDto.class,
                                source -> assertThat(source.signingProfile().getName())
                                        .isEqualTo(defaultTimestampingProfile.getName()));
            } finally {
                formattingMock.stop();
            }
        }

        @Test
        void managedContentSigning_withAOneTimeKeyScheme_throwsValidationException() {
            // given: a one-time-key scheme, which no content-signing resolver can resolve
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-one-time-key")
                            .withOneTimeKeyManagedSigning(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());

            // then
            assertThatThrownBy(create).isInstanceOf(ValidationException.class).hasMessageContaining("STATIC_KEY");
        }

        @Test
        void persistsCertificatePurposeConstraints_whenCreatingAManagedContentSigningProfile() throws Exception {
            // given: a certificate that satisfies both constraints the profile is about to set
            widenSigningCertificate(defaultSigningCertificate, CertificateKeyUsage.NON_REPUDIATION,
                    DOCUMENT_SIGNING_OID);

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-purpose-constraints")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withRequireNonRepudiation(true)
                                    .withRequiredExtendedKeyUsageOids(DOCUMENT_SIGNING_OID)
                                    .build())
                            .build());

            // then: the create response echoes both constraints
            assertThat(created.getWorkflow()).isInstanceOfSatisfying(ContentSigningWorkflowDto.class, workflow -> {
                assertThat(workflow.isRequireNonRepudiation()).isTrue();
                assertThat(workflow.getRequiredExtendedKeyUsageOids()).containsExactly(DOCUMENT_SIGNING_OID);
            });

            // and: reading the persisted version back confirms both columns were written
            SigningProfileDto fetched = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(created.getUuid()), created.getVersion());
            assertThat(fetched.getWorkflow()).isInstanceOfSatisfying(ContentSigningWorkflowDto.class, workflow -> {
                assertThat(workflow.isRequireNonRepudiation()).isTrue();
                assertThat(workflow.getRequiredExtendedKeyUsageOids()).containsExactly(DOCUMENT_SIGNING_OID);
            });
        }

        @Test
        void storesTheCertificatePurpose_whenRawProfileIsCreated() throws Exception {
            // given: a certificate that satisfies both constraints the profile is about to set
            widenSigningCertificate(defaultRawSigningCertificate, CertificateKeyUsage.NON_REPUDIATION,
                    DOCUMENT_SIGNING_OID);

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-raw-purpose-constraints")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning(true, DOCUMENT_SIGNING_OID)
                            .build());

            // then
            SigningProfileDto fetched = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(created.getUuid()), created.getVersion());
            assertThat(List.of(created, fetched))
                    .allSatisfy(profile -> assertThat(profile.getWorkflow())
                            .isInstanceOfSatisfying(RawSigningWorkflowDto.class, workflow -> {
                                assertThat(workflow.isRequireNonRepudiation()).isTrue();
                                assertThat(workflow.getRequiredExtendedKeyUsageOids())
                                        .containsExactly(DOCUMENT_SIGNING_OID);
                            }));
        }

        @Test
        void refusesCertificate_whenCreatedRawProfileDemandsAMissingEku() {
            // given — defaultRawSigningCertificate does not carry the document-signing extended key usage

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-raw-eku-mismatch")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning(false, DOCUMENT_SIGNING_OID)
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("is not eligible for signing workflow type")
                    .hasMessageContaining(DOCUMENT_SIGNING_OID);
        }

        @Test
        void reportsNonRepudiationViolation_whenDelegatedRawRequestIsValidated() {
            // given
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("ct-delegated-raw-nr")
                    .withDelegatedSigning(signerConnector.getUuid())
                    .withRawSigning(true)
                    .build();

            // when
            Set<ConstraintViolation<SigningProfileRequestDto>> violations = beanValidator.validate(request);

            // then
            assertThat(violations)
                    .anySatisfy(violation -> assertThat(violation.getMessage())
                            .contains("requireNonRepudiation must be omitted for delegated signing"));
        }

        @Test
        void refusesADigitalSignatureOnlyCertificate_whenTheProfileRequiresNonRepudiation() {
            // given — defaultSigningCertificate carries digitalSignature but not nonRepudiation

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-nr-mismatch")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withRequireNonRepudiation(true)
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("is not eligible for signing workflow type")
                    .hasMessageContaining("nonRepudiation");
        }

        @Test
        void refusesTheProfile_whenTheFamilyListsOnlyOtherAlgorithms() {
            // given — the default signing attributes select SHA256withRSA
            var listedAlgorithm = SignatureAlgorithm.SHA512_WITH_RSA;
            declarationRepository
                    .save(new ConnectorContentSigningDeclaration(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()),
                            aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                                    .withHighestLevel(SignatureLevel.SIGNED)
                                    .withSignatureAlgorithms(Set.of(listedAlgorithm))
                                    .buildDeclaration()));

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(managedPadesSigningRequest("ct-managed-content-algorithm-refused",
                            defaultSigningCertificate.getUuid()));

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(SignatureAlgorithm.SHA256_WITH_RSA.getCode())
                    .hasMessageContaining(listedAlgorithm.getCode());
        }

        @Test
        void createsTheProfile_whenTheFamilyListsTheResolvedAlgorithm() throws Exception {
            // given — the default signing attributes select SHA256withRSA
            var resolvedAlgorithm = SignatureAlgorithm.SHA256_WITH_RSA;
            declarationRepository
                    .save(new ConnectorContentSigningDeclaration(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()),
                            aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                                    .withHighestLevel(SignatureLevel.SIGNED)
                                    .withSignatureAlgorithms(Set.of(resolvedAlgorithm))
                                    .buildDeclaration()));

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(managedPadesSigningRequest("ct-managed-content-algorithm-listed",
                            defaultSigningCertificate.getUuid()));

            // then
            assertThat(created.getWorkflow()).isInstanceOf(ContentSigningWorkflowDto.class);
        }

        @Test
        void delegatedScheme_rawWorkflow_setsExpectedAttributes()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-raw")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .build());
            SigningProfileDto getDto = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);

            // then: create and get agree
            assertEquals(createdProfile, getDto);

            // and: expected values are present
            assertNotNull(createdProfile.getUuid());
            assertEquals("ct-delegated-raw", createdProfile.getName());
            assertEquals(1, createdProfile.getVersion());
            assertFalse(createdProfile.isEnabled());

            DelegatedSigningDto scheme = assertInstanceOf(DelegatedSigningDto.class, createdProfile.getSigningScheme());
            assertEquals(signerConnector.getUuid(), scheme.getConnector().getUuid());

            assertInstanceOf(RawSigningWorkflowDto.class, createdProfile.getWorkflow());
        }

        @Test
        void delegatedScheme_contentSigningWorkflow_setsExpectedAttributes()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-content")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withDelegatedContentSigning()
                            .build());
            SigningProfileDto getDto = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);

            // then: create and get agree
            assertEquals(createdProfile, getDto);

            // and: expected values are present
            assertNotNull(createdProfile.getUuid());
            assertEquals("ct-delegated-content", createdProfile.getName());
            assertEquals(1, createdProfile.getVersion());
            assertFalse(createdProfile.isEnabled());

            DelegatedSigningDto scheme = assertInstanceOf(DelegatedSigningDto.class, createdProfile.getSigningScheme());
            assertEquals(signerConnector.getUuid(), scheme.getConnector().getUuid());

            ContentSigningWorkflowDto workflow = assertInstanceOf(ContentSigningWorkflowDto.class,
                    createdProfile.getWorkflow());
            assertThat(workflow.getSignatureFormattingConnector()).isNull();
        }

        @Test
        void storesTheAllowedSigningRequestAttributes_whenAManagedContentSigningProfileIsCreated() throws Exception {
            // given
            var allowedGroup = "visibleSignature";
            var allowedUngroupedAttribute = "reason";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(List
                            .of(signingRequestAttributeDefinition(UUID.randomUUID(), "visibleSignaturePage",
                                    allowedGroup),
                                    signingRequestAttributeDefinition(UUID.randomUUID(), allowedUngroupedAttribute,
                                            null)));

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-allowed-signing-request-attributes")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withAllowedSigningRequestAttributes(allowedGroup, allowedUngroupedAttribute)
                                    .build())
                            .build());

            // then
            assertThat(persistedVersion(created.getUuid(), created.getVersion()).getAllowedSigningRequestAttributes())
                    .containsExactlyInAnyOrder(allowedGroup, allowedUngroupedAttribute);
            assertThat(created.getWorkflow())
                    .isInstanceOfSatisfying(ContentSigningWorkflowDto.class,
                            workflow -> assertThat(workflow.getAllowedSigningRequestAttributes())
                                    .containsExactlyInAnyOrder(allowedGroup, allowedUngroupedAttribute));
        }

        @Test
        void storesAGroupedAttributesOwnName_whenTheProfileAllowsItAlone() throws Exception {
            // given
            var groupedAttribute = "visibleSignaturePage";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(List
                            .of(signingRequestAttributeDefinition(UUID.randomUUID(), groupedAttribute,
                                    "visibleSignature")));

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-allowed-grouped-attribute-by-name")
                            .withContentSigning(aManagedContentSigningWorkflow()
                                    .withAllowedSigningRequestAttributes(groupedAttribute)
                                    .build())
                            .build());

            // then
            assertThat(persistedVersion(created.getUuid(), created.getVersion()).getAllowedSigningRequestAttributes())
                    .containsExactly(groupedAttribute);
        }

        @Test
        void namesTheAllowedListInACausePerEntry_whenTheFormatterDeclaresNeither() {
            // given
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(List
                            .of(signingRequestAttributeDefinition(UUID.randomUUID(), "visibleSignaturePage",
                                    "visibleSignature")));
            var undeclaredGroup = "visible_signature_frame";
            var undeclaredAttribute = "signatureColour";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-allowed-undeclared-entries")
                            .withContentSigning(aManagedContentSigningWorkflow()
                                    .withAllowedSigningRequestAttributes(undeclaredGroup, undeclaredAttribute)
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractCauses(refusal))
                                    .allSatisfy(cause -> assertThat(cause.getName())
                                            .isEqualTo("workflow.allowedSigningRequestAttributes"))
                                    .extracting(ProblemCauseDto::getReason)
                                    .satisfiesExactlyInAnyOrder(reason -> assertThat(reason).contains(undeclaredGroup),
                                            reason -> assertThat(reason).contains(undeclaredAttribute)));
        }

        @Test
        void refusesTheProfile_whenItsValueOfASigningRequestAttributeBreaksTheDefinitionsConstraint() {
            // given
            var location = "location";
            var locationUuid = UUID.randomUUID();
            var definitionsMessage = "Location must hold letters only";
            DataAttributeV3 lettersOnly = signingRequestAttributeDefinition(locationUuid, location, null);
            lettersOnly
                    .setConstraints(
                            List.of(new RegexpAttributeConstraint("Letters only", definitionsMessage, "^[A-Za-z ]+$")));
            contentSigningFormattingMock.stubComputeDtbsSigningRequestAttributeDefinitions(List.of(lettersOnly));
            var notLettersOnly = "Prague 1";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-signing-request-attribute-value-refused")
                            .withContentSigning(aManagedContentSigningWorkflow()
                                    .withAllowedSigningRequestAttributes(location)
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(locationUuid, location, notLettersOnly)))
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class, refusal -> assertThat(extractCauses(refusal))
                            .containsExactly(new ProblemCauseDto(location, definitionsMessage)));
        }

        @Test
        void namesTheAttributeInItsCause_whenTheProfileSendsAValueWithoutItsUuid() {
            // given
            var location = "location";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(
                            List.of(signingRequestAttributeDefinition(UUID.randomUUID(), location, null)));
            UUID noUuid = null;

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-signing-request-attribute-without-uuid")
                            .withContentSigning(aManagedContentSigningWorkflow()
                                    .withAllowedSigningRequestAttributes(location)
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(noUuid, location, "Prague")))
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractCauses(refusal))
                                    .extracting(ProblemCauseDto::getName)
                                    .containsExactly(location));
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("ladderFields")
        void rejectsTheLadderField_whenTheSchemeIsDelegated(String field,
                UnaryOperator<ContentSigningWorkflowRequestDtoBuilder> setField) {
            // given — a delegated signer connector, which levels its signatures itself

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-content-ladder-" + field)
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withContentSigning(setField.apply(aContentSigningWorkflow()).build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "family, level and timestampSource must be omitted for delegated content signing");
        }

        @Test
        void refusesACodeSigningProfile_whenItsFamilyBelongsToDocumentSigning() throws Exception {
            // given
            var request = aSigningProfileRequest()
                    .withName("ct-code-signing-pades")
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withContentSigning(aContentSigningWorkflow()
                            .withWorkflowType(SigningWorkflowType.CODE_SIGNING)
                            .withSignatureFormattingConnector(
                                    UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .withFamily(SignatureFamilyFixtures.PADES)
                            .withLevel(SignatureLevel.SIGNED)
                            .build())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "The PAdES family belongs to document_signing, so a code_signing profile cannot use it");
        }

        @Test
        void refusesAContentSigningWorkflow_whenTheConnectorDoesNotDeclareTheFamily() throws Exception {
            // given: a formatting connector declaring only the xades family
            ContentSigningFormattingMock xadesOnlyMock = connectorMockFactory.startContentSigningFormatting();
            try {
                xadesOnlyMock.stubDeclaration(aFamilyDeclaration(SignatureFamilyFixtures.XADES).buildDeclaration());
                ConnectorDetailDto xadesOnly = connectorService
                        .createConnector(aV2ConnectorRequest()
                                .withName("content-signing-formatting-xades-only")
                                .withUrl(xadesOnlyMock.getUrl())
                                .build());

                // when
                ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("ct-managed-content-xades-only-connector")
                                .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                .withManagedContentSigning(UUID.fromString(xadesOnly.getUuid()))
                                .build());

                // then: the family-specific gate refuses it before the connector is asked for its schemas
                assertThatThrownBy(create)
                        .isInstanceOf(ValidationException.class)
                        .hasMessageContaining("does not declare the pades family");
            } finally {
                xadesOnlyMock.stop();
            }
        }

        @Test
        void delegatedScheme_contentSigningWorkflowCarryingAFormattingConnector_throwsValidationException() {
            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-content-with-formatting-connector")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "signatureFormattingConnectorUuid must be omitted for delegated content signing");
        }

        @Test
        void delegatedScheme_contentSigningWorkflowCarryingFormattingAttributes_throwsValidationException() {
            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-content-with-formatting-attributes")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnectorAttributes(List
                                            .of(aStringAttribute(
                                                    UUID.fromString("11111111-2222-3333-4444-555555555557"),
                                                    "data_delegatedFormattingAttr", "value")))
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "signatureFormattingConnectorAttributes must be omitted for delegated content signing");
        }

        @Test
        void rejectsTheAllowList_whenTheContentSigningIsDelegated() {
            // given — a delegated profile request naming allowed signing request attributes

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-content-with-allowed-signing-request-attributes")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withContentSigning(
                                    aContentSigningWorkflow().withAllowedSigningRequestAttributes("reason").build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("allowedSigningRequestAttributes")
                    .hasMessageContaining("delegated");
        }

        @Test
        void rejectsTheProfile_whenAManagedContentWorkflowOmitsTheFamily() {
            // given — a managed signing certificate and a content-signing formatting connector

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-no-family")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withLevel(SignatureLevel.SIGNED)
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Signature family is required");
        }

        @Test
        void rejectsTheProfile_whenAManagedContentWorkflowOmitsTheLevel() {
            // given — a managed signing certificate and a content-signing formatting connector

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-managed-content-no-level")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("level is required");
        }

        @Test
        void delegatedScheme_timestampingWorkflow_setsExpectedAttributes()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-delegated-timestamping")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .withDefaultPolicyId("1.2.3.4.5")
                                    .withAllowedPolicyIds(List.of("1.2.3.4.5", "1.2.3.4.6"))
                                    .withAllowedDigestAlgorithms(
                                            List.of(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_384))
                                    .withQualifiedTimestamp(false)
                                    .withValidateTokenSignature(true)
                                    .build())
                            .build());
            SigningProfileDto getDto = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);

            // then: create and get agree
            assertEquals(createdProfile, getDto);

            // and: expected values are present
            assertNotNull(createdProfile.getUuid());
            assertEquals("ct-delegated-timestamping", createdProfile.getName());
            assertEquals(1, createdProfile.getVersion());
            assertFalse(createdProfile.isEnabled());

            DelegatedSigningDto scheme = assertInstanceOf(DelegatedSigningDto.class, createdProfile.getSigningScheme());
            assertEquals(signerConnector.getUuid(), scheme.getConnector().getUuid());

            TimestampingWorkflowDto workflow = assertInstanceOf(TimestampingWorkflowDto.class,
                    createdProfile.getWorkflow());
            assertEquals(timestampingFormattingConnector.getUuid(),
                    workflow.getSignatureFormattingConnector().getUuid());
            assertEquals("1.2.3.4.5", workflow.getDefaultPolicyId());
            assertEquals(List.of("1.2.3.4.5", "1.2.3.4.6"), workflow.getAllowedPolicyIds());
            assertEquals(List.of(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_384),
                    workflow.getAllowedDigestAlgorithms());
            assertFalse(workflow.getQualifiedTimestamp());
            assertTrue(workflow.getValidateTokenSignature());
        }

        @Test
        void storesTheStaticKeyScheme_whenRawProfileIsCreated() throws Exception {
            // given — defaultRawSigningCertificate, whose key sits on a provider that signs data digests

            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-static-raw")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning()
                            .build());

            // then
            SigningProfileDto fetched = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);
            assertThat(fetched).isEqualTo(createdProfile);
            assertThat(createdProfile.getUuid()).isNotNull();
            assertThat(createdProfile.getName()).isEqualTo("ct-static-raw");
            assertThat(createdProfile.getVersion()).isEqualTo(1);
            assertThat(createdProfile.isEnabled()).isFalse();
            assertThat(createdProfile.getSigningScheme())
                    .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class, scheme -> {
                        assertThat(scheme.getCertificate().getUuid()).isEqualTo(defaultRawSigningCertificate.getUuid());
                        assertThat(scheme.getSigningOperationAttributes()).isNotEmpty();
                    });
            assertThat(createdProfile.getWorkflow()).isInstanceOf(RawSigningWorkflowDto.class);
        }

        @Test
        void staticKeyManagedScheme_contentSigningWorkflow_setsExpectedAttributes()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-static-content")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
            SigningProfileDto getDto = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);

            // then: create and get agree
            assertEquals(createdProfile, getDto);

            // and: expected values are present
            assertNotNull(createdProfile.getUuid());
            assertEquals("ct-static-content", createdProfile.getName());
            assertEquals(1, createdProfile.getVersion());
            assertFalse(createdProfile.isEnabled());

            StaticKeyManagedSigningDto scheme = assertInstanceOf(StaticKeyManagedSigningDto.class,
                    createdProfile.getSigningScheme());
            assertEquals(defaultSigningCertificate.getUuid(), scheme.getCertificate().getUuid());
            assertFalse(scheme.getSigningOperationAttributes().isEmpty());

            ContentSigningWorkflowDto workflow = assertInstanceOf(ContentSigningWorkflowDto.class,
                    createdProfile.getWorkflow());
            assertEquals(contentSigningFormattingConnector.getUuid(),
                    workflow.getSignatureFormattingConnector().getUuid());
        }

        @Test
        void staticKeyManagedScheme_timestampingWorkflow_setsExpectedAttributes()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // when
            SigningProfileDto createdProfile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-static-timestamping")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .build());
            SigningProfileDto getDto = signingProfileService
                    .getSigningProfile(SecuredUUID.fromString(createdProfile.getUuid()), null);

            // then: create and get agree
            assertEquals(createdProfile, getDto);

            // and: expected values are present
            assertNotNull(createdProfile.getUuid());
            assertEquals("ct-static-timestamping", createdProfile.getName());
            assertEquals(1, createdProfile.getVersion());
            assertFalse(createdProfile.isEnabled());

            StaticKeyManagedSigningDto scheme = assertInstanceOf(StaticKeyManagedSigningDto.class,
                    createdProfile.getSigningScheme());
            assertEquals(defaultTimestampingCertificate.getUuid(), scheme.getCertificate().getUuid());
            assertFalse(scheme.getSigningOperationAttributes().isEmpty());

            TimestampingWorkflowDto workflow = assertInstanceOf(TimestampingWorkflowDto.class,
                    createdProfile.getWorkflow());
            assertEquals(timestampingFormattingConnector.getUuid(),
                    workflow.getSignatureFormattingConnector().getUuid());
        }

        @Test
        void staticKeyManaged_incompleteChain_throwsValidationException() throws Exception {
            // given: a certificate whose chain cannot be verified (issuing CA is not in the inventory)
            Certificate incompleteChainCert = testCertificateAuthority.issueUntrustedCertificate();

            // when
            Executable createProfile = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("incomplete-chain-profile")
                            .withStaticKeyManagedSigning(incompleteChainCert.getUuid())
                            .withRawSigning()
                            .build());

            // then
            assertThrows(ValidationException.class, createProfile,
                    "createSigningProfile must reject a certificate whose chain is incomplete");
        }

        @Test
        void rejectsStaticKeyCertificate_whenItsCaLostTrustAfterItWasValidated() throws Exception {
            // given — the certificate's stored status is still VALID, its chain no longer is
            TestCertificateAuthority.TrustedCa distrustedCa = testCertificateAuthority
                    .createTrustedCa("CN=Distrusted Root CA");
            Certificate certificateUnderDistrustedCa = distrustedCa
                    .issueSigningCertificate(rawSigningKeyPair, "CN=Signing Under Distrusted Root");
            distrustedCa.withdrawTrust();

            // when
            ThrowableAssert.ThrowingCallable createProfile = () -> signingProfileService
                    .createSigningProfile(
                            buildRawStaticKeyRequest("ct-distrusted-ca", certificateUnderDistrustedCa.getUuid()));

            // then
            assertThatThrownBy(createProfile)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(certificateUnderDistrustedCa.getUuid() + " is not eligible");
        }

        @Test
        void acceptsStaticKeyCertificate_whenItsRaProfileDisablesValidation() throws Exception {
            // given — validated while validation applied; its RA profile now disables validation
            Certificate certificateWithValidationDisabled = issueCertificateWithValidationDisabled("Plain");

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(buildRawStaticKeyRequest("ct-validation-disabled",
                            certificateWithValidationDisabled.getUuid()));

            // then
            assertThat(created.getUuid()).isNotNull();
            assertThat(readStoredStatus(certificateWithValidationDisabled))
                    .isEqualTo(CertificateValidationStatus.VALID);
        }

        @Test
        void keepsTheStoredStatus_whenAnOpenRequestSavesWithValidationDisabled() throws Exception {
            // given — an EntityManager bound to the thread with no transaction, as an open-in-view request has
            Certificate certificateWithValidationDisabled = issueCertificateWithValidationDisabled("Request");
            EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
            TransactionSynchronizationManager
                    .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));

            // when
            try {
                signingProfileService
                        .createSigningProfile(buildRawStaticKeyRequest("ct-validation-disabled-request",
                                certificateWithValidationDisabled.getUuid()));
                new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                });
            } finally {
                TransactionSynchronizationManager.unbindResource(entityManagerFactory);
                requestEntityManager.close();
            }

            // then
            assertThat(readStoredStatus(certificateWithValidationDisabled))
                    .isEqualTo(CertificateValidationStatus.VALID);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        /**
         * Issues a certificate stored as VALID whose CA then loses trust, under an RA profile that disables validation:
         * a revalidation run despite the flag would store INVALID.
         */
        private Certificate issueCertificateWithValidationDisabled(String label) throws Exception {
            TestCertificateAuthority.TrustedCa distrustedCa = testCertificateAuthority
                    .createTrustedCa("CN=Validation Disabled Root " + label);
            Certificate issued = distrustedCa
                    .issueSigningCertificate(rawSigningKeyPair, "CN=Validation Disabled " + label);
            distrustedCa.withdrawTrust();
            RaProfile validationDisabled = new RaProfile();
            validationDisabled.setName("validation-disabled-" + UUID.randomUUID());
            validationDisabled.setValidationEnabled(false);
            validationDisabled.setExpiringThreshold(30);
            raProfileRepository.save(validationDisabled);
            Certificate stored = certificateRepository.findByUuid(issued.getUuid()).orElseThrow();
            stored.setRaProfile(validationDisabled);
            certificateRepository.save(stored);
            return issued;
        }

        private CertificateValidationStatus readStoredStatus(Certificate certificate) {
            return certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getValidationStatus();
        }

        private SigningProfileRequestDto managedPadesSigningRequest(String name, UUID certificateUuid) {
            return aSigningProfileRequest()
                    .withName(name)
                    .withStaticKeyManagedSigning(certificateUuid)
                    .withContentSigning(aContentSigningWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .withFamily(SignatureFamilyFixtures.PADES)
                            .withLevel(SignatureLevel.SIGNED)
                            .build())
                    .build();
        }

        static Stream<Arguments> ladderFields() {
            return Stream
                    .of(Arguments
                            .of("family",
                                    (UnaryOperator<ContentSigningWorkflowRequestDtoBuilder>) b -> b
                                            .withFamily(SignatureFamilyFixtures.PADES)),
                            Arguments
                                    .of("level",
                                            (UnaryOperator<ContentSigningWorkflowRequestDtoBuilder>) b -> b
                                                    .withLevel(SignatureLevel.TIMESTAMPED)),
                            Arguments
                                    .of("timestampSource",
                                            (UnaryOperator<ContentSigningWorkflowRequestDtoBuilder>) b -> b
                                                    .withInternalTimestampSource(UUID.randomUUID())));
        }
    }

    @Nested
    class UpdateTests {

        @Test
        void rejectsStaticKeyCertificate_whenItsCaLostTrustSinceTheProfileWasCreated() throws Exception {
            // given — a profile saved while the CA was trusted; the certificate's stored status is still VALID
            TestCertificateAuthority.TrustedCa distrustedCa = testCertificateAuthority
                    .createTrustedCa("CN=Root CA Distrusted After Create");
            Certificate certificateUnderDistrustedCa = distrustedCa
                    .issueSigningCertificate(rawSigningKeyPair, "CN=Signing Under Root Distrusted After Create");
            SigningProfileRequestDto request = buildRawStaticKeyRequest("ct-distrusted-after-create",
                    certificateUnderDistrustedCa.getUuid());
            SigningProfileDto profile = signingProfileService.createSigningProfile(request);
            distrustedCa.withdrawTrust();

            // when
            ThrowableAssert.ThrowingCallable updateProfile = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(profile.getUuid()), request);

            // then
            assertThatThrownBy(updateProfile)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(certificateUnderDistrustedCa.getUuid() + " is not eligible");
        }

        @Test
        void clearsCertificatePurpose_whenRawProfileUpdateOmitsTheKnobs() throws Exception {
            // given: a managed raw profile that carries both constraints
            widenSigningCertificate(defaultRawSigningCertificate, CertificateKeyUsage.NON_REPUDIATION,
                    DOCUMENT_SIGNING_OID);
            SigningProfileDto profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-raw-purpose-cleared")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning(true, DOCUMENT_SIGNING_OID)
                            .build());

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(profile.getUuid()),
                            aSigningProfileRequestFromExistingProfile(profile).withRawSigning().build());

            // then
            assertThat(updated.getWorkflow()).isInstanceOfSatisfying(RawSigningWorkflowDto.class, workflow -> {
                assertThat(workflow.isRequireNonRepudiation()).isFalse();
                assertThat(workflow.getRequiredExtendedKeyUsageOids()).isEmpty();
            });
        }

        @Test
        void replacesTheScheme_whenAStaticKeyProfileMovesToDelegatedSigning() throws Exception {
            // given — a profile with static-key-managed scheme
            SigningProfileDto profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("scheme-change-profile")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning()
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(profile.getUuid());
            assertThat(profile.getSigningScheme()).isInstanceOf(StaticKeyManagedSigningDto.class);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(profile)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .build());

            // then
            assertThat(updated.getSigningScheme())
                    .isInstanceOfSatisfying(DelegatedSigningDto.class,
                            scheme -> assertThat(scheme.getConnector().getUuid()).isEqualTo(signerConnector.getUuid()));
        }

        @Test
        void update_workflowFromRawToContentSigning()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: a profile with RAW workflow
            SigningProfileDto profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("workflow-raw-to-content")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(profile.getUuid());
            assertInstanceOf(RawSigningWorkflowDto.class, profile.getWorkflow());

            // when: update to content-signing workflow
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(profile).withDelegatedContentSigning().build());

            // then: the workflow switched, and a delegated profile persists no formatting connector
            ContentSigningWorkflowDto workflow = assertInstanceOf(ContentSigningWorkflowDto.class,
                    updated.getWorkflow());
            assertThat(workflow.getSignatureFormattingConnector()).isNull();
        }

        @Test
        void clearsTheAllowedSigningRequestAttributes_whenTheWorkflowSwitchesFromManagedContentSigningToRaw()
                throws Exception {
            // given
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(
                            List.of(signingRequestAttributeDefinition(UUID.randomUUID(), "reason", null)));
            SigningProfileDto profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("allowed-signing-request-attributes-cleared-on-workflow-switch")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withAllowedSigningRequestAttributes("reason")
                                    .build())
                            .build());
            assertThat(persistedVersion(profile.getUuid(), profile.getVersion()).getAllowedSigningRequestAttributes())
                    .containsExactly("reason");

            // when — a raw profile may not sign with a key a content version used, so it moves to the raw key
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(profile.getUuid()),
                            aSigningProfileRequestFromExistingProfile(profile)
                                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                            buildRawKeySigningAttributes())
                                    .withRawSigning()
                                    .build());

            // then
            assertThat(persistedVersion(updated.getUuid(), updated.getVersion()).getAllowedSigningRequestAttributes())
                    .isEmpty();
        }

        @Test
        void storesAGroupedAttributesOwnName_whenTheUpdateAllowsItInPlaceOfItsGroup() throws Exception {
            // given
            var group = "visibleSignature";
            var groupedAttribute = "visibleSignaturePage";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(
                            List.of(signingRequestAttributeDefinition(UUID.randomUUID(), groupedAttribute, group)));
            SigningProfileDto existing = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("update-allowed-grouped-attribute-by-name")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aPadesWorkflowAllowing(group))
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(existing.getUuid());
            var allowingTheOwnName = aSigningProfileRequestFromExistingProfile(existing)
                    .withContentSigning(aPadesWorkflowAllowing(groupedAttribute))
                    .build();

            // when
            SigningProfileDto updated = signingProfileService.updateSigningProfile(profileUuid, allowingTheOwnName);

            // then
            assertThat(persistedVersion(updated.getUuid(), updated.getVersion()).getAllowedSigningRequestAttributes())
                    .containsExactly(groupedAttribute);
        }

        @Test
        void switchesTheWorkflow_whenARawProfileMovesToTimestamping() throws Exception {
            // given — a profile with RAW workflow backed by a general signing certificate
            SigningProfileDto profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("workflow-raw-to-timestamping")
                            .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                    buildRawKeySigningAttributes())
                            .withRawSigning()
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(profile.getUuid());
            assertThat(profile.getWorkflow()).isInstanceOf(RawSigningWorkflowDto.class);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(profile)
                                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                                    .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build());

            // then
            assertThat(updated.getWorkflow())
                    .isInstanceOfSatisfying(TimestampingWorkflowDto.class,
                            workflow -> assertThat(workflow.getSignatureFormattingConnector().getUuid())
                                    .isEqualTo(timestampingFormattingConnector.getUuid()));
        }

        @Test
        void signingProfileCanBeUpdated() throws Exception {
            // given
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            Certificate qualifiedCert = testCertificateAuthority
                    .createTrustedCa("CN=Qualified Root CA")
                    .issueQualifiedTimestampingCertificate(keyPair, "CN=Test Qualified TSA");

            // when
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultTimestampingProfile)
                                    .withName("updated-timestamping-profile")
                                    .withDescription("Updated description for timestamping profile")
                                    .withStaticKeyManagedSigning(qualifiedCert.getUuid())
                                    .withTimestamping(aTimestampingWorkflow()
                                            .withSignatureFormattingConnector(
                                                    UUID.fromString(timestampingFormattingConnector.getUuid()))
                                            .withDefaultPolicyId("1.2.3.4.5")
                                            .withAllowedPolicyIds(List.of("1.2.3.4.5", "1.2.3.4.6"))
                                            .withAllowedDigestAlgorithms(
                                                    List.of(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_384))
                                            .withQualifiedTimestamp(true)
                                            .withValidateTokenSignature(true)
                                            .build())
                                    .build());

            // then
            SigningProfileDto updated = signingProfileService.getSigningProfile(profileUuid, null);
            assertEquals("updated-timestamping-profile", updated.getName());
            assertEquals("Updated description for timestamping profile", updated.getDescription());

            TimestampingWorkflowDto workflow = assertInstanceOf(TimestampingWorkflowDto.class, updated.getWorkflow());
            assertEquals(timestampingFormattingConnector.getUuid(),
                    workflow.getSignatureFormattingConnector().getUuid());
            assertEquals("1.2.3.4.5", workflow.getDefaultPolicyId());
            assertEquals(List.of("1.2.3.4.5", "1.2.3.4.6"), workflow.getAllowedPolicyIds());
            assertEquals(List.of(DigestAlgorithm.SHA_256, DigestAlgorithm.SHA_384),
                    workflow.getAllowedDigestAlgorithms());
            assertTrue(workflow.getQualifiedTimestamp());
            assertTrue(workflow.getValidateTokenSignature());
        }

        @Test
        void withSigningRecordsOnCurrentVersion_bumpsVersion()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: a signing record linked to version 1
            createSigningRecordFor(defaultDelegatedSigningProfile);
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());

            // when
            SigningProfileDto dto = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withName("profile-with-bump")
                                    .build());

            // then
            assertEquals(2, dto.getVersion());
            assertEquals(2, signingProfileService.getSigningProfile(profileUuid, null).getVersion());
            assertNotNull(signingProfileService.getSigningProfile(profileUuid, 2),
                    "Version 2 snapshot should be created after bump");
        }

        @Test
        void withoutSigningRecords_overridesCurrentVersion()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: no signing records linked to version 1
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());

            // when
            SigningProfileDto dto = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withName("profile-without-bump")
                                    .build());

            // then: version stays at 1 — no bump because no signing records reference it
            assertEquals(1, dto.getVersion());
            assertEquals(1, signingProfileService.getSigningProfile(profileUuid, null).getVersion());
            assertThrows(NotFoundException.class, () -> signingProfileService.getSigningProfile(profileUuid, 2),
                    "No version 2 snapshot should exist when no signing record was present");
        }

        @Test
        void withSigningRecordsOnFirstVersion_firstUpdateBumps_secondUpdateOverwritesLatest()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: a signing record linked to version 1
            createSigningRecordFor(defaultDelegatedSigningProfile);
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());

            // when: first update — signing record on v1 forces a version bump
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withName("profile-after-first-update")
                                    .build());
            assertEquals(2, signingProfileService.getSigningProfile(profileUuid, null).getVersion());

            // when: second update — no signing records on v2, so it is overwritten in-place
            SigningProfileDto dto = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(defaultDelegatedSigningProfile)
                                    .withName("profile-after-second-update")
                                    .build());

            // then: version stays at 2; no version 3 snapshot is created
            assertEquals(2, dto.getVersion());
            assertEquals("profile-after-second-update",
                    signingProfileService.getSigningProfile(profileUuid, null).getName());
            assertThrows(NotFoundException.class, () -> signingProfileService.getSigningProfile(profileUuid, 3),
                    "No version 3 snapshot should exist when v2 had no signing records");
        }

        @Test
        void versionBump_workflowFormattingAttributesDifferBetweenVersions()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: stub the formatting connector to expose a single configurable attribute
            UUID formattingAttrUuid = UUID.fromString("11111111-2222-3333-4444-555555555555");
            String formattingAttrName = "data_testPolicy";
            timestampingFormattingMock.stubFormattingAttributeDefinition(formattingAttrUuid, formattingAttrName, true);

            SigningProfileDto v1Profile = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("formatting-attrs-versioned")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .withSignatureFormattingConnectorAttributes(List
                                            .of(aStringAttribute(formattingAttrUuid, formattingAttrName, "policy-v1")))
                                    .build())
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(v1Profile.getUuid());
            createSigningRecordFor(v1Profile);

            // when: bump to v2 with a different attribute value
            signingProfileService
                    .updateSigningProfile(profileUuid, aSigningProfileRequestFromExistingProfile(v1Profile)
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .withSignatureFormattingConnectorAttributes(List
                                            .of(aStringAttribute(formattingAttrUuid, formattingAttrName, "policy-v2")))
                                    .build())
                            .build());

            // then: each version exposes its own formatting attribute value
            TimestampingWorkflowDto v1Workflow = assertInstanceOf(TimestampingWorkflowDto.class,
                    signingProfileService.getSigningProfile(profileUuid, 1).getWorkflow());
            TimestampingWorkflowDto v2Workflow = assertInstanceOf(TimestampingWorkflowDto.class,
                    signingProfileService.getSigningProfile(profileUuid, 2).getWorkflow());

            assertEquals("policy-v1",
                    extractStringAttrValue(v1Workflow.getSignatureFormattingConnectorAttributes(), formattingAttrName));
            assertEquals("policy-v2",
                    extractStringAttrValue(v2Workflow.getSignatureFormattingConnectorAttributes(), formattingAttrName));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private ContentSigningWorkflowRequestDto aPadesWorkflowAllowing(String allowedName) {
            return aContentSigningWorkflow()
                    .withSignatureFormattingConnector(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .withFamily(SignatureFamilyFixtures.PADES)
                    .withLevel(SignatureLevel.SIGNED)
                    .withAllowedSigningRequestAttributes(allowedName)
                    .build();
        }
    }

    // ── TimestampSourceInUse ──────────────────────────────────────────────────

    @Nested
    class TimestampSourceInUse {

        private static final String REFERENCING_PROFILE_NAME = "referencing-content-signing-profile";

        private ContentSigningFormattingMock formattingMock;
        private ConnectorDetailDto connector;
        private SigningProfileDto referencing;
        private SecuredUUID sourceUuid;

        @BeforeEach
        void nameTheTimestampingProfileAsATimestampSource() throws Exception {
            sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            formattingMock = connectorMockFactory.startContentSigningFormatting();
            connector = registerTimestampedRungConnector(formattingMock, "content-signing-formatting-source-in-use");
            referencing = createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, connector,
                    sourceUuid.getValue());
        }

        @AfterEach
        void stopFormattingConnector() {
            if (formattingMock != null) {
                formattingMock.stop();
            }
        }

        @Test
        void refusesUpdate_whenTheSourceWouldLoseItsDefaultPolicyId() throws Exception {
            // given
            SigningProfileRequestDto withoutDefaultPolicyId = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withTimestamping(aTimestampingWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .build())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, withoutDefaultPolicyId);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining("default policy ID");
            assertThat(timestampingWorkflowOf(sourceUuid).getDefaultPolicyId()).isEqualTo("1.2.3.4.5");
        }

        @Test
        void updatesTheSource_whenItStopsRecording() throws Exception {
            // given
            SigningProfileRequestDto withoutRecording = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withRecordPolicy(aSigningRecordPolicyRequest().withRecordingEnabled(false).build())
                    .build();

            // when
            signingProfileService.updateSigningProfile(sourceUuid, withoutRecording);

            // then
            assertThat(signingProfileService.getSigningProfile(sourceUuid, null).getRecordPolicy().isRecordingEnabled())
                    .isFalse();
        }

        @Test
        void updatesTheSource_whenItStaysUsable() throws Exception {
            // given
            String editedDescription = "timestamping profile after an edit";
            SigningProfileRequestDto keepingItUsable = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile).withDescription(editedDescription).build();

            // when
            signingProfileService.updateSigningProfile(sourceUuid, keepingItUsable);

            // then
            SigningProfileDto updated = signingProfileService.getSigningProfile(sourceUuid, null);
            assertThat(updated.getDescription()).isEqualTo(editedDescription);
        }

        @Test
        void updatesTheSource_whenItWasDisabledBeforeDisableWasGuarded() throws Exception {
            // given: a named source disabled before Core guarded disable
            SigningProfile legacySource = signingProfileRepository
                    .findByName(defaultTimestampingProfile.getName())
                    .orElseThrow();
            legacySource.setEnabled(false);
            signingProfileRepository.save(legacySource);
            String repairDescription = "description edited while disabled";

            // when
            signingProfileService
                    .updateSigningProfile(sourceUuid,
                            aSigningProfileRequestFromExistingProfile(defaultTimestampingProfile)
                                    .withDescription(repairDescription)
                                    .build());

            // then
            assertThat(signingProfileService.getSigningProfile(sourceUuid, null).getDescription())
                    .isEqualTo(repairDescription);
        }

        @Test
        void updatesTheSource_whenTheUpdateRestoresItsDefaultPolicyId() throws Exception {
            // given: a named source saved without a default policy ID before Core refused one
            SigningProfileVersion legacyVersion = signingProfileVersionRepository
                    .findLatestByProfileUuid(sourceUuid.getValue())
                    .orElseThrow();
            legacyVersion.setDefaultPolicyId(null);
            signingProfileVersionRepository.save(legacyVersion);
            String restoredPolicyId = "1.2.3.4.5";

            // when
            signingProfileService
                    .updateSigningProfile(sourceUuid,
                            aSigningProfileRequestFromExistingProfile(defaultTimestampingProfile).build());

            // then
            assertThat(timestampingWorkflowOf(sourceUuid).getDefaultPolicyId()).isEqualTo(restoredPolicyId);
        }

        @Test
        void countsHiddenReferrersInTheDisableRefusal_whenTheCallerCannotListThem() {
            // given
            forbidObjectAccess(Resource.SIGNING_PROFILE, ResourceAction.LIST,
                    List.of(UUID.fromString(referencing.getUuid())));

            // when
            ThrowableAssert.ThrowingCallable disable = () -> signingProfileService.disableSigningProfile(sourceUuid);

            // then
            assertThatThrownBy(disable)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageNotContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining("1 you lack permission to list");
        }

        @Test
        void countsHiddenReferrersInTheUpdateRefusal_whenTheCallerCannotListThem() {
            // given
            forbidObjectAccess(Resource.SIGNING_PROFILE, ResourceAction.LIST,
                    List.of(UUID.fromString(referencing.getUuid())));
            SigningProfileRequestDto withoutDefaultPolicyId = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withTimestamping(aTimestampingWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .build())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, withoutDefaultPolicyId);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageNotContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining("1 you lack permission to list");
        }

        @Test
        void refusesDisable_whenADisabledProfileNamesIt() throws Exception {
            // given — the referencing profile stays disabled, as created, and can be enabled at any time

            // when
            ThrowableAssert.ThrowingCallable disable = () -> signingProfileService.disableSigningProfile(sourceUuid);

            // then
            assertThatThrownBy(disable)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(REFERENCING_PROFILE_NAME);
            assertThat(signingProfileService.getSigningProfile(sourceUuid, null).isEnabled()).isTrue();
        }

        @Test
        void reportsBulkDisableFailure_whenAProfileNamesIt() throws Exception {
            // given — the source named by the referencing profile

            // when
            List<BulkActionMessageDto> messages = signingProfileService.bulkDisableSigningProfiles(List.of(sourceUuid));

            // then
            assertThat(messages)
                    .singleElement()
                    .satisfies(message -> assertThat(message.getMessage()).contains(REFERENCING_PROFILE_NAME));
            assertThat(signingProfileService.getSigningProfile(sourceUuid, null).isEnabled()).isTrue();
        }

        @Test
        void disablesTheSource_whenOnlyASupersededVersionNamesIt() throws Exception {
            // given: the referencing profile drops the source in a new version, since signing uses the latest one
            createSigningRecordFor(referencing);
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(referencing.getUuid()),
                            aSigningProfileRequest()
                                    .withName(referencing.getName())
                                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                    .withContentSigning(aContentSigningWorkflow()
                                            .withSignatureFormattingConnector(UUID.fromString(connector.getUuid()))
                                            .withFamily(SignatureFamilyFixtures.PADES)
                                            .withLevel(SignatureLevel.SIGNED)
                                            .build())
                                    .build());

            // when
            signingProfileService.disableSigningProfile(sourceUuid);

            // then
            assertThat(signingProfileService.getSigningProfile(sourceUuid, null).isEnabled()).isFalse();
        }

        @Test
        void refusesNamingASource_whenItIsDisabled() throws Exception {
            // given
            SigningProfileDto disabledSource = signingProfileService
                    .createSigningProfile(aSigningProfileRequestFromExistingProfile(defaultTimestampingProfile)
                            .withName("disabled-timestamping-profile")
                            .build());

            // when
            ThrowableAssert.ThrowingCallable nameIt = () -> createProfileNamingTimestampSource(
                    "names-a-disabled-source", connector, UUID.fromString(disabledSource.getUuid()));

            // then
            assertThatThrownBy(nameIt).isInstanceOf(ValidationException.class).hasMessageContaining("disabled");
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private TimestampingWorkflowDto timestampingWorkflowOf(SecuredUUID profileUuid) throws NotFoundException {
            return (TimestampingWorkflowDto) signingProfileService.getSigningProfile(profileUuid, null).getWorkflow();
        }
    }

    // ── EmbeddableTimestampSource ─────────────────────────────────────────────

    @Nested
    class EmbeddableTimestampSource {

        private static final String REFERENCING_PROFILE_NAME = "pades-profile-embedding-timestamps";
        private static final String DEFAULT_POLICY_ID = "1.2.3.4.5";
        private static final Set<SignatureAlgorithm> CLASSICAL_TOKEN_ALGORITHMS = EnumSet
                .of(SignatureAlgorithm.SHA256_WITH_RSA, SignatureAlgorithm.SHA384_WITH_RSA,
                        SignatureAlgorithm.SHA512_WITH_RSA, SignatureAlgorithm.SHA256_WITH_RSA_PSS,
                        SignatureAlgorithm.SHA384_WITH_RSA_PSS, SignatureAlgorithm.SHA512_WITH_RSA_PSS,
                        SignatureAlgorithm.SHA256_WITH_ECDSA, SignatureAlgorithm.SHA384_WITH_ECDSA,
                        SignatureAlgorithm.SHA512_WITH_ECDSA, SignatureAlgorithm.ED25519, SignatureAlgorithm.ED448);

        private final List<ContentSigningFormattingMock> padesMocks = new ArrayList<>();
        private ConnectorDetailDto padesConnector;

        @BeforeEach
        void registerAConnectorDeclaringPadesTimestamps() throws Exception {
            padesConnector = registerPadesConnector("pades-declaring-timestamps",
                    aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                            .withHighestLevel(SignatureLevel.TIMESTAMPED)
                            .withTimestampSignatureAlgorithms(CLASSICAL_TOKEN_ALGORITHMS)
                            .withTimestampImprintDigestAlgorithms(Set.of(DigestAlgorithm.SHA_512)));
        }

        @AfterEach
        void stopPadesConnectors() {
            padesMocks.forEach(ContentSigningFormattingMock::stop);
        }

        @Test
        void acceptsNamingTheSource_whenThePadesFamilyEmbedsItsTimestamps() throws Exception {
            // given — the default timestamping profile signs with RSA and accepts every digest

            // when
            SigningProfileDto referencing = createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector,
                    UUID.fromString(defaultTimestampingProfile.getUuid()));

            // then
            assertThat(referencing.getName()).isEqualTo(REFERENCING_PROFILE_NAME);
        }

        @Test
        void refusesNamingTheSource_whenThePadesFamilyDoesNotEmbedItsSignatureAlgorithm() throws Exception {
            // given
            SigningProfileDto mlDsaSource = createEnabledTimestampingProfile("ml-dsa-87-timestamping-profile",
                    issueMlDsa87TimestampingCertificate().getUuid(), List.of());

            // when
            ThrowableAssert.ThrowingCallable nameIt = () -> createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME,
                    padesConnector, UUID.fromString(mlDsaSource.getUuid()));

            // then
            assertThatThrownBy(nameIt)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(SignatureAlgorithm.ML_DSA_87.getCode())
                    .hasMessageContaining("PAdES");
            assertThat(signingProfileRepository.findByName(REFERENCING_PROFILE_NAME)).isEmpty();
        }

        @Test
        void refusesNamingTheSource_whenItDoesNotAcceptTheImprintDigestThePadesFamilyAsksFor() throws Exception {
            // given
            SigningProfileDto sha256OnlySource = createEnabledTimestampingProfile("sha-256-only-timestamping-profile",
                    defaultTimestampingCertificate.getUuid(), List.of(DigestAlgorithm.SHA_256));

            // when
            ThrowableAssert.ThrowingCallable nameIt = () -> createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME,
                    padesConnector, UUID.fromString(sha256OnlySource.getUuid()));

            // then
            assertThatThrownBy(nameIt)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(DigestAlgorithm.SHA_512.getCode())
                    .hasMessageContaining("PAdES");
            assertThat(signingProfileRepository.findByName(REFERENCING_PROFILE_NAME)).isEmpty();
        }

        @Test
        void refusesUpdatingTheSource_whenItWouldSignWithAnAlgorithmThePadesFamilyDoesNotEmbed() throws Exception {
            // given
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector, sourceUuid.getValue());
            UUID mlDsaCertificateUuid = issueMlDsa87TimestampingCertificate().getUuid();
            SigningProfileRequestDto signingWithMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile).withStaticKeyManagedSigning(mlDsaCertificateUuid).build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, signingWithMlDsa);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining(SignatureAlgorithm.ML_DSA_87.getCode());
            assertThat(findLatestCertificateUuid(sourceUuid)).isEqualTo(defaultTimestampingCertificate.getUuid());
        }

        @Test
        void updatesTheSource_whenOnlyASupersededVersionNamesIt() throws Exception {
            // given — the referencing profile drops the source in a new version, since signing uses the latest one
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            SigningProfileDto referencing = createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector,
                    sourceUuid.getValue());
            createSigningRecordFor(referencing);
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(referencing.getUuid()),
                            aSigningProfileRequest()
                                    .withName(REFERENCING_PROFILE_NAME)
                                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                    .withContentSigning(aContentSigningWorkflow()
                                            .withSignatureFormattingConnector(UUID.fromString(padesConnector.getUuid()))
                                            .withFamily(SignatureFamilyFixtures.PADES)
                                            .withLevel(SignatureLevel.SIGNED)
                                            .build())
                                    .build());
            UUID mlDsaCertificateUuid = issueMlDsa87TimestampingCertificate().getUuid();
            SigningProfileRequestDto signingWithMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile).withStaticKeyManagedSigning(mlDsaCertificateUuid).build();

            // when
            signingProfileService.updateSigningProfile(sourceUuid, signingWithMlDsa);

            // then
            assertThat(findLatestCertificateUuid(sourceUuid)).isEqualTo(mlDsaCertificateUuid);
        }

        @Test
        void refusesUpdatingTheSource_whenItWouldStopAcceptingTheImprintDigestThePadesFamilyAsksFor() throws Exception {
            // given
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector, sourceUuid.getValue());
            SigningProfileRequestDto acceptingOnlySha256 = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withTimestamping(createTimestampingWorkflowAllowing(List.of(DigestAlgorithm.SHA_256)))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, acceptingOnlySha256);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining(DigestAlgorithm.SHA_512.getCode());
            assertThat(signingProfileVersionRepository
                    .findLatestByProfileUuid(sourceUuid.getValue())
                    .orElseThrow()
                    .getAllowedDigestAlgorithms()).isEmpty();
        }

        @Test
        void refusesUpdatingTheSource_whenItsCertificateWouldSwitchToAPaddingThePadesFamilyDoesNotEmbed()
                throws Exception {
            // given
            ConnectorDetailDto pkcs1OnlyConnector = registerPadesConnector("pades-embedding-pkcs1-timestamps",
                    aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                            .withHighestLevel(SignatureLevel.TIMESTAMPED)
                            .withTimestampSignatureAlgorithms(Set.of(SignatureAlgorithm.SHA256_WITH_RSA)));
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, pkcs1OnlyConnector, sourceUuid.getValue());
            SigningProfileRequestDto sameCertificateSigningWithPss = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid(), RsaSignatureScheme.PSS,
                            DigestAlgorithm.SHA_256)
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, sameCertificateSigningWithPss);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageContaining(SignatureAlgorithm.SHA256_WITH_RSA_PSS.getCode());
        }

        @Test
        void namesOnlyTheProfileUnableToEmbed_whenACompatibleProfileIsListedBeforeIt() throws Exception {
            // given
            String compatibleName = "a-profile-on-a-family-embedding-any-timestamp";
            String incompatibleName = "b-profile-on-a-family-embedding-classical-timestamps";
            ConnectorDetailDto unrestrictedConnector = registerPadesConnector("pades-embedding-any-timestamp",
                    aFamilyDeclaration(SignatureFamilyFixtures.PADES).withHighestLevel(SignatureLevel.TIMESTAMPED));
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            createProfileNamingTimestampSource(compatibleName, unrestrictedConnector, sourceUuid.getValue());
            createProfileNamingTimestampSource(incompatibleName, padesConnector, sourceUuid.getValue());
            SigningProfileRequestDto signingWithMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withStaticKeyManagedSigning(issueMlDsa87TimestampingCertificate().getUuid())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, signingWithMlDsa);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(incompatibleName)
                    .hasMessageNotContaining(compatibleName);
        }

        @Test
        void countsTheProfilesUnableToEmbedWithoutTheirReason_whenTheCallerCannotListAnyOfThem() throws Exception {
            // given
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            SigningProfileDto hidden = createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector,
                    sourceUuid.getValue());
            forbidObjectAccess(Resource.SIGNING_PROFILE, ResourceAction.LIST,
                    List.of(UUID.fromString(hidden.getUuid())));
            SigningProfileRequestDto signingWithMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withStaticKeyManagedSigning(issueMlDsa87TimestampingCertificate().getUuid())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, signingWithMlDsa);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("1 Signing Profile(s) you lack permission to list could not embed")
                    .hasMessageNotContaining(REFERENCING_PROFILE_NAME)
                    .hasMessageNotContaining(SignatureAlgorithm.ML_DSA_87.getCode());
        }

        @Test
        void countsAHiddenProfileApartFromTheReason_whenItSharesTheReasonWithAListableOne() throws Exception {
            // given
            String listableName = "a-listable-profile-embedding-classical-timestamps";
            SecuredUUID sourceUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            createProfileNamingTimestampSource(listableName, padesConnector, sourceUuid.getValue());
            SigningProfileDto hidden = createProfileNamingTimestampSource(REFERENCING_PROFILE_NAME, padesConnector,
                    sourceUuid.getValue());
            forbidObjectAccess(Resource.SIGNING_PROFILE, ResourceAction.LIST,
                    List.of(UUID.fromString(hidden.getUuid())));
            SigningProfileRequestDto signingWithMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withStaticKeyManagedSigning(issueMlDsa87TimestampingCertificate().getUuid())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(sourceUuid, signingWithMlDsa);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("could not embed its timestamps: " + listableName + ";")
                    .hasMessageContaining("1 Signing Profile(s) you lack permission to list could not embed")
                    .hasMessageNotContaining(REFERENCING_PROFILE_NAME);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private ConnectorDetailDto registerPadesConnector(String name, SignatureFamilyDeclarationDtoBuilder family)
                throws Exception {
            ContentSigningFormattingMock padesMock = connectorMockFactory.startContentSigningFormatting();
            padesMocks.add(padesMock);
            padesMock.stubDeclaration(family.buildDeclaration()).stubPerOperationFormattingAttributes();
            return connectorService
                    .createConnector(aV2ConnectorRequest().withName(name).withUrl(padesMock.getUrl()).build());
        }

        private SigningProfileDto createEnabledTimestampingProfile(String name, UUID certificateUuid,
                List<DigestAlgorithm> allowedDigests) throws Exception {
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName(name)
                            .withStaticKeyManagedSigning(certificateUuid)
                            .withTimestamping(createTimestampingWorkflowAllowing(allowedDigests))
                            .build());
            signingProfileService.enableSigningProfile(SecuredUUID.fromString(created.getUuid()));
            return created;
        }

        private TimestampingWorkflowRequestDto createTimestampingWorkflowAllowing(
                List<DigestAlgorithm> allowedDigests) {
            return aTimestampingWorkflow()
                    .withSignatureFormattingConnector(UUID.fromString(timestampingFormattingConnector.getUuid()))
                    .withDefaultPolicyId(DEFAULT_POLICY_ID)
                    .withAllowedDigestAlgorithms(allowedDigests)
                    .build();
        }

        private Certificate issueMlDsa87TimestampingCertificate() throws Exception {
            KeyPair mlDsaKeyPair = CertificateGeneratorHelper
                    .generateKeyPair(KeyAlgorithm.MLDSA, MLDSAParameterSpec.ml_dsa_87);
            createTokenKey(mlDsaKeyPair, KeyAlgorithm.MLDSA, "ml-dsa-87-timestamping-key");
            return testCertificateAuthority
                    .createTrustedCa("CN=ML-DSA TSA Root")
                    .issueTimestampingCertificate(mlDsaKeyPair, "CN=ML-DSA-87 TSA");
        }

        private UUID findLatestCertificateUuid(SecuredUUID profileUuid) {
            return signingProfileVersionRepository
                    .findLatestByProfileUuid(profileUuid.getValue())
                    .orElseThrow()
                    .getCertificateUuid();
        }
    }

    // ── ConnectorProfileValidation ────────────────────────────────────────────

    @Nested
    class ConnectorProfileValidation {

        @Test
        void sendsTheFamilyValuesAndAllowedNames_whenAManagedContentSigningProfileIsCreated() throws Exception {
            // given
            var location = "location";
            var locationUuid = UUID.randomUUID();
            var city = "Prague";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinitions(
                            List.of(signingRequestAttributeDefinition(locationUuid, location, null)));

            // when
            signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-sends-profile")
                            .withContentSigning(aManagedContentSigningWorkflow()
                                    .withAllowedSigningRequestAttributes(location)
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(locationUuid, location, city)))
                                    .build())
                            .build());

            // then
            assertThat(contentSigningFormattingMock.validateProfileRequests()).singleElement().satisfies(sent -> {
                assertThat(sent.path("family").asText()).isEqualTo(SignatureFamilyFixtures.PADES);
                assertThat(sent.path("formattingAttributes").findValuesAsText("name")).containsExactly(location);
                assertThat(sent.path("formattingAttributes").findValuesAsText("data")).containsExactly(city);
                assertThat(sent.path("allowedSigningRequestAttributes"))
                        .extracting(JsonNode::asText)
                        .containsExactly(location);
            });
        }

        @ParameterizedTest
        @NullAndEmptySource
        void sendsAnEmptyAllowedSet_whenTheProfileAllowsNoSigningRequestAttribute(Set<String> noAllowedNames)
                throws Exception {
            // given
            var workflow = aManagedContentSigningWorkflow().build();
            workflow.setAllowedSigningRequestAttributes(noAllowedNames);

            // when
            signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-sends-no-allowed-names")
                            .withContentSigning(workflow)
                            .build());

            // then
            assertThat(contentSigningFormattingMock.validateProfileRequests()).singleElement().satisfies(sent -> {
                assertThat(sent.path("allowedSigningRequestAttributes").isArray()).isTrue();
                assertThat(sent.path("allowedSigningRequestAttributes")).isEmpty();
            });
        }

        @Test
        void storesTheAnsweredTransferModes_whenAManagedContentSigningProfileIsCreated() throws Exception {
            // given — the mock declares xades with both transfer modes
            var answeredModes = Set.of(DocumentTransferMode.DIGEST_ONLY);
            contentSigningFormattingMock.stubValidateProfileAnswering(answeredModes);

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-stores-modes")
                            .withContentSigning(
                                    aManagedContentSigningWorkflow().withFamily(SignatureFamilyFixtures.XADES).build())
                            .build());

            // then
            assertThat(persistedVersion(created.getUuid(), created.getVersion()).getTransferModes())
                    .containsExactlyInAnyOrderElementsOf(answeredModes);
        }

        @Test
        void refusesTheProfileNamingTheAttribute_whenTheConnectorReportsAnError() {
            // given
            var font = "font";
            var reason = "The font file cannot be parsed";
            contentSigningFormattingMock.stubValidateProfileReporting(font, reason);
            var name = "ct-validate-refused";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile(name)
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(font)
                    .hasMessageContaining(reason);
            assertThat(signingProfileRepository.findByName(name)).isEmpty();
        }

        @Test
        void reportsEachErrorAsACause_whenTheConnectorRefusesTheProfile() {
            // given
            var missingPlacement = new SigningProfileAttributeErrorDto("visibleSignature", "no placement mode is set",
                    "visible_signature_placement");
            var unparsableFont = new SigningProfileAttributeErrorDto("font", "The font file cannot be parsed");
            contentSigningFormattingMock.stubValidateProfileReporting(missingPlacement, unparsableFont);

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-refusal-cause")
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            var placementCause = new ProblemCauseDto(missingPlacement.getAttributeName(), missingPlacement.getReason());
            placementCause.setFillableBy(missingPlacement.getFillableBy());
            var fontCause = new ProblemCauseDto(unparsableFont.getAttributeName(), unparsableFont.getReason());
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractCauses(refusal)).containsExactly(placementCause, fontCause));
        }

        @Test
        void refusesTheUpdate_whenTheConnectorReportsAnError() throws Exception {
            // given
            var originalName = "ct-validate-update-original";
            SigningProfileDto saved = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile(originalName)
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());
            var refusedAttribute = "font";
            contentSigningFormattingMock
                    .stubValidateProfileReporting(refusedAttribute, "The font file cannot be parsed");

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(saved.getUuid()),
                            aManagedContentSigningProfile("ct-validate-update-renamed")
                                    .withContentSigning(aManagedContentSigningWorkflow().build())
                                    .build());

            // then
            assertThatThrownBy(update).isInstanceOf(ValidationException.class).hasMessageContaining(refusedAttribute);
            assertThat(signingProfileRepository.findByName(originalName)).isPresent();
        }

        @Test
        void refusesTheProfile_whenTheConnectorAnswersAModeTheFamilyDoesNotDeclare() {
            // given — the mock declares pades with the inline transfer mode only
            var undeclaredMode = DocumentTransferMode.DIGEST_ONLY;
            contentSigningFormattingMock.stubValidateProfileAnswering(Set.of(undeclaredMode));
            var name = "ct-validate-undeclared-mode";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile(name)
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ConnectorException.class)
                    .hasMessageContaining(undeclaredMode.getCode());
            assertThat(signingProfileRepository.findByName(name)).isEmpty();
        }

        @Test
        void refusesTheProfile_whenTheConnectorIsUnreachable() {
            // given
            contentSigningFormattingMock.stubValidateProfileUnreachable();
            var name = "ct-validate-unreachable";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile(name)
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            assertThatThrownBy(create).isInstanceOf(ConnectorException.class);
            assertThat(contentSigningFormattingMock.validateProfileRequests()).hasSize(1);
            assertThat(signingProfileRepository.findByName(name)).isEmpty();
        }

        @Test
        void refusesBeforeAskingTheConnector_whenAValueBreaksItsDefinitionsConstraint() {
            // given
            var location = "location";
            var locationUuid = UUID.randomUUID();
            DataAttributeV3 lettersOnly = signingRequestAttributeDefinition(locationUuid, location, null);
            lettersOnly
                    .setConstraints(List
                            .of(new RegexpAttributeConstraint("Letters only", "Location must hold letters only",
                                    "^[A-Za-z ]+$")));
            contentSigningFormattingMock.stubComputeDtbsSigningRequestAttributeDefinitions(List.of(lettersOnly));
            var locationContainingADigit = "Prague 1";

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(
                            aManagedContentSigningProfile("ct-validate-after-core-checks")
                                    .withContentSigning(aManagedContentSigningWorkflow()
                                            .withSignatureFormattingConnectorAttributes(List
                                                    .of(aStringAttribute(locationUuid, location,
                                                            locationContainingADigit)))
                                            .build())
                                    .build());

            // then
            assertThatThrownBy(create).isInstanceOf(ValidationException.class);
            assertThat(contentSigningFormattingMock.validateProfileRequests()).isEmpty();
        }

        @Test
        void storesTheTransferModesInDeclarationOrder_whenTheConnectorAnswersSeveral() throws Exception {
            // given — the mock declares xades with both transfer modes
            var bothModes = Set.of(DocumentTransferMode.DIGEST_ONLY, DocumentTransferMode.INLINE);
            contentSigningFormattingMock.stubValidateProfileAnswering(bothModes);

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-modes-in-order")
                            .withContentSigning(
                                    aManagedContentSigningWorkflow().withFamily(SignatureFamilyFixtures.XADES).build())
                            .build());

            // then
            assertThat(persistedVersion(created.getUuid(), created.getVersion()).getTransferModes())
                    .containsExactly(DocumentTransferMode.INLINE, DocumentTransferMode.DIGEST_ONLY);
        }

        @Test
        void storesTheAnsweredTransferModes_whenAManagedContentSigningProfileIsUpdated() throws Exception {
            // given — the mock declares xades with both transfer modes
            var xades = aManagedContentSigningWorkflow().withFamily(SignatureFamilyFixtures.XADES).build();
            SigningProfileDto saved = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-update-modes")
                            .withContentSigning(xades)
                            .build());
            var answeredModes = Set.of(DocumentTransferMode.DIGEST_ONLY);
            contentSigningFormattingMock.stubValidateProfileAnswering(answeredModes);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(saved.getUuid()),
                            aManagedContentSigningProfile("ct-validate-update-modes-renamed")
                                    .withContentSigning(xades)
                                    .build());

            // then
            assertThat(persistedVersion(updated.getUuid(), updated.getVersion()).getTransferModes())
                    .containsExactlyInAnyOrderElementsOf(answeredModes);
        }

        @Test
        void clearsTheTransferModes_whenTheWorkflowSwitchesFromManagedContentSigningToRaw() throws Exception {
            // given
            SigningProfileDto saved = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-switch-to-raw")
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());
            assertThat(persistedVersion(saved.getUuid(), saved.getVersion()).getTransferModes()).isNotEmpty();

            // when — a raw profile may not sign with a key a content version used, so it moves to the raw key
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(saved.getUuid()),
                            aSigningProfileRequestFromExistingProfile(saved)
                                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(),
                                            buildRawKeySigningAttributes())
                                    .withRawSigning()
                                    .build());

            // then
            assertThat(persistedVersion(updated.getUuid(), updated.getVersion()).getTransferModes()).isEmpty();
        }

        @Test
        void leavesTheDefinitionsUnstored_whenTheConnectorReportsAnError() {
            // given
            var definitionUuid = UUID.randomUUID();
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(definitionUuid, "reason");
            contentSigningFormattingMock.stubValidateProfileReporting("reason", "The reason is not used");

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile("ct-validate-definitions-unstored")
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            assertThatThrownBy(create).isInstanceOf(ValidationException.class);
            assertThat(attributeDefinitionRepository.findByAttributeUuid(definitionUuid)).isEmpty();
        }

        @Test
        void savesTheProfile_whenTheConnectorPublishesAnEncryptedDefault() throws Exception {
            // given
            contentSigningFormattingMock
                    .stubEncryptedReadOnlySigningProfileAttributeDefinition(UUID.randomUUID(), "issuerName", "Acme");
            var name = "ct-validate-encrypted-default";

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aManagedContentSigningProfile(name)
                            .withContentSigning(aManagedContentSigningWorkflow().build())
                            .build());

            // then
            assertThat(created.getName()).isEqualTo(name);
        }

        @Test
        void storesNoTransferModesWithoutAskingTheConnector_whenTheProfileSignsDelegated() throws Exception {
            // given — a delegated signer connector, which formats its signatures itself

            // when
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ct-validate-delegated")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withContentSigning(aContentSigningWorkflow().build())
                            .build());

            // then
            assertThat(contentSigningFormattingMock.validateProfileRequests()).isEmpty();
            assertThat(persistedVersion(created.getUuid(), created.getVersion()).getTransferModes()).isEmpty();
        }
    }

    // ── RawSigningSaveRules ───────────────────────────────────────────────────

    @Nested
    class RawSigningSaveRules {

        @Test
        void refusesRawProfile_whenKeyIsMlDsa() throws Exception {
            // given
            var signsItsOwnMessage = SignatureAlgorithm.ML_DSA_65;
            Certificate mlDsaCertificate = issueMlDsa65SigningCertificate();
            List<RequestAttribute> keyIntrinsicAlgorithm = null;
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("raw-on-ml-dsa")
                    .withStaticKeyManagedSigning(mlDsaCertificate.getUuid(), keyIntrinsicAlgorithm)
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("cannot sign a data digest")
                    .hasMessageContaining(signsItsOwnMessage.getCode());
            assertThat(signingProfileRepository.findByName(request.getName())).isEmpty();
        }

        @Test
        void refusesRawProfile_whenTheKeysProviderIsVersion1() {
            // given — the key of defaultSigningCertificate sits on the version 1 provider
            UUID certificateOnVersion1Provider = defaultSigningCertificate.getUuid();
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("raw-on-a-version-1-provider")
                    .withStaticKeyManagedSigning(certificateOnVersion1Provider)
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(certificateOnVersion1Provider.toString())
                    .hasMessageContaining("is registered as a version 1 connector")
                    .hasMessageContaining("whose key is on a cryptography provider registered through a v2 connector");
            assertThat(signingProfileRepository.findByName(request.getName())).isEmpty();
        }

        @Test
        void refusesRawProfile_whenSchemeIsOneTimeKey() {
            // given
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("raw-on-one-time-key")
                    .withOneTimeKeyManagedSigning(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(ManagedSigningType.ONE_TIME_KEY.name());
            assertThat(signingProfileRepository.findByName(request.getName())).isEmpty();
        }

        @Test
        void refusesRawProfile_whenCertificateIsBoundToContentProfile() throws Exception {
            // given
            SigningProfileDto contentProfile = createManagedContentProfile("content-on-shared-certificate",
                    defaultSigningCertificate.getUuid());
            SigningProfileRequestDto rawRequest = aSigningProfileRequest()
                    .withName("raw-on-shared-certificate")
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(rawRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(contentProfile.getName());
            assertThat(signingProfileRepository.findByName(rawRequest.getName())).isEmpty();
        }

        @Test
        void refusesRawProfile_whenKeyIsBoundToTimestampingProfileThroughAnotherCertificate() throws Exception {
            // given — defaultTimestampingProfile signs with the key of a second certificate
            Certificate secondCertificateOnTheKey = issueSigningCertificate(timestampingKeyPair,
                    "Signing on the TSA key");
            assertThat(loadKeyUuid(secondCertificateOnTheKey)).isEqualTo(loadKeyUuid(defaultTimestampingCertificate));
            SigningProfileRequestDto rawRequest = aSigningProfileRequest()
                    .withName("raw-on-the-tsa-key")
                    .withStaticKeyManagedSigning(secondCertificateOnTheKey.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(rawRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(defaultTimestampingProfile.getName());
            assertThat(signingProfileRepository.findByName(rawRequest.getName())).isEmpty();
        }

        @Test
        void admitsContentProfile_whenKeyIsBoundOnlyToTimestampingProfile() throws Exception {
            // given — defaultTimestampingProfile, the only profile signing with the key of a second certificate
            Certificate secondCertificateOnTheKey = issueSigningCertificate(timestampingKeyPair,
                    "Content signing on the TSA key");
            assertThat(loadKeyUuid(secondCertificateOnTheKey)).isEqualTo(loadKeyUuid(defaultTimestampingCertificate));

            // when
            SigningProfileDto created = createManagedContentProfile("content-on-the-tsa-key",
                    secondCertificateOnTheKey.getUuid());

            // then
            assertThat(created.getWorkflow()).isInstanceOf(ContentSigningWorkflowDto.class);
        }

        @Test
        void refusesContentProfile_whenCertificateIsBoundToRawProfile() {
            // given — defaultManagedStaticKeySigningProfile, a raw profile, holds defaultRawSigningCertificate
            SigningProfileRequestDto contentRequest = aSigningProfileRequest()
                    .withName("content-on-raw-certificate")
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(contentRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, raw digests for Signing Profile(s)")
                    .hasMessageContaining(defaultManagedStaticKeySigningProfile.getName());
            assertThat(signingProfileRepository.findByName(contentRequest.getName())).isEmpty();
        }

        @Test
        void refusesTheSwitchToRaw_whenAContentProfileWithNoRecordsStaysOnItsKey() throws Exception {
            // given — no signing record names the content version, yet a profile can sign without leaving one
            SigningProfileDto contentProfile = createManagedContentProfile("content-turning-raw",
                    defaultSigningCertificate.getUuid());
            SigningProfileRequestDto toRaw = aSigningProfileRequestFromExistingProfile(contentProfile)
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(contentProfile.getUuid()), toRaw);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(contentProfile.getName());
        }

        @Test
        void keepsTheOldVersion_whenAnUpdateChangesTheWorkflow() throws Exception {
            // given — a content profile with no signing record, moving to raw signing on another key
            SigningProfileDto contentProfile = createManagedContentProfile("content-moving-to-raw",
                    defaultSigningCertificate.getUuid());
            SigningProfileRequestDto toRawOnAnotherKey = aSigningProfileRequestFromExistingProfile(contentProfile)
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withRawSigning()
                    .build();

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(contentProfile.getUuid()), toRawOnAnotherKey);

            // then
            assertThat(updated.getVersion()).isEqualTo(contentProfile.getVersion() + 1);
            assertThat(persistedVersion(contentProfile.getUuid(), contentProfile.getVersion()).getWorkflowType())
                    .isEqualTo(SigningWorkflowType.DOCUMENT_SIGNING);
        }

        @Test
        void refusesContentProfile_whenARawProfileWithNoRecordsMovedOffTheKey() throws Exception {
            // given — defaultManagedStaticKeySigningProfile, a raw profile with no signing record, moves to another key
            KeyPair anotherKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
            persistV2KeyPair(dataDigestSigningProvider.token(), dataDigestSigningProvider.profile(), anotherKeyPair);
            Certificate certificateOfAnotherKey = issueSigningCertificate(anotherKeyPair, "Raw Signing On Another Key");
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid()),
                            aSigningProfileRequestFromExistingProfile(defaultManagedStaticKeySigningProfile)
                                    .withStaticKeyManagedSigning(certificateOfAnotherKey.getUuid(),
                                            buildRawKeySigningAttributes())
                                    .build());
            SigningProfileRequestDto contentRequest = aSigningProfileRequest()
                    .withName("content-on-the-abandoned-raw-key")
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(contentRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, raw digests for Signing Profile(s)")
                    .hasMessageContaining(defaultManagedStaticKeySigningProfile.getName());
            assertThat(signingProfileRepository.findByName(contentRequest.getName())).isEmpty();
        }

        @Test
        void refusesContentProfile_whenARawProfileWithNoRecordsMovedToDelegatedSigning() throws Exception {
            // given — defaultManagedStaticKeySigningProfile, a raw profile with no signing record, moves off its key to
            // delegated signing
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid()),
                            aSigningProfileRequestFromExistingProfile(defaultManagedStaticKeySigningProfile)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .build());
            SigningProfileRequestDto contentRequest = aSigningProfileRequest()
                    .withName("content-on-the-abandoned-raw-key")
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(contentRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, raw digests for Signing Profile(s)")
                    .hasMessageContaining(defaultManagedStaticKeySigningProfile.getName());
            assertThat(signingProfileRepository.findByName(contentRequest.getName())).isEmpty();
        }

        @Test
        void refusesRawProfile_whenAContentProfileWithNoRecordsMovedOffTheKey() throws Exception {
            // given — a content profile with no signing record leaves its key for a delegated scheme
            SigningProfileDto movedAway = createManagedContentProfile("unrecorded-content-that-moved-away",
                    defaultSigningCertificate.getUuid());
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(movedAway.getUuid()),
                            aSigningProfileRequestFromExistingProfile(movedAway)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .withDelegatedContentSigning()
                                    .build());
            SigningProfileRequestDto rawRequest = aSigningProfileRequest()
                    .withName("raw-after-unrecorded-content-moved-away")
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(rawRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(movedAway.getName());
            assertThat(signingProfileRepository.findByName(rawRequest.getName())).isEmpty();
        }

        @Test
        void overwritesTheVersion_whenTheNewCertificateCarriesTheSameKey() throws Exception {
            // given — a renewed certificate on the key of defaultManagedStaticKeySigningProfile, which has no record
            Certificate renewedOnTheSameKey = issueSigningCertificate(rawSigningKeyPair, "Renewed Raw Signing");
            assertThat(loadKeyUuid(renewedOnTheSameKey)).isEqualTo(loadKeyUuid(defaultRawSigningCertificate));
            SigningProfileRequestDto ontoTheRenewal = aSigningProfileRequestFromExistingProfile(
                    defaultManagedStaticKeySigningProfile)
                    .withStaticKeyManagedSigning(renewedOnTheSameKey.getUuid(), buildRawKeySigningAttributes())
                    .build();

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid()),
                            ontoTheRenewal);

            // then
            assertThat(updated.getVersion()).isEqualTo(defaultManagedStaticKeySigningProfile.getVersion());
        }

        @Test
        void refusesContentProfileUpdate_whenCertificateIsBoundToRawProfile() throws Exception {
            // given — defaultManagedStaticKeySigningProfile, a raw profile, holds defaultRawSigningCertificate
            SigningProfileDto contentProfile = createManagedContentProfile("content-moving-onto-the-raw-key",
                    defaultSigningCertificate.getUuid());
            SigningProfileRequestDto ontoTheRawKey = aSigningProfileRequestFromExistingProfile(contentProfile)
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(contentProfile.getUuid()), ontoTheRawKey);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, raw digests for Signing Profile(s)")
                    .hasMessageContaining(defaultManagedStaticKeySigningProfile.getName());
            assertThat(loadLatestCertificateUuid(contentProfile)).isEqualTo(defaultSigningCertificate.getUuid());
        }

        @Test
        void refusesRawProfileUpdate_whenKeyIsBoundToTimestampingProfile() throws Exception {
            // given — defaultTimestampingProfile signs with the key of a second certificate
            Certificate secondCertificateOnTheKey = issueSigningCertificate(timestampingKeyPair,
                    "Raw signing on the TSA key");
            assertThat(loadKeyUuid(secondCertificateOnTheKey)).isEqualTo(loadKeyUuid(defaultTimestampingCertificate));
            SigningProfileRequestDto ontoTheTsaKey = aSigningProfileRequestFromExistingProfile(
                    defaultManagedStaticKeySigningProfile)
                    .withStaticKeyManagedSigning(secondCertificateOnTheKey.getUuid())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid()),
                            ontoTheTsaKey);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(defaultTimestampingProfile.getName());
            assertThat(loadLatestCertificateUuid(defaultManagedStaticKeySigningProfile))
                    .isEqualTo(defaultRawSigningCertificate.getUuid());
        }

        @Test
        void refusesRawProfileUpdate_whenKeyIsMlDsa() throws Exception {
            // given
            var signsItsOwnMessage = SignatureAlgorithm.ML_DSA_65;
            Certificate mlDsaCertificate = issueMlDsa65SigningCertificate();
            List<RequestAttribute> keyIntrinsicAlgorithm = null;
            SigningProfileRequestDto ontoMlDsa = aSigningProfileRequestFromExistingProfile(
                    defaultManagedStaticKeySigningProfile)
                    .withStaticKeyManagedSigning(mlDsaCertificate.getUuid(), keyIntrinsicAlgorithm)
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid()),
                            ontoMlDsa);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("cannot sign a data digest")
                    .hasMessageContaining(signsItsOwnMessage.getCode());
            assertThat(loadLatestCertificateUuid(defaultManagedStaticKeySigningProfile))
                    .isEqualTo(defaultRawSigningCertificate.getUuid());
        }

        @Test
        void refusesTheKey_whenOnlyASupersededVersionSignedWithIt() throws Exception {
            // given — a content profile whose latest version left the certificate, and so the key, that version 1
            // still names; the signatures version 1 made stay valid
            SigningProfileDto movedAway = createManagedContentProfile("content-that-moved-away",
                    defaultSigningCertificate.getUuid());
            createSigningRecordFor(movedAway);
            signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(movedAway.getUuid()),
                            aSigningProfileRequestFromExistingProfile(movedAway)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .withDelegatedContentSigning()
                                    .build());
            assertThat(persistedVersion(movedAway.getUuid(), movedAway.getVersion()).getCertificateUuid())
                    .isEqualTo(defaultSigningCertificate.getUuid());
            SigningProfileRequestDto rawRequest = aSigningProfileRequest()
                    .withName("raw-after-content-moved-away")
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(rawRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(movedAway.getName());
            assertThat(signingProfileRepository.findByName(rawRequest.getName())).isEmpty();
        }

        @Test
        void refusesTheSwitchToRaw_whenTheProfileHasSignedWithTheKey() throws Exception {
            // given — the content profile's latest version has a signing record, so the update keeps it
            SigningProfileDto signedContent = createManagedContentProfile("content-that-signed",
                    defaultSigningCertificate.getUuid());
            createSigningRecordFor(signedContent);
            SigningProfileRequestDto toRaw = aSigningProfileRequestFromExistingProfile(signedContent)
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(signedContent.getUuid()), toRaw);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(signedContent.getName());
        }

        @Test
        void refusesTheSwitchToRaw_whenTheUpdateKeepsTheContentVersion() throws Exception {
            // given — no signing record, but a changed record policy makes the update keep the content version
            SigningProfileDto unusedContent = createManagedContentProfile("content-changing-its-recording",
                    defaultSigningCertificate.getUuid());
            var recordingSignatures = aSigningRecordPolicyRequest().withRecordSignature(true).build();
            SigningProfileRequestDto toRaw = aSigningProfileRequestFromExistingProfile(unusedContent)
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withRawSigning()
                    .withRecordPolicy(recordingSignatures)
                    .build();

            // when
            ThrowableAssert.ThrowingCallable update = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(unusedContent.getUuid()), toRaw);

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(unusedContent.getName());
        }

        @Test
        void throwsAccessDenied_whenRawProfileIsCreatedWithADeniedCertificate() {
            // given — the binding rule would refuse the certificate, since a timestamping profile signs with its key
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL);
            SigningProfileRequestDto rawRequest = aSigningProfileRequest()
                    .withName("raw-on-a-hidden-certificate")
                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                    .withRawSigning()
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(rawRequest);

            // then
            assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
            assertThat(signingProfileRepository.findByName(rawRequest.getName())).isEmpty();
        }

        @Test
        void throwsAccessDenied_whenContentProfileIsCreatedWithADeniedCertificate() {
            // given — the binding rule would refuse the certificate, since a raw profile signs with its key
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL);
            SigningProfileRequestDto contentRequest = aSigningProfileRequest()
                    .withName("content-on-a-hidden-certificate")
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(contentRequest);

            // then
            assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
            assertThat(signingProfileRepository.findByName(contentRequest.getName())).isEmpty();
        }

        @Test
        void throwsAccessDenied_whenTimestampingProfileIsCreatedWithADeniedCertificate() {
            // given — the binding rule would refuse the certificate, since a raw profile signs with its key
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL);
            SigningProfileRequestDto timestampingRequest = aSigningProfileRequest()
                    .withName("timestamping-on-a-hidden-certificate")
                    .withStaticKeyManagedSigning(defaultRawSigningCertificate.getUuid(), buildRawKeySigningAttributes())
                    .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(timestampingRequest);

            // then
            assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
            assertThat(signingProfileRepository.findByName(timestampingRequest.getName())).isEmpty();
        }

        @Test
        void refusesTimestampingProfile_whenKeyIsBoundToRawProfile() throws Exception {
            // given — defaultManagedStaticKeySigningProfile, a raw profile, signs with the key of a second certificate
            Certificate timestampingCertificateOnTheKey = testCertificateAuthority
                    .createTrustedCa("CN=TSA on the raw key Root")
                    .issueTimestampingCertificate(rawSigningKeyPair, "CN=TSA on the raw key");
            assertThat(loadKeyUuid(timestampingCertificateOnTheKey))
                    .isEqualTo(loadKeyUuid(defaultRawSigningCertificate));
            SigningProfileRequestDto timestampingRequest = aSigningProfileRequest()
                    .withName("timestamping-on-the-raw-key")
                    .withStaticKeyManagedSigning(timestampingCertificateOnTheKey.getUuid(),
                            buildRawKeySigningAttributes())
                    .withTimestamping(aTimestampingWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .build())
                    .build();

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(timestampingRequest);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, raw digests for Signing Profile(s)")
                    .hasMessageContaining(defaultManagedStaticKeySigningProfile.getName());
            assertThat(signingProfileRepository.findByName(timestampingRequest.getName())).isEmpty();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private SigningProfileDto createManagedContentProfile(String name, UUID certificateUuid)
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            return signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName(name)
                            .withStaticKeyManagedSigning(certificateUuid)
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
        }

        private UUID loadKeyUuid(Certificate certificate) {
            return certificateRepository
                    .findByUuid(SecuredUUID.fromUUID(certificate.getUuid()))
                    .orElseThrow()
                    .getKeyUuid();
        }

        private UUID loadLatestCertificateUuid(SigningProfileDto profile) {
            return signingProfileVersionRepository
                    .findLatestByProfileUuid(UUID.fromString(profile.getUuid()))
                    .orElseThrow()
                    .getCertificateUuid();
        }

        private Certificate issueMlDsa65SigningCertificate() throws Exception {
            KeyPair mlDsaKeyPair = CertificateGeneratorHelper
                    .generateKeyPair(KeyAlgorithm.MLDSA, MLDSAParameterSpec.ml_dsa_65);
            createTokenKey(mlDsaKeyPair, KeyAlgorithm.MLDSA, "ml-dsa-65-signing-key");
            return testCertificateAuthority
                    .createTrustedCa("CN=ML-DSA Root")
                    .issueSigningCertificate(mlDsaKeyPair, "CN=ML-DSA Signing");
        }
    }

    @Nested
    class DeleteTests {

        @Test
        void removesEntityFromDatabase() throws NotFoundException {
            // given: savedProfile from setUp
            SecuredUUID savedProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());

            // when
            signingProfileService.deleteSigningProfile(savedProfileUuid);

            // then
            Executable getDeletedProfile = () -> signingProfileService.getSigningProfile(savedProfileUuid, null);
            assertThrows(NotFoundException.class, getDeletedProfile);
        }

        @Test
        void usedAsDefaultInTspProfile_throwsValidationExceptionWithTspName()
                throws AlreadyExistException, AttributeException, NotFoundException {
            // given: a TSP profile that references a signing profile as its default
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            tspProfileService
                    .createTspProfile(aTspProfileRequest()
                            .withName("expected-tsp-name")
                            .withDefaultSigningProfile(timestampingProfileUuid.getValue())
                            .build(), BASE_URL);

            // when: delete the signing profile
            Executable deleteProfile = () -> signingProfileService.deleteSigningProfile(timestampingProfileUuid);

            // then: an exception is thrown, an error message names the blocking TSP profile, and profile is not removed
            ValidationException ex = assertThrows(ValidationException.class, deleteProfile);
            String message = firstErrorMessage(ex);
            assertTrue(message.contains("expected-tsp-name"),
                    "Error message should contain the TSP profile name, got: " + message);
            assertDoesNotThrow(() -> signingProfileService.getSigningProfile(timestampingProfileUuid, null),
                    "Profile must still exist after failed delete");
        }

        @Test
        void withSigningRecords_throwsValidationException() {
            // given: a signing profile that has a signing record
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
            createSigningRecordFor(defaultDelegatedSigningProfile);

            // when: delete the signing profile
            Executable deleteProfile = () -> signingProfileService.deleteSigningProfile(profileUuid);

            // then: delete is rejected and the profile is left intact
            ValidationException ex = assertThrows(ValidationException.class, deleteProfile);
            String message = firstErrorMessage(ex);
            assertTrue(message.contains("default-delegated-signing-profile"),
                    "Error message should contain the signing profile");
            assertTrue(message.contains("it has signing records"),
                    "Error message should contain information about existing signing records");
            assertDoesNotThrow(() -> signingProfileService.getSigningProfile(profileUuid, null),
                    "Profile must still exist after failed delete");
        }

        @Test
        void refusesDeletion_whenAProfileNamesItAsTheTimestampSource() throws Exception {
            // given: a content-signing profile naming the timestamping profile as its timestamp source
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            ContentSigningFormattingMock formattingMock = connectorMockFactory.startContentSigningFormatting();
            try {
                ConnectorDetailDto connector = registerTimestampedRungConnector(formattingMock,
                        "content-signing-formatting-timestamped-rung");
                createProfileNamingTimestampSource("expected-content-signing-name", connector,
                        timestampingProfileUuid.getValue());

                // when
                ThrowableAssert.ThrowingCallable deleteProfile = () -> signingProfileService
                        .deleteSigningProfile(timestampingProfileUuid);

                // then: the reference is explained rather than surfacing as a constraint violation
                assertThatThrownBy(deleteProfile)
                        .isInstanceOfSatisfying(ValidationException.class,
                                thrown -> assertThat(firstErrorMessage(thrown))
                                        .contains("expected-content-signing-name", "timestamp source")
                                        .contains("Repoint them, or set their level to SIGNED")
                                        .doesNotContain("superseded version(s)"));
            } finally {
                formattingMock.stop();
            }
        }

        /**
         * Superseded version rows are retained and the foreign key spans every version, so the guard reports the
         * reference a repointed profile still holds in its history rather than letting the delete look available.
         */
        @Test
        void refusesDeletion_whenOnlyASupersededVersionReferencesTheTimestampSource() throws Exception {
            // given: a profile repointed away from the timestamp source in a new version
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            ContentSigningFormattingMock formattingMock = connectorMockFactory.startContentSigningFormatting();
            try {
                ConnectorDetailDto connector = registerTimestampedRungConnector(formattingMock,
                        "content-signing-formatting-repointed");
                SigningProfileDto referencing = createProfileNamingTimestampSource("repointed-content-signing-profile",
                        connector, timestampingProfileUuid.getValue());
                // A signing record on the current version is what makes the next save bump rather than overwrite.
                createSigningRecordFor(referencing);
                signingProfileService
                        .updateSigningProfile(SecuredUUID.fromString(referencing.getUuid()),
                                aSigningProfileRequest()
                                        .withName(referencing.getName())
                                        .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                        .withContentSigning(aContentSigningWorkflow()
                                                .withSignatureFormattingConnector(UUID.fromString(connector.getUuid()))
                                                .withFamily(SignatureFamilyFixtures.PADES)
                                                .withLevel(SignatureLevel.SIGNED)
                                                .build())
                                        .build());

                // when
                ThrowableAssert.ThrowingCallable deleteProfile = () -> signingProfileService
                        .deleteSigningProfile(timestampingProfileUuid);

                // then
                assertThatThrownBy(deleteProfile)
                        .isInstanceOfSatisfying(ValidationException.class,
                                thrown -> assertThat(firstErrorMessage(thrown))
                                        .contains("repointed-content-signing-profile")
                                        .contains("only in superseded version(s)")
                                        .contains("deleting the referencing profile")
                                        .contains("deleting its signing records")
                                        .doesNotContain("Repoint them"));
            } finally {
                formattingMock.stop();
            }
        }

        /**
         * The two buckets carry different remedies, so a timestamp source held live by one profile and only
         * historically by another has to report both rather than collapsing every name into one list.
         */
        @Test
        void reportsEachRemedy_whenLiveAndSupersededVersionsReferenceTheTimestampSource() throws Exception {
            // given: one profile still naming the timestamp source, one repointed away from it in a new version
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            ContentSigningFormattingMock formattingMock = connectorMockFactory.startContentSigningFormatting();
            try {
                ConnectorDetailDto connector = registerTimestampedRungConnector(formattingMock,
                        "content-signing-formatting-both-buckets");
                createProfileNamingTimestampSource("live-reference-profile", connector,
                        timestampingProfileUuid.getValue());
                SigningProfileDto repointed = createProfileNamingTimestampSource("history-only-profile", connector,
                        timestampingProfileUuid.getValue());
                // A signing record on the current version is what makes the next save bump rather than overwrite.
                createSigningRecordFor(repointed);
                signingProfileService
                        .updateSigningProfile(SecuredUUID.fromString(repointed.getUuid()),
                                aSigningProfileRequest()
                                        .withName(repointed.getName())
                                        .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                        .withContentSigning(aContentSigningWorkflow()
                                                .withSignatureFormattingConnector(UUID.fromString(connector.getUuid()))
                                                .withFamily(SignatureFamilyFixtures.PADES)
                                                .withLevel(SignatureLevel.SIGNED)
                                                .build())
                                        .build());

                // when
                ThrowableAssert.ThrowingCallable deleteProfile = () -> signingProfileService
                        .deleteSigningProfile(timestampingProfileUuid);

                // then: each name sits under the remedy that applies to it, in that order
                assertThatThrownBy(deleteProfile)
                        .isInstanceOfSatisfying(ValidationException.class,
                                thrown -> assertThat(firstErrorMessage(thrown))
                                        .containsSubsequence("live-reference-profile",
                                                "Repoint them, or set their level to SIGNED",
                                                "only in superseded version(s)", "history-only-profile"));
            } finally {
                formattingMock.stop();
            }
        }

        @Nested
        class BulkDelete {

            @Test
            void removesAllEntities() {
                // given: an existing signing profiles
                SecuredUUID firstUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                SecuredUUID secondUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkDeleteSigningProfiles(List.of(firstUuid, secondUuid));

                // then
                assertNotNull(messages);
                assertTrue(messages.isEmpty(), "Expected no errors but got: " + messages);
                assertThrows(NotFoundException.class, () -> signingProfileService.getSigningProfile(firstUuid, null));
                assertThrows(NotFoundException.class, () -> signingProfileService.getSigningProfile(secondUuid, null));
            }

            @Test
            void withSigningRecords_returnsErrorAndLeavesBlockedProfileIntact() {
                // given: the blocked signing profile has a signing record; the second has none
                createSigningRecordFor(defaultDelegatedSigningProfile);
                SecuredUUID blockedProfileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                SecuredUUID notBlockedProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkDeleteSigningProfiles(List.of(blockedProfileUuid, notBlockedProfileUuid));

                // then: defaultDelegatedSigningProfile blocked due to signing record, second deleted
                assertFalse(messages.isEmpty());
                assertTrue(messages.stream().anyMatch(m -> blockedProfileUuid.toString().equals(m.getUuid())));

                // and then: a blocked signing profile must still exist
                assertDoesNotThrow(() -> signingProfileService.getSigningProfile(blockedProfileUuid, null),
                        "Blocked profile must still exist");

                // and then: the second profile must be deleted
                assertThrows(NotFoundException.class,
                        () -> signingProfileService.getSigningProfile(notBlockedProfileUuid, null));
            }

            @Test
            void emptyList_returnsEmptyMessages() {
                // given: an empty list of UUIDs

                // when
                List<BulkActionMessageDto> messages = signingProfileService.bulkDeleteSigningProfiles(List.of());

                // then
                assertNotNull(messages);
                assertTrue(messages.isEmpty(), "Bulk delete of empty list should return no error messages");
            }

            @Test
            void withNonExistentUuid_silentlyIgnoresUnknown() {
                // given: a list with one unknown UUID and one valid UUID
                SecuredUUID knownProfileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                SecuredUUID unknownProfileUuid = SecuredUUID.fromString("00000000-0000-0000-0000-000000000099");

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkDeleteSigningProfiles(List.of(unknownProfileUuid, knownProfileUuid));

                // then
                assertFalse(messages.isEmpty(), "An error message should be returned for the non-existent UUID");
                assertTrue(messages.stream().anyMatch(m -> unknownProfileUuid.toString().equals(m.getUuid())));
                assertThrows(NotFoundException.class,
                        () -> signingProfileService.getSigningProfile(knownProfileUuid, null));
            }

            @Test
            void withTspProfileDependency_returnsErrorAndLeavesBlockedProfileIntact()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given: defaultTimestampingProfile is the default of a TSP profile (blocked), plus an unblocked second
                // profile
                SecuredUUID blockedUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
                tspProfileService
                        .createTspProfile(aTspProfileRequest()
                                .withName("blocking-tsp")
                                .withDefaultSigningProfile(UUID.fromString(defaultTimestampingProfile.getUuid()))
                                .build(), BASE_URL);
                SigningProfileDto second = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("unblocked-profile")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withRawSigning()
                                .build());
                SecuredUUID secondUuid = SecuredUUID.fromString(second.getUuid());

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkDeleteSigningProfiles(List.of(blockedUuid, secondUuid));

                // then: defaultTimestampingProfile blocked due to TSP dependency, second deleted
                assertFalse(messages.isEmpty(), "Expected an error message for the blocked profile");
                assertTrue(messages.stream().anyMatch(m -> defaultTimestampingProfile.getUuid().equals(m.getUuid())),
                        "Error message should reference the blocked profile UUID");
                assertDoesNotThrow(() -> signingProfileService.getSigningProfile(blockedUuid, null),
                        "Blocked profile must still exist");
                assertThrows(NotFoundException.class, () -> signingProfileService.getSigningProfile(secondUuid, null),
                        "Unblocked profile must be deleted");
            }
        }

        @Nested
        class EnableDisable {

            @Test
            void enable_afterCreate_persistsState()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given: a newly created profile (disabled by default)
                SigningProfileDto dto = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("profile-to-enable")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withRawSigning()
                                .build());
                assertFalse(dto.isEnabled(), "Profiles must be created in a disabled state");
                SecuredUUID profileUuid = SecuredUUID.fromString(dto.getUuid());

                // when
                signingProfileService.enableSigningProfile(profileUuid);

                // then
                assertTrue(signingProfileService.getSigningProfile(profileUuid, null).isEnabled());
            }

            @Test
            void enable_alreadyEnabled_isIdempotent() throws NotFoundException {
                // given: profile already enabled
                SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                signingProfileService.enableSigningProfile(profileUuid);

                // when: enable again — should be idempotent
                signingProfileService.enableSigningProfile(profileUuid);

                // then
                assertTrue(signingProfileService.getSigningProfile(profileUuid, null).isEnabled(),
                        "Profile should remain enabled after enabling an already-enabled profile");
            }

            @Test
            void disable_setsEnabledFalse() throws NotFoundException {
                // given: profile forced to enabled state
                SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                signingProfileService.enableSigningProfile(profileUuid);

                // when
                signingProfileService.disableSigningProfile(profileUuid);

                // then
                assertFalse(signingProfileService.getSigningProfile(profileUuid, null).isEnabled());
            }

            @Test
            void disable_alreadyDisabled_isIdempotent() throws NotFoundException {
                // given: defaultDelegatedSigningProfile is already disabled (enabled = false from setUp)
                SecuredUUID profileUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                assertFalse(defaultDelegatedSigningProfile.isEnabled());

                // when: disable again — should be idempotent
                signingProfileService.disableSigningProfile(profileUuid);

                // then
                assertFalse(signingProfileService.getSigningProfile(profileUuid, null).isEnabled(),
                        "Profile should remain disabled after disabling an already-disabled profile");
            }

            @Test
            void enablesEveryListedProfile_whenBulkEnabling() throws Exception {
                // given: three profiles from setUp that it leaves disabled
                SecuredUUID firstUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                SecuredUUID secondUuid = SecuredUUID.fromString(defaultRawSigningProfile.getUuid());
                SecuredUUID thirdUuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());

                assertThat(signingProfileService.getSigningProfile(firstUuid, null).isEnabled()).isFalse();
                assertThat(signingProfileService.getSigningProfile(secondUuid, null).isEnabled()).isFalse();
                assertThat(signingProfileService.getSigningProfile(thirdUuid, null).isEnabled()).isFalse();

                // when
                signingProfileService.bulkEnableSigningProfiles(List.of(firstUuid, secondUuid, thirdUuid));

                // then
                assertThat(signingProfileService.getSigningProfile(firstUuid, null).isEnabled()).isTrue();
                assertThat(signingProfileService.getSigningProfile(secondUuid, null).isEnabled()).isTrue();
                assertThat(signingProfileService.getSigningProfile(thirdUuid, null).isEnabled()).isTrue();
            }

            @Test
            void bulkDisable_multipleProfiles() throws NotFoundException {
                // given: two additional enabled profiles
                SecuredUUID firstUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                SecuredUUID secondUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
                SecuredUUID thirdUuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());
                signingProfileService.bulkEnableSigningProfiles(List.of(firstUuid, secondUuid, thirdUuid));

                // when
                signingProfileService.bulkDisableSigningProfiles(List.of(secondUuid, thirdUuid));

                // then
                assertTrue(signingProfileService.getSigningProfile(firstUuid, null).isEnabled());
                assertFalse(signingProfileService.getSigningProfile(secondUuid, null).isEnabled());
                assertFalse(signingProfileService.getSigningProfile(thirdUuid, null).isEnabled());
            }

            @Test
            void bulkEnable_withNonExistentUuid_silentlyIgnores() throws NotFoundException {
                // given: a list with one unknown UUID and defaultDelegatedSigningProfile
                SecuredUUID unknownUuid = SecuredUUID.fromString("00000000-0000-0000-0000-000000000099");
                SecuredUUID knownUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkEnableSigningProfiles(List.of(unknownUuid, knownUuid));

                // then: the unknown UUID surfaces as an error; the known profile is still enabled
                assertFalse(messages.isEmpty(), "An error message should be returned for the non-existent UUID");
                assertTrue(messages.stream().anyMatch(m -> unknownUuid.toString().equals(m.getUuid())));
                assertTrue(signingProfileService.getSigningProfile(knownUuid, null).isEnabled(),
                        "The known profile should be enabled even when the list contains an unknown UUID");
            }

            @Test
            void bulkDisable_withNonExistentUuid_silentlyIgnores() throws NotFoundException {
                // given: defaultDelegatedSigningProfile forced to enabled state, and one unknown UUID in the list
                SecuredUUID knownUuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());
                signingProfileService.enableSigningProfile(knownUuid);
                SecuredUUID unknownUuid = SecuredUUID.fromString("00000000-0000-0000-0000-000000000099");

                // when
                List<BulkActionMessageDto> messages = signingProfileService
                        .bulkDisableSigningProfiles(List.of(unknownUuid, knownUuid));

                // then
                assertFalse(messages.isEmpty(), "An error message should be returned for the non-existent UUID");
                assertTrue(messages.stream().anyMatch(m -> unknownUuid.toString().equals(m.getUuid())));
                assertFalse(signingProfileService.getSigningProfile(knownUuid, null).isEnabled(),
                        "The known profile should be disabled even when the list contains an unknown UUID");
            }

        }
    }

    @Nested
    class TspProtocol {

        @Test
        void activate_setsLinkOnSigningProfile() throws AlreadyExistException, AttributeException, NotFoundException {
            // given: a TIMESTAMPING signing profile and a TSP profile
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            TspProfileDto tsp = tspProfileService
                    .createTspProfile(aTspProfileRequest().withName("test-tsp-profile").build(), BASE_URL);
            SecuredUUID tspUuid = SecuredUUID.fromString(tsp.getUuid());

            // when
            TspActivationDetailDto activationDto = signingProfileService
                    .activateTsp(timestampingProfileUuid, tspUuid, BASE_URL);

            // then
            assertTrue(activationDto.isAvailable());
            assertNotNull(activationDto.getSigningUrl());
            assertTrue(signingProfileService
                    .getSigningProfile(timestampingProfileUuid, null)
                    .getEnabledProtocols()
                    .contains(SigningProtocol.TSP));
        }

        @Test
        void activate_tspProfileNotFound_throwsNotFoundException() {
            // given: a signing profile, and a TSP UUID that does not exist
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            SecuredUUID nonExistentTspUuid = SecuredUUID.fromString("00000000-0000-0000-0000-000000000002");

            // when
            Executable activate = () -> signingProfileService
                    .activateTsp(timestampingProfileUuid, nonExistentTspUuid, BASE_URL);

            // then
            assertThrows(NotFoundException.class, activate);
        }

        @Test
        void activate_replacesExistingLink() throws AlreadyExistException, AttributeException, NotFoundException {
            // given: a signing profile linked to tsp1
            SecuredUUID timestampingProfileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            TspProfileDto tsp1 = tspProfileService
                    .createTspProfile(aTspProfileRequest().withName("tsp-profile-1").build(), BASE_URL);
            TspProfileDto tsp2 = tspProfileService
                    .createTspProfile(aTspProfileRequest().withName("tsp-profile-2").build(), BASE_URL);
            SecuredUUID tsp1Uuid = SecuredUUID.fromString(tsp1.getUuid());
            SecuredUUID tsp2Uuid = SecuredUUID.fromString(tsp2.getUuid());
            signingProfileService.activateTsp(timestampingProfileUuid, tsp1Uuid, BASE_URL);

            // when: replace with tsp2
            signingProfileService.activateTsp(timestampingProfileUuid, tsp2Uuid, BASE_URL);

            // then: tsp2 is the active TSP (signing URL references its UUID, not tsp1's)
            assertTrue(
                    signingProfileService
                            .getSigningProfile(timestampingProfileUuid, null)
                            .getEnabledProtocols()
                            .contains(SigningProtocol.TSP),
                    "TSP should remain active after replacing the linked TSP profile");
        }

        @Test
        void activate_rawWorkflow_throwsValidationException() {
            // given: a signing profile with RAW_SIGNING workflow (does not support TSP)
            SecuredUUID rawSingingProfileUuid = SecuredUUID.fromString(defaultRawSigningProfile.getUuid());
            SecuredUUID tspUuid = SecuredUUID.fromString(defaultTspProtocol.getUuid());

            // when
            Executable activate = () -> signingProfileService.activateTsp(rawSingingProfileUuid, tspUuid, BASE_URL);

            // then
            assertThrows(ValidationException.class, activate);
        }

        @Test
        void activate_contentSigningWorkflow_throwsValidationException() {
            // given: a signing profile with CONTENT_SIGNING workflow (does not support TSP)
            SecuredUUID contentSigningProfileUuid = SecuredUUID.fromString(defaultContentSigningProfile.getUuid());
            SecuredUUID tspUuid = SecuredUUID.fromString(defaultTspProtocol.getUuid());

            // when
            Executable activate = () -> signingProfileService.activateTsp(contentSigningProfileUuid, tspUuid, BASE_URL);

            // then
            assertThrows(ValidationException.class, activate);
        }

        @Test
        void deactivate_removesFromEnabledProtocols() throws NotFoundException {
            // given: a TIMESTAMPING signing profile linked to a TSP profile
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            signingProfileService
                    .activateTsp(profileUuid, SecuredUUID.fromString(defaultTspProtocol.getUuid()), BASE_URL);
            assertTrue(signingProfileService
                    .getSigningProfile(profileUuid, null)
                    .getEnabledProtocols()
                    .contains(SigningProtocol.TSP));

            // when
            signingProfileService.deactivateTsp(profileUuid);

            // then: TSP is no longer in enabled protocols
            assertFalse(
                    signingProfileService
                            .getSigningProfile(profileUuid, null)
                            .getEnabledProtocols()
                            .contains(SigningProtocol.TSP),
                    "TSP should be removed from enabledProtocols after deactivation");
        }

        @Test
        void deactivate_noLinkExists_isIdempotent() throws NotFoundException {
            // given: signing profile has no TSP link
            SecuredUUID profileUuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            assertFalse(defaultTimestampingProfile.getEnabledProtocols().contains(SigningProtocol.TSP));

            // when
            Executable deactivate = () -> signingProfileService.deactivateTsp(profileUuid);

            assertDoesNotThrow(deactivate, "deactivateTsp must not throw when no TSP is currently linked");
            SigningProfileDto updatedProfile = signingProfileService.getSigningProfile(profileUuid, null);
            assertFalse(updatedProfile.getEnabledProtocols().contains(SigningProtocol.TSP),
                    "TSP should still be absent after a no-op deactivation");
        }

        @Test
        void dropsTsp_whenUpdatingActivatedTimestampingProfileToContentSigning() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());
            signingProfileService.activateTsp(uuid, SecuredUUID.fromString(defaultTspProtocol.getUuid()), BASE_URL);
            SigningProfileRequestDto toContentSigning = aSigningProfileRequestFromExistingProfile(
                    defaultTimestampingProfile)
                    .withDelegatedSigning(signerConnector.getUuid())
                    .withDelegatedContentSigning()
                    .build();

            // when
            SigningProfileDto updated = signingProfileService.updateSigningProfile(uuid, toContentSigning);

            // then
            assertThat(updated.getEnabledProtocols()).isEmpty();
            assertThat(signingProfileService.getSigningProfile(uuid, null).getEnabledProtocols()).isEmpty();
            assertThat(signingProfileRepository.findByUuid(uuid).orElseThrow().getTspProfileUuid()).isNull();
        }
    }

    // ── IlmNativeProtocol ─────────────────────────────────────────────────────

    @Nested
    class IlmNativeProtocol {

        @Test
        void addsIlmNative_whenActivatingManagedContentProfile() throws Exception {
            // given — a managed profile, since a delegated content-signing profile is refused
            SigningProfileDto managedContent = createManagedContentProfile("managed-content-signing-profile");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());

            // when
            signingProfileService.activateIlmNative(uuid);

            // then
            assertThat(readEnabledProtocols(uuid)).contains(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void addsIlmNative_whenActivatingManagedRawProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());

            // when
            signingProfileService.activateIlmNative(uuid);

            // then
            assertThat(readEnabledProtocols(uuid)).contains(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void throwsValidation_whenActivatingDelegatedContentProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultContentSigningProfile.getUuid());

            // when
            ThrowableAssert.ThrowingCallable activate = () -> signingProfileService.activateIlmNative(uuid);

            // then
            assertThatThrownBy(activate).isInstanceOf(ValidationException.class);
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void throwsValidation_whenActivatingDelegatedRawProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultDelegatedSigningProfile.getUuid());

            // when
            ThrowableAssert.ThrowingCallable activate = () -> signingProfileService.activateIlmNative(uuid);

            // then
            assertThatThrownBy(activate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Signing profile 'default-delegated-signing-profile' uses delegated signing; "
                            + "ILM_NATIVE needs a key ILM signs with.");
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void throwsValidation_whenActivatingTimestampingProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultTimestampingProfile.getUuid());

            // when
            ThrowableAssert.ThrowingCallable activate = () -> signingProfileService.activateIlmNative(uuid);

            // then
            assertThatThrownBy(activate).isInstanceOf(ValidationException.class);
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void throwsNotFound_whenActivatingUnknownProfile() {
            // given
            SecuredUUID unknown = SecuredUUID.fromString("00000000-0000-0000-0000-000000000003");

            // when
            ThrowableAssert.ThrowingCallable activate = () -> signingProfileService.activateIlmNative(unknown);

            // then
            assertThatThrownBy(activate).isInstanceOf(NotFoundException.class);
        }

        @Test
        void removesIlmNative_whenDeactivatingActivatedProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());
            signingProfileService.activateIlmNative(uuid);

            // when
            signingProfileService.deactivateIlmNative(uuid);

            // then
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void leavesIlmNativeOff_whenDeactivatingInactiveProfile() throws Exception {
            // given
            SecuredUUID uuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());

            // when
            Throwable failure = catchThrowable(() -> signingProfileService.deactivateIlmNative(uuid));

            // then
            assertThat(failure).isNull();
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void listsIlmNativeInCachedModel_whenActivating() throws Exception {
            // given — a managed content-signing profile whose model is cached without ILM_NATIVE
            SigningProfileDto managedContent = createManagedContentProfile("cached-managed-content");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            String profileName = managedContent.getName();
            assertThat(readCachedModelProtocols(profileName)).doesNotContain(SigningProtocol.ILM_NATIVE);

            // when
            signingProfileService.activateIlmNative(uuid);

            // then
            assertThat(readCachedModelProtocols(profileName)).contains(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void dropsIlmNativeFromCachedModel_whenDeactivating() throws Exception {
            // given — an activated managed content-signing profile whose model is cached with ILM_NATIVE
            SigningProfileDto managedContent = createManagedContentProfile("cached-activated-content");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            String profileName = managedContent.getName();
            signingProfileService.activateIlmNative(uuid);
            assertThat(readCachedModelProtocols(profileName)).contains(SigningProtocol.ILM_NATIVE);

            // when
            signingProfileService.deactivateIlmNative(uuid);

            // then
            assertThat(readCachedModelProtocols(profileName)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void dropsIlmNative_whenUpdatingActivatedContentProfileToTimestamping() throws Exception {
            // given
            SigningProfileDto managedContent = createManagedContentProfile("content-to-timestamping");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            signingProfileService.activateIlmNative(uuid);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(uuid,
                            aSigningProfileRequestFromExistingProfile(managedContent)
                                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                                    .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build());

            // then
            assertThat(updated.getEnabledProtocols()).isEmpty();
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void dropsIlmNative_whenUpdatingActivatedManagedContentProfileToDelegated() throws Exception {
            // given
            SigningProfileDto managedContent = createManagedContentProfile("managed-to-delegated-content");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            signingProfileService.activateIlmNative(uuid);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(uuid,
                            aSigningProfileRequestFromExistingProfile(managedContent)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .withDelegatedContentSigning()
                                    .build());

            // then
            assertThat(updated.getEnabledProtocols()).isEmpty();
            assertThat(readEnabledProtocols(uuid)).doesNotContain(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void keepsIlmNative_whenUpdateKeepsManagedContentProfile() throws Exception {
            // given
            SigningProfileDto managedContent = createManagedContentProfile("managed-content-kept");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            signingProfileService.activateIlmNative(uuid);

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(uuid,
                            aSigningProfileRequestFromExistingProfile(managedContent)
                                    .withDescription("still a managed content-signing profile")
                                    .build());

            // then
            assertThat(updated.getEnabledProtocols()).contains(SigningProtocol.ILM_NATIVE);
            assertThat(readEnabledProtocols(uuid)).contains(SigningProtocol.ILM_NATIVE);
        }

        @Test
        void keepsIlmNativeDeactivated_whenAConcurrentEnableReadTheProfileFirst() throws Exception {
            // given — an activated profile that is still disabled
            SecuredUUID uuid = SecuredUUID.fromString(defaultManagedStaticKeySigningProfile.getUuid());
            signingProfileService.activateIlmNative(uuid);
            var enable = new TransactionTemplate(transactionManager);

            // when — an enable that read the profile before a deactivation committed saves it afterwards
            enable.executeWithoutResult(status -> {
                SigningProfile readBeforeDeactivation = signingProfileRepository.findByUuid(uuid).orElseThrow();
                deactivateInItsOwnTransaction(uuid);
                readBeforeDeactivation.setEnabled(true);
                signingProfileRepository.save(readBeforeDeactivation);
            });

            // then
            SigningProfile stored = signingProfileRepository.findByUuid(uuid).orElseThrow();
            assertThat(stored.isIlmNativeEnabled()).isFalse();
            assertThat(stored.isEnabled()).isTrue();
        }

        @Test
        void resolvesUpdatedVersion_whenUpdateCommitsBetweenRecordCheckAndModelLoad() throws Exception {
            // given — an enabled ILM_NATIVE profile whose version has a signing record, so an update bumps it
            SigningProfileDto managedContent = createManagedContentProfile("updated-while-resolving");
            SecuredUUID uuid = SecuredUUID.fromString(managedContent.getUuid());
            signingProfileService.activateIlmNative(uuid);
            signingProfileService.enableSigningProfile(uuid);
            createSigningRecordFor(managedContent);
            int bumpedVersion = managedContent.getVersion() + 1;
            IlmNativeProfileResolver resolver = buildResolverUpdatingBeforeModelLoad(managedContent);

            // when
            SigningProfileModel<?, ?> resolved = runInARequest(
                    () -> resolver.resolve(uuid.getValue(), NativeOperation.SIGN_DOCUMENT));

            // then
            assertThat(resolved.version()).isEqualTo(bumpedVersion);
        }

        @Test
        void refusesIlmNativeActivation_whenRawProfileKeyAlsoSignsForAnotherWorkflow() {
            // given — a raw profile on the certificate of defaultTimestampingProfile, which a save refuses
            SigningProfile rawProfile = seedRawProfile("raw-on-the-tsa-certificate", defaultTimestampingCertificate);
            SecuredUUID uuid = SecuredUUID.fromUUID(rawProfile.getUuid());

            // when
            ThrowableAssert.ThrowingCallable activate = () -> signingProfileService.activateIlmNative(uuid);

            // then
            assertThatThrownBy(activate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("signs, or has signed, for Signing Profile(s) of another workflow")
                    .hasMessageContaining(defaultTimestampingProfile.getName());
            assertThat(signingProfileRepository.findByUuid(uuid).orElseThrow().isIlmNativeEnabled()).isFalse();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        /**
         * Saves the profile through the repositories, since a profile save refuses a key another workflow signs with.
         */
        private SigningProfile seedRawProfile(String name, Certificate certificate) {
            var rawProfile = new SigningProfile();
            rawProfile.setName(name);
            rawProfile.setSigningScheme(SigningScheme.MANAGED);
            rawProfile.setWorkflowType(SigningWorkflowType.RAW_SIGNING);
            SigningProfile saved = signingProfileRepository.save(rawProfile);
            var version = new SigningProfileVersion();
            version.setSigningProfile(saved);
            version.setVersion(saved.getLatestVersion());
            version.setSigningScheme(SigningScheme.MANAGED);
            version.setManagedSigningType(ManagedSigningType.STATIC_KEY);
            version.setWorkflowType(SigningWorkflowType.RAW_SIGNING);
            version.setCertificate(certificate);
            signingProfileVersionRepository.save(version);
            return saved;
        }

        private SigningProfileDto createManagedContentProfile(String name)
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            return signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName(name)
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
        }

        private List<SigningProtocol> readEnabledProtocols(SecuredUUID uuid) throws NotFoundException {
            return signingProfileService.getSigningProfile(uuid, null).getEnabledProtocols();
        }

        private List<SigningProtocol> readCachedModelProtocols(String name) throws NotFoundException {
            return signingProfileInternalService.getSigningProfileModel(name).enabledProtocols();
        }

        private void deactivateInItsOwnTransaction(SecuredUUID uuid) {
            TransactionTemplate deactivation = new TransactionTemplate(transactionManager);
            deactivation.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
            deactivation.executeWithoutResult(status -> {
                try {
                    signingProfileService.deactivateIlmNative(uuid);
                } catch (NotFoundException e) {
                    throw new IllegalStateException(e);
                }
            });
        }

        /**
         * Builds a resolver on the real repository whose model loader, once asked for the model, first lets another
         * request commit an update of the profile and then loads the model through the real service.
         */
        private IlmNativeProfileResolver buildResolverUpdatingBeforeModelLoad(SigningProfileDto profile)
                throws NotFoundException {
            var modelLoader = mock(SigningProfileInternalService.class);
            when(modelLoader.loadSigningProfileModel(profile.getName())).thenAnswer(invocation -> {
                updateInAnotherRequest(profile);
                return signingProfileInternalService.loadSigningProfileModel(profile.getName());
            });
            return new IlmNativeProfileResolver(signingProfileRepository, modelLoader);
        }

        /**
         * Commits an update that changes nothing but the version on EntityManagers of its own, as a concurrent request
         * does: the request's EntityManager is unbound for its duration, so it cannot learn of the change.
         */
        private void updateInAnotherRequest(SigningProfileDto profile) throws Exception {
            Object request = TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            try {
                signingProfileService
                        .updateSigningProfile(SecuredUUID.fromString(profile.getUuid()),
                                aSigningProfileRequestFromExistingProfile(profile).build());
            } finally {
                TransactionSynchronizationManager.bindResource(entityManagerFactory, request);
            }
        }

        /**
         * Runs the call with one EntityManager bound to the thread and no transaction around it, as an open-in-view
         * request does, so what the call reads stays managed there until it returns.
         */
        private <T> T runInARequest(Callable<T> call) throws Exception {
            EntityManager bound = entityManagerFactory.createEntityManager();
            TransactionSynchronizationManager.bindResource(entityManagerFactory, new EntityManagerHolder(bound));
            try {
                return call.call();
            } finally {
                TransactionSynchronizationManager.unbindResource(entityManagerFactory);
                bound.close();
            }
        }
    }

    /** A version 1 key's attributes, on content signing profiles: raw signing refuses a version 1 provider. */
    @Nested
    class SigningOpAttrs {

        @Test
        void storesTheSigningAttributes_whenStaticKeyProfileIsCreated() throws Exception {
            // given
            var signingAttrs = rsaSignatureAttributes()
                    .withScheme(RsaSignatureScheme.PKCS1_v1_5)
                    .withDigest(DigestAlgorithm.SHA_256)
                    .build();
            SigningProfileRequestDto request = aSigningProfileRequest()
                    .withName("static-key-with-sign-attrs")
                    .withDescription("Profile with signing operation attributes")
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(), signingAttrs)
                    .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                    .build();

            // when
            SigningProfileDto dto = signingProfileService.createSigningProfile(request);

            // then
            assertThat(dto.getSigningScheme()).isInstanceOfSatisfying(StaticKeyManagedSigningDto.class, scheme -> {
                List<ResponseAttribute> signAttrs = scheme.getSigningOperationAttributes();
                assertThat(signAttrs).as("exactly the RSA scheme and digest attributes").hasSize(2);
                assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME))
                        .isEqualTo(RsaSignatureScheme.PKCS1_v1_5.getCode());
                assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST))
                        .isEqualTo(DigestAlgorithm.SHA_256.getCode());
            });
            assertThat(signingProfileService.getSigningProfile(SecuredUUID.fromString(dto.getUuid()), null))
                    .isEqualTo(dto);
        }

        @Test
        void replacesTheSigningAttributes_whenStaticKeyProfileIsUpdated() throws Exception {
            // given — a static-key profile created with PKCS1_v1_5/SHA_256 signing attributes
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("static-key-update-sign-attrs")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                    rsaSignatureAttributes()
                                            .withScheme(RsaSignatureScheme.PKCS1_v1_5)
                                            .withDigest(DigestAlgorithm.SHA_256)
                                            .build())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(created.getUuid());

            // when — update to PSS/SHA_384
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                            rsaSignatureAttributes()
                                                    .withScheme(RsaSignatureScheme.PSS)
                                                    .withDigest(DigestAlgorithm.SHA_384)
                                                    .build())
                                    .build());

            // then
            assertThat(updated.getSigningScheme()).isInstanceOfSatisfying(StaticKeyManagedSigningDto.class, scheme -> {
                List<ResponseAttribute> signAttrs = scheme.getSigningOperationAttributes();
                assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME))
                        .as("RSA signature scheme")
                        .isEqualTo(RsaSignatureScheme.PSS.getCode());
                assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST))
                        .as("digest algorithm")
                        .isEqualTo(DigestAlgorithm.SHA_384.getCode());
            });
        }

        @Test
        void clearsTheSigningAttributes_whenTheSchemeLeavesTheStaticKey() throws Exception {
            // given — a STATIC_KEY profile with signing operation attributes
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("static-key-to-delegated")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                    rsaSignatureAttributes()
                                            .withScheme(RsaSignatureScheme.PKCS1_v1_5)
                                            .withDigest(DigestAlgorithm.SHA_256)
                                            .build())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(created.getUuid());

            // when — switch to DELEGATED
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .withDelegatedContentSigning()
                                    .build());

            // then
            assertThat(updated.getSigningScheme()).isInstanceOf(DelegatedSigningDto.class);
            assertThat(signingProfileService.getSigningProfile(profileUuid, null).getSigningScheme())
                    .isInstanceOf(DelegatedSigningDto.class);
            List<ResponseAttribute> remaining = attributeEngine
                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SIGNING_PROFILE, UUID.fromString(created.getUuid()))
                            .operation(AttributeOperation.SIGN)
                            .version(updated.getVersion())
                            .build());
            assertThat(remaining).as("SIGN rows left in the engine after the scheme left STATIC_KEY").isEmpty();
        }

        @Test
        void leavesNothingBehind_whenProfileIsDeleted() throws Exception {
            // given — a static-key profile with signing operation attributes
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("delete-clears-sign-attrs")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                    rsaSignatureAttributes()
                                            .withScheme(RsaSignatureScheme.PSS)
                                            .withDigest(DigestAlgorithm.SHA_256)
                                            .build())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(created.getUuid());

            // when
            signingProfileService.deleteSigningProfile(profileUuid);

            // then
            ThrowableAssert.ThrowingCallable fetchTheDeletedProfile = () -> signingProfileService
                    .getSigningProfile(profileUuid, null);
            assertThatThrownBy(fetchTheDeletedProfile).isInstanceOf(NotFoundException.class);
            List<ResponseAttribute> remaining = attributeEngine
                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SIGNING_PROFILE, UUID.fromString(created.getUuid()))
                            .operation(AttributeOperation.SIGN)
                            .version(1)
                            .build());
            assertThat(remaining).as("SIGN rows left in the engine after the profile was deleted").isEmpty();
        }

        @Test
        void returnsEachVersionsSigningAttributes_whenTheProfileHasTwoVersions() throws Exception {
            // given — v1 with PSS/SHA_256, signing record locks v1 so the next update bumps to v2
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("versioned-get-sign-attrs")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                    rsaSignatureAttributes()
                                            .withScheme(RsaSignatureScheme.PSS)
                                            .withDigest(DigestAlgorithm.SHA_256)
                                            .build())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());
            SecuredUUID profileUuid = SecuredUUID.fromString(created.getUuid());
            createSigningRecordFor(created);

            // when — bump to v2 with PKCS1_v1_5/SHA_384
            signingProfileService
                    .updateSigningProfile(profileUuid,
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid(),
                                            rsaSignatureAttributes()
                                                    .withScheme(RsaSignatureScheme.PKCS1_v1_5)
                                                    .withDigest(DigestAlgorithm.SHA_384)
                                                    .build())
                                    .build());

            // then
            assertThat(signingProfileService.getSigningProfile(profileUuid, 1).getSigningScheme())
                    .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class, scheme -> {
                        List<ResponseAttribute> signAttrs = scheme.getSigningOperationAttributes();
                        assertThat(
                                extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME))
                                .isEqualTo(RsaSignatureScheme.PSS.getCode());
                        assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST))
                                .isEqualTo(DigestAlgorithm.SHA_256.getCode());
                    });
            assertThat(signingProfileService.getSigningProfile(profileUuid, 2).getSigningScheme())
                    .isInstanceOfSatisfying(StaticKeyManagedSigningDto.class, scheme -> {
                        List<ResponseAttribute> signAttrs = scheme.getSigningOperationAttributes();
                        assertThat(
                                extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME))
                                .isEqualTo(RsaSignatureScheme.PKCS1_v1_5.getCode());
                        assertThat(extractStringAttrValue(signAttrs, RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST))
                                .isEqualTo(DigestAlgorithm.SHA_384.getCode());
                    });
            UUID profileUuidRaw = UUID.fromString(created.getUuid());
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SIGNING_PROFILE, profileUuidRaw)
                            .operation(AttributeOperation.SIGN)
                            .version(1)
                            .build()))
                    .as("SIGN rows of version 1")
                    .isNotEmpty();
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SIGNING_PROFILE, profileUuidRaw)
                            .operation(AttributeOperation.SIGN)
                            .version(2)
                            .build()))
                    .as("SIGN rows of version 2")
                    .isNotEmpty();
        }
    }

    @Nested
    class FormattingAttributes {

        @Test
        void readsDefinitionsFromTheAttributesInterface_whenSavingATimestampingProfile() throws Exception {
            // given
            UUID attrUuid = UUID.fromString("0000aaaa-1111-2222-3333-444444444444");
            String attrName = "data_timestampingPolicy";
            String savedValue = "policy-from-the-attributes-interface";
            timestampingFormattingMock.stubFormattingAttributeDefinition(attrUuid, attrName, true);
            int listingsBeforeSave = timestampingFormattingMock.attributeDefinitionListings();

            // when
            SigningProfileDto dto = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("timestamping-profile-with-formatting-attrs")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(attrUuid, attrName, savedValue)))
                                    .build())
                            .build());

            // then
            TimestampingWorkflowDto workflow = (TimestampingWorkflowDto) dto.getWorkflow();
            assertThat(extractStringAttrValue(workflow.getSignatureFormattingConnectorAttributes(), attrName))
                    .isEqualTo(savedValue);
            assertThat(timestampingFormattingMock.attributeDefinitionListings()).isEqualTo(listingsBeforeSave + 1);
        }

        @Test
        void persistsFormattingAttributes_whenCreatingAContentSigningProfile() throws Exception {
            // given: stub the content signing formatting to expose a single configurable attribute
            UUID attrUuid = UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
            String attrName = "data_testFormattingAttr";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName);

            // when
            SigningProfileDto dto = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("doc-profile-with-formatting-attrs")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(attrUuid, attrName, "testValue")))
                                    .build())
                            .build());

            // then: the attribute is returned in the DTO and its value matches what was sent
            assertThat(dto.getWorkflow()).isInstanceOfSatisfying(ContentSigningWorkflowDto.class, workflow -> {
                List<ResponseAttribute> attrs = workflow.getSignatureFormattingConnectorAttributes();
                assertThat(attrs).as("formatting attributes after create").isNotEmpty();
                assertThat(extractStringAttrValue(attrs, attrName)).isEqualTo("testValue");
            });
        }

        @Test
        void clearsOldFormattingAttributes_whenTheContentSigningConnectorChanges() throws Exception {
            // given: stub the existing content signing formatting connector with a specific attribute definition
            UUID attrUuid = UUID.fromString("11111111-2222-3333-4444-555555555556");
            String attrName = "data_formattingSwitchTest";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName);

            // and: a second content signing formatting connector (formattingB)
            ContentSigningFormattingMock formattingBMock = connectorMockFactory.startContentSigningFormatting();
            formattingBMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName);
            ConnectorDetailDto formattingBConnector = connectorService
                    .createConnector(aV2ConnectorRequest()
                            .withName("content-signing-formatting-b")
                            .withUrl(formattingBMock.getUrl())
                            .build());

            try {
                // and: a profile using formattingA (contentSigningFormattingConnector) with attribute "valueA"
                SigningProfileDto created = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("formatting-switch-test")
                                .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                .withContentSigning(aContentSigningWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                        .withFamily(SignatureFamilyFixtures.PADES)
                                        .withLevel(SignatureLevel.SIGNED)
                                        .withSignatureFormattingConnectorAttributes(
                                                List.of(aStringAttribute(attrUuid, attrName, "valueA")))
                                        .build())
                                .build());
                SecuredUUID profileUuid = SecuredUUID.fromString(created.getUuid());
                UUID profileUuidRaw = UUID.fromString(created.getUuid());

                // when: update to formattingB with attribute "valueB"
                signingProfileService
                        .updateSigningProfile(profileUuid,
                                aSigningProfileRequestFromExistingProfile(created)
                                        .withContentSigning(aContentSigningWorkflow()
                                                .withSignatureFormattingConnector(
                                                        UUID.fromString(formattingBConnector.getUuid()))
                                                .withFamily(SignatureFamilyFixtures.PADES)
                                                .withLevel(SignatureLevel.SIGNED)
                                                .withSignatureFormattingConnectorAttributes(
                                                        List.of(aStringAttribute(attrUuid, attrName, "valueB")))
                                                .build())
                                        .build());

                // then: formattingA's engine rows are gone (no stale attributes for the old connector)
                List<ResponseAttribute> oldAttrs = attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SIGNING_PROFILE, profileUuidRaw)
                                .connector(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                .operation(AttributeOperation.WORKFLOW_FORMATTING)
                                .version(1)
                                .build());
                assertThat(oldAttrs).as("attributes of the replaced formatting connector").isEmpty();

                // then: formattingB's attributes are stored with the correct value
                List<ResponseAttribute> newAttrs = attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SIGNING_PROFILE, profileUuidRaw)
                                .connector(UUID.fromString(formattingBConnector.getUuid()))
                                .operation(AttributeOperation.WORKFLOW_FORMATTING)
                                .version(1)
                                .build());
                assertThat(newAttrs).as("attributes of the new formatting connector").isNotEmpty();
                assertThat(extractStringAttrValue(newAttrs, attrName)).isEqualTo("valueB");
            } finally {
                formattingBMock.stop();
            }
        }

        @Test
        void removesFormattingAttributes_whenTheProfileIsDeleted() throws Exception {
            // given: a content signing profile with a formatting attribute
            UUID attrUuid = UUID.fromString("cccccccc-dddd-eeee-ffff-000000000001");
            String attrName = "data_deleteFormattingAttr";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName);

            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("delete-clears-formatting-attrs")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withSignatureFormattingConnectorAttributes(
                                            List.of(aStringAttribute(attrUuid, attrName, "toDelete")))
                                    .build())
                            .build());
            UUID profileUuid = UUID.fromString(created.getUuid());

            // when
            signingProfileService.deleteSigningProfile(SecuredUUID.fromUUID(profileUuid));

            // then: no stale engine rows remain for the deleted profile
            List<ResponseAttribute> remaining = attributeEngine
                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SIGNING_PROFILE, profileUuid)
                            .connector(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .operation(AttributeOperation.WORKFLOW_FORMATTING)
                            .version(1)
                            .build());
            assertThat(remaining).isEmpty();
        }

    }

    @Nested
    class FormattingAttributeValidation {

        @Test
        void create_contentSigning_requiredAttributeMissing_throwsValidationException() {
            // given: the formatting connector advertises a required attribute
            UUID attrUuid = UUID.fromString("00000000-dead-beef-0002-000000000001");
            String attrName = "req_content_attr";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName, true);

            // when: create a profile omitting the required attribute
            Executable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("content-missing-required-attr")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .build());

            // then
            assertThrows(ValidationException.class, create,
                    "createSigningProfile must reject a missing required formatting attribute");
        }

        @Test
        void rejectsTheProfile_whenNoFormattingConnectorIsNamed() {
            // given — an ILM-managed profile naming no signature formatting connector at all

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("content-signing-no-formatting-connector")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .build())
                            .build());

            // then: rejected before any connector is contacted, not with a lookup failure on a null UUID
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Signature formatting connector is required");
        }

        @Test
        void create_timestamping_requiredAttributeMissing_throwsValidationException() {
            // given: the formatting connector advertises a required attribute
            UUID attrUuid = UUID.fromString("00000000-dead-beef-0002-000000000001");
            String attrName = "req_timestamping_attr";
            timestampingFormattingMock.stubFormattingAttributeDefinition(attrUuid, attrName, true);

            // when: create a profile omitting the required attribute
            Executable create = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("timestamping-missing-required-attr")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build())
                            .build());

            // then
            ValidationException exception = assertThrows(ValidationException.class, create,
                    "createSigningProfile must reject a missing required formatting attribute");
            assertTrue(exception.getMessage().contains(attrName),
                    "ValidationException must identify the missing required formatting attribute, but was: "
                            + exception.getMessage());
        }

        @Test
        void rejectsTheTimestampingProfile_whenItCarriesAnAttributeItsFormatterNoLongerDefines() throws Exception {
            // given — a profile stored the attribute's definition before the formatter stopped publishing it
            UUID retiredUuid = UUID.fromString("0000cccc-1111-2222-3333-444444444444");
            var retiredName = "data_retiredPolicy";
            timestampingFormattingMock.stubFormattingAttributeDefinition(retiredUuid, retiredName, false);
            signingProfileService
                    .createSigningProfile(aTimestampingProfileRequest("timestamping-profile-before-retirement",
                            aStringAttribute(retiredUuid, retiredName, "policy-a")));
            timestampingFormattingMock.stubFormattingAttributes();
            var request = aTimestampingProfileRequest("timestamping-profile-after-retirement",
                    aStringAttribute(retiredUuid, retiredName, "policy-b"));

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create).isInstanceOf(ValidationException.class).hasMessageContaining(retiredName);
        }

        @Test
        void rejectsTheContentSigningProfile_whenItCarriesAnAttributeItsFormatterNoLongerDefines() throws Exception {
            // given — a profile stored the attribute's definition before the formatter stopped publishing it
            UUID retiredUuid = UUID.fromString("0000dddd-1111-2222-3333-444444444444");
            var retiredName = "data_retiredContentPolicy";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(retiredUuid, retiredName);
            signingProfileService
                    .createSigningProfile(aContentSigningProfileRequest("content-signing-profile-before-retirement",
                            aStringAttribute(retiredUuid, retiredName, "policy-a")));
            contentSigningFormattingMock.stubPerOperationFormattingAttributes();
            var request = aContentSigningProfileRequest("content-signing-profile-after-retirement",
                    aStringAttribute(retiredUuid, retiredName, "policy-b"));

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create).isInstanceOf(ValidationException.class).hasMessageContaining(retiredName);
        }

        @Test
        void namesTheAttributeInItsCause_whenTheFormatterNoLongerDefinesIt() throws Exception {
            // given — a profile stored the attribute's definition before the formatter stopped publishing it
            UUID retiredUuid = UUID.fromString("0000eeee-1111-2222-3333-444444444444");
            var retiredName = "data_retiredContentScope";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(retiredUuid, retiredName);
            signingProfileService
                    .createSigningProfile(aContentSigningProfileRequest("content-signing-scope-before-retirement",
                            aStringAttribute(retiredUuid, retiredName, "scope-a")));
            contentSigningFormattingMock.stubPerOperationFormattingAttributes();
            var request = aContentSigningProfileRequest("content-signing-scope-after-retirement",
                    aStringAttribute(retiredUuid, retiredName, "scope-b"));

            // when
            ThrowableAssert.ThrowingCallable create = () -> signingProfileService.createSigningProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractCauses(refusal))
                                    .extracting(ProblemCauseDto::getName)
                                    .containsExactly(retiredName));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private SigningProfileRequestDto aTimestampingProfileRequest(String name,
                RequestAttribute formattingAttribute) {
            return aSigningProfileRequest()
                    .withName(name)
                    .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                    .withTimestamping(aTimestampingWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(timestampingFormattingConnector.getUuid()))
                            .withSignatureFormattingConnectorAttributes(List.of(formattingAttribute))
                            .build())
                    .build();
        }

        private SigningProfileRequestDto aContentSigningProfileRequest(String name,
                RequestAttribute formattingAttribute) {
            return aSigningProfileRequest()
                    .withName(name)
                    .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                    .withContentSigning(aContentSigningWorkflow()
                            .withSignatureFormattingConnector(
                                    UUID.fromString(contentSigningFormattingConnector.getUuid()))
                            .withFamily(SignatureFamilyFixtures.PADES)
                            .withLevel(SignatureLevel.SIGNED)
                            .withSignatureFormattingConnectorAttributes(List.of(formattingAttribute))
                            .build())
                    .build();
        }
    }

    @Nested
    class ContentSigningFormattingAttributeDiscovery {

        @Test
        void timestampingDiscovery_stillServesItsOwnDescriptors()
                throws AttributeException, ConnectorException, NotFoundException {
            // given
            UUID attrUuid = UUID.fromString("0000ffff-1111-2222-3333-777777777777");
            String attrName = "data_timestampingFormattingAttr";
            timestampingFormattingMock.stubFormattingAttributeDefinition(attrUuid, attrName, false);

            // when
            List<BaseAttribute> discovered = signingProfileService
                    .listSignatureFormattingConnectorAttributes(
                            UUID.fromString(timestampingFormattingConnector.getUuid()), SecuredUUID.fromUUID(null));

            // then
            assertThat(discovered).extracting(BaseAttribute::getName).containsExactly(attrName);
        }

        @Test
        void acceptsTheProfile_whenBuiltFromDiscoveredFormattingAttributes() throws Exception {
            // given: the provider declares one attribute on every content-signing operation
            UUID attrUuid = UUID.fromString("0000dddd-1111-2222-3333-444444444444");
            String attrName = "data_discoveredFormattingAttr";
            contentSigningFormattingMock.stubPerOperationFormattingAttributeDefinition(attrUuid, attrName);

            // when: a create-time form asks what it may configure, naming no profile of its own yet
            SignatureFormattingAttributesDto discovered = signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), SignatureFamilyFixtures.PADES,
                            SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

            // then: the operations declaring one shared name merge into one entry
            assertThat(discovered.getSigningProfileAttributes())
                    .extracting(BaseAttribute::getName)
                    .containsExactly(attrName);

            // when: a profile is built from that answer, which is the whole contract of the endpoint
            BaseAttribute discoveredAttribute = discovered.getSigningProfileAttributes().getFirst();
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("profile-built-from-discovery")
                            .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                            .withContentSigning(aContentSigningWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                    .withFamily(SignatureFamilyFixtures.PADES)
                                    .withLevel(SignatureLevel.SIGNED)
                                    .withSignatureFormattingConnectorAttributes(List
                                            .of(aStringAttribute(UUID.fromString(discoveredAttribute.getUuid()),
                                                    discoveredAttribute.getName(), "discoveredValue")))
                                    .build())
                            .build());

            // then: the profile saves with the value set on the discovered attribute
            assertThat(created.getWorkflow())
                    .isInstanceOfSatisfying(ContentSigningWorkflowDto.class,
                            workflow -> assertThat(extractStringAttrValue(
                                    workflow.getSignatureFormattingConnectorAttributes(), attrName))
                                    .isEqualTo("discoveredValue"));
        }

        @Test
        void returnsTheSigningRequestAttributesApart_whenComputeDtbsListsThem() throws Exception {
            // given
            var signingRequestAttributeName = "data_requestSettableAttr";
            contentSigningFormattingMock
                    .stubComputeDtbsSigningRequestAttributeDefinition(
                            UUID.fromString("0000abcd-1111-2222-3333-444444444444"), signingRequestAttributeName);

            // when
            SignatureFormattingAttributesDto discovered = signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), SignatureFamilyFixtures.PADES,
                            SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

            // then
            assertThat(discovered.getSigningRequestAttributes())
                    .extracting(BaseAttribute::getName)
                    .containsExactly(signingRequestAttributeName);
            assertThat(discovered.getSigningProfileAttributes()).isEmpty();
        }

        @Test
        void sendsTheFamily_whenListingAttributesOfEachOperation() throws Exception {
            // given
            var requestedFamily = SignatureFamilyFixtures.PADES;
            contentSigningFormattingMock.stubPerOperationFormattingAttributes();

            // when
            signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), requestedFamily,
                            SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

            // then
            assertThat(contentSigningFormattingMock.familiesRequestedBy(SignatureFormattingOperation.COMPUTE_DTBS))
                    .containsExactly(requestedFamily);
            assertThat(contentSigningFormattingMock
                    .familiesRequestedBy(SignatureFormattingOperation.EMBED_SIGNATURE_VALUE))
                    .containsExactly(requestedFamily);
        }

        @Test
        void refusesInCoresOwnForm_whenTheProviderWithdrewTheFamilySinceItsLastReconnect() {
            // given — Core's stored declaration still lists PAdES
            var withdrawnFamily = SignatureFamilyFixtures.PADES;
            contentSigningFormattingMock.stubPerOperationFormattingAttributesServingOnly("xades");

            // when
            ThrowableAssert.ThrowingCallable discover = () -> signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), withdrawnFamily,
                            SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

            // then
            assertThatThrownBy(discover)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("no longer serves the %s family".formatted(withdrawnFamily));
        }

        @Test
        void refusesAsSaveWould_whenTheProviderServesOnlyTimestamping() {
            // given — the timestamping provider advertises signatureFormatting v1 with the timestamping feature

            // when
            ThrowableAssert.ThrowingCallable discover = () -> signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(timestampingFormattingConnector.getUuid()), SignatureFamilyFixtures.PADES,
                            SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

            // then
            assertThatThrownBy(discover)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("requires the 'contentSigning' feature on signatureFormatting v2");
        }

        @Test
        void refusesAsSaveWould_whenTheProviderDoesNotReachTheLevel() {
            // given — the registered provider declares the AdES families up to SIGNED only

            // when: the form asks for the descriptors of a TIMESTAMPED level
            ThrowableAssert.ThrowingCallable discover = () -> signingProfileService
                    .listSignatureFormattingConnectorContentSigningAttributes(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), SignatureFamilyFixtures.PADES,
                            SignatureLevel.TIMESTAMPED, SecuredUUID.fromUUID(null));

            // then: the operator learns at form-build time, not at save
            assertThatThrownBy(discover)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("does not reach level TIMESTAMPED");
        }

        @Test
        void reachesTheTimestampOperations_whenDiscoveringAtTheTimestampedLevel() throws Exception {
            // given: a provider that reaches TIMESTAMPED and declares one attribute on every operation
            ContentSigningFormattingMock timestampedMock = connectorMockFactory.startContentSigningFormatting();
            try {
                String baselineAttr = "data_baselineRungAttr";
                String timestampOnlyAttr = "data_timestampRungOnlyAttr";
                ConnectorDetailDto timestamped = registerTimestampedRungConnector(timestampedMock,
                        "content-signing-formatting-timestamped-discovery");
                timestampedMock
                        .stubPerOperationFormattingAttributeDefinition(
                                UUID.fromString("0000eeee-1111-2222-3333-555555555555"), baselineAttr);
                timestampedMock
                        .stubFormattingAttributeDefinitionFor(SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP,
                                UUID.fromString("0000eeee-1111-2222-3333-666666666666"), timestampOnlyAttr);

                // when
                SignatureFormattingAttributesDto discovered = signingProfileService
                        .listSignatureFormattingConnectorContentSigningAttributes(
                                UUID.fromString(timestamped.getUuid()), SignatureFamilyFixtures.PADES,
                                SignatureLevel.TIMESTAMPED, SecuredUUID.fromUUID(null));

                // then: the aggregate carries the name only a timestamp operation declares
                assertThat(discovered.getSigningProfileAttributes())
                        .extracting(BaseAttribute::getName)
                        .containsExactlyInAnyOrder(baselineAttr, timestampOnlyAttr);
            } finally {
                timestampedMock.stop();
            }
        }

        @Test
        void refusesAsSaveWould_whenTheProviderDoesNotDeclareTheFamily() throws Exception {
            // given: a provider declaring only the xades family
            ContentSigningFormattingMock xadesOnlyMock = connectorMockFactory.startContentSigningFormatting();
            try {
                xadesOnlyMock.stubDeclaration(aFamilyDeclaration(SignatureFamilyFixtures.XADES).buildDeclaration());
                ConnectorDetailDto xadesOnly = connectorService
                        .createConnector(aV2ConnectorRequest()
                                .withName("content-signing-formatting-xades-only-discovery")
                                .withUrl(xadesOnlyMock.getUrl())
                                .build());

                // when
                ThrowableAssert.ThrowingCallable discover = () -> signingProfileService
                        .listSignatureFormattingConnectorContentSigningAttributes(UUID.fromString(xadesOnly.getUuid()),
                                SignatureFamilyFixtures.PADES, SignatureLevel.SIGNED, SecuredUUID.fromUUID(null));

                // then: refused with save's own message, before the provider is asked for any schema
                assertThatThrownBy(discover)
                        .isInstanceOf(ValidationException.class)
                        .hasMessageContaining("does not declare the pades family");
            } finally {
                xadesOnlyMock.stop();
            }
        }
    }

    // ── ConnectorDeclarations ─────────────────────────────────────────────────

    @Nested
    class ConnectorDeclarations {

        @Test
        void returnsTheFamiliesTheConnectorDeclares() throws Exception {
            // given — the registered provider declares the four AdES families

            // when
            List<SignatureFamilyDeclarationDto> declared = signingProfileService
                    .listSignatureFormattingConnectorDeclarations(
                            UUID.fromString(contentSigningFormattingConnector.getUuid()), SecuredUUID.fromUUID(null));

            // then
            assertThat(declared)
                    .extracting(SignatureFamilyDeclarationDto::getCode)
                    .containsExactlyInAnyOrder(SignatureFamilyFixtures.PADES, SignatureFamilyFixtures.XADES,
                            SignatureFamilyFixtures.CADES, SignatureFamilyFixtures.JADES);
        }

        @Test
        void statesTheDerivedWorkflowType_whenTheConnectorLeftItOut() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            declarationRepository
                    .save(new ConnectorContentSigningDeclaration(connectorUuid,
                            aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                                    .withoutWorkflowType()
                                    .buildDeclaration()));

            // when
            List<SignatureFamilyDeclarationDto> declared = signingProfileService
                    .listSignatureFormattingConnectorDeclarations(connectorUuid, SecuredUUID.fromUUID(null));

            // then
            assertThat(declared)
                    .extracting(SignatureFamilyDeclarationDto::getWorkflowType)
                    .containsExactly(SigningWorkflowType.DOCUMENT_SIGNING);
        }

        @Test
        void composesTheLevelName_whenTheConnectorLeftItUnnamed() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            declarationRepository
                    .save(new ConnectorContentSigningDeclaration(connectorUuid,
                            aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                                    .withHighestLevel(SignatureLevel.SIGNED)
                                    .withLevelName(SignatureLevel.SIGNED, null)
                                    .buildDeclaration()));

            // when
            List<SignatureFamilyDeclarationDto> declared = signingProfileService
                    .listSignatureFormattingConnectorDeclarations(connectorUuid, SecuredUUID.fromUUID(null));

            // then
            assertThat(declared.getFirst().getLevels())
                    .extracting(SignatureLevelDeclarationDto::getName)
                    .containsExactly("PAdES");
        }

        @Test
        void storesTheLevelUnnamed_whenTheConnectorLeftItUnnamed() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            contentSigningFormattingMock.stubDeclaration(padesWithAnUnnamedSignedLevel());

            // when
            connectorService.reconnect(SecuredUUID.fromUUID(connectorUuid));

            // then
            SignatureFormattingDeclarationDto stored = declarationRepository
                    .findById(connectorUuid)
                    .orElseThrow()
                    .getDeclaration();
            assertThat(stored.getFamilies().getFirst().getLevels())
                    .extracting(SignatureLevelDeclarationDto::getName)
                    .containsOnlyNulls();
        }

        @Test
        void namesTheLevelInTheReconnectAnswer_whenTheConnectorLeftItUnnamed() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            contentSigningFormattingMock.stubDeclaration(padesWithAnUnnamedSignedLevel());

            // when
            ConnectInfo reconnected = connectorService.reconnect(SecuredUUID.fromUUID(connectorUuid));

            // then
            assertThat(extractLevelNames(reconnected)).containsExactly("PAdES");
        }

        @Test
        void storesTheFamilyWithoutAType_whenTheConnectorLeftItOut() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            contentSigningFormattingMock.stubDeclaration(declarePadesWithoutAWorkflowType());

            // when
            connectorService.reconnect(SecuredUUID.fromUUID(connectorUuid));

            // then
            SignatureFormattingDeclarationDto stored = declarationRepository
                    .findById(connectorUuid)
                    .orElseThrow()
                    .getDeclaration();
            assertThat(stored.getFamilies().getFirst().getWorkflowType()).isNull();
        }

        @Test
        void statesTheDerivedTypeInTheReconnectAnswer_whenTheConnectorLeftItOut() throws Exception {
            // given
            var connectorUuid = UUID.fromString(contentSigningFormattingConnector.getUuid());
            contentSigningFormattingMock.stubDeclaration(declarePadesWithoutAWorkflowType());

            // when
            ConnectInfo reconnected = connectorService.reconnect(SecuredUUID.fromUUID(connectorUuid));

            // then
            assertThat(extractWorkflowTypes(reconnected)).containsExactly(SigningWorkflowType.DOCUMENT_SIGNING);
        }

        @Test
        void statesTheDerivedTypeInTheConnectAnswer_whenTheConnectorLeftItOut() throws Exception {
            // given
            contentSigningFormattingMock.stubDeclaration(declarePadesWithoutAWorkflowType());
            var request = new ConnectRequestDto();
            request.setUrl(contentSigningFormattingMock.getUrl());
            request.setAuthType(AuthType.NONE);

            // when
            List<ConnectInfo> answers = connectorService.connect(request);

            // then
            assertThat(answers)
                    .filteredOn(ConnectInfoV2.class::isInstance)
                    .singleElement()
                    .satisfies(answer -> assertThat(extractWorkflowTypes(answer))
                            .containsExactly(SigningWorkflowType.DOCUMENT_SIGNING));
        }

        @Test
        void namesTheLevelInTheConnectAnswer_whenTheConnectorLeftItUnnamed() throws Exception {
            // given
            contentSigningFormattingMock.stubDeclaration(padesWithAnUnnamedSignedLevel());
            var request = new ConnectRequestDto();
            request.setUrl(contentSigningFormattingMock.getUrl());
            request.setAuthType(AuthType.NONE);

            // when
            List<ConnectInfo> answers = connectorService.connect(request);

            // then
            assertThat(answers)
                    .filteredOn(ConnectInfoV2.class::isInstance)
                    .singleElement()
                    .satisfies(answer -> assertThat(extractLevelNames(answer)).containsExactly("PAdES"));
        }

        @Test
        void returnsNothing_whenTheConnectorServesNoContentSigning() throws Exception {
            // given — the timestamping formatting connector declares no content-signing family

            // when
            List<SignatureFamilyDeclarationDto> declared = signingProfileService
                    .listSignatureFormattingConnectorDeclarations(
                            UUID.fromString(timestampingFormattingConnector.getUuid()), SecuredUUID.fromUUID(null));

            // then
            assertThat(declared).isEmpty();
        }

        @Test
        void throwsNotFound_whenTheConnectorDoesNotExist() {
            // given
            UUID unknownConnector = UUID.randomUUID();

            // when
            ThrowableAssert.ThrowingCallable listDeclarations = () -> signingProfileService
                    .listSignatureFormattingConnectorDeclarations(unknownConnector, SecuredUUID.fromUUID(null));

            // then
            assertThatThrownBy(listDeclarations).isInstanceOf(NotFoundException.class);
        }

        // ── Helpers ───────────────────────────────────────────────────────────────

        private static SignatureFormattingDeclarationDto padesWithAnUnnamedSignedLevel() {
            return aFamilyDeclaration(SignatureFamilyFixtures.PADES)
                    .withHighestLevel(SignatureLevel.SIGNED)
                    .withLevelName(SignatureLevel.SIGNED, null)
                    .buildDeclaration();
        }

        private static SignatureFormattingDeclarationDto declarePadesWithoutAWorkflowType() {
            return aFamilyDeclaration(SignatureFamilyFixtures.PADES).withoutWorkflowType().buildDeclaration();
        }

        private static List<SigningWorkflowType> extractWorkflowTypes(ConnectInfo answer) {
            return ((ConnectInfoV2) answer)
                    .getSignatureFormattingDeclaration()
                    .getFamilies()
                    .stream()
                    .map(SignatureFamilyDeclarationDto::getWorkflowType)
                    .toList();
        }

        private static List<String> extractLevelNames(ConnectInfo answer) {
            SignatureFormattingDeclarationDto declaration = ((ConnectInfoV2) answer)
                    .getSignatureFormattingDeclaration();
            return declaration
                    .getFamilies()
                    .getFirst()
                    .getLevels()
                    .stream()
                    .map(SignatureLevelDeclarationDto::getName)
                    .toList();
        }
    }

    @Nested
    class CustomAttributes {

        @BeforeEach
        void setUpCustomAttribute() {
            CustomAttributeV3 attrDef = new CustomAttributeV3();
            attrDef.setUuid(CUSTOM_ATTR_UUID);
            attrDef.setName(CUSTOM_ATTR_NAME);
            attrDef.setDescription("test custom attribute for signing profile");
            attrDef.setContentType(AttributeContentType.STRING);
            CustomAttributeProperties props = new CustomAttributeProperties();
            props.setReadOnly(false);
            props.setRequired(false);
            attrDef.setProperties(props);

            AttributeDefinition definition = new AttributeDefinition();
            definition.setUuid(UUID.fromString(CUSTOM_ATTR_UUID));
            definition.setName(CUSTOM_ATTR_NAME);
            definition.setAttributeUuid(UUID.fromString(CUSTOM_ATTR_UUID));
            definition.setContentType(AttributeContentType.STRING);
            definition.setLabel(CUSTOM_ATTR_NAME);
            definition.setType(AttributeType.CUSTOM);
            definition.setDefinition(attrDef);
            definition.setEnabled(true);
            definition.setVersion(3);
            attributeDefinitionRepository.save(definition);

            AttributeRelation relation = new AttributeRelation();
            relation.setResource(Resource.SIGNING_PROFILE);
            relation.setAttributeDefinitionUuid(definition.getUuid());
            attributeRelationRepository.save(relation);
        }

        @Test
        void create_withCustomAttributes_returnedInDto()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            RequestAttributeV3 customAttr = aCustomAttribute()
                    .withUuid(CUSTOM_ATTR_UUID)
                    .withName(CUSTOM_ATTR_NAME)
                    .withStringContent("profile-value-on-create")
                    .build();

            // when
            SigningProfileDto dto = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("profile-with-custom-attr")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .withCustomAttributes(List.of(customAttr))
                            .build());

            // then — DTO reflects the created value
            assertNotNull(dto.getCustomAttributes());
            assertFalse(dto.getCustomAttributes().isEmpty(), "Custom attributes should be returned in the create DTO");
            assertEquals("profile-value-on-create",
                    ((ResponseAttributeV3) dto.getCustomAttributes().getFirst()).getContent().getFirst().getData());

            // and — attribute engine agrees with the DTO (no stale cache / divergence)
            List<ResponseAttribute> engineAttrs = attributeEngine
                    .getObjectCustomAttributesContent(Resource.SIGNING_PROFILE, UUID.fromString(dto.getUuid()));
            assertFalse(engineAttrs.isEmpty());
            assertEquals("profile-value-on-create",
                    ((ResponseAttributeV3) engineAttrs.getFirst()).getContent().getFirst().getData());
        }

        @Test
        void update_withCustomAttributes_returnedInDtoAndPersisted()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given: a profile created with a custom attribute set to "initial-value"
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("profile-update-custom-attr")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .withRawSigning()
                            .withCustomAttributes(List
                                    .of(aCustomAttribute()
                                            .withUuid(CUSTOM_ATTR_UUID)
                                            .withName(CUSTOM_ATTR_NAME)
                                            .withStringContent("initial-value")
                                            .build()))
                            .build());

            // when: update with "updated-value"
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(created.getUuid()),
                            aSigningProfileRequestFromExistingProfile(created)
                                    .withCustomAttributes(List
                                            .of(aCustomAttribute()
                                                    .withUuid(CUSTOM_ATTR_UUID)
                                                    .withName(CUSTOM_ATTR_NAME)
                                                    .withStringContent("updated-value")
                                                    .build()))
                                    .build());

            // then — DTO reflects the updated value
            assertNotNull(updated.getCustomAttributes());
            assertFalse(updated.getCustomAttributes().isEmpty());
            assertEquals("updated-value",
                    ((ResponseAttributeV3) updated.getCustomAttributes().getFirst()).getContent().getFirst().getData());

            // and — attribute engine agrees with the DTO (no stale cache / divergence)
            List<ResponseAttribute> engineAttrs = attributeEngine
                    .getObjectCustomAttributesContent(Resource.SIGNING_PROFILE, UUID.fromString(updated.getUuid()));
            assertFalse(engineAttrs.isEmpty());
            assertEquals("updated-value",
                    ((ResponseAttributeV3) engineAttrs.getFirst()).getContent().getFirst().getData());
        }

    }

    @Nested
    class NameUniqueness {

        @Test
        void create_duplicateName_throwsAlreadyExistException()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("duplicate-name")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .build());

            // when
            Executable createDuplicate = () -> signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("duplicate-name")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .build());

            // then
            assertThrows(AlreadyExistException.class, createDuplicate);
        }

        @Test
        void update_toExistingNameOfAnotherProfile_throwsAlreadyExistException()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("profile-alpha")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .build());
            SigningProfileDto beta = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("profile-beta")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .build());

            // when
            Executable updateToExistingName = () -> signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(beta.getUuid()),
                            aSigningProfileRequest()
                                    .withName("profile-alpha")
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .build());

            // then: renaming beta to alpha collides with the existing profile
            assertThrows(AlreadyExistException.class, updateToExistingName);
        }

        @Test
        void update_keepingSameName_succeeds()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("keep-same-name")
                            .withDelegatedSigning(signerConnector.getUuid())
                            .build());

            // when
            SigningProfileDto updated = signingProfileService
                    .updateSigningProfile(SecuredUUID.fromString(created.getUuid()),
                            aSigningProfileRequest()
                                    .withName("keep-same-name")
                                    .withDescription("updated description")
                                    .withDelegatedSigning(signerConnector.getUuid())
                                    .build());

            // then
            assertEquals("keep-same-name", updated.getName());
            assertEquals("updated description", updated.getDescription());
        }

        @Test
        void timestamping_staticKeyScheme_returnsTypedModelWithResolvedCertificate()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ts-managed-model")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build())
                            .build());

            // when
            SigningProfileModel<?, ?> model = signingProfileInternalService.getSigningProfileModel("ts-managed-model");

            // then
            assertInstanceOf(ManagedTimestampingWorkflow.class, model.workflow());
            assertInstanceOf(StaticKeyManagedSigning.class, model.signingScheme());
            StaticKeyManagedSigning schemeModel = (StaticKeyManagedSigning) model.signingScheme();
            assertEquals(defaultTimestampingCertificate.getUuid(), schemeModel.certificateUuid());
        }

        @Test
        void validationPropertiesRoundTrip()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ts-managed-validation-props")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .withDefaultPolicyId("1.2.3.4.5")
                                    .withAllowedPolicyIds(List.of("1.2.3.4.5", "1.2.3.4.6"))
                                    .withAllowedDigestAlgorithms(List.of(DigestAlgorithm.SHA_256))
                                    .withValidateTokenSignature(true)
                                    .build())
                            .build());

            // when
            SigningProfileModel<?, ?> model = signingProfileInternalService
                    .getSigningProfileModel("ts-managed-validation-props");

            // then
            assertInstanceOf(ManagedTimestampingWorkflow.class, model.workflow());
            ManagedTimestampingWorkflow wf = (ManagedTimestampingWorkflow) model.workflow();
            assertEquals("1.2.3.4.5", wf.defaultPolicyId());
            assertEquals(List.of("1.2.3.4.5", "1.2.3.4.6"), wf.allowedPolicyIds());
            assertEquals(List.of(DigestAlgorithm.SHA_256), wf.allowedDigestAlgorithms());
            assertTrue(wf.validateTokenSignature());
        }

        @Test
        void baseFieldsArePropagatedToModel()
                throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
            // given
            SigningProfileDto created = signingProfileService
                    .createSigningProfile(aSigningProfileRequest()
                            .withName("ts-managed-base-fields")
                            .withDescription("expected ts description")
                            .withStaticKeyManagedSigning(defaultTimestampingCertificate.getUuid())
                            .withTimestamping(aTimestampingWorkflow()
                                    .withSignatureFormattingConnector(
                                            UUID.fromString(timestampingFormattingConnector.getUuid()))
                                    .build())
                            .build());

            // when
            SigningProfileModel<?, ?> model = signingProfileInternalService
                    .getSigningProfileModel("ts-managed-base-fields");

            // then
            assertEquals("ts-managed-base-fields", model.name());
            assertEquals("expected ts description", model.description());
            assertEquals(UUID.fromString(created.getUuid()), model.uuid());
            assertEquals(1, model.version());
            assertFalse(model.enabled());
        }

        @Nested
        class TimeQualityConfiguration {

            @Test
            void create_withTqcUuid_headerLinkedAndReturnedInDto()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given
                TimeQualityConfigurationDto tqc = timeQualityConfigurationService
                        .createTimeQualityConfiguration(
                                aTimeQualityConfigurationRequest().withName("tqc-for-create-link").build());

                // when
                SigningProfileDto dto = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("ts-with-tqc")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(UUID.fromString(tqc.getUuid()))
                                        .build())
                                .build());

                // then: create response carries the TQC data
                TimestampingWorkflowDto tsDto = (TimestampingWorkflowDto) dto.getWorkflow();
                assertNotNull(tsDto.getTimeQualityConfiguration(),
                        "TimestampingWorkflowDto must expose the linked TimeQualityConfiguration");
                assertEquals(tqc.getUuid(), tsDto.getTimeQualityConfiguration().getUuid());

                // and: TQC link is persisted — re-fetch via service confirms the DB state
                TimestampingWorkflowDto fetchedTsDto = (TimestampingWorkflowDto) signingProfileService
                        .getSigningProfile(SecuredUUID.fromString(dto.getUuid()), null)
                        .getWorkflow();
                assertNotNull(fetchedTsDto.getTimeQualityConfiguration(),
                        "Re-fetched profile must still have the linked TimeQualityConfiguration");
                assertEquals(tqc.getUuid(), fetchedTsDto.getTimeQualityConfiguration().getUuid());
            }

            @Test
            void create_withNonExistentTqcUuid_throwsNotFoundException() {
                // given
                UUID nonExistentTqcUuid = UUID.randomUUID();

                // when
                Executable create = () -> signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("ts-bad-tqc")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(nonExistentTqcUuid)
                                        .build())
                                .build());

                // then
                assertThrows(NotFoundException.class, create);
            }

            @Test
            void update_workflowChangedFromTimestamping_tqcClearedFromHeader()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given: a TIMESTAMPING profile with a TQC linked
                TimeQualityConfigurationDto tqc = timeQualityConfigurationService
                        .createTimeQualityConfiguration(
                                aTimeQualityConfigurationRequest().withName("tqc-for-clear-test").build());

                SigningProfileDto created = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("ts-to-raw-profile")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(UUID.fromString(tqc.getUuid()))
                                        .build())
                                .build());

                assertNotNull(((TimestampingWorkflowDto) created.getWorkflow()).getTimeQualityConfiguration(),
                        "precondition: TQC must be linked before the update");

                // when: update to RAW_SIGNING — TQC must be cleared
                SigningProfileDto updated = signingProfileService
                        .updateSigningProfile(SecuredUUID.fromString(created.getUuid()),
                                aSigningProfileRequestFromExistingProfile(created).withRawSigning().build());

                // then: re-fetched profile has RAW workflow
                SigningProfileDto fetched = signingProfileService
                        .getSigningProfile(SecuredUUID.fromString(updated.getUuid()), null);
                assertInstanceOf(RawSigningWorkflowDto.class, fetched.getWorkflow(),
                        "TimeQualityConfiguration must be cleared when workflow changes away from TIMESTAMPING");
            }

            @Test
            void listAssociated_returnsAssociatedProfiles()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given: two TIMESTAMPING profiles linked to the same TQC
                TimeQualityConfigurationDto tqc = timeQualityConfigurationService
                        .createTimeQualityConfiguration(
                                aTimeQualityConfigurationRequest().withName("tqc-for-list-test").build());
                UUID tqcUuid = UUID.fromString(tqc.getUuid());

                SigningProfileDto p1 = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("list-ts-profile-one")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(tqcUuid)
                                        .build())
                                .build());
                SigningProfileDto p2 = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("list-ts-profile-two")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(tqcUuid)
                                        .build())
                                .build());

                // when
                List<SimplifiedSigningProfileDto> result = signingProfileService
                        .listSigningProfilesAssociatedTimeQualityConfiguration(SecuredUUID.fromUUID(tqcUuid),
                                SecurityFilter.create());

                // then
                assertEquals(2, result.size());
                List<String> returnedUuids = result.stream().map(SimplifiedSigningProfileDto::getUuid).toList();
                assertTrue(returnedUuids.contains(p1.getUuid()));
                assertTrue(returnedUuids.contains(p2.getUuid()));
            }

            @Test
            void listAssociated_returnsOnlyProfilesLinkedToSpecificTqc()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given: profile-A linked to tqcA, profile-B linked to tqcB
                TimeQualityConfigurationDto tqcA = timeQualityConfigurationService
                        .createTimeQualityConfiguration(aTimeQualityConfigurationRequest().withName("tqc-A").build());
                TimeQualityConfigurationDto tqcB = timeQualityConfigurationService
                        .createTimeQualityConfiguration(aTimeQualityConfigurationRequest().withName("tqc-B").build());

                SigningProfileDto profileA = signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("profile-linked-to-tqc-A")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(UUID.fromString(tqcA.getUuid()))
                                        .build())
                                .build());
                signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("profile-linked-to-tqc-B")
                                .withDelegatedSigning(signerConnector.getUuid())
                                .withTimestamping(aTimestampingWorkflow()
                                        .withSignatureFormattingConnector(
                                                UUID.fromString(timestampingFormattingConnector.getUuid()))
                                        .withTimeQualityConfiguration(UUID.fromString(tqcB.getUuid()))
                                        .build())
                                .build());

                // when: query for TQC-A only
                List<SimplifiedSigningProfileDto> result = signingProfileService
                        .listSigningProfilesAssociatedTimeQualityConfiguration(SecuredUUID.fromString(tqcA.getUuid()),
                                SecurityFilter.create());

                // then
                assertEquals(1, result.size());
                assertEquals(profileA.getUuid(), result.getFirst().getUuid(),
                        "Only the profile linked to TQC-A should be returned");
            }

            @Test
            void listAssociated_emptyWhenNoneAssociated()
                    throws AlreadyExistException, AttributeException, NotFoundException {
                // given
                TimeQualityConfigurationDto tqc = timeQualityConfigurationService
                        .createTimeQualityConfiguration(
                                aTimeQualityConfigurationRequest().withName("tqc-no-profiles").build());

                // when
                List<SimplifiedSigningProfileDto> result = signingProfileService
                        .listSigningProfilesAssociatedTimeQualityConfiguration(SecuredUUID.fromString(tqc.getUuid()),
                                SecurityFilter.create());

                // then
                assertTrue(result.isEmpty(),
                        "No signing profiles should be returned for a TQC with no associated profiles");
            }
        }

        @Nested
        class ManagedTimestampingModel {

            @Test
            void nonExistentProfile_throwsNotFoundException() {
                // given
                String nonExistentSigningProfileName = "non-existent-profile-for-ts-check";

                // when
                Executable getProfile = () -> signingProfileInternalService
                        .getSigningProfileModel(nonExistentSigningProfileName);

                // then
                assertThrows(NotFoundException.class, getProfile);
            }
        }

        @Nested
        class ManagedContentSigningModel {

            @Test
            void contentSigning_staticKeyScheme_returnsTypedModel()
                    throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
                // given
                signingProfileService
                        .createSigningProfile(aSigningProfileRequest()
                                .withName("cs-managed-model")
                                .withStaticKeyManagedSigning(defaultSigningCertificate.getUuid())
                                .withManagedContentSigning(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                                .build());

                // when
                SigningProfileModel<?, ?> model = signingProfileInternalService
                        .getSigningProfileModel("cs-managed-model");

                // then
                assertThat(model.workflow()).isInstanceOf(ManagedContentSigningWorkflow.class);
                assertThat(model.signingScheme()).isInstanceOf(StaticKeyManagedSigning.class);
                ManagedContentSigningWorkflow workflow = (ManagedContentSigningWorkflow) model.workflow();
                assertThat(workflow.signatureFormattingConnectorUuid())
                        .isEqualTo(UUID.fromString(contentSigningFormattingConnector.getUuid()));
            }
        }

        @Test
        void returnsTypedModel_whenProfileIsRawSigning() throws Exception {
            // given
            String rawProfileName = defaultManagedStaticKeySigningProfile.getName();

            // when
            SigningProfileModel<?, ?> model = signingProfileInternalService.getSigningProfileModel(rawProfileName);

            // then
            assertThat(model.workflow()).isInstanceOf(ManagedRawSigningWorkflow.class);
            assertThat(model.signingScheme()).isInstanceOf(StaticKeyManagedSigning.class);
        }

    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static List<ProblemCauseDto> extractCauses(ValidationException refusal) {
        return refusal
                .getErrors()
                .stream()
                .filter(ValidationErrorWithProblemCause.class::isInstance)
                .map(error -> ((ValidationErrorWithProblemCause) error).cause())
                .toList();
    }

    private SigningProfileRequestDtoBuilder aManagedContentSigningProfile(String name) {
        return aSigningProfileRequest().withName(name).withStaticKeyManagedSigning(defaultSigningCertificate.getUuid());
    }

    private ContentSigningWorkflowRequestDtoBuilder aManagedContentSigningWorkflow() {
        return aContentSigningWorkflow()
                .withSignatureFormattingConnector(UUID.fromString(contentSigningFormattingConnector.getUuid()))
                .withFamily(SignatureFamilyFixtures.PADES)
                .withLevel(SignatureLevel.SIGNED);
    }

    /** Reads the persisted row directly, bypassing the DTO mapping the create/update calls already exercise. */
    private SigningProfileVersion persistedVersion(String profileUuid, int version) {
        return signingProfileVersionRepository
                .findBySigningProfileUuidAndVersion(UUID.fromString(profileUuid), version)
                .orElseThrow();
    }

    private void createSigningRecordFor(SigningProfileDto profile) {
        signingRecordWriter.insertBatch(List.of(aSigningRecord().withSigningProfile(profile).build()));
    }

    private static SigningProfileRequestDto buildRawStaticKeyRequest(String name, UUID certificateUuid) {
        return aSigningProfileRequest()
                .withName(name)
                .withStaticKeyManagedSigning(certificateUuid, buildRawKeySigningAttributes())
                .withRawSigning()
                .build();
    }

    /** Uploading the certificate associates it with the key of the key pair, found by its public key. */
    private Certificate issueSigningCertificate(KeyPair keyPair, String commonName) throws Exception {
        return testCertificateAuthority
                .createTrustedCa("CN=" + commonName + " Root")
                .issueSigningCertificate(keyPair, "CN=" + commonName);
    }

    /**
     * The token reports the key pair's public key, so a certificate issued for the key pair is associated with the new
     * key on upload.
     */
    private void createTokenKey(KeyPair tokenKeyPair, KeyAlgorithm algorithm, String name) throws Exception {
        String base64Spki = Base64.getEncoder().encodeToString(tokenKeyPair.getPublic().getEncoded());
        cryptographyProviderServerMock.stubKeyPairCreation(base64Spki, algorithm, UUID.randomUUID());
        cryptographicKeyService
                .createKey(UUID.fromString(tokenInstance.getUuid()),
                        SecuredParentUUID.fromString(defaultTokenProfile.getUuid()), KeyRequestType.KEY_PAIR,
                        aKeyPairRequest().withName(name).build());
    }

    private SigningProfileRequestDto buildIntrinsicAlgorithmRequestWithOmittedAttributes() throws Exception {
        KeyAlgorithm intrinsicAlgorithm = KeyAlgorithm.FALCON;
        KeyPair intrinsicKeyPair = CertificateGeneratorHelper.generateKeyPair(intrinsicAlgorithm, null);
        createTokenKey(intrinsicKeyPair, intrinsicAlgorithm, "intrinsic-signing-key");
        TestCertificateAuthority.TrustedCa trustedCa = testCertificateAuthority.createTrustedCa("CN=Intrinsic Root");
        // A raw profile refuses an algorithm that cannot sign a data digest, so this profile timestamps.
        Certificate certificate = trustedCa.issueTimestampingCertificate(intrinsicKeyPair, "CN=Intrinsic TSA");
        List<RequestAttribute> omittedAttributes = null;
        return aSigningProfileRequest()
                .withName("intrinsic-signing-profile")
                .withStaticKeyManagedSigning(certificate.getUuid(), omittedAttributes)
                .withTimestamping(UUID.fromString(timestampingFormattingConnector.getUuid()))
                .build();
    }

    /**
     * The row is re-read because the given instance predates {@code certificateUploader.validate} and would write a
     * stale NOT_CHECKED validation status back.
     */
    private void widenSigningCertificate(Certificate certificate, CertificateKeyUsage keyUsage,
            String extendedKeyUsageOid) {
        X509CertificateEntity stored = X509CertificateEntity
                .from(certificateRepository.findByUuid(SecuredUUID.fromUUID(certificate.getUuid())).orElseThrow());
        stored.setUsage(List.of(keyUsage));
        stored.setExtendedKeyUsage(MetaDefinitions.serializeArrayString(List.of(extendedKeyUsageOid)));
        certificateRepository.save(stored);
    }

    /**
     * Has the provider declare data digest signing and offer SHA256withRSA, which
     * {@link #buildRawKeySigningAttributes()} selects.
     */
    private void offerDataDigestSigning(V2Token provider) throws JsonProcessingException {
        provider.connectorMock().stubSignatureAlgorithmAttribute(SignatureAlgorithm.SHA256_WITH_RSA);
        v2TokenFixture.declare(provider, FeatureFlag.STATELESS, FeatureFlag.DATA_DIGEST_SIGNING);
    }

    /** The attributes a key on {@link #offerDataDigestSigning} signs under, in the form a v2 schema takes. */
    private static List<RequestAttribute> buildRawKeySigningAttributes() {
        return SignatureAlgorithmMapping.toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
    }
}
