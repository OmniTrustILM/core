package com.otilm.core.integration.service;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.verification.LoggedRequest;
import com.otilm.api.clients.mq.model.ConnectorResponse;
import com.otilm.api.clients.mq.model.ProxyMessage;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileRequestDto;
import com.otilm.api.model.client.approvalprofile.ApprovalStepRequestDto;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.CancelPendingCertificateRequestDto;
import com.otilm.api.model.client.certificate.ManuallyIssueCertificateRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndIdDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.ObjectAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.RsaSignatureScheme;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.v2.operations.SignatureAlgorithmAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.SupportedCertificateTypeDto;
import com.otilm.api.model.core.certificate.X509CertificateRequestDetail;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.compliance.v2.ComplianceCheckResultDto;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.logging.enums.AuthMethod;
import com.otilm.api.model.core.proxy.ProxyStatus;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRegistrationDto;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRevocationDto;
import com.otilm.core.attribute.CsrAttributes;
import com.otilm.core.attribute.RsaSignatureAttributes;
import com.otilm.core.attribute.SignatureAlgorithmMapping;
import com.otilm.core.attribute.SignatureAlgorithmUtils;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.config.CustomAuditAware;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfileVersion;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.CertificateLocation;
import com.otilm.core.dao.entity.CertificateProtocolAssociation;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.Proxy;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.dao.repository.ApprovalRepository;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.EntityInstanceReferenceRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.LocationRepository;
import com.otilm.core.dao.repository.ProxyRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.messaging.jms.listeners.poll.PendingIssueReaper;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.messaging.model.IssueActionData;
import com.otilm.core.messaging.proxy.ProxyMessageCorrelator;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.crypto.AttributesWithOwner;
import com.otilm.core.security.authn.PlatformAuthenticationToken;
import com.otilm.core.security.authn.PlatformUserDetails;
import com.otilm.core.security.authn.client.AuthenticationInfo;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.ApprovalProfileExternalService;
import com.otilm.core.service.AuthorityInstanceExternalService;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.CryptographicKeyExternalService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.CryptographicOperationExternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.impl.LocationServiceImpl;
import com.otilm.core.service.v2.CancelConfirmation;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.service.v2.impl.ClientOperationServiceImpl;
import com.otilm.core.service.writer.CertificatePendingRevokeWriter;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateRequestUtils;
import com.otilm.core.util.CertificateTestUtil;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.ConcurrentCalls;
import com.otilm.core.util.EstCsrFixtures;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.StructuredExtensionCodec;
import com.otilm.core.util.WireMockResponseGate;
import com.otilm.core.util.builders.AuthorityFixtures;
import com.otilm.core.util.builders.CertificateRequestEntityBuilder;
import com.otilm.core.util.builders.V3ConnectorStubs;
import com.otilm.core.util.seeders.ApprovalProfileSeeder;
import com.otilm.core.util.seeders.CertificateInventorySeeder;
import com.otilm.core.util.seeders.CertificateInventorySeeder.InventoryMetadata;
import com.otilm.core.util.seeders.CertificateInventorySeeder.StoredAttributeValue;
import com.otilm.core.util.seeders.CertificateRequestPolicySeeder;
import jakarta.jms.MessageProducer;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.security.auth.x500.X500Principal;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.hibernate.engine.spi.SessionImplementor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.mockito.stubbing.Answer;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.core.ProducerCallback;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static com.otilm.core.util.seeders.CertificateInventorySeeder.PROTECTED_ATTRIBUTE;
import static com.otilm.core.util.seeders.CertificateInventorySeeder.VISIBLE_ATTRIBUTE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Exercises certificate lifecycle operations with persisted state and mocked connector boundaries.
 */
@SpringBootTest
class ClientOperationServiceV2ITest extends BaseSpringBootTest {

    /** SHA256withRSA in the fields, sorted: stored attributes come back ordered by their definitions' random UUIDs. */
    private static final List<String> SHA256_WITH_RSA_FIELDS = List
            .of("data_rsaSigScheme=PKCS1-v1_5", "data_sigDigest=SHA-256");

    private static final String ISSUE_ATTRIBUTES_PATH = "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes";
    private static final String VALIDATE_ISSUE_ATTRIBUTES_PATH = ISSUE_ATTRIBUTES_PATH + "/validate";
    private static final String REDIRECT_TARGET = "https://gateway.invalid/login";
    private static final String LOCATION_PUSH_PATH = "/v1/entityProvider/entities/[^/]+/locations/push";
    private static final String RENEW_PATH = "/v2/authorityProvider/authorities/[^/]+/certificates/renew";
    private static final String PREDECESSOR_CHANGES_SINCE_THE_REQUEST = "com.otilm.core.integration.service.ClientOperationServiceV2ITest#predecessorChangesSinceTheRequest";

    private static final String SAMPLE_PKCS10 = """
            -----BEGIN CERTIFICATE REQUEST-----
            MIICzDCCAbQCAQAwgYYxCzAJBgNVBAYTAkVOMQ0wCwYDVQQIDARub25lMQ0wCwYD
            VQQHDARub25lMRIwEAYDVQQKDAlXaWtpcGVkaWExDTALBgNVBAsMBG5vbmUxGDAW
            BgNVBAMMDyoud2lraXBlZGlhLm9yZzEcMBoGCSqGSIb3DQEJARYNbm9uZUBub25l
            LmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMP/U8RlcCD6E8AL
            PT8LLUR9ygyygPCaSmIEC8zXGJung3ykElXFRz/Jc/bu0hxCxi2YDz5IjxBBOpB/
            kieG83HsSmZZtR+drZIQ6vOsr/ucvpnB9z4XzKuabNGZ5ZiTSQ9L7Mx8FzvUTq5y
            /ArIuM+FBeuno/IV8zvwAe/VRa8i0QjFXT9vBBp35aeatdnJ2ds50yKCsHHcjvtr
            9/8zPVqqmhl2XFS3Qdqlsprzbgksom67OobJGjaV+fNHNQ0o/rzP//Pl3i7vvaEG
            7Ff8tQhEwR9nJUR1T6Z7ln7S6cOr23YozgWVkEJ/dSr6LAopb+cZ88FzW5NszU6i
            57HhA7ECAwEAAaAAMA0GCSqGSIb3DQEBBAUAA4IBAQBn8OCVOIx+n0AS6WbEmYDR
            SspR9xOCoOwYfamB+2Bpmt82R01zJ/kaqzUtZUjaGvQvAaz5lUwoMdaO0X7I5Xfl
            sllMFDaYoGD4Rru4s8gz2qG/QHWA8uPXzJVAj6X0olbIdLTEqTKsnBj4Zr1AJCNy
            /YcG4ouLJr140o26MhwBpoCRpPjAgdYMH60BYfnc4/DILxMVqR9xqK1s98d6Ob/+
            3wHFK+S7BRWrJQXcM8veAexXuk9lHQ+FgGfD0eSYGz0kyP26Qa2pLTwumjt+nBPl
            rfJxaLHwTQ/1988G0H35ED0f9Md5fzoKi5evU1wG5WRxdEUPyt3QUXxdQ69i0C+7
            -----END CERTIFICATE REQUEST-----
            """;

    @Autowired
    private ClientOperationExternalService clientOperationService;

    @Autowired
    private AuthorityInstanceExternalService authorityInstanceService;

    @Autowired
    private ClientOperationInternalService clientOperationInternalService;
    @Autowired
    private ClientOperationServiceImpl clientOperationServiceImpl;
    @Autowired
    private X509CertificateTypeHandler x509Handler;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;

    @Autowired
    private ApprovalProfileExternalService approvalProfileService;

    @Autowired
    private ApprovalRepository approvalRepository;

    @MockitoSpyBean
    private CertificateInternalService certificateService;

    @MockitoSpyBean
    private ActionProducer actionProducer;

    @MockitoSpyBean
    private AuthorityCertificateTypes authorityCertificateTypes;

    @MockitoSpyBean
    private CertificateEventHistoryInternalService certificateEventHistoryService;

    @Autowired
    private CertificateExternalService certificateExternalService;

    @MockitoBean
    private CryptographicOperationInternalService cryptographicOperationService;

    @MockitoBean
    private CryptographicOperationExternalService cryptographicOperationExternalService;

    @Autowired
    private LocationRepository locationRepository;

    @Autowired
    private EntityInstanceReferenceRepository entityInstanceReferenceRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    @MockitoSpyBean
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificatePendingRevokeWriter pendingRevokeWriter;
    @MockitoSpyBean
    private ExtendedAttributeService extendedAttributeService;
    @MockitoSpyBean
    private ComplianceInternalService complianceService;
    @Autowired
    private CertificateRequestPolicySeeder requestPolicies;
    @Autowired
    private ApprovalProfileSeeder approvalProfiles;
    @Autowired
    private CertificateEventHistoryRepository certificateEventHistoryRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @MockitoSpyBean
    private CryptographicKeyRepository cryptographicKeyRepository;
    @Autowired
    private CryptographicKeyInternalService keyInternalService;
    @Autowired
    private CryptographicKeyExternalService keyExternalService;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private EntityManagerFactory entityManagerFactory;
    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;
    @Autowired
    private AttributeContent2ObjectRepository attributeMappings;
    @Autowired
    private CertificateInventorySeeder inventory;
    @Autowired
    private ResourceObjectAssociationService objectAssociations;
    @Autowired
    private DataSource dataSource;
    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    @Autowired
    private TokenProfileRepository tokenProfileRepository;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private CertificateProtocolAssociationRepository protocolAssociationRepository;
    @Autowired
    private CertificateRelationRepository certificateRelationRepository;
    @Autowired
    private CertificateRequestRepository certificateRequestRepository;

    private RaProfile raProfile;
    private AuthorityInstanceReference authorityInstanceReference;
    private Connector connector;
    private X509CertificateEntity certificate;
    private CertificateContent certificateContent;

    private WireMockServer mockServer;
    private final WireMockResponseGate responseGate = new WireMockResponseGate();

    private X509Certificate x509Cert;
    @MockitoSpyBean
    private AttributeEngine attributeEngine;

    @BeforeEach
    void setUp() throws GeneralSecurityException, IOException, NotFoundException, AttributeException {
        mockServer = new WireMockServer(LoopbackWireMock.options().extensions(responseGate));
        mockServer.start();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        AuthorityFixtures.Repos fixtureRepos = new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                connectorInterfaceRepository);
        AuthorityFixtures.Fixture fixture = AuthorityFixtures.v2Authority(fixtureRepos, mockServer, null);
        connector = fixture.connector();
        authorityInstanceReference = fixture.authority();
        raProfile = fixture.raProfile();

        // prepare attribute
        DataAttributeV2 attribute = new DataAttributeV2();
        attribute.setUuid("6e9146a6-da8a-403f-99cb-d5d64d93ce1d");
        attribute.setName("endEntityProfile");
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("End entity");
        attribute.setDescription("description");
        attribute.setContentType(AttributeContentType.OBJECT);
        attribute.setType(AttributeType.DATA);
        properties.setRequired(true);
        properties.setReadOnly(false);
        properties.setVisible(true);
        attribute.setProperties(properties);
        attributeEngine.updateDataAttributeDefinitions(connector.getUuid(), null, List.of(attribute));

        List<RequestAttribute> requestAttributes = new ArrayList<>();
        requestAttributes
                .add(new RequestAttributeV2(UUID.fromString(attribute.getUuid()), "endEntityProfile",
                        AttributeContentType.OBJECT,
                        List.of(new ObjectAttributeContentV2(new NameAndIdDto(1, "profile")))));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.RA_PROFILE, raProfile.getUuid())
                        .connector(connector.getUuid())
                        .build(), requestAttributes);
        certificateContent = new CertificateContent();
        certificateContent = certificateContentRepository.save(certificateContent);

        certificate = aCertificate().build();
        certificate.setSubjectDn("testCertificate");
        certificate.setIssuerDn("testCertificate");
        certificate.setSerialNumber("123456789");
        certificate.setCertificateContent(certificateContent);
        certificate.setState(CertificateState.ISSUED);
        certificate.setValidationStatus(CertificateValidationStatus.VALID);
        certificate.setCertificateContentId(certificateContent.getId());
        certificate.setRaProfile(raProfile);
        certificate = certificateRepository.save(certificate);

        raProfile = raProfileRepository.save(raProfile);

        InputStream keyStoreStream = CertificateServiceITest.class.getClassLoader().getResourceAsStream("client1.p12");
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(keyStoreStream, "123456".toCharArray());

        x509Cert = (X509Certificate) keyStore.getCertificate("1");
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
        clientOperationServiceImpl.setKeyService(keyExternalService);
    }

    @Test
    void listsTheTypesTheAuthorityReports_whenAskedForTheRaProfile() throws Exception {
        // given
        Set<CertificateType> reported = EnumSet.of(CertificateType.X509, CertificateType.SSH);
        doReturn(reported).when(authorityCertificateTypes).supportedTypes(raProfile.getUuid());

        // when
        List<SupportedCertificateTypeDto> types = clientOperationService
                .listSupportedCertificateTypes(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid());

        // then
        assertThat(types)
                .containsExactlyInAnyOrder(SupportedCertificateTypeDto.of(CertificateType.X509),
                        SupportedCertificateTypeDto.of(CertificateType.SSH));
    }

    @Test
    void listsX509Only_whenTheAuthorityHasNoOperationThatReportsItsTypes() throws Exception {
        // given — the RA profile belongs to a v2 authority, which cannot report its certificate types

        // when
        List<SupportedCertificateTypeDto> types = clientOperationService
                .listSupportedCertificateTypes(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid());

        // then
        assertThat(types).containsExactly(SupportedCertificateTypeDto.of(CertificateType.X509));
    }

    @Test
    void testListIssueCertificateAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        List<BaseAttribute> attributes = clientOperationService
                .listIssueCertificateAttributes(
                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        SecuredUUID.fromUUID(raProfile.getUuid()));
        Assertions.assertNotNull(attributes);
    }

    @Test
    void testListRenewCertificateAttributes_resolvesEmptyOnV2Authority() throws ConnectorException, NotFoundException {
        // A v2 authority has no renew schema endpoint; resolution is empty without any connector call.
        Assertions
                .assertEquals(List.of(),
                        clientOperationService
                                .listRenewCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromUUID(raProfile.getUuid())));
    }

    @Test
    void testListRegisterCertificateAttributes_resolvesEmptyOnV2Authority()
            throws ConnectorException, NotFoundException {
        Assertions
                .assertEquals(List.of(),
                        clientOperationService
                                .listRegisterCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid()));
    }

    @Test
    void testListIdentifyCertificateAttributes_resolvesEmptyOnV2Authority()
            throws ConnectorException, NotFoundException {
        // A v2 authority has no identify schema endpoint; resolution is empty without any connector call.
        Assertions
                .assertEquals(List.of(),
                        clientOperationService
                                .listIdentifyCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromUUID(raProfile.getUuid())));
    }

    @Test
    void testListIssueCertificateAttributes_validationFail() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService
                                .listIssueCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testValidateIssueCertificateAttributes() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.ok()));

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileUuid = SecuredUUID.fromUUID(raProfile.getUuid());
        List<RequestAttribute> attributes = List.of();
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .validateIssueCertificateAttributes(authorityUuid, raProfileUuid, attributes));
    }

    @Test
    void testValidateIssueCertificateAttributes_validationFail() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService
                                .validateIssueCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), null));
    }

    @Test
    void testIssueCertificate() throws CertificateException {
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setRequest(SAMPLE_PKCS10);
        request.setAttributes(List.of());
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                                request, null));

        String csrWithAltKey = "MIId0TCCHToCAQAwETEPMA0GA1UEAxMGaHlicmlkMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCrudI/rhH/R6wFrfuLic1eljFY/qwJSeMDiLjOhaS4YFgE/OKicG8nmptB3b4xWL5yrAB4tu/Nyg6YeABrNWTIhEEPay7AkmHPBa8HwpecFaxZiZMwdnI+/q3XKZD7IuDZLMbDoCfi7U8yZTX4+/GIi1M7umLfspjgLpDX+Fux/wIDAQABoIIcfjAUBgNVHUkxDTALBglghkgBZQMEAxMwggo/BgNVHUgxggo2MIIKMjALBglghkgBZQMEAxMDggohAKkJ6t8r1CaeNd4RYIUx51ocwf005ErPhK2HBMWVQv2Avp5x7nGNL2Iwhj1bbzpprVAVrtnpKafplrtypBCRXXsE8ERU1zzPdACPng5dy1zNoE8K9kHK0U1cQ2yJcwrdXDrJ7LyiUz5YBSEV6Ke5Q/lxzLLJIhUEZ0zKd1AUQuvKGlG8SYarwzQdXlDaDCqC+5gXckn+0cMyOezZmHKjqffthBShQy2uvT481ieSDO37VkHZeAC12kZo+ojzCL4bmQRSSq2HczWnqG1OqkDoIctyGYNWS9wBm49DD7wEPS6a3UmETA95dFhpvC/MwaNa0Ejhyyb2Q/XD8eBBXnY+JTutEzpzJZAWvT2Rg2U7U9nWEIpocqopBCDgLwYM8hy/Mo/vRYYJNHMgZ1KeNISVOqDu+6IySyhmu82jImVTYilGn1e4oMdf0Sz2mPXHJhBjIy/DWilnHdRKmJuIFm9zvsIRxVblR6VA5T+y+pkbZuyadtq045872cCVfR/KX4I+7d8cF4i0ktL6nQDe+wTR7jY9pXRXgDD7V+jWO/4TZNccB3GKltGlJ9VYIkVCYH63Sfv6bs7WDFMxZ/pHyoWoeJ6AFKPIEooNgo+ZLMf2Cce+N9qH84SOJagzrHLA8JwHw4KDaoNnD6oKxdtvLO+7kh+nDxyYxIkZLr0Rjk7KE/RfvHPAw/TqxN9gu/Pl2lYDjdmo4rIK0lWfEVisbfNZMd3u10n6TqvoJr3AsKivXGHlzaJeOBMpWxCcCv8tXAGch+/dPVEBOtFN4u6LjKvoKxiX2Ctsi9XWhCfKsfhWazKtoGl55D4QT66eiYy6GKoUic3WNZ+BkX769C8w12ftI3ZhzfwvXdbXdePvT00P5QeULUl/8AOOKXF1XD+wDkLu6IchB4hr52KLnKItWsipBwEmfnw/uKWMUrH/clPV6jJRHYOxoEYq7zpfjiWOPUeQZHI19oD8+9B6dld0imFPNCU3jfjszcTiWg3OyhmO5+0U0dVQQtDED0OzF0OXIdPRmoFqBwgCCQ8Gw9pVBKhuhnkRkxZwlmDpuviJdpP0jLuUPtTXeCe52lyWf+Roh6X4hfiQ0EdfLBsTXuVLZbj96GIY0qIdqCiFaZdXUTdILKgWnCJmMQbESmTDm/LSTGwCzH/QsoSDJu3cpOR3KGrEbkgFYJ1Ce8HFH3PGlr3AKqlaEPrX9iV4oRmog6dpIIIGDG3PoSvwHtjm5LKsDr9IXWK8yYHTqzPYZ7YPnAstIHc3+8DKX/tEbhny98AeYksdV97VwVPDHT5dy5sW7kxh+CJ2uuf6JsrVO9iWn8xSVKqsLJFru8Cir/Ojuug5bjl9N3PxZ4T9GXdpnuXLp25mhFEme0HRxByWlwncr8M6JBailvBbKhutVv4F/lfItN2fzB9JEmDNm9J+q7dP9Fjfo08oy5zBBAP0SUcf3clJsYLCh71F9k/dy/pESHEOz4GhWFlZctFXeC420wsppSGa8Ydus1QZYc8FNxudEe0fLyEyH4yS2r2TJ7zajh3VMq3aKNq20MxwFCTHZqdwIhS2E0nLGcFTUsPcJs3aiYW7N4JAKZBVXJWCjESsv7C7EXn7/OZ47n1EK9WnLVuurIXcV4nqbGRubPStYeSJtRFQdfFg70xLtIbJYss70cf4J60lGTcOBzto5HVP4JMjCfyr8VWWK1saYZTB3zvUfIlqiFN1Fd6J8zFhM8XIZhWpqBHV+4HdC7YjKKgTA58SDqmvmmElCQlswZqAno5zQZT1hWCfikJtYQoFfp8tEw0fzhDH8CPxY1wuL5Oirsjw/lmFbythBvSZ4gt3DgOTSxUoMxYIk7hKB66s/vfQF8Q6oP/IjEmI3+fP+IZjUSkgkTA1prBAxKCJoWxLkKrvp76saB2KYHd63TefDZUCGsiI57pfKHUVdLp4gkce3Uj2gB0U4xmRa5Qw53S3TKpr8sovgA8H1e6OavpnipB2X77CQ0k1NgoKvoFsSrhXbTvQIIoKJvHMU7LeANWzrJf+OUHJri8C8pK2Miotjk41s3SeFH7cNn+gIEgXetgtne9BVLnfWpUtJwYCKBjTFuZ4035NZRsgZckynzE6WTPGE9C4eCb/jU2QYTSGM42dBh7PiEAlrDAtPh6zrg5xQZncNunKSiieok8HeRqkGWHmor1frwGMoscJylZ2QnW3+WfRcJlr7TCdb0lvL1zTjMnNe5qz3MZfRz/kgTcalWPcZmu/xEFTlfKjxTmyzEChSHdNc3wv10N7XHmXu6uLyI2LdyXVNcmvJDlAMopWGNauK8qfchrfNSrvsztWmPClEZGiBgrWnuyap3DsIqMrn0BRYCLk0UE3W6v3Ggfc+bzS57+8y2+9JIioJHhAyhcSkYWj/a3FgcCEVwkUkcH6ey6eCR+GKivKoMkCfHfIszeZya+4voh4O0HZLUVciL/Oyovmqc2kT8gotlUXd67NGybWBRdIVvj9sfcPQzVLei8tvdIOKIGn33iQGRcXSS7gzwBK+nUouXcsLBWRChsIMJ6mbFzqujEQe3U1BMCeWLIpWcDBfL0HXUzDvlTcVj2vHNjn2xCq+QsqvWbb8E/39cQmFkCXpXM27vcyYrKiI4YuHJvawzI1XobBhDGYWiEyk7a13ZVmobehRaUelBr7NxDWYzQtrmUzPqgtYuNgd4SYV8zjKb9BGP+UJFansHPA8ehZ/Xd5uvGD1lO35i4hm/ZQdtycrELE8lk/ABJ29RVFI40XCrpYFW4XLSeoeWn+M1dsrBI0oL0EFfUt7CxMTt4qKO88QIUkqkL2Kqk1dPPyMtATQ1xBq+G87JCp/npoOkleQ0DBdZsHRT2HuES6uEb1PGySmx1UVEjNd+2V73Gh8HhOl1CDXSYTbG4SQ6YahGTNcQDgef6LosXXwX9bb8LzESYF4pJAc27bVCN0e7eVjSh3R25vHbgE10NShzjLnjJNrr6zFmEtDC4eVesazHDDena5K4NIUImWH8B7B8TxY9C1RwMYszN9TnZHLiaqd19suFsFoRBC0KZdunsmgNkgpiBZQY9nrlIgqzOrgJG4bkP5EX9bqVA0859UZhZl7JhAk3B55u/k3fP6hm44gXq7RsulpuWv9hxlfscfFwUlJwvi4n6fq/7c7RzMgz+uj88kKgvuDUuVHmiH/9x/esuO+SZhulcty7tOjKZWmOZ/fvhZK78kqspsJBpExx/3PpcScwCz9+9Y5EwKR4IQmeAX0+DDIJuZbSBCxfk/NT7HUie1YstXdRic5qTtY89h0UrOD+4zG9zJSAk4vf17LKaAd51C1/VqWZ9jDY0PhD4ObsgLRTray0yep0ginB/iximZqwczvvaU8fbDeMpr+ou6WZRmKs3x0h6BPZkqloFHGbBde8iRlUTLo0wj1PiV1SJIeb2EKEr7Oo7ZnroUUIwFmUq5krHkGqhgSJ5QM/EBA3n4i9Hg5zCCEiEGA1UdSjGCEhgDghIUAIfc12OaXirj1VvS4v7s3M0Nt2133beEmmX3hi91hlJWMYzMj8pvNROQIYUqpwy1SS6z1YRYvIU8iPvNqfpxvJ2Lk+quBQKQwkQgXiSmh2ijPOAoABDdVa7gSin90eyBkFFVEGogWaOozfzQMntOq5eBLoSQOboqtomSznD2WyYOdAvSotj4Y1+ykrwSn+CCSQecWBT0CBzGVakUJbTOoSJ/ya5Kpjb+Sq2QUV7qzUR0TeYWpWZo1Z8b35+wF/fL0oJyTyxj7gxbb1lMA7xR9uutlz4Ju3WCGczP/5XyB2PA+i69WZfmzqagvQxv7gAE+mU5MwHiJ7QDRyMW4E8ZiOLbsbaK3BgHd6I1G1SxigtfQh48BqHd7Gs3zfiSZLTVXSF8OUM9sgQqkON2hUH7GJ5eWIsn274914sEAU8DyZWGmdgYE8P4Ucibft9akZAtZ5XQ7YaTaHkgobU9VfoSib9nbQsWMhMN6gFEapW1L8dgUMvndBh4hLstD+lDCkTFQq8ZTMzwjjy2BIbBoia8kq2cr3stOdJqdJinCwr1PPWgNGXP0fcCDur5vyMuixTbUHhMuFtPp0fvPs3RKdiHm1bGho5sZWSwkGEP9nLe3ZF905ySmkEpmZWU5Qdy/TUyt8q5esXRIm/OkX0x3z5UHwsT8WVIIv7ulkwHcdRCZ4G9fuiKjT3jOEs3qhR79AEOddVfxMBglcrdN9YBQUliua70A7ddOxF1b84BziHhBdxmBqwh8ppvyOpH+hCoB1WLUrEJ1lUKLJlWhe0Cny0HRiu3g+Py1NoOW8ic5EU26V62VthSUHPhnRHkwxqOPMCE+tbDkrqY34O1Zn2wXMdbVxyBVqfbZ/g3RRz0Kxa1i/AtHjFChWL4Tmejv/CzyE+abuHUiyUNLsgPFrIajgX5SqsURqeYwqD2YRT0ogtZiB/bp5AQ5FcT1PdKZYjFcwQCY4kl+Qxg6K0P0I/j49rlNpgy00LNbKJiTDX+trb9yebXwAkcmqnNsB4ah4wP9W/trpZepst8wo0rPk/cH4VN3EovnSwP2jNIjYW/BDs2kQ8Gucvs6dyg8cZCLY2QYLIkroBl/7WrFL/a/Zqyd2PoYtvXmq8+aB7Je0ZN9mgVtzHSFvhAvHsQwguO06snMf2QQqL4Qj6ysvmyGSdiFEIYt2PviVLTkdOcofM6KL7YdqYvkAw/jyINH7OC+rtTIn0ux2wE167jWhBg6eaPyB1wf/QOyw3Kwri50uW7MzgdMnWRFaBp++d5HLKO+001amxu1wyUTQmqUCzKxebNZLler7Blt66Sy5jVOkCEy9tMr7QstKWWN6sI4kmHpgX9ClAyCNYHrjrVmWlSPercPF3+h20Z440CUKWyoei9+8/MNPOTYXwqNdJJIr+VJvIgeajUjq7zPeUG0tWmC3nxVnhrV8mNsx4/PlfQbrBhGWlwQ5pRjU/kAtYl2TyAnK7+HZb1CERHsLYHkEWnvAld41DmE4Bwv5pThDTiTEmSPvSy446AeSg/fhIxPBZbttZ8ynpFqVwXYsRJI9RBpJW3YriFrzQDSi4VJ9mj/U95Je57NCmQzRJtOgX3xvmU41feeYAf4q6Mpkn/PKeWs3tZN/7YywFpdQ9CHep6WRcUjfIU63l6viZPWbDtogCfUKHoGvrwSrcQn3PYrpvG8K/XUma1L3kAkYaHD4PtP16wSyANAxDyDj91K9yUoNrly9UHnVfjRFjufhHRH9yy4u3LmqmyJ+M3WUR0txjwylKDA6CtYEUgXXW9aOOY+YC0Fz5UIVOIquPwRpzhLcm6/Pi2vcjLGu7OBWVsXIegBvTj7XtQW5xY+IXc3u9773BfEP6SOlH0ICtcOaJDSJs8H0DndPGRK2oIm1/it52WBKQh9LxbL85q/gBV3J78AyBjtdj87aiGuNYhjxxroi+DXNde/Gj91FkPrOzD/NO+HYfxr4nA5dXfJJ5qEjC1YYjHyo98wM0Xf4MZ/00k2PPHKWiZWOA6WC4wCWjjGOmbhjjZuJtmmtMQes1O2G7a+EXnxRn0bkpl3d+natP/2F2suaY5p6XqxGmNLS9T3s55+q+G07DjH8eR1Z3zyb1TqPGF4B9n3vJ5dKSokw7HisQ0a9KIReXO/ygBMkJqh6rJteJYTVCGylrImgKiPU2liEDd6qClHzriIimspYu/FCC+RszJrDiryKxX3U+Ch7Z9KeFjP5Uyy7fHtcutqlWBYPxfl77cf8zxWvVFQ0N3N7bKyZERlQ4ED4CSA756FFBcm1RgcFwYoowR5+mHixUhaZkZj7MrotT0PpxlPuCkmV4FciDW4fyPOgo3PuJhGRIrJhZmYKdIxtr1xR+6aakRTmEL+1tbaOhnDOgFC55kLUalQN6j3xB0TtB2HFBsNPmBGcZeM/gE9EWLfh7QRYeQpWR6Ml6DNx6KryodnwqnJv8bEA5hYjOnjbxzKuMMomIpgRvdUZd9L/fREBD2HwpgHpUJSRylYiJ79W+NkB+iltjrJUqiXhL3qihS5ah3UqYw7jkb/Gcg/v2YbI+l+uA0buq8TVyfINiCskJw7J+F10Bl/nXz+W1fNbZl1Y651Mfa4NDab8Lql2dMIcrPVTyt4Fq2nh7x5me0CHe2nycczPc6m+mq140YSeZ96bKELWb6Z5fNhUnvxt3J8AsmhBEDpsth9rCFyDqNVKEWR9wNu3rlXuw2Sq8YSh4Zq5RCKiqBwRylQs7CFA9zyfOUH1sNZBzZNT2weI0CSsNSou5VKf8hcsmym+/FPY8+xMupvVznmTS6ORtZwi/ApTyY+nRXp3LADYzCS2rfoMUXR0D2ah4d034LCMSmVhFXuzfgbG5PFLOBFtGxwuy2HDJtIDEFMSwu7nODbdUdb/9/MEJTYOKicheRBCWxbjx8UfOhcFx4mNwUub8F4YZCX9qSwlJJzRHXbkGQKbz/ZMsXiT755CVhd1YC0HctcJmy7i2E5dKz5D4Dhfw2VR7tvs4SozrY8+DlQkQa0VdEtC/Oqc11l3IROnOWgZCPrC7eBmq3ZU+nNE4vtldaQEOjnDb0qBDlP9rYlI9tvxUFLSURugk6UyZFPl7aso7KyX4cN5pPDUEPb5s+3/omwDTeSN7DIXJaoE8nOkNnjcwT/U/LDHaCRQCfJRP0aSOcq5T8NqTmO4dOaPd9VZHidMcwjtlki/2midlsXPZBpln2F1CROT3RN9y7AE8SGbn1BvdE3tjofLmG6pxXR4XhRk+kxKsEYuShUIgHtRCtkylO0oh9/hMvPRBpN6G8biDZI0lcP4ZLg9EQSQo3kIMU9786cNnIlhPxGhvihGYA1+pZI1GkyirLgRVoNeqJ43eeSPafCUUKbLcrcwEgmFYKeoXRkGcocodROvv7jvcEJf71cT4+pqEBCI6qIfeOFmnAmvd5Lfg8u9yWLTTPSzTu+Tvgsm/5PKnf9By2bZsc3L/t+oAgV5/Rru5aOVXWUFmVNmg1BgDKz9LmLR3WRxwWtRx/EbeeIy0FviwRFdcgQNZT5Bk/bHy7kH1SkuNrSh4ne79A2sChYQ4pt057bEzmSkDTf+0Ij6jING8QuITtfVUJ1myIyVcjWbDSzPz1ojOox7LtEU21FhlzO/HssNk4zv8Vlly186p7Tud889tokT8n758wG3kVpsH8FvmMtSdvVvGs7g8AYY7FtAjWX688+xid8pOYCnh0ky3/uiFmZ2Wi7BW9ueG6ziqLJR0VuP2IHL8M9ifKJEXB48JUMDXNou9Qsphu95lypAGqsEbVPbyMY10+ZCLY5VExaSty/tNzsd+FwvZbdYspm7fLcbdWNi64eQrk6hxykULcL5sEX5+YYMjszZYSeAwOdbRHNW9nT4q0Zb/Sfp7lBnZSSNtOb/ZzKXqO+JFt+sqWdYRw5B7CtNWbcgsQNGLHSi5ilhzLXJvuU4Zg5XwfVvo3SyoOm28+ubmE8URL/MwUKq4JypSKzzGgbcKLsXGZPot8+5DKgsyLacRlQ756N9hpC3OB09NqQrmXT6tpVU7xvK6Hr/rUxGGIdBiaRFO6tZEEbNzPIalEaSERUjyetZDfJCSxd5qzp2LQXOJToR+hY2zqrOkS9FNfWSZH26k6iIrYCo3uvBGK6U7bXPCwsGoi8gMvJKPou+x+zpJues8yqosfyGxCGhSjIP3O5sG83JF7f4+pVxfUVBF41f79yxxrFBOyo+/yxtqq9u3qv9RkHURjlpoQdb9kAY6R+t8kcBT85M+Y+hNE3eBytpjXXe4Z7PCRoXutA7a6UlSpZzLXidvxZXbs9m+V9CM+ojmZ/hX0iRPPV5kM9S1ECgp0F4iOBktgYwQlMfDAI90Q+5ubkENfuBqLK3sVvcz/HIBeVuutfjz+G30c61QzQVmAcz1+NlEeWVcQ9DLBTwkRwh+W2gkxFWbuFm8fSOthcJfcl5GuwO9wLYFSEfllM8ZbHm1mM2B+LAFe5gLBuB9vzyV1S3+S0P04M/OLdL/2sc+dW7cLHcf4zdid6aOzqYWShR7HuNz96QsTklz+TiUuRrDwRtAYAu591EylIJFSpNuHkBDKk1+6NVGRVyhbwM4yq16jPTWw6L/jqkFM468EeyWdh7bN4fX96XIKmQH2l7ZI33aWPHh6z+6bUausRVX+jTnzCdgUOl3FWhI3wCdgZDZ34oRi7ojhflgSLjcKnKYZ5VH4eZaFvKJe5xbqv6ZMV+G4rWcGT4rLfGkKKKgCKD4w0rX8BA6Lje4BkIvBQ+F35tnKKLrkugDKIPBld2HK9TY9PGErVwcNSsTbjj4octvnj0yQyFvxdyLuwK4K+gvqYzH1krysbUNuvFtubxceGfVmo0p7XVa1EeXbja3xHdbcMzNsr6VSm3xNmFypnZZkClGYCziURBjJkLdsyD5MwdCeVFwhv3hYqdLe7mI8EMyhCdzET8ximA7zuYUkqx1ICDquLhCfdTH3tuzoL1t2vUhA+VUnt/Upcm1V4J2gt1T4rcftLB4q5i1SqBPUJ5RovAvwVZP4rn0bGau+H/yDPjNJ+j+7Gxw+iCE+jGhXNWsm2dzzTl+nPZ0RM7f6kNXMP+YmPHoSECpioqv+D8tYY41+aCqXxYL3eZ8Idjz8NlN/vTkKhuvOLQ/nRjpRu8Yc1r89nLuH4K+CO7yhz9ACEa9CZISjNz/gql1nm41eB14CRVaLr8iUS7WvR6XNyyNjU3B3eyUB+rJnnmViDy1/XCrdGRBkhvMPDLzattR9aE+OclSNJa7zg1kfjBw2svZ3PY7hTtQqRZQjiefF+YvsLqegnBMVfICOJYm+CN2xdaLoUfxf72bp1T+KXies45HD2o5T692WXhrqpQFech6d4HgXWnsDZElC+B2Ku2SWtM2kvPtQoqC2un21H9w3vhDIxoh4d0VQs3nmLwzKkcQsRmSlpMXv+3cCDSz96GVGkICtszylqaW+Fli0LhF+xQBAPS75XMhcphHM1R3HyRAzotQsjt5TbGjL5uQpnYSRvlSVPTjrECZKXNkdZJNrI5FFwOa0RDsCdiRKWERWecnHPxzRSgMF9hL/E35+mwxYEpRwHKG64yJQWc2iUqhyqDPKFCJkmyfSY9zjU4U5U7N+21esjAB15cjJ5kzzZJR++dnJ+fjceMdYXreLai5oD2N+Q8kU7poARG/CH7RV7QBaSu+Ma5MazhWY+JuICfa+NUhg/rlLdzMvEdNZ87ae5q3eI/AvAKciV9LrvSU63nPD4Vo9mhalLvmFYRiyHOFJRTu9iSEHVr2wmtLyOGtHF/Ttx1lyoy176V+uaqDDjqvdf/OrPe6nhEvMCFi2XcEfhlG+skCGvC6hsHfdm6riFuMfGZN2CcW7PUO0+ocbhSPo7cgDHugN0H+4X6HkIAvKdCqXCCpVGN3A3xQCoksG0mq6MxO8MerMxsfesduFT/UAkUUUnlrATb4g5n+FQp3k2JA4wUhd1FDzNCuzeiw5SNsP4ELe9PW4l+7eVqfqeqgF93K+5CFrp8UeboOvcHAqdfdAxGXsJ05g7OIxyLGtvYKoGoTgIUdoZpG5sUwTLu3PK1zicnTF7vWrFTZNToax8vouVnevy8/W5xiKi5GkrLLEY6L9ewRqkabb4OIzNJG6809TapGrrcv5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACBAYGxwjKDAwDQYJKoZIhvcNAQEEBQADgYEAM89Ei5//Qkn+TEyHM3gIJoCUtjr0oV8INCi9Va3baqSqcTlcGg+lVLU3v6ml98yX0mE4zsqjYe0npUERzNVfrW4IZQ7JccHBt3b7wC/207LsYXr1lfuqN+HFySClBp6DnFMVYznmPoY34pmwRTOG3Kjvnw1T4V2CN9MXsjwmYos=";
        request.setRequest(csrWithAltKey);
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                                request, null));
    }

    @Test
    void issueCertificate_runsTheBeforeDispatchStepWithTheNewCertificate() throws Exception {
        stubIssueEndpoints();
        List<UUID> seen = new ArrayList<>();
        List<CertificateState> stateWhenRun = new ArrayList<>();

        ClientCertificateDataResponseDto response = clientOperationInternalService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        issueRequest(), null, uuid -> {
                            seen.add(uuid);
                            stateWhenRun.add(certificateRepository.findByUuid(uuid).orElseThrow().getState());
                        });

        Assertions.assertEquals(List.of(UUID.fromString(response.getUuid())), seen);
        Assertions.assertEquals(List.of(CertificateState.REQUESTED), stateWhenRun);
    }

    @Test
    void issueCertificate_failsTheCertificateAndQueuesNothing_whenTheBeforeDispatchStepFails() throws Exception {
        stubIssueEndpoints();
        List<UUID> seen = new ArrayList<>();
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        ClientCertificateIssueRequestDto request = issueRequest();

        Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                        .issueCertificate(authorityUuid, raProfileUuid, request, null, uuid -> {
                            seen.add(uuid);
                            throw new IllegalStateException("link failed");
                        }));

        Assertions.assertEquals(1, seen.size());
        Assertions
                .assertEquals(CertificateState.FAILED,
                        certificateRepository.findByUuid(seen.getFirst()).orElseThrow().getState());
        verify(actionProducer, never()).produceMessage(any());
    }

    @Test
    void issueCertificate_failsTheCertificate_whenTheIssueCannotBeQueuedAfterTheBeforeDispatchStep() throws Exception {
        stubIssueEndpoints();
        doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());
        List<UUID> seen = new ArrayList<>();
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        ClientCertificateIssueRequestDto request = issueRequest();

        Assertions
                .assertThrows(IllegalStateException.class, () -> clientOperationInternalService
                        .issueCertificate(authorityUuid, raProfileUuid, request, null, seen::add));

        Assertions.assertEquals(1, seen.size());
        Assertions
                .assertEquals(CertificateState.FAILED,
                        certificateRepository.findByUuid(seen.getFirst()).orElseThrow().getState());
    }

    @Test
    void issueCertificate_runsTheOnStoredHookWithTheNewCertificateBeforeItsStoreCommits() throws Exception {
        // given
        stubIssueEndpoints();
        List<UUID> seen = new ArrayList<>();
        List<String> order = new ArrayList<>();
        Consumer<UUID> onStored = uuid -> {
            seen.add(uuid);
            order.add("hook");
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    order.add("commit");
                }
            });
        };
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID(), onStored);

        // when
        ClientCertificateDataResponseDto response = clientOperationInternalService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        issueRequest(), protocolInfo);

        // then
        UUID stored = UUID.fromString(response.getUuid());
        assertThat(seen).containsExactly(stored);
        assertThat(order).containsExactly("hook", "commit");
        assertThat(certificateRepository.findByUuid(stored)).isPresent();
    }

    @Test
    void issueCertificate_rollsTheStoreBackAndSurfacesTheFailure_whenTheOnStoredHookFails() throws Exception {
        // given
        stubIssueEndpoints();
        List<UUID> seen = new ArrayList<>();
        var hookFailure = new IllegalStateException("claim lost");
        Consumer<UUID> onStored = uuid -> {
            seen.add(uuid);
            throw hookFailure;
        };
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID(), onStored);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        ClientCertificateIssueRequestDto request = issueRequest();

        // when
        ThrowingCallable issue = () -> clientOperationInternalService
                .issueCertificate(authorityUuid, raProfileUuid, request, protocolInfo);

        // then
        assertThatThrownBy(issue).isInstanceOf(CertificateOperationException.class).hasCause(hookFailure);
        assertThat(seen).hasSize(1);
        assertThat(certificateRepository.findByUuid(seen.getFirst())).isEmpty();
        verify(actionProducer, never()).produceMessage(any());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("protocolEnrollments")
    void refusesNamingTheOperation_whenTheTypeCannotBeEnrolledThroughTheProtocol(CertificateOperation unsupported,
            OperationOnACertificate protocolRequest) throws Exception {
        // given
        stubIssueEndpoints();
        long certificatesBefore = certificateRepository.count();
        clientOperationServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable issue = () -> protocolRequest.run(this);

        // then
        try {
            assertThatThrownBy(issue)
                    .isInstanceOf(UnsupportedCertificateTypeException.class)
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            clientOperationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
        assertThat(certificateRepository.count()).isEqualTo(certificatesBefore);
    }

    @Test
    void submitsWithoutAskingTheAuthorityForItsTypes_whenAProtocolRequestsTheCertificate() throws Exception {
        // given
        stubIssueEndpoints();
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID());

        // when
        ClientCertificateDataResponseDto response = clientOperationInternalService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        issueRequest(), protocolInfo);

        // then
        assertThat(certificateRepository.findByUuid(UUID.fromString(response.getUuid()))).isPresent();
        verify(authorityCertificateTypes, never()).requireSupport(any(), any());
    }

    @Test
    void refusesBeforeStoring_whenARequestOutsideAProtocolAsksForATypeTheAuthorityDoesNotIssue() throws Exception {
        // given
        stubIssueEndpoints();
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        long certificatesBefore = certificateRepository.count();
        ClientCertificateIssueRequestDto request = issueRequest();

        // when
        ThrowingCallable issue = () -> clientOperationInternalService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        request, null);

        // then
        assertThatThrownBy(issue)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(raProfile.getName());
        assertThat(certificateRepository.count()).isEqualTo(certificatesBefore);
    }

    @Test
    void issueCertificate_commitsTheStore_whenTheProtocolInfoHasNoOnStoredHook() throws Exception {
        // given
        stubIssueEndpoints();
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID());

        // when
        ClientCertificateDataResponseDto response = clientOperationInternalService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        issueRequest(), protocolInfo);

        // then
        assertThat(certificateRepository.findByUuid(UUID.fromString(response.getUuid()))).isPresent();
    }

    private void stubIssueEndpoints() throws Exception {
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
    }

    private ClientCertificateIssueRequestDto issueRequest() {
        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setRequest(SAMPLE_PKCS10);
        request.setAttributes(List.of());
        return request;
    }

    @Test
    void issueCertificate_mergesIssueAttributesOutsideTransaction() throws Exception {
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        // The issue-attribute merge is a connector round-trip and must run before the persistence transaction opens,
        // so no DB connection is held across it. Capture the transaction state at the merge seam.
        AtomicReference<Boolean> txActiveAtMerge = new AtomicReference<>();
        doAnswer(invocation -> {
            txActiveAtMerge.set(TransactionSynchronizationManager.isActualTransactionActive());
            return invocation.callRealMethod();
        }).when(extendedAttributeService).mergeAndValidateIssueAttributes(any(), any());

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setRequest(SAMPLE_PKCS10);
        request.setAttributes(List.of());
        clientOperationService
                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        request, null);

        Assertions.assertNotNull(txActiveAtMerge.get(), "the issue-attribute merge must have been invoked");
        Assertions
                .assertFalse(txActiveAtMerge.get(),
                        "no DB transaction may be active when the issue-attribute merge (connector round-trip) runs");
    }

    @Test
    void issueCertificate_wrapsPersistenceFailureAsGenericCertificateOperationException() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        // Force the persistence (inside the REQUIRED transaction) to fail, exercising the rollback and the
        // generic-message mapping — the raw cause must not leak into the surfaced exception message.
        doThrow(new RuntimeException("internal db detail")).when(certificateRepository).save(any());

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setRequest(SAMPLE_PKCS10);
        request.setAttributes(List.of());
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationService
                                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid(), request, null));
        Assertions.assertEquals("Failed to submit certificate request", ex.getMessage());
    }

    @Test
    void issueCertificate_keepsDomainExceptionDetailInFailureMessage() throws Exception {
        // A ValidationException from the merge is platform-authored and client-actionable, so its reason must survive
        // the mapping to CertificateOperationException (unlike a runtime failure, covered by the test above).
        doThrow(new ValidationException("connector unavailable"))
                .when(extendedAttributeService)
                .mergeAndValidateIssueAttributes(any(), any());

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setRequest(SAMPLE_PKCS10);
        request.setAttributes(List.of());
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationService
                                .issueCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid(), request, null));
        Assertions.assertEquals("Failed to submit certificate request: connector unavailable", ex.getMessage());
    }

    @Test
    void testIssueCertificate_validationFail_disabledRaProfile() {
        raProfile.setEnabled(false);
        raProfile = raProfileRepository.save(raProfile);
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService
                                .issueCertificate(authorityUuid, raProfileSecuredUuid,
                                        new ClientCertificateIssueRequestDto(), null));
    }

    @Test
    void throwsValidation_whenTheRenewedSuccessorIsArchived() {
        // given
        UUID certificateUuid = certificate.getUuid();
        certificate.setArchived(true);
        certificateRepository.save(certificate);
        var request = ClientCertificateRenewRequestDto.builder().build();

        // when
        ThrowingCallable renew = () -> clientOperationInternalService
                .renewCertificateAction(certificateUuid, request, true);

        // then
        assertThatThrownBy(renew).isInstanceOf(ValidationException.class).hasMessageContaining("archived");
    }

    @Test
    void rejectsRenewal_whenTheCertificateBelongsToAnotherRaProfile() {
        // given
        RaProfile otherRaProfile = new RaProfile();
        otherRaProfile.setName("testraprofile2");
        otherRaProfile.setAuthorityInstanceReference(authorityInstanceReference);
        otherRaProfile.setAuthorityInstanceReferenceUuid(authorityInstanceReference.getUuid());
        otherRaProfile.setEnabled(true);
        raProfileRepository.save(otherRaProfile);
        SecuredParentUUID authorityUuid = SecuredParentUUID
                .fromUUID(otherRaProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID otherRaProfileUuid = otherRaProfile.getSecuredUuid();
        String certificateUuid = certificate.getUuid().toString();

        // when
        ThrowingCallable renew = () -> clientOperationService
                .renewCertificate(authorityUuid, otherRaProfileUuid, certificateUuid, null);

        // then
        assertThatThrownBy(renew).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isEqualTo(1);
        assertThat(certificateRelationRepository.count()).isZero();
        verify(actionProducer, never()).produceMessage(any());

        raProfileRepository.delete(otherRaProfile);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("authorityScopedOperations")
    void authorityScopedOperationRefusesAnRaProfileUnderAnotherAuthority(String operation,
            AuthorityScopedOperation call) {
        SecuredParentUUID otherAuthorityUuid = anotherAuthorityUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        String certificateUuid = certificate.getUuid().toString();
        mockServer.resetRequests();

        ValidationException refusal = Assertions
                .assertThrows(ValidationException.class,
                        () -> call.call(clientOperationService, otherAuthorityUuid, raProfileUuid, certificateUuid));

        Assertions
                .assertTrue(refusal.getMessage().contains("does not belong to the requested authority"),
                        operation + ": " + refusal.getMessage());
        Assertions
                .assertEquals(CertificateState.ISSUED,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void testRenewCertificate_validationFail_certificateWithoutRaProfile() {
        certificate.setRaProfile(null);
        certificateRepository.save(certificate);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        String certificateUuid = certificate.getUuid().toString();
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();

        ValidationException refusal = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        Assertions.assertTrue(refusal.getMessage().contains("RA profile is different than RA profile of request"));
    }

    @Test
    void revokeOfAPendingCertificateOfAnotherRaProfileRevealsNoCertificateDetails() {
        RaProfile otherRaProfile = new RaProfile();
        otherRaProfile.setName("otherRaProfile");
        otherRaProfile.setAuthorityInstanceReference(authorityInstanceReference);
        otherRaProfile.setEnabled(true);
        SecuredUUID otherRaProfileUuid = raProfileRepository.save(otherRaProfile).getSecuredUuid();
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificate);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        String certificateUuid = certificate.getUuid().toString();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();

        ValidationException refusal = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .revokeCertificate(authorityUuid, otherRaProfileUuid, certificateUuid, request));

        Assertions.assertTrue(refusal.getMessage().contains("RA profile is different than RA profile of request"));
        Assertions.assertFalse(refusal.getMessage().contains(certificate.getSerialNumber()));
    }

    @Test
    void namesTheCertificateInItsShortForm_whenRefusingToRevokeACertificateThatIsNotIssued() {
        // given
        var notIssued = CertificateState.FAILED;
        certificate.setState(notIssued);
        certificateRepository.save(certificate);
        var request = new ClientCertificateRevocationDto();

        // when
        ThrowingCallable revoke = () -> clientOperationService
                .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Certificate: " + certificate.toStringShort())
                .hasMessageNotContaining("validationStatus=");
    }

    @Test
    void namesTheCertificateInItsShortForm_whenRefusingToRevokeACertificateOfADisabledRaProfile() {
        // given
        var disabled = false;
        raProfile.setEnabled(disabled);
        raProfileRepository.save(raProfile);
        var request = new ClientCertificateRevocationDto();

        // when
        ThrowingCallable revoke = () -> clientOperationService
                .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("disabled RA profile")
                .hasMessageContaining("Certificate: " + certificate.toStringShort())
                .hasMessageNotContaining("validationStatus=");
    }

    @Test
    void revokeThroughAnotherAuthorityIsRefusedBeforeTheCertificateStateIsExamined() {
        certificate.setState(CertificateState.REVOKED);
        certificateRepository.save(certificate);
        SecuredParentUUID otherAuthorityUuid = anotherAuthorityUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        String certificateUuid = certificate.getUuid().toString();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();

        ValidationException refusal = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .revokeCertificate(otherAuthorityUuid, raProfileUuid, certificateUuid, request));

        Assertions.assertTrue(refusal.getMessage().contains("does not belong to the requested authority"));
        Assertions.assertFalse(refusal.getMessage().contains(certificate.getSerialNumber()));
    }

    @FunctionalInterface
    private interface AuthorityScopedOperation {
        void call(ClientOperationExternalService service, SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
                String certificateUuid) throws Exception;
    }

    private static Stream<Arguments> authorityScopedOperations() {
        return Stream
                .of(operation("list issue attributes",
                        (service, authority, profile, certificateUuid) -> service
                                .listIssueCertificateAttributes(authority, profile)),
                        operation("list certificate types",
                                (service, authority, profile, certificateUuid) -> service
                                        .listSupportedCertificateTypes(authority, profile)),
                        operation("list register attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .listRegisterCertificateAttributes(authority, profile)),
                        operation("list renew attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .listRenewCertificateAttributes(authority, profile)),
                        operation("list identify attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .listIdentifyCertificateAttributes(authority, profile)),
                        operation("validate issue attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .validateIssueCertificateAttributes(authority, profile, List.of())),
                        operation("list revoke attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .listRevokeCertificateAttributes(authority, profile)),
                        operation("validate revoke attributes",
                                (service, authority, profile, certificateUuid) -> service
                                        .validateRevokeCertificateAttributes(authority, profile, List.of())),
                        operation("issue", (service, authority, profile, certificateUuid) -> service
                                .issueCertificate(authority, profile, new ClientCertificateIssueRequestDto(), null)),
                        operation("renew",
                                (service, authority, profile, certificateUuid) -> service
                                        .renewCertificate(authority, profile, certificateUuid,
                                                new ClientCertificateRenewRequestDto())),
                        operation("rekey",
                                (service, authority, profile, certificateUuid) -> service
                                        .rekeyCertificate(authority, profile, certificateUuid,
                                                new ClientCertificateRekeyRequestDto())),
                        operation("revoke",
                                (service, authority, profile, certificateUuid) -> service
                                        .revokeCertificate(authority, profile, certificateUuid,
                                                new ClientCertificateRevocationDto())));
    }

    private static Arguments operation(String name, AuthorityScopedOperation call) {
        return Arguments.of(name, call);
    }

    private SecuredParentUUID anotherAuthorityUuid() {
        AuthorityInstanceReference otherAuthority = new AuthorityInstanceReference();
        otherAuthority.setAuthorityInstanceUuid("other-authority");
        otherAuthority.setConnector(connector);
        return authorityInstanceReferenceRepository.save(otherAuthority).getSecuredParentUuid();
    }

    @Test
    void testListRevokeCertificateAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        List<BaseAttribute> attributes = clientOperationService
                .listRevokeCertificateAttributes(
                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        SecuredUUID.fromUUID(raProfile.getUuid()));
        Assertions.assertNotNull(attributes);
    }

    @Test
    void testListRevokeCertificateAttributes_validationFail() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService
                                .listRevokeCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testValidateRevokeCertificateAttributes() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                        .willReturn(WireMock.ok()));

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileUuid = SecuredUUID.fromUUID(raProfile.getUuid());
        List<RequestAttribute> attributes = List.of();
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .validateRevokeCertificateAttributes(authorityUuid, raProfileUuid, attributes));
    }

    @Test
    void testValidateRevokeCertificateAttributes_validationFail() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService
                                .validateRevokeCertificateAttributes(
                                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), null));
    }

    @Test
    void testRevokeCertificate() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.ok()));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));
    }

    @Test
    void rekeyFromKeyCarriesThePredecessorSanIntoTheRegeneratedCsr() throws Exception {
        stubAuthorityProviderAttributesEndpoints();

        CryptographicKey key = createCryptographicKey(null);
        CertificateContent content = new CertificateContent();
        X509Certificate predecessor = CertificateTestUtil
                .createCertificateWithSubjectAndSans("CN=rekey.example.com",
                        new GeneralName(GeneralName.dNSName, "rekey.example.com"),
                        new GeneralName(GeneralName.iPAddress, "10.0.0.1"));
        content.setContent(Base64.getEncoder().encodeToString(predecessor.getEncoded()));
        certificateContentRepository.save(content);
        certificate.setCertificateContent(content);
        certificate.setHybridCertificate(false);
        certificate.setAltKeyUuid(null);
        certificateRepository.save(certificate);

        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        request.setSignatureAttributes(List.of());
        when(cryptographicOperationService
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(), any(),
                        any()))
                .thenReturn(Base64.getEncoder().encodeToString(predecessor.getEncoded()));

        try {
            clientOperationService
                    .rekeyCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            String.valueOf(certificate.getUuid()), request);
        } catch (Exception e) {
            // The stubbed CSR is a certificate, so the submission after it may fail; the captured argument is
            // recorded before that and is all this test asserts.
        }

        ArgumentCaptor<Extensions> extensions = ArgumentCaptor.forClass(Extensions.class);
        verify(cryptographicOperationService)
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), extensions.capture(), anyList(),
                        any(), any(), any());
        GeneralNames sans = GeneralNames.fromExtensions(extensions.getValue(), Extension.subjectAlternativeName);
        Assertions
                .assertNotNull(sans,
                        "the regenerated rekey CSR must carry the predecessor's SAN, not a null extension block");
        Assertions.assertEquals(2, sans.getNames().length);
    }

    @Test
    void testRekeyCertificate() throws NotFoundException, IOException, NoSuchAlgorithmException,
            InvalidKeySpecException, AttributeException, InvalidAlgorithmParameterException, CertificateException,
            SignatureException, InvalidKeyException, OperatorCreationException {
        stubAuthorityProviderAttributesEndpoints();

        CryptographicKey key = createCryptographicKey(null);
        CryptographicKey altKey = createCryptographicKey(null);
        CertificateContent content = new CertificateContent();
        X509Certificate x509Certificate = CertificateTestUtil.createHybridCertificate();
        content.setContent(Base64.getEncoder().encodeToString(x509Certificate.getEncoded()));
        certificateContentRepository.save(content);
        certificate.setCertificateContent(content);
        certificate.setHybridCertificate(true);
        certificate.setAltKeyUuid(createCryptographicKey(null).getUuid());
        certificateRepository.save(certificate);

        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        request.setSignatureAttributes(List.of());
        request.setAltKeyUuid(altKey.getUuid());
        request.setAltTokenProfileUuid(altKey.getTokenProfileUuid());
        request.setAltSignatureAttributes(List.of());
        when(cryptographicOperationService
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(),
                        eq(altKey.getTokenProfileUuid()), anyList()))
                .thenReturn(
                        "MIIBUjCBvAIBADATMREwDwYDVQQDDAhuZXdfY2VydDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA52WsWllsOi/XtK8VcKHN63Mhk6awMboP9iuwgtPXzkFLV/wILHH+YPAJcS8dP037SZQlAng9dF+IoLHn7WFYmQqqgkObWoH1+5LxHjkPRRNPJLKPtxfM/V+IafsddK7a5TiVD+PiKjoWQaGHVEieozV1fK2BfqVbenKbYMupGVkCAwEAAaAAMA0GCSqGSIb3DQEBBAUAA4GBALtgmv31dFCSO+KnXWeaGEVr2H8g6O0D/RS8xoTRF4yHIgU84EXL5ZWUxhLF6mAXP1de0IfeEf95gGrU9FQ7tdUnwfsBZCIhHOQ/PdzVhRRhaVaPK8N+/g1GyXM/mC074u8y+VoyhHTqAlnbGwzyJkLnVwJ0/jLiRaTdvn7zFDWr");
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        String certificateUuid = String.valueOf(certificate.getUuid());
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        certificate.setAltKeyUuid(null);
        certificateRepository.save(certificate);
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        certificate.setAltKeyUuid(altKey.getUuid());
        certificateRepository.save(certificate);
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        certificate.setAltKeyUuid(null);
        certificateRepository.save(certificate);
        String fingerprint = CertificateUtil
                .getThumbprint(CertificateUtil
                        .getAltPublicKey(x509Certificate.getExtensionValue(Extension.subjectAltPublicKeyInfo.getId()))
                        .getEncoded());
        request.setAltKeyUuid(createCryptographicKey(fingerprint).getUuid());
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        request.setAltKeyUuid(null);
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));

        certificate.setHybridCertificate(false);
        request.setAltKeyUuid(altKey.getUuid());
        certificateRepository.save(certificate);
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, request));
    }

    private void stubAuthorityProviderAttributesEndpoints() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
    }

    @Test
    void testRekeyAndRenewFromCsr() {
        stubAuthorityProviderAttributesEndpoints();
        String certificateHybridContent = """
                MIIXoDCCFoigAwIBAgIUalJUMfDEf/XyxRYQVI6cKrbtyiwwDQYJKoZIhvcNAQEL
                BQAwIDEeMBwGA1UEAwwVSHlicmlkZUNlcnRpZmljYXRlIENBMB4XDTI1MDYwNDEy
                MTIyMFoXDTI2MDYwNDEyMTIxOVowEjEQMA4GA1UEAwwHaHlicmlkMTCBnzANBgkq
                hkiG9w0BAQEFAAOBjQAwgYkCgYEA9y4Jl5ixO4PN5GCsRSEhzP9HXZW4ckfFngnW
                mG6l+LH7qKNl1ZpWHDrYz0DLk0og6/T4vMA6d26Ti/tI0Xw3cYntM+fwy2wXDNR+
                HGUZ/W+QiUfcMKkSIwUyYJFlWDSjPFC5IxUxR+w+D+lb1anW1xm7MchB4bhLuGD+
                +LHoLlMCAwEAAaOCFWIwghVeMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAUlqNV
                ouCccyhFmyvO2F+APDhaHLYwEQYDVR0gBAowCDAGBgRVHSAAMBMGA1UdJQQMMAoG
                CCsGAQUFBwMBMB0GA1UdDgQWBBS7JkCr4cv1bDU3f0pGoztImuJeXTAOBgNVHQ8B
                Af8EBAMCBaAwgge/BgNVHUgEgge2MIIHsjALBglghkgBZQMEAyEDggehAE9u/9hl
                sevC0S0ZRTzndZ+FThMrBBVZSSsxX9WoXLCm25om4FaZhk6Cza2qRhhGUR4ITGY0
                G05yE/TNroLL1Um0h6GiN9HJXO7MiZ2tit4O8/hDOYAKXkVE7WCxisrUHnu4CAMx
                fLgfjdghdxpEQaXtseRPPkhf9MAbv+Tej1vFDQL5/s6uoSkEjBXccSlD8418Xvku
                JGS+AEAuE2mgv8i9oBYh5ju5XyrLI10MHsIxVXd4RPB5ukKiAxKqoqvyIPrpjgNv
                MA8ILeIlrN8hpbTHS9iaDily94LYDzAZbHtUXquj3Y+CxU3K6HSImG6nWZCk3kv3
                Y2TmNgORR7BtO8VkqCH8TK98UAK0ATTcrlDWRSiUuMrj9UEDUovPdrH92r8XVj07
                S0i1P/ZuXr4Np+uMEdU0gxijP/h4CnrTyIQzqvliBtiptavPexewX31PJYaDNk+6
                IWmD3HC82NBYuNADPgh757Bm96iZUvfmgjYTXHDgWgdhf3zFsKPRm5TYcYrs3XSm
                ALQSKvWszJ2ZKUG6bvPBbILsFm9Iccp0gU7SH6CtbvR30CII8I+r7FKWOGGkfN+V
                eNWvy/u19nHMcCU+l+i9odL1bthXUlDGyY2jDwIozDacnVekmJ0dreMZkTaeomF4
                zWekd0BeYnQpjvmIiW+hp1T9jQx8EA7TplimFwXKjTm6XJs1or6GzCO39qtEUnuh
                8aS/0jjvTv5vK9SD9ih3sfg4/uc5U/nel1b5qplzZ/HZWnxVpNyswbj3od4/BPbl
                ShCdJ+Wmr1tM7hYI4mMxOLUCOHMGJDtrMyVzjXRnO3PgD9VCSVaxLNebO3uctmP4
                dU6fbryLeaR2BnQsIK+V++/xeAjKkcEiqNYSSIEjrN5bQ1Z78oORieNm2v13OfQW
                bhQmN6AWN/4ATQfOdDsxAsFJX5flODD6mqpOroPwWDRpWYBoQPNFEpszmbSXMRuD
                T4cT/eTnTJKwWpkx9GORK3q1hrSlisgjhMkKCi+aAXdQf/WZQujk9M2Roklu7z9k
                SyyXtlGwTrqpXPUqvwSz5Z8Sk2x8CnVw317ocrsDaBjc1GerkfqkjtYXnsWzpjaj
                hEX6jPevI197R2Mt0CgEg+qFO8kmrsGln2LY6jwlZ0h06ttpjAFThO382lfH74ZL
                n++CFuHf+W+/wgYm43nzNXZjaYtJ5q4YqzK68C3b9+zV5cDISMKZl1z2r+Lmy8QB
                Iux6K4F1uA7ZPLAEb4SXLbpKUUA8BZMXxMLFIR9/bypN7dnu8h77SQx2TQnvHC6Z
                6Ev0UoRifacK8pIqOTWaKiVtrct0tTsKJS0KMkf6fgfy11xw+zbQX7eILUpn/q6U
                obGk6coKTMLjD0+baHuR/MWBE+seY67Cz/I7B12LF+kl73oJNybQFVh2cYgCNf7L
                4K5NJo6qxbQxw/8aQxfRJ+yUGuUBwt3rcELfpoK8IhsdjjdD2MMmC2PmKRO+FNsc
                /FOUjbCNq7CA4Vi6Xn344CGWtUTVAO2NWGZKcxN5i/7g6zpkQLsKu3ddpg0nBH+W
                lPQ5GBK/Gs5J7lDZqvX8wA7rjQ/41vrqiqKagW9vnkFFnCPH2ElSN5u9LdeF7Y6a
                89cCCoILWRkQLJSwKUuREDM5dwpWTO6fkDIoHMabVD17F5OPzaAYDB4Q/v7OvMuV
                TIpPTw+KreW/z176baFAEdMK0pS27k+Z0FAbGKIeCDEs2S91JMGH4fm7/hwYrqhu
                jF1uEKbFiMztqnes5yxbodTh5yoQl8BtYjHol1m4uKhpEDejsi1LibQ5zZicClet
                bW51VkmrTUxE9uAyUuxFXeNwkNxlpYLjk2oYdyzgL4NbYD4b7gAfEGui8QH9zLoo
                gAqE9FLC8kxnstsSTaZ9hlOosw25SEGC1CJitAjVq/VIgkYHvj39YAeVg4naWPYQ
                ynlks12C6hfyuL2xMUxNbc9rggKmgcxp2q/c3j4F4Fg4Q4mnD79eA16skQT/cWP+
                8oBEUH5GAVJQ5sWLfRzP6JTtJhbocHwckwW+x3zao1GYD3pvhO4xvBMXP43aHQzy
                Lw/WP8mUdH1cDkswg4gGrBjQ87E7rROkOg/GUdk9AkdOP4krTqnEpKplxU7lbo1f
                PzYfL5rWeYDkSCvydBqZW4+7tqVrolZP9C/EfMxvpe11rOKICmQSMyVoOyt5HYIH
                C8mSVwmZoQBUPptzJ9MIBLeZ2E+j6Uy+vvOFQgRtt7FCRIWrlhoAcASiD3gkAik6
                qLmWLSehQvh48yL6lH7aezDQumpz54CoLQpQcYNQx2IGhwKGplkuYa0pIyAcZGhl
                BxDZnVNlZkkH0VsGMMXwMUz0rWtZRD3nDOjBcr7i9hbqh7S1Prv7lBFB1ZoGyXYx
                5E2530W+DmZshNhUUaiwq6sgpq+NVy44oOeXYllQdcE1sic1+/pDEmuiBIJ7ZP59
                EvozumMChFRstYsVr4eDAIdqUGInR8iEaHxF6BVOKRL3q6SpUyvtIHtR2CnP+Z5y
                j7kYJiCEDVXwZNFFRIYlsF6DUGOW3QTdMZBfqQkFE9GtVNIyFS0hPv/hcKMCsHs9
                hZPy/gsGL9CDLhLn58Zqdny9GWgCHCilarPnMBQGA1UdSQQNMAsGCWCGSAFlAwQD
                EjCCDPsGA1UdSgSCDPIDggzuACVg4vua28/E936aoQ2KGqdZikwmSdTUvPl1rBeA
                0nstFX7yah3jTtwIZ8T3lEZq9Yj8/tuxTekq+39/SPTSu/hTEH4c9WQrsAqj7/Bh
                vDJNTW9EeYJpHNzUBot+a/mvf3dKSXsVrP9T4eHr0JHGnDctFHwsBep2KmujLKFp
                WTNRH/cWhLQm1WQhRRb7QpmdtdnFuGpextwaT4o/89aEA6Qfwgi6/GZJwWWN/13Z
                Ly9Lfdjv50iyjocxc/v9hWBPSxpjPx6jBdr9OsnkQARwBktBss8ezy6N9/UWEzhf
                X606XC1v5ZwX1pmTma3Uoh/X5Bw97h7EMfxFZeLRfHogWkNr41m0QBu2CgadYENc
                oLn1p2L25+ampOucmRntbbkOwrZ+HNimSAxvdFep/3YzRrFUcW0nukxSn0V+Ze9/
                ZgEquIJI4l2gQQAfep5JTAFugmUpZtJ/xWteToOlx1o0U6L+RpArvz49SLb7N/6c
                iad5jUJ6h5pfps7SZMSfwuen1it0VvyJ6QEiJF6Ft9pEBUHtPONKdeOAeJpz5J+b
                bqoc+BioUhUG4hHP0yMAARvaHqabG05JoA6sZWPKRwrZpxf0XHDM+VfTz59eA76+
                CqfyJJWtvKjSfEreWLBX/qHn0P1oDuEhucolJDjtKT8OIP/IjnbGFq/8oqm+1NNX
                p1wWpVSp0849R665v1mbKpXOTDHyUdI1VcU7jJD9F+DS5l3MO6mmu7A87Kx2hyVy
                8DemoHqglM+0o7wVy43ijQ5EFkRhWGqwCrmh4ppPdt1JPX3qjMZE9hmNpKqVrvu2
                5npDmA+GtRoZCOZ1WISmx+VW4Fb4lDtAFxmLqqiKTnL5SYUlPsj/nE2QUgWuu/cY
                KxWTooRI/i5hEvX96kq9h0+T1Zb+2BSG6Nv2TQdgAs0fJKGA1QXieG5NdkcX9gcy
                vnKbwwJVdVrJSLQ/Qjnutkc6AcFU+SgcIaxd9fzr47LdfVDEglFGw/1lTSFzpZ0J
                dK0pUSq8U7beyFjwEboVnEEuldwHf9m+oHxIwypmRZPkk40rwsITlVds0BmY35B/
                CK3Us9oEgfgfUgi8gLchuiyM0WPIJVXlgyUiKXd4ry0TE6/2zhuP88lvuXlkG7oM
                ZclsCTxYEOGteCXwH5tsPnxFjdeMofTTLsxdfJsbit9jgaw+O3g3/gl1aq2cVgmp
                VUP013531TmmGb7pcKymlLXa5y9CMWzpzXLOuqP327cto4M8cpbT+AbZNC79OyTB
                kn6aIn+xEyN7gT1TvbBJ6kRxUgAJ4gn3ww6eodjLcMr+bx8ZGOmfn4dX+K6qZ1OF
                7ZqSrIHuFOe74BcRk2gdHOVRTkdr9d0Vzhe8PSpPCJpNr1/oqdo1uR23Xfbp3c/J
                uswwt/qypsXYAYVCjlmI9jBNZUmvdnERYcGygm5b0J7kLhZhYQPFg8rQSHAxWxfD
                rbIvgIlbJENx05Bi07W29lyXDJ7Cyq5Zc2J014wDgPxGxStWyekCMUNOsq7cMrNo
                oMZG8gAJTzR7My2MBrCtISrqE0IKgW1pXM0xUu8h952ntk392nqAsY6ZquIY+B3r
                Efdx2jPUNGPZX9rgkQyMqiyYQXzvz66HkP4seRfBktXQqeIRQDPc7nfY591sT04G
                D2azrCAtmp+oFZd5FLD40lvbek2P9E/f/uy+6uSqSmWjKem9aoAiDE9tRw2vtNBp
                ZCx5bZAwu6jFaN0zEkOVJpXsQQq3a/Q3yAEcf+btMrKmCRYkKgXnxUEX6F8oAUIb
                UtE7fseYzGUNbphkYxt/v/3NI35rFYalCJopW+oUB0w2eavwmiqD4YaBFNW5rCGy
                GnrD7fkTlxBrMEQOqd3SPPLu/WO8cwrUO2b2fbnBV15YyVYAGF42aRyJvTr2HKLR
                3HxVC5f752PU/e9B77ujTsjdOlqEwgRBhYnNigb8uS7Z9dNf1KTpldYLsSvJ8Xr3
                c6EZC49RHwBIoK1N6gc+Ai6I6NJFVj4D5FRlR6GHfvZgL5G8uZZJJK9bb0sGh8Wx
                pBCKmbyGriYRmOrOxJYrv2zbqqDzblC23ttplpsf00v2MaQh57WHANvRSVJuWMWL
                YsUGxFR0hPB3MtrfEXrHJ3fTjDlfxeW5Y9RlnkJ0VdxiC/5tSHJMdF1UrjTC9v4v
                NEeRE5X5OOpp/0Yt8tRmMteOlK2er2J/hbIN/2T1mNsvzCwbWpjoD2+PSp6jMvDy
                7cs70Nsg5HthXcBp66mBkMxOUpjfvCSjXMGGwtaxzVhu8rG/NlSGwdkX0TAQlRqQ
                bmaKJ3waB+AZKwCmmXXqW1f0XIMFXgxsExLrQgBm0V6UDVYZQrty5OmGIh5kz6YW
                xG5ERpEIZVWrCDnUQuw44dAeTdkjPAXtVIy1O6g9RvM1L44+18MmrMO+rzUDc3E1
                6WmBkt7jA+TZVv4Ivp7/Q9SunMQ/nGi2qmxTMK4zesQ0zohp2qOPmi0C2Cu9bOOG
                LimZmYHjk56bpF/blIiNL8YjH+hmXJOhVZmDabo6bhVKb03XkJDi6fFrrOrzvHgR
                5h48vKo7vitfmP9y7T/SBHo/E0LqcTTGjWtvLEshuTBf+cyaL6A6/gVoDm8qun2o
                T6I0MdD5P10RgOEUWBCJ/j5aapbF5dRVxxydm6WGq8KSvxsm+DU7pOhoj7JWFLXZ
                bWZOHQOEt7zy7e/DTl5bXG2oujgQy4VTYsko7qT7CEAwa2eQ9VIbmeCHUfSt/ADj
                CG2Z9D4KQvUSnSRRK1CTpL5Qf1Kb6yt/viwhJ/mX6oubs9aV/E3GhaE6wE04hocW
                u1Q/slVD5kRNjEHb6I51pitd0wiVioVvpTfFQW57X/goc8sNz/lCKOv+kqjB6+6d
                jiXHDJs/6eVrZnnl6D1v6uYbQV188yo0bMRRE4/m5FSffg1I4GYt4sv9Irz4P/24
                2lw+UEP9MJuvdh+CrhWuipEnbdMgmpEjtPM2XtGalZruvtx0BvndZmJnPifUih4a
                V2KRALMZ6BYqsqLoY9wIdrTI/E+XOSpvQAzgQqcMNRcT9hXE1lBDJPa3HW2EsKTF
                NAZ4qB0tV/+hbo3g6CK5Mxq67Bl+iBsg0lpgh13/w5Wz8kLJeG6NqTkgmzRdV8OO
                DYZ+l2LjzU6EunPW2xJez1yv5u0i/Vty+3Bqusu/5q+hAacQkBkF99v5vg50Xa84
                wC7dloLJVnrR0SkP/ZVd3LxRm4frZDm966atBZYnc0CdyBqYxtaV47gDnvbj8pmk
                VLo5QToM8+8CDtMDc7HAJ/TN/hHKy6o6AnKaKESmRf8byJWdxmaTsL8qhXrki74r
                TBHT9lUTs6bBFz5HTYZYGy056ejOW9bdyhlRJvjxlv7EmL8OxEurpxODIVrW7QXU
                76gCm7+UZzm+T4gJ1k8kyVwP/hCQj+oe3xmBxAfXnUAo2mwG1PRt8RGcSkG4PfQK
                b7wl8Atj3VFLXvctU9CLG8USa+kNo6/ABAnUlbEsFAnvAtIbKc97Rj9tnUazjJLQ
                5N5biQbTcsoobZDNBDvsAWDCZaonrmTod9gGbbX3FBpXMy7GYN2xAiab1rxo6P2y
                t14P6SlkQZ+LufbLfUTaAl6RIXB6uNdrdn21sABmzm1MWRuVN0dyg1VC/bcnsWsP
                FsFpBZXpHmjXcT4okriSHQTUwgwecBfrwhMMJ8t8BZdfw28AzLn4eIUdCSrvcJhB
                EUiHnyM1sVDQzRRHigBUMPOv6uTTbPMRl+P4W/2ewOKkeb+fR15RzcMPP4YtkFIR
                eiCENVuUPlouAj3I5x0TQF55tJ0s2ZrF0TCM6EaHl4Ll4yPj1gjkcW4B7jsXZAYM
                Mpj8Osp2HYIebBHOvdlk8voPFk0CCyngg1Gdqc9CxYhFNfvzukmnHIjrZX/qCeTD
                t8Y0+h877J5HSF2XTj77xTyZ0+zKV6RFZ++Wr1KqERDW13G1e36NWm2OzSLdXsvO
                uF1hfhDFWQMjxNoh747Dtw9cPrI+5v/Sm+jGlFLNDBPb6nz1qAaTTosVp5gk9WsF
                Ow4QUa6aWP9kRIv0v9cccW+8Qn3gGFDeyBkDwh/A8x6RrKgqaKsLZkgK2bRqY1+7
                qzzcTpnKlQQSKVw1T1RiiTCPk8PAk8IFDtM7/FIfacG69BQ1Z0EwBSs7wihw3l2e
                ocqi/wOGlNhkqt1C/cHKj81znFnN/q7cozNQqV84Iqd/+T4/UFD7kfOfxRrKGHDj
                pCwq2JsnOiM2M8vvf7/NRyFM2o/YQrn/1fZH0WPPv70/1x/UCmJAsfHpVS4R8bJR
                ffncveQApL8sqNAIdq9FJoxDY89yqr2vqFw1QuGt6t2L+Yo9f/late9+qR0NzPyG
                4584EzGTn6UEZZi+xc7e8BxYd36No77V/ilMe5G/2QgbeoyZQkahxgAAAAAAAAAA
                AAAAAAAAAAAAAAUNFhwhJTANBgkqhkiG9w0BAQsFAAOCAQEAmfFMtDg4S6QBIhZR
                WA/rtof890doiLPIp3NDmAOQK9vggYDvhfjroK88MlzDzfT8vA1b9RR5NTNpM+Ct
                WtKZ+Jjnh4cVn/h5+PYkeNqWNrWVpupfuWD0lSIBn38cp0SSGtvfehl6LzLRS/oh
                VSjbbTX2v573E4fLnlNMbqzaSoaLiSPuZXz4bqYdpUDrQApALWFl32QUpyP8UeH8
                0O8Qv567aNj1+UFE2Hygh1cJdSEGUrVridaBBvBF2FrRggYO3vmZLhN6EHzzpKZB
                uffaADOzI/lZ+6ZO+sB7BhVK+cLigICTAOSxSWcXukOk1FogoJkr2OaN39EK5O95
                s66g8A==
                """;
        String differentKeysCsr = """
                -----BEGIN CERTIFICATE REQUEST-----
                MIId0jCCHTsCAQAwEjEQMA4GA1UEAxMHaHlicmlkMTCBnzANBgkqhkiG9w0BAQEF
                AAOBjQAwgYkCgYEAq7nSP64R/0esBa37i4nNXpYxWP6sCUnjA4i4zoWkuGBYBPzi
                onBvJ5qbQd2+MVi+cqwAeLbvzcoOmHgAazVkyIRBD2suwJJhzwWvB8KXnBWsWYmT
                MHZyPv6t1ymQ+yLg2SzGw6An4u1PMmU1+PvxiItTO7pi37KY4C6Q1/hbsf8CAwEA
                AaCCHH4wFAYDVR1JMQ0wCwYJYIZIAWUDBAMTMIIKPwYDVR1IMYIKNjCCCjIwCwYJ
                YIZIAWUDBAMTA4IKIQCpCerfK9QmnjXeEWCFMedaHMH9NORKz4SthwTFlUL9gL6e
                ce5xjS9iMIY9W286aa1QFa7Z6Smn6Za7cqQQkV17BPBEVNc8z3QAj54OXctczaBP
                CvZBytFNXENsiXMK3Vw6yey8olM+WAUhFeinuUP5ccyyySIVBGdMyndQFELryhpR
                vEmGq8M0HV5Q2gwqgvuYF3JJ/tHDMjns2Zhyo6n37YQUoUMtrr0+PNYnkgzt+1ZB
                2XgAtdpGaPqI8wi+G5kEUkqth3M1p6htTqpA6CHLchmDVkvcAZuPQw+8BD0umt1J
                hEwPeXRYabwvzMGjWtBI4csm9kP1w/HgQV52PiU7rRM6cyWQFr09kYNlO1PZ1hCK
                aHKqKQQg4C8GDPIcvzKP70WGCTRzIGdSnjSElTqg7vuiMksoZrvNoyJlU2IpRp9X
                uKDHX9Es9pj1xyYQYyMvw1opZx3USpibiBZvc77CEcVW5UelQOU/svqZG2bsmnba
                tOOfO9nAlX0fyl+CPu3fHBeItJLS+p0A3vsE0e42PaV0V4Aw+1fo1jv+E2TXHAdx
                ipbRpSfVWCJFQmB+t0n7+m7O1gxTMWf6R8qFqHiegBSjyBKKDYKPmSzH9gnHvjfa
                h/OEjiWoM6xywPCcB8OCg2qDZw+qCsXbbyzvu5Ifpw8cmMSJGS69EY5OyhP0X7xz
                wMP06sTfYLvz5dpWA43ZqOKyCtJVnxFYrG3zWTHd7tdJ+k6r6Ca9wLCor1xh5c2i
                XjgTKVsQnAr/LVwBnIfv3T1RATrRTeLui4yr6CsYl9grbIvV1oQnyrH4VmsyraBp
                eeQ+EE+unomMuhiqFInN1jWfgZF++vQvMNdn7SN2Yc38L13W13Xj709ND+UHlC1J
                f/ADjilxdVw/sA5C7uiHIQeIa+dii5yiLVrIqQcBJn58P7iljFKx/3JT1eoyUR2D
                saBGKu86X44ljj1HkGRyNfaA/PvQenZXdIphTzQlN4347M3E4loNzsoZjuftFNHV
                UELQxA9DsxdDlyHT0ZqBagcIAgkPBsPaVQSoboZ5EZMWcJZg6br4iXaT9Iy7lD7U
                13gnudpcln/kaIel+IX4kNBHXywbE17lS2W4/ehiGNKiHagohWmXV1E3SCyoFpwi
                ZjEGxEpkw5vy0kxsAsx/0LKEgybt3KTkdyhqxG5IBWCdQnvBxR9zxpa9wCqpWhD6
                1/YleKEZqIOnaSCCBgxtz6Er8B7Y5uSyrA6/SF1ivMmB06sz2Ge2D5wLLSB3N/vA
                yl/7RG4Z8vfAHmJLHVfe1cFTwx0+XcubFu5MYfgidrrn+ibK1TvYlp/MUlSqrCyR
                a7vAoq/zo7roOW45fTdz8WeE/Rl3aZ7ly6duZoRRJntB0cQclpcJ3K/DOiQWopbw
                WyobrVb+Bf5XyLTdn8wfSRJgzZvSfqu3T/RY36NPKMucwQQD9ElHH93JSbGCwoe9
                RfZP3cv6REhxDs+BoVhZWXLRV3guNtMLKaUhmvGHbrNUGWHPBTcbnRHtHy8hMh+M
                ktq9kye82o4d1TKt2ijattDMcBQkx2ancCIUthNJyxnBU1LD3CbN2omFuzeCQCmQ
                VVyVgoxErL+wuxF5+/zmeO59RCvVpy1brqyF3FeJ6mxkbmz0rWHkibURUHXxYO9M
                S7SGyWLLO9HH+CetJRk3Dgc7aOR1T+CTIwn8q/FVlitbGmGUwd871HyJaohTdRXe
                ifMxYTPFyGYVqagR1fuB3Qu2IyioEwOfEg6pr5phJQkJbMGagJ6Oc0GU9YVgn4pC
                bWEKBX6fLRMNH84Qx/Aj8WNcLi+Toq7I8P5ZhW8rYQb0meILdw4Dk0sVKDMWCJO4
                SgeurP730BfEOqD/yIxJiN/nz/iGY1EpIJEwNaawQMSgiaFsS5Cq76e+rGgdimB3
                et03nw2VAhrIiOe6Xyh1FXS6eIJHHt1I9oAdFOMZkWuUMOd0t0yqa/LKL4APB9Xu
                jmr6Z4qQdl++wkNJNTYKCr6BbEq4V2070CCKCibxzFOy3gDVs6yX/jlBya4vAvKS
                tjIqLY5ONbN0nhR+3DZ/oCBIF3rYLZ3vQVS531qVLScGAigY0xbmeNN+TWUbIGXJ
                Mp8xOlkzxhPQuHgm/41NkGE0hjONnQYez4hAJawwLT4es64OcUGZ3DbpykoonqJP
                B3kapBlh5qK9X68BjKLHCcpWdkJ1t/ln0XCZa+0wnW9Jby9c04zJzXuas9zGX0c/
                5IE3GpVj3GZrv8RBU5Xyo8U5ssxAoUh3TXN8L9dDe1x5l7uri8iNi3cl1TXJryQ5
                QDKKVhjWrivKn3Ia3zUq77M7VpjwpRGRogYK1p7smqdw7CKjK59AUWAi5NFBN1ur
                9xoH3Pm80ue/vMtvvSSIqCR4QMoXEpGFo/2txYHAhFcJFJHB+nsungkfhioryqDJ
                Anx3yLM3mcmvuL6IeDtB2S1FXIi/zsqL5qnNpE/IKLZVF3euzRsm1gUXSFb4/bH3
                D0M1S3ovLb3SDiiBp994kBkXF0ku4M8ASvp1KLl3LCwVkQobCDCepmxc6roxEHt1
                NQTAnliyKVnAwXy9B11Mw75U3FY9rxzY59sQqvkLKr1m2/BP9/XEJhZAl6VzNu73
                MmKyoiOGLhyb2sMyNV6GwYQxmFohMpO2td2VZqG3oUWlHpQa+zcQ1mM0La5lMz6o
                LWLjYHeEmFfM4ym/QRj/lCRWp7BzwPHoWf13ebrxg9ZTt+YuIZv2UHbcnKxCxPJZ
                PwASdvUVRSONFwq6WBVuFy0nqHlp/jNXbKwSNKC9BBX1LewsTE7eKijvPECFJKpC
                9iqpNXTz8jLQE0NcQavhvOyQqf56aDpJXkNAwXWbB0U9h7hEurhG9TxskpsdVFRI
                zXftle9xofB4TpdQg10mE2xuEkOmGoRkzXEA4Hn+i6LF18F/W2/C8xEmBeKSQHNu
                21QjdHu3lY0od0dubx24BNdDUoc4y54yTa6+sxZhLQwuHlXrGsxww3p2uSuDSFCJ
                lh/AewfE8WPQtUcDGLMzfU52Ry4mqndfbLhbBaEQQtCmXbp7JoDZIKYgWUGPZ65S
                IKszq4CRuG5D+RF/W6lQNPOfVGYWZeyYQJNweebv5N3z+oZuOIF6u0bLpablr/Yc
                ZX7HHxcFJScL4uJ+n6v+3O0czIM/ro/PJCoL7g1LlR5oh//cf3rLjvkmYbpXLcu7
                ToymVpjmf374WSu/JKrKbCQaRMcf9z6XEnMAs/fvWORMCkeCEJngF9PgwyCbmW0g
                QsX5PzU+x1IntWLLV3UYnOak7WPPYdFKzg/uMxvcyUgJOL39eyymgHedQtf1almf
                Yw2ND4Q+Dm7IC0U62stMnqdIIpwf4sYpmasHM772lPH2w3jKa/qLulmUZirN8dIe
                gT2ZKpaBRxmwXXvIkZVEy6NMI9T4ldUiSHm9hChK+zqO2Z66FFCMBZlKuZKx5Bqo
                YEieUDPxAQN5+IvR4OcwghIhBgNVHUoxghIYA4ISFACH3Ndjml4q49Vb0uL+7NzN
                Dbdtd923hJpl94YvdYZSVjGMzI/KbzUTkCGFKqcMtUkus9WEWLyFPIj7zan6cbyd
                i5PqrgUCkMJEIF4kpodoozzgKAAQ3VWu4Eop/dHsgZBRVRBqIFmjqM380DJ7TquX
                gS6EkDm6KraJks5w9lsmDnQL0qLY+GNfspK8Ep/ggkkHnFgU9AgcxlWpFCW0zqEi
                f8muSqY2/kqtkFFe6s1EdE3mFqVmaNWfG9+fsBf3y9KCck8sY+4MW29ZTAO8Ufbr
                rZc+Cbt1ghnMz/+V8gdjwPouvVmX5s6moL0Mb+4ABPplOTMB4ie0A0cjFuBPGYji
                27G2itwYB3eiNRtUsYoLX0IePAah3exrN834kmS01V0hfDlDPbIEKpDjdoVB+xie
                XliLJ9u+PdeLBAFPA8mVhpnYGBPD+FHIm37fWpGQLWeV0O2Gk2h5IKG1PVX6Eom/
                Z20LFjITDeoBRGqVtS/HYFDL53QYeIS7LQ/pQwpExUKvGUzM8I48tgSGwaImvJKt
                nK97LTnSanSYpwsK9Tz1oDRlz9H3Ag7q+b8jLosU21B4TLhbT6dH7z7N0SnYh5tW
                xoaObGVksJBhD/Zy3t2RfdOckppBKZmVlOUHcv01MrfKuXrF0SJvzpF9Md8+VB8L
                E/FlSCL+7pZMB3HUQmeBvX7oio094zhLN6oUe/QBDnXVX8TAYJXK3TfWAUFJYrmu
                9AO3XTsRdW/OAc4h4QXcZgasIfKab8jqR/oQqAdVi1KxCdZVCiyZVoXtAp8tB0Yr
                t4Pj8tTaDlvInORFNuletlbYUlBz4Z0R5MMajjzAhPrWw5K6mN+DtWZ9sFzHW1cc
                gVan22f4N0Uc9CsWtYvwLR4xQoVi+E5no7/ws8hPmm7h1IslDS7IDxayGo4F+Uqr
                FEanmMKg9mEU9KILWYgf26eQEORXE9T3SmWIxXMEAmOJJfkMYOitD9CP4+Pa5TaY
                MtNCzWyiYkw1/ra2/cnm18AJHJqpzbAeGoeMD/Vv7a6WXqbLfMKNKz5P3B+FTdxK
                L50sD9ozSI2FvwQ7NpEPBrnL7OncoPHGQi2NkGCyJK6AZf+1qxS/2v2asndj6GLb
                15qvPmgeyXtGTfZoFbcx0hb4QLx7EMILjtOrJzH9kEKi+EI+srL5shknYhRCGLdj
                74lS05HTnKHzOii+2HamL5AMP48iDR+zgvq7UyJ9LsdsBNeu41oQYOnmj8gdcH/0
                DssNysK4udLluzM4HTJ1kRWgafvneRyyjvtNNWpsbtcMlE0JqlAsysXmzWS5Xq+w
                ZbeuksuY1TpAhMvbTK+0LLSlljerCOJJh6YF/QpQMgjWB6461ZlpUj3q3Dxd/odt
                GeONAlClsqHovfvPzDTzk2F8KjXSSSK/lSbyIHmo1I6u8z3lBtLVpgt58VZ4a1fJ
                jbMePz5X0G6wYRlpcEOaUY1P5ALWJdk8gJyu/h2W9QhER7C2B5BFp7wJXeNQ5hOA
                cL+aU4Q04kxJkj70suOOgHkoP34SMTwWW7bWfMp6RalcF2LESSPUQaSVt2K4ha80
                A0ouFSfZo/1PeSXuezQpkM0SbToF98b5lONX3nmAH+KujKZJ/zynlrN7WTf+2MsB
                aXUPQh3qelkXFI3yFOt5er4mT1mw7aIAn1Ch6Br68Eq3EJ9z2K6bxvCv11JmtS95
                AJGGhw+D7T9esEsgDQMQ8g4/dSvclKDa5cvVB51X40RY7n4R0R/csuLty5qpsifj
                N1lEdLcY8MpSgwOgrWBFIF11vWjjmPmAtBc+VCFTiKrj8Eac4S3Juvz4tr3Iyxru
                zgVlbFyHoAb04+17UFucWPiF3N7ve+9wXxD+kjpR9CArXDmiQ0ibPB9A53TxkStq
                CJtf4redlgSkIfS8Wy/Oav4AVdye/AMgY7XY/O2ohrjWIY8ca6Ivg1zXXvxo/dRZ
                D6zsw/zTvh2H8a+JwOXV3ySeahIwtWGIx8qPfMDNF3+DGf9NJNjzxylomVjgOlgu
                MAlo4xjpm4Y42bibZprTEHrNTthu2vhF58UZ9G5KZd3fp2rT/9hdrLmmOael6sRp
                jS0vU97OefqvhtOw4x/HkdWd88m9U6jxheAfZ97yeXSkqJMOx4rENGvSiEXlzv8o
                ATJCaoeqybXiWE1QhspayJoCoj1NpYhA3eqgpR864iIprKWLvxQgvkbMyaw4q8is
                V91Pgoe2fSnhYz+VMsu3x7XLrapVgWD8X5e+3H/M8Vr1RUNDdze2ysmREZUOBA+A
                kgO+ehRQXJtUYHBcGKKMEefph4sVIWmZGY+zK6LU9D6cZT7gpJleBXIg1uH8jzoK
                Nz7iYRkSKyYWZmCnSMba9cUfummpEU5hC/tbW2joZwzoBQueZC1GpUDeo98QdE7Q
                dhxQbDT5gRnGXjP4BPRFi34e0EWHkKVkejJegzceiq8qHZ8Kpyb/GxAOYWIzp428
                cyrjDKJiKYEb3VGXfS/30RAQ9h8KYB6VCUkcpWIie/VvjZAfopbY6yVKol4S96oo
                UuWod1KmMO45G/xnIP79mGyPpfrgNG7qvE1cnyDYgrJCcOyfhddAZf518/ltXzW2
                ZdWOudTH2uDQ2m/C6pdnTCHKz1U8reBatp4e8eZntAh3tp8nHMz3OpvpqteNGEnm
                femyhC1m+meXzYVJ78bdyfALJoQRA6bLYfawhcg6jVShFkfcDbt65V7sNkqvGEoe
                GauUQioqgcEcpULOwhQPc8nzlB9bDWQc2TU9sHiNAkrDUqLuVSn/IXLJspvvxT2P
                PsTLqb1c55k0ujkbWcIvwKU8mPp0V6dywA2Mwktq36DFF0dA9moeHdN+CwjEplYR
                V7s34GxuTxSzgRbRscLsthwybSAxBTEsLu5zg23VHW//fzBCU2DionIXkQQlsW48
                fFHzoXBceJjcFLm/BeGGQl/aksJSSc0R125BkCm8/2TLF4k++eQlYXdWAtB3LXCZ
                su4thOXSs+Q+A4X8NlUe7b7OEqM62PPg5UJEGtFXRLQvzqnNdZdyETpzloGQj6wu
                3gZqt2VPpzROL7ZXWkBDo5w29KgQ5T/a2JSPbb8VBS0lEboJOlMmRT5e2rKOysl+
                HDeaTw1BD2+bPt/6JsA03kjewyFyWqBPJzpDZ43ME/1Pywx2gkUAnyUT9GkjnKuU
                /Dak5juHTmj3fVWR4nTHMI7ZZIv9ponZbFz2QaZZ9hdQkTk90TfcuwBPEhm59Qb3
                RN7Y6Hy5huqcV0eF4UZPpMSrBGLkoVCIB7UQrZMpTtKIff4TLz0QaTehvG4g2SNJ
                XD+GS4PREEkKN5CDFPe/OnDZyJYT8Rob4oRmANfqWSNRpMoqy4EVaDXqieN3nkj2
                nwlFCmy3K3MBIJhWCnqF0ZBnKHKHUTr7+473BCX+9XE+PqahAQiOqiH3jhZpwJr3
                eS34PLvcli00z0s07vk74LJv+Typ3/Qctm2bHNy/7fqAIFef0a7uWjlV1lBZlTZo
                NQYAys/S5i0d1kccFrUcfxG3niMtBb4sERXXIEDWU+QZP2x8u5B9UpLja0oeJ3u/
                QNrAoWEOKbdOe2xM5kpA03/tCI+oyDRvELiE7X1VCdZsiMlXI1mw0sz89aIzqMey
                7RFNtRYZczvx7LDZOM7/FZZctfOqe07nfPPbaJE/J++fMBt5FabB/Bb5jLUnb1bx
                rO4PAGGOxbQI1l+vPPsYnfKTmAp4dJMt/7ohZmdlouwVvbnhus4qiyUdFbj9iBy/
                DPYnyiRFwePCVDA1zaLvULKYbveZcqQBqrBG1T28jGNdPmQi2OVRMWkrcv7Tc7Hf
                hcL2W3WLKZu3y3G3VjYuuHkK5OoccpFC3C+bBF+fmGDI7M2WEngMDnW0RzVvZ0+K
                tGW/0n6e5QZ2UkjbTm/2cyl6jviRbfrKlnWEcOQewrTVm3ILEDRix0ouYpYcy1yb
                7lOGYOV8H1b6N0sqDptvPrm5hPFES/zMFCquCcqUis8xoG3Ci7FxmT6LfPuQyoLM
                i2nEZUO+ejfYaQtzgdPTakK5l0+raVVO8byuh6/61MRhiHQYmkRTurWRBGzczyGp
                RGkhEVI8nrWQ3yQksXeas6di0FziU6EfoWNs6qzpEvRTX1kmR9upOoiK2AqN7rwR
                iulO21zwsLBqIvIDLySj6Lvsfs6SbnrPMqqLH8hsQhoUoyD9zubBvNyRe3+PqVcX
                1FQReNX+/cscaxQTsqPv8sbaqvbt6r/UZB1EY5aaEHW/ZAGOkfrfJHAU/OTPmPoT
                RN3gcraY113uGezwkaF7rQO2ulJUqWcy14nb8WV27PZvlfQjPqI5mf4V9IkTz1eZ
                DPUtRAoKdBeIjgZLYGMEJTHwwCPdEPubm5BDX7gaiyt7Fb3M/xyAXlbrrX48/ht9
                HOtUM0FZgHM9fjZRHllXEPQywU8JEcIfltoJMRVm7hZvH0jrYXCX3JeRrsDvcC2B
                UhH5ZTPGWx5tZjNgfiwBXuYCwbgfb88ldUt/ktD9ODPzi3S/9rHPnVu3Cx3H+M3Y
                nemjs6mFkoUex7jc/ekLE5Jc/k4lLkaw8EbQGALufdRMpSCRUqTbh5AQypNfujVR
                kVcoW8DOMqteoz01sOi/46pBTOOvBHslnYe2zeH1/elyCpkB9pe2SN92ljx4es/u
                m1GrrEVV/o058wnYFDpdxVoSN8AnYGQ2d+KEYu6I4X5YEi43CpymGeVR+HmWhbyi
                XucW6r+mTFfhuK1nBk+Ky3xpCiioAig+MNK1/AQOi43uAZCLwUPhd+bZyii65LoA
                yiDwZXdhyvU2PTxhK1cHDUrE244+KHLb549MkMhb8Xci7sCuCvoL6mMx9ZK8rG1D
                brxbbm8XHhn1ZqNKe11WtRHl242t8R3W3DMzbK+lUpt8TZhcqZ2WZApRmAs4lEQY
                yZC3bMg+TMHQnlRcIb94WKnS3u5iPBDMoQncxE/MYpgO87mFJKsdSAg6ri4Qn3Ux
                97bs6C9bdr1IQPlVJ7f1KXJtVeCdoLdU+K3H7SweKuYtUqgT1CeUaLwL8FWT+K59
                Gxmrvh/8gz4zSfo/uxscPoghPoxoVzVrJtnc805fpz2dETO3+pDVzD/mJjx6EhAq
                YqKr/g/LWGONfmgql8WC93mfCHY8/DZTf705Cobrzi0P50Y6UbvGHNa/PZy7h+Cv
                gju8oc/QAhGvQmSEozc/4KpdZ5uNXgdeAkVWi6/IlEu1r0elzcsjY1Nwd3slAfqy
                Z55lYg8tf1wq3RkQZIbzDwy82rbUfWhPjnJUjSWu84NZH4wcNrL2dz2O4U7UKkWU
                I4nnxfmL7C6noJwTFXyAjiWJvgjdsXWi6FH8X+9m6dU/il4nrOORw9qOU+vdll4a
                6qUBXnIeneB4F1p7A2RJQvgdirtklrTNpLz7UKKgtrp9tR/cN74QyMaIeHdFULN5
                5i8MypHELEZkpaTF7/t3Ag0s/ehlRpCArbM8pamlvhZYtC4RfsUAQD0u+VzIXKYR
                zNUdx8kQM6LULI7eU2xoy+bkKZ2Ekb5UlT046xAmSlzZHWSTayORRcDmtEQ7AnYk
                SlhEVnnJxz8c0UoDBfYS/xN+fpsMWBKUcByhuuMiUFnNolKocqgzyhQiZJsn0mPc
                41OFOVOzfttXrIwAdeXIyeZM82SUfvnZyfn43HjHWF63i2ouaA9jfkPJFO6aAERv
                wh+0Ve0AWkrvjGuTGs4VmPibiAn2vjVIYP65S3czLxHTWfO2nuat3iPwLwCnIlfS
                670lOt5zw+FaPZoWpS75hWEYshzhSUU7vYkhB1a9sJrS8jhrRxf07cdZcqMte+lf
                rmqgw46r3X/zqz3up4RLzAhYtl3BH4ZRvrJAhrwuobB33Zuq4hbjHxmTdgnFuz1D
                tPqHG4Uj6O3IAx7oDdB/uF+h5CALynQqlwgqVRjdwN8UAqJLBtJqujMTvDHqzMbH
                3rHbhU/1AJFFFJ5awE2+IOZ/hUKd5NiQOMFIXdRQ8zQrs3osOUjbD+BC3vT1uJfu
                3lan6nqoBfdyvuQha6fFHm6Dr3BwKnX3QMRl7CdOYOziMcixrb2CqBqE4CFHaGaR
                ubFMEy7tzytc4nJ0xe71qxU2TU6GsfL6LlZ3r8vP1ucYiouRpKyyxGOi/XsEapGm
                2+DiMzSRuvNPU2qRq63L+QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgQGBsc
                IygwMA0GCSqGSIb3DQEBBAUAA4GBAD6JpF+9E+r9YOgiGj1LE5ArYGDwOyNLpl9t
                J6pMafFSRjBY6n15YsZDWMGWemfQuM+3IaY+iOVEqMeuC+Hl7UNAmPIP8W5gtITG
                Ug8KbA5AWmuoAjrYhT5opI3A3iCxXvQefeSRNvoJs1BYE9/6pt82WDq4phub/v/Q
                ZMtR7+9m
                -----END CERTIFICATE REQUEST-----
                """;
        String matchingKeysCsr = """
                -----BEGIN CERTIFICATE REQUEST-----
                MIIWLDCCFZUCAQAwEjEQMA4GA1UEAxMHaHlicmlkMTCBnzANBgkqhkiG9w0BAQEF
                AAOBjQAwgYkCgYEA9y4Jl5ixO4PN5GCsRSEhzP9HXZW4ckfFngnWmG6l+LH7qKNl
                1ZpWHDrYz0DLk0og6/T4vMA6d26Ti/tI0Xw3cYntM+fwy2wXDNR+HGUZ/W+QiUfc
                MKkSIwUyYJFlWDSjPFC5IxUxR+w+D+lb1anW1xm7MchB4bhLuGD++LHoLlMCAwEA
                AaCCFNgwFAYDVR1JMQ0wCwYJYIZIAWUDBAMhMIIHvwYDVR1IMYIHtjCCB7IwCwYJ
                YIZIAWUDBAMhA4IHoQBPbv/YZbHrwtEtGUU853WfhU4TKwQVWUkrMV/VqFywptua
                JuBWmYZOgs2tqkYYRlEeCExmNBtOchP0za6Cy9VJtIehojfRyVzuzImdrYreDvP4
                QzmACl5FRO1gsYrK1B57uAgDMXy4H43YIXcaREGl7bHkTz5IX/TAG7/k3o9bxQ0C
                +f7OrqEpBIwV3HEpQ/ONfF75LiRkvgBALhNpoL/IvaAWIeY7uV8qyyNdDB7CMVV3
                eETwebpCogMSqqKr8iD66Y4DbzAPCC3iJazfIaW0x0vYmg4pcveC2A8wGWx7VF6r
                o92PgsVNyuh0iJhup1mQpN5L92Nk5jYDkUewbTvFZKgh/EyvfFACtAE03K5Q1kUo
                lLjK4/VBA1KLz3ax/dq/F1Y9O0tItT/2bl6+DafrjBHVNIMYoz/4eAp608iEM6r5
                YgbYqbWrz3sXsF99TyWGgzZPuiFpg9xwvNjQWLjQAz4Ie+ewZveomVL35oI2E1xw
                4FoHYX98xbCj0ZuU2HGK7N10pgC0Eir1rMydmSlBum7zwWyC7BZvSHHKdIFO0h+g
                rW70d9AiCPCPq+xSljhhpHzflXjVr8v7tfZxzHAlPpfovaHS9W7YV1JQxsmNow8C
                KMw2nJ1XpJidHa3jGZE2nqJheM1npHdAXmJ0KY75iIlvoadU/Y0MfBAO06ZYphcF
                yo05ulybNaK+hswjt/arRFJ7ofGkv9I4707+byvUg/Yod7H4OP7nOVP53pdW+aqZ
                c2fx2Vp8VaTcrMG496HePwT25UoQnSflpq9bTO4WCOJjMTi1AjhzBiQ7azMlc410
                Zztz4A/VQklWsSzXmzt7nLZj+HVOn268i3mkdgZ0LCCvlfvv8XgIypHBIqjWEkiB
                I6zeW0NWe/KDkYnjZtr9dzn0Fm4UJjegFjf+AE0HznQ7MQLBSV+X5Tgw+pqqTq6D
                8Fg0aVmAaEDzRRKbM5m0lzEbg0+HE/3k50ySsFqZMfRjkSt6tYa0pYrII4TJCgov
                mgF3UH/1mULo5PTNkaJJbu8/ZEssl7ZRsE66qVz1Kr8Es+WfEpNsfAp1cN9e6HK7
                A2gY3NRnq5H6pI7WF57Fs6Y2o4RF+oz3ryNfe0djLdAoBIPqhTvJJq7BpZ9i2Oo8
                JWdIdOrbaYwBU4Tt/NpXx++GS5/vghbh3/lvv8IGJuN58zV2Y2mLSeauGKsyuvAt
                2/fs1eXAyEjCmZdc9q/i5svEASLseiuBdbgO2TywBG+Ely26SlFAPAWTF8TCxSEf
                f28qTe3Z7vIe+0kMdk0J7xwumehL9FKEYn2nCvKSKjk1miolba3LdLU7CiUtCjJH
                +n4H8tdccPs20F+3iC1KZ/6ulKGxpOnKCkzC4w9Pm2h7kfzFgRPrHmOuws/yOwdd
                ixfpJe96CTcm0BVYdnGIAjX+y+CuTSaOqsW0McP/GkMX0SfslBrlAcLd63BC36aC
                vCIbHY43Q9jDJgtj5ikTvhTbHPxTlI2wjauwgOFYul59+OAhlrVE1QDtjVhmSnMT
                eYv+4Os6ZEC7Crt3XaYNJwR/lpT0ORgSvxrOSe5Q2ar1/MAO640P+Nb66oqimoFv
                b55BRZwjx9hJUjebvS3Xhe2OmvPXAgqCC1kZECyUsClLkRAzOXcKVkzun5AyKBzG
                m1Q9exeTj82gGAweEP7+zrzLlUyKT08Piq3lv89e+m2hQBHTCtKUtu5PmdBQGxii
                HggxLNkvdSTBh+H5u/4cGK6oboxdbhCmxYjM7ap3rOcsW6HU4ecqEJfAbWIx6JdZ
                uLioaRA3o7ItS4m0Oc2YnApXrW1udVZJq01MRPbgMlLsRV3jcJDcZaWC45NqGHcs
                4C+DW2A+G+4AHxBrovEB/cy6KIAKhPRSwvJMZ7LbEk2mfYZTqLMNuUhBgtQiYrQI
                1av1SIJGB749/WAHlYOJ2lj2EMp5ZLNdguoX8ri9sTFMTW3Pa4ICpoHMadqv3N4+
                BeBYOEOJpw+/XgNerJEE/3Fj/vKARFB+RgFSUObFi30cz+iU7SYW6HB8HJMFvsd8
                2qNRmA96b4TuMbwTFz+N2h0M8i8P1j/JlHR9XA5LMIOIBqwY0POxO60TpDoPxlHZ
                PQJHTj+JK06pxKSqZcVO5W6NXz82Hy+a1nmA5Egr8nQamVuPu7ala6JWT/QvxHzM
                b6XtdaziiApkEjMlaDsreR2CBwvJklcJmaEAVD6bcyfTCAS3mdhPo+lMvr7zhUIE
                bbexQkSFq5YaAHAEog94JAIpOqi5li0noUL4ePMi+pR+2nsw0Lpqc+eAqC0KUHGD
                UMdiBocChqZZLmGtKSMgHGRoZQcQ2Z1TZWZJB9FbBjDF8DFM9K1rWUQ95wzowXK+
                4vYW6oe0tT67+5QRQdWaBsl2MeRNud9Fvg5mbITYVFGosKurIKavjVcuOKDnl2JZ
                UHXBNbInNfv6QxJrogSCe2T+fRL6M7pjAoRUbLWLFa+HgwCHalBiJ0fIhGh8RegV
                TikS96ukqVMr7SB7Udgpz/meco+5GCYghA1V8GTRRUSGJbBeg1Bjlt0E3TGQX6kJ
                BRPRrVTSMhUtIT7/4XCjArB7PYWT8v4LBi/Qgy4S5+fGanZ8vRloAhwopWqz5zCC
                DPsGA1UdSjGCDPIDggzuAOpCXUzuZGFuThBcIksWocpv9zJS3gijAaTcmKKUcFSp
                ZHwsFzeYzDZGgjyj9waKFhhnoteCDVe9BpNqhov2dj7MZGXQQr8lUpHidbFiXY2h
                0R4r4ZLHd1kphL5jfCmipYblsMIjIWzdywD9ApIVZ1avhcx0H6Ei8k2/KRsFHKF7
                8O+6r9i6H0qnSqVf5j6jYF+wzvxFjLjCCjFIl31EE9jU1ZH9csIt1AXMDszVI7xJ
                Yg1xQv2hJtECNTxrIURXZxcuFpEUg5KGXLqSf5CleEHEsa4k9lbw/qgzMaH95CrU
                vLrVekHU5qruRh2MMD1juYlH8H9LHZyaiCMPozaf39U/lGd15hA7IAxM3TLmo/Zk
                p82ImGfLhgPNJm9SzYaIEj+c/AFqgA55yBt0KlDTt4/Pk5JH8cOIAOI07oARQat5
                5Xe7QDUmh30rXzWga1tSjnZA9PDnlzIym020FNvMT5QVBmxMCxWTvdzKGX0qPWNW
                YQJPMYd0PBiwuro59Jwvm+K9TBOs78cUZAlrqNTJUUPkMpgx8ydh4Ok2MuoqDkGI
                BVBDSeGN5aYTz2TJdXZxPrNIgq8VLuVZyaS0ucVqLzLh8RTVzNjd4VEYfJNS2ZTx
                C6894+0lUUwh5+6uWrJVHM2mvmWBqz04tSPoPYQ8aTemmdbo+LM+XYbYtvWEHIZm
                M5SAxDnO/sRIR72AQl9M+08igHBPtfGu9aVTAVjKj0h9UAm843ocCTjhkzD/cEgW
                its+7RPZxoHxT8KtHZ/SAMWXiqnR18jVzfn9pvbWuLaxuD2CpSfY7fyjLOduuAEU
                51Et9Ovc5vOozwtnq7lhHFZC/B1gFFY/si1iVXUtKAJP9LrG/0Weoz3anwNH8r9y
                z4hoTGaDtkVR/pyAI7Q4HQlvOQ0UIc+uVbDkXwgO+y2/miJ2wtJX6efepxxbMpCx
                S6LEfG+sNe0MoeqCt9HrJHCGr0ybZu/woV1dhhsq0ZY7UYrNMZUxtSHq48pW4M6q
                tlWLz5R4pH/YL1fsIQwJ9DvJi3U7mTNWn/HDidqO95kJcg/YwTJ7AnjN6uODN4WG
                6l6s94N/ttZ1EvDBUNPnUHJXJ2iUZ1PILBRpDL31ubR6Zp+vC1yy2ZokwHzAoGoS
                P7y3K1JUcDpR3kd5wZuFiQgB7WqIufjvT6/o5iSMXOZ/8UuQFQ4GOV4U8PlfNqXJ
                8TFE5ffwPb4hmJnwvUsOEFlvXXLwDFHoNmRCGtcoRfZH01WGXSea+FmOWPjvFMtz
                x6kHiP5ric3m5Gu2RMVoi9BgDtvcX7ZCuh8YgB62vMbyaCoEotShr0ogOQOAF73O
                o6jgV86ShpRvBO9Z3+RxthQ/z9oQKO8tOm1brcvPvyc9+BuochYU+H2CzJfdtKJn
                ME36/aF06doKV0l4X24+yWwTR64VynNX4PE/8O0WNj7Zt5Cath5+krsVxmQ77V4z
                CFByZ9EdI+Kig83/pS1CNq/mbTnr5ueDwJOXVE3/QJr6jWaI+t/+1Qb0ts8ewanE
                Niqtn7l2qRlbZ+0YP8/5ZvXqrWkjipsEEUbd7weK6El+KODCIUt0lgyFx8WpX4lb
                ukP7xs6KsFAvhr4OxIgAXvU2498mOCFmo+t1CH+N0VYu/+O72Zs7k5R/NKotLThU
                /jg2zVD/YIhbevPXVkEcxwJhFp3tSduqku1Arbca8q3sldqm/WUx4Z+tOIeTBcmg
                nTTqkI0jJh7qPPyAgqJaaX9VmGXYn7MnsucpwqSw5gq5W0CO/jH1bVpmg1ZeEeKt
                dffXA5sgqg267p3P6IZLoXevGp8u3s3hHWJ47TzND6/RShYPJtHnBwy8vhTgRBYO
                Xjrw6TG/9t1XgfDZLMAzTQXlkf45Jy6WYk0hB4V/jYytdvXgT4DdaOkjXcxsuPuo
                baL+gigZS1jV4kdpAuPMQA9dQO5IDu5kbHBLUY8KmbOgDye2b/DgXEb/dXwxD58p
                VUW1nYPbMGVDpT7Xvpu/zZY0U1eAQfa+DUhFt6UFMgQogczsUPO+r3W/lNR/8fli
                SfzM28mYf3vMKJnmsbgfsFFxtx650/Ok552HLb7PEJteWV+EZ/pSXXAHLev83qDJ
                3rczopm4L/X+m3QTf0Xkhd1HomhKN+HR5pv3xN8RF8O45LySB03GME61HcZ/UpDO
                jD1Yb66l6DIijLLyDA1pxXT4zIHlA/sbISCPPRnBdQF3MgDkbn4fItZr5twkWc0P
                1sM07P/mNTJE0qHCH7vlUHwgSHIU88l8RozXoM0TvpWJAyD01eBD05mw4JdtZX9y
                eqkELJ2swOSRq8ghLOl0v0Oql1g7zoymNNzGLlr3Ov4xZPGjqbhEvBePvkMv2RCG
                hPjbQaZmRaRTHLDuAP8QoZ/89miHkg/nbPuNbZwbtN1nsTJkSvM57Xg6A8LMG/2H
                DmGRI6EbKa7a1RX6Snc8QH/PpNGeGohBwWj7RrqgX6Xyn9jtUAtNhbBh8myMvpUP
                fcEglpYwKOERqY9dZ54+IasL5WnwA9DdTND5Iwvdyg2rdvHcuo5pLwrkiG53EK99
                gcRDN8n11IC5Z00XJwRgTraFlKkXSYJS7mKqr4FrmXhdUfEpsRC1YGKCf/z5bElb
                1QAzbgT7hRZwHCUaSeGG45PdmSop9taiMlGoa+raopajAx/iKZMT3Jm3R8+7OeWR
                /sqH0EJxXUReoD1DuRwVsTifBbQBHsCWqRGoU1wMbJ3ORl1PUF4V1E0OUojMhL2c
                Nipdf2PZ6Dkwz0tjFMegWCykB4qgeocAhy3GvCpxr/3M2r1xMoCWShrI/hcvY+vN
                zvr06XMnLdz2AK4JPm+M8BJsf6GKjXNdo1ioouEfYhmMSatkVQvQrhm6HOgH/h0t
                UYFP1KRR/AlznMfFyIik1WYcoOmSj1wA4gILWTXONAS08uqiVUIxWBqmGL9nJcir
                7d5hKe42k7Ag3q7Nal6b2is3fwnKKddjufhemiD/m9kmMeDqKqJMryb+hlAa8YaI
                Eykbr036EbdKuyxoj+2Xcp+GVwOeWYwk22ZNGdeG/hqtQjTBz+Fy1dCLwUR55Aj4
                gUkmJy2VAcacK/1+b7X1vRg8DQksA4KgTmWD7YyHbB7G4FeMzkLpMZkOciwMQpy4
                KDWE0HAVJBxCNvn54rH9OgnNwLRKeGUMhJbzo8pK2jyoDEr+5b2O+q3J6UyCUlqf
                +4uBJ5F3Y8sQrnVBj7emutMo827Bv9dBgBi/G/9ou79NcS/8DIT1h+249C7Ayj3+
                n2+FbpTZlwzIOb7iweTijWRZXvGx133XSo7hf5ASuLnG1l/jLdVyBIbiQh7ILJoE
                PlsF6aOmsqWTb7/P6Oqjw+cD/CG2RzZweSdcUSDSFAqXEbB3Jo6uWYEm1+B2gJlh
                uUZwcFleO6lMcg16yJvJ5x60mi+W51PiC+sxrgSXm9Q8elgyb8RzaU8MvXFj2uYs
                0Uu6SwWYU9I8rgLftj+FOj0Nbmsr5Uhu1jB4qKr5wjOdGPAxADKkkqhpukNB9cII
                8DreLiYcUEAWaLQvukJvWv2zag7fe91xuelakmdj9u+ME7lfe4IU+oN6Vkd6gRPw
                NPzecb95PZxTO2yVWqjvzQ4VxaLFOPYE2G60TPmDhAq67oo+myo7NG5Y2Ejointc
                TeEkug1SUl5ucU2/y3V+r92L74zxFIAwYCL9sE14CNBaCnIfGIDFd6JcCuErYpzy
                AjRf1rmMCzQjS8EfzDqflapwa0VAdkP7dduTLFZ/Pavq+QNUTYdLamN3R7b2Wpqd
                qsn2PptrvmPwGJCTFho/8bX9B2C82lXZm8Vx1r5h6T0SEhp95Z57Prt7W0vBLdWi
                PtiNBVEMhUhmunwJvlD7pLj5bgcjvIBwe9QG2CN4xGznb9Be1hyMlsj0ZTV9eSwQ
                p+MrpVUPQgjv0+LnjH2u7QvAz1nUxQMFytO9AYaMJqOCZZJZykOvK9tWyVoTpLst
                KZVGiV/88LWoFhrazl+xpWJ1tMemA3/tCHQpKWJlingKTU17zbDfZKMeM8AbiTei
                k25nPVn1/Q9vsJA27etkJgOhHqKcmeKUaDvwQ3zBSLd7PoDcGbbrwQVo/ZRHz91G
                5NpO5TKVU01M5ZPY3+HFy8B5tq7muTbxwA5Zl4QommclCHd2XcCDj2dIv7e2gNHx
                XIi+sixAGVEcOMr//ZY+wSA6dE9QHjnV3SEms8YZ5wNAaWdBqedYHQD64ZFSOI+D
                x9SnsqQKn7beC8JKnLzbVgSlrdm4b1FhBqVin18ANv+/d9Baaanr7bYFPWszAtFg
                WxLXiLRtOZC7FYog4dnJeh161/rcFgIK74hqeDM/DU5Tu0LzJhsIaPZyGL5ldSdN
                DCwvepHR6jVhdLa3w+s1Pn6JtuHoRHaGmvQDChwjXW6CpbTN6vkLGJCox8ze5gAA
                AAAAAAAAAAcOFRomLjANBgkqhkiG9w0BAQQFAAOBgQAeM3e2qIkKB4icAQxQMjdL
                VJtAPsJy2iMoWlHg2YtBplgbDfeebU+7X+8PMM6VBWM9oWbgM+sJPT39zvDI3THM
                aeB0hYLgkse1PD0IOKj0NUO38BH9tzN2mlpmf1JzLvF28aPDCU/sQIRubi5NAu4p
                CPM1ge5eve8QRUsSlEyC/w==
                -----END CERTIFICATE REQUEST-----
                """;
        String csrWithoutAltKey = """
                -----BEGIN CERTIFICATE REQUEST-----
                MIIBUTCBuwIBADASMRAwDgYDVQQDEwdoeWJyaWQxMIGfMA0GCSqGSIb3DQEBAQUA
                A4GNADCBiQKBgQD3LgmXmLE7g83kYKxFISHM/0ddlbhyR8WeCdaYbqX4sfuoo2XV
                mlYcOtjPQMuTSiDr9Pi8wDp3bpOL+0jRfDdxie0z5/DLbBcM1H4cZRn9b5CJR9ww
                qRIjBTJgkWVYNKM8ULkjFTFH7D4P6VvVqdbXGbsxyEHhuEu4YP74seguUwIDAQAB
                oAAwDQYJKoZIhvcNAQEEBQADgYEARgLMUonAgPTXA8ojq+XjfQifn5+reL+PmrZr
                Qugaixie4quVynrBvWOjntvpcvUd+1Npv5OnzH1zUy0qevjlBHKgIU8Ik5eFEzix
                vYVNWa+wjIpPTCOR77Xy0x5BL6W3EtBtu/OTCNne2zxc/usyeXogA8xdrLh9aikH
                vgtpHCg=
                -----END CERTIFICATE REQUEST-----
                """;

        CertificateContent content = new CertificateContent();
        content.setContent(certificateHybridContent);
        certificateContentRepository.save(content);
        certificate.setCertificateContent(content);
        certificateRepository.save(certificate);
        ClientCertificateRekeyRequestDto rekeyRequest = new ClientCertificateRekeyRequestDto();
        rekeyRequest.setFormat(CertificateRequestFormat.PKCS10);
        rekeyRequest.setRequest(matchingKeysCsr);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        String certificateUuid = String.valueOf(certificate.getUuid());
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, rekeyRequest));

        rekeyRequest.setRequest(csrWithoutAltKey);
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, rekeyRequest));

        rekeyRequest.setRequest(differentKeysCsr);
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileUuid, certificateUuid, rekeyRequest));

        ClientCertificateRenewRequestDto renewRequest = new ClientCertificateRenewRequestDto();
        renewRequest.setRequest(matchingKeysCsr);
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .renewCertificate(authorityUuid, raProfileUuid, certificateUuid, renewRequest));

        renewRequest.setRequest(differentKeysCsr);
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityUuid, raProfileUuid, certificateUuid, renewRequest));
    }

    @Test
    void submitCertificateRequest_storesAV2KeysSignatureAttributesUnderItsConnector() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        when(cryptographicOperationService
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(), any(),
                        any()))
                .thenReturn(SAMPLE_PKCS10);
        ClientCertificateRequestDto request = new ClientCertificateRequestDto();
        request.setRaProfileUuid(raProfile.getUuid());
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        request.setCsrAttributes(commonName("v2-signed"));
        request.setSignatureAttributes(sha256WithRsa());
        request.setIssueAttributes(List.of());

        // when
        CertificateDetail submitted = clientOperationService.submitCertificateRequest(request, null);

        // then
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(detail.getCertificateRequest().getSignatureAttributes()));
    }

    @Test
    void storesPkcs10_whenSubmittingARequestWithoutAFormat() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        when(cryptographicOperationService
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(), any(),
                        any()))
                .thenReturn(SAMPLE_PKCS10);
        ClientCertificateRequestDto request = new ClientCertificateRequestDto();
        request.setRaProfileUuid(raProfile.getUuid());
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        request.setCsrAttributes(commonName("v2-no-format"));
        request.setSignatureAttributes(sha256WithRsa());
        request.setIssueAttributes(List.of());

        // when
        CertificateDetail submitted = clientOperationService.submitCertificateRequest(request, null);

        // then
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));
        assertThat(detail.getCertificateRequest().getCertificateRequestFormat())
                .isEqualTo(CertificateRequestFormat.PKCS10);
    }

    @Test
    void storesPkcs10_whenRenewingWithARequestWithoutAFormat() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        var subjectDn = "CN=renew-no-format";
        KeyPair currentKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        storeAsCurrentCertificate(currentKeys, subjectDn);
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(generatePkcs10(currentKeys, subjectDn));

        // when
        ClientCertificateDataResponseDto renewed = clientOperationService
                .renewCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThat(loadStoredRequestFormat(renewed)).isEqualTo(CertificateRequestFormat.PKCS10);
    }

    // ── RenewalInventory ──────────────────────────────────────────────────────

    @Nested
    class RenewalInventory {

        private static final String SUBJECT_DN = "CN=renewal-inventory";
        private KeyPair currentKeys;

        @BeforeEach
        void prepareIssuedSource() throws Exception {
            stubAuthorityProviderAttributesEndpoints();
            currentKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
            storeAsCurrentCertificate(currentKeys, SUBJECT_DN);
        }

        @ParameterizedTest
        @EnumSource(value = CertificateOperation.class, names = {"RENEW", "REKEY"})
        void inheritsTheStoredMetadata_whenAnOperatorActsForTheOwner(CertificateOperation operation) throws Exception {
            // given
            var source = inventory.seedMetadata(certificate);
            var operator = AuthHelper.getUserProfile().getUser();
            UUID protectedDefinition = attributeDefinitionRepository
                    .findByTypeAndName(AttributeType.CUSTOM, PROTECTED_ATTRIBUTE)
                    .orElseThrow()
                    .getUuid();
            forbidObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS, List.of(protectedDefinition));

            // when
            ClientCertificateDataResponseDto replacement = replace(operation);

            // then
            UUID successorUuid = UUID.fromString(replacement.getUuid());
            assertThat(source.ownerUuid()).isNotEqualTo(UUID.fromString(operator.getUuid()));
            assertThat(source.groups()).hasSize(2);
            assertThat(source.attributes())
                    .filteredOn(value -> VISIBLE_ATTRIBUTE.equals(value.name()))
                    .extracting(StoredAttributeValue::value)
                    .containsExactly("North", "West");
            assertThat(source.attributes())
                    .filteredOn(value -> PROTECTED_ATTRIBUTE.equals(value.name()))
                    .singleElement()
                    .satisfies(value -> assertThat(value.encryptedValue()).isNotBlank());
            assertThat(inventory.readMetadata(successorUuid)).isEqualTo(source);
            CertificateDetail detail = certificateExternalService.getCertificate(SecuredUUID.fromUUID(successorUuid));
            assertThat(detail.getCustomAttributes())
                    .extracting(ResponseAttribute::getName)
                    .containsExactly(VISIBLE_ATTRIBUTE);
            assertRequestAuthor(successorUuid, operator.getUsername());
        }

        @ParameterizedTest
        @EnumSource(value = CertificateOperation.class, names = {"RENEW", "REKEY"})
        void keepsEmptyMetadata_whenTheSourceHasNoAssociations(CertificateOperation operation) throws Exception {
            // given
            var source = inventory.readMetadata(certificate.getUuid());
            assertThat(source.ownerUuid()).isNull();
            assertThat(source.groups()).isEmpty();
            assertThat(source.attributes()).isEmpty();

            // when
            ClientCertificateDataResponseDto replacement = replace(operation);

            // then
            assertThat(inventory.readMetadata(UUID.fromString(replacement.getUuid()))).isEqualTo(source);
        }

        @Test
        void omitsAttributesFromCopiedInventory_whenTheSourceHasConnectorAndOperationAttributes() throws Exception {
            // given
            UUID sourceUuid = certificate.getUuid();
            seedConnectorAttributes(sourceUuid);
            List<UUID> connectorValues = storedAttributeValues(sourceUuid);
            var source = inventory.seedMetadata(certificate);

            // when
            ClientCertificateDataResponseDto replacement = replace(CertificateOperation.RENEW);

            // then
            UUID successorUuid = UUID.fromString(replacement.getUuid());
            assertThat(connectorValues).hasSize(2);
            assertThat(storedAttributeValues(successorUuid)).doesNotContainAnyElementsOf(connectorValues);
            assertThat(inventory.readMetadata(successorUuid)).isEqualTo(source);
        }

        @Test
        void keepsTheCopiedMetadata_whenTheSourceAssociationsAreRemoved() throws Exception {
            // given
            UUID sourceUuid = certificate.getUuid();
            var source = inventory.seedMetadata(certificate);
            UUID successorUuid = UUID.fromString(replace(CertificateOperation.RENEW).getUuid());

            // when
            attributeEngine.deleteObjectAttributeContent(Resource.CERTIFICATE, sourceUuid);
            objectAssociations.removeObjectAssociations(Resource.CERTIFICATE, sourceUuid);

            // then
            InventoryMetadata strippedSource = inventory.readMetadata(sourceUuid);
            assertThat(strippedSource.ownerUuid()).isNull();
            assertThat(strippedSource.groups()).isEmpty();
            assertThat(strippedSource.attributes()).isEmpty();
            assertThat(inventory.readMetadata(successorUuid)).isEqualTo(source);
        }

        @ParameterizedTest
        @EnumSource(value = CertificateOperation.class, names = {"RENEW", "REKEY"})
        void rollsBackTheSuccessor_whenTheStoreHookFails(CertificateOperation operation) throws Exception {
            // given
            var source = inventory.seedMetadata(certificate);
            UUID sourceUuid = certificate.getUuid();
            UUID estProfileUuid = UUID.randomUUID();
            long mappingsBefore = attributeMappings.count();
            long requestsBefore = certificateRequestRepository.count();
            var hookFailure = new IllegalStateException("linking the stored EST request failed");
            AtomicReference<StoredSuccessor> observed = new AtomicReference<>();
            var throughEst = CertificateProtocolInfo.est(estProfileUuid, sourceUuid, uuid -> {
                Optional<CertificateRelation> relation = certificateRelationRepository
                        .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(uuid,
                                CertificateRelationType.PENDING);
                Optional<CertificateProtocolAssociation> attribution = protocolAssociationRepository
                        .findByCertificateUuid(uuid);
                observed.set(new StoredSuccessor(uuid, inventory.readMetadata(uuid), relation, attribution));
                throw hookFailure;
            });
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();

            // when
            ThrowingCallable replace = operation == CertificateOperation.RENEW
                    ? () -> clientOperationInternalService
                            .renewCertificate(authorityUuid, raProfileUuid, sourceUuid.toString(), buildRenewal(),
                                    throughEst, null)
                    : () -> clientOperationInternalService
                            .rekeyCertificate(authorityUuid, raProfileUuid, sourceUuid.toString(), buildRekey(),
                                    throughEst, null);

            // then
            assertThatThrownBy(replace).isInstanceOf(CertificateOperationException.class).hasCause(hookFailure);
            StoredSuccessor stored = observed.get();
            assertThat(stored.metadata()).isEqualTo(source);
            assertThat(stored.relation())
                    .get()
                    .extracting(relation -> relation.getId().getPredecessorCertificateUuid())
                    .isEqualTo(sourceUuid);
            assertThat(stored.attribution())
                    .get()
                    .extracting(CertificateProtocolAssociation::getProtocol,
                            CertificateProtocolAssociation::getProtocolProfileUuid,
                            CertificateProtocolAssociation::getAdditionalProtocolUuid)
                    .containsExactly(CertificateProtocol.EST, estProfileUuid, sourceUuid);
            assertNoReplacement();
            assertThat(certificateRepository.findByUuid(stored.uuid())).isEmpty();
            assertThat(protocolAssociationRepository.findByCertificateUuid(stored.uuid())).isEmpty();
            assertThat(objectAssociations.getOwner(Resource.CERTIFICATE, stored.uuid())).isNull();
            assertThat(objectAssociations.getGroupUuids(Resource.CERTIFICATE, stored.uuid())).isEmpty();
            assertThat(certificateRequestRepository.count()).isEqualTo(requestsBefore);
            assertThat(attributeMappings.count()).isEqualTo(mappingsBefore);
            assertThat(inventory.readMetadata(sourceUuid)).isEqualTo(source);
        }

        @Test
        void refusesToCreateASuccessor_whenTheCertificateIsMissing() throws Exception {
            // given
            UUID missing = UUID.randomUUID();
            ClientCertificateRenewRequestDto request = buildRenewal();

            // when
            ThrowingCallable renew = () -> clientOperationService
                    .renewCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            missing.toString(), request);

            // then
            assertThatThrownBy(renew).isInstanceOf(NotFoundException.class).hasMessageContaining(missing.toString());
            assertNoReplacement();
        }

        @Test
        void refusesToCreateASuccessor_whenTheOperatorCannotReadThePredecessor() throws Exception {
            // given
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.DETAIL, certificate.getUuid());

            // when
            ThrowingCallable renew = () -> replace(CertificateOperation.RENEW);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasCauseInstanceOf(AccessDeniedException.class);
            assertNoReplacement();
            assertThat(certificateRequestRepository.count()).isZero();
        }

        @Test
        void refusesToStoreASuccessor_whenThePredecessorWasArchivedAfterValidation() throws Exception {
            // given
            UUID sourceUuid = certificate.getUuid();
            doAnswer(invocation -> {
                Object attributes = invocation.callRealMethod();
                Certificate source = certificateRepository.findByUuid(sourceUuid).orElseThrow();
                source.setArchived(true);
                certificateRepository.saveAndFlush(source);
                return attributes;
            }).when(extendedAttributeService).mergeAndValidateIssueAttributes(any(), any());

            // when
            ThrowingCallable renew = () -> replace(CertificateOperation.RENEW);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining("archived");
            assertNoReplacement();
        }

        @Test
        void failsFast_whenAnotherTransactionLocksThePredecessor() throws Exception {
            // given
            UUID sourceUuid = certificate.getUuid();
            ClientCertificateRenewRequestDto request = buildRenewal();
            var writer = transactionManager.getTransaction(new DefaultTransactionDefinition());
            Future<Throwable> renewal = null;
            try {
                certificateRepository.findAndLockFreshByUuid(sourceUuid).orElseThrow();

                // when
                renewal = ConcurrentCalls
                        .callInBackground(() -> catchThrowable(() -> clientOperationService
                                .renewCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid(), sourceUuid.toString(), request)));

                // then
                assertThat(renewal.get(10, TimeUnit.SECONDS))
                        .isInstanceOf(CertificateOperationException.class)
                        .hasMessageContaining("The renewal or rekey source is being changed. Retry the request.");
            } finally {
                transactionManager.rollback(writer);
                if (renewal != null) {
                    renewal.get(10, TimeUnit.SECONDS);
                }
            }
            assertNoReplacement();
            assertThat(certificateRequestRepository.count()).isZero();
        }

        @Test
        void keepsInventory_whenAnApprovedRenewalCompletesAsynchronously() throws Exception {
            // given
            var source = inventory.seedMetadata(certificate);
            var operator = AuthHelper.getUserProfile().getUser();
            UUID operatorUuid = UUID.fromString(operator.getUuid());
            var profile = approvalProfiles.requireApproval(raProfile, UUID.randomUUID());
            stubAccepted(RENEW_PATH);
            ClientCertificateRenewRequestDto request = buildRenewal();
            var queued = ArgumentCaptor.forClass(ActionMessage.class);

            // when
            ClientCertificateDataResponseDto response = clientOperationService
                    .renewCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            certificate.getUuid().toString(), request);
            UUID successorUuid = UUID.fromString(response.getUuid());
            verify(actionProducer).produceMessage(queued.capture());
            clientOperationInternalService
                    .requestApproval(profile.getTheLatestApprovalProfileVersion(), queued.getValue());

            // then
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.PENDING_APPROVAL);
            assertThat(readApprovalsOf(successorUuid))
                    .singleElement()
                    .extracting(Approval::getCreatorUuid)
                    .isEqualTo(operatorUuid);
            assertThat(inventory.readMetadata(successorUuid)).isEqualTo(source);

            // when
            clientOperationInternalService.renewCertificateAction(successorUuid, request, true);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.PENDING_ISSUE);
            certificateService
                    .issueRequestedCertificate(successorUuid,
                            buildSelfSignedCertBase64(currentKeys, "renewal-inventory"), List.of());

            // then
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.ISSUED);
            assertThat(inventory.readMetadata(successorUuid)).isEqualTo(source);
            assertRequestAuthor(successorUuid, operator.getUsername());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private ClientCertificateDataResponseDto replace(CertificateOperation operation) throws Exception {
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            String sourceUuid = certificate.getUuid().toString();
            if (operation == CertificateOperation.RENEW) {
                return clientOperationService
                        .renewCertificate(authorityUuid, raProfileUuid, sourceUuid, buildRenewal());
            }
            return clientOperationService.rekeyCertificate(authorityUuid, raProfileUuid, sourceUuid, buildRekey());
        }

        private ClientCertificateRenewRequestDto buildRenewal() throws Exception {
            return ClientCertificateRenewRequestDto.builder().request(generatePkcs10(currentKeys, SUBJECT_DN)).build();
        }

        private static ClientCertificateRekeyRequestDto buildRekey() throws Exception {
            KeyPair newKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
            return ClientCertificateRekeyRequestDto.builder().request(generatePkcs10(newKeys, SUBJECT_DN)).build();
        }

        private record StoredSuccessor(UUID uuid, InventoryMetadata metadata, Optional<CertificateRelation> relation,
                Optional<CertificateProtocolAssociation> attribution) {
        }

        private void assertRequestAuthor(UUID successorUuid, String operatorUsername) {
            Certificate successor = certificateRepository.findByUuid(successorUuid).orElseThrow();
            assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(successor))
                    .filteredOn(event -> event.getEvent() == CertificateEvent.REQUEST)
                    .singleElement()
                    .extracting(CertificateEventHistory::getAuthor)
                    .isEqualTo(operatorUsername);
        }

        private void assertNoReplacement() {
            assertThat(certificateRepository.count()).isEqualTo(1);
            assertThat(certificateRelationRepository.count()).isZero();
            verify(actionProducer, never()).produceMessage(any());
        }

        private List<UUID> storedAttributeValues(UUID certificateUuid) {
            return attributeMappings
                    .findByObjectTypeAndObjectUuid(Resource.CERTIFICATE, certificateUuid)
                    .stream()
                    .map(AttributeContent2Object::getAttributeContentItemUuid)
                    .toList();
        }

        private void seedConnectorAttributes(UUID sourceUuid) throws Exception {
            MetadataAttributeV3 metadata = new MetadataAttributeV3();
            metadata.setUuid(UUID.randomUUID().toString());
            metadata.setName("inventoryConnectorMetadata");
            metadata.setType(AttributeType.META);
            metadata.setContentType(AttributeContentType.STRING);
            MetadataAttributeProperties metadataProperties = new MetadataAttributeProperties();
            metadataProperties.setLabel("Connector metadata");
            metadataProperties.setGlobal(false);
            metadata.setProperties(metadataProperties);
            metadata.setContent(List.of(new StringAttributeContentV3("predecessor metadata")));
            attributeEngine
                    .updateMetadataAttribute(metadata,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, sourceUuid)
                                    .connector(connector.getUuid())
                                    .build());

            DataAttributeV3 operationAttribute = aDataAttribute()
                    .withName("inventoryOperationData")
                    .withLabel("Renew operation data")
                    .build();
            attributeEngine
                    .updateDataAttributeDefinitions(connector.getUuid(), AttributeOperation.CERTIFICATE_RENEW,
                            List.of(operationAttribute));
            RequestAttribute operationValue = aDataAttributeValue()
                    .withUuid(operationAttribute.getUuid())
                    .withName(operationAttribute.getName())
                    .withStringContent("predecessor operation value")
                    .build();
            attributeEngine
                    .createObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, sourceUuid)
                            .connector(connector.getUuid())
                            .operation(AttributeOperation.CERTIFICATE_RENEW)
                            .build(), List.of(operationValue));
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("operationsOnACertificate")
    void refusesNamingTheOperation_whenTheTypeOfTheCertificateDoesNotSupportIt(CertificateOperation unsupported,
            OperationOnACertificate operation) {
        // given
        long certificatesBefore = certificateRepository.count();
        clientOperationServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable operate = () -> operation.run(this);

        // then
        try {
            assertThatThrownBy(operate)
                    .isInstanceOf(UnsupportedCertificateTypeException.class)
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            clientOperationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
        assertThat(certificateRepository.count()).isEqualTo(certificatesBefore);
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void refusesToIssueARequestStoredEarlier_whenTheAuthorityDoesNotIssueTheTypeOfTheCertificate() throws Exception {
        // given
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        UUID requestedUuid = prepareCertificateForIssuance();

        // when
        ThrowingCallable issue = () -> clientOperationService
                .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        requestedUuid.toString(), null);

        // then
        assertThatThrownBy(issue)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(raProfile.getName());
        verify(actionProducer, never()).produceMessage(any());
    }

    @Test
    void refusesToRenew_whenTheAuthorityDoesNotIssueTheTypeOfTheCertificate() throws Exception {
        // given
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        long certificatesBefore = certificateRepository.count();
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();

        // when
        ThrowingCallable renew = () -> clientOperationService
                .renewCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThatThrownBy(renew)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(raProfile.getName());
        assertThat(certificateRepository.count()).isEqualTo(certificatesBefore);
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void renewsWithoutAskingTheAuthorityForItsTypes_whenAProtocolRequestsTheRenewal() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        var subjectDn = "CN=renew-through-protocol";
        KeyPair currentKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        storeAsCurrentCertificate(currentKeys, subjectDn);
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(generatePkcs10(currentKeys, subjectDn));
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID());

        // when
        ClientCertificateDataResponseDto renewed = clientOperationInternalService
                .renewCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request, protocolInfo, null);

        // then
        assertThat(certificateRepository.findByUuid(UUID.fromString(renewed.getUuid()))).isPresent();
        verify(authorityCertificateTypes, never()).requireSupport(any(), any());
    }

    @Test
    void refusesToRekey_whenTheAuthorityDoesNotIssueTheTypeOfTheCertificate() throws Exception {
        // given
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        long certificatesBefore = certificateRepository.count();
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();

        // when
        ThrowingCallable rekey = () -> clientOperationService
                .rekeyCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThatThrownBy(rekey)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(raProfile.getName());
        assertThat(certificateRepository.count()).isEqualTo(certificatesBefore);
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void refusesAsValidation_whenManuallyIssuingWithoutACertificate() throws Exception {
        // given
        setupPendingIssueCertWithRealCsr();
        ManuallyIssueCertificateRequestDto withoutCertificate = new ManuallyIssueCertificateRequestDto();
        withoutCertificate.setCustomAttributes(List.of());

        // when
        ThrowingCallable issue = () -> clientOperationService
                .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), withoutCertificate);

        // then
        assertThatThrownBy(issue).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                .isEqualTo(CertificateState.PENDING_ISSUE);
    }

    @Test
    void storesPkcs10_whenRekeyingWithARequestWithoutAFormat() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        var subjectDn = "CN=rekey-no-format";
        storeAsCurrentCertificate(CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null), subjectDn);
        KeyPair newKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setRequest(generatePkcs10(newKeys, subjectDn));

        // when
        ClientCertificateDataResponseDto rekeyed = clientOperationService
                .rekeyCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request);

        // then
        assertThat(loadStoredRequestFormat(rekeyed)).isEqualTo(CertificateRequestFormat.PKCS10);
    }

    @Test
    void rekeysWithoutAskingTheAuthorityForItsTypes_whenAProtocolRequestsTheRekey() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        var subjectDn = "CN=rekey-through-protocol";
        storeAsCurrentCertificate(CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null), subjectDn);
        KeyPair newKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setRequest(generatePkcs10(newKeys, subjectDn));

        // when
        ClientCertificateDataResponseDto rekeyed = clientOperationInternalService
                .rekeyCertificateThroughProtocol(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), request);

        // then
        assertThat(certificateRepository.findByUuid(UUID.fromString(rekeyed.getUuid()))).isPresent();
        verify(authorityCertificateTypes, never()).requireSupport(any(), any());
    }

    @Test
    void rekeysWithoutAskingTheAuthorityForItsTypes_whenTheRekeyCarriesProtocolInformation() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
        var subjectDn = "CN=rekey-with-protocol-information";
        storeAsCurrentCertificate(CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null), subjectDn);
        KeyPair newKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setRequest(generatePkcs10(newKeys, subjectDn));
        CertificateProtocolInfo protocolInfo = CertificateProtocolInfo.est(UUID.randomUUID());

        // when
        ClientCertificateDataResponseDto rekeyed = clientOperationInternalService
                .rekeyCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        certificate.getUuid().toString(), request, protocolInfo, null);

        // then
        assertThat(certificateRepository.findByUuid(UUID.fromString(rekeyed.getUuid()))).isPresent();
        verify(authorityCertificateTypes, never()).requireSupport(any(), any());
    }

    @Test
    void submitCertificateRequest_storesV2SignatureAttributesForALegacyProviderKey() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        token.setConnectorInterface(null);
        tokenInstanceReferenceRepository.save(token);
        Connector legacyConnector = token.getConnector();
        legacyConnector.setVersion(ConnectorVersion.V1);
        connectorRepository.save(legacyConnector);
        CryptographicKey key = persistV2Key(token);
        List<RequestAttribute> signatureAttributes = List
                .of(RsaSignatureAttributes.buildRequestRsaSigScheme(RsaSignatureScheme.PKCS1_v1_5),
                        RsaSignatureAttributes.buildRequestDigest(DigestAlgorithm.SHA_256));
        attributeEngine
                .validateUpdateDataAttributes(null, AttributeOperation.SIGN,
                        RsaSignatureAttributes.getRsaSignatureAttributes(), signatureAttributes);
        AttributeVersion expectedVersion = AttributeVersion.V2;
        ClientCertificateRequestDto request = uploadedRequest(key.getUuid(), signatureAttributes);

        // when
        CertificateDetail submitted = clientOperationService.submitCertificateRequest(request, null);
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));

        // then
        List<ResponseAttribute> storedAttributes = detail.getCertificateRequest().getSignatureAttributes();
        Assertions.assertEquals(SHA256_WITH_RSA_FIELDS, describe(storedAttributes));
        Assertions
                .assertTrue(storedAttributes.stream().allMatch(attribute -> attribute.getVersion() == expectedVersion));
        verify(cryptographicOperationService, never()).validateAttributesAndGetSchema(any(), anyList());
    }

    @Test
    void submitCertificateRequest_storesV3SignatureAttributesForAV2ProviderKey() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        AttributeVersion expectedVersion = AttributeVersion.V3;
        ClientCertificateRequestDto request = uploadedRequest(key.getUuid(), sha256WithRsa());

        // when
        CertificateDetail submitted = clientOperationService.submitCertificateRequest(request, null);

        // then
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));
        List<ResponseAttribute> storedAttributes = detail.getCertificateRequest().getSignatureAttributes();
        Assertions.assertEquals(SHA256_WITH_RSA_FIELDS, describe(storedAttributes));
        Assertions
                .assertTrue(storedAttributes.stream().allMatch(attribute -> attribute.getVersion() == expectedVersion));
        verify(cryptographicOperationService).validateAttributesAndGetSchema(eq(key.getUuid()), anyList());
    }

    @Test
    void submitCertificateRequest_refusesASchemeAndDigestTheV2KeyDoesNotOfferTogether() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        String unsupportedSelectionMessage = "The signature attribute values or their combination are not supported by the key.";
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenThrow(new ValidationException(unsupportedSelectionMessage));
        ClientCertificateRequestDto request = uploadedRequest(key.getUuid(),
                List
                        .of(RsaSignatureAttributes.buildRequestRsaSigScheme(RsaSignatureScheme.PSS),
                                RsaSignatureAttributes.buildRequestDigest(DigestAlgorithm.SHA_256)));

        // when
        Executable submit = () -> clientOperationService.submitCertificateRequest(request, null);

        // then
        ValidationException failure = Assertions.assertThrows(ValidationException.class, submit);
        Assertions.assertEquals(unsupportedSelectionMessage, failure.getMessage());
    }

    @Test
    void submitCertificateRequest_propagatesRejectionOfASignatureAlgorithmStatedBesideV2Fields() throws Exception {
        // given: a definition of the connector's attribute stored before Core presented the fields
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        attributeEngine
                .updateDataAttributeDefinitions(token.getConnectorUuid(), AttributeOperation.SIGN,
                        List.of(SignatureAlgorithmAttribute.definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA))));
        List<RequestAttribute> attributes = new ArrayList<>(sha256WithRsa());
        attributes.add(SignatureAlgorithmAttribute.request(SignatureAlgorithm.SHA256_WITH_RSA));
        String mixedSelectionMessage = "A signature algorithm cannot be submitted together with its split fields.";
        when(cryptographicOperationService.validateAttributesAndGetSchema(key.getUuid(), attributes))
                .thenThrow(new ValidationException(mixedSelectionMessage));
        ClientCertificateRequestDto request = uploadedRequest(key.getUuid(), attributes);

        // when
        Executable submit = () -> clientOperationService.submitCertificateRequest(request, null);

        // then
        ValidationException failure = Assertions.assertThrows(ValidationException.class, submit);
        Assertions.assertEquals(mixedSelectionMessage, failure.getMessage());
        verify(cryptographicOperationService).validateAttributesAndGetSchema(key.getUuid(), attributes);
    }

    @Test
    void submitCertificateRequest_takesOverTheAttributesOfThePredecessorRequestItReplays() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        CertificateDetail predecessor = clientOperationService
                .submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);
        Certificate issuedPredecessor = certificateRepository
                .findByUuid(UUID.fromString(predecessor.getUuid()))
                .orElseThrow();
        issuedPredecessor.setState(CertificateState.ISSUED);
        certificateRepository.save(issuedPredecessor);
        ClientCertificateRequestDto replay = uploadedRequest(key.getUuid(), null);
        replay.setSourceCertificateUuid(UUID.fromString(predecessor.getUuid()));

        // when
        CertificateDetail renewed = clientOperationService.submitCertificateRequest(replay, null);

        // then
        Assertions
                .assertNotEquals(predecessor.getCertificateRequest().getUuid(),
                        renewed.getCertificateRequest().getUuid());
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(renewed.getCertificateRequest().getSignatureAttributes()));
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(certificateExternalService
                                .getCertificate(SecuredUUID.fromString(renewed.getUuid()))
                                .getCertificateRequest()
                                .getSignatureAttributes()));
    }

    @Test
    void submitCertificateRequest_takesOverNoAttributesForAnIdenticalCsrOfAnUnrelatedCertificate() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        clientOperationService.submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);

        // when
        CertificateDetail resubmitted = clientOperationService
                .submitCertificateRequest(uploadedRequest(null, null), null);

        // then
        Assertions.assertTrue(resubmitted.getCertificateRequest().getSignatureAttributes().isEmpty());
    }

    @Test
    void submitCertificateRequest_takesOverNoAttributesFromAPredecessorWithAnotherCsr() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        CertificateDetail predecessor = clientOperationService
                .submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);
        Certificate issuedPredecessor = certificateRepository
                .findByUuid(UUID.fromString(predecessor.getUuid()))
                .orElseThrow();
        issuedPredecessor.setState(CertificateState.ISSUED);
        certificateRepository.save(issuedPredecessor);
        KeyPair newKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        ClientCertificateRequestDto rekeyed = uploadedRequest(null, null);
        rekeyed
                .setRequest(CertificateGeneratorHelper
                        .generateCsrBase64Der(newKeyPair.getPrivate(), newKeyPair.getPublic(), "CN=rekeyed",
                                "SHA256WithRSA"));
        rekeyed.setSourceCertificateUuid(UUID.fromString(predecessor.getUuid()));

        // when
        CertificateDetail successor = clientOperationService.submitCertificateRequest(rekeyed, null);

        // then
        Assertions.assertTrue(successor.getCertificateRequest().getSignatureAttributes().isEmpty());
    }

    @Test
    void submitCertificateRequest_storesAnUploadedCsrsAttributesUnderTheV2KeyItsPublicKeyMatches() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        holdPublicKeyOf(key, SAMPLE_PKCS10);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));

        // when
        CertificateDetail submitted = clientOperationService
                .submitCertificateRequest(uploadedRequest(null, sha256WithRsa()), null);

        // then
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(submitted.getCertificateRequest().getSignatureAttributes()));
        verify(cryptographicOperationService).validateAttributesAndGetSchema(eq(key.getUuid()), anyList());
    }

    @Test
    void getCertificate_readsAV2KeysSignatureAttributesAfterItsPrivateItemIsDeleted() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        CertificateDetail submitted = clientOperationService
                .submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);
        cryptographicKeyItemRepository
                .deleteAll(cryptographicKeyItemRepository
                        .findByKeyUuidIn(List.of(key.getUuid()))
                        .stream()
                        .filter(item -> item.getType() == KeyType.PRIVATE_KEY)
                        .toList());

        // when
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));

        // then
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(detail.getCertificateRequest().getSignatureAttributes()));
    }

    @Test
    void submitCertificateRequest_claimsAV2KeysSignSchemaOutsideATransaction() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        AtomicReference<Boolean> transactionActive = new AtomicReference<>();
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenAnswer(invocation -> {
                    transactionActive.set(TransactionSynchronizationManager.isActualTransactionActive());
                    return signatureAlgorithmSchema(token.getConnectorUuid());
                });

        // when
        clientOperationService.submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);

        // then
        Assertions
                .assertFalse(transactionActive.get(),
                        "a submit with no transaction of its own must not open one around the connector's schema call");
    }

    @Test
    void submitCertificateRequest_joinsTheCallersTransaction() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        AtomicReference<Boolean> transactionActive = new AtomicReference<>();
        doAnswer(invocation -> {
            transactionActive.set(TransactionSynchronizationManager.isActualTransactionActive());
            return invocation.callRealMethod();
        }).when(extendedAttributeService).mergeAndValidateIssueAttributes(any(), any());
        long requests = certificateRequestRepository.count();

        // when
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            submit(uploadedRequest(null, null));
            status.setRollbackOnly();
        });

        // then
        Assertions.assertTrue(transactionActive.get(), "a caller's transaction must be joined, as SCEP relies on");
        Assertions
                .assertEquals(requests, certificateRequestRepository.count(),
                        "the caller's rollback must take the submitted request with it");
    }

    @Test
    void submitCertificateRequest_marksTheCallersTransactionRollbackOnlyOnACheckedFailure() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        doThrow(new ConnectorException("authority unavailable"))
                .when(extendedAttributeService)
                .mergeAndValidateIssueAttributes(any(), any());
        AtomicReference<Boolean> rollbackOnly = new AtomicReference<>();
        ClientCertificateRequestDto request = uploadedRequest(null, null);

        // when
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            Assertions
                    .assertThrows(ConnectorException.class,
                            () -> clientOperationService.submitCertificateRequest(request, null));
            rollbackOnly.set(status.isRollbackOnly());
            status.setRollbackOnly();
        });

        // then
        Assertions.assertTrue(rollbackOnly.get(), "a checked failure must still mark the caller's transaction");
    }

    @Test
    void submitCertificateRequest_leavesNoRequestBehindWhenPersistenceFails() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        doThrow(new RuntimeException("persistence failed")).when(certificateRepository).save(any());
        long requests = certificateRequestRepository.count();
        ClientCertificateRequestDto request = uploadedRequest(null, null);

        // when
        Executable submit = () -> clientOperationService.submitCertificateRequest(request, null);

        // then
        Assertions.assertThrows(RuntimeException.class, submit);
        Assertions.assertEquals(requests, certificateRequestRepository.count());
    }

    @Test
    void getSignAttributeOwner_joinsTheCallersTransaction() {
        // given
        AtomicReference<Boolean> transactionActive = new AtomicReference<>();
        doAnswer(invocation -> {
            transactionActive.set(TransactionSynchronizationManager.isActualTransactionActive());
            return Optional.empty();
        }).when(cryptographicKeyRepository).findV2ConnectorUuidByUuid(any());
        UUID keyUuid = UUID.randomUUID();

        // when
        new TransactionTemplate(transactionManager)
                .executeWithoutResult(status -> keyInternalService.getSignAttributeOwner(keyUuid));

        // then
        Assertions
                .assertTrue(transactionActive.get(),
                        "the owner lookup must not suspend its caller's transaction onto a second connection");
    }

    @Test
    void rekeyCertificate_reusesTheSignatureAttributesItsV2KeySignedWith() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey oldKey = persistV2Key(token);
        CryptographicKey newKey = persistV2Key(token);
        signCertificateRequestWith(oldKey, token);

        // when
        ClientCertificateDataResponseDto rekeyed = rekeyWith(newKey);

        // then
        Assertions.assertEquals(SHA256_WITH_RSA_FIELDS, describeRequested(signatureAttributesGeneratedWith(newKey)));
        CertificateDetail detail = certificateExternalService.getCertificate(SecuredUUID.fromString(rekeyed.getUuid()));
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(detail.getCertificateRequest().getSignatureAttributes()));
    }

    @Test
    void rekeyCertificate_reusesTheSignatureAttributesOfADeletedV2Key() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey oldKey = persistV2Key(token);
        CryptographicKey newKey = persistV2Key(token);
        signCertificateRequestWith(oldKey, token);
        deleteKey(oldKey);

        // when
        rekeyWith(newKey);

        // then
        Assertions.assertEquals(SHA256_WITH_RSA_FIELDS, describeRequested(signatureAttributesGeneratedWith(newKey)));
    }

    @Test
    void getCertificate_readsAV2KeysSignatureAttributesAfterTheKeyIsDeleted() throws Exception {
        // given
        stubAuthorityProviderAttributesEndpoints();
        TokenInstanceReference token = persistV2Token();
        CryptographicKey key = persistV2Key(token);
        when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        CertificateDetail submitted = clientOperationService
                .submitCertificateRequest(uploadedRequest(key.getUuid(), sha256WithRsa()), null);
        deleteKey(key);

        // when
        CertificateDetail detail = certificateExternalService
                .getCertificate(SecuredUUID.fromString(submitted.getUuid()));

        // then
        Assertions
                .assertEquals(SHA256_WITH_RSA_FIELDS,
                        describe(detail.getCertificateRequest().getSignatureAttributes()));
    }

    /** Stores a request the key signed with SHA256withRSA as the fixture certificate's, as a v2 issuance leaves it. */
    private void signCertificateRequestWith(CryptographicKey key, TokenInstanceReference token) throws Exception {
        when(cryptographicOperationService.validateAttributesAndGetSchema(any(), anyList()))
                .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
        X509Certificate predecessor = CertificateTestUtil
                .createCertificateWithSubjectAndSans("CN=rekey.example.com",
                        new GeneralName(GeneralName.dNSName, "rekey.example.com"));
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(predecessor.getEncoded()));
        certificateContentRepository.save(content);
        CertificateRequestEntity signedRequest = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent("content")
                .build();
        signedRequest.setKeyUuid(key.getUuid());
        certificateRequestRepository.save(signedRequest);
        attributeEngine
                .validateUpdateDataAttributes(token.getConnectorUuid(), AttributeOperation.SIGN,
                        signatureAlgorithmSchema(token.getConnectorUuid()).definitions(), sha256WithRsa());
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, signedRequest.getUuid())
                        .connector(token.getConnectorUuid())
                        .operation(AttributeOperation.SIGN)
                        .build(), sha256WithRsa());
        certificate.setCertificateContent(content);
        certificate.setHybridCertificate(false);
        certificate.setAltKeyUuid(null);
        certificate.setKeyUuid(key.getUuid());
        certificate.setCertificateRequest(signedRequest);
        certificate.setCertificateRequestUuid(signedRequest.getUuid());
        certificateRepository.save(certificate);
    }

    private ClientCertificateDataResponseDto rekeyWith(CryptographicKey key) throws Exception {
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        when(cryptographicOperationService
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(), any(),
                        any()))
                .thenReturn(SAMPLE_PKCS10);
        return clientOperationService
                .rekeyCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        String.valueOf(certificate.getUuid()), request);
    }

    private List<RequestAttribute> signatureAttributesGeneratedWith(CryptographicKey key) throws Exception {
        ArgumentCaptor<List<RequestAttribute>> signatureAttributes = ArgumentCaptor.captor();
        verify(cryptographicOperationService)
                .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(),
                        signatureAttributes.capture(), any(), any(), any());
        return signatureAttributes.getValue();
    }

    /** Deletes the key as CryptographicKeyWriter.deleteKeyWithAssociations does; its certificate requests stay. */
    private void deleteKey(CryptographicKey key) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            certificateRepository.clearKeyAssociations(key.getUuid());
            cryptographicKeyItemRepository
                    .deleteAll(cryptographicKeyItemRepository.findByKeyUuidIn(List.of(key.getUuid())));
            cryptographicKeyRepository.deleteById(key.getUuid());
        });
    }

    private TokenInstanceReference persistV2Token() {
        return persistV2Token("");
    }

    /** A token on a connector of its own, for a test that needs keys on different connectors. */
    private TokenInstanceReference persistV2Token(String nameSuffix) {
        Connector cryptographyConnector = new Connector();
        cryptographyConnector.setName("cryptography-provider-v2" + nameSuffix);
        cryptographyConnector.setUrl("http://localhost:1/" + nameSuffix);
        cryptographyConnector.setVersion(ConnectorVersion.V2);
        cryptographyConnector.setStatus(ConnectorStatus.CONNECTED);
        cryptographyConnector = connectorRepository.save(cryptographyConnector);
        ConnectorInterfaceEntity cryptography = new ConnectorInterfaceEntity();
        cryptography.setConnector(cryptographyConnector);
        cryptography.setConnectorUuid(cryptographyConnector.getUuid());
        cryptography.setInterfaceCode(ConnectorInterface.CRYPTOGRAPHY);
        cryptography.setVersion("v2");
        cryptography.setFeatures(List.of(FeatureFlag.STATELESS));
        cryptography = connectorInterfaceRepository.save(cryptography);
        TokenInstanceReference token = new TokenInstanceReference();
        token.setName("v2-token" + nameSuffix);
        token.setConnector(cryptographyConnector);
        token.setConnectorUuid(cryptographyConnector.getUuid());
        token.setConnectorInterface(cryptography);
        token.setKind("HSM");
        token.setStatus(TokenInstanceStatus.ACTIVATED);
        return tokenInstanceReferenceRepository.save(token);
    }

    /** Gives the key's public item the fingerprint of the request's public key, as the key that signed it holds. */
    private void holdPublicKeyOf(CryptographicKey key, String certificateRequest) throws Exception {
        PublicKey publicKey = CertificateRequestUtils
                .createCertificateRequest(certificateRequest, CertificateRequestFormat.PKCS10)
                .getPublicKey();
        String fingerprint = CertificateUtil
                .getThumbprint(
                        Base64.getEncoder().encodeToString(publicKey.getEncoded()).getBytes(StandardCharsets.UTF_8));
        CryptographicKeyItem publicItem = cryptographicKeyItemRepository
                .findByKeyUuidIn(List.of(key.getUuid()))
                .stream()
                .filter(item -> item.getType() == KeyType.PUBLIC_KEY)
                .findFirst()
                .orElseThrow();
        publicItem.setFingerprint(fingerprint);
        cryptographicKeyItemRepository.save(publicItem);
    }

    private CryptographicKey persistV2Key(TokenInstanceReference token) {
        TokenProfile profile = new TokenProfile();
        profile.setName("v2-profile-" + UUID.randomUUID());
        profile.setTokenInstanceReference(token);
        profile.setTokenInstanceName(token.getName());
        profile.setEnabled(true);
        profile.setUsage(List.of(KeyUsage.SIGN, KeyUsage.VERIFY));
        profile = tokenProfileRepository.save(profile);
        CryptographicKey key = new CryptographicKey();
        key.setName("v2-key-" + UUID.randomUUID());
        key.setTokenProfile(profile);
        key.setTokenInstanceReference(token);
        key = cryptographicKeyRepository.save(key);
        for (KeyType type : List.of(KeyType.PRIVATE_KEY, KeyType.PUBLIC_KEY)) {
            CryptographicKeyItem item = new CryptographicKeyItem();
            item.setKey(key);
            item.setKeyUuid(key.getUuid());
            item.setType(type);
            item.setKeyAlgorithm(KeyAlgorithm.RSA);
            item.setState(KeyState.ACTIVE);
            item.setEnabled(true);
            cryptographicKeyItemRepository.save(item);
        }
        return key;
    }

    /**
     * The schema Core presents for a v2 key whose connector offers SHA256withRSA.
     */
    private static AttributesWithOwner signatureAlgorithmSchema(UUID connectorUuid) throws ConnectorException {
        List<BaseAttribute> published = List
                .of(SignatureAlgorithmAttribute.definition(List.of(SignatureAlgorithm.SHA256_WITH_RSA)));
        List<BaseAttribute> definitions = SignatureAlgorithmUtils.expandSignatureAlgorithmDefinition(published);
        return new AttributesWithOwner(connectorUuid, definitions);
    }

    private static List<RequestAttribute> sha256WithRsa() {
        return SignatureAlgorithmMapping.toAttributes(SignatureAlgorithm.SHA256_WITH_RSA);
    }

    private static List<RequestAttribute> commonName(String value) {
        return List
                .of(new RequestAttributeV3(UUID.fromString(CsrAttributes.COMMON_NAME_UUID),
                        CsrAttributes.COMMON_NAME_ATTRIBUTE_NAME, AttributeContentType.STRING,
                        List.of(new StringAttributeContentV3(value))));
    }

    private CertificateDetail submit(ClientCertificateRequestDto request) {
        try {
            return clientOperationService.submitCertificateRequest(request, null);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private ClientCertificateRequestDto uploadedRequest(UUID keyUuid, List<RequestAttribute> signatureAttributes) {
        ClientCertificateRequestDto request = new ClientCertificateRequestDto();
        request.setRaProfileUuid(raProfile.getUuid());
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setRequest(SAMPLE_PKCS10);
        request.setKeyUuid(keyUuid);
        request.setSignatureAttributes(signatureAttributes);
        request.setIssueAttributes(List.of());
        return request;
    }

    private static List<String> describeRequested(List<RequestAttribute> attributes) {
        return attributes.stream().map(attribute -> {
            List<? extends AttributeContent> content = attribute.getContent();
            return attribute.getName() + "=" + content.getFirst().getData();
        }).sorted().toList();
    }

    private static List<String> describe(List<ResponseAttribute> attributes) {
        return attributes.stream().map(attribute -> {
            List<? extends AttributeContent> content = attribute.getContent();
            return attribute.getName() + "=" + content.getFirst().getData();
        }).sorted().toList();
    }

    private CryptographicKey createCryptographicKey(String fingerprint) {
        CryptographicKey cryptographicKey = new CryptographicKey();
        TokenProfile tokenProfile = new TokenProfile();
        tokenProfileRepository.save(tokenProfile);
        cryptographicKey.setTokenProfileUuid(tokenProfile.getUuid());
        cryptographicKeyRepository.save(cryptographicKey);

        CryptographicKeyItem privateKey = new CryptographicKeyItem();
        privateKey.setKey(cryptographicKey);
        privateKey.setType(KeyType.PRIVATE_KEY);
        privateKey.setEnabled(true);
        privateKey.setState(KeyState.ACTIVE);
        privateKey.setKeyAlgorithm(KeyAlgorithm.RSA);
        cryptographicKeyItemRepository.save(privateKey);
        CryptographicKeyItem publicKey = new CryptographicKeyItem();
        publicKey.setKey(cryptographicKey);
        publicKey.setType(KeyType.PUBLIC_KEY);
        publicKey.setFingerprint(fingerprint);
        publicKey.setEnabled(true);
        publicKey.setState(KeyState.ACTIVE);
        publicKey.setKeyAlgorithm(KeyAlgorithm.RSA);
        cryptographicKeyItemRepository.save(publicKey);

        return cryptographicKey;
    }

    @Test
    void testRevokeCertificate_validationFail() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationInternalService.revokeCertificateAction(UUID.randomUUID(), null, true));
    }

    @Test
    void testCertificateActionsWithArchived() {
        certificate.setArchived(true);
        certificateRepository.save(certificate);
        UUID certificateUuid = certificate.getUuid();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationInternalService.issueCertificateAction(certificateUuid, true));
        ClientCertificateRenewRequestDto renewRequest = new ClientCertificateRenewRequestDto();
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationInternalService
                        .renewCertificateAction(certificateUuid, renewRequest, true));

    }

    @Test
    void testHandleFailedOrRejectedEvent() throws NotFoundException {
        CertificateRelation relation = new CertificateRelation();
        relation.setSuccessorCertificate(certificate);
        X509CertificateEntity predCert = aCertificate().withState(CertificateState.ISSUED).build();
        // Its own content: the schema allows only one certificate per content.
        predCert.setCertificateContent(certificateContentRepository.save(new CertificateContent()));
        certificateRepository.save(predCert);
        relation.setPredecessorCertificate(predCert);
        relation.setRelationType(CertificateRelationType.PENDING);
        certificateRelationRepository.save(relation);
        UUID certificateUuid = certificate.getUuid();
        clientOperationInternalService.issueCertificateRejectedAction(certificateUuid);
        Assertions.assertFalse(certificateRelationRepository.existsById(relation.getId()));
        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.REJECTED, certificate.getState());
        Assertions
                .assertTrue(
                        certificateEventHistoryRepository
                                .findByCertificateOrderByCreatedDesc(certificate)
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.UPDATE_STATE
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "a rejected issue with no message must record UPDATE_STATE/FAILED, not SUCCESS");

        certificateRelationRepository.save(relation);
        certificate.setState(CertificateState.REQUESTED);
        CertificateRequestEntity certificateRequest = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent("content")
                .build();
        certificateRequestRepository.save(certificateRequest);
        certificate.setCertificateRequest(certificateRequest);
        certificate.setCertificateRequestUuid(certificateRequest.getUuid());
        certificateRepository.save(certificate);
        Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.issueCertificateAction(certificateUuid, true));
        Assertions.assertFalse(certificateRelationRepository.existsById(relation.getId()));
        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.FAILED, certificate.getState());

        stubAuthorityProviderAttributesEndpoints();
        certificateRelationRepository.save(relation);
        certificate.setState(CertificateState.REQUESTED);
        certificateRepository.save(certificate);
        ClientCertificateRekeyRequestDto rekeyRequest = new ClientCertificateRekeyRequestDto();
        Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                        .rekeyCertificateAction(certificateUuid, rekeyRequest, true));

        stubAuthorityProviderAttributesEndpoints();
        certificateRelationRepository.save(relation);
        certificate.setState(CertificateState.REQUESTED);
        certificateRepository.save(certificate);
        ClientCertificateRenewRequestDto renewRequest = new ClientCertificateRenewRequestDto();
        Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                        .renewCertificateAction(certificateUuid, renewRequest, true));

    }

    @Test
    void testIssueCertificateRejectedAction_removesCertificateFromAssociatedLocations() throws NotFoundException {
        // given: a rejected certificate that is associated with a location on a connected entity
        EntityInstanceReference entityInstanceReference = new EntityInstanceReference();
        entityInstanceReference.setEntityInstanceUuid("e1e2e3e4-0000-0000-0000-000000000001");
        entityInstanceReference.setConnector(connector);
        entityInstanceReference = entityInstanceReferenceRepository.save(entityInstanceReference);

        Location location = new Location();
        location.setUuid(UUID.randomUUID());
        location.setName("rejected-cert-location");
        location.setEnabled(true);
        location.setEntityInstanceReference(entityInstanceReference);
        location.setEntityInstanceReferenceUuid(entityInstanceReference.getUuid());

        CertificateLocation certificateLocation = new CertificateLocation();
        certificateLocation.setCertificate(certificate);
        certificateLocation.setLocation(location);
        location.getCertificates().add(certificateLocation);
        locationRepository.save(location);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));

        UUID certificateUuid = certificate.getUuid();

        // when
        clientOperationInternalService.issueCertificateRejectedAction(certificateUuid);

        // then: every location the certificate sat on is told to drop it via its entity-provider connector
        mockServer
                .verify(WireMock.moreThanOrExactly(1), WireMock
                        .postRequestedFor(
                                WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove")));

        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.REJECTED, certificate.getState());
    }

    @Test
    void issueCertificateRejectedAction_isIdempotent_whenAlreadyRejected() {
        // A redelivered reject for an already-REJECTED certificate must be a no-op, not an
        // InvalidTransitionException that fails the JMS message (REJECTED->REJECTED has no row).
        certificate.setState(CertificateState.REJECTED);
        certificate = certificateRepository.save(certificate);
        UUID rejectedUuid = certificate.getUuid();

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService.issueCertificateRejectedAction(rejectedUuid));

        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(rejectedUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.REJECTED, certificate.getState());
    }

    @Test
    void testRevokeCertificateRejectedAction_revertsPendingApprovalToIssued() throws NotFoundException {
        certificate.setState(CertificateState.PENDING_APPROVAL);
        certificate = certificateRepository.save(certificate);
        UUID certificateUuid = certificate.getUuid();

        clientOperationInternalService.revokeCertificateRejectedAction(certificateUuid);

        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.ISSUED, certificate.getState());

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(certificate);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.REVOKE
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "expected a REVOKE/FAILED event in cert history after revocation approval was rejected");
    }

    @Test
    void testRevokeCertificateRejectedAction_leavesNonPendingApprovalStateUntouched() throws NotFoundException {
        certificate.setState(CertificateState.REVOKED);
        certificate = certificateRepository.save(certificate);
        UUID certificateUuid = certificate.getUuid();

        clientOperationInternalService.revokeCertificateRejectedAction(certificateUuid);

        certificate = X509CertificateEntity.from(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.REVOKED, certificate.getState());
    }

    /**
     * Sets the certificate to REQUESTED with a CSR ready for issuance, then returns its UUID.
     */
    private UUID prepareCertificateForIssuance() {
        CertificateRequestEntity csr = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent("content")
                .build();
        certificateRequestRepository.save(csr);
        certificate.setState(CertificateState.REQUESTED);
        certificate.setCertificateRequest(csr);
        certificate.setCertificateRequestUuid(csr.getUuid());
        certificateRepository.save(certificate);
        return certificate.getUuid();
    }

    @Test
    void issueCertificateAction_transitionsToPendingIssue_when202FromConnector() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        Assertions.assertDoesNotThrow(() -> clientOperationInternalService.issueCertificateAction(certUuid, true));

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, fetched.getState());
    }

    @Test
    void issueCertificateAction_persistsMeta_when202CarriesMetadata() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        stubIssueAcceptedWithMetadata();

        clientOperationInternalService.issueCertificateAction(certUuid, true);

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, fetched.getState());
        // Meta should be persisted against the certificate via the standard attribute pipeline
        var storedMeta = attributeEngine
                .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, fetched.getUuid())
                        .connector(connector.getUuid())
                        .build());
        Assertions.assertNotNull(storedMeta);
        Assertions
                .assertFalse(storedMeta.isEmpty(),
                        "expected the connector's meta to be persisted against the certificate");
        Assertions.assertEquals("orderId", storedMeta.getFirst().getName());
    }

    @Test
    void issueCertificateAction_keepsRuntimeCauseOutOfHistory_when202MetadataPersistenceFails() throws Exception {
        // given - the connector accepts asynchronously, then persisting its metadata fails
        UUID certUuid = prepareCertificateForIssuance();
        stubIssueAcceptedWithMetadata();
        doThrow(new RuntimeException("internal db detail"))
                .when(attributeEngine)
                .updateMetadataAttributes(anyList(), any());

        // when
        clientOperationInternalService.issueCertificateAction(certUuid, true);

        // then - the accepted operation stays pending and the failure is recorded without the runtime detail
        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, fetched.getState());
        assertFailedHistory(CertificateEvent.ISSUE, "Failed to persist connector metadata returned with HTTP 202; "
                + "cancellation of this pending operation may be limited if the connector requires the original "
                + "metadata. Cause: internal error");
    }

    /** A 202 carrying one meta entry the connector wants tracked against the certificate. */
    private void stubIssueAcceptedWithMetadata() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(202)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "meta": [
                                            {
                                              "uuid": "00000000-0000-0000-0000-000000000001",
                                              "name": "orderId",
                                              "type": "meta",
                                              "label": "Order ID",
                                              "contentType": "string",
                                              "content": [{"data": "ORD-123"}],
                                              "properties": {"label": "Order ID", "global": false, "overwrite": false},
                                              "version": 2
                                            }
                                          ]
                                        }
                                        """)));
    }

    @Test
    void issueCertificateAction_recordsEventHistoryEntry_on202() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        clientOperationInternalService.issueCertificateAction(certUuid, true);

        // The state transition to PENDING_ISSUE should produce an ISSUE event in the cert history.
        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(fetched);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS),
                        "expected an ISSUE/SUCCESS event in cert history after 202 from connector");
    }

    /**
     * The synchronous (HTTP 200) issue path must now pass through PENDING_ISSUE via the state machine BEFORE the
     * connector call, then finish in ISSUED. The pre-connector transition is the only source of an ISSUE/SUCCESS
     * "Certificate requested" audit row, so its presence proves the cert went through PENDING_ISSUE on the way to
     * ISSUED.
     */
    @Test
    void issueCertificateAction_transitionsThroughPendingIssue_on200Sync() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));

        clientOperationInternalService.issueCertificateAction(certUuid, true);

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, fetched.getState(), "sync 200 issue must finish in ISSUED");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(fetched);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS
                                        && "Certificate requested".equals(h.getMessage())),
                        "expected the state-machine's PENDING_ISSUE audit row (ISSUE/SUCCESS, "
                                + "\"Certificate requested\") to precede ISSUED on the sync path");
    }

    /**
     * A 200 on a synchronous issue call asserts the authority issued, and the interfaces contract requires
     * certificateData on it. A 200 with an empty body is therefore a post-acceptance contract violation: the
     * certificate must stay claimed in PENDING_ISSUE for reconciliation (not FAILED — the CA may hold a live
     * certificate), with an ISSUE/FAILED audit row pointing the operator at manual reconciliation.
     */
    @Test
    void issueCertificateAction_staysPendingIssueForReconciliation_onSync200WithoutCertificateData() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.okJson("{}")));

        Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.issueCertificateAction(certUuid, true),
                        "sync 200 without certificate data must throw");

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, fetched.getState(),
                        "cert must stay claimed in PENDING_ISSUE after a sync 200 without certificate data");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(fetched);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.FAILED && h.getMessage() != null
                                        && h.getMessage().contains("reconcile manually")),
                        "an ISSUE/FAILED reconcile-manually audit row must be written for the malformed 200");
    }

    /**
     * When the connector itself fails a synchronous issue call (HTTP 500 — pre-acceptance, nothing committed upstream),
     * the certificate must end in FAILED and the audit history must contain an ISSUE/FAILED row. The failure-from-state
     * is PENDING_ISSUE (the pre-connector transition already ran), so this exercises the PENDING_ISSUE -> FAILED arc.
     */
    @Test
    void issueCertificateAction_transitionsToFailed_onSyncConnectorError() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(500)));

        Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.issueCertificateAction(certUuid, true),
                        "sync issue failing with a connector error must throw");

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions
                .assertEquals(CertificateState.FAILED, fetched.getState(),
                        "cert must end in FAILED after a sync connector error");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(fetched);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "an ISSUE/FAILED audit row must be written after a sync connector error");
    }

    /**
     * Concurrency guard: the claim of a certificate for issuance now happens under a pessimistic row lock, and the
     * state is re-asserted under that lock. A second ISSUE action for a certificate already claimed to PENDING_ISSUE
     * (the state a concurrent winner leaves behind) must be a benign no-op — it must NOT call the connector again and
     * must NOT drive the cert to FAILED (PENDING_ISSUE -> FAILED is a legal transition, so a wrong path here would fail
     * the winner's in-flight issuance).
     */
    @Test
    void issueCertificateAction_benignSkip_whenAlreadyPendingIssue_doesNotCallConnectorOrFail() throws Exception {
        UUID certUuid = prepareCertificateForIssuance();
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        // Stub the issue endpoint so that, were the skip broken and the connector called, the call
        // would still succeed — leaving the verify(0) below as the decisive proof it was not called.
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        Assertions.assertDoesNotThrow(() -> clientOperationInternalService.issueCertificateAction(certUuid, true));

        Certificate fetched = certificateRepository.findByUuid(certUuid).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, fetched.getState(),
                        "a duplicate ISSUE for a cert already claimed to PENDING_ISSUE must leave it in PENDING_ISSUE, not FAILED");

        mockServer
                .verify(0, WireMock
                        .postRequestedFor(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue")));
    }

    @Test
    void revokeCertificateAction_transitionsToPendingRevoke_when202FromConnector() throws Exception {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        request.setDestroyKey(true);

        clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_REVOKE, fetched.getState());
        Assertions
                .assertEquals(Boolean.TRUE, fetched.getPendingRevokeDestroyKey(),
                        "destroyKey flag should be persisted for later finalization");
        Assertions
                .assertNotNull(fetched.getPendingRevokeAttributes(),
                        "revoke attributes should be persisted for later finalization");
    }

    @Test
    void leavesNoPendingRevokeAttributes_whenTheTransitionToPendingRevokeFails() {
        // given
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        RequestAttributeV2 revokeAttribute = new RequestAttributeV2(UUID.randomUUID(), "reasonDetail",
                AttributeContentType.STRING, List.of(new StringAttributeContentV2("key compromise")));
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of(revokeAttribute));
        request.setDestroyKey(true);
        doThrow(new RuntimeException("save failed")).when(certificateRepository).save(any());

        // when
        ThrowingCallable revoke = () -> clientOperationInternalService
                .revokeCertificateAction(certificate.getUuid(), request, true);

        // then
        assertThatThrownBy(revoke).isInstanceOf(CertificateOperationException.class);
        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(fetched.getState()).isEqualTo(CertificateState.ISSUED);
        assertThat(fetched.getPendingRevokeAttributes()).isNull();
    }

    @Test
    void revokeCertificateAction_completesSynchronously_on200WithEmptyBodyAndNoContentType() {
        // Default WireMock 200 response: no Content-Length, no Content-Type, no body.
        // This is the typical synchronous-success response from a v2 connector
        // (Spring `void` controller → 200 OK + empty body).
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.ok()));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
        Assertions.assertNull(fetched.getPendingRevokeDestroyKey());
        Assertions.assertNull(fetched.getPendingRevokeAttributes());
    }

    @Test
    void revokeCertificateAction_completesSynchronously_on200WithEmptyJsonBody() {
        // 200 + Content-Type: application/json + empty body. Some HTTP frameworks emit this even
        // when the controller returns void. Body should deserialize to null without throwing.
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(
                                WireMock.aResponse().withStatus(200).withHeader("Content-Type", "application/json")));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
    }

    @Test
    void revokeCertificateAction_completesSynchronously_on200WithEmptyJsonObjectBody() {
        // 200 + Content-Type: application/json + body "{}". Jackson must deserialize to a
        // CertificateDataResponseDto with all null fields without throwing.
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("{}")));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
        // The sync-200 revoke routes through transitionAuditedExternally so the REVOKE history is written
        // exactly once (SUCCESS), after the attribute update — not a misleading SUCCESS+FAILED pair.
        var revokeEvents = certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(fetched)
                .stream()
                .filter(h -> h.getEvent() == CertificateEvent.REVOKE)
                .toList();
        Assertions
                .assertEquals(1, revokeEvents.size(),
                        "sync-200 revoke must record exactly one REVOKE history entry, not a SUCCESS+FAILED pair");
        Assertions.assertEquals(CertificateEventStatus.SUCCESS, revokeEvents.get(0).getStatus());
    }

    @Test
    void revokeCertificateAction_completesSynchronously_on204NoContent() {
        // 204 No Content — RFC-correct alternative for synchronous void operations. WebClient
        // must not attempt to deserialize a body that isn't there.
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(204)));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
    }

    @Test
    void revokeCertificateAction_revocationSurvivesACopyReadBeforeItAndSavedAfterIt() throws Exception {
        stubRevokeResponse(WireMock.aResponse().withStatus(204));
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        try (ExecutorService revoker = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                Certificate readBeforeRevoke = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
                try {
                    revoker.submit(() -> {
                        clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);
                        return null;
                    }).get(30, TimeUnit.SECONDS);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                readBeforeRevoke.setValidationStatus(CertificateValidationStatus.INVALID);
            });
        }

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REVOKED, fetched.getState(),
                        "a copy that did not change the state must not write it back");
        Assertions.assertEquals(CertificateValidationStatus.INVALID, fetched.getValidationStatus());
    }

    @Test
    void revokeCertificateAction_rejectsARevokedCertificateAsAlreadyRevoked() {
        certificate.setState(CertificateState.REVOKED);
        certificateRepository.save(certificate);
        UUID certificateUuid = certificate.getUuid();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationInternalService.revokeCertificateAction(certificateUuid, request, true));
        Assertions
                .assertEquals("Certificate is already revoked. Certificate: " + certificate.toStringShort(),
                        ex.getMessage());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|',
            value = {
                    "500 | the authority reported an error",
                    "503 | the authority could not be reached",
                    "401 | the authority refused Core's credentials",
                    "400 | the authority rejected the revocation"})
    void revokeCertificateAction_describesTheAuthoritysAnswerInItsOwnWords(int status, String reason) {
        stubRevokeResponse(WireMock
                .jsonResponse(
                        """
                                {"message": "java.lang.IllegalStateException: com.otilm.ca.connector.ejbca.ws.AlreadyRevokedException_Exception: Certificate has previously been revoked."}
                                """,
                        status));

        assertRevokeFailsWith("Failed to revoke certificate: " + reason);
    }

    @Test
    void revokeCertificateAction_describesAProblemDetailByItsErrorCode() {
        stubRevokeResponse(
                WireMock.aResponse().withStatus(502).withHeader("Content-Type", "application/problem+json").withBody("""
                        {"type": "about:blank", "title": "Upstream error", "status": 502,
                         "errorCode": "UPSTREAM_ERROR", "detail": "EJBCA at 10.0.0.5:8443 answered SOAP fault"}
                        """));

        assertRevokeFailsWith("Failed to revoke certificate: the authority reported an error");
    }

    @Test
    void revokeCertificateAction_failedApprovedRevokeReturnsTheCertificateToIssued() {
        certificate.setState(CertificateState.PENDING_APPROVAL);
        certificateRepository.save(certificate);
        stubRevokeResponse(WireMock.jsonResponse("{\"message\": \"refused\"}", 400));
        UUID certificateUuid = certificate.getUuid();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.revokeCertificateAction(certificateUuid, request, true));

        Assertions
                .assertEquals(CertificateState.ISSUED,
                        certificateRepository.findByUuid(certificateUuid).orElseThrow().getState(),
                        "the approval is closed, so a failed revoke must leave the certificate revocable again");
        Certificate fetched = certificateRepository.findByUuid(certificateUuid).orElseThrow();
        Assertions
                .assertEquals(List.of("Failed to revoke certificate: the authority rejected the revocation"),
                        certificateEventHistoryRepository
                                .findByCertificateOrderByCreatedDesc(fetched)
                                .stream()
                                .filter(h -> h.getEvent() == CertificateEvent.REVOKE
                                        && h.getStatus() == CertificateEventStatus.FAILED)
                                .map(CertificateEventHistory::getMessage)
                                .toList(),
                        "the restore must not record the failure a second time");
    }

    @Test
    void revokeCertificateAction_failedApprovedRevokeKeepsItsOwnErrorWhenTheRestoreFails() {
        certificate.setState(CertificateState.PENDING_APPROVAL);
        certificateRepository.save(certificate);
        stubRevokeResponse(WireMock.jsonResponse("{\"message\": \"refused\"}", 400));
        UUID certificateUuid = certificate.getUuid();
        doThrow(new IllegalStateException("lock wait timeout"))
                .when(certificateRepository)
                .findAndLockWithAssociationsByUuid(certificateUuid);
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.revokeCertificateAction(certificateUuid, request, true));

        Assertions.assertEquals("Failed to revoke certificate: the authority rejected the revocation", ex.getMessage());
        Assertions
                .assertEquals(CertificateState.PENDING_APPROVAL,
                        certificateRepository.findByUuid(certificateUuid).orElseThrow().getState());
    }

    @Test
    void keepsTheCertificateRevoked_whenTheAuthorityAcceptsAsynchronouslyAfterAConcurrentRevocation() throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(202));

        // when
        revokeWhileAConcurrentActionRevokesFirst();

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(stored.getState()).isEqualTo(CertificateState.REVOKED);
    }

    @Test
    void recordsNoSecondRevocation_whenTheAuthorityRevokesAfterAConcurrentRevocation() throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(204));

        // when
        revokeWhileAConcurrentActionRevokesFirst();

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(stored))
                .noneMatch(entry -> entry.getEvent() == CertificateEvent.REVOKE
                        && entry.getStatus() == CertificateEventStatus.SUCCESS);
    }

    @ParameterizedTest
    @ValueSource(ints = {204, 202})
    void destroysTheRequestedKey_whenTheAuthorityAnswersAfterAConcurrentRevocation(int authorityAnswer)
            throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(authorityAnswer));
        CryptographicKey key = createCryptographicKey(null);
        certificate.setKey(key);
        certificateRepository.save(certificate);
        var destroying = mock(CryptographicKeyExternalService.class);
        clientOperationServiceImpl.setKeyService(destroying);
        ClientCertificateRevocationDto destroyingTheKey = new ClientCertificateRevocationDto();
        destroyingTheKey.setAttributes(List.of());
        destroyingTheKey.setDestroyKey(true);

        // when
        revokeWhileAConcurrentActionRevokesFirst(destroyingTheKey);

        // then
        verify(destroying).destroyKey(List.of(key.getUuid().toString()));
    }

    @Test
    void keepsTheCertificateAwaitingRevocation_whenTheAuthorityAcceptsAsynchronouslyAfterAConcurrentAcceptance()
            throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(202));
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        // when
        revokeWhileAConcurrentActionIsAcceptedFirst(request, false);

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(stored.getState()).isEqualTo(CertificateState.PENDING_REVOKE);
        assertThat(stored.getPendingRevokeDestroyKey()).isFalse();
        assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(stored))
                .noneMatch(entry -> entry.getStatus() == CertificateEventStatus.FAILED);
    }

    @Test
    void defersTheRequestedKeyDestruction_whenTheAuthorityAcceptsAsynchronouslyAfterAConcurrentAcceptance()
            throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(202));
        CryptographicKey key = createCryptographicKey(null);
        certificate.setKey(key);
        certificateRepository.save(certificate);
        var destroying = mock(CryptographicKeyExternalService.class);
        clientOperationServiceImpl.setKeyService(destroying);
        ClientCertificateRevocationDto destroyingTheKey = new ClientCertificateRevocationDto();
        destroyingTheKey.setAttributes(List.of());
        destroyingTheKey.setDestroyKey(true);

        // when
        revokeWhileAConcurrentActionIsAcceptedFirst(destroyingTheKey, false);

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(stored.getPendingRevokeDestroyKey()).isTrue();
        verifyNoInteractions(destroying);
    }

    @Test
    void keepsTheConcurrentRequestToDestroyTheKey_whenTheAuthorityAcceptsAsynchronouslyAfterAConcurrentAcceptance()
            throws Exception {
        // given
        stubRevokeResponse(WireMock.aResponse().withStatus(202));
        ClientCertificateRevocationDto keepingTheKey = new ClientCertificateRevocationDto();
        keepingTheKey.setAttributes(List.of());
        keepingTheKey.setDestroyKey(false);
        var concurrentActionDestroysTheKey = true;

        // when
        revokeWhileAConcurrentActionIsAcceptedFirst(keepingTheKey, concurrentActionDestroysTheKey);

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(stored.getPendingRevokeDestroyKey()).isEqualTo(concurrentActionDestroysTheKey);
    }

    @Test
    void revokeCertificateAction_keepsAComplianceResultStoredWhileTheConnectorWasCalled() throws Exception {
        String revokePath = "/v2/authorityProvider/authorities/[^/]+/certificates/revoke";
        stubRevokeResponse(WireMock.aResponse().withStatus(204));
        CountDownLatch release = responseGate.hold();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        try (ExecutorService revoker = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> revoke = revoker.submit(() -> {
                clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);
                return null;
            });
            await()
                    .atMost(5, TimeUnit.SECONDS)
                    .until(() -> mockServer
                            .countRequestsMatching(
                                    WireMock.postRequestedFor(WireMock.urlPathMatching(revokePath)).build())
                            .getCount() == 1);
            storeComplianceResult(ComplianceStatus.OK);
            release.countDown();
            revoke.get(10, TimeUnit.SECONDS);
        }

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
        Assertions.assertNotNull(fetched.getComplianceResult(), "the revoke must not write its stale copy back");
        Assertions.assertEquals(ComplianceStatus.OK, fetched.getComplianceResult().getStatus());
    }

    @Test
    void pendingRevokeAttributesSurviveADetachedCopySavedAfterThem() {
        Certificate readBefore = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        RequestAttributeV2 revokeAttribute = new RequestAttributeV2(UUID.randomUUID(), "reasonDetail",
                AttributeContentType.STRING, List.of(new StringAttributeContentV2("key compromise")));
        pendingRevokeWriter.save(certificate.getUuid(), List.of(revokeAttribute));

        readBefore.setValidationStatus(CertificateValidationStatus.INVALID);
        certificateRepository.save(readBefore);

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertNotNull(fetched.getPendingRevokeAttributes(), "a stale copy must not clear them");
        Assertions.assertEquals(1, fetched.getPendingRevokeAttributes().size());
        Assertions.assertEquals(CertificateValidationStatus.INVALID, fetched.getValidationStatus());
    }

    private void storeComplianceResult(ComplianceStatus status) {
        ComplianceResultDto complianceResult = new ComplianceResultDto();
        complianceResult.setStatus(status);
        new TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
            Certificate checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
            checked.setComplianceResult(complianceResult);
            checked.setComplianceStatus(status);
        });
    }

    @Test
    void revokeCertificateAction_recordsWhoLastModifiedTheCertificate() throws Exception {
        stubRevokeResponse(WireMock.aResponse().withStatus(204));
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);
        jdbc.update("UPDATE core.certificate SET i_author = 'someone-else' WHERE uuid = ?", certificate.getUuid());

        clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);

        String author = jdbc
                .queryForObject("SELECT i_author FROM core.certificate WHERE uuid = ?", String.class,
                        certificate.getUuid());
        Assertions.assertEquals(new CustomAuditAware().getCurrentAuditor().orElseThrow(), author);
    }

    @Test
    void revokeCertificateAction_revocationSurvivesADetachedCopySavedAfterIt() throws Exception {
        stubRevokeResponse(WireMock.aResponse().withStatus(204));
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        Certificate readBeforeRevoke = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);
        readBeforeRevoke.setValidationStatus(CertificateValidationStatus.INVALID);
        certificateRepository.save(readBeforeRevoke);

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REVOKED, fetched.getState(),
                        "a copy that did not change the state must not write it back");
        Assertions.assertEquals(CertificateValidationStatus.INVALID, fetched.getValidationStatus());
    }

    @Test
    void revokeCertificateAction_failedRevokeKeepsWhatWasCommittedWhileItWaited() throws Exception {
        String revokePath = "/v2/authorityProvider/authorities/[^/]+/certificates/revoke";
        stubRevokeResponse(WireMock.jsonResponse("{\"message\": \"already revoked\"}", 500));
        CountDownLatch release = responseGate.hold();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        try (ExecutorService revoker = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> failing = revoker.submit(() -> {
                clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);
                return null;
            });
            await()
                    .atMost(5, TimeUnit.SECONDS)
                    .until(() -> mockServer
                            .countRequestsMatching(
                                    WireMock.postRequestedFor(WireMock.urlPathMatching(revokePath)).build())
                            .getCount() == 1);
            ComplianceResultDto complianceResult = new ComplianceResultDto();
            complianceResult.setStatus(ComplianceStatus.OK);
            new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                Certificate concurrent = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
                concurrent.setState(CertificateState.REVOKED);
                concurrent.setComplianceResult(complianceResult);
                concurrent.setComplianceStatus(ComplianceStatus.OK);
            });

            release.countDown();
            ExecutionException failure = Assertions
                    .assertThrows(ExecutionException.class, () -> failing.get(10, TimeUnit.SECONDS));
            Assertions.assertInstanceOf(CertificateOperationException.class, failure.getCause());
        }

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, fetched.getState());
        Assertions.assertNotNull(fetched.getComplianceResult(), "the failed revoke must not write its stale copy back");
        Assertions.assertEquals(ComplianceStatus.OK, fetched.getComplianceResult().getStatus());
    }

    @Test
    void revokeCertificateAction_reportsAnUnreachableAuthority() {
        stubRevokeResponse(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER));

        assertRevokeFailsWith("Failed to revoke certificate: the authority could not be reached");
    }

    @Test
    void revokeCertificateAction_keepsTheConnectorsAnswerOutOfTheLog() {
        String sentinel = "SENTINEL-SECRET-2410";
        stubRevokeResponse(WireMock.jsonResponse("{\"message\": \"credential " + sentinel + " was refused\"}", 500));
        UUID certificateUuid = certificate.getUuid();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        ListAppender<ILoggingEvent> logged = new ListAppender<>();
        logged.start();
        ch.qos.logback.classic.Logger serviceLogger = (ch.qos.logback.classic.Logger) LoggerFactory
                .getLogger(ClientOperationServiceImpl.class);
        serviceLogger.addAppender(logged);
        try {
            Assertions
                    .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                            .revokeCertificateAction(certificateUuid, request, true));
        } finally {
            serviceLogger.detachAppender(logged);
        }

        List<String> events = logged.list
                .stream()
                .map(event -> event.getFormattedMessage() + (event.getThrowableProxy() == null
                        ? ""
                        : ThrowableProxyUtil.asString(event.getThrowableProxy())))
                .toList();
        Assertions
                .assertTrue(events.stream().anyMatch(event -> event.contains("the authority reported an error")),
                        "the failure is still logged: " + events);
        Assertions
                .assertTrue(events.stream().noneMatch(event -> event.contains(sentinel)),
                        "the connector's answer must not reach the log: " + events);
    }

    private void stubRevokeResponse(ResponseDefinitionBuilder response) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(response));
    }

    /** The failure the operator reads, in both the thrown error and the certificate history, and the state kept. */
    private void assertRevokeFailsWith(String expectedMessage) {
        UUID certificateUuid = certificate.getUuid();
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.revokeCertificateAction(certificateUuid, request, true));

        Assertions.assertEquals(expectedMessage, ex.getMessage());
        Certificate fetched = certificateRepository.findByUuid(certificateUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, fetched.getState());
        List<String> revokeFailures = certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(fetched)
                .stream()
                .filter(h -> h.getEvent() == CertificateEvent.REVOKE && h.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .toList();
        Assertions.assertEquals(List.of(expectedMessage), revokeFailures);
    }

    @Test
    void revokeCertificateAction_keepsRuntimeCauseOutOfHistoryAndError_whenLocalStepFailsAfterAcceptance()
            throws Exception {
        // given - the connector revokes synchronously, then the local attribute write fails
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(204)));
        doThrow(new RuntimeException("internal db detail"))
                .when(attributeEngine)
                .updateObjectDataAttributesContent(any(), anyList());
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        // when
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        // then
        Assertions
                .assertEquals("Connector accepted revoke but local state update failed: internal error",
                        ex.getMessage());
        assertFailedHistory(CertificateEvent.REVOKE,
                "Connector accepted revoke but local state update failed: internal error");
    }

    @Test
    void revokeCertificateAction_keepsRuntimeCauseOutOfHistoryAndError_whenFailingBeforeTheConnector() {
        // given - assembling the connector request fails before anything is sent
        doThrow(new RuntimeException("internal db detail"))
                .when(attributeEngine)
                .getRequestObjectDataAttributesContent(any());
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());

        // when
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), request, true));

        // then
        Assertions.assertEquals("Failed to revoke certificate: internal error", ex.getMessage());
        assertFailedHistory(CertificateEvent.REVOKE, "Failed to revoke certificate: internal error");
    }

    private void assertFailedHistory(CertificateEvent event, String expectedMessage) {
        List<String> failures = certificateEventHistoryRepository
                .findAll()
                .stream()
                .filter(h -> h.getEvent() == event && h.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .toList();
        Assertions.assertEquals(List.of(expectedMessage), failures);
    }

    @Test
    void revokeCertificateAction_recordsEventHistoryEntry_on202() throws Exception {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        request.setDestroyKey(false);

        clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(fetched);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.REVOKE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS),
                        "expected a REVOKE/SUCCESS event in cert history after 202 from connector");
    }

    /**
     * Creates a renewal/rekey setup: an ISSUED predecessor certificate plus the existing {@code certificate} field
     * re-purposed as the REQUESTED successor with a CSR. Returns the predecessor UUID; the successor UUID is
     * {@code certificate.getUuid()}.
     */
    private UUID prepareCertificateForRenewal() {
        CertificateContent predContent = new CertificateContent();
        predContent.setContent("predContent");
        predContent = certificateContentRepository.save(predContent);

        X509CertificateEntity predCert = aCertificate()
                .withSubjectDn("predecessor")
                .withIssuerDn("predecessor")
                .withSerialNumber("987654321")
                .withCertificateContent(predContent)
                .withCertificateContentId(predContent.getId())
                .withState(CertificateState.ISSUED)
                .withRaProfile(certificate.getRaProfile())
                .build();
        predCert = certificateRepository.save(predCert);

        CertificateRequestEntity csr = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent("content")
                .build();
        certificateRequestRepository.save(csr);
        certificate.setState(CertificateState.REQUESTED);
        certificate.setCertificateRequest(csr);
        certificate.setCertificateRequestUuid(csr.getUuid());
        certificateRepository.save(certificate);

        CertificateRelation relation = new CertificateRelation();
        relation.setSuccessorCertificate(certificate);
        relation.setPredecessorCertificate(predCert);
        relation.setRelationType(CertificateRelationType.PENDING);
        certificateRelationRepository.save(relation);

        return predCert.getUuid();
    }

    @Test
    void renewCertificateAction_transitionsNewCertToPendingIssue_when202FromConnector() throws Exception {
        UUID predUuid = prepareCertificateForRenewal();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        clientOperationInternalService.renewCertificateAction(certificate.getUuid(), request, true);

        Certificate newCert = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, newCert.getState());

        Certificate predCert = certificateRepository.findByUuid(predUuid).orElseThrow();
        Assertions
                .assertEquals(CertificateState.ISSUED, predCert.getState(),
                        "predecessor must remain ISSUED while the new cert awaits asynchronous completion");
    }

    @Test
    void renewCertificateAction_persistsMeta_when202CarriesMetadata() throws Exception {
        prepareCertificateForRenewal();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(202)
                                .withHeader("Content-Type", "application/json")
                                .withBody(
                                        """
                                                {
                                                  "meta": [
                                                    {
                                                      "uuid": "00000000-0000-0000-0000-000000000003",
                                                      "name": "renewOrderId",
                                                      "type": "meta",
                                                      "label": "Renew Order ID",
                                                      "contentType": "string",
                                                      "content": [{"data": "REN-789"}],
                                                      "properties": {"label": "Renew Order ID", "global": false, "overwrite": false},
                                                      "version": 2
                                                    }
                                                  ]
                                                }
                                                """)));

        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        clientOperationInternalService.renewCertificateAction(certificate.getUuid(), request, true);

        Certificate newCert = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, newCert.getState());

        var storedMeta = attributeEngine
                .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, newCert.getUuid())
                        .connector(connector.getUuid())
                        .build());
        Assertions.assertNotNull(storedMeta);
        Assertions
                .assertFalse(storedMeta.isEmpty(),
                        "expected the connector's renew meta to be persisted against the new certificate");
        Assertions.assertEquals("renewOrderId", storedMeta.getFirst().getName());
    }

    @Test
    void renewCertificateAction_recordsRenewEventOnPredecessor_on202() throws Exception {
        UUID predUuid = prepareCertificateForRenewal();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        clientOperationInternalService.renewCertificateAction(certificate.getUuid(), request, true);

        Certificate predCert = certificateRepository.findByUuid(predUuid).orElseThrow();
        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(predCert);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.RENEW
                                        && h.getStatus() == CertificateEventStatus.SUCCESS),
                        "expected a RENEW/SUCCESS event on the predecessor after 202 from connector");
    }

    @Test
    void rekeyCertificateAction_transitionsNewCertToPendingIssue_when202FromConnector() throws Exception {
        UUID predUuid = prepareCertificateForRenewal();
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        clientOperationInternalService.rekeyCertificateAction(certificate.getUuid(), request, true);

        Certificate newCert = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.PENDING_ISSUE, newCert.getState());

        Certificate predCert = certificateRepository.findByUuid(predUuid).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, predCert.getState());

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(predCert);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.REKEY
                                        && h.getStatus() == CertificateEventStatus.SUCCESS),
                        "expected a REKEY/SUCCESS event on the predecessor after 202 from connector");
    }

    /**
     * The synchronous (HTTP 200) renew path moves the new certificate to PENDING_ISSUE via the state machine BEFORE the
     * connector call, then finishes in ISSUED. The "Certificate requested" audit row proves the new cert passed through
     * PENDING_ISSUE on the way to ISSUED.
     */
    @Test
    void renewCertificateAction_transitionsThroughPendingIssue_on200Sync() throws Exception {
        prepareCertificateForRenewal();
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));

        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        clientOperationInternalService.renewCertificateAction(certificate.getUuid(), request, true);

        Certificate newCert = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, newCert.getState(), "sync 200 renew must finish in ISSUED");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(newCert);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS
                                        && "Certificate requested".equals(h.getMessage())),
                        "expected the PENDING_ISSUE audit row (ISSUE/SUCCESS, \"Certificate requested\") "
                                + "to precede ISSUED on the sync renew path");
    }

    /**
     * The synchronous (HTTP 200) rekey path moves the new certificate to PENDING_ISSUE via the state machine BEFORE the
     * connector call, then finishes in ISSUED — mirroring the renew path.
     */
    @Test
    void rekeyCertificateAction_transitionsThroughPendingIssue_on200Sync() throws Exception {
        prepareCertificateForRenewal();
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));

        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        clientOperationInternalService.rekeyCertificateAction(certificate.getUuid(), request, true);

        Certificate newCert = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, newCert.getState(), "sync 200 rekey must finish in ISSUED");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(newCert);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS
                                        && "Certificate requested".equals(h.getMessage())),
                        "expected the PENDING_ISSUE audit row (ISSUE/SUCCESS, \"Certificate requested\") "
                                + "to precede ISSUED on the sync rekey path");
    }

    @Test
    void renewCertificateAction_keepsRuntimeCauseOutOfHistoryAndError_whenReplacingInLocationFails() throws Exception {
        // given - the predecessor sits on a location, and recording its removal from there fails after the renewal
        UUID predecessorUuid = prepareCertificateForRenewal();
        placeOnLocation(predecessorUuid, "renew-location");
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));
        doThrow(new RuntimeException("internal db detail"))
                .when(certificateEventHistoryService)
                .addEventHistory(any(UUID.class), eq(CertificateEvent.UPDATE_LOCATION),
                        eq(CertificateEventStatus.SUCCESS), anyString(), anyString());
        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        request.setReplaceInLocations(true);
        UUID successorUuid = certificate.getUuid();

        // when
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.renewCertificateAction(successorUuid, request, true));

        // then
        Assertions
                .assertEquals("Failed to replace certificate in all locations during renew operation: internal error",
                        ex.getMessage());
        assertFailedHistory(CertificateEvent.UPDATE_LOCATION,
                "Failed to replace certificate in location renew-location: internal error");
    }

    @Test
    void rekeyCertificateAction_keepsRuntimeCauseOutOfHistoryAndError_whenReplacingInLocationFails() throws Exception {
        // given - the predecessor sits on a location, and recording its removal from there fails after the rekey
        UUID predecessorUuid = prepareCertificateForRenewal();
        placeOnLocation(predecessorUuid, "rekey-location");
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));
        doThrow(new RuntimeException("internal db detail"))
                .when(certificateEventHistoryService)
                .addEventHistory(any(UUID.class), eq(CertificateEvent.UPDATE_LOCATION),
                        eq(CertificateEventStatus.SUCCESS), anyString(), anyString());
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setReplaceInLocations(true);
        UUID successorUuid = certificate.getUuid();

        // when
        CertificateOperationException ex = Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true));

        // then
        Assertions
                .assertEquals("Failed to replace certificate in all locations during rekey operation: internal error",
                        ex.getMessage());
        assertFailedHistory(CertificateEvent.UPDATE_LOCATION,
                "Failed to replace certificate in location rekey-location: internal error");
    }

    private void placeOnLocation(UUID certificateUuid, String locationName) {
        EntityInstanceReference entityInstanceReference = new EntityInstanceReference();
        entityInstanceReference.setEntityInstanceUuid(UUID.randomUUID().toString());
        entityInstanceReference.setConnector(connector);
        entityInstanceReference = entityInstanceReferenceRepository.save(entityInstanceReference);

        Location location = new Location();
        location.setUuid(UUID.randomUUID());
        location.setName(locationName);
        location.setEnabled(true);
        location.setEntityInstanceReference(entityInstanceReference);
        location.setEntityInstanceReferenceUuid(entityInstanceReference.getUuid());

        CertificateLocation certificateLocation = new CertificateLocation();
        certificateLocation.setCertificate(certificateRepository.findByUuid(certificateUuid).orElseThrow());
        certificateLocation.setLocation(location);
        location.getCertificates().add(certificateLocation);
        locationRepository.save(location);
    }

    @Test
    void renewCertificate_blocked_when_certInPendingIssue() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    @Test
    void rekeyCertificate_blocked_when_certInPendingRevoke() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificate);

        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    @Test
    void revokeCertificate_blocked_when_certInPendingRevoke() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificate);

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .revokeCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    @Test
    void revokeCertificate_rejectsARevokedCertificateAsAlreadyRevoked() {
        certificate.setState(CertificateState.REVOKED);
        certificateRepository.save(certificate);

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .revokeCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, request));
        Assertions
                .assertEquals("Certificate is already revoked. Certificate: " + certificate.toStringShort(),
                        ex.getMessage());
    }

    @Test
    void revokeCertificate_blocked_when_certInPendingIssue() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .revokeCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    @Test
    void switchRaProfile_blocked_when_certInPendingIssue() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        SecuredUUID certSecuredUuid = certificate.getSecuredUuid();
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> certificateService.switchRaProfile(certSecuredUuid, raProfileSecuredUuid, List.of()));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    @Test
    void switchRaProfile_blocked_when_certInPendingRevoke() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificate);

        SecuredUUID certSecuredUuid = certificate.getSecuredUuid();
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> certificateService.switchRaProfile(certSecuredUuid, raProfileSecuredUuid, List.of()));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error message to mention pending state, got: " + ex.getMessage());
    }

    /**
     * Sets {@code certificate} to PENDING_ISSUE with a real PKCS10 CSR backed by the returned KeyPair. Tests can use
     * the same KeyPair to build a matching uploaded cert (happy path) or a different one to exercise the public-key
     * mismatch branch.
     */
    private KeyPair setupPendingIssueCertWithRealCsr() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=test-pending-issue");
        JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(subject,
                kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(kp.getPrivate());
        PKCS10CertificationRequest csr = csrBuilder.build(signer);
        String csrBase64 = Base64.getEncoder().encodeToString(csr.getEncoded());

        CertificateRequestEntity csrEntity = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent(csrBase64)
                .withSubjectDn("CN=test-pending-issue")
                .withPublicKeyAlgorithm("RSA")
                .withSignatureAlgorithm("SHA256WithRSA")
                .build();
        certificateRequestRepository.save(csrEntity);

        certificate.setState(CertificateState.PENDING_ISSUE);
        certificate.setCertificateRequest(csrEntity);
        certificate.setCertificateRequestUuid(csrEntity.getUuid());
        certificateRepository.save(certificate);
        return kp;
    }

    /** Build a self-signed X.509 cert with the given KeyPair, returns base64-DER. */
    private String buildSelfSignedCertBase64(KeyPair kp, String cn) throws Exception {
        X500Name name = new X500Name("CN=" + cn);
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + 365L * 24 * 60 * 60 * 1000);
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter,
                name, kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(kp.getPrivate());
        X509Certificate x509 = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        return Base64.getEncoder().encodeToString(x509.getEncoded());
    }

    @Test
    void manuallyIssueCertificate_happyPath_transitionsToIssued() throws Exception {
        KeyPair kp = setupPendingIssueCertWithRealCsr();
        String certBase64 = buildSelfSignedCertBase64(kp, "test-pending-issue");

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate(certBase64);
        req.setCustomAttributes(List.of());

        clientOperationService
                .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), req);

        Certificate fetched = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, fetched.getState());
    }

    @Test
    void returnsIssuedCertificate_whenPendingIssueIsFinalizedByUpload() throws Exception {
        // given
        KeyPair keyPair = setupPendingIssueCertWithRealCsr();
        String uploadedCertificate = buildSelfSignedCertBase64(keyPair, "test-pending-issue");
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));
        ManuallyIssueCertificateRequestDto upload = new ManuallyIssueCertificateRequestDto();
        upload.setCertificate(uploadedCertificate);
        upload.setCustomAttributes(List.of());

        // when
        CertificateDetail response = clientOperationService
                .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), upload);

        // then
        Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(response.getState()).isEqualTo(CertificateState.ISSUED);
        assertThat(response.getCertificateContent()).isEqualTo(uploadedCertificate);
        assertThat(response.getFingerprint()).isNotNull().isEqualTo(stored.getFingerprint());
    }

    @Test
    void manuallyIssueCertificate_blocksWhenCertNotInPendingIssue() {
        // certificate is in ISSUED state from setUp()
        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate("dGVzdA==");
        req.setCustomAttributes(List.of());

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending_issue"),
                        "expected error mentioning PENDING_ISSUE state, got: " + ex.getMessage());
    }

    /**
     * Concurrency guard: the PENDING_ISSUE -> ISSUED finalize now runs under a pessimistic row lock and re-asserts
     * PENDING_ISSUE after acquiring it. This models the losing side of a race — the outer (unlocked) checks and the
     * connector identify all saw PENDING_ISSUE, but by the time the lock is acquired a concurrent upload has already
     * finalized the certificate to ISSUED. Only the re-assert under the lock can catch this; it must reject the
     * duplicate rather than finalizing twice. The locked read is stubbed to return an already-ISSUED row so the
     * scenario is deterministic.
     */
    @Test
    void manuallyIssueCertificate_reassertUnderLock_blocksWhenConcurrentUploadAlreadyFinalized() throws Exception {
        KeyPair kp = setupPendingIssueCertWithRealCsr();
        String certBase64 = buildSelfSignedCertBase64(kp, "test-pending-issue");

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));

        // The real row stays PENDING_ISSUE (so the outer read + identify pass), but the row observed under
        // the lock is ISSUED — as if a concurrent upload committed the finalize just before we locked.
        X509CertificateEntity alreadyIssued = aCertificate().withState(CertificateState.ISSUED).build();
        doReturn(Optional.of(alreadyIssued))
                .when(certificateRepository)
                .findAndLockWithAssociationsByUuid(certificate.getUuid());

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate(certBase64);
        req.setCustomAttributes(List.of());

        // Build args outside the lambda so only manuallyIssueCertificate can throw inside assertThrows.
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending_issue"),
                        "expected the re-assert under the lock to reject with a PENDING_ISSUE message, got: "
                                + ex.getMessage());

        // The losing upload must not have finalized: the real row is untouched, still PENDING_ISSUE.
        // (findByUuid is unstubbed, so the spy delegates to the real repository here.)
        Certificate afterAttempt = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, afterAttempt.getState(),
                        "the losing concurrent upload must not finalize the certificate");
    }

    /**
     * Concurrency guard on the CSR-attach path: addCertificateRequestToExisting authorizes against the RA profile read
     * before the lock, then attaches the CSR to the row read under the lock. switchRaProfile is allowed on REGISTERED
     * certificates and takes no row lock, so a concurrent switch can move the certificate between those two reads. The
     * re-assert under the lock must reject when the locked row no longer belongs to the authorized profile — otherwise
     * a caller authorized on the old profile could attach a CSR to a certificate under one they do not control. The
     * locked read is stubbed to return a row under a different (here, removed) profile so the scenario is
     * deterministic.
     */
    @Test
    void addCertificateRequestToExisting_reassertUnderLock_rejectsWhenRaProfileChangedDuringAuthorization()
            throws Exception {
        X509CertificateEntity switchedAway = aCertificate().build();
        switchedAway.setState(CertificateState.REGISTERED); // raProfileUuid left null: profile changed away
        doReturn(Optional.of(switchedAway))
                .when(certificateRepository)
                .findAndLockWithAssociationsByUuid(certificate.getUuid());

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(SAMPLE_PKCS10);
        issueRequest.setFormat(CertificateRequestFormat.PKCS10);

        UUID certUuid = certificate.getUuid();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> certificateService.addCertificateRequestToExisting(certUuid, issueRequest));
        Assertions
                .assertTrue(ex.getMessage().contains("RA profile changed"),
                        "expected the re-assert under the lock to reject on RA-profile change, got: "
                                + ex.getMessage());
    }

    @Test
    void manuallyIssueCertificate_blocksOnPublicKeyMismatch() throws Exception {
        setupPendingIssueCertWithRealCsr();
        // Build a cert with a DIFFERENT keypair than the CSR's
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair otherKp = kpg.generateKeyPair();
        String mismatchedCertBase64 = buildSelfSignedCertBase64(otherKp, "test-pending-issue");

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate(mismatchedCertBase64);
        req.setCustomAttributes(List.of());

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("public key"),
                        "expected error mentioning public key mismatch, got: " + ex.getMessage());
    }

    @Test
    void manuallyConfirmRevoke_happyPath_transitionsToRevoked() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificate.setPendingRevokeDestroyKey(false);
        certificate.setPendingRevokeAttributes(List.of());
        certificateRepository.save(certificate);

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .manuallyConfirmRevoke(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString()));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.REVOKED, after.getState());
        Assertions
                .assertNull(after.getPendingRevokeDestroyKey(),
                        "destroyKey flag should be cleared after manual revoke confirm");
        Assertions
                .assertNull(after.getPendingRevokeAttributes(),
                        "preserved revoke attributes should be cleared after manual revoke confirm");
    }

    @Test
    void manuallyConfirmRevoke_recordsRevokeSuccessEvent() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificate.setPendingRevokeDestroyKey(false);
        certificate.setPendingRevokeAttributes(List.of());
        certificateRepository.save(certificate);

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .manuallyConfirmRevoke(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString()));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(after);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.REVOKE
                                        && h.getStatus() == CertificateEventStatus.SUCCESS),
                        "expected REVOKE/SUCCESS event after manual revoke confirm");
    }

    @Test
    void cancelPendingCertificateOperation_pendingIssue_transitionsToFailed_on204() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(204)));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();
        req.setReason("requirement changed");

        var dto = Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.FAILED, after.getState());
        Assertions
                .assertEquals(CertificateState.FAILED, dto.getState(),
                        "returned DTO must reflect the post-cancel state, not the stale pre-cancel one");

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(after);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.ISSUE
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "cancelling a pending issue must record ISSUE/FAILED, not SUCCESS");
    }

    @Test
    void cancelPendingCertificateOperation_pendingRevoke_revertsToIssuedAndClearsPreservedFields_on204() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificate.setPendingRevokeDestroyKey(true);
        certificate.setPendingRevokeAttributes(List.of());
        certificateRepository.save(certificate);

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(204)));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, after.getState());
        Assertions.assertNull(after.getPendingRevokeDestroyKey());
        Assertions.assertNull(after.getPendingRevokeAttributes());

        var history = certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(after);
        Assertions
                .assertTrue(
                        history
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.REVOKE
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "cancelling a pending revoke must record REVOKE/FAILED for the restored cert");
    }

    @Test
    void cancelPendingCertificateOperation_keepsRuntimeCauseOutOfHistory_whenTheConnectorCallFailsUnexpectedly() {
        // given - reloading the certificate for the connector call fails with an unchecked exception
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificate);
        doThrow(new RuntimeException("internal db detail"))
                .when(certificateRepository)
                .findForPollingByUuid(certificate.getUuid());
        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        // when - the cancel still completes locally
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        // then
        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.ISSUED, after.getState());
        List<String> failures = certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(after)
                .stream()
                .filter(h -> h.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .filter(message -> message.startsWith("Connector cancel could not be sent"))
                .toList();
        Assertions
                .assertEquals(
                        List.of("Connector cancel could not be sent (proceeding with local cancel): internal error"),
                        failures);
    }

    @Test
    void cancelPendingCertificateOperation_blocksOnNonPendingState() {
        // certificate is ISSUED from setUp()
        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending"),
                        "expected error mentioning pending state, got: " + ex.getMessage());
    }

    @Test
    void cancelPendingCertificateOperation_proceedsLocally_when404FromConnector() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        // 404: connector does not track this operation — soft failure, local cancel proceeds.
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(404).withBody("not tracked")));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.FAILED, after.getState());
    }

    @Test
    void cancelPendingCertificateOperation_proceedsLocally_when5xxFromConnector() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        // 500 server error from connector — soft failure, local cancel proceeds.
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(500).withBody("server fault")));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.FAILED, after.getState());
    }

    @Test
    void failsTheCertificateAndRecordsTheFailure_whenTheConnectorRedirectsTheCancel() {
        // given
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(302).withHeader("Location", REDIRECT_TARGET)));
        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        // when
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        // then
        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(after.getState()).isEqualTo(CertificateState.FAILED);
        assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(after))
                .anyMatch(h -> h.getStatus() == CertificateEventStatus.FAILED
                        && h.getMessage().startsWith("Connector cancel call failed"));
    }

    @Test
    void cancelPendingCertificateOperation_isRejectedAndStateUnchanged_when422FromConnector() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        // 422: HARD refusal — connector tracks the op but cannot abort it.
        // Local cancel must NOT proceed; cert stays PENDING_ISSUE; user sees upstream reason.
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"Issuance is past the point of no return\"]")));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().contains("past the point of no return"),
                        "expected upstream reason in error message, got: " + ex.getMessage());

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, after.getState(),
                        "state must NOT change on hard 422 refusal");
    }

    @Test
    void cancelPendingCertificateOperation_isRejectedAndStateUnchanged_when4xxClientErrorFromConnector() {
        // 4xx errors other than 404 (e.g. 400 / 401 / 403) must hard-fail and preserve
        // the cert state — silently transitioning the cert to FAILED when the connector
        // never cancelled the upstream operation would be incorrect. Only 404 / 5xx /
        // network are soft failures.
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(403)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"forbidden\"]")));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().contains("403") || ex.getMessage().toLowerCase().contains("rejected"),
                        "expected error mentioning the connector's 403 rejection, got: " + ex.getMessage());

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, after.getState(),
                        "state MUST NOT change on 4xx connector rejection — the upstream operation was not cancelled");
    }

    @ParameterizedTest
    @MethodSource("connectorCancelAnswers")
    void returnsTheConfirmationAndFailsTheCertificate_whenTheConnectorAnswersTheCancel(
            ResponseDefinitionBuilder connectorAnswer, CancelConfirmation expectedConfirmation) throws Exception {
        // given
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(connectorAnswer));

        // when
        CancelConfirmation confirmation = clientOperationService
                .cancelPendingCertificateOperationWithConfirmation(
                        SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(),
                        new CancelPendingCertificateRequestDto());

        // then
        assertThat(confirmation).isEqualTo(expectedConfirmation);
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                .isEqualTo(CertificateState.FAILED);
    }

    @Test
    void throwsValidationAndKeepsTheCertificatePending_whenTheConnectorRefusesTheConfirmedCancel() {
        // given
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"Issuance is past the point of no return\"]")));
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certificateUuid = certificate.getUuid().toString();
        CancelPendingCertificateRequestDto request = new CancelPendingCertificateRequestDto();

        // when
        ThrowingCallable cancel = () -> clientOperationService
                .cancelPendingCertificateOperationWithConfirmation(authorityUuid, raProfileSecuredUuid, certificateUuid,
                        request);

        // then
        assertThatThrownBy(cancel)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("past the point of no return");
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                .isEqualTo(CertificateState.PENDING_ISSUE);
    }

    @Test
    void cancelPendingCertificateOperation_clearsPredecessorRelations_whenCancellingPendingIssue() {
        // Cancel-issue terminates the certificate as FAILED. The predecessor relations
        // must be cleaned up so a renew/rekey predecessor does not keep a dangling
        // PENDING relation pointing at a now-FAILED successor (mirrors the existing
        // handleFailedOrRejectedEvent cleanup pattern).
        // Set up: predecessor (an existing ISSUED cert) -- PENDING --> successor (the
        // cert being cancelled, in PENDING_ISSUE).
        X509CertificateEntity predecessor = aCertificate().build();
        predecessor.setSubjectDn("CN=predecessor");
        predecessor.setIssuerDn("CN=test-issuer");
        predecessor.setSerialNumber("PRED-" + System.currentTimeMillis());
        // Its own content: the schema allows only one certificate per content.
        CertificateContent predecessorContent = certificateContentRepository.save(new CertificateContent());
        predecessor.setState(CertificateState.ISSUED);
        predecessor.setValidationStatus(CertificateValidationStatus.VALID);
        predecessor.setCertificateContentId(predecessorContent.getId());
        predecessor.setRaProfile(raProfile);
        predecessor = certificateRepository.save(predecessor);

        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        // Set entities only; JPA's @MapsId derives the embedded id from the entity references.
        // (Explicitly setting the id conflicts with @MapsId and breaks deletion later.)
        CertificateRelation relation = new CertificateRelation();
        relation.setPredecessorCertificate(predecessor);
        relation.setSuccessorCertificate(certificate);
        relation.setRelationType(CertificateRelationType.PENDING);
        certificateRelationRepository.save(relation);

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(204)));

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), req));

        Certificate after = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(CertificateState.FAILED, after.getState());
        Assertions
                .assertFalse(certificateRelationRepository.existsById(relation.getId()),
                        "PENDING predecessor relation must be removed after cancel-issue → FAILED");

        certificateRepository.delete(predecessor);
    }

    @Test
    void manuallyConfirmRevoke_blocksWhenCertNotInPendingRevoke() {
        // certificate is in ISSUED state from setUp()
        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyConfirmRevoke(authorityUuid, raProfileSecuredUuid, certUuidString));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("pending_revoke"),
                        "expected error mentioning PENDING_REVOKE state, got: " + ex.getMessage());
    }

    @Test
    void manuallyIssueCertificate_blocksOnConnectorIdentifyFailure() throws Exception {
        KeyPair kp = setupPendingIssueCertWithRealCsr();
        String certBase64 = buildSelfSignedCertBase64(kp, "test-pending-issue");

        // Connector rejects the cert via identify (e.g., not issued by the configured CA)
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"Certificate not issued by the configured CA\"]")));

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate(certBase64);
        req.setCustomAttributes(List.of());

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("identify"),
                        "expected error mentioning connector identify, got: " + ex.getMessage());
    }

    // ---------------------------------------------------------------------------------------
    // End-to-end smoke tests with stub connector
    //
    // These exercise the full async lifecycle in a single test (REQUESTED → 202 → PENDING_*
    // → operator finalize/cancel → terminal state). The per-transition unit tests above cover
    // each step in isolation; the smoke tests prove the steps compose correctly across the
    // whole lifecycle and serve as the documentation of how authority providers that complete
    // operations asynchronously are integrated.
    // ---------------------------------------------------------------------------------------

    /** Set the test certificate to REQUESTED with a real CSR ready for issuance, returns the keypair. */
    private KeyPair setupRequestedCertWithRealCsr() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=smoke-async");
        JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(subject,
                kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(kp.getPrivate());
        PKCS10CertificationRequest csr = csrBuilder.build(signer);
        String csrBase64 = Base64.getEncoder().encodeToString(csr.getEncoded());

        CertificateRequestEntity csrEntity = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent(csrBase64)
                .withSubjectDn("CN=smoke-async")
                .withPublicKeyAlgorithm("RSA")
                .withSignatureAlgorithm("SHA256WithRSA")
                .build();
        certificateRequestRepository.save(csrEntity);

        certificate.setState(CertificateState.REQUESTED);
        certificate.setCertificateRequest(csrEntity);
        certificate.setCertificateRequestUuid(csrEntity.getUuid());
        certificateRepository.save(certificate);
        return kp;
    }

    @Test
    void smoke_asyncIssueLifecycle_endToEnd() throws Exception {
        KeyPair kp = setupRequestedCertWithRealCsr();

        // Step 1: connector accepts the issue request asynchronously (HTTP 202)
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        clientOperationInternalService.issueCertificateAction(certificate.getUuid(), true);

        Certificate afterIssue = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, afterIssue.getState(),
                        "after 202 from connector cert must be in PENDING_ISSUE");

        // Step 2: out-of-band, the certificate is issued. Operator uploads it via finalize.
        String certBase64 = buildSelfSignedCertBase64(kp, "smoke-async");
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));

        ManuallyIssueCertificateRequestDto finalizeReq = new ManuallyIssueCertificateRequestDto();
        finalizeReq.setCertificate(certBase64);
        finalizeReq.setCustomAttributes(List.of());

        clientOperationService
                .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), finalizeReq);

        Certificate afterFinalize = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.ISSUED, afterFinalize.getState(),
                        "after manual finalize cert must be in ISSUED");
        Assertions.assertNotNull(afterFinalize.getFingerprint(), "fingerprint must be populated after finalize");
    }

    @Test
    void manuallyIssueCertificate_pushesToAssociatedLocations() throws Exception {
        KeyPair kp = setupRequestedCertWithRealCsr();

        // connector accepts asynchronously, so the certificate parks in PENDING_ISSUE
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        clientOperationInternalService.issueCertificateAction(certificate.getUuid(), true);

        // associate the pending certificate with a location on a connected entity
        EntityInstanceReference entityInstanceReference = new EntityInstanceReference();
        entityInstanceReference.setEntityInstanceUuid("e1e2e3e4-0000-0000-0000-000000000002");
        entityInstanceReference.setConnector(connector);
        entityInstanceReference = entityInstanceReferenceRepository.save(entityInstanceReference);

        Location location = new Location();
        location.setUuid(UUID.randomUUID());
        location.setName("finalized-cert-location");
        location.setEnabled(true);
        location.setEntityInstanceReference(entityInstanceReference);
        location.setEntityInstanceReferenceUuid(entityInstanceReference.getUuid());

        CertificateLocation certificateLocation = new CertificateLocation();
        certificateLocation.setCertificate(certificate);
        certificateLocation.setLocation(location);
        location.getCertificates().add(certificateLocation);
        locationRepository.save(location);

        // finalize: operator uploads the issued certificate, which is then pushed to its locations
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                        .willReturn(WireMock.okJson("{\"meta\":[]}")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push"))
                        .willReturn(WireMock.okJson("{\"withKey\": false}")));

        ManuallyIssueCertificateRequestDto finalizeReq = new ManuallyIssueCertificateRequestDto();
        finalizeReq.setCertificate(buildSelfSignedCertBase64(kp, "finalized-loc-push"));
        finalizeReq.setCustomAttributes(List.of());

        clientOperationService
                .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                        raProfile.getSecuredUuid(), certificate.getUuid().toString(), finalizeReq);

        // the finalized certificate is pushed to every location it is associated with
        mockServer
                .verify(WireMock.moreThanOrExactly(1),
                        WireMock
                                .postRequestedFor(
                                        WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push")));
        Assertions
                .assertEquals(CertificateState.ISSUED,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState());
    }

    @Test
    void smoke_asyncRevokeLifecycle_endToEnd() {
        // certificate is in ISSUED state from setUp()

        // Step 1: connector accepts the revoke request asynchronously (HTTP 202)
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        ClientCertificateRevocationDto revokeReq = new ClientCertificateRevocationDto();
        revokeReq.setAttributes(List.of());
        revokeReq.setDestroyKey(false);

        Assertions
                .assertDoesNotThrow(() -> clientOperationInternalService
                        .revokeCertificateAction(certificate.getUuid(), revokeReq, true));

        Certificate afterRevoke = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_REVOKE, afterRevoke.getState(),
                        "after 202 from connector cert must be in PENDING_REVOKE");
        Assertions
                .assertNotNull(afterRevoke.getPendingRevokeAttributes(),
                        "preserved revoke attributes must be present while pending");

        // Step 2: out-of-band, the revoke completed. Operator confirms via manuallyConfirmRevoke.
        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .manuallyConfirmRevoke(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString()));

        Certificate afterConfirm = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REVOKED, afterConfirm.getState(),
                        "after manual confirm cert must be in REVOKED");
        Assertions
                .assertNull(afterConfirm.getPendingRevokeAttributes(),
                        "preserved revoke attributes must be cleared after confirmation");
        Assertions
                .assertNull(afterConfirm.getPendingRevokeDestroyKey(),
                        "preserved destroyKey flag must be cleared after confirmation");
    }

    @Test
    void smoke_cancelPendingIssue_204_endToEnd() throws Exception {
        setupRequestedCertWithRealCsr();

        // Step 1: connector returns 202 → PENDING_ISSUE
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        clientOperationInternalService.issueCertificateAction(certificate.getUuid(), true);
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState());

        // Step 2: cancel; connector aborts upstream and returns 204 → cert moves to FAILED
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock.aResponse().withStatus(204)));

        CancelPendingCertificateRequestDto cancelReq = new CancelPendingCertificateRequestDto();
        cancelReq.setReason("smoke test cancel");

        Assertions
                .assertDoesNotThrow(() -> clientOperationService
                        .cancelPendingCertificateOperation(
                                SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(), cancelReq));

        Certificate afterCancel = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.FAILED, afterCancel.getState(),
                        "after 204 cancel cert must be in FAILED");
    }

    @Test
    void smoke_cancelPendingIssue_422_preservesState() throws Exception {
        setupRequestedCertWithRealCsr();

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(WireMock.aResponse().withStatus(202)));

        clientOperationInternalService.issueCertificateAction(certificate.getUuid(), true);
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState());

        // Connector hard-refuses cancel (422): cert MUST remain in PENDING_ISSUE.
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/cancel"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"Issuance is past the point of no return\"]")));

        CancelPendingCertificateRequestDto cancelReq = new CancelPendingCertificateRequestDto();

        SecuredParentUUID authorityUuid = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = raProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService
                                .cancelPendingCertificateOperation(authorityUuid, raProfileSecuredUuid, certUuidString,
                                        cancelReq));
        Assertions
                .assertTrue(ex.getMessage().contains("past the point of no return"),
                        "expected upstream reason in error message, got: " + ex.getMessage());

        Certificate afterCancel = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions
                .assertEquals(CertificateState.PENDING_ISSUE, afterCancel.getState(),
                        "state MUST NOT change on hard 422 refusal");
    }

    // ---------------------------------------------------------------------------------------
    // Authorization-binding regression tests
    //
    // The class-level @ExternalAuthorization(RA_PROFILE/DETAIL) on the operator-driven
    // endpoints authorizes use of the RA profile referenced by the URL but does NOT verify
    // the supplied certificateUuid actually belongs to that profile. Without an explicit
    // belongs-to check, a caller authorised for some RA profile A plus generic
    // ISSUE/REVOKE permission could finalize / confirm / cancel a pending certificate from
    // RA profile B. These tests pin that scenario as rejected.
    // ---------------------------------------------------------------------------------------

    @Test
    void manuallyIssueCertificate_rejected_whenCertificateBelongsToDifferentRaProfile() throws Exception {
        setupRequestedCertWithRealCsr();
        // Move cert into PENDING_ISSUE state (the precondition for finalize)
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        RaProfile foreignRaProfile = new RaProfile();
        foreignRaProfile.setName("foreign-ra-profile");
        foreignRaProfile.setAuthorityInstanceReference(authorityInstanceReference);
        foreignRaProfile.setAuthorityInstanceReferenceUuid(authorityInstanceReference.getUuid());
        foreignRaProfile.setEnabled(true);
        raProfileRepository.save(foreignRaProfile);

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate("dGVzdA==");
        req.setCustomAttributes(List.of());

        SecuredParentUUID authorityUuid = SecuredParentUUID
                .fromUUID(foreignRaProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = foreignRaProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().contains("RA profile is different"),
                        "expected RA profile binding rejection, got: " + ex.getMessage());

        raProfileRepository.delete(foreignRaProfile);
    }

    @Test
    void manuallyConfirmRevoke_rejected_whenCertificateBelongsToDifferentRaProfile() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificate.setPendingRevokeDestroyKey(false);
        certificate.setPendingRevokeAttributes(List.of());
        certificateRepository.save(certificate);

        RaProfile foreignRaProfile = new RaProfile();
        foreignRaProfile.setName("foreign-ra-profile");
        foreignRaProfile.setAuthorityInstanceReference(authorityInstanceReference);
        foreignRaProfile.setAuthorityInstanceReferenceUuid(authorityInstanceReference.getUuid());
        foreignRaProfile.setEnabled(true);
        raProfileRepository.save(foreignRaProfile);

        SecuredParentUUID authorityUuid = SecuredParentUUID
                .fromUUID(foreignRaProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = foreignRaProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyConfirmRevoke(authorityUuid, raProfileSecuredUuid, certUuidString));
        Assertions
                .assertTrue(ex.getMessage().contains("RA profile is different"),
                        "expected RA profile binding rejection, got: " + ex.getMessage());

        raProfileRepository.delete(foreignRaProfile);
    }

    @Test
    void cancelPendingCertificateOperation_rejected_whenCertificateBelongsToDifferentRaProfile() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        RaProfile foreignRaProfile = new RaProfile();
        foreignRaProfile.setName("foreign-ra-profile");
        foreignRaProfile.setAuthorityInstanceReference(authorityInstanceReference);
        foreignRaProfile.setAuthorityInstanceReferenceUuid(authorityInstanceReference.getUuid());
        foreignRaProfile.setEnabled(true);
        raProfileRepository.save(foreignRaProfile);

        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        SecuredParentUUID authorityUuid = SecuredParentUUID
                .fromUUID(foreignRaProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID raProfileSecuredUuid = foreignRaProfile.getSecuredUuid();
        String certUuidString = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(authorityUuid, raProfileSecuredUuid, certUuidString, req));
        Assertions
                .assertTrue(ex.getMessage().contains("RA profile is different"),
                        "expected RA profile binding rejection, got: " + ex.getMessage());

        raProfileRepository.delete(foreignRaProfile);
    }

    @Test
    void manuallyIssueCertificate_rejected_whenAuthorityMismatch() throws Exception {
        // Authority binding is the second guard: even if the RA profile id matches, an
        // authorityUuid that doesn't match the cert's underlying authority must be rejected.
        setupRequestedCertWithRealCsr();
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate("dGVzdA==");
        req.setCustomAttributes(List.of());

        SecuredParentUUID strangerSecured = SecuredParentUUID.fromUUID(UUID.randomUUID());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String certUuid = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyIssueCertificate(strangerSecured, raProfileSecured, certUuid, req));
        Assertions
                .assertTrue(ex.getMessage().contains("authority is different"),
                        "expected authority binding rejection, got: " + ex.getMessage());
    }

    @Test
    void manuallyConfirmRevoke_rejected_whenAuthorityMismatch() {
        certificate.setState(CertificateState.PENDING_REVOKE);
        certificate.setPendingRevokeDestroyKey(false);
        certificate.setPendingRevokeAttributes(List.of());
        certificateRepository.save(certificate);

        SecuredParentUUID strangerSecured = SecuredParentUUID.fromUUID(UUID.randomUUID());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String certUuid = certificate.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .manuallyConfirmRevoke(strangerSecured, raProfileSecured, certUuid));
        Assertions
                .assertTrue(ex.getMessage().contains("authority is different"),
                        "expected authority binding rejection, got: " + ex.getMessage());
    }

    @Test
    void cancelPendingCertificateOperation_rejected_whenAuthorityMismatch() {
        certificate.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(certificate);

        SecuredParentUUID strangerSecured = SecuredParentUUID.fromUUID(UUID.randomUUID());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String certUuid = certificate.getUuid().toString();
        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(strangerSecured, raProfileSecured, certUuid, req));
        Assertions
                .assertTrue(ex.getMessage().contains("authority is different"),
                        "expected authority binding rejection, got: " + ex.getMessage());
    }

    @Test
    void manuallyIssueCertificate_throwsNotFound_whenCertificateMissing() {
        SecuredParentUUID authority = SecuredParentUUID.fromUUID(authorityInstanceReference.getUuid());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String missingId = UUID.randomUUID().toString();
        ManuallyIssueCertificateRequestDto req = new ManuallyIssueCertificateRequestDto();
        req.setCertificate("dGVzdA==");

        Assertions
                .assertThrows(NotFoundException.class, () -> clientOperationService
                        .manuallyIssueCertificate(authority, raProfileSecured, missingId, req));
    }

    @Test
    void manuallyConfirmRevoke_throwsNotFound_whenCertificateMissing() {
        SecuredParentUUID authority = SecuredParentUUID.fromUUID(authorityInstanceReference.getUuid());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String missingId = UUID.randomUUID().toString();

        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService.manuallyConfirmRevoke(authority, raProfileSecured, missingId));
    }

    @Test
    void cancelPendingCertificateOperation_throwsNotFound_whenCertificateMissing() {
        SecuredParentUUID authority = SecuredParentUUID.fromUUID(authorityInstanceReference.getUuid());
        SecuredUUID raProfileSecured = raProfile.getSecuredUuid();
        String missingId = UUID.randomUUID().toString();
        CancelPendingCertificateRequestDto req = new CancelPendingCertificateRequestDto();

        Assertions
                .assertThrows(NotFoundException.class, () -> clientOperationService
                        .cancelPendingCertificateOperation(authority, raProfileSecured, missingId, req));
    }

    @Test
    void issueCertificateDeniesCreateBeforeSigningTheCsr() throws Exception {
        // Self-invocation bypasses submitCertificateRequest's CREATE annotation, so the denial must land before
        // a platform key signs anything.
        stubAuthorityProviderAttributesEndpoints();
        CryptographicKey key = createCryptographicKey(null);
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setFormat(CertificateRequestFormat.PKCS10);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfileUuid());
        request
                .setCsrAttributes(List
                        .of(new RequestAttributeV3(UUID.fromString(CsrAttributes.COMMON_NAME_UUID),
                                CsrAttributes.COMMON_NAME_ATTRIBUTE_NAME, AttributeContentType.STRING,
                                List.of(new StringAttributeContentV3("DenyBeforeSigning")))));
        request.setSignatureAttributes(List.of());
        request.setAttributes(List.of());
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();

        Assertions
                .assertThrows(CertificateOperationException.class,
                        () -> clientOperationService.issueCertificate(authorityUuid, raProfileUuid, request, null));

        verify(cryptographicOperationService, never())
                .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
        Assertions
                .assertEquals(1, certificateRepository.count(),
                        "only the fixture certificate exists; the denied request must persist none");
    }

    @Test
    void requestsTheApprovalOfARevoke_whenTheCertificateHoldsNothingToIssue() throws Exception {
        // given — the fixture certificate is issued
        ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();
        ActionMessage revoke = createActionMessage(ResourceAction.REVOKE, certificate.getUuid());

        // when
        clientOperationInternalService.requestApproval(approvalProfileVersion, revoke);

        // then
        assertThat(readApprovalsOf(certificate.getUuid()))
                .singleElement()
                .satisfies(approval -> assertThat(approval.getAction()).isEqualTo(ResourceAction.REVOKE));
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                .isEqualTo(CertificateState.PENDING_APPROVAL);
    }

    // ── IssueQueueing ─────────────────────────────────────────────────────────

    @Nested
    class IssueQueueing {

        @BeforeEach
        void stubTheAuthority() throws Exception {
            stubIssueEndpoints();
        }

        @Test
        void keepsTheStoredRequest_whenArchivedBeforeDispatch() throws Exception {
            // given
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            UUID uuid = UUID.fromString(submitted.getUuid());
            UUID requestUuid = submitted.getCertificateRequest().getUuid();
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);
            certificateExternalService.archiveCertificate(SecuredUUID.fromUUID(uuid));

            // when
            ThrowingCallable dispatch = () -> clientOperationInternalService
                    .issueCertificateAction(uuid, requestUuid, false);

            // then
            assertThatThrownBy(dispatch).isInstanceOf(ValidationException.class).hasMessageContaining("archived");
            Certificate archived = certificateRepository.findByUuid(uuid).orElseThrow();
            assertThat(archived.getState()).isEqualTo(CertificateState.REQUESTED);
            assertThat(archived.getCertificateRequestUuid()).isEqualTo(requestUuid);
        }

        @Test
        void keepsTheFirstIssueClaimable_whenASecondComplianceCheckThrows() throws Exception {
            // given
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            UUID uuid = UUID.fromString(submitted.getUuid());
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);
            String failure = "Compliance unavailable";
            doThrow(new IllegalStateException(failure))
                    .when(complianceService)
                    .checkCertificateRequestComplianceAsSystem(uuid, submitted.getCertificateRequest().getUuid());

            // when
            ThrowingCallable issueAgain = () -> clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThatThrownBy(issueAgain).isInstanceOf(IllegalStateException.class).hasMessageContaining(failure);
            assertThat(certificateRepository.findByUuid(uuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.REQUESTED);
            assertThat(
                    clientOperationInternalService.hasNothingToIssue(uuid, submitted.getCertificateRequest().getUuid()))
                    .isFalse();
            verify(actionProducer).produceMessage(any());
        }

        @Test
        void leavesTheStoredRequestUnchecked_whenDirectIssueIsDenied() throws Exception {
            // given
            CertificateDetail submitted = submitRequestOutsideTheIssuePolicy();
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.ISSUE);

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThatThrownBy(issue).isInstanceOf(AccessDeniedException.class);
            assertStillAwaitingIssue(submitted);
            assertThat(certificateRequestRepository
                    .findByUuid(submitted.getCertificateRequest().getUuid())
                    .orElseThrow()
                    .getComplianceStatus()).isEqualTo(ComplianceStatus.NOT_CHECKED);
        }

        @Test
        void keepsTheStoredRequest_whenAnApprovalRequesterCannotRejectIt() throws Exception {
            // given
            CertificateDetail submitted = submitRequestOutsideTheIssuePolicy();
            approvalProfiles.requireApproval(raProfile, UUID.randomUUID());
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.ISSUE);

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThatThrownBy(issue).isInstanceOf(AccessDeniedException.class);
            assertStillAwaitingIssue(submitted);
        }

        @Test
        void requestsApprovalForTheStoredRequest_whenTheCallerCannotIssueDirectly() throws Exception {
            // given
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            requestPolicies.requireRsaRequests(raProfile);
            var profile = approvalProfiles.requireApproval(raProfile, UUID.randomUUID());
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.ISSUE);
            var queued = ArgumentCaptor.forClass(ActionMessage.class);

            // when
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);
            verify(actionProducer).produceMessage(queued.capture());
            clientOperationInternalService
                    .requestApproval(profile.getTheLatestApprovalProfileVersion(), queued.getValue());

            // then
            UUID uuid = UUID.fromString(submitted.getUuid());
            assertThat(queued.getValue().getApprovalProfileResourceUuid()).isEqualTo(raProfile.getUuid());
            assertThat(certificateRepository.findByUuid(uuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.PENDING_APPROVAL);
            assertThat(readApprovalsOf(uuid))
                    .singleElement()
                    .satisfies(
                            approval -> assertThat(IssueActionData.certificateRequestUuidOf(approval.getObjectData()))
                                    .isEqualTo(submitted.getCertificateRequest().getUuid()));
        }

        @ParameterizedTest(name = "approval required = {0}")
        @ValueSource(booleans = {false, true})
        void rejectsTheStoredRequest_whenItViolatesThePolicyAtIssueTime(boolean requiresApproval) throws Exception {
            // given
            CertificateDetail submitted = submitRequestOutsideTheIssuePolicy();
            if (requiresApproval) {
                approvalProfiles.requireApproval(raProfile, UUID.randomUUID());
            }

            // when
            ClientCertificateDataResponseDto response = clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThat(response.getUuid()).isEqualTo(submitted.getUuid());
            Certificate rejected = certificateRepository.findByUuid(UUID.fromString(submitted.getUuid())).orElseThrow();
            assertThat(rejected.getState()).isEqualTo(CertificateState.REJECTED);
            assertThat(certificateRequestRepository
                    .findByUuid(submitted.getCertificateRequest().getUuid())
                    .orElseThrow()
                    .getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
            assertFailedHistory(CertificateEvent.ISSUE, "Certificate request is not compliant");
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void queuesTheSameStoredRequestOnRetry_whenTheFirstCheckReportsFailure() throws Exception {
            // given
            requestPolicies.requireRsaRequests(raProfile);
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            UUID requestUuid = submitted.getCertificateRequest().getUuid();
            String providerDetail = "provider unavailable";
            failNextRequestCheck(providerDetail);
            var queued = ArgumentCaptor.forClass(ActionMessage.class);

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThatThrownBy(issue)
                    .isInstanceOf(CertificateException.class)
                    .hasMessageContaining("compliance")
                    .hasMessageNotContaining(providerDetail)
                    .hasNoCause();
            assertStillAwaitingIssue(submitted);

            // when
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThat(certificateRequestRepository.findByUuid(requestUuid).orElseThrow().getComplianceStatus())
                    .isEqualTo(ComplianceStatus.OK);
            verify(actionProducer).produceMessage(queued.capture());
            assertThat(IssueActionData.certificateRequestUuidOf(queued.getValue().getData())).isEqualTo(requestUuid);
        }

        @Test
        void preservesAnEarlierIssueApproval_whenASecondComplianceCheckFinishesLate() throws Exception {
            // given
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            UUID uuid = UUID.fromString(submitted.getUuid());
            doAnswer(invocation -> {
                clientOperationInternalService.approvalCreatedAction(uuid);
                var result = new ComplianceCheckResultDto();
                result.setStatus(ComplianceStatus.NOK);
                return result;
            })
                    .when(complianceService)
                    .getComplianceCheckResult(Resource.CERTIFICATE_REQUEST,
                            submitted.getCertificateRequest().getUuid());

            // when
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThat(certificateRepository.findByUuid(uuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.PENDING_APPROVAL);
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void queuesTheStoredRequest_whenItPassesCompliance() throws Exception {
            // given
            requestPolicies.requireRsaRequests(raProfile);
            CertificateDetail submitted = clientOperationService
                    .submitCertificateRequest(uploadedRequest(null, null), null);
            UUID requestUuid = submitted.getCertificateRequest().getUuid();
            var queued = ArgumentCaptor.forClass(ActionMessage.class);

            // when
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThat(certificateRequestRepository.findByUuid(requestUuid).orElseThrow().getComplianceStatus())
                    .isEqualTo(ComplianceStatus.OK);
            verify(actionProducer).produceMessage(queued.capture());
            assertThat(IssueActionData.certificateRequestUuidOf(queued.getValue().getData())).isEqualTo(requestUuid);
        }

        @Test
        void rejectsTheStoredRequest_whenItWasStoredWithoutTheKeyUsageItsCsrAsksFor() throws Exception {
            // given
            var excludedKeyUsage = CertificateKeyUsage.KEY_CERT_SIGN;
            String csr = csrAskingFor(keyUsageExtension(excludedKeyUsage));
            CertificateDetail submitted = submitRequest(csr);
            UUID requestUuid = submitted.getCertificateRequest().getUuid();
            storeAsBeforeKeyUsageWasRecorded(requestUuid, csr);
            requestPolicies.excludeRequestedKeyUsage(raProfile, excludedKeyUsage);

            // when
            clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThat(certificateRepository.findByUuid(UUID.fromString(submitted.getUuid())).orElseThrow().getState())
                    .isEqualTo(CertificateState.REJECTED);
            verify(actionProducer, never()).produceMessage(any());
            var checked = (X509CertificateRequestEntity) certificateRequestRepository
                    .findByUuid(requestUuid)
                    .orElseThrow();
            assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
            assertThat(checked.getKeyUsage()).containsExactly(excludedKeyUsage);
        }

        @Test
        void refusesTheStoredRequest_whenTheKeyUsageItsCsrAsksForCannotBeRead() throws Exception {
            // given
            var notABitString = new byte[]{0x05, 0x00};
            CertificateDetail submitted = submitRequest(
                    csrAskingFor(keyUsageExtension(CertificateKeyUsage.DIGITAL_SIGNATURE)));
            storeAsBeforeKeyUsageWasRecorded(submitted.getCertificateRequest().getUuid(),
                    csrAskingFor(rawKeyUsageExtension(notABitString)));

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueExistingCertificate(authorityInstanceReference.getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), submitted.getUuid(), null);

            // then
            assertThatThrownBy(issue).isInstanceOf(ValidationException.class).hasMessageContaining("key usage");
            assertStillAwaitingIssue(submitted);
        }

        @Test
        void failsTheCertificate_whenTheIssueCannotBeQueued() {
            // given
            doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueCertificate(authorityUuid, raProfileUuid, request, null);

            // then
            assertThatThrownBy(issue).isInstanceOf(IllegalStateException.class);
            assertThat(findSubmittedCertificate().getState()).isEqualTo(CertificateState.FAILED);
        }

        @Test
        void reportsTheIssueQueued_whenItsActionPickedTheCertificateUpAlthoughQueuingFailed() throws Exception {
            // given — the broker took the issue and its action claimed the certificate, yet the publish still failed,
            // after a step before queuing that only the queued action finishes
            doAnswer(invocation -> {
                ActionMessage queued = invocation.getArgument(0);
                Certificate pickedUp = certificateRepository.findByUuid(queued.getResourceUuid()).orElseThrow();
                pickedUp.setState(CertificateState.PENDING_ISSUE);
                certificateRepository.save(pickedUp);
                throw new IllegalStateException("acknowledgement lost");
            }).when(actionProducer).produceMessage(any());
            List<UUID> prepared = new ArrayList<>();

            // when
            ClientCertificateDataResponseDto response = clientOperationInternalService
                    .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            issueRequest(), null, prepared::add);

            // then
            assertThat(response.getUuid()).isEqualTo(prepared.getFirst().toString());
            assertThat(findSubmittedCertificate().getState()).isEqualTo(CertificateState.PENDING_ISSUE);
        }

        @Test
        void holdsNothingToIssue_whenQueuingTheIssueFailed() {
            // given
            doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();
            catchThrowable(() -> clientOperationService.issueCertificate(authorityUuid, raProfileUuid, request, null));

            // when
            boolean nothingToIssue = clientOperationInternalService
                    .hasNothingToIssue(findSubmittedCertificate().getUuid(), null);

            // then
            assertThat(nothingToIssue).isTrue();
        }

        @Test
        void rejectsTheFreshRequest_whenComplianceReportsFailure() throws Exception {
            // given
            failNextRequestCheck("provider unavailable");

            // when
            ClientCertificateDataResponseDto response = clientOperationService
                    .issueCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            issueRequest(), null);

            // then
            assertThat(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow().getState())
                    .isEqualTo(CertificateState.REJECTED);
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void failsTheCertificate_whenTheComplianceCheckFails() {
            // given
            doThrow(new IllegalStateException("compliance results unavailable"))
                    .when(complianceService)
                    .checkCertificateRequestComplianceAsSystem(any(), any());
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueCertificate(authorityUuid, raProfileUuid, request, null);

            // then
            assertThatThrownBy(issue).isInstanceOf(IllegalStateException.class);
            assertThat(findSubmittedCertificate().getState()).isEqualTo(CertificateState.FAILED);
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void failsTheCertificate_whenTheCallerCannotBeIdentifiedAfterTheStepBeforeQueuing() {
            // given — the queued action carries the caller, and the step before queuing leaves none on the thread
            List<UUID> seen = new ArrayList<>();
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            ThrowingCallable issue = () -> clientOperationInternalService
                    .issueCertificate(authorityUuid, raProfileUuid, request, null, uuid -> {
                        seen.add(uuid);
                        SecurityContextHolder.clearContext();
                    });

            // then
            assertThatThrownBy(issue).isInstanceOf(ValidationException.class);
            assertThat(certificateRepository.findByUuid(seen.getFirst()).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void rethrowsTheFailure_whenTheComplianceCheckFailsAfterRejectingTheCertificate() {
            // given
            stubComplianceCheckRejectingThenFailing();
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueCertificate(authorityUuid, raProfileUuid, request, null);

            // then
            assertThatThrownBy(issue).isInstanceOf(IllegalStateException.class);
            assertThat(findSubmittedCertificate().getState()).isEqualTo(CertificateState.REJECTED);
            verify(actionProducer, never()).produceMessage(any());
        }

        @Test
        void logsNoPickUp_whenTheComplianceCheckFailsAfterRejectingTheCertificate() {
            // given
            stubComplianceCheckRejectingThenFailing();
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            List<String> logged = captureServiceLogsDuring(
                    () -> clientOperationService.issueCertificate(authorityUuid, raProfileUuid, request, null));

            // then
            assertThat(logged).noneMatch(line -> line.contains("picked it up"));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private CertificateDetail submitRequestOutsideTheIssuePolicy() throws Exception {
            ClientCertificateRequestDto request = uploadedRequest(null, null);
            String ecCsr = new String(EstCsrFixtures.signedRequestBody(), StandardCharsets.US_ASCII);
            request.setRequest(ecCsr);
            CertificateDetail submitted = clientOperationService.submitCertificateRequest(request, null);
            requestPolicies.requireRsaRequests(raProfile);
            return submitted;
        }

        private CertificateDetail submitRequest(String csr) throws Exception {
            ClientCertificateRequestDto request = uploadedRequest(null, null);
            request.setRequest(csr);
            return clientOperationService.submitCertificateRequest(request, null);
        }

        /**
         * Leaves the stored request as a request stored before the platform recorded the key usage a request asks for:
         * with the CSR, and with no key usage.
         */
        private void storeAsBeforeKeyUsageWasRecorded(UUID requestUuid, String csr) throws NoSuchAlgorithmException {
            var stored = (X509CertificateRequestEntity) certificateRequestRepository
                    .findByUuid(requestUuid)
                    .orElseThrow();
            stored.setContent(csr);
            stored.setKeyUsage(0);
            certificateRequestRepository.save(stored);
        }

        private static String csrAskingFor(Extensions extensions) throws Exception {
            byte[] body = EstCsrFixtures.signedRequestBodyWithExtensions("CN=requested-key-usage", extensions);
            return new String(body, StandardCharsets.US_ASCII);
        }

        private static Extensions keyUsageExtension(CertificateKeyUsage keyUsage) throws IOException {
            String encoded = StructuredExtensionCodec.encodeKeyUsage(List.of(keyUsage));
            return rawKeyUsageExtension(Base64.getDecoder().decode(encoded));
        }

        private static Extensions rawKeyUsageExtension(byte[] encodedKeyUsage) throws IOException {
            var extensions = new ExtensionsGenerator();
            extensions.addExtension(Extension.keyUsage, true, encodedKeyUsage);
            return extensions.generate();
        }

        private void assertStillAwaitingIssue(CertificateDetail submitted) {
            Certificate stored = certificateRepository.findByUuid(UUID.fromString(submitted.getUuid())).orElseThrow();
            assertThat(stored.getState()).isEqualTo(CertificateState.REQUESTED);
            assertThat(stored.getCertificateRequestUuid()).isEqualTo(submitted.getCertificateRequest().getUuid());
            assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(stored))
                    .extracting(CertificateEventHistory::getEvent)
                    .doesNotContain(CertificateEvent.ISSUE);
            verify(actionProducer, never()).produceMessage(any());
        }

        private void stubComplianceCheckRejectingThenFailing() {
            doAnswer(invocation -> {
                UUID checked = invocation.getArgument(0);
                Certificate rejected = certificateRepository.findByUuid(checked).orElseThrow();
                rejected.setState(CertificateState.REJECTED);
                certificateRepository.save(rejected);
                throw new IllegalStateException("compliance results unavailable");
            }).when(complianceService).checkCertificateRequestComplianceAsSystem(any(), any());
        }

        private Certificate findSubmittedCertificate() {
            List<Certificate> submitted = certificateRepository
                    .findAll()
                    .stream()
                    .filter(candidate -> !candidate.getUuid().equals(certificate.getUuid()))
                    .toList();
            assertThat(submitted).hasSize(1);
            return submitted.getFirst();
        }
    }

    // ── RevokeQueueing ────────────────────────────────────────────────────────

    @Nested
    class RevokeQueueing {

        @BeforeEach
        void stubRevokeAttributesAccepted() {
            mockServer
                    .stubFor(WireMock
                            .get(WireMock
                                    .urlPathMatching(
                                            "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                            .willReturn(WireMock.okJson("[]")));
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching(
                                            "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                            .willReturn(WireMock.okJson("true")));
        }

        @Test
        void queuesTheRevokeOutsideATransaction() throws Exception {
            // given
            List<Boolean> transactionActiveWhenQueued = new ArrayList<>();
            doAnswer(invocation -> {
                transactionActiveWhenQueued.add(TransactionSynchronizationManager.isActualTransactionActive());
                return null;
            }).when(actionProducer).produceMessage(any());

            // when
            clientOperationService
                    .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            certificate.getUuid().toString(), createRevocationRequest());

            // then
            assertThat(transactionActiveWhenQueued).containsExactly(false);
        }

        @Test
        void queuesTheRevokeOutsideTheCallersTransaction() {
            // given
            List<Boolean> transactionActiveWhenQueued = new ArrayList<>();
            doAnswer(invocation -> {
                transactionActiveWhenQueued.add(TransactionSynchronizationManager.isActualTransactionActive());
                return null;
            }).when(actionProducer).produceMessage(any());

            // when
            new TransactionTemplate(transactionManager)
                    .executeWithoutResult(callerTransaction -> revokeIgnoringRefusal());

            // then
            assertThat(transactionActiveWhenQueued).containsExactly(false);
        }

        @Test
        void holdsNoConnection_whenTheAuthorityValidatesTheRevokeAttributes() throws Exception {
            // given
            AtomicReference<SessionImplementor> revokingSession = new AtomicReference<>();
            doAnswer(recordingTheBoundSessionIn(revokingSession))
                    .when(extendedAttributeService)
                    .mergeAndValidateRevokeAttributes(any(), any());
            List<Exception> refusals = new ArrayList<>();

            // when
            boolean connectedWhileTheAuthorityAnswers = isSessionConnectedWhileTheAuthorityAnswers(revokingSession,
                    () -> refusals.addAll(revokeIgnoringRefusal()));

            // then
            assertThat(refusals).isEmpty();
            assertThat(connectedWhileTheAuthorityAnswers).isFalse();
        }

        @ParameterizedTest
        @MethodSource("connectorsOfAnAuthorityWithAConnectorInterface")
        void holdsNoConnection_whenAnAuthorityWithAConnectorInterfaceValidatesTheRevokeAttributes(
                boolean connectorHasFunctionGroups) throws Exception {
            // given
            WireMockServer authorityWithInterface = new WireMockServer(
                    LoopbackWireMock.options().extensions(responseGate));
            authorityWithInterface.start();
            try {
                V3ConnectorStubs.stubAttributesAndValidate(authorityWithInterface);
                var v3 = AuthorityFixtures
                        .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                                connector2FunctionGroupRepository, authorityInstanceReferenceRepository,
                                raProfileRepository, connectorInterfaceRepository), authorityWithInterface);
                if (!connectorHasFunctionGroups) {
                    connector2FunctionGroupRepository
                            .deleteAll(connector2FunctionGroupRepository.findAllByConnector(v3.connector()));
                }
                X509CertificateEntity revoked = certificateRepository
                        .save(aCertificate()
                                .withSerialNumber("v3-revoke")
                                .withState(CertificateState.ISSUED)
                                .withValidationStatus(CertificateValidationStatus.VALID)
                                .withRaProfile(v3.raProfile())
                                .build());
                AtomicReference<SessionImplementor> revokingSession = new AtomicReference<>();
                doAnswer(recordingTheBoundSessionIn(revokingSession))
                        .when(extendedAttributeService)
                        .mergeAndValidateRevokeAttributes(any(), any());

                // when
                boolean connectedWhileTheAuthorityAnswers = isSessionConnectedWhileTheAuthorityAnswers(revokingSession,
                        () -> {
                            clientOperationService
                                    .revokeCertificate(v3.authority().getSecuredParentUuid(),
                                            v3.raProfile().getSecuredUuid(), revoked.getUuid().toString(),
                                            createRevocationRequest());
                            return null;
                        });

                // then
                assertThat(connectedWhileTheAuthorityAnswers).isFalse();
            } finally {
                authorityWithInterface.stop();
            }
        }

        @Test
        void commitsTheRevokeAttributeDefinitionsBeforeQueuingTheRevoke() throws Exception {
            // given
            var definitionTheAuthorityReports = "revokeComment";
            stubRevokeAttributeDefinition(definitionTheAuthorityReports);
            List<Integer> definitionsCommittedWhenQueued = new ArrayList<>();
            doAnswer(invocation -> {
                definitionsCommittedWhenQueued.add(countCommittedDefinitions(definitionTheAuthorityReports));
                return null;
            }).when(actionProducer).produceMessage(any());

            // when
            clientOperationService
                    .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                            certificate.getUuid().toString(), createRevocationRequest());

            // then
            assertThat(definitionsCommittedWhenQueued).containsExactly(1);
        }

        @Test
        void leavesTheRequestsUnsavedChangesUnwritten_whenRevokingUnderOpenInView() throws Exception {
            // given
            var changeTheRequestNeverSaved = "renamed by the request";
            EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
            TransactionSynchronizationManager
                    .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));

            // when
            try {
                requestEntityManager
                        .find(X509CertificateEntity.class, certificate.getUuid())
                        .setCommonName(changeTheRequestNeverSaved);
                clientOperationService
                        .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(),
                                createRevocationRequest());
            } finally {
                TransactionSynchronizationManager.unbindResource(entityManagerFactory);
                requestEntityManager.close();
            }

            // then
            Certificate stored = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
            assertThat(stored.getCommonName()).isNotEqualTo(changeTheRequestNeverSaved);
        }

        @Test
        void revokesOnAnEntityManagerOfItsOwn_whenRevokingUnderOpenInView() throws Exception {
            // given
            EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
            AtomicReference<EntityManager> revokingEntityManager = new AtomicReference<>();
            doAnswer(invocation -> {
                var bound = (EntityManagerHolder) TransactionSynchronizationManager.getResource(entityManagerFactory);
                revokingEntityManager.set(bound.getEntityManager());
                return invocation.callRealMethod();
            }).when(extendedAttributeService).mergeAndValidateRevokeAttributes(any(), any());
            TransactionSynchronizationManager
                    .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));

            // when
            try {
                clientOperationService
                        .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(),
                                createRevocationRequest());
            } finally {
                TransactionSynchronizationManager.unbindResource(entityManagerFactory);
                requestEntityManager.close();
            }

            // then
            assertThat(revokingEntityManager.get()).isNotNull().isNotSameAs(requestEntityManager);
        }

        @Test
        void commitsTheCallersTransaction_whenTheRevokeIsRefused() {
            // given
            var withPendingOperation = CertificateState.PENDING_REVOKE;
            certificate.setState(withPendingOperation);
            certificateRepository.save(certificate);
            List<Exception> refusals = new ArrayList<>();

            // when
            ThrowingCallable callerTransaction = () -> new TransactionTemplate(transactionManager)
                    .executeWithoutResult(status -> refusals.addAll(revokeIgnoringRefusal()));

            // then
            assertThatNoException().isThrownBy(callerTransaction);
            assertThat(refusals).singleElement().isInstanceOf(ValidationException.class);
            verify(actionProducer, never()).produceMessage(any());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> connectorsOfAnAuthorityWithAConnectorInterface() {
            return Stream
                    .of(Arguments.of(named("connector with function groups", true)),
                            Arguments.of(named("connector registered through its interface only", false)));
        }

        private void stubRevokeAttributeDefinition(String name) {
            mockServer
                    .stubFor(WireMock
                            .get(WireMock
                                    .urlPathMatching(
                                            "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                            .willReturn(WireMock.okJson("""
                                    [
                                      {
                                        "uuid": "%s",
                                        "name": "%s",
                                        "type": "data",
                                        "contentType": "string",
                                        "version": 2,
                                        "properties": {"label": "Comment", "required": false, "readOnly": false,
                                                       "visible": true, "list": false, "multiSelect": false}
                                      }
                                    ]
                                    """.formatted(UUID.randomUUID(), name))));
        }

        /** Counts the definitions of that name another connection can read, which are only the committed ones. */
        private int countCommittedDefinitions(String name) throws Exception {
            try (ExecutorService reader = Executors.newSingleThreadExecutor()) {
                return reader
                        .submit(() -> attributeDefinitionRepository
                                .findAllByTypeAndConnectorUuidAndName(AttributeType.DATA, connector.getUuid(), name)
                                .size())
                        .get(10, TimeUnit.SECONDS);
            }
        }

        /** Revokes the certificate and returns the refusal, if any, so a caller's transaction can go on to commit. */
        private List<Exception> revokeIgnoringRefusal() {
            try {
                clientOperationService
                        .revokeCertificate(authorityInstanceReference.getSecuredParentUuid(),
                                raProfile.getSecuredUuid(), certificate.getUuid().toString(),
                                createRevocationRequest());
                return List.of();
            } catch (Exception refusal) {
                return List.of(refusal);
            }
        }

        private static ClientCertificateRevocationDto createRevocationRequest() {
            ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
            request.setAttributes(List.of());
            return request;
        }
    }

    // ── RevokeAttributeEndpoints ──────────────────────────────────────────────

    @Nested
    class RevokeAttributeEndpoints {

        @Test
        void holdsNoConnection_whenAnAuthorityWithAConnectorInterfaceListsTheRevokeAttributes() throws Exception {
            // given
            WireMockServer authorityWithInterface = new WireMockServer(
                    LoopbackWireMock.options().extensions(responseGate));
            authorityWithInterface.start();
            try {
                V3ConnectorStubs.stubAttributesAndValidate(authorityWithInterface);
                var v3 = AuthorityFixtures
                        .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                                connector2FunctionGroupRepository, authorityInstanceReferenceRepository,
                                raProfileRepository, connectorInterfaceRepository), authorityWithInterface);
                AtomicReference<SessionImplementor> listingSession = new AtomicReference<>();
                doAnswer(recordingTheBoundSessionIn(listingSession))
                        .when(extendedAttributeService)
                        .listRevokeCertificateAttributes(any());

                // when
                boolean connectedWhileTheAuthorityAnswers = isSessionConnectedWhileTheAuthorityAnswers(listingSession,
                        () -> clientOperationService
                                .listRevokeCertificateAttributes(v3.authority().getSecuredParentUuid(),
                                        v3.raProfile().getSecuredUuid()));

                // then
                assertThat(connectedWhileTheAuthorityAnswers).isFalse();
            } finally {
                authorityWithInterface.stop();
            }
        }

        @Test
        void holdsNoConnection_whenTheAuthorityValidatesTheRevokeAttributes() throws Exception {
            // given
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching(
                                            "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                            .willReturn(WireMock.okJson("true")));
            AtomicReference<SessionImplementor> validatingSession = new AtomicReference<>();
            doAnswer(recordingTheBoundSessionIn(validatingSession))
                    .when(extendedAttributeService)
                    .validateRevokeCertificateAttributes(any(), any());

            // when
            boolean connectedWhileTheAuthorityAnswers = isSessionConnectedWhileTheAuthorityAnswers(validatingSession,
                    () -> {
                        clientOperationService
                                .validateRevokeCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid(), List.of());
                        return null;
                    });

            // then
            assertThat(connectedWhileTheAuthorityAnswers).isFalse();
        }
    }

    // ── SubmissionFailure ─────────────────────────────────────────────────────

    @Nested
    class SubmissionFailure {

        @Test
        void keepsTheFailureAsTheCauseOfTheShapedError() throws Exception {
            // given
            var connectorUnavailable = new ValidationException("connector unavailable");
            doThrow(connectorUnavailable).when(extendedAttributeService).mergeAndValidateIssueAttributes(any(), any());
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            ThrowingCallable issue = () -> clientOperationService
                    .issueCertificate(authorityUuid, raProfileUuid, request, null);

            // then
            assertThatThrownBy(issue)
                    .hasMessageContaining("Failed to submit certificate request: connector unavailable")
                    .isInstanceOfSatisfying(CertificateOperationException.class,
                            shaped -> assertThat(shaped).hasCause(connectorUnavailable));
        }

        @Test
        void logsTheFailureWithoutTheAuthoritysAnswer() {
            // given
            String sentinel = "SENTINEL-SECRET-3307";
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock
                                    .jsonResponse("{\"message\": \"credential " + sentinel + " was refused\"}", 500)));
            SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateIssueRequestDto request = issueRequest();

            // when
            List<String> logged = captureServiceLogsDuring(
                    () -> clientOperationService.issueCertificate(authorityUuid, raProfileUuid, request, null));

            // then
            assertThat(logged)
                    .anyMatch(line -> line.contains("Failed to submit certificate request")
                            && line.contains("ConnectorServerException"))
                    .noneMatch(line -> line.contains(sentinel));
        }
    }

    // ── RegistrationCompletion ────────────────────────────────────────────────

    @Nested
    class RegistrationCompletion {

        private static final String ISSUE_PATH = "/v2/authorityProvider/authorities/[^/]+/certificates/issue";
        private static final UUID VALIDITY_ATTRIBUTE_UUID = UUID.fromString("5f6c0f9e-8a3b-4c2d-9e1f-7a6b5c4d3e2f");
        private static final String VALIDITY_ATTRIBUTE_NAME = "validityDays";

        private SecuredParentUUID authorityUuid;
        private SecuredUUID raProfileUuid;
        private String registrationUuid;

        @BeforeEach
        void registerACertificate() throws Exception {
            authorityUuid = authorityInstanceReference.getSecuredParentUuid();
            raProfileUuid = raProfile.getSecuredUuid();
            ClientCertificateRegistrationDto registration = new ClientCertificateRegistrationDto();
            registration.setSubjectDn("CN=registered-device");
            registrationUuid = clientOperationService
                    .registerCertificate(authorityUuid, raProfileUuid, registration)
                    .getUuid();
            mockServer
                    .stubFor(WireMock
                            .get(WireMock.urlPathMatching(ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock
                                    .okJson(ObjectMapperFactory
                                            .wire()
                                            .writeValueAsString(List.of(createValidityAttributeDefinition())))));
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock.okJson("true")));
        }

        @Test
        void undoesTheAttachment_whenArchivingExcludesTheRegistrationFromCompliance() throws Exception {
            // given
            requestPolicies.requireRsaRequests(raProfile);
            UUID uuid = UUID.fromString(registrationUuid);
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            String ecCsr = new String(EstCsrFixtures.signedRequestBody("CN=registered-device"),
                    StandardCharsets.US_ASCII);
            completion.setRequest(ecCsr);

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion, attached -> {
                        Certificate registration = certificateRepository.findByUuid(uuid).orElseThrow();
                        registration.setArchived(true);
                        certificateRepository.save(registration);
                    });

            // then
            assertThatThrownBy(complete).isInstanceOf(CertificateException.class).hasMessageContaining("compliance");
            assertRegistrationCanBeRetried();
        }

        @Test
        void checksTheAttachedRequest_whenTheWebRequestAlreadyReadTheRegistration() throws Exception {
            // given — a protocol matched the placeholder before the attach committed
            requestPolicies.requireRsaRequests(raProfile);
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            String ecCsr = new String(EstCsrFixtures.signedRequestBody("CN=registered-device"),
                    StandardCharsets.US_ASCII);
            completion.setRequest(ecCsr);
            var attached = new AtomicReference<UUID>();
            try (var request = entityManagerFactory.createEntityManager()) {
                TransactionSynchronizationManager.bindResource(entityManagerFactory, new EntityManagerHolder(request));
                try {
                    request.find(Certificate.class, UUID.fromString(registrationUuid));

                    // when
                    ThrowingCallable complete = () -> clientOperationService
                            .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion,
                                    attached::set);

                    // then
                    assertThatThrownBy(complete)
                            .isInstanceOf(ValidationException.class)
                            .hasMessageContaining("Certificate request is not compliant");
                } finally {
                    TransactionSynchronizationManager.unbindResource(entityManagerFactory);
                }
            }
            assertThat(attached.get()).isNotNull();
            assertThat(certificateRequestRepository.findByUuid(attached.get())).isEmpty();
            assertRegistrationCanBeRetried();
        }

        @Test
        void restoresTheRegistration_whenComplianceReportsFailure() throws Exception {
            // given
            String providerDetail = "provider unavailable";
            failNextRequestCheck(providerDetail);
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(CertificateException.class)
                    .hasMessageContaining("compliance")
                    .hasMessageNotContaining(providerDetail)
                    .hasNoCause();
            assertRegistrationCanBeRetried();

            // when
            ClientCertificateDataResponseDto retry = clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());

            // then
            assertThat(retry.getUuid()).isEqualTo(registrationUuid);
            verify(actionProducer).produceMessage(any());
        }

        @Test
        void restoresTheRegistration_whenTheComplianceResultCannotBeRead() throws Exception {
            // given
            String missingResult = "missing result";
            doThrow(new NotFoundException(missingResult))
                    .when(complianceService)
                    .getComplianceCheckResult(eq(Resource.CERTIFICATE_REQUEST), any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(CertificateException.class)
                    .hasMessageContaining("compliance")
                    .hasMessageNotContaining(missingResult)
                    .hasNoCause();
            assertRegistrationCanBeRetried();
        }

        @Test
        void restoresTheRegistration_whenTheComplianceCheckThrows() {
            // given
            String internalDetail = "internal detail";
            doThrow(new IllegalStateException(internalDetail))
                    .when(complianceService)
                    .checkCertificateRequestComplianceAsSystem(eq(UUID.fromString(registrationUuid)), any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(CertificateException.class)
                    .hasMessageContaining("compliance")
                    .hasMessageNotContaining(internalDetail)
                    .hasNoCause();
            assertRegistrationCanBeRetried();
        }

        @Test
        void reportsTheRequestItAttached_whenCompletingTheRegistration() throws Exception {
            // given
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            List<UUID> reported = new ArrayList<>();

            // when
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion,
                            reported::add);

            // then
            UUID attached = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow()
                    .getCertificateRequestUuid();
            assertThat(attached).isNotNull();
            assertThat(reported).containsExactly(attached);
        }

        @Test
        void restoresTheRegistrationWithoutItsRequest_whenTheIssueCannotBeQueued() {
            // given
            doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());
            long requestsBefore = certificateRequestRepository.count();
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete).isInstanceOf(IllegalStateException.class);
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            assertThat(registration.getState()).isEqualTo(CertificateState.REGISTERED);
            assertThat(registration.getCertificateRequestUuid()).isNull();
            assertThat(registration.getKeyUuid()).isNull();
            assertThat(certificateRequestRepository.count()).isEqualTo(requestsBefore);
        }

        @Test
        void restoresTheRegistrationWithoutItsRequest_whenTheAttachedRequestCannotBeReported() {
            // given
            long requestsBefore = certificateRequestRepository.count();
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            Consumer<UUID> failingReport = requestUuid -> {
                throw new IllegalStateException("report failed");
            };

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion,
                            failingReport);

            // then
            assertThatThrownBy(complete).isInstanceOf(IllegalStateException.class);
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            assertThat(registration.getState()).isEqualTo(CertificateState.REGISTERED);
            assertThat(registration.getCertificateRequestUuid()).isNull();
            assertThat(certificateRequestRepository.count()).isEqualTo(requestsBefore);
        }

        @Test
        void reportsTheCompletionQueued_whenItsActionPickedTheRegistrationUpAlthoughQueuingFailed() throws Exception {
            // given — the broker took the issue and its action claimed the registration, yet the publish still failed
            doAnswer(invocation -> {
                ActionMessage queued = invocation.getArgument(0);
                Certificate pickedUp = certificateRepository.findByUuid(queued.getResourceUuid()).orElseThrow();
                pickedUp.setState(CertificateState.PENDING_ISSUE);
                certificateRepository.save(pickedUp);
                throw new IllegalStateException("acknowledgement lost");
            }).when(actionProducer).produceMessage(any());

            // when
            ClientCertificateDataResponseDto response = clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());

            // then
            assertThat(response.getUuid()).isEqualTo(registrationUuid);
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            assertThat(registration.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
            assertThat(registration.getCertificateRequestUuid()).isNotNull();
        }

        @Test
        void requestsNoApproval_whenTheCompletionWasUndoneBeforeItsIssueArrived() throws Exception {
            // given — queuing the completion reported a failure and undid it, yet its issue reached the broker
            doThrow(new IllegalStateException("acknowledgement lost")).when(actionProducer).produceMessage(any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            catchThrowable(() -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion));
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();
            UUID registration = UUID.fromString(registrationUuid);
            ActionMessage lateIssue = createActionMessage(ResourceAction.ISSUE, registration);

            // when
            clientOperationInternalService.requestApproval(approvalProfileVersion, lateIssue);

            // then
            assertThat(readApprovalsOf(registration)).isEmpty();
            Certificate registered = certificateRepository.findByUuid(registration).orElseThrow();
            assertThat(registered.getState()).isEqualTo(CertificateState.REGISTERED);
            assertThat(registered.getCertificateRequestUuid()).isNull();
        }

        @Test
        void reportsTheCompletionQueued_whenItsIssueApprovalWasRequestedBeforeQueuingFailed() throws Exception {
            // given — the broker took the issue and its approval was requested, yet the publish still failed
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();
            UUID registration = UUID.fromString(registrationUuid);
            ActionMessage issue = createActionMessage(ResourceAction.ISSUE, registration);
            doAnswer(invocation -> {
                clientOperationInternalService.requestApproval(approvalProfileVersion, issue);
                throw new IllegalStateException("acknowledgement lost");
            }).when(actionProducer).produceMessage(any());

            // when
            ClientCertificateDataResponseDto response = clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());

            // then
            assertThat(response.getUuid()).isEqualTo(registrationUuid);
            Certificate pendingApproval = certificateRepository.findByUuid(registration).orElseThrow();
            assertThat(pendingApproval.getState()).isEqualTo(CertificateState.PENDING_APPROVAL);
            assertThat(pendingApproval.getCertificateRequestUuid()).isNotNull();
            assertThat(readApprovalsOf(registration)).hasSize(1);
        }

        @Test
        void movesTheCompletionToPendingApproval_whenItsIssueApprovalIsRequested() throws Exception {
            // given
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();
            UUID registration = UUID.fromString(registrationUuid);
            ActionMessage issue = createActionMessage(ResourceAction.ISSUE, registration);

            // when
            clientOperationInternalService.requestApproval(approvalProfileVersion, issue);

            // then
            assertThat(readApprovalsOf(registration)).hasSize(1);
            assertThat(certificateRepository.findByUuid(registration).orElseThrow().getState())
                    .isEqualTo(CertificateState.PENDING_APPROVAL);
        }

        @Test
        void holdsNothingToIssue_whenTheIssueOfItsCompletionCannotBeQueued() {
            // given
            doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            catchThrowable(() -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion));

            // when
            boolean nothingToIssue = clientOperationInternalService
                    .hasNothingToIssue(UUID.fromString(registrationUuid), null);

            // then
            assertThat(nothingToIssue).isTrue();
        }

        @Test
        void holdsTheCompletionToIssue_whenItsIssueWasQueued() throws Exception {
            // given
            ArgumentCaptor<ActionMessage> queued = ArgumentCaptor.forClass(ActionMessage.class);
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());
            verify(actionProducer).produceMessage(queued.capture());

            // when
            boolean nothingToIssue = clientOperationInternalService
                    .hasNothingToIssue(UUID.fromString(registrationUuid),
                            IssueActionData.certificateRequestUuidOf(queued.getValue().getData()));

            // then
            assertThat(nothingToIssue).isFalse();
        }

        @Test
        void queuesTheIssueForTheRequestItAttached() throws Exception {
            // given
            ArgumentCaptor<ActionMessage> queued = ArgumentCaptor.forClass(ActionMessage.class);

            // when
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());

            // then
            verify(actionProducer).produceMessage(queued.capture());
            UUID attached = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow()
                    .getCertificateRequestUuid();
            assertThat(IssueActionData.certificateRequestUuidOf(queued.getValue().getData()))
                    .isNotNull()
                    .isEqualTo(attached);
        }

        @Test
        void holdsNothingToIssue_whenItsIssueWasQueuedForAnUndoneCompletion() throws Exception {
            // given — another completion attached its request before the undone completion's issue arrived
            ActionMessage lateIssue = completeAgainAfterAnUndoneCompletion();

            // when
            boolean nothingToIssue = clientOperationInternalService
                    .hasNothingToIssue(UUID.fromString(registrationUuid),
                            IssueActionData.certificateRequestUuidOf(lateIssue.getData()));

            // then
            assertThat(nothingToIssue).isTrue();
        }

        @Test
        void keepsTheRequestOnItsApproval_whenItsIssueApprovalIsRequested() throws Exception {
            // given
            ArgumentCaptor<ActionMessage> queued = ArgumentCaptor.forClass(ActionMessage.class);
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());
            verify(actionProducer).produceMessage(queued.capture());
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();

            // when
            clientOperationInternalService.requestApproval(approvalProfileVersion, queued.getValue());

            // then
            UUID registration = UUID.fromString(registrationUuid);
            UUID attached = certificateRepository.findByUuid(registration).orElseThrow().getCertificateRequestUuid();
            assertThat(readApprovalsOf(registration))
                    .singleElement()
                    .satisfies(
                            approval -> assertThat(IssueActionData.certificateRequestUuidOf(approval.getObjectData()))
                                    .isEqualTo(attached));
        }

        @Test
        void keepsTheLaterCompletion_whenTheRejectionOfAnEarlierOneIsDeliveredAgain() throws Exception {
            // given — an earlier completion's approval was rejected, and a later completion awaits its own approval
            List<ActionMessage> queued = new ArrayList<>();
            doAnswer(invocation -> {
                queued.add(invocation.getArgument(0));
                return null;
            }).when(actionProducer).produceMessage(any());
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();
            UUID registration = UUID.fromString(registrationUuid);
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());
            clientOperationInternalService.requestApproval(approvalProfileVersion, queued.get(0));
            UUID earlierRequest = IssueActionData.certificateRequestUuidOf(queued.get(0).getData());
            closeTheApprovalOf(registration, ApprovalStatusEnum.REJECTED);
            clientOperationInternalService.issueCertificateRejectedAction(registration, earlierRequest);
            clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid,
                            createCompletionRequest());
            clientOperationInternalService.requestApproval(approvalProfileVersion, queued.get(1));
            UUID laterRequest = IssueActionData.certificateRequestUuidOf(queued.get(1).getData());

            // when
            clientOperationInternalService.issueCertificateRejectedAction(registration, earlierRequest);

            // then
            Certificate awaitingApproval = certificateRepository.findByUuid(registration).orElseThrow();
            assertThat(awaitingApproval.getState()).isEqualTo(CertificateState.PENDING_APPROVAL);
            assertThat(awaitingApproval.getCertificateRequestUuid()).isEqualTo(laterRequest);
        }

        @Test
        void requestsNoApproval_whenItsIssueWasQueuedForAnUndoneCompletion() throws Exception {
            // given — another completion attached its request before the undone completion's issue arrived
            ActionMessage lateIssue = completeAgainAfterAnUndoneCompletion();
            ApprovalProfileVersion approvalProfileVersion = createApprovalProfileVersion();

            // when
            clientOperationInternalService.requestApproval(approvalProfileVersion, lateIssue);

            // then
            UUID registration = UUID.fromString(registrationUuid);
            assertThat(readApprovalsOf(registration)).isEmpty();
            assertThat(certificateRepository.findByUuid(registration).orElseThrow().getState())
                    .isEqualTo(CertificateState.REGISTERED);
        }

        @Test
        void completesTheRegistrationWithoutAskingTheAuthorityForItsTypes() throws Exception {
            // given
            doReturn(EnumSet.noneOf(CertificateType.class)).when(authorityCertificateTypes).supportedTypes(any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThat(certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow()
                    .getCertificateRequestUuid()).isNotNull();
            verify(authorityCertificateTypes, never()).requireSupport(any(), any());
        }

        @Test
        void completesTheRegistration_whenRetriedAfterTheIssueCouldNotBeQueued() throws Exception {
            // given — a completion whose issue could not be queued
            doThrow(new IllegalStateException("broker down")).doNothing().when(actionProducer).produceMessage(any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            catchThrowable(() -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion));

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThat(certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow()
                    .getCertificateRequestUuid()).isNotNull();
            verify(actionProducer, times(2)).produceMessage(any());
        }

        @Test
        void sendsItsIssueAttributesToTheAuthority() throws Exception {
            // given
            var requestedValidity = "30";
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            completion.setAttributes(List.of(createValidityAttribute(requestedValidity)));
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);
            stubIssueAccepted();

            // when
            clientOperationInternalService.issueCertificateAction(UUID.fromString(registrationUuid), true);

            // then
            assertThat(readValiditySentToTheAuthority()).containsExactly(requestedValidity);
        }

        @Test
        void sendsOnlyTheLatestIssueAttributes_whenCompletedAgainAfterARefusedApproval() throws Exception {
            // given — a first completion whose issuance approval was refused, then a second one
            UUID registration = UUID.fromString(registrationUuid);
            ClientCertificateIssueRequestDto refused = createCompletionRequest();
            refused.setAttributes(List.of(createValidityAttribute("30")));
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, refused);
            clientOperationInternalService.approvalCreatedAction(registration);
            clientOperationInternalService.issueCertificateRejectedAction(registration);
            var latestValidity = "60";
            ClientCertificateIssueRequestDto latest = createCompletionRequest();
            latest.setAttributes(List.of(createValidityAttribute(latestValidity)));
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, latest);
            stubIssueAccepted();

            // when
            clientOperationInternalService.issueCertificateAction(registration, true);

            // then
            assertThat(readValiditySentToTheAuthority()).containsExactly(latestValidity);
        }

        @Test
        void validatesItsIssueAttributesOutsideATransaction() throws Exception {
            // given
            AtomicReference<Boolean> transactionActiveAtValidation = new AtomicReference<>();
            doAnswer(invocation -> {
                transactionActiveAtValidation.set(TransactionSynchronizationManager.isActualTransactionActive());
                return invocation.callRealMethod();
            }).when(extendedAttributeService).mergeAndValidateIssueAttributes(any(), any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThat(transactionActiveAtValidation.get()).isFalse();
        }

        @Test
        void refusesTheCompletion_whenTheAuthorityRejectsItsIssueAttributes() {
            // given
            String rejection = "validityDays exceeds the profile maximum";
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock.jsonResponse("[\"" + rejection + "\"]", 422)));
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            completion.setAttributes(List.of(createValidityAttribute("9999")));

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete).isInstanceOf(ValidationException.class).hasMessageContaining(rejection);
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void refusesAProtocolsCompletionWithoutTheAuthoritysAnswer_whenItsIssueAttributesAreRejected() {
            // given — a protocol completes the registration with its profile's issue attributes
            String rejection = "validityDays exceeds the profile maximum";
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock.jsonResponse("[\"" + rejection + "\"]", 422)));
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            completion.setAttributes(List.of(createValidityAttribute("9999")));
            authenticateAsProtocolUser();

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .hasMessageNotContaining(rejection)
                    .isInstanceOfSatisfying(CertificateException.class, refusal -> assertThat(refusal).hasNoCause());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void refusesTheCompletionWithoutTheAuthoritysAnswer_whenItsIssueAttributesCannotBeValidated() {
            // given
            String sentinel = "SENTINEL-SECRET-4512";
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock
                                    .jsonResponse("{\"message\": \"credential " + sentinel + " was refused\"}", 500)));
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            completion.setAttributes(List.of(createValidityAttribute("30")));

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .hasMessageNotContaining(sentinel)
                    .isInstanceOfSatisfying(CertificateException.class, refusal -> assertThat(refusal).hasNoCause());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void attachesARequestSignedWithTheKey_whenCompletedWithAKeyInsteadOfARequest() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            var requestSignedWithTheKey = Base64
                    .getEncoder()
                    .encodeToString(CertificateRequestUtils
                            .createCertificateRequest(SAMPLE_PKCS10, CertificateRequestFormat.PKCS10)
                            .getEncoded());

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            CertificateRequestEntity attached = certificateRequestRepository
                    .findById(registration.getCertificateRequestUuid())
                    .orElseThrow();
            assertThat(attached.getContent()).isEqualTo(requestSignedWithTheKey);
            assertThat(attached.getKeyUuid()).isEqualTo(key.getUuid());
            assertThat(registration.getKeyUuid()).isEqualTo(key.getUuid());
            verify(actionProducer).produceMessage(any());
        }

        @Test
        void storesTheSignatureAttributesUnderTheKeysConnector_whenCompletedWithAKey() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            CertificateDetail detail = certificateExternalService
                    .getCertificate(SecuredUUID.fromString(registrationUuid));
            assertThat(describe(detail.getCertificateRequest().getSignatureAttributes()))
                    .isEqualTo(SHA256_WITH_RSA_FIELDS);
        }

        @Test
        void refusesTheCompletion_whenItNamesAKeyWithoutItsTokenProfile() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setTokenProfileUuid(null);

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("A certificate signing request is required");
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void refusesTheCompletion_whenItNamesAnAlternativeKeyWithoutItsTokenProfile() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setAltKeyUuid(UUID.randomUUID());

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("alternative key without its token profile");
            verify(cryptographicOperationService, never())
                    .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void leavesTheCallersRequestWithoutACsr_whenCompletedWithAKey() throws Exception {
            // given
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(persistSigningKey());

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThat(completion.getRequest()).isEmpty();
        }

        @Test
        void signsTheRegisteredSubjectWithTheRequestedSignatureAttributes_whenCompletedWithAKey() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            var requestedSubject = new X500Principal("CN=registered-device");

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            ArgumentCaptor<List<RequestAttribute>> signedWith = ArgumentCaptor.captor();
            verify(cryptographicOperationService)
                    .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), eq(requestedSubject), any(),
                            signedWith.capture(), any(), any(), any());
            assertThat(describeRequested(signedWith.getValue())).isEqualTo(SHA256_WITH_RSA_FIELDS);
        }

        @Test
        void storesTheAlternativeKeyWithItsOwnSignatureAttributes_whenCompletedWithTwoKeys() throws Exception {
            // given — the keys are on different connectors, so each key's attributes have an owner of their own
            CryptographicKey key = persistSigningKey();
            TokenInstanceReference alternativeToken = persistV2Token("-alternative");
            CryptographicKey alternativeKey = persistV2Key(alternativeToken);
            when(cryptographicOperationService.validateAttributesAndGetSchema(eq(alternativeKey.getUuid()), anyList()))
                    .thenReturn(signatureAlgorithmSchema(alternativeToken.getConnectorUuid()));
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setAltKeyUuid(alternativeKey.getUuid());
            completion.setAltTokenProfileUuid(alternativeKey.getTokenProfileUuid());
            completion.setAltSignatureAttributes(sha256WithRsa());

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            CertificateDetail detail = certificateExternalService
                    .getCertificate(SecuredUUID.fromString(registrationUuid));
            X509CertificateRequestDetail attached = (X509CertificateRequestDetail) detail.getCertificateRequest();
            assertThat(describe(attached.getAltSignatureAttributes())).isEqualTo(SHA256_WITH_RSA_FIELDS);
            assertThat(describe(attached.getSignatureAttributes())).isEqualTo(SHA256_WITH_RSA_FIELDS);
            X509CertificateRequestEntity stored = X509CertificateRequestEntity
                    .fromOrNull(certificateRequestRepository.findById(attached.getUuid()).orElseThrow());
            assertThat(stored.getAltKeyUuid()).isEqualTo(alternativeKey.getUuid());
        }

        @Test
        void attachesTheUploadedRequestWithoutSigning_whenTheCompletionAlsoNamesAKey() throws Exception {
            // given
            CryptographicKey namedKey = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(namedKey);
            completion.setRequest(SAMPLE_PKCS10);
            completion.setCsrAttributes(null);
            completion.setSignatureAttributes(null);

            // when
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            verify(cryptographicOperationService, never())
                    .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            assertThat(registration.getCertificateRequestUuid()).isNotNull();
            assertThat(registration.getKeyUuid()).isNotNull().isNotEqualTo(namedKey.getUuid());
        }

        @Test
        void refusesTheCompletion_whenAlternativeSignatureAttributesComeWithoutAnAlternativeKey() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setAltSignatureAttributes(sha256WithRsa());

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Alternative signature attributes require an alternative key");
            verify(cryptographicOperationService, never())
                    .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void refusesTheCompletionAsInvalid_whenAskedToSignACrmfRequest() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setFormat(CertificateRequestFormat.CRMF);

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete).isInstanceOf(ValidationException.class).hasMessageContaining("CRMF");
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void signsNothingWithTheKey_whenTheAuthorityRejectsItsIssueAttributes() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(VALIDATE_ISSUE_ATTRIBUTES_PATH))
                            .willReturn(WireMock.jsonResponse("[\"validityDays exceeds the profile maximum\"]", 422)));
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            completion.setAttributes(List.of(createValidityAttribute("9999")));

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete).isInstanceOf(ValidationException.class);
            verify(cryptographicOperationService, never())
                    .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void signsNothingWithTheKey_whenTheCallerMayNotCreateCertificates() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete).isInstanceOf(AccessDeniedException.class);
            verify(cryptographicOperationService, never())
                    .generateCsr(any(), any(), any(), any(), any(), any(), any(), any());
            assertStillRegisteredWithoutARequest();
        }

        @Test
        void refusesTheCompletion_whenTheAttributesOfTheRequestToBuildAreInvalid() throws Exception {
            // given
            CryptographicKey key = persistSigningKey();
            ClientCertificateIssueRequestDto completion = createKeyCompletionRequest(key);
            var unknownAttributeName = "notARequestAttribute";
            completion
                    .setCsrAttributes(List
                            .of(aDataAttributeValue()
                                    .withUuid(UUID.randomUUID())
                                    .withName(unknownAttributeName)
                                    .withStringContent("value")
                                    .build()));

            // when
            ThrowingCallable complete = () -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);

            // then
            assertThatThrownBy(complete)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(unknownAttributeName);
            assertStillRegisteredWithoutARequest();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void assertRegistrationCanBeRetried() {
            Certificate restored = certificateRepository.findByUuid(UUID.fromString(registrationUuid)).orElseThrow();
            assertThat(restored.getState()).isEqualTo(CertificateState.REGISTERED);
            assertThat(restored.getCertificateRequestUuid()).isNull();
            assertThat(restored.getKeyUuid()).isNull();
            verify(actionProducer, never()).produceMessage(any());
        }

        /** A completion as the administration sends it for an existing key: an empty request beside the key. */
        private static ClientCertificateIssueRequestDto createKeyCompletionRequest(CryptographicKey key) {
            ClientCertificateIssueRequestDto completion = new ClientCertificateIssueRequestDto();
            completion.setRequest("");
            completion.setKeyUuid(key.getUuid());
            completion.setTokenProfileUuid(key.getTokenProfileUuid());
            completion.setCsrAttributes(commonName("registered-device"));
            completion.setSignatureAttributes(sha256WithRsa());
            completion.setAttributes(List.of());
            return completion;
        }

        private CryptographicKey persistSigningKey() throws Exception {
            TokenInstanceReference token = persistV2Token();
            CryptographicKey key = persistV2Key(token);
            when(cryptographicOperationService.validateAttributesAndGetSchema(eq(key.getUuid()), anyList()))
                    .thenReturn(signatureAlgorithmSchema(token.getConnectorUuid()));
            when(cryptographicOperationService
                    .generateCsr(eq(key.getUuid()), eq(key.getTokenProfileUuid()), any(), any(), anyList(), any(),
                            any(), any()))
                    .thenReturn(SAMPLE_PKCS10);
            return key;
        }

        private static ClientCertificateIssueRequestDto createCompletionRequest() {
            ClientCertificateIssueRequestDto completion = new ClientCertificateIssueRequestDto();
            completion.setRequest(SAMPLE_PKCS10);
            return completion;
        }

        private static RequestAttribute createValidityAttribute(String days) {
            return new RequestAttributeV2(VALIDITY_ATTRIBUTE_UUID, VALIDITY_ATTRIBUTE_NAME, AttributeContentType.STRING,
                    List.of(new StringAttributeContentV2(days)));
        }

        private static DataAttributeV2 createValidityAttributeDefinition() {
            DataAttributeProperties properties = new DataAttributeProperties();
            properties.setLabel("Validity in days");
            properties.setRequired(false);
            properties.setReadOnly(false);
            properties.setVisible(true);
            DataAttributeV2 definition = new DataAttributeV2();
            definition.setUuid(VALIDITY_ATTRIBUTE_UUID.toString());
            definition.setName(VALIDITY_ATTRIBUTE_NAME);
            definition.setDescription("Requested validity of the certificate");
            definition.setType(AttributeType.DATA);
            definition.setContentType(AttributeContentType.STRING);
            definition.setProperties(properties);
            return definition;
        }

        /** Acts as a protocol (ACME, SCEP, CMP), whose issue attributes come from its profile, not from the client. */
        private static void authenticateAsProtocolUser() {
            AuthenticationInfo protocolUser = new AuthenticationInfo(AuthMethod.USER_PROXY,
                    UUID.randomUUID().toString(), AuthHelper.SCEP_USERNAME, List.of());
            SecurityContextHolder
                    .getContext()
                    .setAuthentication(new PlatformAuthenticationToken(new PlatformUserDetails(protocolUser)));
        }

        private void stubIssueAccepted() {
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(ISSUE_PATH))
                            .willReturn(WireMock.aResponse().withStatus(202)));
        }

        /** The values of the validity attribute in the one issue request the authority received. */
        private List<String> readValiditySentToTheAuthority() throws IOException {
            List<LoggedRequest> issueRequests = mockServer
                    .findAll(WireMock.postRequestedFor(WireMock.urlPathMatching(ISSUE_PATH)));
            assertThat(issueRequests).hasSize(1);
            JsonNode body = ObjectMapperFactory.wire().readTree(issueRequests.getFirst().getBodyAsString());
            List<String> values = new ArrayList<>();
            for (JsonNode attribute : body.path("attributes")) {
                if (VALIDITY_ATTRIBUTE_NAME.equals(attribute.path("name").asText())) {
                    attribute.path("content").forEach(content -> values.add(content.path("data").asText()));
                }
            }
            return values;
        }

        /**
         * Completes the registration twice: the first completion is undone after its publish reported a failure, though
         * its issue may still arrive, and the second attaches its own request.
         *
         * @return the issue the undone completion queued
         */
        private ActionMessage completeAgainAfterAnUndoneCompletion() throws Exception {
            List<ActionMessage> queued = new ArrayList<>();
            doAnswer(invocation -> {
                queued.add(invocation.getArgument(0));
                throw new IllegalStateException("acknowledgement lost");
            }).doAnswer(invocation -> {
                queued.add(invocation.getArgument(0));
                return null;
            }).when(actionProducer).produceMessage(any());
            ClientCertificateIssueRequestDto completion = createCompletionRequest();
            catchThrowable(() -> clientOperationService
                    .issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion));
            clientOperationService.issueExistingCertificate(authorityUuid, raProfileUuid, registrationUuid, completion);
            return queued.getFirst();
        }

        /** Closes the registration's pending approval as its approvers decided, without the decision's own action. */
        private void closeTheApprovalOf(UUID registration, ApprovalStatusEnum decision) {
            Approval pending = readApprovalsOf(registration)
                    .stream()
                    .filter(approval -> approval.getStatus() == ApprovalStatusEnum.PENDING)
                    .findFirst()
                    .orElseThrow();
            pending.setStatus(decision);
            approvalRepository.save(pending);
        }

        private void assertStillRegisteredWithoutARequest() {
            Certificate registration = certificateRepository
                    .findByUuid(UUID.fromString(registrationUuid))
                    .orElseThrow();
            assertThat(registration.getState()).isEqualTo(CertificateState.REGISTERED);
            assertThat(registration.getCertificateRequestUuid()).isNull();
            verify(actionProducer, never()).produceMessage(any());
        }
    }

    // ── PendingIssueClaim ─────────────────────────────────────────────────────

    @Nested
    class PendingIssueClaim {

        private static final String ISSUE_PATH = "/v2/authorityProvider/authorities/[^/]+/certificates/issue";

        @Autowired
        private PendingIssueReaper pendingIssueReaper;

        @Test
        void stampsClaim_whenTheIssueCallIsInFlight() throws Exception {
            // given
            UUID certUuid = prepareCertificateForIssuance();
            stubAccepted(ISSUE_PATH);

            // when
            Certificate inFlight = readCertificateWhileTheCallIsHeld(ISSUE_PATH, certUuid, () -> {
                clientOperationInternalService.issueCertificateAction(certUuid, true);
                return null;
            });

            // then
            assertThat(inFlight.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
            assertThat(inFlight.getPendingIssueClaimedAt()).isNotNull();
        }

        @Test
        void stampsClaim_whenTheRenewalCallIsInFlight() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();

            // when
            Certificate inFlight = readCertificateWhileTheCallIsHeld(RENEW_PATH, successorUuid, () -> {
                clientOperationInternalService.renewCertificateAction(successorUuid, request, true);
                return null;
            });

            // then
            assertThat(inFlight.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
            assertThat(inFlight.getPendingIssueClaimedAt()).isNotNull();
        }

        @Test
        void stampsClaim_whenTheRekeyCallIsInFlight() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();

            // when
            Certificate inFlight = readCertificateWhileTheCallIsHeld(RENEW_PATH, successorUuid, () -> {
                clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true);
                return null;
            });

            // then
            assertThat(inFlight.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
            assertThat(inFlight.getPendingIssueClaimedAt()).isNotNull();
        }

        @Test
        void clearsClaim_whenAuthorityAcceptsTheIssueAsynchronously() throws Exception {
            // given
            UUID certUuid = prepareCertificateForIssuance();
            stubAccepted(ISSUE_PATH);

            // when
            clientOperationInternalService.issueCertificateAction(certUuid, true);

            // then
            assertParkedWithoutClaim(certUuid);
        }

        @Test
        void clearsClaim_whenAuthorityAcceptsTheRenewalAsynchronously() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();

            // when
            clientOperationInternalService.renewCertificateAction(successorUuid, request, true);

            // then
            assertParkedWithoutClaim(successorUuid);
        }

        @Test
        void clearsClaim_whenAuthorityAcceptsTheRekeyAsynchronously() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();

            // when
            clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true);

            // then
            assertParkedWithoutClaim(successorUuid);
        }

        @Test
        void clearsClaim_whenRenewalIsIssuedSynchronously() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubIssuedSynchronously(RENEW_PATH);
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();

            // when
            clientOperationInternalService.renewCertificateAction(successorUuid, request, true);

            // then
            Certificate renewed = certificateRepository.findByUuid(successorUuid).orElseThrow();
            assertThat(renewed.getState()).isEqualTo(CertificateState.ISSUED);
            assertThat(renewed.getPendingIssueClaimedAt()).isNull();
        }

        @Test
        void clearsClaim_whenRekeyIsIssuedSynchronously() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubIssuedSynchronously(RENEW_PATH);
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();

            // when
            clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true);

            // then
            Certificate rekeyed = certificateRepository.findByUuid(successorUuid).orElseThrow();
            assertThat(rekeyed.getState()).isEqualTo(CertificateState.ISSUED);
            assertThat(rekeyed.getPendingIssueClaimedAt()).isNull();
        }

        @Test
        void clearsClaim_whenRenewalLocalUpdateFailsAfterAcceptance() throws Exception {
            // given — the connector renews synchronously, then recording the issued successor fails
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubIssuedSynchronously(RENEW_PATH);
            doThrow(new RuntimeException("internal db detail"))
                    .when(certificateService)
                    .issueRequestedCertificate(any(), any(), any(), any());
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew).isInstanceOf(CertificateOperationException.class);
            assertParkedWithoutClaim(successorUuid);
        }

        @Test
        void clearsClaim_whenRekeyLocalUpdateFailsAfterAcceptance() throws Exception {
            // given — the connector rekeys synchronously, then recording the issued successor fails
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubIssuedSynchronously(RENEW_PATH);
            doThrow(new RuntimeException("internal db detail"))
                    .when(certificateService)
                    .issueRequestedCertificate(any(), any(), any(), any());
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey).isInstanceOf(CertificateOperationException.class);
            assertParkedWithoutClaim(successorUuid);
        }

        @Test
        void leavesNoClaim_whenADuplicateIssueIsSkipped() throws Exception {
            // given — a certificate already claimed and parked, whose issue action is delivered again
            UUID certUuid = prepareCertificateForIssuance();
            certificate.setState(CertificateState.PENDING_ISSUE);
            certificateRepository.save(certificate);
            stubAccepted(ISSUE_PATH);

            // when
            clientOperationInternalService.issueCertificateAction(certUuid, true);

            // then
            assertParkedWithoutClaim(certUuid);
        }

        @Test
        void remainsFinalizable_whenNonPollableAuthorityAcceptsTheIssue() throws Exception {
            // given — a v2 authority accepted the request with 202 and cannot be polled; days pass before the operator
            // finalizes it, far beyond reap-stale-after
            KeyPair keyPair = setupPendingIssueCertWithRealCsr();
            certificate.setState(CertificateState.REQUESTED);
            certificateRepository.save(certificate);
            UUID certUuid = certificate.getUuid();
            stubAccepted(ISSUE_PATH);
            clientOperationInternalService.issueCertificateAction(certUuid, true);
            new JdbcTemplate(dataSource)
                    .update("UPDATE certificate SET i_upd = ? WHERE uuid = ?",
                            OffsetDateTime.now(ZoneOffset.UTC).minusDays(2), certUuid);
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/identify"))
                            .willReturn(WireMock.okJson("{\"meta\":[]}")));
            ManuallyIssueCertificateRequestDto upload = new ManuallyIssueCertificateRequestDto();
            upload.setCertificate(buildSelfSignedCertBase64(keyPair, "test-pending-issue"));
            upload.setCustomAttributes(List.of());

            // when — the reaper runs, then the operator uploads the issued certificate
            pendingIssueReaper.reapStaleOrphans();
            clientOperationService
                    .manuallyIssueCertificate(SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                            raProfile.getSecuredUuid(), certUuid.toString(), upload);

            // then
            assertThat(certificateRepository.findByUuid(certUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.ISSUED);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void stubIssuedSynchronously(String connectorPath) throws Exception {
            String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching(connectorPath))
                            .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
        }

        /**
         * Holds the connector's response, reads the certificate while the call is in flight, then lets the call finish.
         */
        private Certificate readCertificateWhileTheCallIsHeld(String connectorPath, UUID certUuid,
                Callable<Void> action) throws Exception {
            CountDownLatch release = responseGate.hold();
            try (ExecutorService caller = new DelegatingSecurityContextExecutorService(
                    Executors.newSingleThreadExecutor())) {
                Future<Void> call = caller.submit(action);
                await()
                        .atMost(5, TimeUnit.SECONDS)
                        .until(() -> mockServer
                                .countRequestsMatching(
                                        WireMock.postRequestedFor(WireMock.urlPathMatching(connectorPath)).build())
                                .getCount() == 1);
                Certificate inFlight = certificateRepository.findByUuid(certUuid).orElseThrow();
                release.countDown();
                call.get(10, TimeUnit.SECONDS);
                return inFlight;
            }
        }

        private void assertParkedWithoutClaim(UUID certUuid) {
            Certificate parked = certificateRepository.findByUuid(certUuid).orElseThrow();
            assertThat(parked.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
            assertThat(parked.getPendingIssueClaimedAt())
                    .as("the authority answered, so the reaper must not see an interrupted call")
                    .isNull();
        }
    }

    // ── ProxiedCancel ─────────────────────────────────────────────────────────

    @Nested
    class ProxiedCancel {

        private static final String CANCEL_ISSUE_PATH_SUFFIX = "/certificates/issue/cancel";

        @Autowired
        private ProxyRepository proxyRepository;

        @Autowired
        private ProxyMessageCorrelator correlator;

        @Autowired
        private JmsTemplate jmsTemplate;

        @BeforeEach
        void routeTheConnectorThroughAProxy() {
            Proxy proxy = new Proxy();
            proxy.setName("cancel-proxy");
            proxy.setCode("CANCEL_PROXY");
            proxy.setStatus(ProxyStatus.CONNECTED);
            connector.setProxy(proxyRepository.save(proxy));
            connector = connectorRepository.save(connector);
        }

        @AfterEach
        void forgetTheProxyReplies() {
            reset(jmsTemplate);
            correlator.clearPendingRequests();
        }

        @ParameterizedTest
        @MethodSource("proxiedCancelAnswers")
        void returnsTheConfirmationAndFailsTheCertificate_whenTheProxyRelaysTheCancelAnswer(int connectorStatus,
                CancelConfirmation expectedConfirmation) throws Exception {
            // given
            certificate.setState(CertificateState.PENDING_ISSUE);
            certificateRepository.save(certificate);
            answerTheProxiedCancelWith(connectorStatus);

            // when
            CancelConfirmation confirmation = clientOperationService
                    .cancelPendingCertificateOperationWithConfirmation(
                            SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid()),
                            raProfile.getSecuredUuid(), certificate.getUuid().toString(),
                            new CancelPendingCertificateRequestDto());

            // then
            assertThat(confirmation).isEqualTo(expectedConfirmation);
            assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> proxiedCancelAnswers() {
            return Stream
                    .of(Arguments.of(named("204 cancelled", 204), CancelConfirmation.CANCELLED),
                            Arguments.of(named("404 not tracked", 404), CancelConfirmation.NOT_TRACKED),
                            Arguments.of(named("500 server error", 500), CancelConfirmation.UNCONFIRMED),
                            Arguments.of(named("302 redirect", 302), CancelConfirmation.UNCONFIRMED),
                            Arguments.of(named("307 redirect", 307), CancelConfirmation.UNCONFIRMED));
        }

        /**
         * Answers each cancel request Core puts on the proxy queue as the proxy would relay a bodiless connector reply.
         * The correlator registers a request before it is sent, so the reply can complete it while it is being sent.
         */
        private void answerTheProxiedCancelWith(int connectorStatus) {
            doAnswer(invocation -> {
                JsonNode request = readSentRequest(invocation.getArgument(1));
                if (request.path("connectorRequest").path("path").asText().endsWith(CANCEL_ISSUE_PATH_SUFFIX)) {
                    correlator
                            .completeRequest(ProxyMessage
                                    .builder()
                                    .correlationId(request.path("correlationId").asText())
                                    .proxyId("CANCEL_PROXY")
                                    .timestamp(Instant.now())
                                    .connectorResponse(ConnectorResponse.builder().statusCode(connectorStatus).build())
                                    .build());
                }
                return null;
            }).when(jmsTemplate).execute(anyString(), ArgumentMatchers.<ProducerCallback<Object>>any());
        }

        /** Runs the send against a stand-in session, where the real message converter writes the request. */
        private static JsonNode readSentRequest(ProducerCallback<Object> send) throws Exception {
            Session session = mock(Session.class);
            ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
            TextMessage message = mock(TextMessage.class);
            MessageProducer producer = mock(MessageProducer.class);
            when(session.createTextMessage(body.capture())).thenReturn(message);
            send.doInJms(session, producer);
            return ObjectMapperFactory.wire().readTree(body.getValue());
        }
    }

    // ── RenewCertificateAction ────────────────────────────────────────────────

    @Nested
    class RenewCertificateAction {

        @Test
        void keepsRuntimeCauseOutOfHistoryAndError_whenLocalUpdateFailsAfterAcceptance() throws Exception {
            // given — the connector renews synchronously, then recording the issued successor fails
            prepareCertificateForRenewal();
            String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                            .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
            doThrow(new RuntimeException("internal db detail"))
                    .when(certificateService)
                    .issueRequestedCertificate(any(), any(), any(), any());
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
            UUID successorUuid = certificate.getUuid();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(
                            "Connector accepted renewal but local update failed for certificate " + successorUuid)
                    .hasMessageNotContaining("internal db detail");
            assertFailedHistory(CertificateEvent.RENEW,
                    "Connector accepted renewal but local update failed: internal error");
        }

        @Test
        void refusesTheSuccessor_whenTheAuthorityReturnsAnotherTypeThanRequested() throws Exception {
            // given
            prepareCertificateForRenewal();
            var returnedType = CertificateType.SSH;
            stubRenewalReturningX509ContentLabelled(returnedType);
            ClientCertificateRenewRequestDto request = ClientCertificateRenewRequestDto.builder().build();
            UUID successorUuid = certificate.getUuid();
            var refusal = "The authority returned a certificate of type %s where %s was requested"
                    .formatted(returnedType.getLabel(), CertificateType.X509.getLabel());

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew).isInstanceOf(CertificateOperationException.class).hasMessageContaining(refusal);
            assertFailedHistory(CertificateEvent.RENEW,
                    "Connector accepted renewal but local update failed: " + refusal);
            assertPendingWithoutContent(successorUuid);
        }

        @Test
        void doesNotLogConnectorText_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(renew);

            // then
            assertThat(logged).isNotEmpty().noneMatch(line -> line.contains(connectorEcho));
        }

        @Test
        void throwsWithoutConnectorText_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(successorUuid.toString())
                    .hasMessageNotContaining(connectorEcho);
        }

        @Test
        void keepsConnectorTextInHistory_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew).isInstanceOf(CertificateOperationException.class);
            assertThat(certificateEventHistoryRepository.findAll()).anySatisfy(h -> {
                assertThat(h.getEvent()).isEqualTo(CertificateEvent.RENEW);
                assertThat(h.getStatus()).isEqualTo(CertificateEventStatus.FAILED);
                assertThat(h.getMessage()).contains(connectorEcho);
            });
        }

        @Test
        void doesNotLogConnectorText_whenTheLocationRefusesTheRemoval() throws Exception {
            // given
            var connectorEcho = "connector-echo-7f3a";
            UUID predecessorUuid = prepareCertificateForRenewal();
            placeOnLocation(predecessorUuid, "renew-location");
            stubRenewEndpointAccepting();
            stubLocationRemovalRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();
            request.setReplaceInLocations(true);

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(renew);

            // then
            assertThat(logged).isNotEmpty().noneMatch(line -> line.contains(connectorEcho));
        }

        @Test
        void doesNotLogConnectorText_whenTheLocationRefusesThePush() throws Exception {
            // given
            var connectorEcho = "connector-echo-7f3a";
            UUID predecessorUuid = prepareCertificateForRenewal();
            placeOnLocation(predecessorUuid, "renew-location");
            stubRenewEndpointAccepting();
            stubLocationRemovalAccepting();
            stubLocationPushRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();
            request.setReplaceInLocations(true);

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(renew);

            // then
            mockServer.verify(1, WireMock.postRequestedFor(WireMock.urlPathMatching(LOCATION_PUSH_PATH)));
            assertThat(logged).isNotEmpty().noneMatch(line -> line.contains(connectorEcho));
        }

        @Test
        void throwsWithoutConnectorText_whenTheLocationRefusesTheRemoval() throws Exception {
            // given
            var connectorEcho = "connector-echo-7f3a";
            UUID predecessorUuid = prepareCertificateForRenewal();
            placeOnLocation(predecessorUuid, "renew-location");
            stubRenewEndpointAccepting();
            stubLocationRemovalRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();
            request.setReplaceInLocations(true);

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining("during renew operation")
                    .hasMessageNotContaining(connectorEcho);
        }

        @Test
        void doesNotLogConnectorText_whenTheLocationRefusesCleaningUpTheFailedSuccessor() {
            // given
            var locationEcho = "location-echo-4c1d";
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            placeOnLocation(successorUuid, "failed-successor-location");
            stubRenewEndpointRefusing("authority refusal");
            stubLocationRemovalRefusing(locationEcho);
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(renew);

            // then
            assertThat(logged)
                    .anyMatch(line -> line.contains("Failed to remove certificate with UUID " + successorUuid))
                    .noneMatch(line -> line.contains(locationEcho));
        }

        @Test
        void failsTheSuccessorWithoutConnectorText_whenTheLocationRejectsCleaningItUp() {
            // given
            var locationEcho = "location-echo-4c1d";
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            placeOnLocation(successorUuid, "failed-successor-location");
            stubRenewEndpointRefusing("authority refusal");
            stubLocationRemovalRejecting(locationEcho);
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(successorUuid.toString())
                    .hasMessageNotContaining(locationEcho);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
        }

        @Test
        void callsTheAuthorityOnce_whenTheActionIsDeliveredTwiceAtOnce() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            var request = ClientCertificateRenewRequestDto.builder().build();
            var deliveries = 2;

            // when
            ConcurrentCalls.callTogether(deliveries, () -> {
                clientOperationInternalService.renewCertificateAction(successorUuid, request, true);
                return null;
            });

            // then
            verifyRenewCalls(1);
        }

        @Test
        void skipsWithoutCallingTheAuthority_whenTheSuccessorIsAlreadyClaimed() {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            var claimedByAnotherDelivery = CertificateState.PENDING_ISSUE;
            certificate.setState(claimedByAnotherDelivery);
            certificateRepository.save(certificate);
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            Throwable thrown = catchThrowable(
                    () -> clientOperationInternalService.renewCertificateAction(successorUuid, request, true));

            // then
            assertThat(thrown).isNull();
            verifyRenewCalls(0);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(claimedByAnotherDelivery);
        }

        @ParameterizedTest
        @MethodSource(PREDECESSOR_CHANGES_SINCE_THE_REQUEST)
        void failsTheSuccessorWithoutCallingTheAuthority_whenThePredecessorCanNoLongerBeReplaced(
                Consumer<Certificate> changeSinceTheRequest) {
            // given
            UUID predecessorUuid = prepareCertificateForRenewal();
            changeCertificate(predecessorUuid, changeSinceTheRequest);
            UUID successorUuid = certificate.getUuid();
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining("The certificate to replace is");
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
            verifyRenewCalls(0);
            assertRefusalRecordedOnPredecessor(predecessorUuid, successorUuid, CertificateEvent.RENEW);
            assertThat(certificateRelationRepository.findAll())
                    .noneMatch(relation -> successorUuid.equals(relation.getId().getSuccessorCertificateUuid()));
        }

        @Test
        void throwsWithoutTheCause_whenClaimingTheSuccessorFailsUnexpectedly() {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            var internalDetail = "internal db detail";
            doThrow(new RuntimeException(internalDetail))
                    .when(certificateEventHistoryService)
                    .addEventHistory(eq(successorUuid), any(), any(), any(), anyString());
            var request = ClientCertificateRenewRequestDto.builder().build();

            // when
            ThrowingCallable renew = () -> clientOperationInternalService
                    .renewCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(renew)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(successorUuid.toString())
                    .hasMessageNotContaining(internalDetail);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.REQUESTED);
            verifyRenewCalls(0);
        }
    }

    // ── RekeyCertificateAction ────────────────────────────────────────────────

    @Nested
    class RekeyCertificateAction {

        @Test
        void keepsRuntimeCauseOutOfHistoryAndError_whenLocalUpdateFailsAfterAcceptance() throws Exception {
            // given — the connector rekeys synchronously, then recording the issued successor fails
            prepareCertificateForRenewal();
            String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                            .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
            doThrow(new RuntimeException("internal db detail"))
                    .when(certificateService)
                    .issueRequestedCertificate(any(), any(), any(), any());
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
            UUID successorUuid = certificate.getUuid();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(
                            "Connector accepted rekey but local update failed for certificate " + successorUuid)
                    .hasMessageNotContaining("internal db detail");
            assertFailedHistory(CertificateEvent.REKEY,
                    "Connector accepted rekey but local update failed: internal error");
        }

        @Test
        void refusesTheSuccessor_whenTheAuthorityReturnsAnotherTypeThanRequested() throws Exception {
            // given
            prepareCertificateForRenewal();
            var returnedType = CertificateType.SSH;
            stubRenewalReturningX509ContentLabelled(returnedType);
            ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
            UUID successorUuid = certificate.getUuid();
            var refusal = "The authority returned a certificate of type %s where %s was requested"
                    .formatted(returnedType.getLabel(), CertificateType.X509.getLabel());

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey).isInstanceOf(CertificateOperationException.class).hasMessageContaining(refusal);
            assertFailedHistory(CertificateEvent.REKEY, "Connector accepted rekey but local update failed: " + refusal);
            assertPendingWithoutContent(successorUuid);
        }

        @Test
        void doesNotLogConnectorText_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(rekey);

            // then
            assertThat(logged).isNotEmpty().noneMatch(line -> line.contains(connectorEcho));
        }

        @Test
        void throwsWithoutConnectorText_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(successorUuid.toString())
                    .hasMessageNotContaining(connectorEcho);
        }

        @Test
        void keepsConnectorTextInHistory_whenTheAuthorityRefuses() {
            // given
            var connectorEcho = "connector-echo-7f3a";
            prepareCertificateForRenewal();
            stubRenewEndpointRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey).isInstanceOf(CertificateOperationException.class);
            assertThat(certificateEventHistoryRepository.findAll()).anySatisfy(h -> {
                assertThat(h.getEvent()).isEqualTo(CertificateEvent.REKEY);
                assertThat(h.getStatus()).isEqualTo(CertificateEventStatus.FAILED);
                assertThat(h.getMessage()).contains(connectorEcho);
            });
        }

        @Test
        void doesNotLogConnectorText_whenTheLocationRefusesTheRemoval() throws Exception {
            // given
            var connectorEcho = "connector-echo-7f3a";
            UUID predecessorUuid = prepareCertificateForRenewal();
            placeOnLocation(predecessorUuid, "rekey-location");
            stubRenewEndpointAccepting();
            stubLocationRemovalRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();
            request.setReplaceInLocations(true);

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);
            List<String> logged = captureServiceLogsDuring(rekey);

            // then
            assertThat(logged).isNotEmpty().noneMatch(line -> line.contains(connectorEcho));
        }

        @Test
        void throwsWithoutConnectorText_whenTheLocationRefusesTheRemoval() throws Exception {
            // given
            var connectorEcho = "connector-echo-7f3a";
            UUID predecessorUuid = prepareCertificateForRenewal();
            placeOnLocation(predecessorUuid, "rekey-location");
            stubRenewEndpointAccepting();
            stubLocationRemovalRefusing(connectorEcho);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();
            request.setReplaceInLocations(true);

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining("during rekey operation")
                    .hasMessageNotContaining(connectorEcho);
        }

        @Test
        void callsTheAuthorityOnce_whenTheActionIsDeliveredTwiceAtOnce() throws Exception {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            stubAccepted(RENEW_PATH);
            var request = new ClientCertificateRekeyRequestDto();
            var deliveries = 2;

            // when
            ConcurrentCalls.callTogether(deliveries, () -> {
                clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true);
                return null;
            });

            // then
            verifyRenewCalls(1);
        }

        @Test
        void skipsWithoutCallingTheAuthority_whenTheSuccessorIsAlreadyClaimed() {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            var claimedByAnotherDelivery = CertificateState.PENDING_ISSUE;
            certificate.setState(claimedByAnotherDelivery);
            certificateRepository.save(certificate);
            var request = new ClientCertificateRekeyRequestDto();

            // when
            Throwable thrown = catchThrowable(
                    () -> clientOperationInternalService.rekeyCertificateAction(successorUuid, request, true));

            // then
            assertThat(thrown).isNull();
            verifyRenewCalls(0);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(claimedByAnotherDelivery);
        }

        @ParameterizedTest
        @MethodSource(PREDECESSOR_CHANGES_SINCE_THE_REQUEST)
        void failsTheSuccessorWithoutCallingTheAuthority_whenThePredecessorCanNoLongerBeReplaced(
                Consumer<Certificate> changeSinceTheRequest) {
            // given
            UUID predecessorUuid = prepareCertificateForRenewal();
            changeCertificate(predecessorUuid, changeSinceTheRequest);
            UUID successorUuid = certificate.getUuid();
            var request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining("The certificate to replace is");
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
            verifyRenewCalls(0);
            assertRefusalRecordedOnPredecessor(predecessorUuid, successorUuid, CertificateEvent.REKEY);
            assertThat(certificateRelationRepository.findAll())
                    .noneMatch(relation -> successorUuid.equals(relation.getId().getSuccessorCertificateUuid()));
        }

        @Test
        void throwsWithoutTheCause_whenClaimingTheSuccessorFailsUnexpectedly() {
            // given
            prepareCertificateForRenewal();
            UUID successorUuid = certificate.getUuid();
            var internalDetail = "internal db detail";
            doThrow(new RuntimeException(internalDetail))
                    .when(certificateEventHistoryService)
                    .addEventHistory(eq(successorUuid), any(), any(), any(), anyString());
            var request = new ClientCertificateRekeyRequestDto();

            // when
            ThrowingCallable rekey = () -> clientOperationInternalService
                    .rekeyCertificateAction(successorUuid, request, true);

            // then
            assertThatThrownBy(rekey)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageContaining(successorUuid.toString())
                    .hasMessageNotContaining(internalDetail);
            assertThat(certificateRepository.findByUuid(successorUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.REQUESTED);
            verifyRenewCalls(0);
        }
    }

    // ── IssueCertificateAction ────────────────────────────────────────────────

    @Nested
    class IssueCertificateAction {

        @Test
        void pushesToALocationLinkedAfterTheClaim() throws Exception {
            // given — a pending certificate can be linked to a location at any time before it is issued
            UUID certUuid = prepareCertificateForIssuance();
            String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                            .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
            mockServer
                    .stubFor(WireMock
                            .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push"))
                            .willReturn(WireMock.okJson("{\"withKey\": true}")));
            doAnswer(inv -> {
                placeOnLocation(certUuid, "linked-after-claim");
                return inv.callRealMethod();
            }).when(certificateService).issueRequestedCertificate(any(), any(), any(), any());

            // when
            clientOperationInternalService.issueCertificateAction(certUuid, true);

            // then
            mockServer
                    .verify(1, WireMock
                            .postRequestedFor(
                                    WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push")));
        }

        @Test
        void failsTheCertificateWithoutConnectorText_whenTheLocationRejectsCleaningItUp() {
            // given
            var locationEcho = "location-echo-4c1d";
            UUID certificateUuid = prepareCertificateForIssuance();
            placeOnLocation(certificateUuid, "failed-issue-location");
            mockServer
                    .stubFor(WireMock
                            .post(WireMock
                                    .urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                            .willReturn(WireMock.jsonResponse("{\"message\": \"refused: authority refusal\"}", 400)));
            stubLocationRemovalRejecting(locationEcho);

            // when
            ThrowingCallable issue = () -> clientOperationInternalService.issueCertificateAction(certificateUuid, true);

            // then
            assertThatThrownBy(issue)
                    .isInstanceOf(CertificateOperationException.class)
                    .hasMessageNotContaining(locationEcho);
            assertThat(certificateRepository.findByUuid(certificateUuid).orElseThrow().getState())
                    .isEqualTo(CertificateState.FAILED);
        }
    }

    // ── RaProfileWithoutAuthority ─────────────────────────────────────────────

    @Nested
    class RaProfileWithoutAuthority {

        private SecuredParentUUID deletedAuthorityUuid;

        @BeforeEach
        void forceDeleteTheAuthorityOfTheRaProfile() throws Exception {
            deletedAuthorityUuid = authorityInstanceReference.getSecuredParentUuid();
            mockServer.stubFor(WireMock.delete(WireMock.anyUrl()).willReturn(WireMock.noContent()));

            List<BulkActionMessageDto> failures = authorityInstanceService
                    .forceDeleteAuthorityInstance(List.of(authorityInstanceReference.getSecuredUuid()));

            assertThat(failures).isEmpty();
            assertThat(raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow())
                    .returns(true, RaProfile::getEnabled)
                    .returns(null, RaProfile::getAuthorityInstanceReferenceUuid);
            mockServer.resetRequests();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("attributeOperations")
        void refusesWithoutCallingTheConnector_whenThePathNamesTheDeletedAuthority(String operation,
                AuthorityScopedOperation call) {
            // given
            var raProfileUuid = raProfile.getSecuredUuid();

            // when
            ThrowingCallable callOperation = () -> call
                    .call(clientOperationService, deletedAuthorityUuid, raProfileUuid, null);

            // then
            assertThatThrownBy(callOperation).isInstanceOf(ValidationException.class);
            mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("attributeOperations")
        void refusesWithoutCallingTheConnector_whenThePathNamesAnotherAuthority(String operation,
                AuthorityScopedOperation call) {
            // given
            var existingAuthorityUuid = anotherAuthorityUuid();
            var raProfileUuid = raProfile.getSecuredUuid();

            // when
            ThrowingCallable callOperation = () -> call
                    .call(clientOperationService, existingAuthorityUuid, raProfileUuid, null);

            // then
            assertThatThrownBy(callOperation).isInstanceOf(ValidationException.class);
            mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("attributeOperations")
        void throwsNotFound_whenTheRaProfileIsDisabled(String operation, AuthorityScopedOperation call) {
            // given
            var disabledRaProfile = raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
            disabledRaProfile.setEnabled(false);
            var raProfileUuid = raProfileRepository.save(disabledRaProfile).getSecuredUuid();

            // when
            ThrowingCallable callOperation = () -> call
                    .call(clientOperationService, deletedAuthorityUuid, raProfileUuid, null);

            // then
            assertThatThrownBy(callOperation).isInstanceOf(NotFoundException.class);
            mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> attributeOperations() {
            return Stream
                    .of(operation("list issue attributes",
                            (service, authority, profile, certificateUuid) -> service
                                    .listIssueCertificateAttributes(authority, profile)),
                            operation("list renew attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .listRenewCertificateAttributes(authority, profile)),
                            operation("list revoke attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .listRevokeCertificateAttributes(authority, profile)),
                            operation("list register attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .listRegisterCertificateAttributes(authority, profile)),
                            operation("list identify attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .listIdentifyCertificateAttributes(authority, profile)),
                            operation("validate issue attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .validateIssueCertificateAttributes(authority, profile, List.of())),
                            operation("validate revoke attributes",
                                    (service, authority, profile, certificateUuid) -> service
                                            .validateRevokeCertificateAttributes(authority, profile, List.of())));
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Records the session of the EntityManager bound when the call starts, then lets the real method run. */
    private Answer<Object> recordingTheBoundSessionIn(AtomicReference<SessionImplementor> session) {
        return invocation -> {
            var bound = (EntityManagerHolder) TransactionSynchronizationManager.getResource(entityManagerFactory);
            session.set(bound.getEntityManager().unwrap(SessionImplementor.class));
            return invocation.callRealMethod();
        };
    }

    /** Whether the captured session holds a pooled connection while the authority's answer is held back. */
    private boolean isSessionConnectedWhileTheAuthorityAnswers(AtomicReference<SessionImplementor> session,
            Callable<?> call) throws Exception {
        CountDownLatch release = responseGate.hold();
        try (ExecutorService caller = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> answered = caller.submit(call);
            boolean connected;
            try {
                responseGate.awaitHeld();
                connected = session.get().getJdbcCoordinator().getLogicalConnection().isPhysicallyConnected();
            } finally {
                release.countDown();
            }
            answered.get(10, TimeUnit.SECONDS);
            return connected;
        }
    }

    /**
     * Runs one revoke action and, while the authority's answer is held back, revokes the certificate as a concurrent
     * action that finished first would.
     */
    private void revokeWhileAConcurrentActionRevokesFirst() throws Exception {
        ClientCertificateRevocationDto request = new ClientCertificateRevocationDto();
        request.setAttributes(List.of());
        revokeWhileAConcurrentActionRevokesFirst(request);
    }

    private void revokeWhileAConcurrentActionRevokesFirst(ClientCertificateRevocationDto request) throws Exception {
        revokeWhileAConcurrentActionFinishesFirst(request,
                revokedConcurrently -> revokedConcurrently.setState(CertificateState.REVOKED));
    }

    /**
     * Runs one revoke action and, while the authority's answer is held back, leaves the certificate awaiting revocation
     * as a concurrent action whose authority answered 202 first would.
     */
    private void revokeWhileAConcurrentActionIsAcceptedFirst(ClientCertificateRevocationDto request,
            boolean concurrentActionDestroysTheKey) throws Exception {
        revokeWhileAConcurrentActionFinishesFirst(request, acceptedConcurrently -> {
            acceptedConcurrently.setState(CertificateState.PENDING_REVOKE);
            acceptedConcurrently.setPendingRevokeDestroyKey(concurrentActionDestroysTheKey);
        });
    }

    private void revokeWhileAConcurrentActionFinishesFirst(ClientCertificateRevocationDto request,
            Consumer<Certificate> concurrentAction) throws Exception {
        String revokePath = "/v2/authorityProvider/authorities/[^/]+/certificates/revoke";
        CountDownLatch release = responseGate.hold();
        try (ExecutorService revoker = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> revoke = revoker.submit(() -> {
                clientOperationInternalService.revokeCertificateAction(certificate.getUuid(), request, true);
                return null;
            });
            await()
                    .atMost(5, TimeUnit.SECONDS)
                    .until(() -> mockServer
                            .countRequestsMatching(
                                    WireMock.postRequestedFor(WireMock.urlPathMatching(revokePath)).build())
                            .getCount() == 1);
            Certificate concurrentlyChanged = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
            concurrentAction.accept(concurrentlyChanged);
            certificateRepository.save(concurrentlyChanged);
            release.countDown();
            revoke.get(10, TimeUnit.SECONDS);
        }
    }

    private static Stream<Arguments> protocolEnrollments() {
        return Stream
                .of(Arguments
                        .of(named("issue through ACME", CertificateOperation.ENROLL_ACME),
                                issueThrough(CertificateProtocolInfo.Acme(UUID.randomUUID(), UUID.randomUUID()))),
                        Arguments
                                .of(named("issue through SCEP", CertificateOperation.ENROLL_SCEP),
                                        issueThrough(CertificateProtocolInfo.Scep(UUID.randomUUID()))),
                        Arguments
                                .of(named("issue through CMP", CertificateOperation.ENROLL_CMP),
                                        issueThrough(CertificateProtocolInfo.Cmp(UUID.randomUUID()))),
                        Arguments
                                .of(named("issue through EST", CertificateOperation.ENROLL_EST),
                                        issueThrough(CertificateProtocolInfo.est(UUID.randomUUID()))),
                        Arguments
                                .of(named("request submitted through SCEP", CertificateOperation.ENROLL_SCEP),
                                        (OperationOnACertificate) test -> test.clientOperationInternalService
                                                .submitCertificateRequest(new ClientCertificateRequestDto(),
                                                        CertificateProtocolInfo.Scep(UUID.randomUUID()))),
                        Arguments
                                .of(named("renewal through EST", CertificateOperation.ENROLL_EST),
                                        (OperationOnACertificate) test -> test.clientOperationInternalService
                                                .renewCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        new ClientCertificateRenewRequestDto(),
                                                        CertificateProtocolInfo.est(UUID.randomUUID()), null)),
                        Arguments
                                .of(named("rekey through EST", CertificateOperation.ENROLL_EST),
                                        (OperationOnACertificate) test -> test.clientOperationInternalService
                                                .rekeyCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        new ClientCertificateRekeyRequestDto(),
                                                        CertificateProtocolInfo.est(UUID.randomUUID()), null)),
                        Arguments
                                .of(named("direct check for CMP", CertificateOperation.ENROLL_CMP),
                                        (OperationOnACertificate) test -> test.clientOperationInternalService
                                                .requireEnrollmentSupport(CertificateType.X509,
                                                        CertificateProtocol.CMP)));
    }

    private static OperationOnACertificate issueThrough(CertificateProtocolInfo protocolInfo) {
        return test -> test.clientOperationInternalService
                .issueCertificate(test.authorityInstanceReference.getSecuredParentUuid(),
                        test.raProfile.getSecuredUuid(), test.issueRequest(), protocolInfo);
    }

    private static Stream<Arguments> operationsOnACertificate() {
        return Stream
                .of(Arguments
                        .of(CertificateOperation.REVOKE,
                                (OperationOnACertificate) test -> test.clientOperationService
                                        .revokeCertificate(test.authorityInstanceReference.getSecuredParentUuid(),
                                                test.raProfile.getSecuredUuid(), test.certificate.getUuid().toString(),
                                                new ClientCertificateRevocationDto())),
                        Arguments
                                .of(CertificateOperation.RENEW,
                                        (OperationOnACertificate) test -> test.clientOperationService
                                                .renewCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        new ClientCertificateRenewRequestDto())),
                        Arguments
                                .of(CertificateOperation.REKEY,
                                        (OperationOnACertificate) test -> test.clientOperationService
                                                .rekeyCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        new ClientCertificateRekeyRequestDto())),
                        Arguments
                                .of(named("renewal replacing in locations", CertificateOperation.PUSH_TO_LOCATION),
                                        (OperationOnACertificate) test -> test.clientOperationService
                                                .renewCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        createRenewalRequestReplacingInLocations())),
                        Arguments
                                .of(named("rekey replacing in locations", CertificateOperation.PUSH_TO_LOCATION),
                                        (OperationOnACertificate) test -> test.clientOperationService
                                                .rekeyCertificate(
                                                        test.authorityInstanceReference.getSecuredParentUuid(),
                                                        test.raProfile.getSecuredUuid(),
                                                        test.certificate.getUuid().toString(),
                                                        createRekeyRequestReplacingInLocations())));
    }

    private static ClientCertificateRekeyRequestDto createRekeyRequestReplacingInLocations() {
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setReplaceInLocations(true);
        return request;
    }

    private static ClientCertificateRenewRequestDto createRenewalRequestReplacingInLocations() {
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setReplaceInLocations(true);
        return request;
    }

    @FunctionalInterface
    private interface OperationOnACertificate {
        void run(ClientOperationServiceV2ITest test) throws Exception;
    }

    private void stubRenewalReturningX509ContentLabelled(CertificateType statedType) throws Exception {
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock
                                .okJson("{ \"certificateData\": \"%s\", \"certificateType\": \"%s\" }"
                                        .formatted(certificateData, statedType.getCode()))));
    }

    private void assertPendingWithoutContent(UUID certificateUuid) {
        Certificate reloaded = certificateRepository.findByUuid(certificateUuid).orElseThrow();
        assertThat(reloaded.getState()).isEqualTo(CertificateState.PENDING_ISSUE);
        CertificateContent stored = reloaded.getCertificateContent();
        assertThat(stored == null ? null : stored.getContent()).isNull();
    }

    private void storeAsCurrentCertificate(KeyPair holderKeys, String subjectDn) throws Exception {
        KeyPair issuerKeys = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        X509Certificate issuer = CertificateGeneratorHelper.generateCACertificate(issuerKeys, subjectDn + "-issuer");
        X509Certificate current = CertificateGeneratorHelper
                .generateEndEntityCertificate(issuerKeys, issuer, holderKeys, subjectDn, null);
        CertificateContent content = certificateContentRepository
                .save(aCertificateContent()
                        .withContent(Base64.getEncoder().encodeToString(current.getEncoded()))
                        .build());
        certificate.setCertificateContent(content);
        certificate.setHybridCertificate(false);
        certificate.setAltKeyUuid(null);
        certificateRepository.save(certificate);
    }

    private static String generatePkcs10(KeyPair keys, String subjectDn) throws Exception {
        return CertificateGeneratorHelper
                .generateCsrBase64Der(keys.getPrivate(), keys.getPublic(), subjectDn, "SHA256withRSA");
    }

    private CertificateRequestFormat loadStoredRequestFormat(ClientCertificateDataResponseDto response)
            throws Exception {
        return certificateExternalService
                .getCertificate(SecuredUUID.fromString(response.getUuid()))
                .getCertificateRequest()
                .getCertificateRequestFormat();
    }

    private static Stream<Arguments> connectorCancelAnswers() {
        return Stream
                .of(Arguments
                        .of(named("204 cancelled", WireMock.aResponse().withStatus(204)), CancelConfirmation.CANCELLED),
                        Arguments
                                .of(named("404 not tracked", WireMock.aResponse().withStatus(404)),
                                        CancelConfirmation.NOT_TRACKED),
                        Arguments
                                .of(named("500 server error", WireMock.aResponse().withStatus(500)),
                                        CancelConfirmation.UNCONFIRMED),
                        Arguments
                                .of(named("connection reset",
                                        WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)),
                                        CancelConfirmation.UNCONFIRMED),
                        Arguments
                                .of(named("302 redirect",
                                        WireMock.aResponse().withStatus(302).withHeader("Location", REDIRECT_TARGET)),
                                        CancelConfirmation.UNCONFIRMED),
                        Arguments
                                .of(named("307 redirect",
                                        WireMock.aResponse().withStatus(307).withHeader("Location", REDIRECT_TARGET)),
                                        CancelConfirmation.UNCONFIRMED));
    }

    private void failNextRequestCheck(String providerDetail) throws NotFoundException {
        var failure = new ComplianceCheckResultDto();
        failure.setStatus(ComplianceStatus.FAILED);
        failure.setMessage(providerDetail);
        doReturn(failure)
                .doCallRealMethod()
                .when(complianceService)
                .getComplianceCheckResult(eq(Resource.CERTIFICATE_REQUEST), any());
    }

    private ApprovalProfileVersion createApprovalProfileVersion() throws Exception {
        ApprovalStepRequestDto step = new ApprovalStepRequestDto();
        step.setOrder(1);
        step.setUserUuid(UUID.randomUUID());
        step.setRequiredApprovals(1);
        ApprovalProfileRequestDto profile = new ApprovalProfileRequestDto();
        profile.setName("certificate approval");
        profile.setEnabled(true);
        profile.getApprovalSteps().add(step);
        return approvalProfileService.createApprovalProfile(profile).getTheLatestApprovalProfileVersion();
    }

    /** A certificate action as the listener receives it before any approval. */
    private static ActionMessage createActionMessage(ResourceAction action, UUID certificateUuid) {
        ActionMessage message = new ActionMessage();
        message.setResource(Resource.CERTIFICATE);
        message.setResourceAction(action);
        message.setResourceUuid(certificateUuid);
        message.setUserUuid(UUID.randomUUID());
        return message;
    }

    private List<Approval> readApprovalsOf(UUID certificateUuid) {
        return approvalRepository
                .findAll()
                .stream()
                .filter(approval -> approval.getObjectUuid().equals(certificateUuid))
                .toList();
    }

    /** What the client operation service and the location service it drives log while the call runs. */
    private static List<String> captureServiceLogsDuring(ThrowingCallable call) {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        List<ch.qos.logback.classic.Logger> serviceLoggers = Stream
                .of(ClientOperationServiceImpl.class, LocationServiceImpl.class)
                .map(service -> (ch.qos.logback.classic.Logger) LoggerFactory.getLogger(service))
                .toList();
        serviceLoggers.forEach(serviceLogger -> serviceLogger.addAppender(appender));
        try {
            catchThrowable(call);
        } finally {
            serviceLoggers.forEach(serviceLogger -> serviceLogger.detachAppender(appender));
        }
        return appender.list
                .stream()
                .map(event -> event.getFormattedMessage() + (event.getThrowableProxy() == null
                        ? ""
                        : ThrowableProxyUtil.asString(event.getThrowableProxy())))
                .toList();
    }

    private void stubLocationRemovalRejecting(String connectorText) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.jsonResponse("[\"rejected: " + connectorText + "\"]", 422)));
    }

    private static Stream<Arguments> predecessorChangesSinceTheRequest() {
        return Stream
                .of(Arguments
                        .of(named("revoked",
                                (Consumer<Certificate>) predecessor -> predecessor.setState(CertificateState.REVOKED))),
                        Arguments
                                .of(named("archived",
                                        (Consumer<Certificate>) predecessor -> predecessor.setArchived(true))));
    }

    private void changeCertificate(UUID certificateUuid, Consumer<Certificate> change) {
        Certificate stored = certificateRepository.findByUuid(certificateUuid).orElseThrow();
        change.accept(stored);
        certificateRepository.save(stored);
    }

    private void assertRefusalRecordedOnPredecessor(UUID predecessorUuid, UUID successorUuid, CertificateEvent event) {
        Certificate predecessor = certificateRepository.findByUuid(predecessorUuid).orElseThrow();
        assertThat(certificateEventHistoryRepository.findByCertificateOrderByCreatedDesc(predecessor))
                .filteredOn(entry -> entry.getEvent() == event)
                .singleElement()
                .satisfies(entry -> {
                    assertThat(entry.getStatus()).isEqualTo(CertificateEventStatus.FAILED);
                    assertThat(entry.getMessage()).startsWith("The certificate to replace is");
                    assertThat(entry.getAdditionalInformation()).contains(successorUuid.toString());
                });
    }

    private void stubAccepted(String connectorPath) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(connectorPath))
                        .willReturn(WireMock.aResponse().withStatus(202)));
    }

    private void verifyRenewCalls(int expected) {
        mockServer.verify(expected, WireMock.postRequestedFor(WireMock.urlPathMatching(RENEW_PATH)));
    }

    private void stubRenewEndpointAccepting() throws Exception {
        String certificateData = Base64.getEncoder().encodeToString(x509Cert.getEncoded());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.okJson("{ \"certificateData\": \"" + certificateData + "\" }")));
    }

    private void stubLocationRemovalAccepting() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));
    }

    private void stubLocationPushRefusing(String connectorText) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(LOCATION_PUSH_PATH))
                        .willReturn(WireMock.jsonResponse("{\"message\": \"refused: " + connectorText + "\"}", 400)));
    }

    private void stubLocationRemovalRefusing(String connectorText) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.jsonResponse("{\"message\": \"refused: " + connectorText + "\"}", 400)));
    }

    private void stubRenewEndpointRefusing(String connectorText) {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v2/authorityProvider/authorities/[^/]+/certificates/renew"))
                        .willReturn(WireMock.jsonResponse("{\"message\": \"refused: " + connectorText + "\"}", 400)));
    }
}
