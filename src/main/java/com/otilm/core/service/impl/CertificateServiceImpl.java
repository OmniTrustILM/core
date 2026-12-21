package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.CertificateResponseDto;
import com.otilm.api.model.client.certificate.CertificateSearchRequestDto;
import com.otilm.api.model.client.certificate.CertificateUpdateObjectsDto;
import com.otilm.api.model.client.certificate.LocationsResponseDto;
import com.otilm.api.model.client.certificate.MultipleCertificateObjectUpdateDto;
import com.otilm.api.model.client.certificate.RemoveCertificateDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.certificate.UploadCertificateRequestDto;
import com.otilm.api.model.client.dashboard.StatisticsDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.UuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceCertificateContentData;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceObjectContentData;
import com.otilm.api.model.common.events.data.InternalNotificationEventData;
import com.otilm.api.model.connector.v3.certificate.X509RequestContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateChainDownloadResponseDto;
import com.otilm.api.model.core.certificate.CertificateChainResponseDto;
import com.otilm.api.model.core.certificate.CertificateComplianceResultDto;
import com.otilm.api.model.core.certificate.CertificateContentDto;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateDownloadResponseDto;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateFormat;
import com.otilm.api.model.core.certificate.CertificateFormatEncoding;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateRegistrationDetailDto;
import com.otilm.api.model.core.certificate.CertificateRegistrationState;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateRelationsDto;
import com.otilm.api.model.core.certificate.CertificateRequestDetail;
import com.otilm.api.model.core.certificate.CertificateSimpleDto;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationResultDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.CvcTerminalType;
import com.otilm.api.model.core.certificate.FingerprintDto;
import com.otilm.api.model.core.certificate.group.GroupDto;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.compliance.v2.ComplianceCheckResultDto;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.location.LocationDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeColumnProjector;
import com.otilm.core.attribute.engine.AttributeContentPurpose;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeEngine.CustomAttributeContentFilter;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.ListingSortResolver;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.request.IssuanceDefinitionResolver;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.IssuedCertificateRefusedException;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.certificate.type.cvc.CvcAccessRights;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateLocation;
import com.otilm.core.dao.entity.CertificateProtocolAssociation;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRelationId;
import com.otilm.core.dao.entity.CertificateRenewalInfo_;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.Certificate_;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.GroupAssociation;
import com.otilm.core.dao.entity.Group_;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RaProfile_;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRenewalInfoRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.DiscoveryCertificateRepository;
import com.otilm.core.dao.repository.GroupAssociationRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.events.handlers.CertificateExpiringEventHandler;
import com.otilm.core.events.handlers.CertificateNotCompliantEventHandler;
import com.otilm.core.events.handlers.CertificateRenewalDueEventHandler;
import com.otilm.core.events.handlers.CertificateStatusChangedEventHandler;
import com.otilm.core.events.handlers.discovery.DiscoveredCertificateImport;
import com.otilm.core.events.transaction.CertificateValidationEvent;
import com.otilm.core.exception.UnsupportedAuthorityVersionException;
import com.otilm.core.mapper.certificate.SigningCertificateMapper;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.jms.producers.NotificationProducer;
import com.otilm.core.messaging.jms.producers.ValidationProducer;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.messaging.model.NotificationRecipient;
import com.otilm.core.messaging.model.ValidationMessage;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.request.CertificateRequestKeys;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningCertificate;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.ExternalAuthorizationProgrammatic;
import com.otilm.core.security.authz.ListingParent;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.AttributeResourceService;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ComplianceExternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.CrlService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.LocationExternalService;
import com.otilm.core.service.LocationInternalService;
import com.otilm.core.service.RaProfileCertificateRequestAttributeService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.TrustedCertificateInternalService;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.service.handler.KeystoreAvailability;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.handler.authority.lifecycle.CertificateStateMachine;
import com.otilm.core.service.renewal.RenewalEligibility;
import com.otilm.core.service.renewal.RenewalWindowWriter;
import com.otilm.core.service.trust.PlatformTrustManager;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.service.writer.CertificateRequestWriter;
import com.otilm.core.service.writer.CertificateValidationWriter;
import com.otilm.core.service.writer.ComplianceProfileAssociationWriter;
import com.otilm.core.service.writer.DiscoveryCertificateContentWriter;
import com.otilm.core.service.writer.PendingNotificationWriter;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.service.writer.est.EstProfileWriter;
import com.otilm.core.service.writer.registration.CertificateRegistrationAuthorizationWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.signing.SigningProfileCertificateUse;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.CertificateEligibilityUtil;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.KeySizeUtil;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SortOrderBuilder;
import com.otilm.core.util.X509ObjectToString;
import com.otilm.core.validation.certificate.ICertificateValidator;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.function.TriFunction;
import org.bouncycastle.asn1.x509.Extension;
import org.slf4j.MarkerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Lazy;
import org.springframework.data.domain.AuditorAware;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

@Service(Resource.Codes.CERTIFICATE)
@Transactional
@Slf4j
public class CertificateServiceImpl
        implements
            CertificateExternalService,
            CertificateInternalService,
            AttributeResourceService {

    /** Keeps each statement's bound UUIDs well below PostgreSQL's limit of 65,535 parameters. */
    private static final int DN_UPDATE_BATCH_SIZE = 10_000;
    private static final String UNDEFINED_CERTIFICATE_OBJECT_NAME = CertificateEventHistoryInternalService.UNDEFINED_OBJECT_NAME;

    private static final String NOT_ISSUED_SUFFIX = " (Not Issued)";
    private static final String USER_BOUND_HISTORY = "Certificate is currently used by some user";
    private static final String USER_BOUND_REFUSAL = "Certificate is used by some user.";
    private static final String DELETE_REFUSAL = "Could not delete certificate %s with UUID %s: %s";
    private static final String TRUSTED_CERTIFICATE_REFUSAL = "Certificate is trusted. Remove trust first.";
    private static final String DEPLOYMENT_TRUST_REFUSAL = "Certificate is trusted by the platform through the "
            + "deployment configuration.";
    private static final String DELETE_REFUSAL_TITLE = "Unable to delete certificate ";

    // The serial number, or "{commonName} (Not Issued)" for a certificate that has none yet
    private static final BiFunction<Root<Certificate>, CriteriaBuilder, Expression<String>> RESOURCE_OBJECT_NAME = (
            root, cb) -> cb
                    .coalesce(serialNumberOrNull(root, cb),
                            cb.concat(commonNameOrPlaceholder(root, cb), NOT_ISSUED_SUFFIX));

    // batch size will prevent bloating size of enqueued message and better utilize parallel processing
    // NOTE: improve handling of large batches vs many produced messages to queue
    @Value("${certificate.validation.batch-size:10}")
    private int validationBatchSize;

    @Value("${spring.jpa.properties.hibernate.jdbc.batch_size:500}")
    private int bulkDeleteBatchSize;

    @Value("${certificate.chain.max-depth:20}")
    private int certificateChainMaxDepth;

    private PlatformTransactionManager transactionManager;

    private CertificateRepository certificateRepository;
    private AcmeOrderRepository acmeOrderRepository;
    @PersistenceContext
    private EntityManager entityManager;
    private X509CertificateRepository x509CertificateRepository;
    private CvcCertificateRepository cvcCertificateRepository;
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private CertificateChainService chainService;

    private InventoryIssuerPathFinder issuerPathFinder;
    private CertificateValidationWriter validationWriter;
    private CertificateRequestRepository certificateRequestRepository;
    private RaProfileRepository raProfileRepository;
    private IssuanceDefinitionResolver issuanceDefinitionResolver;
    private RaProfileCertificateRequestAttributeService requestAttributeService;
    private CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository;
    private RaProfileInternalService raProfileService;
    private GroupAssociationRepository groupAssociationRepository;
    private CertificateRenewalInfoRepository renewalInfoRepository;
    private RenewalWindowWriter renewalWindowWriter;
    private CertificateContentRepository certificateContentRepository;
    private DiscoveryCertificateContentWriter discoveryCertificateContentWriter;
    private AuditorAware<String> auditorAware;
    private DiscoveryCertificateRepository discoveryCertificateRepository;
    private ComplianceInternalService complianceService;
    private ComplianceExternalService complianceExternalService;
    private CertificateEventHistoryInternalService certificateEventHistoryService;
    private LocationExternalService locationService;
    private LocationInternalService locationInternalService;
    private CryptographicKeyInternalService cryptographicKeyService;
    private AuthorizationEnforcer authorizationEnforcer;
    private ResourceInternalService resourceService;
    private EventProducer eventProducer;
    private NotificationProducer notificationProducer;
    private CrlService crlService;
    private ProtocolCertificateAssociationsRepository protocolCertificateAssociationsRepository;
    private CertificateRelationRepository certificateRelationRepository;
    private ScepProfileRepository scepProfileRepository;
    private CmpProfileRepository cmpProfileRepository;
    private EstProfileWriter estProfileWriter;
    private SigningProfileVersionRepository signingProfileVersionRepository;

    private AttributeEngine attributeEngine;
    private AttributeColumnProjector attributeColumnProjector;

    private ListingSortResolver listingSortResolver;
    private ExtendedAttributeService extendedAttributeService;
    private ResourceObjectAssociationService objectAssociationService;
    private CertificateProtocolAssociationRepository certificateProtocolAssociationRepository;
    private ApplicationEventPublisher applicationEventPublisher;
    private TrustedCertificateRepository trustedCertificateRepository;
    private PlatformTrustManager platformTrustManager;
    private TrustedCertificateInternalService trustedCertificateInternalService;
    private TrustedCertificateWriter trustedCertificateWriter;
    private ValidationProducer validationProducer;
    private AuthenticationCache authenticationCache;
    private CertificateUploadService certificateUploadService;
    private CertificateStateMachine stateMachine;
    private AuthorityProviderAdapterFactory adapterFactory;

    /**
     * A map that contains ICertificateValidator implementations mapped to their corresponding certificate type code
     */
    private Map<String, ICertificateValidator> certificateValidatorMap;

    @Autowired
    public void setAdapterFactory(AuthorityProviderAdapterFactory adapterFactory) {
        this.adapterFactory = adapterFactory;
    }

    private CommentInternalService commentService;
    private ComplianceProfileAssociationWriter complianceProfileAssociationWriter;
    private CertificateRequestWriter certificateRequestWriter;
    private PendingNotificationWriter pendingNotificationWriter;

    @Autowired
    public void setPendingNotificationWriter(PendingNotificationWriter pendingNotificationWriter) {
        this.pendingNotificationWriter = pendingNotificationWriter;
    }

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setComplianceProfileAssociationWriter(
            ComplianceProfileAssociationWriter complianceProfileAssociationWriter) {
        this.complianceProfileAssociationWriter = complianceProfileAssociationWriter;
    }

    @Autowired
    public void setCertificateRequestWriter(CertificateRequestWriter certificateRequestWriter) {
        this.certificateRequestWriter = certificateRequestWriter;
    }

    @Autowired
    @Lazy
    public void setCertificateUploadService(CertificateUploadService certificateUploadService) {
        this.certificateUploadService = certificateUploadService;
    }

    @Autowired
    public void setValidationProducer(ValidationProducer validationProducer) {
        this.validationProducer = validationProducer;
    }

    @Autowired
    public void setGroupAssociationRepository(GroupAssociationRepository groupAssociationRepository) {
        this.groupAssociationRepository = groupAssociationRepository;
    }

    @Autowired
    public void setRenewalInfoRepository(CertificateRenewalInfoRepository renewalInfoRepository) {
        this.renewalInfoRepository = renewalInfoRepository;
    }

    @Autowired
    public void setAcmeOrderRepository(AcmeOrderRepository acmeOrderRepository) {
        this.acmeOrderRepository = acmeOrderRepository;
    }

    @Autowired
    public void setRenewalWindowWriter(RenewalWindowWriter renewalWindowWriter) {
        this.renewalWindowWriter = renewalWindowWriter;
    }

    @Autowired
    public void setRegistrationAuthorizationRepository(
            CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository) {
        this.registrationAuthorizationRepository = registrationAuthorizationRepository;
    }

    private CertificateRegistrationAuthorizationWriter registrationAuthorizationWriter;

    @Autowired
    public void setRegistrationAuthorizationWriter(
            CertificateRegistrationAuthorizationWriter registrationAuthorizationWriter) {
        this.registrationAuthorizationWriter = registrationAuthorizationWriter;
    }

    @Autowired
    public void setCmpProfileRepository(CmpProfileRepository cmpProfileRepository) {
        this.cmpProfileRepository = cmpProfileRepository;
    }

    @Autowired
    public void setScepProfileRepository(ScepProfileRepository scepProfileRepository) {
        this.scepProfileRepository = scepProfileRepository;
    }

    @Autowired
    public void setSigningProfileVersionRepository(SigningProfileVersionRepository signingProfileVersionRepository) {
        this.signingProfileVersionRepository = signingProfileVersionRepository;
    }

    @Autowired
    public void setEstProfileWriter(EstProfileWriter estProfileWriter) {
        this.estProfileWriter = estProfileWriter;
    }

    @Autowired
    public void setCertificateRelationRepository(CertificateRelationRepository certificateRelationRepository) {
        this.certificateRelationRepository = certificateRelationRepository;
    }

    @Autowired
    public void setProtocolCertificateAssociationsRepository(
            ProtocolCertificateAssociationsRepository protocolCertificateAssociationsRepository) {
        this.protocolCertificateAssociationsRepository = protocolCertificateAssociationsRepository;
    }

    @Lazy
    @Autowired
    public void setLocationService(LocationExternalService locationService) {
        this.locationService = locationService;
    }

    @Lazy
    @Autowired
    public void setLocationInternalService(LocationInternalService locationInternalService) {
        this.locationInternalService = locationInternalService;
    }

    @Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setAuthorityCertificateTypes(AuthorityCertificateTypes authorityCertificateTypes) {
        this.authorityCertificateTypes = authorityCertificateTypes;
    }

    @Autowired
    public void setTypeHandlerRegistry(CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    @Autowired
    public void setX509CertificateRepository(X509CertificateRepository x509CertificateRepository) {
        this.x509CertificateRepository = x509CertificateRepository;
    }

    @Autowired
    public void setCvcCertificateRepository(CvcCertificateRepository cvcCertificateRepository) {
        this.cvcCertificateRepository = cvcCertificateRepository;
    }

    @Autowired
    public void setIssuerPathFinder(InventoryIssuerPathFinder issuerPathFinder) {
        this.issuerPathFinder = issuerPathFinder;
    }

    @Autowired
    public void setChainService(CertificateChainService chainService) {
        this.chainService = chainService;
    }

    @Autowired
    public void setValidationWriter(CertificateValidationWriter validationWriter) {
        this.validationWriter = validationWriter;
    }

    @Autowired
    public void setCertificateRequestRepository(CertificateRequestRepository certificateRequestRepository) {
        this.certificateRequestRepository = certificateRequestRepository;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setIssuanceDefinitionResolver(IssuanceDefinitionResolver issuanceDefinitionResolver) {
        this.issuanceDefinitionResolver = issuanceDefinitionResolver;
    }

    @Autowired
    public void setRequestAttributeService(RaProfileCertificateRequestAttributeService requestAttributeService) {
        this.requestAttributeService = requestAttributeService;
    }

    @Autowired
    public void setRaProfileService(RaProfileInternalService raProfileService) {
        this.raProfileService = raProfileService;
    }

    @Autowired
    public void setCertificateContentRepository(CertificateContentRepository certificateContentRepository) {
        this.certificateContentRepository = certificateContentRepository;
    }

    @Autowired
    public void setDiscoveryCertificateContentWriter(
            DiscoveryCertificateContentWriter discoveryCertificateContentWriter) {
        this.discoveryCertificateContentWriter = discoveryCertificateContentWriter;
    }

    @Autowired
    public void setAuditorAware(AuditorAware<String> auditorAware) {
        this.auditorAware = auditorAware;
    }

    @Autowired
    public void setDiscoveryCertificateRepository(DiscoveryCertificateRepository discoveryCertificateRepository) {
        this.discoveryCertificateRepository = discoveryCertificateRepository;
    }

    @Autowired
    public void setComplianceService(ComplianceInternalService complianceService) {
        this.complianceService = complianceService;
    }

    @Autowired
    public void setComplianceExternalService(ComplianceExternalService complianceExternalService) {
        this.complianceExternalService = complianceExternalService;
    }

    @Autowired
    public void setCertificateEventHistoryService(
            CertificateEventHistoryInternalService certificateEventHistoryService) {
        this.certificateEventHistoryService = certificateEventHistoryService;
    }

    @Lazy
    @Autowired
    public void setCryptographicKeyInternalService(CryptographicKeyInternalService cryptographicKeyService) {
        this.cryptographicKeyService = cryptographicKeyService;
    }

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setResourceService(ResourceInternalService resourceService) {
        this.resourceService = resourceService;
    }

    @Autowired
    public void setEventProducer(EventProducer eventProducer) {
        this.eventProducer = eventProducer;
    }

    @Autowired
    public void setNotificationProducer(NotificationProducer notificationProducer) {
        this.notificationProducer = notificationProducer;
    }

    @Autowired
    public void setCertificateProtocolAssociationRepository(
            CertificateProtocolAssociationRepository certificateProtocolAssociationRepository) {
        this.certificateProtocolAssociationRepository = certificateProtocolAssociationRepository;
    }

    @Autowired
    public void setCrlService(CrlService crlService) {
        this.crlService = crlService;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setAttributeColumnProjector(AttributeColumnProjector attributeColumnProjector) {
        this.attributeColumnProjector = attributeColumnProjector;
    }

    @Autowired
    public void setListingSortResolver(ListingSortResolver listingSortResolver) {
        this.listingSortResolver = listingSortResolver;
    }

    @Autowired
    public void setExtendedAttributeService(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    @Autowired
    public void setObjectAssociationService(ResourceObjectAssociationService objectAssociationService) {
        this.objectAssociationService = objectAssociationService;
    }

    @Autowired
    public void setCertificateValidatorMap(Map<String, ICertificateValidator> certificateValidatorMap) {
        this.certificateValidatorMap = certificateValidatorMap;
    }

    @Autowired
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = applicationEventPublisher;
    }

    @Autowired
    public void setTrustedCertificateRepository(TrustedCertificateRepository trustedCertificateRepository) {
        this.trustedCertificateRepository = trustedCertificateRepository;
    }

    @Autowired
    public void setPlatformTrustManager(PlatformTrustManager platformTrustManager) {
        this.platformTrustManager = platformTrustManager;
    }

    // Lazy: the trusted certificate service uploads certificates through a path that leads back here.
    @Autowired
    @Lazy
    public void setTrustedCertificateInternalService(
            TrustedCertificateInternalService trustedCertificateInternalService) {
        this.trustedCertificateInternalService = trustedCertificateInternalService;
    }

    @Autowired
    public void setTrustedCertificateWriter(TrustedCertificateWriter trustedCertificateWriter) {
        this.trustedCertificateWriter = trustedCertificateWriter;
    }

    @Autowired
    public void setAuthenticationCache(AuthenticationCache authenticationCache) {
        this.authenticationCache = authenticationCache;
    }

    @Autowired
    public void setStateMachine(CertificateStateMachine stateMachine) {
        this.stateMachine = stateMachine;
    }

    private KeystoreAvailability keystoreAvailability;

    @Autowired
    public void setKeystoreAvailability(KeystoreAvailability keystoreAvailability) {
        this.keystoreAvailability = keystoreAvailability;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.MEMBERS)
    public CertificateResponseDto listCertificates(SecurityFilter filter, CertificateSearchRequestDto request) {
        setupSecurityFilter(filter);
        RequestValidatorHelper.revalidateSearchRequestDto(request);
        Pageable p = PageRequest.of(request.getPageNumber() - 1, request.getItemsPerPage());
        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = getAdditionalWhereClause(
                request.getFilters(), request.isIncludeArchived(), contentFilter);
        List<UUID> certificateUuids = certificateRepository
                .findUuidsUsingSecurityFilter(filter, additionalWhereClause, p,
                        (root, cb) -> cb.desc(root.get("created")),
                        listingSortResolver.resolve(Resource.CERTIFICATE, request.getSort(), contentFilter));

        // We use DTO projection instead of Hibernate entities for performance reasons.
        List<CertificateDto> certificates;
        if (certificateUuids.isEmpty()) {
            certificates = Collections.emptyList();
        } else {
            certificates = SortOrderBuilder
                    .rankBy(certificateUuids, certificateRepository.findCertificateDtosByUuidsIn(certificateUuids),
                            certificate -> UUID.fromString(certificate.getUuid()));
            List<GroupAssociation> groupAssociations = groupAssociationRepository
                    .findWithAssociationsByResourceAndObjectUuidIn(Resource.CERTIFICATE, certificateUuids);
            Map<String, List<GroupDto>> groupsByCert = groupAssociations
                    .stream()
                    .collect(Collectors
                            .groupingBy(ga -> ga.getObjectUuid().toString(),
                                    Collectors.mapping(ga -> ga.getGroup().mapToDto(), Collectors.toList())));
            Map<String, Date> renewalWindowStartByCert = renewalWindowStarts(certificateUuids);
            certificates.forEach(c -> {
                c.setCommonName(CertificateUtil.formatCommonName(c.getCommonName()));
                c.setDisplayName(c.getCommonName());
                c.setGroups(groupsByCert.getOrDefault(c.getUuid(), List.of()));
                c.setRenewalWindowStart(renewalWindowStartByCert.get(c.getUuid()));
            });
        }

        attributeColumnProjector
                .project(Resource.CERTIFICATE, request.getColumns(), certificates,
                        certificate -> AttributeColumnProjector.parseUuid(certificate.getUuid()), contentFilter);

        Long maxItems = certificateRepository.countUsingSecurityFilter(filter, additionalWhereClause);
        CertificateResponseDto responseDto = new CertificateResponseDto();
        responseDto.setCertificates(certificates);
        responseDto.setItemsPerPage(request.getItemsPerPage());
        responseDto.setPageNumber(request.getPageNumber());
        responseDto.setTotalItems(maxItems);
        responseDto.setTotalPages((int) Math.ceil((double) maxItems / request.getItemsPerPage()));

        return responseDto;
    }

    private static TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> getAdditionalWhereClause(
            List<SearchFilterRequestDto> filters, boolean includeArchived,
            Supplier<CustomAttributeContentFilter> contentFilterSource) {
        return (root, cb, cr) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(FilterPredicatesBuilder.getFiltersPredicate(cb, cr, root, filters, contentFilterSource));
            if (!includeArchived) {
                predicates.add(cb.isFalse(root.get(Certificate_.ARCHIVED)));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public CertificateDetail getCertificate(SecuredUUID uuid)
            throws NotFoundException, CertificateException, IOException {
        Certificate certificate = getCertificateEntityWithAssociations(uuid);
        Optional<CertificateTypeHandler> typeHandler = typeHandlerRegistry
                .find(certificate.getCertificateType().getCode());
        CertificateDetail dto = certificate
                .mapToDto(typeHandler
                        .map(CertificateTypeHandler::automaticRenewalOperations)
                        .orElseGet(() -> EnumSet.noneOf(CertificateOperation.class)));
        dto.setKeystoreAvailable(keystoreAvailability.of(certificate));
        typeHandler.ifPresent(handler -> handler.presentDetail(dto));
        typeHandlerRegistry.declareSupportedOperations(dto);
        dto.setTrust(trustedCertificateInternalService.trustOf(certificate.getUuid()).orElse(null));

        if (certificate.getComplianceResult() != null) {
            ComplianceCheckResultDto complianceCheckResult = complianceService
                    .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid(),
                            certificate.getComplianceResult());
            dto
                    .setNonCompliantRules(complianceCheckResult
                            .getFailedRules()
                            .stream()
                            .filter(rule -> rule.getConnectorUuid() != null)
                            .map(failedRule -> {
                                CertificateComplianceResultDto resultDto = new CertificateComplianceResultDto();
                                resultDto.setConnectorName(failedRule.getConnectorName());
                                resultDto.setRuleName(failedRule.getName());
                                resultDto.setRuleDescription(failedRule.getDescription());
                                resultDto.setStatus(failedRule.getStatus());
                                resultDto.setAttributes(failedRule.getAttributes());
                                return resultDto;
                            })
                            .toList());
        }
        if (dto.getCertificateRequest() != null) {
            setCertificateRequestAttributes(dto.getCertificateRequest(), certificate.getCertificateRequest());
        }
        // if has RA profile with authority and connector
        if (certificate.getRaProfile() != null && certificate.getRaProfile().getAuthorityInstanceReference() != null
                && certificate.getRaProfile().getAuthorityInstanceReference().getConnectorUuid() != null) {
            dto
                    .setIssueAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(certificate
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build()));
            dto
                    .setRevokeAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(certificate
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build()));
            dto
                    .setRegisterAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(certificate
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_REGISTER)
                                    .build()));
            dto
                    .setRenewAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(certificate
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_RENEW)
                                    .build()));
            dto
                    .setIdentifyAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(certificate
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_IDENTIFY)
                                    .build()));
        }
        // Registration request-attribute values are persisted without a connector under the null operation slot by
        // the register flow, and read here for every certificate so a registered placeholder that has no certificate
        // request still exposes them.
        dto
                .setRegistrationRequestAttributes(attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .build()));
        // TODO: originally showing only metadata from discovery resource, should it be like that?
        dto
                .setMetadata(attributeEngine
                        .getMappedMetadataContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .build()));
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid()));
        dto
                .setRelatedCertificates(certificate
                        .getSuccessorRelations()
                        .stream()
                        .map(r -> r.getSuccessorCertificate().mapToListDto())
                        .toList());
        // Read-only registration block, present only for pre-registered certificates (those with an authorization
        // row). A projection reads just the three non-secret fields, so the encrypted challenge column is never
        // pulled into memory on the common detail path.
        registrationAuthorizationRepository
                .findDetailByCertificateUuid(certificate.getUuid())
                .ifPresent(authorization -> {
                    CertificateRegistrationDetailDto registration = new CertificateRegistrationDetailDto();
                    registration.setState(toRegistrationDetailState(authorization.getState()));
                    registration.setExpiresAt(authorization.getExpiresAt());
                    registration.setFailedAttempts(authorization.getFailedAttempts());
                    dto.setRegistration(registration);
                });
        return dto;
    }

    /**
     * Maps the persisted registration state to its API enum. The switch is exhaustive over {@link RegistrationState},
     * so a future persisted value with no API counterpart is a compile error here rather than a runtime failure that
     * would break the whole certificate-detail response.
     */
    private static CertificateRegistrationState toRegistrationDetailState(RegistrationState state) {
        return switch (state) {
            case ACTIVE -> CertificateRegistrationState.ACTIVE;
            case EXPIRED -> CertificateRegistrationState.EXPIRED;
            case LOCKED -> CertificateRegistrationState.LOCKED;
            case CLOSED -> CertificateRegistrationState.CLOSED;
        };
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public Certificate getCertificateEntity(SecuredUUID uuid) throws NotFoundException {
        Certificate entity = certificateRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        raProfileService
                .evaluateCertificateRaProfilePermissions(uuid, SecuredParentUUID.fromUUID(entity.getRaProfileUuid()));

        return entity;
    }

    private Certificate getCertificateEntityWithAssociations(SecuredUUID uuid) throws NotFoundException {
        Certificate entity = certificateRepository
                .findWithAssociationsByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        raProfileService
                .evaluateCertificateRaProfilePermissions(uuid, SecuredParentUUID.fromUUID(entity.getRaProfileUuid()));

        return entity;
    }

    private Certificate getCertificateEntityWithChainAssociations(SecuredUUID uuid) throws NotFoundException {
        Certificate entity = certificateRepository
                .findChainWithAssociationsByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        raProfileService
                .evaluateCertificateRaProfilePermissions(uuid, SecuredParentUUID.fromUUID(entity.getRaProfileUuid()));
        return entity;
    }

    @Override
    // This method does not need security as it is used only by the internal services for certificate related operations
    public Certificate getCertificateEntityByFingerprint(String fingerprint) throws NotFoundException {
        return certificateRepository
                .findByFingerprint(fingerprint)
                .orElseThrow(() -> new NotFoundException(Certificate.class, fingerprint));
    }

    @Override
    public Certificate getCertificateEntityByIssuerDnNormalizedAndSerialNumber(String issuerDn, String serialNumber)
            throws NotFoundException {
        return x509CertificateRepository
                .findByIssuerDnNormalizedAndSerialNumber(issuerDn, serialNumber)
                .orElseThrow(() -> new NotFoundException(Certificate.class, issuerDn + " " + serialNumber));
    }

    @Override
    public Optional<Certificate> findCertificateEntityByUserUuid(UUID userUuid) {
        return certificateRepository.findByUserUuid(userUuid);
    }

    @Override
    public boolean checkCertificateExistsByFingerprint(String fingerprint) {
        try {
            return certificateRepository.findByFingerprint(fingerprint).isPresent();
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DELETE)
    public void deleteCertificate(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = getCertificateEntity(uuid);
        UUID certificateRequestUuid = certificate.getCertificateRequestUuid();
        String name = CertificateUtil.formatCommonName(certificate.getCommonName());
        if (certificate.getUserUuid() != null) {
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.DELETE,
                            CertificateEventStatus.FAILED, USER_BOUND_HISTORY, null);
            throw new ValidationException(DELETE_REFUSAL.formatted(name, certificate.getUuid(), USER_BOUND_REFUSAL));
        }
        // Checked before the location removals below, which reach connectors and cannot be rolled back.
        refuseDeleteWhileTrusted(certificate, name);
        refuseDeleteWhileSigningProfilesHold(certificate);

        locationInternalService.removeCertificatesFromLocationsOnDelete(List.of(uuid));

        // Before what depends on the certificate, as an RA switch or an RA profile deletion locks it before its
        // attributes
        certificateRepository.lockForDeletionInUuidOrder(List.of(uuid.getValue()));
        acmeOrderRepository.lockReferringToCertificates(List.of(uuid.getValue()));
        refuseDeleteOfACertificateTrustedMeanwhile(certificate, name);
        crlService.clearCrlsForCaCertificate(List.of(uuid.getValue()));
        certificate.setOwner(null);
        certificate.getGroups().clear();
        objectAssociationService.removeObjectAssociations(Resource.CERTIFICATE, uuid.getValue());
        commentService.removeObjectComments(Resource.CERTIFICATE, uuid.getValue());
        complianceProfileAssociationWriter.deleteAllForObject(Resource.CERTIFICATE, uuid.getValue());
        pendingNotificationWriter.deleteForObject(Resource.CERTIFICATE, uuid.getValue());
        attributeEngine.deleteObjectAttributeContent(Resource.CERTIFICATE, uuid.getValue());

        scepProfileRepository.clearCaCertificateReference(certificate.getUuid());
        cmpProfileRepository.clearSigningCertificateReference(certificate.getUuid());
        estProfileWriter.removeTrustedCaCertificates(List.of(certificate.getUuid()));

        CertificateContent content = (certificate.getCertificateContent() != null && discoveryCertificateRepository
                .findByCertificateContent(certificate.getCertificateContent())
                .isEmpty())
                        ? certificateContentRepository
                                .findById(certificate.getCertificateContent().getId())
                                .orElse(null)
                        : null;
        certificateRepository.delete(certificate);
        if (content != null) {
            certificateContentRepository.delete(content);
            certificate.setCertificateContent(null);
        }
        certificateRequestWriter.deleteUnreferenced(Stream.ofNullable(certificateRequestUuid).toList());
    }

    private void refuseDeleteWhileSigningProfilesHold(Certificate certificate) {
        SigningProfileCertificateUse use = signingProfileUsesOf(List.of(certificate.getUuid()))
                .get(certificate.getUuid());
        if (use == null) {
            return;
        }
        certificateEventHistoryService
                .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.DELETE,
                        CertificateEventStatus.FAILED, use.historyMessage(), null);
        throw new ValidationException(use
                .deleteRefusal(CertificateUtil.formatCommonName(certificate.getCommonName()), certificate.getUuid()));
    }

    private Map<UUID, SigningProfileCertificateUse> signingProfileUsesOf(List<UUID> certificateUuids) {
        return SigningProfileCertificateUse
                .byCertificate(signingProfileVersionRepository.findCertificateHolds(certificateUuids));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void updateCertificateObjects(SecuredUUID uuid, CertificateUpdateObjectsDto request)
            throws NotFoundException, CertificateOperationException, AttributeException {
        log
                .debug("Updating certificate objects: RA {} groups {} owner {}", request.getRaProfileUuid(),
                        request.getGroupUuids(), request.getOwnerUuid());
        // Checked first, with the RA-profile access every other change here checks, so a caller who may not change
        // trust changes nothing else either.
        if (request.getTrustedCa() != null) {
            authorizationEnforcer.enforce(Resource.TRUSTED_CERTIFICATE, ResourceAction.UPDATE);
            getCertificateEntity(uuid);
        }
        Optional<RaProfileSwitch> identified = Optional.empty();
        if (request.getRaProfileUuid() != null) {
            identified = identifyForRaProfileSwitch(uuid,
                    request.getRaProfileUuid().isEmpty() ? null : SecuredUUID.fromString(request.getRaProfileUuid()),
                    request.getAttributes());
            boolean associationsFollow = request.getGroupUuids() != null || request.getOwnerUuid() != null;
            prepareAssociationsAfterTheSwitch(identified, request.getOwnerUuid(), associationsFollow);
        }
        if (identified.isPresent()) {
            lockTheDestinationAsIdentified(identified.get());
        }
        // Before any write here, as adding the first trust row takes it before the row
        if (request.getTrustedCa() != null) {
            trustedCertificateWriter.lockTheFirstTrustRow(uuid.getValue());
        }
        if (identified.isPresent()) {
            applyRaProfileSwitch(identified.get(), request.getAttributes());
        }
        if (request.getGroupUuids() != null) {
            updateCertificateGroups(certificateForAssociations(uuid, identified.isPresent()),
                    request.getGroupUuids().stream().map(UUID::fromString).collect(Collectors.toSet()));
        }
        if (request.getOwnerUuid() != null) {
            updateOwner(certificateForAssociations(uuid, identified.isPresent()),
                    request.getOwnerUuid().isEmpty() ? null : request.getOwnerUuid());
        }
        if (request.getTrustedCa() != null) {
            trustedCertificateInternalService.setValidationPurpose(uuid.getValue(), request.getTrustedCa());
        }
    }

    /**
     * Makes the calls the group and owner changes after an RA Profile switch would make, before the switch locks the
     * certificate: the access check under the RA Profile the certificate moves to, and the owner's username.
     */
    private void prepareAssociationsAfterTheSwitch(Optional<RaProfileSwitch> identified, String ownerUuid,
            boolean associationsFollow) throws NotFoundException {
        if (identified.isEmpty() || !associationsFollow) {
            return;
        }
        RaProfile destination = identified.get().destination();
        raProfileService
                .evaluateCertificateRaProfilePermissions(identified.get().certificate().getSecuredUuid(),
                        SecuredParentUUID.fromUUID(destination == null ? null : destination.getUuid()));
        if (ownerUuid != null && !ownerUuid.isEmpty()) {
            objectAssociationService.resolveOwnerUsername(UUID.fromString(ownerUuid));
        }
    }

    /**
     * The certificate for a group or owner change. After a switch its access was checked under the new RA Profile
     * before the switch locked it, so it is read without calling the access check again under that lock.
     */
    private Certificate certificateForAssociations(SecuredUUID uuid, boolean switched) throws NotFoundException {
        if (!switched) {
            return getCertificateEntityWithAssociations(uuid);
        }
        return certificateRepository
                .findWithAssociationsByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
    }

    @Async
    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void bulkUpdateCertificatesObjects(SecurityFilter filter, MultipleCertificateObjectUpdateDto request)
            throws NotSupportedException {
        log
                .info("Bulk updating certificate objects: RA {} groups {} owner {}", request.getRaProfileUuid(),
                        request.getGroupUuids(), request.getOwnerUuid());
        setupSecurityFilter(filter);
        Set<UUID> groupUuids = null;
        if (request.getGroupUuids() != null) {
            groupUuids = request.getGroupUuids().stream().map(UUID::fromString).collect(Collectors.toSet());
        }
        String ownerUuid = null;
        if (request.getOwnerUuid() != null && !request.getOwnerUuid().isEmpty()) {
            ownerUuid = request.getOwnerUuid();
        }

        boolean removeRaProfile = false;
        if (request.getRaProfileUuid() != null) {
            removeRaProfile = request.getRaProfileUuid().isEmpty();
        }

        if (request.getFilters() != null && !request.getFilters().isEmpty()
                && (request.getCertificateUuids() == null || request.getCertificateUuids().isEmpty())) {
            throw new NotSupportedException("Bulk updating of certificates by filters is not supported.");
        }

        Optional<String> ownerLookupFailure = ownerUuid == null
                ? Optional.empty()
                : resolveOwnerBeforeTheBatch(ownerUuid);
        UUID loggedUserUuid = null;
        for (String certificateUuidString : request.getCertificateUuids()) {
            SecuredUUID certificateUuid = SecuredUUID.fromString(certificateUuidString);
            TransactionStatus status = transactionManager.getTransaction(new DefaultTransactionDefinition());
            try {
                ownerLookupFailure.ifPresent(failure -> {
                    throw new ValidationException(failure);
                });
                bulkUpdateCertificateObjects(request, certificateUuid, groupUuids, ownerUuid, removeRaProfile);
                transactionManager.commit(status);
            } catch (Exception e) {
                transactionManager.rollback(status);
                log
                        .error("Error occurred when updating certificate with UUID {}: {}", certificateUuidString,
                                e.getMessage());
                if (loggedUserUuid == null) {
                    loggedUserUuid = UUID.fromString(AuthHelper.getUserIdentification().getUuid());
                }
                notificationProducer
                        .produceInternalNotificationMessage(Resource.CERTIFICATE, certificateUuid.getValue(),
                                NotificationRecipient.buildUserNotificationRecipient(loggedUserUuid),
                                "Unable to update properties of the certificate " + certificateUuid, e.getMessage());
            }
        }
    }

    /**
     * Looks the owner up once, before any certificate of the batch is locked.
     *
     * @return why the owner cannot be set, which fails every certificate of the batch before it is locked
     */
    private Optional<String> resolveOwnerBeforeTheBatch(String ownerUuid) {
        try {
            objectAssociationService.resolveOwnerUsername(UUID.fromString(ownerUuid));
            return Optional.empty();
        } catch (NotFoundException | IllegalArgumentException e) {
            log.debug("Owner {} of the bulk update could not be looked up: {}", ownerUuid, e.getMessage());
            return Optional.of("Owner %s of the bulk update could not be looked up".formatted(ownerUuid));
        }
    }

    private void bulkUpdateCertificateObjects(MultipleCertificateObjectUpdateDto request, SecuredUUID certificateUuid,
            Set<UUID> groupUuids, String ownerUuid, boolean removeRaProfile)
            throws NotFoundException, CertificateOperationException, AttributeException {
        authorizationEnforcer.enforce(Resource.CERTIFICATE, ResourceAction.DETAIL, certificateUuid);
        // The switch first, as in updateCertificateObjects: it locks the certificate before its associations change
        Optional<RaProfileSwitch> identified = Optional.empty();
        if (request.getRaProfileUuid() != null) {
            // One raProfileUuid governs the whole batch, so one identify-attribute set applies to every certificate.
            identified = identifyForRaProfileSwitch(certificateUuid,
                    removeRaProfile ? null : SecuredUUID.fromString(request.getRaProfileUuid()),
                    request.getAttributes());
            prepareAssociationsAfterTheSwitch(identified, null, groupUuids != null || request.getOwnerUuid() != null);
        }
        if (identified.isPresent()) {
            lockTheDestinationAsIdentified(identified.get());
            applyRaProfileSwitch(identified.get(), request.getAttributes());
        }
        if (groupUuids != null) {
            updateCertificateGroups(certificateForAssociations(certificateUuid, identified.isPresent()), groupUuids);
        }
        if (request.getOwnerUuid() != null) {
            updateOwner(certificateForAssociations(certificateUuid, identified.isPresent()), ownerUuid);
        }
    }

    @Override
    @Async
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DELETE,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void bulkDeleteCertificate(SecurityFilter filter, RemoveCertificateDto request)
            throws NotSupportedException {
        setupSecurityFilter(filter);

        if (request.getFilters() == null || request.getFilters().isEmpty()
                || (request.getUuids() != null && !request.getUuids().isEmpty())) {
            UUID loggedUserUuid = UUID.fromString(AuthHelper.getUserIdentification().getUuid());
            List<String> requestedUuids = request.getUuids() != null ? request.getUuids() : Collections.emptyList();
            int totalToDelete = requestedUuids.size();
            int deletedCount = 0;

            // Process bulk deletion in batches. Every batch gets its own transaction.
            for (int i = 0; i < totalToDelete; i += bulkDeleteBatchSize) {
                int end = Math.min(i + bulkDeleteBatchSize, totalToDelete);
                List<UUID> batchUuids = requestedUuids.subList(i, end).stream().map(UUID::fromString).toList();

                BulkDeleteResult result;
                TransactionStatus txStatus = transactionManager.getTransaction(new DefaultTransactionDefinition());
                try {
                    result = bulkDeleteCertificateBatch(filter, batchUuids, loggedUserUuid);
                    transactionManager.commit(txStatus);
                } catch (Exception e) {
                    // A failed commit has already rolled back and completed the transaction
                    if (!txStatus.isCompleted()) {
                        transactionManager.rollback(txStatus);
                    }
                    log.error("Failed to process bulk deletion batch: {}", e.getMessage(), e);
                    notificationProducer
                            .produceInternalNotificationMessage(Resource.CERTIFICATE, batchUuids.getFirst(),
                                    NotificationRecipient.buildUserNotificationRecipient(loggedUserUuid),
                                    "Batch certificate deletion failed for " + batchUuids.size() + " certificates",
                                    "The batch was rolled back and none of its certificates were deleted.");
                    continue;
                }
                deletedCount += result.deletedCount();
                // Check detail permissions only after commit so policy calls run outside the batch transaction.
                result.refusals().forEach(refusal -> notifyBulkDeleteRefusal(refusal, loggedUserUuid));
            }
            log.debug("Bulk deleted {} of {} certificates.", deletedCount, totalToDelete);
        } else {
            throw new NotSupportedException("Bulk delete of certificates by filters is not supported.");
        }
    }

    private record BulkDeleteRefusal(UUID certificateUuid, UUID raProfileUuid, String detail) {
    }

    private record BulkDeleteResult(int deletedCount, List<BulkDeleteRefusal> refusals) {
    }

    private BulkDeleteResult bulkDeleteCertificateBatch(SecurityFilter filter, List<UUID> batchUuids,
            UUID loggedUserUuid) {
        TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = createAdditionalWhereClauseForBulkDeleteBatch(
                batchUuids);
        List<UUID> permittedUuids = certificateRepository
                .findUuidsUsingSecurityFilter(filter, additionalWhereClause, null, null);
        List<UUID> nonPermittedUuids = new ArrayList<>(batchUuids);
        nonPermittedUuids.removeAll(permittedUuids);

        for (UUID nonPermitted : nonPermittedUuids) {
            log
                    .error("Unable to delete certificate {}. The certificate cannot be found or cannot be authorized for deletion.",
                            nonPermitted);
            notificationProducer
                    .produceInternalNotificationMessage(Resource.CERTIFICATE, nonPermitted,
                            NotificationRecipient.buildUserNotificationRecipient(loggedUserUuid),
                            DELETE_REFUSAL_TITLE + nonPermitted,
                            "The certificate cannot be found or cannot be authorized for deletion.");
        }

        if (permittedUuids.isEmpty()) {
            return new BulkDeleteResult(0, List.of());
        }

        // Report only the first refusal, in the same order as deleteCertificate.
        Map<UUID, String> trustRefusals = trustedCertificateRepository
                .findAllByCertificateUuidIn(permittedUuids)
                .stream()
                .collect(Collectors.toMap(TrustedCertificate::getCertificateUuid, this::trustRefusalOf));
        List<Certificate> fetched = certificateRepository.findAllWithAssociationsByUuidIn(permittedUuids);
        // Check holds after the fetch so a hold committed during it is visible before location cleanup.
        Map<UUID, SigningProfileCertificateUse> uses = signingProfileUsesOf(permittedUuids);
        List<Certificate> deletable = new ArrayList<>();
        List<BulkDeleteRefusal> refusals = new ArrayList<>();
        Map<UUID, String> refusalHistory = new LinkedHashMap<>();
        for (Certificate certificate : fetched) {
            UUID uuid = certificate.getUuid();
            String name = CertificateUtil.formatCommonName(certificate.getCommonName());
            String trustRefusal = trustRefusals.get(uuid);
            SigningProfileCertificateUse use = uses.get(uuid);
            String historyMessage;
            String detail;
            if (certificate.getUserUuid() != null) {
                log.info("Skipped deleting certificate {}: user binding", uuid);
                historyMessage = USER_BOUND_HISTORY;
                detail = DELETE_REFUSAL.formatted(name, uuid, USER_BOUND_REFUSAL);
            } else if (trustRefusal != null) {
                log.info("Skipped deleting certificate {}: {}", uuid, trustRefusal);
                historyMessage = trustRefusal;
                detail = DELETE_REFUSAL.formatted(name, uuid, trustRefusal);
            } else if (use != null) {
                log.info("Skipped deleting certificate {}: a Signing Profile version holds it", uuid);
                historyMessage = use.historyMessage();
                detail = use.deleteRefusal(name, uuid);
            } else {
                deletable.add(certificate);
                continue;
            }
            refusalHistory.put(uuid, historyMessage);
            refusals.add(new BulkDeleteRefusal(uuid, certificate.getRaProfileUuid(), detail));
        }

        List<BulkDeleteRefusal> trustedMeanwhile = deleteWithDependents(deletable, refusalHistory);
        refusals.addAll(trustedMeanwhile);
        return new BulkDeleteResult(deletable.size() - trustedMeanwhile.size(), refusals);
    }

    /**
     * Removes what depends on the certificates, then the certificates. It receives only the certificates the batch may
     * delete, so none of its steps can reach one that was set aside, such as one a Signing Profile version holds.
     *
     * @param refusalHistory what the history of each certificate the batch refused records, written once the
     * certificate is locked with the others
     * @return the refusals of the certificates trusted while the deletion waited for their locks, which it keeps
     */
    private List<BulkDeleteRefusal> deleteWithDependents(List<Certificate> deletable,
            Map<UUID, String> refusalHistory) {
        if (deletable.isEmpty()) {
            if (!refusalHistory.isEmpty()) {
                recordRefusals(refusalHistory,
                        certificateRepository.lockForDeletionInUuidOrder(refusalHistory.keySet()));
            }
            return List.of();
        }
        List<Certificate> certificates = deletable;
        List<UUID> certificateUuids = certificates.stream().map(Certificate::getUuid).toList();
        List<SecuredUUID> securedCertificateUuids = certificateUuids.stream().map(SecuredUUID::fromUUID).toList();

        locationInternalService.removeCertificatesFromLocationsOnDelete(securedCertificateUuids);

        // Before what depends on the certificates, as an RA switch or an RA profile deletion locks them before their
        // attributes
        List<UUID> locked = certificateRepository
                .lockForDeletionInUuidOrder(
                        Stream.concat(certificateUuids.stream(), refusalHistory.keySet().stream()).toList());
        recordRefusals(refusalHistory, locked);
        acmeOrderRepository.lockReferringToCertificates(certificateUuids);
        List<BulkDeleteRefusal> trustedMeanwhile = refuseCertificatesTrustedMeanwhile(certificates);
        if (!trustedMeanwhile.isEmpty()) {
            Set<UUID> kept = trustedMeanwhile
                    .stream()
                    .map(BulkDeleteRefusal::certificateUuid)
                    .collect(Collectors.toSet());
            certificates = certificates.stream().filter(c -> !kept.contains(c.getUuid())).toList();
            certificateUuids = certificates.stream().map(Certificate::getUuid).toList();
        }
        if (certificates.isEmpty()) {
            return trustedMeanwhile;
        }
        crlService.clearCrlsForCaCertificate(certificateUuids);
        certificates.forEach(c -> {
            c.setOwner(null);
            c.getGroups().clear();
        });
        objectAssociationService.bulkRemoveObjectAssociations(Resource.CERTIFICATE, certificateUuids);
        commentService.bulkRemoveObjectComments(Resource.CERTIFICATE, certificateUuids);
        complianceProfileAssociationWriter.deleteAllForObjects(Resource.CERTIFICATE, certificateUuids);
        pendingNotificationWriter.deleteForObjects(Resource.CERTIFICATE, certificateUuids);
        attributeEngine.bulkDeleteObjectAttributeContent(Resource.CERTIFICATE, certificateUuids);

        // After the comment locks, as in deleteCertificate: the opposite order could deadlock the two paths
        scepProfileRepository.clearCaCertificateReferenceIn(certificateUuids);
        cmpProfileRepository.clearSigningCertificateReferenceIn(certificateUuids);
        estProfileWriter.removeTrustedCaCertificates(certificateUuids);

        List<UUID> certificateRequestUuids = certificates
                .stream()
                .map(Certificate::getCertificateRequestUuid)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        certificateRepository.deleteAllInBatch(certificates);
        certificateContentRepository.deleteUnusedCertificateContents();
        certificateRequestWriter.deleteUnreferenced(certificateRequestUuids);
        return trustedMeanwhile;
    }

    /**
     * Records the refusals of the certificates still there once locked. Written before the locks, a history row, which
     * refers to its certificate, would lock one out of order.
     */
    private void recordRefusals(Map<UUID, String> refusalHistory, Collection<UUID> locked) {
        Set<UUID> stillThere = new HashSet<>(locked);
        refusalHistory.forEach((uuid, message) -> {
            if (stillThere.contains(uuid)) {
                certificateEventHistoryService
                        .addEventHistory(uuid, CertificateEvent.DELETE, CertificateEventStatus.FAILED, message,
                                (String) null);
            }
        });
    }

    /**
     * Refuses, as the batch refuses a trusted certificate before it starts, the certificates trusted while the deletion
     * waited for their locks. The history is written in the batch's own transaction, which holds the locks.
     */
    private List<BulkDeleteRefusal> refuseCertificatesTrustedMeanwhile(List<Certificate> certificates) {
        Map<UUID, Certificate> byUuid = certificates
                .stream()
                .collect(Collectors.toMap(Certificate::getUuid, Function.identity()));
        List<BulkDeleteRefusal> refusals = new ArrayList<>();
        for (TrustedCertificate trust : trustedCertificateRepository.findAllByCertificateUuidIn(byUuid.keySet())) {
            Certificate certificate = byUuid.get(trust.getCertificateUuid());
            String refusal = trustRefusalOf(trust);
            log.info("Skipped deleting certificate {}: {}", certificate.getUuid(), refusal);
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.DELETE, CertificateEventStatus.FAILED,
                            refusal, (String) null);
            String name = CertificateUtil.formatCommonName(certificate.getCommonName());
            refusals
                    .add(new BulkDeleteRefusal(certificate.getUuid(), certificate.getRaProfileUuid(),
                            DELETE_REFUSAL.formatted(name, certificate.getUuid(), refusal)));
        }
        return refusals;
    }

    /**
     * Why a trusted certificate cannot be deleted. Platform trust set in the deployment configuration cannot be removed
     * in ILM, so its refusal names where it is changed instead of pointing to Remove.
     */
    private void refuseDeleteWhileTrusted(Certificate certificate, String name) {
        Optional<TrustedCertificate> trust = trustedCertificateRepository.findByCertificateUuid(certificate.getUuid());
        if (trust.isPresent()) {
            String refusal = trustRefusalOf(trust.get());
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.DELETE,
                            CertificateEventStatus.FAILED, refusal, null);
            throw new ValidationException(DELETE_REFUSAL.formatted(name, certificate.getUuid(), refusal));
        }
    }

    /**
     * Refuses the deletion when a trust row was added while it waited for the certificate's lock. No history is kept: a
     * record surviving the rollback is written on another connection, which would wait for that same lock.
     */
    private void refuseDeleteOfACertificateTrustedMeanwhile(Certificate certificate, String name) {
        Optional<TrustedCertificate> trust = trustedCertificateRepository.findByCertificateUuid(certificate.getUuid());
        if (trust.isPresent()) {
            throw new ValidationException(
                    DELETE_REFUSAL.formatted(name, certificate.getUuid(), trustRefusalOf(trust.get())));
        }
    }

    private String trustRefusalOf(TrustedCertificate trust) {
        return trust.isPlatform() && platformTrustManager.isPlatformTrustFromDeployment(trust)
                ? DEPLOYMENT_TRUST_REFUSAL
                : TRUSTED_CERTIFICATE_REFUSAL;
    }

    private void notifyBulkDeleteRefusal(BulkDeleteRefusal refusal, UUID requesterUuid) {
        UUID certificateUuid = refusal.certificateUuid();
        boolean canRead = authorizationEnforcer
                .isAuthorized(Resource.CERTIFICATE, ResourceAction.DETAIL, SecuredUUID.fromUUID(certificateUuid),
                        Resource.RA_PROFILE, ResourceAction.MEMBERS,
                        SecuredParentUUID.fromUUID(refusal.raProfileUuid()));
        InternalNotificationEventData notification = new InternalNotificationEventData(
                DELETE_REFUSAL_TITLE + certificateUuid,
                canRead ? refusal.detail() : "The certificate could not be deleted.");
        applicationEventPublisher
                .publishEvent(new NotificationMessage(null, Resource.CERTIFICATE, certificateUuid, null,
                        NotificationRecipient.buildUserNotificationRecipient(requesterUuid), notification));
    }

    private static TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> createAdditionalWhereClauseForBulkDeleteBatch(
            List<UUID> batchUuids) {
        return ((root, cb, cr) -> {
            var in = cb.in(root.get(Certificate_.uuid));
            batchUuids.forEach(in::value);
            return in;
        });
    }

    @Override
    @ExternalAuthorizationProgrammatic(resource = Resource.CERTIFICATE, action = ResourceAction.LIST)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformationByGroup() {
        authorizationEnforcer.enforceListing(Resource.CERTIFICATE);
        boolean storedValuesVisible = resourceService.listsEveryObject(Resource.CERTIFICATE);
        final List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(Resource.CERTIFICATE, false);

        List<SearchFieldDataDto> fields = List
                .of(SearchHelper.prepareSearch(FilterField.COMMON_NAME),
                        SearchHelper.prepareSearch(FilterField.SERIAL_NUMBER),
                        SearchHelper.prepareSearch(FilterField.ISSUER_SERIAL_NUMBER),
                        resourceService.prepareFieldResourceSearch(FilterField.RA_PROFILE_NAME),
                        resourceService.prepareFieldResourceSearch(FilterField.GROUP_NAME),
                        resourceService.prepareFieldResourceSearch(FilterField.CERT_LOCATION_NAME),
                        resourceService.prepareFieldResourceSearch(FilterField.OWNER),
                        SearchHelper
                                .prepareSearch(FilterField.CERTIFICATE_STATE,
                                        Arrays
                                                .stream(CertificateState.values())
                                                .map(CertificateState::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.CERTIFICATE_VALIDATION_STATUS,
                                        Arrays
                                                .stream(CertificateValidationStatus.values())
                                                .map(CertificateValidationStatus::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.COMPLIANCE_STATUS,
                                        Arrays
                                                .stream(ComplianceStatus.values())
                                                .map(ComplianceStatus::getCode)
                                                .toList()),
                        SearchHelper.prepareSearch(FilterField.ISSUER_COMMON_NAME),
                        SearchHelper.prepareSearch(FilterField.FINGERPRINT),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.SIGNATURE_ALGORITHM, storedValuesVisible,
                                        () -> new ArrayList<>(certificateRepository.findDistinctSignatureAlgorithm())),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.ALT_SIGNATURE_ALGORITHM, storedValuesVisible,
                                        () -> new ArrayList<>(
                                                x509CertificateRepository.findDistinctAltSignatureAlgorithm())),
                        SearchHelper.prepareSearch(FilterField.NOT_AFTER),
                        SearchHelper.prepareSearch(FilterField.NOT_BEFORE),
                        SearchHelper.prepareSearch(FilterField.RENEWAL_WINDOW_START),
                        SearchHelper.prepareSearch(FilterField.RENEWAL_WINDOW_END),
                        SearchHelper.prepareSearch(FilterField.RENEWAL_WINDOW_SOURCE),
                        SearchHelper.prepareSearch(FilterField.SUBJECTDN),
                        SearchHelper.prepareSearch(FilterField.ISSUERDN),
                        SearchHelper.prepareSearch(FilterField.SUBJECT_ALTERNATIVE_NAMES),
                        SearchHelper
                                .prepareSearch(FilterField.OCSP_VALIDATION,
                                        Arrays
                                                .stream((CertificateValidationStatus.values()))
                                                .map(CertificateValidationStatus::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.CRL_VALIDATION,
                                        Arrays
                                                .stream((CertificateValidationStatus.values()))
                                                .map(CertificateValidationStatus::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.SIGNATURE_VALIDATION,
                                        Arrays
                                                .stream((CertificateValidationStatus.values()))
                                                .map(CertificateValidationStatus::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.PUBLIC_KEY_ALGORITHM, storedValuesVisible,
                                        () -> new ArrayList<>(certificateRepository.findDistinctPublicKeyAlgorithm())),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.ALT_PUBLIC_KEY_ALGORITHM, storedValuesVisible,
                                        () -> new ArrayList<>(
                                                x509CertificateRepository.findDistinctAltPublicKeyAlgorithm())),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.KEY_SIZE, storedValuesVisible,
                                        () -> new ArrayList<>(certificateRepository.findDistinctKeySize())),
                        SearchHelper
                                .prepareStoredValueSearch(FilterField.ALT_KEY_SIZE, storedValuesVisible,
                                        () -> new ArrayList<>(x509CertificateRepository.findDistinctAltKeySize())),
                        SearchHelper
                                .prepareSearch(FilterField.KEY_USAGE,
                                        Arrays
                                                .stream((CertificateKeyUsage.values()))
                                                .map(CertificateKeyUsage::getCode)
                                                .toList()),
                        SearchHelper.prepareSearch(FilterField.PRIVATE_KEY),
                        SearchHelper
                                .prepareSearch(FilterField.CERTIFICATE_TYPE,
                                        List.of(CertificateType.X509.getCode(), CertificateType.CVC.getCode())),
                        SearchHelper.prepareSearch(FilterField.HOLDER_REFERENCE),
                        SearchHelper.prepareSearch(FilterField.AUTHORITY_REFERENCE),
                        SearchHelper.prepareSearch(FilterField.CVC_ROLE, CvcCodec.ROLES),
                        SearchHelper.prepareSearch(FilterField.CVC_ACCESS_RIGHT, CvcAccessRights.allRightNames()),
                        SearchHelper
                                .prepareSearch(FilterField.CVC_TERMINAL_TYPE, terminalTypeValues(storedValuesVisible)),
                        SearchHelper
                                .prepareSearch(FilterField.SUBJECT_TYPE,
                                        Arrays
                                                .stream(CertificateSubjectType.values())
                                                .map(CertificateSubjectType::getCode)
                                                .toList()),
                        SearchHelper.prepareSearch(FilterField.TRUSTED_CA),
                        SearchHelper.prepareSearch(FilterField.TRUSTED_FOR),
                        SearchHelper.prepareSearch(FilterField.HYBRID_CERTIFICATE),
                        SearchHelper.prepareSearch(FilterField.ARCHIVED),
                        SearchHelper.prepareSearch(FilterField.CERTIFICATE_PROTOCOL),
                        SearchHelper
                                .prepareSearch(FilterField.PRECEDING_CERTIFICATES,
                                        Arrays
                                                .stream(CertificateRelationType.values())
                                                .map(CertificateRelationType::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.SUCCEEDING_CERTIFICATES,
                                        Arrays
                                                .stream(CertificateRelationType.values())
                                                .map(CertificateRelationType::getCode)
                                                .toList()),
                        resourceService.prepareFieldResourceSearch(FilterField.ACME_PROFILE),
                        resourceService.prepareFieldResourceSearch(FilterField.SCEP_PROFILE),
                        resourceService.prepareFieldResourceSearch(FilterField.CMP_PROFILE),
                        resourceService.prepareFieldResourceSearch(FilterField.EST_PROFILE),
                        resourceService.prepareFieldResourceSearch(FilterField.ACME_ACCOUNT));

        fields = new ArrayList<>(fields);
        fields.sort(new SearchFieldDataComparator());

        searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fields, FilterFieldSource.PROPERTY));

        log.debug("Searchable Fields by Groups: {}", searchFieldDataByGroupDtos);
        return searchFieldDataByGroupDtos;
    }

    /**
     * The terminal types a certificate filter offers: the ones with a name, then, for a caller who may see every
     * certificate, any other the stored certificates state, so a value with no name stays selectable.
     */
    private List<String> terminalTypeValues(boolean storedValuesVisible) {
        List<String> values = new ArrayList<>(
                Arrays.stream(CvcTerminalType.values()).map(CvcTerminalType::getCode).toList());
        if (storedValuesVisible) {
            cvcCertificateRepository
                    .findDistinctTerminalType()
                    .stream()
                    .filter(code -> !values.contains(code))
                    .sorted()
                    .forEach(values::add);
        }
        return values;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public CertificateChainResponseDto getCertificateChain(SecuredUUID uuid, boolean withEndCertificate)
            throws NotFoundException {
        Certificate certificate = withEndCertificate
                ? getCertificateEntityWithChainAssociations(uuid)
                : getCertificateEntity(uuid);
        typeHandlerRegistry.requireSupport(certificate, CertificateOperation.VALIDATE_CHAIN);

        CertificateChainResponseDto certificateChainResponseDto = new CertificateChainResponseDto();
        if (certificate.getCertificateContent() != null) {
            List<Certificate> certificateChain = chainService
                    .getCertificateChainInternal(certificate, withEndCertificate);
            Certificate lastCertificate = certificateChain.isEmpty() ? certificate : certificateChain.getLast();
            certificateChainResponseDto
                    .setCompleteChain(chainService.completeCertificateChain(lastCertificate, certificateChain));
            certificateChainResponseDto.setCertificates(certificateChain.stream().map(this::toChainDetail).toList());
        }
        return certificateChainResponseDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<CertificateDetail> getIssuerChainFromInventory(SecuredUUID uuid) throws NotFoundException {
        return readIssuerChain(uuid, false);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<CertificateDetail> getCompleteIssuerChainFromInventory(SecuredUUID uuid) throws NotFoundException {
        return readIssuerChain(uuid, true);
    }

    private List<CertificateDetail> readIssuerChain(SecuredUUID uuid, boolean requireComplete)
            throws NotFoundException {
        // The permission is checked before the transaction starts, so the check holds no database connection.
        Certificate certificate = certificateRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        raProfileService
                .evaluateCertificateRaProfilePermissions(uuid,
                        SecuredParentUUID.fromUUID(certificate.getRaProfileUuid()));
        typeHandlerRegistry.requireSupport(certificate, CertificateOperation.VALIDATE_CHAIN);
        TransactionTemplate readOnly = new TransactionTemplate(transactionManager);
        readOnly.setReadOnly(true);
        return readOnly
                .execute(status -> certificateRepository
                        .findByUuid(certificate.getUuid())
                        .map(stored -> requireComplete
                                ? issuerPathFinder.findCompleteIssuerPath(stored)
                                : issuerPathFinder.find(stored))
                        .map(this::toChainDetails)
                        .orElse(List.of()));
    }

    /** Maps the issuers in order, loading the associations {@link Certificate#mapToChainDto()} reads in one query. */
    private List<CertificateDetail> toChainDetails(List<Certificate> issuers) {
        List<UUID> issuerUuids = issuers.stream().map(Certificate::getUuid).toList();
        Map<UUID, Certificate> loaded = certificateRepository
                .findChainWithAssociationsByUuidIn(issuerUuids)
                .stream()
                .collect(Collectors.toMap(Certificate::getUuid, Function.identity()));
        return issuers.stream().map(issuer -> toChainDetail(loaded.getOrDefault(issuer.getUuid(), issuer))).toList();
    }

    private CertificateDetail toChainDetail(Certificate certificate) {
        CertificateDetail detail = certificate.mapToChainDto();
        typeHandlerRegistry.declareSupportedOperations(detail);
        return detail;
    }

    @Override
    @Cacheable(value = CacheConfig.CERTIFICATE_CHAIN_CACHE, key = "#certificateUuid + '_' + #withEndCertificate",
            sync = true)
    public List<X509Certificate> getCertificateChainForSigning(UUID certificateUuid, boolean withEndCertificate)
            throws CertificateException {
        List<String> contents = certificateRepository
                .findCertificateChainContents(certificateUuid, certificateChainMaxDepth);
        int startIdx = withEndCertificate ? 0 : 1;
        List<X509Certificate> chain = new ArrayList<>(Math.max(0, contents.size() - startIdx));
        for (int i = startIdx; i < contents.size(); i++) {
            chain.add(CertificateUtil.parseCertificate(contents.get(i)));
        }
        return Collections.unmodifiableList(chain);
    }

    @Override
    @Transactional(readOnly = true)
    @Cacheable(value = CacheConfig.SIGNING_CERTIFICATE_CACHE, key = "#certificateUuid", sync = true)
    public SigningCertificate getSigningCertificate(UUID certificateUuid) throws NotFoundException {
        Certificate cert = certificateRepository
                .findForSigningByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        return SigningCertificateMapper.toSigningCertificate(cert);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public CertificateChainDownloadResponseDto downloadCertificateChain(SecuredUUID uuid,
            CertificateFormat certificateFormat, boolean withEndCertificate, CertificateFormatEncoding encoding)
            throws NotFoundException, CertificateException {
        List<CertificateContentDto> certificateContent = getCertificateContent(List.of(uuid));
        if (certificateContent.isEmpty()) {
            throw new ValidationException("Cannot download certificate chain, the end certificate is not issued.");
        }
        CertificateType endCertificateType = getCertificateEntity(uuid).getCertificateType();
        CertificateChainResponseDto certificateChainResponseDto = getCertificateChain(uuid, withEndCertificate);
        List<CertificateDetail> certificateChain = certificateChainResponseDto.getCertificates();
        CertificateChainDownloadResponseDto certificateChainDownloadResponseDto = new CertificateChainDownloadResponseDto();
        certificateChainDownloadResponseDto.setCompleteChain(certificateChainResponseDto.isCompleteChain());
        certificateChainDownloadResponseDto.setFormat(certificateFormat);
        certificateChainDownloadResponseDto.setEncoding(encoding);
        certificateChainDownloadResponseDto
                .setContent(
                        getDownloadedContent(endCertificateType, certificateChain, certificateFormat, encoding, true));
        return certificateChainDownloadResponseDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public CertificateDownloadResponseDto downloadCertificate(SecuredUUID uuid, CertificateFormat certificateFormat,
            CertificateFormatEncoding encoding) throws CertificateException, NotFoundException, IOException {
        CertificateDetail certificate = getCertificate(uuid);
        if (certificate.getCertificateContent() == null) {
            throw new ValidationException("Cannot download the certificate, certificate is not issued.");
        }
        CertificateDownloadResponseDto certificateDownloadResponseDto = new CertificateDownloadResponseDto();
        certificateDownloadResponseDto.setFormat(certificateFormat);
        certificateDownloadResponseDto.setEncoding(encoding);
        certificateDownloadResponseDto
                .setContent(getDownloadedContent(certificate.getCertificateType(), List.of(certificate),
                        certificateFormat, encoding, false));
        return certificateDownloadResponseDto;
    }

    private String getDownloadedContent(CertificateType certificateType, List<CertificateDetail> certificates,
            CertificateFormat certificateFormat, CertificateFormatEncoding encoding, boolean downloadingChain)
            throws NotFoundException {
        if (downloadingChain && certificateFormat == CertificateFormat.RAW
                && encoding == CertificateFormatEncoding.DER) {
            throw new ValidationException("DER encoding of raw format is unsupported for certificate chain.");
        }
        CertificateTypeHandler handler = typeHandlerRegistry.require(certificateType.getCode());
        if (!handler.downloadFormats().contains(certificateFormat)) {
            throw new ValidationException("The format " + certificateFormat
                    + " is not available for the certificate type " + handler.typeCode() + ".");
        }
        List<ParsedCertificate> parsedCertificates = new ArrayList<>();
        for (CertificateDto certificate : certificates) {
            String content = getCertificateEntity(SecuredUUID.fromString(certificate.getUuid()))
                    .getCertificateContent()
                    .getContent();
            parsedCertificates
                    .add(handler
                            .parseCertificate(Base64.getDecoder().decode(content))
                            .orElseThrow(() -> new ValidationException(
                                    "Could not read the certificate content as " + handler.typeCode() + ".")));
        }
        return Base64.getEncoder().encodeToString(handler.encode(parsedCertificates, certificateFormat, encoding));
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void validate(Certificate certificate) {
        validateWhenItsTypeIsValidated(certificate);
    }

    @Override
    @OutsideTransaction
    public void validateIfEnabled(UUID certificateUuid) throws NotFoundException {
        Certificate certificate = certificateRepository
                .findWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        if (CertificateUtil.isValidationEnabled(certificate, null)) {
            validateWhenItsTypeIsValidated(certificate);
        }
    }

    private void validateWhenItsTypeIsValidated(Certificate certificate) {
        if (!isValidated(certificate.getCertificateType())) {
            log.debug("Skipping validation of certificate {}: its type has no validation", certificate.getUuid());
            return;
        }
        performValidation(certificate);
    }

    private void performValidation(Certificate certificate) {
        List<Certificate> certificateChain = typeHandlerRegistry
                .supports(certificate, CertificateOperation.VALIDATE_CHAIN)
                        ? chainService.getCertificateChainInternal(certificate, true)
                        : List.of();
        boolean isCompleteChain = !certificateChain.isEmpty()
                && chainService.completeCertificateChain(certificateChain.getLast(), certificateChain);
        List<Certificate> validatedChain = certificateChain.isEmpty() ? List.of(certificate) : certificateChain;

        CertificateValidationStatus newStatus;
        CertificateValidationStatus oldStatus = certificate.getValidationStatus();
        ICertificateValidator certificateValidator = getCertificateValidator(certificate.getCertificateType());

        try {
            newStatus = certificateValidator.validateCertificate(validatedChain, isCompleteChain);
        } catch (Exception e) {
            log.warn("Unable to validate the certificate {}: {}", certificate, e.getMessage());
            newStatus = CertificateValidationStatus.FAILED;
            OffsetDateTime now = OffsetDateTime.now();
            validationWriter.applyValidationResult(certificate.getUuid(), newStatus, now, null);
            certificate.setValidationStatus(newStatus);
            certificate.setStatusValidationTimestamp(now);
            certificate.setCertificateValidationResult(null);
        }

        if (!oldStatus.equals(newStatus)) {
            eventProducer
                    .produceMessage(CertificateStatusChangedEventHandler
                            .constructEventMessage(certificate.getUuid(), oldStatus, newStatus));
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public CertificateValidationResultDto getCertificateValidationResult(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = getCertificateEntityWithAssociations(uuid);
        typeHandlerRegistry.requireSupport(certificate, CertificateOperation.VALIDATE);
        CertificateValidationResultDto resultDto = new CertificateValidationResultDto();
        if (CertificateUtil.isValidationEnabled(certificate, resultDto)) {
            performValidation(certificate);
        }
        resultDto.setResultStatus(certificate.getValidationStatus());

        String validationResult = certificate.getCertificateValidationResult();
        try {
            Map<CertificateValidationCheck, CertificateValidationCheckDto> validationChecks = MetaDefinitions
                    .deserializeValidation(validationResult);
            resultDto.setValidationChecks(validationChecks);
        } catch (IllegalStateException e) {
            log.error(e.getMessage());
        }
        resultDto.setValidationTimestamp(certificate.getStatusValidationTimestamp());
        return resultDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    public Certificate createCertificate(String certificateData, CertificateType certificateType)
            throws com.otilm.api.exception.CertificateException {
        // by default, we are working with the X.509 certificate
        CertificateType effectiveType = certificateType != null ? certificateType : CertificateType.X509;
        CertificateTypeHandler handler = typeHandlerRegistry.require(effectiveType.getCode());
        ParsedCertificate parsed = handler.readCertificateForStorage(certificateData);
        String fingerprint = parsed.properties().fingerprint();
        Optional<Certificate> existingCertificate = certificateRepository.findByFingerprint(fingerprint);
        if (existingCertificate.isPresent()) {
            log.debug("Returning existing certificate with fingerprint {}", fingerprint);
            return existingCertificate.get();
        }

        Certificate entity = handler.stampIssued(handler.newCertificate(), parsed);
        entity.setState(CertificateState.ISSUED);
        try {
            uploadCertificateKeys(entity, parsed);
        } catch (CertificateException e) {
            throw new com.otilm.api.exception.CertificateException(
                    "Failed to read the keys of the certificate " + fingerprint + " > " + e.getMessage());
        }
        entity.setFingerprint(fingerprint);
        entity.setCertificateContent(checkAddCertificateContent(fingerprint, handler.contentToStore(parsed)));

        certificateRepository.save(entity);
        certificateEventHistoryService
                .addEventHistory(entity.getUuid(), CertificateEvent.UPLOAD, CertificateEventStatus.SUCCESS,
                        "Certificate uploaded", "");

        return entity;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    public Certificate createCertificateEntity(X509Certificate certificate) {
        log
                .debug("Making a new entry for a certificate: subject={}, serialNumber={}",
                        certificate.getSubjectX500Principal(), certificate.getSerialNumber());
        X509CertificateEntity modal = new X509CertificateEntity();
        String fingerprint = null;
        try {
            fingerprint = fingerprintOf(certificate);
            Optional<Certificate> existingCertificate = certificateRepository.findByFingerprint(fingerprint);

            if (existingCertificate.isPresent()) {
                return existingCertificate.get();
            }
        } catch (CertificateEncodingException e) {
            log.error("Unable to calculate sha 256 thumbprint");
        }

        CertificateUtil.prepareIssuedCertificate(modal, certificate);
        CertificateContent certificateContent = checkAddCertificateContent(fingerprint,
                X509ObjectToString.toPem(certificate));
        modal.setFingerprint(fingerprint);
        modal.setCertificateContent(certificateContent);
        modal.setCertificateContentId(certificateContent.getId());

        return modal;
    }

    @Override
    @Transactional
    public Certificate createRegistrationPlaceholder(RaProfile raProfile, String effectiveSubjectDn,
            X509RequestContent registrationContent, Certificate sourceCertificate) throws NotFoundException {
        // Fresh in-transaction read of the source, before any write: a source deleted since the caller's
        // validation aborts here with nothing to roll back, and the relation below is asserted against the
        // current row rather than the caller's snapshot.
        Certificate source = sourceCertificate != null
                ? getCertificateEntity(SecuredUUID.fromUUID(sourceCertificate.getUuid()))
                : null;
        // Identity-only placeholder: no key/CSR/content yet. The registered identity — subject DN plus any
        // subject alternative names from the projected registration content — is captured here; the
        // authoritative subject, SAN and key material are overwritten when the follow-up CSR issuance
        // completes against this record.
        X509CertificateEntity certificate = new X509CertificateEntity();
        CertificateUtil.applyRegistrationSubject(certificate, effectiveSubjectDn);
        if (registrationContent != null) {
            CertificateUtil.applyRegistrationSan(certificate, registrationContent.getSubjectAltNames());
        }
        certificate.setState(CertificateState.REQUESTED);
        certificate.setComplianceStatus(ComplianceStatus.NOT_CHECKED);
        certificate.setValidationStatus(CertificateValidationStatus.NOT_CHECKED);
        certificate.setRaProfile(raProfile);
        certificate = certificateRepository.save(certificate);
        if (source != null) {
            // Same-transaction PENDING relation, direct call like the submitCertificateRequest path so the
            // caller's register permission is not additionally burdened with CERTIFICATE UPDATE. The entity
            // variant throws only runtime exceptions, so a relation failure rolls the placeholder back with
            // it — no half-linked registration can exist.
            associateCertificateEntities(certificate, source);
        }
        return certificate;
    }

    @Override
    // Roll back the partial CSR attach when completion parsing or validation fails; Spring's default keeps writes on a
    // checked exception.
    @Transactional(rollbackFor = Exception.class)
    public UUID addCertificateRequestToExisting(UUID certificateUuid, ClientCertificateIssueRequestDto issueRequest)
            throws CertificateRequestException, NoSuchAlgorithmException, NotFoundException, AttributeException {
        String certificateRequest = issueRequest == null ? null : issueRequest.getRequest();
        return attachCertificateRequest(certificateUuid, certificateRequest, issueRequest, false);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public UUID addSignedCertificateRequestToExisting(UUID certificateUuid, String certificateRequest,
            ClientCertificateIssueRequestDto issueRequest)
            throws CertificateRequestException, NoSuchAlgorithmException, NotFoundException, AttributeException {
        return attachCertificateRequest(certificateUuid, certificateRequest, issueRequest, true);
    }

    private UUID attachCertificateRequest(UUID certificateUuid, String certificateRequest,
            ClientCertificateIssueRequestDto issueRequest, boolean signedWithNamedKeys)
            throws CertificateRequestException, NoSuchAlgorithmException, NotFoundException, AttributeException {
        if (issueRequest == null || certificateRequest == null || certificateRequest.isBlank()) {
            throw new CertificateRequestException(
                    "A certificate signing request is required to complete a registered certificate");
        }
        if (issueRequest.getFormat() == null) {
            throw new CertificateRequestException("A certificate signing request format (PKCS10 or CRMF) is required");
        }
        // Authorize before locking WITHOUT managing the entity: the RA-profile check makes an external OPA
        // call (must not run while holding the row lock), and loading the full entity first would make the
        // locking query below return the already-managed, stale-state instance — defeating the under-lock
        // re-assert. Fetch only the RA-profile UUID (a scalar projection), authorize, then take the lock so
        // findAndLockWithAssociationsByUuid loads fresh state under SELECT ... FOR UPDATE.
        UUID raProfileUuid = certificateRepository
                .findRaProfileUuidByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        raProfileService
                .evaluateCertificateRaProfilePermissions(SecuredUUID.fromUUID(certificateUuid),
                        SecuredParentUUID.fromUUID(raProfileUuid));
        Certificate certificate = certificateRepository
                .findAndLockWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        // The RA profile can change concurrently (switchRaProfile is allowed on REGISTERED and takes no row
        // lock) between the authorization above and this locked read. Authorization was evaluated against
        // raProfileUuid, so reject if the locked row now belongs to a different profile — otherwise a caller
        // authorized on the old profile could attach a CSR to a certificate under one they do not control.
        if (!raProfileUuid.equals(certificate.getRaProfileUuid())) {
            throw new ValidationException(
                    "Certificate's RA profile changed during authorization; retry the operation. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }
        // Defense-in-depth: a CSR is attached only while completing a registered placeholder. The sole
        // caller (issueExistingCertificate) already gates on this, but guard here too so this public method
        // cannot overwrite the request of an ISSUED / REQUESTED / pending certificate.
        if (certificate.getState() != CertificateState.REGISTERED) {
            throw new ValidationException(
                    "A certificate signing request can only be attached to a REGISTERED certificate. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }
        // The placeholder stays REGISTERED after a completion attaches its CSR, so two concurrent or replayed
        // completions both pass the assertion above; the row lock serializes them here and only the first binds a
        // request. A rejected issuance approval clears the request when it restores REGISTERED, so a retry passes.
        if (certificate.getCertificateRequestUuid() != null) {
            throw new ValidationException(
                    "This certificate already has a signing request and cannot accept another. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }

        CertificateTypeHandler handler = typeHandlerRegistry.require(certificate.getCertificateType().getCode());
        ParsedRequest request;
        try {
            request = handler.readRequest(certificateRequest, issueRequest.getFormat());
        } catch (IllegalArgumentException | CertificateRequestException e) {
            throw new CertificateRequestException(
                    "Error when creating a Certificate Request from provided content for certificate with UUID "
                            + certificateUuid,
                    e);
        }

        // Attach the operator-supplied CSR to the placeholder; the registration identity already on the row
        // (subject DN / SAN) is intentionally left untouched here — the issued certificate's identity is
        // written from the CA response at issuance. The request belongs to this certificate alone, as in
        // submitCertificateRequest.
        //
        // As in submitCertificateRequest, fingerprint and stored content are derived from request.encoded() —
        // the normalized encoding that the handler above actually parsed — rather than from the input string.
        // This endpoint receives the operator-supplied CSR directly from the API request, and it is not
        // guaranteed to be plain base64(DER): PEM armor and double base64 encoding are common client mistakes.
        // Storing the raw string here would silently persist the un-normalized (and possibly PEM-wrapped)
        // encoding, which is later replayed verbatim to the connector on register-bound issue
        // (AuthorityProviderV3Adapter.issueRegistered), producing a request the connector cannot parse as DER.
        byte[] encoded = request.encoded();
        final String fingerprint = CertificateUtil.getThumbprint(encoded);
        CertificateRequestEntity certificateRequestEntity = handler.newCertificateRequest(request);
        certificateRequestEntity.setCertificateRequestFormat(issueRequest.getFormat());
        certificateRequestEntity.setFingerprint(fingerprint);
        certificateRequestEntity.setContent(Base64.getEncoder().encodeToString(encoded));
        certificateRequestRepository.save(certificateRequestEntity);

        // A request signed here belongs to the keys it names; an uploaded one is matched to the inventory by its
        // public keys, whatever keys the completion names beside it.
        UUID altKeyUuid = null;
        if (signedWithNamedKeys) {
            certificateRequestEntity.setKeyUuid(issueRequest.getKeyUuid());
            altKeyUuid = issueRequest.getAltKeyUuid();
            storeSignatureAttributes(certificateRequestEntity.getUuid(), issueRequest);
        }
        certificate.setCertificateRequest(certificateRequestEntity);
        certificate.setCertificateRequestUuid(certificateRequestEntity.getUuid());
        certificate.setKeyUuid(getCertificateRequestKey(certificateRequestEntity, request.publicKey()));
        // Preserve the hybrid/PQC alternative key's inventory linkage, mirroring the canonical
        // CSR-attach path; the request entity is managed here, so its alt-key fields flush at commit.
        setCertificateRequestAltKey(altKeyUuid, certificateRequestEntity,
                handler.alternativePublicKey(request).orElse(null));
        certificateRepository.save(certificate);
        // The issue attributes commit with the request they were sent for; replacing them drops those of a completion
        // whose approval was refused.
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificateUuid)
                        .connector(certificate.getRaProfile().getAuthorityInstanceReference().getConnectorUuid())
                        .operation(AttributeOperation.CERTIFICATE_ISSUE)
                        .build(), issueRequest.getAttributes());
        // Completion request-attribute values are persisted by the caller (issueExistingCertificate) outside this
        // locked transaction; return the request entity so it can key the write.
        return certificateRequestEntity.getUuid();
    }

    /** Stores a completion's signature attributes under the connector of the key each belongs to. */
    private void storeSignatureAttributes(UUID certificateRequestUuid, ClientCertificateIssueRequestDto issueRequest)
            throws AttributeException {
        attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, certificateRequestUuid)
                        .connector(cryptographicKeyService.getSignAttributeOwner(issueRequest.getKeyUuid()))
                        .operation(AttributeOperation.SIGN)
                        .build(), issueRequest.getSignatureAttributes());
        attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, certificateRequestUuid)
                        .connector(cryptographicKeyService.getSignAttributeOwner(issueRequest.getAltKeyUuid()))
                        .operation(AttributeOperation.SIGN)
                        .purpose(AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY)
                        .build(), issueRequest.getAltSignatureAttributes());
    }

    private void uploadCertificateKey(PublicKey publicKey, Certificate certificate, byte[] altPublicKeyEncoded) {
        UUID keyUuid;
        if (publicKey != null && certificate.getKeyUuid() == null) {
            keyUuid = cryptographicKeyService.findKeyByFingerprint(certificate.getPublicKeyFingerprint());
            if (keyUuid == null) {
                keyUuid = cryptographicKeyService
                        .uploadCertificatePublicKey(
                                "certKey_" + Objects
                                        .requireNonNullElse(certificate.getCommonName(), certificate.getSerialNumber()),
                                publicKey, certificate.getKeySize(), certificate.getPublicKeyFingerprint());
            }
            certificate.setKeyUuid(keyUuid);
        }
        if (altPublicKeyEncoded != null) {
            PublicKey altPublicKey;
            try {
                altPublicKey = CertificateUtil.getAltPublicKey(altPublicKeyEncoded);
            } catch (NoSuchAlgorithmException | InvalidKeySpecException | IOException e) {
                log.error("Could not retrieve alternative public key from the certificate: {}", e.getMessage());
                return;
            }
            String fingerprint = null;
            try {
                fingerprint = CertificateUtil
                        .getThumbprint(Base64
                                .getEncoder()
                                .encodeToString(altPublicKey.getEncoded())
                                .getBytes(StandardCharsets.UTF_8));
            } catch (NoSuchAlgorithmException e) {
                log.error("Cannot create fingerprint for Alternative Public Key: {}", e.getMessage());
            }
            UUID altKeyUuid = cryptographicKeyService.findKeyByFingerprint(fingerprint);
            int keyLength = KeySizeUtil.getKeyLength(altPublicKey);
            if (altKeyUuid == null) {
                altKeyUuid = cryptographicKeyService
                        .uploadCertificatePublicKey(
                                "altCertKey_" + Objects
                                        .requireNonNullElse(certificate.getCommonName(), certificate.getSerialNumber()),
                                altPublicKey, keyLength, fingerprint);
            }
            X509CertificateEntity x509Certificate = X509CertificateEntity.from(certificate);
            x509Certificate.setAltKeyUuid(altKeyUuid);
            x509Certificate
                    .setAltPublicKeyAlgorithm(
                            CertificateUtil.getKeyAlgorithmStringFromProviderName(altPublicKey.getAlgorithm()));
            x509Certificate.setAltKeySize(keyLength);
            x509Certificate.setAltKeyFingerprint(fingerprint);
            x509Certificate.setHybridCertificate(true);
        }
    }

    @Override
    public CertificateContent checkAddCertificateContent(String fingerprint, String content) {
        CertificateContent certificateContent = certificateContentRepository.findByFingerprint(fingerprint);
        if (certificateContent != null) {
            return certificateContent;
        }

        certificateContent = new CertificateContent();
        certificateContent.setContent(CertificateUtil.normalizeCertificateContent(content));
        certificateContent.setFingerprint(fingerprint);

        certificateContentRepository.save(certificateContent);
        return certificateContent;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public FingerprintDto uploadAsync(UploadCertificateRequestDto request)
            throws CertificateException, AlreadyExistException {
        String fingerprint = certificateUploadService
                .upload(request.getCertificate(), request.getCustomAttributes(), false);
        return new FingerprintDto(fingerprint);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public UuidDto uploadSync(UploadCertificateRequestDto request) throws CertificateException, AlreadyExistException {
        String fingerprint = certificateUploadService
                .upload(request.getCertificate(), request.getCustomAttributes(), true);
        return new UuidDto(certificateRepository.findByFingerprint(fingerprint).orElseThrow().getUuid().toString());
    }

    @Override
    public Certificate checkCreateCertificate(String certificate)
            throws AlreadyExistException, CertificateException, NoSuchAlgorithmException {
        X509Certificate x509Cert = CertificateUtil.parseCertificate(certificate);
        String fingerprint = fingerprintOf(x509Cert);
        if (certificateRepository.findByFingerprint(fingerprint).isPresent()) {
            throw new AlreadyExistException("Certificate already exists with fingerprint " + fingerprint);
        }
        Certificate entity = createCertificateEntity(x509Cert);
        byte[] altPublicKey = x509Cert.getExtensionValue(Extension.subjectAltPublicKeyInfo.getId());
        uploadCertificateKey(x509Cert.getPublicKey(), entity, altPublicKey);
        entity = certificateRepository.save(entity);

        // set owner of certificate to logged user
        objectAssociationService.setOwnerFromProfile(Resource.CERTIFICATE, entity.getUuid());

        certificateComplianceCheck(entity);
        return entity;
    }

    /**
     * Creates or adopts the certificate for a discovered content group.
     *
     * <p>
     * Deliberately not annotated with {@code @ExternalAuthorization}: the caller authorizes
     * {@code (CERTIFICATE, CREATE)} once per discovery run, outside any transaction, because that check is a blocking
     * OPA request and must not be held across one. A new caller of this method is responsible for its own
     * authorization.
     *
     * <p>
     * Unlike {@link #createCertificateAtomic}, this performs no key upload, owner assignment or compliance check —
     * discovery does those in its own phases.
     */
    @Override
    // Pinned rather than inherited: the discovery orchestrator distinguishes a checked failure here -- whose
    // transaction is still clean, so it can record a shaped reason and commit it -- from a runtime one, which has
    // already marked the transaction rollback-only. Spring's default happens to agree, but the caller's correctness
    // should not rest on a default that a class-level rollbackFor could silently reverse.
    @Transactional(noRollbackFor = {
            NoSuchAlgorithmException.class,
            CertificateEncodingException.class,
            NotFoundException.class})
    public DiscoveredCertificateImport createDiscoveredCertificateAtomic(X509Certificate certificate)
            throws NoSuchAlgorithmException, CertificateEncodingException, NotFoundException {
        String fingerprint = fingerprintOf(certificate);

        Optional<Certificate> existing = certificateRepository.findByFingerprint(fingerprint);
        if (existing.isPresent()) {
            return new DiscoveredCertificateImport(existing.get());
        }

        discoveryCertificateContentWriter
                .insertContent(fingerprint,
                        CertificateUtil.normalizeCertificateContent(X509ObjectToString.toPem(certificate)));
        CertificateContent content = certificateContentRepository.findByFingerprint(fingerprint);
        if (content == null) {
            throw new NotFoundException(CertificateContent.class, fingerprint);
        }

        X509CertificateEntity entity = new X509CertificateEntity();
        entity.setFingerprint(fingerprint);
        entity.setCertificateContent(content);
        CertificateUtil.prepareIssuedCertificate(entity, certificate);
        return insertDiscovered(entity);
    }

    @Override
    @Transactional(noRollbackFor = NotFoundException.class)
    public DiscoveredCertificateImport storeDiscoveredCertificate(Certificate entity) throws NotFoundException {
        return insertDiscovered(entity);
    }

    private DiscoveredCertificateImport insertDiscovered(Certificate entity) throws NotFoundException {
        // The native insert bypasses @PrePersist and the auditing listener.
        OffsetDateTime now = OffsetDateTime.now();
        entity.setUuid(UUID.randomUUID());
        entity.setCreated(now);
        entity.setUpdated(now);
        entity.setAuthor(auditorAware.getCurrentAuditor().orElse(null));

        discoveryCertificateContentWriter.insertCertificate(entity);
        // On a fingerprint conflict the stored row carries the winning import's UUID.
        Certificate persisted = certificateRepository
                .findByFingerprint(entity.getFingerprint())
                .orElseThrow(() -> new NotFoundException(Certificate.class, entity.getFingerprint()));
        return new DiscoveredCertificateImport(persisted);
    }

    @Override
    public Certificate createCertificateAtomic(String certificate, boolean assignOwner)
            throws CertificateException, NoSuchAlgorithmException, NotFoundException {
        X509Certificate x509Cert = CertificateUtil.parseCertificate(certificate);
        String fingerprint = fingerprintOf(x509Cert);

        certificateContentRepository
                .insertWithFingerprintConflictResolve(fingerprint,
                        CertificateUtil.normalizeCertificateContent(X509ObjectToString.toPem(x509Cert)));
        CertificateContent certificateContent = certificateContentRepository.findByFingerprint(fingerprint);
        if (certificateContent == null) {
            throw new NotFoundException(CertificateContent.class, fingerprint);
        }

        OffsetDateTime now = OffsetDateTime.now();
        X509CertificateEntity certificateEntity = new X509CertificateEntity();
        // The native insert bypasses @PrePersist and the auditing listener, so every audit column is set here.
        certificateEntity.setUuid(UUID.randomUUID());
        certificateEntity.setCreated(now);
        certificateEntity.setUpdated(now);
        certificateEntity.setAuthor(auditorAware.getCurrentAuditor().orElse(null));
        certificateEntity.setFingerprint(fingerprint);
        certificateEntity.setCertificateContent(certificateContent);
        CertificateUtil.prepareIssuedCertificate(certificateEntity, x509Cert);

        Integer countInserted = x509CertificateRepository.insertWithFingerprintConflictResolve(certificateEntity);
        certificateEntity = X509CertificateEntity
                .from(certificateRepository
                        .findByFingerprint(fingerprint)
                        .orElseThrow(() -> new NotFoundException(Certificate.class, fingerprint)));

        // certificate was actually inserted
        if (countInserted == 1) {
            byte[] altPublicKey = x509Cert.getExtensionValue(Extension.subjectAltPublicKeyInfo.getId());
            uploadCertificateKey(x509Cert.getPublicKey(), certificateEntity, altPublicKey);

            // set owner of certificateEntity to logged user
            if (assignOwner) {
                objectAssociationService.setOwnerFromProfile(Resource.CERTIFICATE, certificateEntity.getUuid());
            }
            certificateComplianceCheck(certificateEntity);
        }
        return certificateEntity;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.REVOKE)
    public void revokeCertificate(String serialNumber) {
        Certificate certificate = null;
        CertificateValidationStatus oldStatus = CertificateValidationStatus.NOT_CHECKED;
        try {
            certificate = certificateRepository
                    .findBySerialNumberIgnoreCase(serialNumber)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, serialNumber));
            oldStatus = certificate.getValidationStatus();
            if (stateMachine.canTransition(certificate.getState(), CertificateState.REVOKED)) {
                stateMachine.transition(certificate, CertificateState.REVOKED, CertificateEvent.REVOKE, "Revoked");
            } else if (certificate.getState() == CertificateState.REVOKED) {
                log.debug("Certificate {} is already REVOKED; revoke transition is a no-op", certificate.getUuid());
            } else {
                log
                        .warn("Certificate {} is in non-revocable state {}; leaving local state unchanged (the authority may already have revoked it upstream)",
                                certificate.getUuid(), certificate.getState());
            }
        } catch (NotFoundException e) {
            log.warn("Unable to find the certificate with serialNumber {}", serialNumber);
        }
        // Evict the auth-cache entry and emit the status event for a found cert even when the
        // transition is skipped, so a revoke never leaves a stale positive-auth entry live.
        if (certificate != null) {
            if (certificate.getUserUuid() != null) {
                authenticationCache.evictByCertificateFingerprint(certificate.getFingerprint());
            }
            eventProducer
                    .produceMessage(CertificateStatusChangedEventHandler
                            .constructEventMessage(certificate.getUuid(), oldStatus,
                                    CertificateValidationStatus.REVOKED));
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    // TODO - Enhance method to return data from location service using filter
    public List<LocationDto> listLocations(SecuredUUID certificateUuid) throws NotFoundException {
        Certificate certificateEntity = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));

        final LocationsResponseDto locationsResponseDto = locationService
                .listLocations(SecurityFilter.create(), new SearchRequestDto());
        final List<String> locations = locationsResponseDto.getLocations().stream().map(LocationDto::getUuid).toList();

        return certificateEntity
                .getLocations()
                .stream()
                .map(CertificateLocation::getLocation)
                .sorted(Comparator.comparing(Location::getCreated).reversed())
                .map(Location::mapToDtoSimple)
                .filter(e -> locations.contains(e.getUuid()))
                .toList();
    }

    @Override
    // Only Internal method
    public List<Certificate> listCertificatesForRaProfile(RaProfile raProfile) {
        return certificateRepository.findByRaProfile(raProfile);
    }

    @Override
    // Only Internal method
    public List<Certificate> listCertificatesForRaProfileAndNonNullComplianceStatus(RaProfile raProfile) {
        return certificateRepository.findByRaProfileAndComplianceStatusIsNotNullAndArchivedIsFalse(raProfile);
    }

    @Override
    @Async
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkCompliance(List<SecuredUUID> uuids) throws NotFoundException {
        for (SecuredUUID uuid : uuids) {
            try {
                Certificate certificateEntity = getCertificateEntity(uuid);
                complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificateEntity.getUuid());
            } catch (Exception e) {
                log.error("Compliance check failed.", e);
            }
        }
    }

    @Override
    // Internal Use only
    public void updateCertificateEntity(Certificate certificate) {
        certificateRepository.save(certificate);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public int updateCertificatesStatusScheduled() {
        PlatformSettingsDto platformSettings = SettingsCache.getSettings(SettingsSection.PLATFORM);
        CertificateValidationSettingsDto certificateValidationSettings = platformSettings
                .getCertificates()
                .getValidation();
        boolean platformEnabled = certificateValidationSettings.getEnabled();
        List<CertificateValidationStatus> skipStatuses = List
                .of(CertificateValidationStatus.REVOKED, CertificateValidationStatus.EXPIRED);
        List<CertificateType> validatedTypes = validatedTypes();
        if (validatedTypes.isEmpty()) {
            return 0;
        }
        Long totalCertificates = certificateRepository
                .countCertificatesToCheckStatus(skipStatuses, validatedTypes, platformEnabled);
        int maxCertsToValidate = Math.max(100, Math.round(totalCertificates / (float) 24));

        OffsetDateTime before = null;
        if (platformEnabled) {
            before = OffsetDateTime.now().minusDays(certificateValidationSettings.getFrequency());
        }

        // process 1/24 of eligible certificates for status update
        final List<UUID> certificateUuids = certificateRepository
                .findCertificatesToCheckStatus(before, skipStatuses, validatedTypes, platformEnabled,
                        PageRequest.of(0, maxCertsToValidate));

        log
                .info(MarkerFactory.getMarker("scheduleInfo"),
                        "Scheduled certificate status update. Batch size {}/{} certificates", certificateUuids.size(),
                        totalCertificates);
        sendValidationBatches(certificateUuids); // send in batches
        return certificateUuids.size();
    }

    private List<CertificateType> validatedTypes() {
        return Arrays.stream(CertificateType.values()).filter(this::isValidated).toList();
    }

    // a type is validated when its handler declares validation and a validator exists for it
    private boolean isValidated(CertificateType type) {
        return typeHandlerRegistry
                .find(type.getCode())
                .filter(handler -> handler.supports(CertificateOperation.VALIDATE))
                .isPresent() && certificateValidatorMap.containsKey(type.getCode());
    }

    private void sendValidationBatches(List<UUID> certificateUuids) {
        if (certificateUuids == null || certificateUuids.isEmpty()) {
            return;
        }
        final int size = certificateUuids.size();
        for (int i = 0; i < size; i += validationBatchSize) {
            List<UUID> batch = certificateUuids.subList(i, Math.min(i + validationBatchSize, size));
            validationProducer
                    .produceMessage(new ValidationMessage(Resource.CERTIFICATE, batch, null, null, null, null));
        }
    }

    @Override
    // Internal Use Only
    public void updateCertificateUser(UUID certificateUuid, String userUuid) throws NotFoundException {
        Certificate certificate = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        if (certificate.isArchived()) {
            throw new ValidationException("Certificate with UUID %s is archived and user with UUID %s cannot be set."
                    .formatted(certificateUuid, userUuid));
        }
        UUID oldUserUuid = certificate.getUserUuid();
        UUID newUserUuid = userUuid == null ? null : UUID.fromString(userUuid);
        certificate.setUserUuid(newUserUuid);
        certificateRepository.save(certificate);
        if (oldUserUuid != null && !Objects.equals(oldUserUuid, newUserUuid)) {
            authenticationCache.evictByCertificateFingerprint(certificate.getFingerprint());
        }
    }

    @Override
    // Internal Use Only
    public void removeCertificateUser(UUID userUuid) {
        try {
            Certificate certificate = certificateRepository
                    .findByUserUuid(userUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, userUuid));
            certificate.setUserUuid(null);
            certificateRepository.save(certificate);
            authenticationCache.evictByCertificateFingerprint(certificate.getFingerprint());
        } catch (NotFoundException e) {
            log.warn("No Certificate found for the user with UUID {}", userUuid);
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.MEMBERS)
    public Long statisticsCertificateCount(SecurityFilter filter, boolean includeArchived) {
        setupSecurityFilter(filter);
        if (includeArchived) {
            return certificateRepository.countUsingSecurityFilter(filter);
        }
        final TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (
                root, cb, cr) -> cb.isFalse(root.get(Certificate_.ARCHIVED));
        return certificateRepository.countUsingSecurityFilter(filter, additionalWhereClause);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.MEMBERS)
    public StatisticsDto addCertificateStatistics(SecurityFilter filter, StatisticsDto dto, boolean includeArchived) {
        setupSecurityFilter(filter);

        long start = System.nanoTime();
        final TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = includeArchived
                ? null
                : (root, cb, cr) -> cb.isFalse(root.get(Certificate_.ARCHIVED));

        try (ExecutorService executor = new DelegatingSecurityContextExecutorService(
                Executors.newVirtualThreadPerTaskExecutor())) {
            List<Future<Void>> futures = executor.invokeAll(List.of(() -> {
                dto
                        .setCertificateStatByKeySize(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.keySize, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setCertificateStatByType(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.certificateType, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setGroupStatByCertificateCount(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, Certificate_.groups, Group_.name, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setRaProfileStatByCertificateCount(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, Certificate_.raProfile, RaProfile_.name, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setCertificateStatBySubjectType(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.subjectType, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setCertificateStatByState(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.state, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setCertificateStatByValidationStatus(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.validationStatus, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                dto
                        .setCertificateStatByComplianceStatus(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, Certificate_.complianceStatus, null,
                                        additionalWhereClause));
                return null;
            }, () -> {
                Date now = new Date();
                Instant nowInstant = now.toInstant();
                final BiFunction<Root<Certificate>, CriteriaBuilder, Expression<?>> groupByExpressionExpiry = (root,
                        cb) -> cb
                                .selectCase()
                                .when(cb
                                        .between(root.get(Certificate_.notAfter), cb.literal(now),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(10))))),
                                        "10")
                                .when(cb
                                        .between(root.get(Certificate_.notAfter), cb.literal(now),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(20))))),
                                        "20")
                                .when(cb
                                        .between(root.get(Certificate_.notAfter), cb.literal(now),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(30))))),
                                        "30")
                                .when(cb
                                        .between(root.get(Certificate_.notAfter), cb.literal(now),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(60))))),
                                        "60")
                                .when(cb
                                        .between(root.get(Certificate_.notAfter), cb.literal(now),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(90))))),
                                        "90")
                                .when(cb
                                        .greaterThan(root.get(Certificate_.notAfter),
                                                cb.literal(Date.from(nowInstant.plus(Duration.ofDays(90))))),
                                        "More")
                                .when(cb.isNotNull(root.get(Certificate_.notAfter)), "Expired")
                                .otherwise("Not Issued");

                dto
                        .setCertificateStatByExpiry(certificateRepository
                                .countGroupedUsingSecurityFilter(filter, null, null, groupByExpressionExpiry,
                                        additionalWhereClause));
                return null;
            }));
            processFutures(futures);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.error("Certificate statistics calculation was interrupted", e);
        }
        log.debug("Certificate statistics calculated in {} ms", (System.nanoTime() - start) / 1_000_000L);
        return dto;
    }

    private static void processFutures(List<Future<Void>> futures) throws InterruptedException {
        for (Future<Void> future : futures) {
            try {
                future.get();
            } catch (ExecutionException ex) {
                log.error("An error occurred during calculation of certificate statistics", ex.getCause());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    public void checkCreatePermissions() {
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.REGISTER)
    public void checkRegisterPermissions() {
        // Deliberately empty: the annotation is the whole method. Callers invoke it through the proxy to have the
        // write evaluated where their own entry gate only covers reading the RA profile.
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ISSUE)
    public void checkIssuePermissions() {
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.RENEW)
    public void checkRenewPermissions() {
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.REVOKE)
    public void checkRevokePermissions() {
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ANY)
    public List<BaseAttribute> getCsrGenerationAttributes() {
        return requestAttributeService.getDefaultSet();
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL)
    public List<BaseAttribute> getCsrGenerationAttributes(SecuredUUID raProfileUuid)
            throws NotFoundException, ConnectorException {
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        if (!Boolean.TRUE.equals(raProfile.getEnabled())) {
            throw new NotFoundException(RaProfile.class, raProfileUuid);
        }
        if (issuesOnlyCvc(raProfile)) {
            List<DataAttributeV3> fixed = typeHandlerRegistry
                    .require(CertificateType.CVC.getCode())
                    .fixedRequestAttributes()
                    .orElse(List.of());
            return new ArrayList<>(fixed);
        }
        return new ArrayList<>(issuanceDefinitionResolver.resolve(raProfile));
    }

    private boolean issuesOnlyCvc(RaProfile raProfile) {
        if (raProfile.getAuthorityInstanceReference() == null) {
            return false;
        }
        try {
            return authorityCertificateTypes.supportedTypes(raProfile.getUuid()).equals(Set.of(CertificateType.CVC));
        } catch (NotFoundException e) {
            return false;
        }
    }

    @Override
    @Transactional
    public void clearKeyAssociations(UUID keyUuid) {
        certificateRepository.lockByKeyUuids(List.of(keyUuid));
        certificateRepository.clearKeyAssociations(keyUuid);
        certificateRepository.clearAltKeyAssociations(keyUuid);
    }

    @Override
    @Transactional
    public void bulkClearKeyAssociations(List<UUID> keyUuids) {
        certificateRepository.lockByKeyUuids(keyUuids);
        certificateRepository.clearKeyAssociationsIn(keyUuids);
        certificateRepository.clearAltKeyAssociationsIn(keyUuids);
    }

    @Override
    public Optional<ListingParent> listingParent() {
        return Optional
                .of(new ListingParent(Resource.RA_PROFILE, ResourceAction.MEMBERS,
                        Certificate_.raProfileUuid.getName()));
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return certificateRepository.findResourceObject(objectUuid, RESOURCE_OBJECT_NAME);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        // Loaded for the RA profile permission check it performs
        getCertificateEntity(objectUuid);
        return getResourceObjectInternal(objectUuid.getValue());
    }

    @Override
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        final TriFunction<Root<Certificate>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = getAdditionalWhereClause(
                filters, false, attributeEngine.customAttributeContentFilterOnce());
        return certificateRepository
                .listResourceObjects(filter,
                        // "{commonName} ({serialNumber})"
                        (root, cb) -> {
                            Expression<String> snSuffix = cb
                                    .coalesce(cb.concat(" (", cb.concat(serialNumberOrNull(root, cb), ")")),
                                            NOT_ISSUED_SUFFIX);
                            return cb.concat(commonNameOrPlaceholder(root, cb), snSuffix);
                        }, additionalWhereClause, pagination);
    }

    private static Expression<String> serialNumberOrNull(Root<Certificate> root, CriteriaBuilder cb) {
        return cb.nullif(cb.trim(root.get(Certificate_.serialNumber)), "");
    }

    private static Expression<String> commonNameOrPlaceholder(Root<Certificate> root, CriteriaBuilder cb) {
        return cb
                .coalesce(cb.nullif(cb.trim(root.get(Certificate_.commonName)), ""),
                        CertificateUtil.EMPTY_COMMON_NAME_PLACEHOLDER);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getCertificateEntity(uuid);
    }

    @Override
    public void updateCertificateKeys(UUID keyUuid, String publicKeyFingerprint) {
        if (publicKeyFingerprint == null) {
            return;
        }
        // Only the certificates locked in UUID order: one that matches only once they are locked is left as it is
        Set<UUID> locked = new HashSet<>(certificateRepository.lockByKeyFingerprint(publicKeyFingerprint));
        for (Certificate certificate : certificateRepository.findByPublicKeyFingerprint(publicKeyFingerprint)) {
            if (locked.contains(certificate.getUuid())) {
                certificate.setKeyUuid(keyUuid);
                certificateRepository.save(certificate);
            }
        }
        for (X509CertificateEntity certificate : x509CertificateRepository
                .findByAltKeyFingerprint(publicKeyFingerprint)) {
            if (locked.contains(certificate.getUuid())) {
                certificate.setAltKeyUuid(keyUuid);
                x509CertificateRepository.save(certificate);
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST)
    public List<CertificateContentDto> getCertificateContent(List<SecuredUUID> uuids) {
        List<CertificateContentDto> response = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            try {
                authorizationEnforcer.enforce(Resource.CERTIFICATE, ResourceAction.DETAIL, uuid);
                Certificate certificate = getCertificateEntity(uuid);
                CertificateContentDto dto = new CertificateContentDto();
                dto.setUuid(uuid.toString());
                dto.setCommonName(certificate.getCommonName());
                dto.setDisplayName(CertificateUtil.formatCommonName(certificate.getCommonName()));
                dto.setSerialNumber(certificate.getSerialNumber());
                dto.setCertificateContent(certificate.getCertificateContent().getContent());
                response.add(dto);
            } catch (Exception e) {
                log.error("Unable to get the certificate content {}. Exception: {}", uuid, e.getMessage());
            }
        }
        return response;
    }

    /**
     * Reads a request's attributes. Its signature attributes are read under whichever connector stored them, so they
     * stay readable after the key that signed the request is deleted.
     */
    private void setCertificateRequestAttributes(CertificateRequestDetail dto, CertificateRequestEntity request) {
        dto
                .setAttributes(attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE_REQUEST, request.getUuid())
                                .build()));
        dto
                .setSignatureAttributes(attributeEngine
                        .getOperationDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE_REQUEST, request.getUuid())
                                .operation(AttributeOperation.SIGN)
                                .build()));
        setAlternativeSignatureAttributes(dto,
                attributeEngine
                        .getOperationDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE_REQUEST, request.getUuid())
                                .operation(AttributeOperation.SIGN)
                                .purpose(AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY)
                                .build()));
    }

    private String fingerprintOf(X509Certificate certificate) throws CertificateEncodingException {
        return typeHandlerRegistry
                .require(CertificateType.X509.getCode())
                .parseCertificate(certificate.getEncoded())
                .orElseThrow(() -> new ValidationException("The certificate is not an X.509 certificate"))
                .properties()
                .fingerprint();
    }

    private void setAlternativeSignatureAttributes(CertificateRequestDetail dto, List<ResponseAttribute> attributes) {
        typeHandlerRegistry
                .find(dto.getCertificateType().getCode())
                .ifPresent(handler -> handler.setAlternativeSignatureAttributes(dto, attributes));
    }

    @Override
    public CertificateRequestKeys findRequestKeys(String csr, CertificateRequestFormat csrFormat, UUID keyUuid,
            UUID altKeyUuid, CertificateType certificateType)
            throws NoSuchAlgorithmException, CertificateRequestException {
        CertificateTypeHandler handler = requestHandlerOf(certificateType);
        // content that is not Base64 is refused by the decoder, before the handler reads it
        Base64.getDecoder().decode(csr);
        return requestKeys(handler, handler.readRequest(csr, csrFormat), keyUuid, altKeyUuid);
    }

    // by default, a request is an X.509 one
    private CertificateTypeHandler requestHandlerOf(CertificateType certificateType) {
        return typeHandlerRegistry
                .require((certificateType != null ? certificateType : CertificateType.X509).getCode());
    }

    /**
     * The given keys, else the inventory keys the request's public keys match, the ones
     * {@link #getCertificateRequestKey} would link it to.
     */
    private CertificateRequestKeys requestKeys(CertificateTypeHandler handler, ParsedRequest request, UUID keyUuid,
            UUID altKeyUuid) throws NoSuchAlgorithmException, CertificateRequestException {
        UUID key = keyUuid;
        PublicKey publicKey = key == null ? handler.publicKeyOf(request) : null;
        if (publicKey != null) {
            key = cryptographicKeyService.findKeyByFingerprint(publicKeyFingerprint(publicKey));
        }
        UUID altKey = altKeyUuid;
        PublicKey altPublicKey = altKey == null ? handler.alternativePublicKey(request).orElse(null) : null;
        if (altPublicKey != null) {
            altKey = cryptographicKeyService.findKeyByFingerprint(publicKeyFingerprint(altPublicKey));
        }
        return new CertificateRequestKeys(key, altKey);
    }

    private static boolean isEmpty(List<RequestAttribute> attributes) {
        return attributes == null || attributes.isEmpty();
    }

    private static String publicKeyFingerprint(PublicKey publicKey) throws NoSuchAlgorithmException {
        return CertificateUtil
                .getThumbprint(
                        Base64.getEncoder().encodeToString(publicKey.getEncoded()).getBytes(StandardCharsets.UTF_8));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    public CertificateDetail submitCertificateRequest(String certificateRequest,
            CertificateRequestFormat certificateRequestFormat, List<RequestAttribute> signatureAttributes,
            List<RequestAttribute> altSignatureAttributes, List<RequestAttribute> csrAttributes,
            List<RequestAttribute> issueAttributes, UUID keyUuid, UUID altKeyUuid, UUID raProfileUuid,
            UUID predecessorCertificateUuid, CertificateProtocolInfo protocolInfo, CertificateType certificateType)
            throws NoSuchAlgorithmException, ConnectorException, AttributeException, CertificateRequestException,
            NotFoundException {
        // Issue-attribute merge/validation is performed by the caller before the request transaction opens,
        // so no connector round-trip runs while this transaction (and its DB connection) is held.
        RaProfile raProfile = raProfileService.getRaProfileEntity(SecuredUUID.fromUUID(raProfileUuid));
        CertificateTypeHandler handler = requestHandlerOf(certificateType);

        // create certificate request from CSR and parse the data; content that is not Base64 is refused by the decoder
        Base64.getDecoder().decode(certificateRequest);
        ParsedRequest request = handler.readRequest(certificateRequest, certificateRequestFormat);

        // prepare certificate request data for certificate
        Certificate certificate = handler.stampRequested(handler.newCertificate(), request);

        certificate.setState(CertificateState.REQUESTED);
        certificate.setComplianceStatus(ComplianceStatus.NOT_CHECKED);
        certificate.setValidationStatus(CertificateValidationStatus.NOT_CHECKED);
        certificate.setRaProfileUuid(raProfileUuid);

        // Signature attributes are written under the connector of the key they belong to.
        CertificateRequestKeys signingKeys = isEmpty(signatureAttributes) && isEmpty(altSignatureAttributes)
                ? new CertificateRequestKeys(null, null)
                : requestKeys(handler, request, keyUuid, altKeyUuid);
        UUID signatureAttributeOwner = cryptographicKeyService.getSignAttributeOwner(signingKeys.keyUuid());
        UUID altSignatureAttributeOwner = cryptographicKeyService.getSignAttributeOwner(signingKeys.altKeyUuid());

        // Every certificate gets a request of its own, even for a CSR already stored: the compliance result kept on
        // the request is checked for the certificate's RA profile.
        // The stored content and the fingerprint come from the encoding the handler read, which is what the
        // connector gets, not from the content as it was submitted.
        CertificateRequestEntity certificateRequestEntity = handler.newCertificateRequest(request);
        certificateRequestEntity.setFingerprint(CertificateUtil.getThumbprint(request.encoded()));
        certificateRequestEntity.setContent(Base64.getEncoder().encodeToString(request.encoded()));
        certificateRequestRepository.save(certificateRequestEntity);

        List<ResponseAttribute> requestAttributes = attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, certificateRequestEntity.getUuid())
                        .build(), csrAttributes);
        List<ResponseAttribute> requestSignatureAttributes = attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, certificateRequestEntity.getUuid())
                        .connector(signatureAttributeOwner)
                        .operation(AttributeOperation.SIGN)
                        .build(), signatureAttributes);
        List<ResponseAttribute> requestAltSignatureAttributes = attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, certificateRequestEntity.getUuid())
                        .connector(altSignatureAttributeOwner)
                        .operation(AttributeOperation.SIGN)
                        .purpose(AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY)
                        .build(), altSignatureAttributes);

        if (keyUuid != null) {
            certificateRequestEntity.setKeyUuid(keyUuid);
        } else {
            keyUuid = getCertificateRequestKey(certificateRequestEntity, request.publicKey());
        }

        setCertificateRequestAltKey(altKeyUuid, certificateRequestEntity,
                handler.alternativePublicKey(request).orElse(null));

        certificate.setCertificateRequest(certificateRequestEntity);
        certificate.setCertificateRequestUuid(certificateRequestEntity.getUuid());
        certificate.setKeyUuid(keyUuid);
        certificate = certificateRepository.save(certificate);

        if (predecessorCertificateUuid != null) {
            associateCertificates(certificate.getSecuredUuid(), SecuredUUID.fromUUID(predecessorCertificateUuid));
        }

        if (protocolInfo != null) {
            setProtocolAssociations(protocolInfo, certificate);
        } else {
            // set owner of certificate to logged user when there is not protocol involved
            objectAssociationService.setOwnerFromProfile(Resource.CERTIFICATE, certificate.getUuid());
        }

        boolean tookOverPredecessorAttributes = isEmpty(csrAttributes) && isEmpty(signatureAttributes)
                && isEmpty(altSignatureAttributes)
                && takeOverReplayedRequestAttributes(predecessorCertificateUuid, certificateRequestEntity);

        CertificateDetail dto = certificate.mapToDto();
        typeHandlerRegistry.declareSupportedOperations(dto);
        if (tookOverPredecessorAttributes) {
            setCertificateRequestAttributes(dto.getCertificateRequest(), certificateRequestEntity);
        } else {
            dto.getCertificateRequest().setAttributes(requestAttributes);
            dto.getCertificateRequest().setSignatureAttributes(requestSignatureAttributes);
            setAlternativeSignatureAttributes(dto.getCertificateRequest(), requestAltSignatureAttributes);
        }
        dto
                .setIssueAttributes(attributeEngine
                        .createObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                .build(), issueAttributes));
        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.REQUEST, CertificateEventStatus.SUCCESS,
                        "Certificate request created", "");

        log.info("Certificate request submitted and certificate created {}", certificate);

        return dto;
    }

    /**
     * A renewal that reuses its predecessor's CSR submits no request attributes. Its request takes over those the
     * predecessor's request was submitted with, so a rekey of the renewed certificate signs with them, as a rekey of
     * the predecessor would.
     *
     * @return whether the request took over the predecessor's attributes
     */
    private boolean takeOverReplayedRequestAttributes(UUID predecessorCertificateUuid,
            CertificateRequestEntity certificateRequestEntity) {
        if (predecessorCertificateUuid == null) {
            return false;
        }
        Optional<CertificateRequestEntity> replayedRequest = certificateRepository
                .findByUuid(predecessorCertificateUuid)
                .map(Certificate::getCertificateRequest)
                .filter(predecessorRequest -> predecessorRequest
                        .getFingerprint()
                        .equals(certificateRequestEntity.getFingerprint()));
        replayedRequest
                .ifPresent(predecessorRequest -> attributeEngine
                        .copyObjectAttributeContent(Resource.CERTIFICATE_REQUEST, predecessorRequest.getUuid(),
                                certificateRequestEntity.getUuid()));
        return replayedRequest.isPresent();
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void applyProtocolAssociations(UUID certificateUuid, CertificateProtocolInfo protocolInfo)
            throws NotFoundException, AttributeException {
        Certificate certificate = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        setProtocolAssociations(protocolInfo, certificate);
    }

    private void setProtocolAssociations(CertificateProtocolInfo protocolInfo, Certificate certificate)
            throws NotFoundException, AttributeException {
        // A certificate keeps one association: completing a registration again after a refused approval, through any
        // protocol, re-attributes it.
        CertificateProtocolAssociation protocolAssociation = certificateProtocolAssociationRepository
                .findByCertificateUuid(certificate.getUuid())
                .orElseGet(CertificateProtocolAssociation::new);
        UUID protocolProfileUuid = protocolInfo.getProtocolProfileUuid();
        protocolAssociation.setCertificate(certificate);
        protocolAssociation.setProtocol(protocolInfo.getProtocol());
        protocolAssociation.setProtocolProfileUuid(protocolProfileUuid);
        protocolAssociation.setAdditionalProtocolUuid(protocolInfo.getAdditionalProtocolUuid());
        certificateProtocolAssociationRepository.save(protocolAssociation);
        certificate.setProtocolAssociation(protocolAssociation);
        ProtocolCertificateAssociations certificateAssociation = switch (protocolInfo.getProtocol()) {
            case ACME -> protocolCertificateAssociationsRepository.findByAcmeProfileUuid(protocolProfileUuid);
            case SCEP -> protocolCertificateAssociationsRepository.findByScepProfileUuid(protocolProfileUuid);
            case CMP -> protocolCertificateAssociationsRepository.findByCmpProfileUuid(protocolProfileUuid);
            case EST -> protocolCertificateAssociationsRepository.findByEstProfileUuid(protocolProfileUuid);
        };
        if (certificateAssociation != null) {
            if (certificateAssociation.getOwnerUuid() != null) {
                updateOwner(certificate.getSecuredUuid(), String.valueOf(certificateAssociation.getOwnerUuid()));
            }
            if (certificateAssociation.getGroupUuids() != null && !certificateAssociation.getGroupUuids().isEmpty()) {
                updateCertificateGroups(certificate.getSecuredUuid(),
                        new HashSet<>(certificateAssociation.getGroupUuids()));
            }
            if (certificateAssociation.getCustomAttributes() != null
                    && !certificateAssociation.getCustomAttributes().isEmpty()) {
                attributeEngine
                        .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                                certificateAssociation.getCustomAttributes());
            }
            certificateRepository.save(certificate);
        }
    }

    // only an X.509 request has an alternative key
    private void setCertificateRequestAltKey(UUID altKeyUuid, CertificateRequestEntity certificateRequestEntity,
            PublicKey altPublicKey) throws NoSuchAlgorithmException {
        X509CertificateRequestEntity x509Request = X509CertificateRequestEntity.fromOrNull(certificateRequestEntity);
        if (x509Request == null) {
            return;
        }
        if (altKeyUuid != null) {
            x509Request.setAltKeyUuid(altKeyUuid);
            if (altPublicKey != null) {
                x509Request
                        .setAltPublicKeyAlgorithm(
                                CertificateUtil.getKeyAlgorithmStringFromProviderName(altPublicKey.getAlgorithm()));
            }
        } else if (altPublicKey != null) {
            setCertificateRequestAltKey(x509Request, altPublicKey);
        }
    }

    private UUID getCertificateRequestKey(CertificateRequestEntity certificateRequest, PublicKey csrPublicKey)
            throws NoSuchAlgorithmException {
        if (certificateRequest.getKeyUuid() != null) {
            return certificateRequest.getKeyUuid();
        }

        String fingerprint = publicKeyFingerprint(csrPublicKey);
        UUID keyUuid = cryptographicKeyService.findKeyByFingerprint(fingerprint);
        if (keyUuid == null) {
            keyUuid = cryptographicKeyService
                    .uploadCertificatePublicKey(
                            "certKey_" + Objects
                                    .requireNonNullElse(certificateRequest.getCommonName(),
                                            certificateRequest.getFingerprint()),
                            csrPublicKey, KeySizeUtil.getKeyLength(csrPublicKey), fingerprint);
        }
        certificateRequest.setKeyUuid(keyUuid);
        return keyUuid;
    }

    private void setCertificateRequestAltKey(X509CertificateRequestEntity certificateRequest, PublicKey csrPublicKey)
            throws NoSuchAlgorithmException {
        if (certificateRequest.getAltKeyUuid() != null) {
            return;
        }

        String fingerprint = publicKeyFingerprint(csrPublicKey);
        UUID altKeyUuid = cryptographicKeyService.findKeyByFingerprint(fingerprint);
        if (altKeyUuid == null) {
            altKeyUuid = cryptographicKeyService
                    .uploadCertificatePublicKey(
                            "altCertKey_" + Objects
                                    .requireNonNullElse(certificateRequest.getCommonName(),
                                            certificateRequest.getFingerprint()),
                            csrPublicKey, KeySizeUtil.getKeyLength(csrPublicKey), fingerprint);
        }
        certificateRequest.setAltKeyUuid(altKeyUuid);
        certificateRequest
                .setAltPublicKeyAlgorithm(
                        CertificateUtil.getKeyAlgorithmStringFromProviderName(csrPublicKey.getAlgorithm()));
    }

    private static ParsedCertificate readIssuedCertificate(CertificateTypeHandler handler, String certificateData,
            CertificateType requestedType) {
        String refusal = "The authority returned content that is not a certificate of type " + requestedType.getLabel();
        byte[] content;
        try {
            content = CertificateUtil.decodeCertificateContent(certificateData);
        } catch (IllegalArgumentException e) {
            throw new IssuedCertificateRefusedException(refusal);
        }
        return handler.parseCertificate(content).orElseThrow(() -> new IssuedCertificateRefusedException(refusal));
    }

    /** Links the alternative key of a hybrid X.509 certificate; other types have none. */
    private void uploadAlternativeKey(Certificate certificate, ParsedCertificate issued) throws CertificateException {
        Optional<byte[]> alternativeKey = CertificateUtil.alternativeKeyOf(issued);
        if (alternativeKey.isPresent()) {
            uploadCertificateKey(null, certificate, alternativeKey.get());
        }
    }

    @Override
    public void uploadCertificateKeys(Certificate certificate, ParsedCertificate content) throws CertificateException {
        uploadCertificateKey(content.properties().publicKey(), certificate,
                CertificateUtil.alternativeKeyOf(content).orElse(null));
    }

    @Override
    public CertificateDetail issueRequestedCertificate(UUID uuid, String certificateData, List<MetadataAttribute> meta)
            throws CertificateException, NoSuchAlgorithmException, AlreadyExistException, NotFoundException,
            AttributeException {
        return issueRequestedCertificate(uuid, certificateData, meta, null);
    }

    @Override
    public CertificateDetail issueRequestedCertificate(UUID uuid, String certificateData, List<MetadataAttribute> meta,
            CertificateType returnedType) throws CertificateException, NoSuchAlgorithmException, AlreadyExistException,
            NotFoundException, AttributeException {
        Certificate requested = certificateRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        CertificateType requestedType = requested.getCertificateType();
        if (returnedType != null && returnedType != requestedType) {
            throw new IssuedCertificateRefusedException(
                    "The authority returned a certificate of type %s where %s was requested"
                            .formatted(returnedType.getLabel(), requestedType.getLabel()));
        }
        CertificateTypeHandler handler = typeHandlerRegistry.require(requestedType.getCode());
        ParsedCertificate issued = readIssuedCertificate(handler, certificateData, requestedType);
        String fingerprint = issued.properties().fingerprint();
        if (certificateRepository.findByFingerprint(fingerprint).isPresent()) {
            throw new AlreadyExistException("Certificate already exists with fingerprint " + fingerprint);
        }
        Certificate certificate = handler.stampIssued(requested, issued);
        CertificateContent certificateContent = checkAddCertificateContent(fingerprint, handler.contentToStore(issued));
        certificate.setFingerprint(fingerprint);
        certificate.setCertificateContent(certificateContent);
        certificate.setCertificateContentId(certificateContent.getId());

        // if key association is not sent, search in key inventory by fingerprint
        if (certificate.getKeyUuid() == null && certificate.getPublicKeyFingerprint() != null) {
            UUID keyUuid = cryptographicKeyService.findKeyByFingerprint(certificate.getPublicKeyFingerprint());
            certificate.setKeyUuid(keyUuid);
        }

        uploadAlternativeKey(certificate, issued);

        stateMachine
                .transition(certificate, CertificateState.ISSUED, CertificateEvent.ISSUE,
                        "Issued using RA Profile " + certificate.getRaProfile().getName());
        // A pre-registered certificate's issuance window governed only this initial issuance; clear it so the
        // authorization retained for a later renew/rekey carries no stale deadline. No-op for non-registered certs.
        registrationAuthorizationWriter.clearIssuanceWindow(uuid);

        for (CertificateRelation relation : certificate.getPredecessorRelations()) {
            relation.setRelationType(determineRelationType(certificate, relation.getPredecessorCertificate()));
            certificateRelationRepository.save(relation);
        }

        // save metadata
        UUID connectorUuid = certificate.getRaProfile().getAuthorityInstanceReference().getConnectorUuid();

        attributeEngine
                .updateMetadataAttributes(meta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorUuid)
                                .build());

        log.info("Certificate was successfully issued. {}", certificate.getUuid());

        CertificateDetail dto = certificate.mapToDto();
        typeHandlerRegistry.declareSupportedOperations(dto);
        if (dto.getCertificateRequest() != null) {
            setCertificateRequestAttributes(dto.getCertificateRequest(), certificate.getCertificateRequest());
        }
        dto
                .setMetadata(attributeEngine
                        .getMappedMetadataContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .build()));
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid()));

        // check validity of certificate async from queue
        applicationEventPublisher.publishEvent(new CertificateValidationEvent(certificate.getUuid()));

        return dto;
    }

    private Map<String, Date> renewalWindowStarts(List<UUID> certificateUuids) {
        return renewalInfoRepository
                .findByCertificateUuidIn(certificateUuids)
                .stream()
                .filter(info -> info.getWindowStart() != null)
                .collect(Collectors
                        .toMap(info -> info.getCertificateUuid().toString(), info -> Date.from(info.getWindowStart())));
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.LIST)
    public List<CertificateDto> listScepCaCertificates(SecurityFilter filter, boolean intuneEnabled) {
        setupSecurityFilter(filter);
        List<Certificate> certificates = certificateRepository
                .findUsingSecurityFilter(filter, CertificateRepository.FETCH_GROUPS_AND_OWNER,
                        CertificateEligibilityUtil.constructQueryScepCaCertAcceptable(intuneEnabled));
        return certificates.stream().map(Certificate::mapToListDto).toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.LIST)
    public List<CertificateDto> listCmpSigningCertificates(SecurityFilter filter) {
        setupSecurityFilter(filter);

        List<Certificate> certificates = certificateRepository
                .findUsingSecurityFilter(filter, CertificateRepository.FETCH_GROUPS_AND_OWNER,
                        CertificateEligibilityUtil.constructQueryCmpSigningCertAcceptable());

        return certificates.stream().map(Certificate::mapToListDto).toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.LIST)
    public List<CertificateDto> listDigitalSigningCertificates(SecurityFilter filter,
            SigningWorkflowType signingWorkflowType, boolean qualifiedTimestamp,
            CertificatePurposeRequirements certificatePurpose) {
        setupSecurityFilter(filter);

        List<Certificate> certificates = certificateRepository
                .findUsingSecurityFilter(filter, CertificateRepository.FETCH_GROUPS_AND_OWNER,
                        CertificateEligibilityUtil
                                .constructQueryDigitalSigningCertAcceptable(signingWorkflowType, qualifiedTimestamp,
                                        certificatePurpose));
        return certificates.stream().map(Certificate::mapToListDto).toList();
    }

    @Override
    public int handleExpiringCertificates(OffsetDateTime runTimestamp) {
        List<UUID> expiringCertificates = certificateRepository.findExpiringCertificatesWithoutRenewal();
        for (UUID uuid : expiringCertificates) {
            eventProducer.produceMessage(CertificateExpiringEventHandler.constructEventMessages(uuid, runTimestamp));
        }
        return expiringCertificates.size();
    }

    @Override
    public int handleRenewalDueCertificates(OffsetDateTime runTimestamp) {
        Instant now = Instant.now();
        List<UUID> renewalDueCertificates = certificateRepository
                .findUuidsUsingSecurityFilter(SecurityFilter.create(), (root, cb, cr) -> cb
                        .and(cb
                                .lessThanOrEqualTo(
                                        root.join(Certificate_.renewalInfo).get(CertificateRenewalInfo_.windowStart),
                                        now),
                                RenewalEligibility.awaitingRenewalOrLocationRenewal(root, cb, cr)),
                        null, null);
        for (UUID uuid : renewalDueCertificates) {
            eventProducer.produceMessage(CertificateRenewalDueEventHandler.constructEventMessages(uuid, runTimestamp));
        }
        return renewalDueCertificates.size();
    }

    @Override
    public int handleNonCompliantCertificatesReminders(OffsetDateTime runTimestamp) {
        List<UUID> certificates = certificateRepository.findNonCompliantCertificatesWithReminders(runTimestamp);
        for (UUID uuid : certificates) {
            eventProducer
                    .produceMessage(
                            CertificateNotCompliantEventHandler.constructReminderEventMessage(uuid, runTimestamp));
        }
        return certificates.size();
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ARCHIVE)
    public void archiveCertificate(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = certificateRepository
                .findByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException("Certificate", uuid));
        certificate.setArchived(true);
        certificateRepository.save(certificate);
        certificateEventHistoryService
                .addEventHistory(uuid.getValue(), CertificateEvent.ARCHIVE, CertificateEventStatus.SUCCESS,
                        "Certificate has been archived.", "");
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ARCHIVE)
    public void unarchiveCertificate(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = certificateRepository
                .findByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException("Certificate", uuid));
        certificate.setArchived(false);
        certificateRepository.save(certificate);
        certificateEventHistoryService
                .addEventHistory(uuid.getValue(), CertificateEvent.UNARCHIVE, CertificateEventStatus.SUCCESS,
                        "Certificate has been unarchived.", "");
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ARCHIVE)
    public void bulkArchiveCertificates(List<SecuredUUID> securedUuids) {
        List<UUID> uuids = securedUuids.stream().map(SecuredUUID::getValue).distinct().toList();
        certificateRepository.lockInUuidOrder(uuids);
        certificateRepository.archiveCertificates(true, uuids);
        for (UUID uuid : uuids) {
            certificateEventHistoryService
                    .addEventHistory(uuid, CertificateEvent.ARCHIVE, CertificateEventStatus.SUCCESS,
                            "Certificate has been archived.", "");
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.ARCHIVE)
    public void bulkUnarchiveCertificates(List<SecuredUUID> securedUuids) {
        List<UUID> uuids = securedUuids.stream().map(SecuredUUID::getValue).distinct().toList();
        certificateRepository.lockInUuidOrder(uuids);
        certificateRepository.archiveCertificates(false, uuids);
        for (UUID uuid : uuids) {
            certificateEventHistoryService
                    .addEventHistory(uuid, CertificateEvent.UNARCHIVE, CertificateEventStatus.SUCCESS,
                            "Certificate has been unarchived.", "");
        }
    }

    @Override
    public void updateCertificateDNs(String oid, String newCode, String oldCode) {
        String regex = "([!$()*+.:<=>?\\[\\\\\\]^{|}\\-])";
        String escapedOid = oid.replaceAll(regex, "\\\\$1");
        String escapedOldCode = oldCode.replaceAll(regex, "\\\\$1");

        // Only the certificates locked in UUID order: one that matches only once they are locked is left as it is
        List<UUID> locked = certificateRepository.lockByDnAttributeOid(escapedOid);
        if (locked.isEmpty()) {
            return;
        }
        for (int from = 0; from < locked.size(); from += DN_UPDATE_BATCH_SIZE) {
            List<UUID> batch = locked.subList(from, Math.min(from + DN_UPDATE_BATCH_SIZE, locked.size()));
            certificateRepository.updateCertificateIssuerDN(escapedOid, newCode, escapedOldCode, batch);
            certificateRepository.updateCertificateSubjectDN(escapedOid, newCode, escapedOldCode, batch);
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public CertificateRelationsDto getCertificateRelations(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = getCertificateEntity(uuid);
        CertificateRelationsDto certificateRelationsDto = new CertificateRelationsDto();
        certificateRelationsDto.setCertificateUuid(uuid.getValue());
        List<CertificateSimpleDto> successorCertificates = new ArrayList<>();
        for (CertificateRelation successorRelation : certificate.getSuccessorRelations()) {
            successorCertificates
                    .add(successorRelation
                            .getSuccessorCertificate()
                            .mapToSimpleDto(successorRelation.getRelationType()));
        }
        certificateRelationsDto.setSuccessorCertificates(successorCertificates);
        List<CertificateSimpleDto> predecessorCertificates = new ArrayList<>();
        for (CertificateRelation predecessorRelation : certificate.getPredecessorRelations()) {
            predecessorCertificates
                    .add(predecessorRelation
                            .getPredecessorCertificate()
                            .mapToSimpleDto(predecessorRelation.getRelationType()));
        }
        certificateRelationsDto.setPredecessorCertificates(predecessorCertificates);
        return certificateRelationsDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void associateCertificates(SecuredUUID uuid, SecuredUUID certificateUuid) throws NotFoundException {
        Certificate certificate = getCertificateEntity(uuid);
        Certificate associatedCertificate = getCertificateEntity(certificateUuid);

        associateCertificateEntities(certificate, associatedCertificate);
    }

    /**
     * Entity variant of {@link #associateCertificates(SecuredUUID, SecuredUUID)} for callers that already hold both
     * certificates in the current transaction. Throws only runtime exceptions, so it can run after other writes without
     * a checked exception committing them under default rollback rules.
     */
    private void associateCertificateEntities(Certificate certificate, Certificate associatedCertificate) {
        if (certificate.getUuid().equals(associatedCertificate.getUuid())) {
            throw new ValidationException("Cannot associate certificate with itself as successor/predecessor.");
        }

        validateSubjectTypes(certificate, associatedCertificate);
        if (certificate.getCertificateType() != associatedCertificate.getCertificateType()) {
            throw new ValidationException("Cannot associate certificates of different types: %s and %s"
                    .formatted(certificate.getCertificateType().getLabel(),
                            associatedCertificate.getCertificateType().getLabel()));
        }

        CertificateRelation certificateRelation = new CertificateRelation();
        CertificateRelationId id = determineCertificateRelationId(certificate, associatedCertificate);
        Certificate successorCertificate = id.getSuccessorCertificateUuid().equals(certificate.getUuid())
                ? certificate
                : associatedCertificate;
        Certificate predecessorCertificate = id.getPredecessorCertificateUuid().equals(certificate.getUuid())
                ? certificate
                : associatedCertificate;

        if (certificateRelationRepository.existsById(id) || certificateRelationRepository
                .existsById(new CertificateRelationId(id.getPredecessorCertificateUuid(),
                        id.getSuccessorCertificateUuid()))) {
            throw new ValidationException("Association for certificates %s and %s already exists"
                    .formatted(associatedCertificate.getUuid(), certificate.getUuid()));
        }
        if (!(predecessorCertificate.getState() == CertificateState.ISSUED
                || predecessorCertificate.getState() == CertificateState.REVOKED)) {
            throw new ValidationException(
                    "Certificate %s is not issued or revoked and cannot be a predecessor certificate for certificate %s"
                            .formatted(id.getPredecessorCertificateUuid(), id.getSuccessorCertificateUuid()));
        }

        certificateRelation.setId(id);

        CertificateState successorCertificateState = successorCertificate.getState();
        if (successorCertificateState == CertificateState.FAILED
                || successorCertificateState == CertificateState.REJECTED) {
            throw new ValidationException(
                    "Certificate %s state is failed or rejected and cannot be a successor certificate for certificate %s"
                            .formatted(id.getSuccessorCertificateUuid(), id.getPredecessorCertificateUuid()));
        }
        if (successorCertificateHasBeenIssued(successorCertificateState)) {
            certificateRelation.setRelationType(determineRelationType(certificate, associatedCertificate));
        } else {
            certificateRelation.setRelationType(CertificateRelationType.PENDING);
        }

        certificateRelation.setPredecessorCertificate(predecessorCertificate);
        certificateRelation.setSuccessorCertificate(successorCertificate);
        certificateRelationRepository.save(certificateRelation);
        certificateEventHistoryService
                .addEventHistory(id.getSuccessorCertificateUuid(), CertificateEvent.UPDATE_ENTITY,
                        CertificateEventStatus.SUCCESS,
                        "Predecessor certificate %s has been associated with the certificate by relation type %s"
                                .formatted(id.getPredecessorCertificateUuid(),
                                        certificateRelation.getRelationType().getLabel()),
                        "");
        certificateEventHistoryService
                .addEventHistory(id.getPredecessorCertificateUuid(), CertificateEvent.UPDATE_ENTITY,
                        CertificateEventStatus.SUCCESS,
                        "Successor certificate %s has been associated with the certificate by relation type %s"
                                .formatted(id.getSuccessorCertificateUuid(),
                                        certificateRelation.getRelationType().getLabel()),
                        "");

    }

    private static void validateSubjectTypes(Certificate certificate, Certificate associatedCertificate) {
        if (certificate.getSubjectType() != null && associatedCertificate.getSubjectType() != null) {
            CertificateSubjectType subjectType1 = (certificate
                    .getSubjectType() == CertificateSubjectType.SELF_SIGNED_END_ENTITY)
                            ? CertificateSubjectType.END_ENTITY
                            : certificate.getSubjectType();

            CertificateSubjectType subjectType2 = (associatedCertificate
                    .getSubjectType() == CertificateSubjectType.SELF_SIGNED_END_ENTITY)
                            ? CertificateSubjectType.END_ENTITY
                            : associatedCertificate.getSubjectType();

            if (subjectType1 != subjectType2) {
                throw new ValidationException("Certificate subject types do not match: " + certificate.getSubjectType()
                        + " vs " + associatedCertificate.getSubjectType());
            }
        }
    }

    private static boolean successorCertificateHasBeenIssued(CertificateState successorCertificateState) {
        return successorCertificateState == CertificateState.ISSUED
                || successorCertificateState == CertificateState.REVOKED;
    }

    // a certificate of another type, or of a type without a handler, can only replace the other
    private CertificateRelationType determineRelationType(Certificate certificate, Certificate associatedCertificate) {
        CertificateTypeHandler handler = certificate.getCertificateType() == associatedCertificate.getCertificateType()
                ? typeHandlerRegistry.find(certificate.getCertificateType().getCode()).orElse(null)
                : null;
        if (handler == null || !handler.sameHolderAndIssuer(certificate, associatedCertificate)) {
            return CertificateRelationType.REPLACEMENT;
        }
        return handler.sameKeys(certificate, associatedCertificate)
                ? CertificateRelationType.RENEWAL
                : CertificateRelationType.REKEY;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void removeCertificateAssociation(SecuredUUID uuid, SecuredUUID certificateUuid) throws NotFoundException {
        Certificate certificate = getCertificateEntity(uuid);
        Certificate associatedCertificate = getCertificateEntity(certificateUuid);
        CertificateRelationId id = determineCertificateRelationId(certificate, associatedCertificate);
        if (!certificateRelationRepository.existsById(id)) {
            throw new NotFoundException(CertificateRelation.class, id);
        }
        certificateRelationRepository.deleteById(id);
        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_ENTITY, CertificateEventStatus.SUCCESS,
                        "Certificate %s has been unassociated with the certificate"
                                .formatted(associatedCertificate.getUuid()),
                        "");
        certificateEventHistoryService
                .addEventHistory(associatedCertificate.getUuid(), CertificateEvent.UPDATE_ENTITY,
                        CertificateEventStatus.SUCCESS,
                        "Certificate %s has been unassociated with the certificate".formatted(certificate.getUuid()),
                        "");
    }

    private CertificateRelationId determineCertificateRelationId(Certificate certificate,
            Certificate associatedCertificate) {
        Date certNotBefore = certificate.getNotBefore();
        Date assocNotBefore = associatedCertificate.getNotBefore();
        // Decide which certificate is predecessor, if the first certificate was issued before the second, then it is
        // predecessor certificate
        UUID predecessorUuid = associatedCertificate.getUuid();
        UUID successorUuid = certificate.getUuid();
        if (certNotBefore != null && assocNotBefore != null && certNotBefore.before(assocNotBefore)) {
            predecessorUuid = certificate.getUuid();
            successorUuid = associatedCertificate.getUuid();
        }
        return new CertificateRelationId(successorUuid, predecessorUuid);
    }

    private void certificateComplianceCheck(Certificate certificate) {
        if (certificate.getRaProfile() != null) {
            try {
                complianceExternalService
                        .checkResourceObjectComplianceAsync(Resource.CERTIFICATE, certificate.getUuid());
            } catch (Exception e) {
                log.debug("Error when checking compliance: {}", e.getMessage());
            }
        }
    }

    public void switchRaProfile(SecuredUUID uuid, SecuredUUID raProfileUuid, List<RequestAttribute> identifyAttributes)
            throws NotFoundException, CertificateOperationException, AttributeException {
        Optional<RaProfileSwitch> identified = identifyForRaProfileSwitch(uuid, raProfileUuid, identifyAttributes);
        if (identified.isPresent()) {
            lockTheDestinationAsIdentified(identified.get());
            applyRaProfileSwitch(identified.get(), identifyAttributes);
        }
    }

    /**
     * A switch of the RA Profile of a certificate as the authority of the new RA Profile identified it, before anything
     * is locked.
     *
     * @param destinationAttributes the stored attributes of the new RA Profile and its authority as they were before
     * the authority was called, from {@link RaProfileRepository#findAttributesFingerprint}
     */
    private record RaProfileSwitch(Certificate certificate, RaProfile destination, String destinationAttributes,
            List<MetadataAttribute> identifiedMeta) {
    }

    /**
     * Has the authority of the new RA Profile identify the certificate, with no lock held.
     *
     * @return empty when the certificate already has the RA Profile
     */
    private Optional<RaProfileSwitch> identifyForRaProfileSwitch(SecuredUUID uuid, SecuredUUID raProfileUuid,
            List<RequestAttribute> identifyAttributes) throws NotFoundException, CertificateOperationException {
        Certificate certificate = getCertificateEntity(uuid);
        requireRaProfileSwitchable(certificate, certificate.isArchived(), certificate.getState());

        // check if there is change in RA profile compared to current state
        if ((raProfileUuid == null && certificate.getRaProfileUuid() == null)
                || (raProfileUuid != null && certificate.getRaProfileUuid() != null)
                        && certificate.getRaProfileUuid().toString().equals(raProfileUuid.toString())) {
            return Optional.empty();
        }
        if (raProfileUuid == null) {
            return Optional.of(new RaProfileSwitch(certificate, null, null, null));
        }
        RaProfile newRaProfile = raProfileRepository
                .findByUuid(raProfileUuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        String destinationAttributes = raProfileRepository.findAttributesFingerprint(newRaProfile.getUuid());
        List<MetadataAttribute> identifiedMeta = identifyByNewAuthority(certificate, newRaProfile, identifyAttributes);
        return Optional.of(new RaProfileSwitch(certificate, newRaProfile, destinationAttributes, identifiedMeta));
    }

    private void applyRaProfileSwitch(RaProfileSwitch identified, List<RequestAttribute> identifyAttributes)
            throws NotFoundException, CertificateOperationException, AttributeException {
        Certificate certificate = identified.certificate();
        RaProfile newRaProfile = identified.destination();
        List<MetadataAttribute> identifiedMeta = identified.identifiedMeta();
        RaProfile currentRaProfile = certificate.getRaProfile();
        String newRaProfileName = newRaProfile != null ? newRaProfile.getName() : UNDEFINED_CERTIFICATE_OBJECT_NAME;
        String currentRaProfileName = currentRaProfile != null
                ? currentRaProfile.getName()
                : UNDEFINED_CERTIFICATE_OBJECT_NAME;

        lockWithItsRaProfileAsRead(certificate);
        if (newRaProfile != null) {
            persistIdentifyAttributes(certificate, newRaProfile, identifyAttributes);
        }
        certificate.setRaProfile(newRaProfile);
        certificateRepository.save(certificate);
        renewalWindowWriter.onRaProfileChanged(certificate, currentRaProfile);

        // delete old metadata
        // An RA profile without an authority has no connector whose metadata could exist.
        if (currentRaProfile != null && currentRaProfile.getAuthorityInstanceReference() != null) {
            attributeEngine
                    .deleteObjectAttributesContent(AttributeType.META,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(currentRaProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .build());
            // The previous authority's identify values are relationship state, not provenance, and may carry
            // operator-typed secrets (the identify schema is connector-defined) — they must not linger on a
            // certificate that authority no longer governs. Issue/renew values stay: they record how the
            // certificate was created.
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(currentRaProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_IDENTIFY)
                                    .build());
        }

        // save metadata for identified certificate and run compliance
        if (newRaProfile != null) {
            UUID connectorUuid = newRaProfile.getAuthorityInstanceReference().getConnectorUuid();
            attributeEngine
                    .updateMetadataAttributes(identifiedMeta,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(connectorUuid)
                                    .build());

            try {
                complianceExternalService
                        .checkResourceObjectComplianceAsync(Resource.CERTIFICATE, certificate.getUuid());
            } catch (Exception e) {
                log.error("Error when checking compliance:", e);
            }
        }

        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                        CertificateEventStatus.SUCCESS, currentRaProfileName + " -> " + newRaProfileName, "");
    }

    /**
     * Locks the certificate before the switch writes anything of it, after the authority of the new RA Profile
     * identified it, as a deletion of an RA Profile locks its certificates before their attributes and renewal state.
     * Its trust row, if any, is locked first, as a trust change locks it before the certificate. The switch is checked
     * again as the certificate stands: a change of its RA Profile committed since it was read is not overwritten, and
     * the switch is refused and can be tried again.
     */
    private void lockWithItsRaProfileAsRead(Certificate certificate) throws NotFoundException {
        trustedCertificateRepository.lockByCertificateUuid(certificate.getUuid());
        if (certificateRepository.lockInUuidOrder(List.of(certificate.getUuid())).isEmpty()) {
            throw new NotFoundException(Certificate.class, certificate.getSecuredUuid());
        }
        CertificateRepository.RaProfileSwitchState committed = certificateRepository
                .findRaProfileSwitchState(certificate.getUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificate.getSecuredUuid()));
        requireRaProfileSwitchable(certificate, committed.getArchived(), committed.getState());
        if (!Objects.equals(committed.getRaProfileUuid(), certificate.getRaProfileUuid())) {
            throw new ValidationException("The RA Profile of certificate %s was changed meanwhile. Try again."
                    .formatted(certificate.getUuid()));
        }
    }

    /**
     * Holds the RA Profile the certificate moves to against changes while the switch writes, and refuses the switch
     * when its authority, or the attributes of either, changed since the authority identified the certificate: the
     * identification would then answer for settings the RA Profile no longer has.
     */
    private void lockTheDestinationAsIdentified(RaProfileSwitch identified) {
        RaProfile newRaProfile = identified.destination();
        if (newRaProfile == null) {
            return;
        }
        if (raProfileRepository
                .lockSharedWithAuthority(newRaProfile.getUuid(), newRaProfile.getAuthorityInstanceReferenceUuid())
                .isEmpty()
                || !Objects
                        .equals(identified.destinationAttributes(),
                                raProfileRepository.findAttributesFingerprint(newRaProfile.getUuid()))) {
            throw new ValidationException(
                    "RA Profile %s was deleted or changed meanwhile. Try again.".formatted(newRaProfile.getName()));
        }
        // Its renewal settings may have changed while the authority identified the certificate
        entityManager.refresh(newRaProfile);
    }

    private static void requireRaProfileSwitchable(Certificate certificate, boolean archived, CertificateState state) {
        if (archived) {
            throw new ValidationException("Certificate with UUID %s is archived and its RA Profile cannot be updated."
                    .formatted(certificate.getUuid()));
        }
        if (state == CertificateState.PENDING_ISSUE || state == CertificateState.PENDING_REVOKE) {
            throw new ValidationException(
                    "Cannot switch RA profile for certificate with a pending operation. Finalize or cancel the pending operation first. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }
    }

    /**
     * Every failure here is reported to the operator and then raised checked, so the caller's transaction survives to
     * keep that report -- for a discovery action trigger, an unchecked one would cost the trigger its history.
     */
    private List<MetadataAttribute> identifyByNewAuthority(Certificate certificate, RaProfile newRaProfile,
            List<RequestAttribute> identifyAttributes) throws CertificateOperationException {
        if (newRaProfile.getAuthorityInstanceReference() == null) {
            // The connector is never contacted, so this is not a rejection and must not be reported as one.
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String
                                    .format("RA profile %s has no authority instance, so the certificate cannot be identified.",
                                            newRaProfile.getName()),
                            null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. RA profile %s has no authority instance, so the certificate cannot be identified. Certificate: %s",
                            newRaProfile.getName(), certificate.toStringShort()));
        }
        // Validate the connector's identify-operation attributes against the schema — always, so a required
        // identify attribute is enforced even when the operator sends none. Kept outside the connector try below,
        // so a platform-side schema rejection is never attributed to a connector that was not contacted (the
        // structural failures raise ValidationException, which the connector try reports as a CA rejection).
        try {
            extendedAttributeService.mergeAndValidateIdentifyAttributes(newRaProfile, identifyAttributes);
        } catch (ConnectorException e) {
            // The identify schema listing itself failed — a genuine connector failure, not a schema rejection.
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String
                                    .format("Certificate not identified by authority of new RA profile %s. Certificate needs to be reissued.",
                                            newRaProfile.getName()),
                            null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. Certificate not identified by authority of new RA profile %s. Certificate: %s",
                            newRaProfile.getName(), certificate.toStringShort()));
        } catch (ValidationException | AttributeException | NotFoundException e) {
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String
                                    .format("Identify attributes rejected by schema of new RA profile %s: %s",
                                            newRaProfile.getName(), e.getMessage()),
                            null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. Identify attributes rejected by schema of new RA profile %s: %s. Certificate: %s",
                            newRaProfile.getName(), e.getMessage(), certificate.toStringShort()));
        }
        List<MetadataAttribute> identifiedMeta;
        try {
            AuthorityProviderAdapter adapter = adapterFactory
                    .forAuthority(newRaProfile.getAuthorityInstanceReference());
            identifiedMeta = adapter
                    .identify(newRaProfile, certificate.getCertificateContent().getContent(),
                            identifyAttributes != null ? identifyAttributes : List.of());
        } catch (ConnectorException e) {
            throw identifyConnectorFailure(certificate, newRaProfile, e);
        } catch (ValidationException e) {
            // A connector may reject identification for any policy it implements: trust anchor mismatch, validity,
            // key usage, RA-profile attribute violation. Forward its own reason so the operator sees the cause.
            String reason = identifyRejectionReason(e);
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String
                                    .format("Identification by authority of new RA profile %s rejected the certificate: %s",
                                            newRaProfile.getName(), reason),
                            null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. Identification by authority of new RA profile %s rejected the certificate: %s. Certificate: %s",
                            newRaProfile.getName(), reason, certificate.toStringShort()));
        } catch (UnsupportedAuthorityVersionException e) {
            // Its message names a connector-reported version stored unvalidated, so only the RA profile goes outward.
            log
                    .warn("RA profile {} has an authority the platform cannot dispatch to: {}", newRaProfile.getName(),
                            e.getMessage(), e);
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String
                                    .format("Authority of RA profile %s uses a connector interface version this platform does not support.",
                                            newRaProfile.getName()),
                            null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. Authority of RA profile %s uses a connector interface version this platform does not support. Certificate: %s",
                            newRaProfile.getName(), certificate.toStringShort()));
        }
        return identifiedMeta;
    }

    private void persistIdentifyAttributes(Certificate certificate, RaProfile newRaProfile,
            List<RequestAttribute> identifyAttributes) throws CertificateOperationException {
        // Persist only after the authority accepted the identification: the adapter takes the values as a
        // parameter, so nothing needs the write earlier, a rejected identification leaves no write behind, and no
        // row lock is held across the connector round trips. The write replaces this (certificate, connector)
        // slot, so re-identifying against a connector the certificate was assigned to before cannot resurface a
        // previous stint's values.
        try {
            attributeEngine
                    .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, certificate.getUuid())
                            .connector(newRaProfile.getAuthorityInstanceReference().getConnectorUuid())
                            .operation(AttributeOperation.CERTIFICATE_IDENTIFY)
                            .build(), identifyAttributes);
        } catch (AttributeException | ValidationException e) {
            certificateEventHistoryService
                    .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                            CertificateEventStatus.FAILED,
                            String.format("Failed to persist identify attributes: %s", e.getMessage()), null);
            throw new CertificateOperationException(String
                    .format("Cannot switch RA profile for certificate. Failed to persist identify attributes: %s. Certificate: %s",
                            e.getMessage(), certificate.toStringShort()));
        }
    }

    /**
     * Records the failed identification and builds the error to raise. A connector that explains the failure in its
     * problem document's {@code detail} gets its words forwarded, as the contract obliges it to keep that field free of
     * secrets and internals; without one, the failure is reported as the certificate needing to be reissued.
     */
    private CertificateOperationException identifyConnectorFailure(Certificate certificate, RaProfile newRaProfile,
            ConnectorException e) {
        String reason = identifyConnectorReason(e);
        String notIdentified = "Certificate not identified by authority of new RA profile %s"
                .formatted(newRaProfile.getName());
        String cause = reason == null ? notIdentified : notIdentified + ": " + reason;
        String historyMessage = reason == null ? notIdentified + ". Certificate needs to be reissued." : cause;
        certificateEventHistoryService
                .addEventHistorySurvivingRollback(certificate.getUuid(), CertificateEvent.UPDATE_RA_PROFILE,
                        CertificateEventStatus.FAILED, historyMessage, null);
        return new CertificateOperationException("Cannot switch RA profile for certificate. %s. Certificate: %s"
                .formatted(cause, certificate.toStringShort()));
    }

    /** The {@code detail} of the connector's problem document, or {@code null} when it sent none. */
    static String identifyConnectorReason(ConnectorException e) {
        if (!(e instanceof ConnectorProblemException problem)) {
            return null;
        }
        String detail = problem.getProblemDetail().getDetail();
        return detail == null || detail.isBlank() ? null : detail.strip();
    }

    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void updateCertificateGroups(SecuredUUID uuid, Set<UUID> groupUuids) throws NotFoundException {
        updateCertificateGroups(getCertificateEntityWithAssociations(uuid), groupUuids);
    }

    private void updateCertificateGroups(Certificate certificate, Set<UUID> groupUuids) throws NotFoundException {
        if (certificate.isArchived()) {
            throw new ValidationException("Certificate with UUID %s is archived and its groups cannot be updated."
                    .formatted(certificate.getUuid()));
        }

        if (groupUuids == null) {
            groupUuids = new HashSet<>();
        }

        // check if there is change in group compared to current state
        Set<UUID> currentGroups = certificate.getGroups().stream().map(Group::getUuid).collect(Collectors.toSet());
        if (currentGroups.equals(groupUuids)) {
            return;
        }

        String currentGroupNames = certificate.getGroups().isEmpty()
                ? UNDEFINED_CERTIFICATE_OBJECT_NAME
                : String.join(", ", certificate.getGroups().stream().map(Group::getName).toList());
        Set<Group> newGroups = objectAssociationService
                .setGroups(Resource.CERTIFICATE, certificate.getUuid(), groupUuids);
        String newGroupNames = newGroups.isEmpty()
                ? UNDEFINED_CERTIFICATE_OBJECT_NAME
                : String.join(", ", newGroups.stream().map(Group::getName).toList());

        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_GROUP, CertificateEventStatus.SUCCESS,
                        currentGroupNames + " -> " + newGroupNames, "");
    }

    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.UPDATE)
    public void updateOwner(SecuredUUID uuid, String ownerUuid) throws NotFoundException {
        updateOwner(getCertificateEntityWithAssociations(uuid), ownerUuid);
    }

    private void updateOwner(Certificate certificate, String ownerUuid) throws NotFoundException {
        if (certificate.isArchived()) {
            throw new ValidationException("Certificate with UUID %s is archived and its owner cannot be updated."
                    .formatted(certificate.getUuid()));
        }

        // if there is no change, do not update and save request to Auth service
        if ((ownerUuid == null && certificate.getOwner() == null)
                || (ownerUuid != null && certificate.getOwner() != null)
                        && certificate.getOwner().getUuid().equals(UUID.fromString(ownerUuid))) {
            return;
        }

        UUID newOwnerUuid = ownerUuid == null ? null : UUID.fromString(ownerUuid);
        String currentOwnerName = certificate.getOwner() == null
                ? UNDEFINED_CERTIFICATE_OBJECT_NAME
                : certificate.getOwner().getOwnerUsername();

        String newOwnerName = UNDEFINED_CERTIFICATE_OBJECT_NAME;
        if (newOwnerUuid == null) {
            certificate.setOwner(null);
        }
        certificateRepository.save(certificate);
        NameAndUuidDto newOwner = objectAssociationService
                .setOwner(Resource.CERTIFICATE, certificate.getUuid(), newOwnerUuid);
        if (newOwner != null) {
            newOwnerName = newOwner.getName();
        }

        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_OWNER, CertificateEventStatus.SUCCESS,
                        "%s -> %s"
                                .formatted(currentOwnerName,
                                        newOwnerName == null ? UNDEFINED_CERTIFICATE_OBJECT_NAME : newOwnerName),
                        "");
    }

    private void setupSecurityFilter(SecurityFilter filter) {
        filter.setParentRefProperty(Certificate_.raProfileUuid.getName());
    }

    private ICertificateValidator getCertificateValidator(CertificateType certificateType) {
        ICertificateValidator certificateValidator = certificateValidatorMap.get(certificateType.getCode());
        if (certificateValidator == null) {
            throw new ValidationException(
                    "Unsupported certificate type validator for certificate type " + certificateType.getLabel());
        }
        return certificateValidator;
    }

    @Override
    public ResourceObjectContentData getResourceObjectContent(UUID uuid) throws NotFoundException, AttributeException {
        ResourceCertificateContentData contentData = new ResourceCertificateContentData();
        Certificate certificate = getCertificateEntity(SecuredUUID.fromUUID(uuid));
        contentData.setCertificateType(certificate.getCertificateType());
        if (certificate.getCertificateContent() == null) {
            throw new AttributeException("Certificate without content cannot be set as resource object in attribute.");
        }
        contentData.setContent(certificate.getCertificateContent().getContent());
        return contentData;
    }

    /**
     * Builds a human-readable rejection reason from a connector's {@link ValidationException}.
     *
     * <p>
     * Joins all non-blank {@link ValidationError} descriptions with {@code "; "}. When no usable description is
     * available, falls back to {@link Throwable#getMessage()}, then to a fixed placeholder so the surrounding
     * operator-facing message never ends with an empty fragment. Filtering null / blank descriptions also avoids the
     * {@code NullPointerException} {@code Collectors.joining} would otherwise throw.
     * </p>
     */
    static String identifyRejectionReason(ValidationException e) {
        String joined = e.getErrors() == null
                ? ""
                : e
                        .getErrors()
                        .stream()
                        .map(ValidationError::getErrorDescription)
                        .filter(s -> s != null && !s.isBlank())
                        .collect(Collectors.joining("; "));
        if (!joined.isBlank()) {
            return joined;
        }
        if (e.getMessage() != null && !e.getMessage().isBlank()) {
            return e.getMessage();
        }
        return "no reason supplied by connector";
    }

}
