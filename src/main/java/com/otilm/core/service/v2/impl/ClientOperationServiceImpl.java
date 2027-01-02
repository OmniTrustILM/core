package com.otilm.core.service.v2.impl;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ConnectorClientException;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.CancelPendingCertificateRequestDto;
import com.otilm.api.model.client.certificate.ManuallyIssueCertificateRequestDto;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.location.PushToLocationRequestDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.connector.v2.CertificateOperationCancelRequestDto;
import com.otilm.api.model.connector.v3.certificate.CertificateRequestContent;
import com.otilm.api.model.connector.v3.certificate.X509RequestContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.authority.CertificateRevocationReason;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.SupportedCertificateTypeDto;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.logging.enums.OperationResult;
import com.otilm.api.model.core.logging.records.ResourceObjectIdentity;
import com.otilm.api.model.core.settings.CertificateRegistrationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.v2.AvailableOperationsDto;
import com.otilm.api.model.core.v2.CertificateOperationKind;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRegistrationDto;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRevocationDto;
import com.otilm.api.model.core.v2.OperationSupport;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.CertificateRequestAttributeProjector;
import com.otilm.core.attribute.engine.AttributeContentPurpose;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.request.IssuanceDefinitionResolver;
import com.otilm.core.certificate.request.NonCompliantCertificateRequestException;
import com.otilm.core.certificate.request.RegisterWireBuilder;
import com.otilm.core.certificate.request.RequestAttributePolicyViolationException;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.IssuedCertificateRefusedException;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.certificate.type.RequestFormatResolver;
import com.otilm.core.certificate.type.RequestSigning;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfileVersion;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateLocation;
import com.otilm.core.dao.entity.CertificateProtocolAssociation;
import com.otilm.core.dao.entity.CertificateRegistration;
import com.otilm.core.dao.entity.CertificateRegistrationAuthorization;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.dao.repository.ApprovalProfileRelationRepository;
import com.otilm.core.dao.repository.CertificateLocationRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository.StoredCsr;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.events.handlers.CertificateActionPerformedEventHandler;
import com.otilm.core.events.handlers.CertificateRegisteredEventHandler;
import com.otilm.core.exception.ConnectorAcceptedButLocalFailureException;
import com.otilm.core.logging.LoggerWrapper;
import com.otilm.core.logging.RedactedFailure;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.messaging.model.IssueActionData;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.crypto.AttributesWithOwner;
import com.otilm.core.model.request.CertificateRequestKeys;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CertificateInternalService.SuccessorSource;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.CryptographicKeyExternalService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.LocationExternalService;
import com.otilm.core.service.LocationInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.authority.AdapterOperationOutcome;
import com.otilm.core.service.handler.authority.AdapterOperationResult;
import com.otilm.core.service.handler.authority.AsyncOperationCapability;
import com.otilm.core.service.handler.authority.AuthorityIssuerChain;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.handler.authority.AuthorityRevokeFailures;
import com.otilm.core.service.handler.authority.CancelNotSentException;
import com.otilm.core.service.handler.authority.CancelOutcome;
import com.otilm.core.service.handler.authority.CertificateOperation;
import com.otilm.core.service.handler.authority.RegisterCapability;
import com.otilm.core.service.handler.authority.lifecycle.CertificateStateMachine;
import com.otilm.core.service.registration.CertificateRegistrationDefaults;
import com.otilm.core.service.registration.RegistrationChallengeGate;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.service.renewal.auto.LocationReplacementFailureRecorder;
import com.otilm.core.service.v2.CancelConfirmation;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.service.writer.CertificatePendingIssueClaimWriter;
import com.otilm.core.service.writer.CertificatePendingRevokeWriter;
import com.otilm.core.service.writer.CertificateRequestWriter;
import com.otilm.core.service.writer.registration.CertificateRegistrationAuthorizationWriter;
import com.otilm.core.service.writer.registration.CertificateRegistrationWriter;
import com.otilm.core.service.writer.statuspoll.CertificateStatusPollWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.MetaDefinitions;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.apache.commons.lang3.StringUtils;
import org.bouncycastle.asn1.x509.Extension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.retry.support.RetryTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.api.model.core.certificate.CertificateOperation.ENROLL_ACME;
import static com.otilm.api.model.core.certificate.CertificateOperation.ENROLL_CMP;
import static com.otilm.api.model.core.certificate.CertificateOperation.ENROLL_EST;
import static com.otilm.api.model.core.certificate.CertificateOperation.ENROLL_SCEP;
import static com.otilm.api.model.core.certificate.CertificateOperation.PUSH_TO_LOCATION;
import static com.otilm.api.model.core.certificate.CertificateOperation.REKEY;
import static com.otilm.api.model.core.certificate.CertificateOperation.RENEW;
import static com.otilm.api.model.core.certificate.CertificateOperation.REVOKE;
import static com.otilm.core.certificate.request.NonCompliantCertificateRequestException.REQUEST_NOT_COMPLIANT;

@Service("clientOperationServiceImplV2")
// Roll back on any exception, checked included, so a failure inside one of these transactions commits no partial state.
// Entry points that queue an action, and the revoke attribute endpoints, override this with a NOT_SUPPORTED boundary,
// plain or through @OutsideTransaction, and manage their persistence transactions internally: what they commit before
// a failure stays committed. submitCertificateRequest uses SUPPORTS: the REST submit runs without an ambient
// transaction, as those entry points do, while a caller that brings one (SCEP manual approval) keeps the submission
// inside it.
@Transactional(rollbackFor = Exception.class)
public class ClientOperationServiceImpl implements ClientOperationExternalService, ClientOperationInternalService {
    private static final String RA_PROFILE_UUID = "raProfileUuid";
    private static final String RENEW_OPERATION_NAME = "renew";
    private static final String REKEY_OPERATION_NAME = "rekey";
    private static final String REQUIRED_APPROVAL_UNAVAILABLE = "The RA profile has no approval policy that holds this request for manual approval.";
    private static final Logger logger = LoggerFactory.getLogger(ClientOperationServiceImpl.class);

    /**
     * Event-history message logged when a certificate is moved to {@code PENDING_ISSUE} before the CA submission.
     * Operation-neutral: the same {@code ISSUE} event backs issue, register-bound issue, renew, and rekey, so the
     * wording must fit all of them.
     */
    private static final String CERTIFICATE_REQUESTED_EVENT_MESSAGE = "Certificate requested";
    private static final String NEW_CERTIFICATE_UUID_DETAIL = "New Certificate UUID";
    private static final String CANCEL_PROCEEDED_LOCALLY_SUFFIX = "); proceeded with local cancel";
    private static final String INTERNAL_ERROR = "internal error";
    private static final String REQUEST_COMPLIANCE_CHECK_FAILED = "Could not check certificate request compliance";
    private static final String ISSUANCE_COMPLETION_FAILED = "issuance completion failed";

    /**
     * Structured event-log surface for system-level state-transition events that are not directly user-triggered, per
     * the contributor logging guide (https://docs.otilm.com/docs/contributors/logging). Distinct from the
     * {@code @AuditLogged} aspect on the controller, which captures the user invocation itself — {@code eventLogger}
     * captures the <em>outcome</em> the system observed and decided to act on (e.g. "connector returned 202 →
     * transitioned to PENDING_ISSUE", "connector hard-refused cancel → state preserved"). Per-call-site comments are
     * intentionally avoided; the {@code Operation} + {@code OperationResult} + description arguments at each
     * {@code eventLogger.logEvent} site speak for themselves.
     */
    private static final LoggerWrapper eventLogger = new LoggerWrapper(ClientOperationServiceImpl.class,
            Module.CERTIFICATES, Resource.CERTIFICATE);

    private PlatformTransactionManager transactionManager;

    private RaProfileRepository raProfileRepository;
    private CertificateRepository certificateRepository;
    private RequestFormatResolver requestFormatResolver;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    private LocationExternalService locationService;
    private LocationInternalService locationInternalService;
    private LocationReplacementFailureRecorder locationReplacementFailureRecorder;
    private CertificateInternalService certificateService;
    private ComplianceInternalService complianceService;
    private ApprovalInternalService approvalService;
    private ApprovalProfileRelationRepository approvalProfileRelationRepository;
    private CertificateEventHistoryInternalService certificateEventHistoryService;
    private ExtendedAttributeService extendedAttributeService;
    private ConnectorApiFactory connectorApiFactory;
    private ConnectorInternalService connectorService;
    private CryptographicOperationInternalService cryptographicOperationService;
    private CryptographicKeyExternalService keyService;
    private CryptographicKeyInternalService keyInternalService;
    private AttributeEngine attributeEngine;
    private CertificateRelationRepository certificateRelationRepository;
    private CertificateProtocolAssociationRepository certificateProtocolAssociationRepository;

    private ActionProducer actionProducer;
    private EventProducer eventProducer;
    private CertificateStatusPollWriter pollWriter;
    private CertificatePendingIssueClaimWriter pendingIssueClaimWriter;
    private CertificatePendingRevokeWriter pendingRevokeWriter;
    private CertificateRegistrationWriter certificateRegistrationWriter;
    private CertificateRegistrationRepository certificateRegistrationRepository;
    private CertificateLocationRepository certificateLocationRepository;
    private AuthorityProviderAdapterFactory adapterFactory;
    private CertificateStateMachine stateMachine;
    private ConnectorCapabilityService capabilityService;
    private IssuanceDefinitionResolver issuanceDefinitionResolver;
    private RegistrationChallengeStore registrationChallengeStore;
    private RegistrationChallengeGate registrationChallengeGate;
    private CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository;
    private CertificateRegistrationAuthorizationWriter registrationAuthorizationWriter;
    private ResourceObjectAssociationService objectAssociationService;
    private CertificateRequestWriter certificateRequestWriter;
    private CertificateRequestRepository certificateRequestRepository;
    private AuthorityIssuerChain authorityIssuerChain;

    @Autowired
    public void setAuthorityIssuerChain(AuthorityIssuerChain authorityIssuerChain) {
        this.authorityIssuerChain = authorityIssuerChain;
    }

    @Autowired
    public void setObjectAssociationService(ResourceObjectAssociationService objectAssociationService) {
        this.objectAssociationService = objectAssociationService;
    }

    @Autowired
    public void setCertificateRequestWriter(CertificateRequestWriter certificateRequestWriter) {
        this.certificateRequestWriter = certificateRequestWriter;
    }

    @Autowired
    public void setCertificateRequestRepository(CertificateRequestRepository certificateRequestRepository) {
        this.certificateRequestRepository = certificateRequestRepository;
    }

    @Autowired
    public void setRegistrationChallengeStore(RegistrationChallengeStore registrationChallengeStore) {
        this.registrationChallengeStore = registrationChallengeStore;
    }

    @Autowired
    public void setRegistrationChallengeGate(RegistrationChallengeGate registrationChallengeGate) {
        this.registrationChallengeGate = registrationChallengeGate;
    }

    @Autowired
    public void setRegistrationAuthorizationRepository(
            CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository) {
        this.registrationAuthorizationRepository = registrationAuthorizationRepository;
    }

    @Autowired
    public void setRegistrationAuthorizationWriter(
            CertificateRegistrationAuthorizationWriter registrationAuthorizationWriter) {
        this.registrationAuthorizationWriter = registrationAuthorizationWriter;
    }

    @Autowired
    public void setIssuanceDefinitionResolver(IssuanceDefinitionResolver issuanceDefinitionResolver) {
        this.issuanceDefinitionResolver = issuanceDefinitionResolver;
    }

    @Autowired
    public void setPollWriter(CertificateStatusPollWriter pollWriter) {
        this.pollWriter = pollWriter;
    }

    @Autowired
    public void setPendingRevokeWriter(CertificatePendingRevokeWriter pendingRevokeWriter) {
        this.pendingRevokeWriter = pendingRevokeWriter;
    }

    @Autowired
    public void setPendingIssueClaimWriter(CertificatePendingIssueClaimWriter pendingIssueClaimWriter) {
        this.pendingIssueClaimWriter = pendingIssueClaimWriter;
    }

    @Autowired
    public void setCertificateRegistrationWriter(CertificateRegistrationWriter certificateRegistrationWriter) {
        this.certificateRegistrationWriter = certificateRegistrationWriter;
    }

    @Autowired
    public void setCertificateLocationRepository(CertificateLocationRepository certificateLocationRepository) {
        this.certificateLocationRepository = certificateLocationRepository;
    }

    @Autowired
    public void setCertificateRegistrationRepository(
            CertificateRegistrationRepository certificateRegistrationRepository) {
        this.certificateRegistrationRepository = certificateRegistrationRepository;
    }

    @Autowired
    public void setAdapterFactory(AuthorityProviderAdapterFactory adapterFactory) {
        this.adapterFactory = adapterFactory;
    }

    @Autowired
    public void setStateMachine(CertificateStateMachine stateMachine) {
        this.stateMachine = stateMachine;
    }

    @Autowired
    public void setCapabilityService(ConnectorCapabilityService capabilityService) {
        this.capabilityService = capabilityService;
    }

    @Autowired
    public void setCertificateRelationRepository(CertificateRelationRepository certificateRelationRepository) {
        this.certificateRelationRepository = certificateRelationRepository;
    }

    @Autowired
    public void setCertificateProtocolAssociationRepository(
            CertificateProtocolAssociationRepository certificateProtocolAssociationRepository) {
        this.certificateProtocolAssociationRepository = certificateProtocolAssociationRepository;
    }

    @Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    @Autowired
    public void setActionProducer(ActionProducer actionProducer) {
        this.actionProducer = actionProducer;
    }

    @Autowired
    public void setEventProducer(EventProducer eventProducer) {
        this.eventProducer = eventProducer;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setRequestFormatResolver(RequestFormatResolver requestFormatResolver) {
        this.requestFormatResolver = requestFormatResolver;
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
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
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
    public void setLocationReplacementFailureRecorder(
            LocationReplacementFailureRecorder locationReplacementFailureRecorder) {
        this.locationReplacementFailureRecorder = locationReplacementFailureRecorder;
    }

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setComplianceService(ComplianceInternalService complianceService) {
        this.complianceService = complianceService;
    }

    @Autowired
    public void setApprovalService(ApprovalInternalService approvalService) {
        this.approvalService = approvalService;
    }

    @Autowired
    public void setApprovalProfileRelationRepository(
            ApprovalProfileRelationRepository approvalProfileRelationRepository) {
        this.approvalProfileRelationRepository = approvalProfileRelationRepository;
    }

    @Autowired
    public void setCertificateEventHistoryService(
            CertificateEventHistoryInternalService certificateEventHistoryService) {
        this.certificateEventHistoryService = certificateEventHistoryService;
    }

    @Autowired
    public void setExtendedAttributeService(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Autowired
    public void setConnectorService(ConnectorInternalService connectorService) {
        this.connectorService = connectorService;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setCryptographicOperationService(CryptographicOperationInternalService cryptographicOperationService) {
        this.cryptographicOperationService = cryptographicOperationService;
    }

    @Autowired
    public void setKeyService(CryptographicKeyExternalService keyService) {
        this.keyService = keyService;
    }

    @Autowired
    public void setKeyInternalService(CryptographicKeyInternalService keyInternalService) {
        this.keyInternalService = keyInternalService;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<BaseAttribute> listIssueCertificateAttributes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return extendedAttributeService.listIssueCertificateAttributes(raProfile);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<SupportedCertificateTypeDto> listSupportedCertificateTypes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return authorityCertificateTypes
                .supportedTypes(raProfile.getUuid())
                .stream()
                .map(SupportedCertificateTypeDto::of)
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<BaseAttribute> listRegisterCertificateAttributes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return extendedAttributeService.listRegisterCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<BaseAttribute> listRenewCertificateAttributes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return extendedAttributeService.listRenewCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<BaseAttribute> listIdentifyCertificateAttributes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return extendedAttributeService.listIdentifyCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void validateIssueCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            List<RequestAttribute> attributes) throws ConnectorException, ValidationException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuidAndEnabledIsTrue(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        extendedAttributeService.validateIssueCertificateAttributes(raProfile, attributes);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.CREATE)
    @Transactional(propagation = Propagation.SUPPORTS, rollbackFor = Exception.class)
    public CertificateDetail submitCertificateRequest(ClientCertificateRequestDto request,
            CertificateProtocolInfo protocolInfo) throws ConnectorException, CertificateException,
            NoSuchAlgorithmException, AttributeException, CertificateRequestException, NotFoundException {
        return submitCertificateRequestInternal(request, protocolInfo, null, null).certificate();
    }

    /**
     * Body of {@link #submitCertificateRequest}, additionally handing back the request-attribute warnings so the issue
     * / renew / rekey responses can carry them. Those three reach this by self-invocation, as they do the public
     * method, so the authorization probe below stays load-bearing.
     *
     * @param successorSource verified source of a renew or rekey request, if applicable
     */
    private SubmittedRequest submitCertificateRequestInternal(ClientCertificateRequestDto request,
            CertificateProtocolInfo protocolInfo, CertificateType certificateType, SuccessorSource successorSource)
            throws ConnectorException, CertificateException, NoSuchAlgorithmException, AttributeException,
            CertificateRequestException, NotFoundException {
        // Issue/renew/rekey reach this body by self-invocation, bypassing the annotation above, so without this probe
        // a platform key signs a CSR before the nested CREATE gate can deny. Denies nobody that gate would admit.
        certificateService.checkCreatePermissions();
        requireEnrollmentSupport(certificateType, protocolInfo);
        request.setFormat(requestFormatResolver.resolve(request.getFormat(), certificateType));
        boolean createCustomAttributes = successorSource == null && !AuthHelper.isLoggedProtocolUser();
        if (createCustomAttributes) {
            attributeEngine.validateCustomAttributesContent(Resource.CERTIFICATE, request.getCustomAttributes());
        }
        if ((request.getRequest() == null || request.getRequest().isEmpty())
                && (request.getKeyUuid() == null || request.getTokenProfileUuid() == null)) {
            throw new ValidationException(
                    "Cannot submit certificate request without specifying key or uploaded request content");
        }

        // Eager-fetch the authority/connector so the merge below can run before the transaction without a lazy load.
        RaProfile raProfile = request.getRaProfileUuid() != null
                ? raProfileRepository.findWithAuthorityByUuid(request.getRaProfileUuid()).orElse(null)
                : null;
        if (raProfile != null && Boolean.FALSE.equals(raProfile.getEnabled())) {
            throw new ValidationException(String
                    .format("Cannot submit certificate request with disabled RA profile. RA Profile: %s",
                            raProfile.getName()));
        }

        boolean scepSuccessor = successorSource != null && protocolInfo != null
                && protocolInfo.getProtocol() == CertificateProtocol.SCEP;
        if (scepSuccessor && protocolInfo.isManualApprovalRequired()
                && approvalProfileRelationRepository
                        .findHoldingApprovalVersion(request.getRaProfileUuid(), Resource.RA_PROFILE)
                        .isEmpty()) {
            throw new ValidationException(REQUIRED_APPROVAL_UNAVAILABLE);
        }

        // Build the CSR and merge/validate the issue-attributes before opening the persistence transaction, so no
        // database transaction stays open across the connector round-trips unless the caller brought its own (SCEP
        // manual approval). Ordering constraint: the uploaded-CSR attribute validation inside prepareRequest
        // must run before the issue-attribute merge.
        CertificateTypeHandler handler = handlerOf(certificateType);
        List<ParsedCertificate> issuerChain = raProfile != null && handler.needsIssuerChain()
                ? authorityIssuerChain.read(raProfile, handler)
                : List.of();
        PreparedRequest prepared = prepareRequest(handler, request, raProfile, issuerChain);
        String certificateRequest = prepared.csr();
        checkAgainstAuthorityChain(handler, certificateRequest, request.getFormat(), issuerChain);
        claimSignAttributeSchemas(certificateRequest, request.getFormat(), signingOf(request), certificateType);
        // Both SCEP replacement operations have already validated the connector's renew schema.
        if (raProfile != null && !scepSuccessor) {
            extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, request.getIssueAttributes());
        }
        CertificateDetail certificate = storePreparedCertificate(request, protocolInfo, certificateType,
                successorSource, certificateRequest, createCustomAttributes);
        return new SubmittedRequest(certificate, prepared.requestAttributeWarnings());
    }

    private CertificateDetail storePreparedCertificate(ClientCertificateRequestDto request,
            CertificateProtocolInfo protocolInfo, CertificateType certificateType, SuccessorSource successorSource,
            String certificateRequest, boolean createCustomAttributes) throws ConnectorException,
            NoSuchAlgorithmException, AttributeException, CertificateRequestException, NotFoundException {
        // Loaded before the transaction: the filter may ask the policy service, which must not be awaited while the
        // request holds its key lock.
        SecurityResourceFilter customAttributesFilter = createCustomAttributes
                ? attributeEngine.loadCustomAttributesSecurityResourceFilter()
                : null;

        TransactionStatus status = transactionManager.getTransaction(new DefaultTransactionDefinition());
        CertificateDetail certificate;
        try {
            if (successorSource == null) {
                certificate = certificateService
                        .submitCertificateRequest(certificateRequest, request.getFormat(),
                                request.getSignatureAttributes(), request.getAltSignatureAttributes(),
                                request.getCsrAttributes(), request.getIssueAttributes(), request.getKeyUuid(),
                                request.getAltKeyUuid(), request.getRaProfileUuid(), request.getSourceCertificateUuid(),
                                protocolInfo, certificateType);
            } else {
                certificate = certificateService
                        .submitSuccessorRequest(certificateRequest, request, successorSource, protocolInfo,
                                certificateType);
                if (protocolInfo == null) {
                    inheritProtocolAssociation(successorSource.predecessorUuid(),
                            UUID.fromString(certificate.getUuid()));
                }
            }
            if (createCustomAttributes) {
                certificate
                        .setCustomAttributes(attributeEngine
                                .updateObjectCustomAttributesContent(Resource.CERTIFICATE,
                                        UUID.fromString(certificate.getUuid()), request.getCustomAttributes(),
                                        customAttributesFilter));
            }
            if (protocolInfo != null && protocolInfo.getOnStored() != null) {
                protocolInfo.getOnStored().accept(UUID.fromString(certificate.getUuid()));
            }
            transactionManager.commit(status);
        } catch (Exception e) {
            // Guard: a commit-time failure already completes the transaction; rolling back a completed
            // transaction would throw and mask the original exception.
            if (!status.isCompleted()) {
                transactionManager.rollback(status);
            }
            throw e;
        }
        return certificate;
    }

    /**
     * Gives a successor the protocol and protocol profile of the certificate it replaces, so that a certificate renewed
     * or rekeyed without a protocol stays attributed to the protocol it came through. The additional protocol uuid is
     * not copied: for ACME it is the account, which may revoke the certificates attributed to it, and the account did
     * not order the successor. The protocol profile's owner, groups and custom attributes are not applied again either.
     */
    private void inheritProtocolAssociation(UUID sourceCertificateUuid, UUID successorUuid) {
        certificateProtocolAssociationRepository
                .findByCertificateUuid(sourceCertificateUuid)
                .ifPresent(sourceAssociation -> {
                    CertificateProtocolAssociation inherited = new CertificateProtocolAssociation();
                    inherited.setCertificateUuid(successorUuid);
                    inherited.setProtocol(sourceAssociation.getProtocol());
                    inherited.setProtocolProfileUuid(sourceAssociation.getProtocolProfileUuid());
                    certificateProtocolAssociationRepository.save(inherited);
                });
    }

    /** Names the certificate that a renewal or rekey issued: by its serial number, or by its name where it has none. */
    static void recordNewCertificate(Map<String, Object> additionalInformation, CertificateDetail issued) {
        if (issued.getSerialNumber() != null) {
            additionalInformation.put("New Certificate Serial Number", issued.getSerialNumber());
        } else {
            additionalInformation.put("New Certificate Name", issued.getDisplayName());
        }
    }

    /**
     * For a type whose requests depend on the chain of the authority, refuses a request the chain cannot honour before
     * anything is sent, and registers the certificates of the chain that the inventory lacks.
     */
    void checkAgainstAuthorityChain(CertificateTypeHandler handler, String certificateRequest,
            CertificateRequestFormat format, List<ParsedCertificate> chain) throws CertificateRequestException {
        if (certificateRequest == null || !handler.needsIssuerChain()) {
            return;
        }
        handler.checkRequestForIssuer(handler.readRequest(certificateRequest, format), chain);
        authorityIssuerChain.store(chain);
    }

    private record PreparedRequest(String csr, List<String> requestAttributeWarnings) {
    }

    private record SubmittedRequest(CertificateDetail certificate, List<String> requestAttributeWarnings) {
    }

    /**
     * Runs the request submission and shapes its failures into the protocol-facing contract: a client-facing
     * {@link RequestAttributePolicyViolationException} passes through unchanged; any other failure is logged by its
     * class and surfaced as the cause of a {@link CertificateOperationException}, so a caller can classify it. Its
     * message stays out of the log: a connector's or a validation's message can repeat what the request sent.
     * <p>
     * Exposure of the underlying reason is gated on the exception type. A {@link ValidationException} or
     * {@link NotFoundException} carries a platform-authored, client-actionable message (an unavailable connector, a
     * disabled RA profile, an unknown reference), so its text is appended. Anything else — a runtime failure, or a
     * connector exception relaying upstream text — contributes no message, keeping SQL fragments, internal identifiers
     * and upstream error detail off the wire.
     *
     * @param successorSource as for {@link #submitCertificateRequestInternal}
     */
    private SubmittedRequest submitAndShapeFailure(ClientCertificateRequestDto request,
            CertificateProtocolInfo protocolInfo, CertificateType certificateType, SuccessorSource successorSource,
            String failureMessage) throws CertificateOperationException {
        try {
            return submitCertificateRequestInternal(request, protocolInfo, certificateType, successorSource);
        } catch (RequestAttributePolicyViolationException e) {
            throw e;
        } catch (Exception e) {
            logger.error("{}: {}", failureMessage, e.getClass().getName());
            boolean detailIsSafeToExpose = (e instanceof ValidationException || e instanceof NotFoundException)
                    && e.getMessage() != null;
            CertificateOperationException shapedFailure = new CertificateOperationException(
                    detailIsSafeToExpose ? failureMessage + ": " + e.getMessage() : failureMessage);
            shapedFailure.initCause(e);
            throw shapedFailure;
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto issueCertificate(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final ClientCertificateIssueRequestDto request,
            final CertificateProtocolInfo protocolInfo) throws NotFoundException, CertificateException,
            NoSuchAlgorithmException, CertificateOperationException, CertificateRequestException {
        return submitAndQueueIssue(authorityUuid, raProfileUuid, request, protocolInfo, null, null);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto issueCertificate(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final ClientCertificateIssueRequestDto request,
            final CertificateProtocolInfo protocolInfo, final Consumer<UUID> beforeDispatch) throws NotFoundException,
            CertificateException, NoSuchAlgorithmException, CertificateOperationException, CertificateRequestException {
        return submitAndQueueIssue(authorityUuid, raProfileUuid, request, protocolInfo, beforeDispatch, null);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto issueCertificate(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final ClientCertificateIssueRequestDto request,
            final CertificateProtocolInfo protocolInfo, final Consumer<UUID> beforeDispatch, final UUID predecessorUuid)
            throws NotFoundException, CertificateException, NoSuchAlgorithmException, CertificateOperationException,
            CertificateRequestException {
        return submitAndQueueIssue(authorityUuid, raProfileUuid, request, protocolInfo, beforeDispatch,
                predecessorUuid);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public Optional<ResourceAction> renewalFor(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            UUID certificateUuid, String request, CertificateRequestFormat format) throws ConnectorException {
        try {
            Certificate oldCertificate = validateOldCertificateForOperation(certificateUuid.toString(),
                    raProfileUuid.toString(), ResourceAction.RENEW, authorityUuid);
            requireAuthoritySupport(oldCertificate.getCertificateType(), oldCertificate.getRaProfile(), true);
            if (registrationChallengeGate.requiresChallenge(oldCertificate.getUuid())) {
                logger.debug("Certificate {} cannot be renewed without its registration challenge", certificateUuid);
                return Optional.empty();
            }
            extendedAttributeService.mergeAndValidateRenewAttributes(oldCertificate.getRaProfile(), List.of());
            CertificateTypeHandler handler = handlerOf(oldCertificate.getCertificateType());
            ParsedRequest parsedRequest = handler
                    .readRequest(request, requestFormatResolver.resolve(format, oldCertificate.getCertificateType()));
            ParsedCertificate current = currentCertificateOf(handler, oldCertificate);
            if (keepsKey(handler, parsedRequest, current)) {
                return Optional.of(ResourceAction.RENEW);
            }
            handler.checkRekeyRequest(parsedRequest, current);
            return Optional.of(ResourceAction.REKEY);
        } catch (NotFoundException | AttributeException | CertificateRequestException | ValidationException e) {
            logger
                    .debug("Certificate {} cannot be renewed or rekeyed under RA profile {}: {}", certificateUuid,
                            raProfileUuid, e.getMessage());
            return Optional.empty();
        }
    }

    private static boolean keepsKey(CertificateTypeHandler handler, ParsedRequest request, ParsedCertificate current) {
        try {
            handler.requireSameKey(request, current);
            return true;
        } catch (ValidationException e) {
            return false;
        }
    }

    /**
     * Asks the authority whether it issues the type, except for a protocol request: the protocols request X.509 only,
     * and what the authority returns is checked against the requested type when it is stored.
     */
    private void requireAuthoritySupport(CertificateType type, RaProfile raProfile, boolean throughProtocol) {
        if (!throughProtocol) {
            authorityCertificateTypes.requireSupport(type, raProfile);
        }
    }

    /**
     * @param predecessorUuid the certificate the new certificate replaces, or null when it replaces none
     */
    private ClientCertificateDataResponseDto submitAndQueueIssue(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final ClientCertificateIssueRequestDto request,
            final CertificateProtocolInfo protocolInfo, final Consumer<UUID> beforeDispatch, final UUID predecessorUuid)
            throws NotFoundException, CertificateOperationException {
        requireEnrollmentSupport(request.getCertificateType(), protocolInfo);
        request.setFormat(requestFormatResolver.resolve(request.getFormat(), request.getCertificateType()));
        // validate RA profile
        RaProfile raProfile = raProfileRepository
                .findByUuid(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);

        if (Boolean.FALSE.equals(raProfile.getEnabled())) {
            throw new ValidationException(String
                    .format("Cannot issue certificate with disabled RA profile. Ra Profile: %s", raProfile.getName()));
        }
        requireAuthoritySupport(request.getCertificateType(), raProfile, protocolInfo != null);

        ClientCertificateRequestDto certificateRequestDto = new ClientCertificateRequestDto();
        certificateRequestDto.setRaProfileUuid(raProfileUuid.getValue());
        certificateRequestDto.setCsrAttributes(request.getCsrAttributes());
        certificateRequestDto.setSignatureAttributes(request.getSignatureAttributes());
        certificateRequestDto.setRequest(request.getRequest());
        certificateRequestDto.setFormat(request.getFormat());
        certificateRequestDto.setTokenProfileUuid(request.getTokenProfileUuid());
        certificateRequestDto.setKeyUuid(request.getKeyUuid());
        certificateRequestDto.setIssueAttributes(request.getAttributes());
        certificateRequestDto.setCustomAttributes(request.getCustomAttributes());
        certificateRequestDto.setAltKeyUuid(request.getAltKeyUuid());
        certificateRequestDto.setAltTokenProfileUuid(request.getAltTokenProfileUuid());
        certificateRequestDto.setAltSignatureAttributes(request.getAltSignatureAttributes());
        certificateRequestDto.setSourceCertificateUuid(predecessorUuid);

        SubmittedRequest submitted = submitAndShapeFailure(certificateRequestDto, protocolInfo,
                request.getCertificateType(), null, "Failed to submit certificate request");
        CertificateDetail certificate = submitted.certificate();

        final ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setCertificateData("");
        response.setUuid(certificate.getUuid());
        response.setRequestAttributeWarnings(submitted.requestAttributeWarnings());

        final UUID certificateUuid = UUID.fromString(certificate.getUuid());
        if (isRequestNotCompliantOrFail(certificateUuid, certificate.getCertificateRequest().getUuid())) {
            logger.warn("Certificate request is not compliant, not issuing certificate {}", certificateUuid);
            return response;
        }
        runBeforeDispatch(beforeDispatch, certificateUuid, Issuance.ISSUE);
        try {
            queueIssue(raProfileUuid.getValue(), certificateUuid, certificate.getCertificateRequest().getUuid());
        } catch (RuntimeException e) {
            // Nothing would ever issue a certificate whose issue was not queued, so it is failed. A publish that threw
            // may still have reached the broker, though: once its action has picked the certificate up, it is queued.
            boolean pickedUp = failUnlessPickedUp(certificateUuid, Issuance.ISSUE, e);
            if (!pickedUp) {
                throw e;
            }
            logger
                    .warn("Queuing the issue of certificate {} reported a failure, but its issue action has picked it up",
                            certificateUuid);
        }
        return response;
    }

    /**
     * Only a fresh issue owns its newly created request and can fail it if the check throws. A stored request might
     * already have an issue queued by an earlier call.
     */
    private boolean isRequestNotCompliantOrFail(UUID certificateUuid, UUID certificateRequestUuid)
            throws NotFoundException {
        try {
            return rejectNonCompliantRequest(certificateUuid, certificateRequestUuid, CertificateEvent.ISSUE);
        } catch (NotFoundException | RuntimeException e) {
            failIfStillRequested(certificateUuid, Issuance.ISSUE, e, "checking the compliance of the request failed");
            throw e;
        }
    }

    /**
     * What the action queued for a certificate does: issue it, or issue it as the renewal or rekey of its predecessor,
     * whose history records a failure of the renewal or rekey as well.
     *
     * @param name how the operation is called in a failure's reason and in the log
     * @param predecessorUuid the certificate renewed or rekeyed, or null for an issue
     */
    private record Issuance(ResourceAction action, CertificateEvent event, String name, UUID predecessorUuid,
            boolean manualApprovalRequired) {

        private static final Issuance ISSUE = new Issuance(ResourceAction.ISSUE, CertificateEvent.ISSUE, "issue", null,
                false);

        private static Issuance renewalOf(UUID predecessorUuid, CertificateProtocolInfo protocolInfo) {
            return new Issuance(ResourceAction.RENEW, CertificateEvent.RENEW, "renewal", predecessorUuid,
                    requiresManualApproval(protocolInfo));
        }

        private static Issuance rekeyOf(UUID predecessorUuid, CertificateProtocolInfo protocolInfo) {
            return new Issuance(ResourceAction.REKEY, CertificateEvent.REKEY, REKEY_OPERATION_NAME, predecessorUuid,
                    requiresManualApproval(protocolInfo));
        }

        private static boolean requiresManualApproval(CertificateProtocolInfo protocolInfo) {
            return protocolInfo != null && protocolInfo.isManualApprovalRequired();
        }

        /** The details a failure of the certificate records besides its reason. */
        private Map<String, Object> failureDetails(UUID certificateUuid) {
            return predecessorUuid == null ? new HashMap<>() : successorDetails(certificateUuid);
        }
    }

    /**
     * Runs the caller's step before the certificate's action is queued. A failure fails the certificate, as the step
     * may have prepared state that only the queued action would finish.
     */
    private void runBeforeDispatch(Consumer<UUID> beforeDispatch, UUID certificateUuid, Issuance issuance)
            throws CertificateOperationException {
        if (beforeDispatch == null) {
            return;
        }
        try {
            beforeDispatch.accept(certificateUuid);
        } catch (RuntimeException e) {
            logger
                    .warn("Step before queuing the {} action of certificate {} failed; not issuing it", issuance.name(),
                            certificateUuid, e);
            failIfStillRequested(certificateUuid, issuance, e, "preparing the certificate for issuance failed");
            throw new CertificateOperationException(
                    "Failed to prepare certificate %s for issuance: ".formatted(certificateUuid)
                            + safeMessage(e, INTERNAL_ERROR));
        }
    }

    /** Queues the issue of the certificate on behalf of the caller, subject to the RA profile's approval profile. */
    private void queueIssue(UUID raProfileUuid, UUID certificateUuid, UUID certificateRequestUuid) {
        queueAction(raProfileUuid, certificateUuid, ResourceAction.ISSUE, new IssueActionData(certificateRequestUuid),
                false);
    }

    /**
     * Queues the action on the certificate on behalf of the caller, subject to the RA profile's approval profile.
     *
     * @param data what the action needs besides the certificate, as its listener reads it
     */
    private void queueAction(UUID raProfileUuid, UUID certificateUuid, ResourceAction action, Object data,
            boolean manualApprovalRequired) {
        final ActionMessage actionMessage = new ActionMessage();
        actionMessage.setManualApprovalRequired(manualApprovalRequired);
        actionMessage.setApprovalProfileResource(Resource.RA_PROFILE);
        actionMessage.setApprovalProfileResourceUuid(raProfileUuid);
        actionMessage.setUserUuid(UUID.fromString(AuthHelper.getUserIdentification().getUuid()));
        actionMessage.setResource(Resource.CERTIFICATE);
        actionMessage.setResourceAction(action);
        actionMessage.setResourceUuid(certificateUuid);
        actionMessage.setData(data);
        actionProducer.produceMessage(actionMessage);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto registerCertificate(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, ClientCertificateRegistrationDto request)
            throws NotFoundException, ConnectorException, AttributeException {
        // The annotation above gates only use of the RA profile, a read action, while this creates a placeholder
        // certificate and calls the connector. Gate the write itself, via the injected bean so the proxy applies it.
        certificateService.checkRegisterPermissions();
        if (request == null) {
            throw new ValidationException("A certificate registration request is required.");
        }

        boolean createCustomAttributes = !AuthHelper.isLoggedProtocolUser();

        if (createCustomAttributes) {
            attributeEngine.validateCustomAttributesContent(Resource.CERTIFICATE, request.getCustomAttributes());
        }
        rejectAmbiguousRegistrationIdentity(request);
        rejectPastRegistrationWindow(request);
        rejectWindowWithoutChallenge(request);
        Certificate sourceCertificate = resolveRegistrationSource(request);
        // Connector call below holds no transaction (NOT_SUPPORTED), so load the authority graph eagerly —
        // every association the adapter dereferences must be initialized before the session closes.
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        if (Boolean.FALSE.equals(raProfile.getEnabled())) {
            throw new ValidationException("Cannot register certificate with disabled RA profile. Ra Profile: %s"
                    .formatted(raProfile.getName()));
        }
        assertRaProfileUnderAuthority(raProfile, authorityUuid);

        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        AuthorityProviderAdapter adapter = adapterFactory.forAuthority(authority);

        // Project the registration identity once (validated) so the placeholder row and the connector wire
        // derive from the same content: structured csrAttributes through the issuance-definition projector,
        // a flat request through the same builder the adapter uses for the wire. The placeholder DN keeps its
        // historical derivation (rendered for structured, the raw request DN for flat).
        X509RequestContent registrationContent = buildStructuredRegistrationContent(raProfile, request);
        String effectiveSubjectDn;
        if (registrationContent != null) {
            effectiveSubjectDn = RegisterWireBuilder.renderSubjectDn(registrationContent);
        } else {
            effectiveSubjectDn = request.getSubjectDn();
            registrationContent = RegisterWireBuilder
                    .buildContent(request.getSubjectDn(), request.getSubjectAltName(), request.getExtensions());
        }

        // No connector-backed registration for this authority (not a RegisterCapability, or the flag is not
        // advertised) -> platform-level pre-registration (see registerPlatformLevel); otherwise connector-backed below.
        if (!(adapter instanceof RegisterCapability registerCapability)
                || !capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REGISTRATION)) {
            return registerPlatformLevel(raProfile, request, effectiveSubjectDn, registrationContent,
                    createCustomAttributes, sourceCertificate);
        }

        Certificate placeholder = certificateService
                .createRegistrationPlaceholder(raProfile, effectiveSubjectDn, registrationContent, sourceCertificate);
        // Re-load with the full adapter graph for the transaction-less connector call, as the poll listener does.
        // No pessimistic lock here (unlike the cancel/poll paths): the placeholder was just created and its UUID
        // is not yet known to any concurrent actor, so the read-modify-write below cannot race.
        Certificate certificate = certificateRepository
                .findForPollingByUuid(placeholder.getUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class, placeholder.getUuid()));
        stateMachine.transition(certificate, CertificateState.PENDING_REGISTRATION);

        AdapterOperationResult result;
        try {
            // Custom attributes were already validated up front (before the placeholder existed); persisting them
            // here can still fail (e.g. a definition removed concurrently), and no upstream work is in flight yet,
            // so a failure here must fail the placeholder via the catch below rather than orphan it silently
            // attribute-less in PENDING_REGISTRATION.
            if (createCustomAttributes && request.getCustomAttributes() != null
                    && !request.getCustomAttributes().isEmpty()) {
                attributeEngine
                        .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                                request.getCustomAttributes());
            }
            persistRegistrationRequestValues(certificate, request);
            // Validate the connector's register-operation attributes against the schema — always, so a required
            // register attribute is enforced even when the client sends none — then persist the supplied ones on the
            // certificate (register + connector), symmetric with issue/revoke, so they surface as registerAttributes.
            extendedAttributeService.mergeAndValidateRegisterAttributes(raProfile, request.getAttributes());
            if (request.getAttributes() != null && !request.getAttributes().isEmpty()) {
                attributeEngine
                        .createObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(authority.getConnectorUuid())
                                .operation(AttributeOperation.CERTIFICATE_REGISTER)
                                .build(), request.getAttributes());
            }
            // Apply owner/groups before the connector call, alongside custom attributes: an invalid owner/group
            // UUID fails the placeholder here (pre-acceptance) rather than after a connector has already accepted.
            applyRegistrationAssociations(certificate, request);
            // Persist the challenge authorization before the connector call — on every arc that can leave the
            // certificate reconcilable to REGISTERED (see the method) — but inside the try, so a store/save
            // failure fails the placeholder via the catch below rather than orphaning it in PENDING_REGISTRATION.
            maybeCreateRegistrationAuthorization(certificate, request);
            result = registerCapability.register(certificate, request, registrationContent);
        } catch (ConnectorAcceptedButLocalFailureException e) {
            // Connector already accepted the registration (2xx/202); per the state-divergence rule local state
            // must NOT roll back — leave the cert PENDING_REGISTRATION so the poll or operator reconciles it.
            // Record the divergence to cert-event history (as the sibling meta/issue/revoke paths do) so the
            // audit trail explains why the cert is left PENDING_REGISTRATION.
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_STATE,
                            CertificateEventStatus.FAILED,
                            "Connector accepted the registration but a local step failed; left in PENDING_REGISTRATION for reconciliation. Cause: "
                                    + e.getMessage(),
                            "");
            throw e;
        } catch (ConnectorException | RuntimeException | AttributeException | NotFoundException e) {
            // Pre-acceptance failure — either an explicit connector rejection, a custom-attribute persistence
            // failure, or (per the RegisterCapability.register contract, under which any post-acceptance failure
            // must surface as ConnectorAcceptedButLocalFailureException, caught above) a raw RuntimeException.
            // No upstream work is in flight, so fail the placeholder rather than orphaning it in PENDING_REGISTRATION.
            stateMachine
                    .transition(certificate, CertificateState.FAILED, null,
                            "Registration failed: " + safeMessage(e, "registration setup failed"));
            // The authorization row (if the challenge opt-in created one) was committed before the connector call;
            // this registration never became effective, so remove it rather than leave an encrypted secret on a
            // dead certificate. Best-effort: a cleanup failure must not mask the registration failure below.
            deleteRegistrationAuthorizationBestEffort(certificate.getUuid());
            removeRegistrationSourceRelationBestEffort(certificate.getUuid(), sourceCertificate);
            throw e;
        }

        persistRegistrationMeta(certificate, result.meta());
        persistRegistrationBinding(certificate, result.meta());
        if (result.isAsync()) {
            // Log on the actual scheduling outcome, not just instanceof: an async-capable adapter that does not
            // advertise CERTIFICATE_STATUS_POLLING is NOT polled, so "awaiting completion" would be misleading.
            if (scheduleStatusPoll(certificate, adapter, authority, CertificateOperation.REGISTER)) {
                logger
                        .info("Certificate {} registration accepted by authority; awaiting asynchronous completion",
                                certificate.getUuid());
            } else {
                logger
                        .warn("Certificate {} registration accepted asynchronously but status polling is not available "
                                + "(authority is not v3 or does not advertise CERTIFICATE_STATUS_POLLING); "
                                + "left in PENDING_REGISTRATION for manual/out-of-band completion",
                                certificate.getUuid());
            }
        } else {
            stateMachine.transition(certificate, CertificateState.REGISTERED);
            logger.info("Certificate {} registered by authority", certificate.getUuid());
            fireRegistrationEventIfChallengeProtected(certificate.getUuid());
        }

        ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setUuid(certificate.getUuid().toString());
        response.setCertificateData(result.certificateData() != null ? result.certificateData() : "");
        return response;
    }

    /**
     * Platform-level pre-registration, used when connector-backed registration is not available for the authority.
     *
     * <p>
     * <b>When.</b> The adapter is not a {@code RegisterCapability}, or the authority does not advertise the
     * {@code CERTIFICATE_REGISTRATION} flag.
     * </p>
     *
     * <p>
     * <b>Behaviour.</b> The placeholder, its register-&gt;issue binding, and (when a secret is supplied) its challenge
     * authorization are created and owned entirely by the platform, with no connector {@code /register} call. The
     * certificate reaches {@code REGISTERED} directly. The placeholder records the full registered identity the
     * platform can represent — subject DN and subject alternative names from the projected {@code registrationContent}.
     * Requested extensions are not persisted on the row (it has no column for them and there is no wire to forward them
     * to); the operator-visible record of what was requested is the certificate's request attributes, and the
     * extensions that reach the issued certificate arrive with the CSR at issuance.
     * </p>
     *
     * <p>
     * <b>Completion.</b> Runs later through the normal issue path; {@code issueCertificateAction} routes to the
     * register-bound path only for a {@code RegisterCapability} adapter that advertises the flag, so a platform-level
     * placeholder issues plainly. The binding is the placeholder marker the approval-reject restore keys on, so a
     * no-secret placeholder is restorable too.
     * </p>
     *
     * <p>
     * Nothing here implies a CA-side end-entity exists.
     * </p>
     */
    private ClientCertificateDataResponseDto registerPlatformLevel(RaProfile raProfile,
            ClientCertificateRegistrationDto request, String effectiveSubjectDn, X509RequestContent registrationContent,
            boolean createCustomAttributes, Certificate sourceCertificate)
            throws NotFoundException, AttributeException {
        Certificate placeholder = certificateService
                .createRegistrationPlaceholder(raProfile, effectiveSubjectDn, registrationContent, sourceCertificate);
        Certificate certificate = certificateRepository
                .findForPollingByUuid(placeholder.getUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class, placeholder.getUuid()));
        stateMachine.transition(certificate, CertificateState.PENDING_REGISTRATION);
        try {
            // See the connector-backed path above: custom attributes were already validated up front, but
            // persisting them can still fail, and no upstream work is in flight, so a failure here must fail
            // the placeholder rather than orphan it silently attribute-less in PENDING_REGISTRATION.
            if (createCustomAttributes && request.getCustomAttributes() != null
                    && !request.getCustomAttributes().isEmpty()) {
                attributeEngine
                        .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                                request.getCustomAttributes());
            }
            persistRegistrationRequestValues(certificate, request);
            applyRegistrationAssociations(certificate, request);
            maybeCreateRegistrationAuthorization(certificate, request);
            // Write the register->issue binding (no connector meta) so a platform-level placeholder carries the same
            // marker as a connector-backed one — the discriminator both the issue routing and the approval-reject
            // restore key on, which makes a no-secret placeholder restorable.
            certificateRegistrationWriter.upsert(certificate.getUuid(), List.of());
        } catch (RuntimeException | AttributeException | NotFoundException e) {
            // A challenge store/save, binding-write, or custom-attribute persistence failure must fail the
            // placeholder rather than orphan it in PENDING_REGISTRATION.
            stateMachine
                    .transition(certificate, CertificateState.FAILED, null,
                            "Registration failed: " + safeMessage(e, "registration setup failed"));
            deleteRegistrationAuthorizationBestEffort(certificate.getUuid());
            removeRegistrationSourceRelationBestEffort(certificate.getUuid(), sourceCertificate);
            throw e;
        }
        stateMachine.transition(certificate, CertificateState.REGISTERED);
        logger
                .info("Certificate {} pre-registered at the platform level (connector-backed registration not advertised for this authority)",
                        certificate.getUuid());
        fireRegistrationEventIfChallengeProtected(certificate.getUuid());

        ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setUuid(certificate.getUuid().toString());
        response.setCertificateData("");
        return response;
    }

    /**
     * Applies the optional owner and groups from the registration request onto the placeholder certificate.
     *
     * <p>
     * An explicit {@code ownerUuid} is set as the owner; when it is absent the registering user becomes the owner
     * (mirroring the plain issue path). {@code groupUuids}, when supplied, replace the certificate's group set. Both
     * associations are set through {@link ResourceObjectAssociationService}, which validates that the owner and each
     * group exist and throws {@link NotFoundException} otherwise.
     * </p>
     *
     * <p>
     * Called before the connector call (alongside custom attributes) so an invalid owner/group UUID fails the
     * placeholder pre-acceptance rather than diverging from a connector that has already accepted the registration. The
     * values are preserved when the pre-registered certificate is later issued, because the register-&gt;issue path
     * reuses the same entity and does not reset owner or groups.
     * </p>
     */
    private void applyRegistrationAssociations(Certificate certificate, ClientCertificateRegistrationDto request)
            throws NotFoundException {
        UUID certificateUuid = certificate.getUuid();
        if (request.getOwnerUuid() != null && !request.getOwnerUuid().isBlank()) {
            objectAssociationService
                    .setOwner(Resource.CERTIFICATE, certificateUuid, UUID.fromString(request.getOwnerUuid()));
        } else {
            objectAssociationService.setOwnerFromProfile(Resource.CERTIFICATE, certificateUuid);
        }
        if (request.getGroupUuids() != null && !request.getGroupUuids().isEmpty()) {
            objectAssociationService.setGroups(Resource.CERTIFICATE, certificateUuid, request.getGroupUuids());
        }
    }

    /**
     * The pre-registration identity may be supplied structured (via {@code csrAttributes}) or flat (via
     * subjectDn/subjectAltName/extensions), never both — the register handling owns this precedence (see the
     * {@code ClientCertificateRegistrationDto} schema).
     */
    private static void rejectAmbiguousRegistrationIdentity(ClientCertificateRegistrationDto request) {
        if (hasStructuredIdentity(request.getCsrAttributes()) && hasFlatIdentity(request)) {
            throw new ValidationException(
                    "Provide the pre-registration identity either via csrAttributes or the flat subjectDn/subjectAltName/extensions, not both");
        }
    }

    /**
     * Projects a structured pre-registration request ({@code csrAttributes}) into the register identity content, once
     * and validated, so the placeholder DN and the connector wire derive from the same projection. Returns null for a
     * flat request, whose identity the adapter builds from subjectDn/subjectAltName/extensions.
     */
    private X509RequestContent buildStructuredRegistrationContent(RaProfile raProfile,
            ClientCertificateRegistrationDto request) throws ConnectorException, NotFoundException {
        if (!hasStructuredIdentity(request.getCsrAttributes())) {
            return null;
        }
        // The gate tolerates null elements (anyMatch); drop them before validation/projection so a
        // partially-null list projects the real attributes instead of NPE-ing in the projector.
        List<RequestAttribute> csrAttributes = request.getCsrAttributes().stream().filter(Objects::nonNull).toList();
        List<DataAttributeV3> definitions = issuanceDefinitionResolver.resolve(raProfile);
        try {
            attributeEngine.validateUpdateDataAttributes(null, null, definitions, csrAttributes);
        } catch (AttributeException e) {
            throw new ValidationException("Invalid csrAttributes for certificate registration: " + e.getMessage());
        }
        X509RequestContent content = CertificateRequestAttributeProjector.project(definitions, csrAttributes);
        boolean hasSubject = content.getSubject() != null && !content.getSubject().isEmpty();
        boolean hasSan = content.getSubjectAltNames() != null && !content.getSubjectAltNames().isEmpty();
        if (!hasSubject && !hasSan) {
            // Optional/unmapped/extension-only csrAttributes can project to no subject and no SAN; reject
            // locally rather than create a placeholder and register an identity-less certificate.
            throw new ValidationException(
                    "csrAttributes did not yield a subject or subjectAltName for the pre-registration identity");
        }
        // A connector without CERTIFICATE_REQUEST_STRUCTURED carries only the flat wire; content it cannot
        // represent (a non-DER extension or non-UTF8 otherName that only structured csrAttributes can produce)
        // is rejected here, before the placeholder, so a purely-local rejection leaves no row — uniform with the
        // sibling rejectAmbiguousRegistrationIdentity and empty-projection validations. The adapter re-checks
        // when it builds the flat wire, so this hoist is a consistency guard, not the sole enforcement.
        if (!capabilityService
                .supports(raProfile.getAuthorityInstanceReference(), FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)) {
            RegisterWireBuilder.assertFlatRepresentable(content);
        }
        return content;
    }

    /**
     * Persists the operator-supplied request-attribute values of a structured registration on the certificate,
     * connectorless at operation=null — the key {@code getCertificate} reads into
     * {@code registrationRequestAttributes}. The definitions were materialised by
     * {@link #buildStructuredRegistrationContent} (operation=null), so this only writes content. A flat registration
     * carries no csrAttributes and stores nothing.
     */
    private void persistRegistrationRequestValues(Certificate certificate, ClientCertificateRegistrationDto request)
            throws AttributeException, NotFoundException {
        if (!hasStructuredIdentity(request.getCsrAttributes())) {
            return;
        }
        List<RequestAttribute> csrAttributes = request.getCsrAttributes().stream().filter(Objects::nonNull).toList();
        attributeEngine
                .createObjectDataAttributesContent(
                        ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build(),
                        csrAttributes);
    }

    /**
     * Persists the operator-supplied completion request-attribute values on the certificate request, connectorless at
     * operation=null (the slot direct issue uses; read back into {@code certificateRequest.attributes}). Called from
     * {@code issueExistingCertificate} (NOT_SUPPORTED), so it runs outside the CSR-attach row lock: the resolve — which
     * can reach the connector for a non-STATIC_ONLY profile — and each attribute-engine write execute in their own
     * transaction, so an invalid attribute or an unreachable connector is skipped (WARN) without failing the completed
     * certificate.
     */
    private void persistCompletionRequestValues(RaProfile raProfile, UUID certificateRequestUuid,
            ClientCertificateIssueRequestDto request) {
        if (certificateRequestUuid == null || request.getCsrAttributes() == null) {
            return;
        }
        List<RequestAttribute> csrAttributes = request.getCsrAttributes().stream().filter(Objects::nonNull).toList();
        if (csrAttributes.isEmpty()) {
            return;
        }
        ObjectAttributeContentInfo info = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE_REQUEST, certificateRequestUuid)
                .build();
        try {
            attributeEngine
                    .validateUpdateDataAttributes(null, null, issuanceDefinitionResolver.resolve(raProfile),
                            csrAttributes);
            attributeEngine.updateObjectDataAttributesContent(info, csrAttributes);
        } catch (ValidationException | AttributeException | ConnectorException | NotFoundException e) {
            logger
                    .warn("Skipping completion request-attribute persistence for certificate request {}: {}",
                            certificateRequestUuid, safeMessage(e, "completion attribute persistence failed"));
        }
    }

    /**
     * Rejects a past issuance window at the registration boundary, before any placeholder is created — a past
     * {@code expiresAt} would produce an instantly-dead registration. Validated here (alongside
     * rejectAmbiguousRegistrationIdentity) rather than at row creation so the rejection leaves no orphaned placeholder.
     */
    private static void rejectPastRegistrationWindow(ClientCertificateRegistrationDto request) {
        String secret = request.getAuthorizationSecret();
        OffsetDateTime expiresAt = request.getExpiresAt();
        if (RegistrationChallengeGate.isPresented(secret) && expiresAt != null
                && !expiresAt.isAfter(OffsetDateTime.now(ZoneOffset.UTC))) {
            throw new ValidationException("The registration issuance window (expiresAt) must be in the future.");
        }
    }

    /**
     * Rejects an issuance window supplied without a challenge. The window is enforced only within the challenge regime
     * — it lives on the {@link CertificateRegistrationAuthorization}, which is created only when a secret is present —
     * so a window without an {@code authorizationSecret} would be silently dropped. Reject it up front rather than
     * accept a deadline that has no effect.
     */
    private static void rejectWindowWithoutChallenge(ClientCertificateRegistrationDto request) {
        String secret = request.getAuthorizationSecret();
        if (!RegistrationChallengeGate.isPresented(secret) && request.getExpiresAt() != null) {
            throw new ValidationException(
                    "A registration issuance window (expiresAt) requires an authorization secret; a registration without a challenge has no completion deadline.");
        }
    }

    /**
     * Creates the durable challenge authorization for a self-service pre-registration when the operator supplied an
     * {@code authorizationSecret}. Created before the connector call, not after: a connector-accepted-but-local failure
     * leaves the certificate reconcilable to REGISTERED, and a row written only on the success path would be missing
     * there — the later issue gate would then treat a secret-protected registration as unprotected and issue with no
     * challenge. Absent secret means no row, so the operator register→issue flow is unchanged.
     */
    private CertificateRegistrationSettingsDto registrationSettings() {
        PlatformSettingsDto platformSettings = SettingsCache.getSettings(SettingsSection.PLATFORM);
        return platformSettings != null && platformSettings.getCertificates() != null
                ? platformSettings.getCertificates().getRegistration()
                : null;
    }

    // The fallbacks below use the single canonical defaults (the value the settings API reports and persists) so
    // the value applied on a cache miss cannot drift from the operator-visible default.
    private int registrationWindowDays() {
        CertificateRegistrationSettingsDto settings = registrationSettings();
        return settings != null && settings.getDefaultIssuanceWindowDays() != null
                ? settings.getDefaultIssuanceWindowDays()
                : CertificateRegistrationDefaults.ISSUANCE_WINDOW_DAYS;
    }

    private void maybeCreateRegistrationAuthorization(Certificate certificate,
            ClientCertificateRegistrationDto request) {
        String secret = request.getAuthorizationSecret();
        if (!RegistrationChallengeGate.isPresented(secret)) {
            return;
        }
        OffsetDateTime expiresAt = request.getExpiresAt();
        CertificateRegistrationAuthorization authorization = new CertificateRegistrationAuthorization();
        authorization.setCertificateUuid(certificate.getUuid());
        authorization.setState(RegistrationState.ACTIVE);
        authorization.setFailedAttempts(0);
        authorization
                .setExpiresAt(expiresAt != null
                        ? expiresAt
                        : OffsetDateTime.now(ZoneOffset.UTC).plus(Duration.ofDays(registrationWindowDays())));
        registrationChallengeStore.store(authorization, secret);
        registrationAuthorizationRepository.save(authorization);
    }

    /**
     * Resolves the optional source certificate a successor pre-registration is tied to (registration with
     * {@code sourceCertificateUuid}). The proxied {@code evaluatePermissionChain} call (object-scoped CERTIFICATE
     * UPDATE — the relation mutates the source's lineage) runs before the lookup, so a caller without it is denied
     * without learning whether the UUID exists or what state it is in. Validated up front — alongside the sibling
     * pre-placeholder validations — so an unknown, archived or non-issued source rejects before any placeholder row
     * exists. The same predecessor rule {@code associateCertificates} enforces (ISSUED or REVOKED) is asserted here for
     * the no-orphan guarantee; the relation itself is written atomically with the placeholder in
     * {@code createRegistrationPlaceholder}.
     */
    private Certificate resolveRegistrationSource(ClientCertificateRegistrationDto request) throws NotFoundException {
        UUID sourceUuid = request.getSourceCertificateUuid();
        if (sourceUuid == null) {
            return null;
        }
        certificateService.evaluatePermissionChain(SecuredUUID.fromUUID(sourceUuid));
        Certificate source = certificateRepository
                .findByUuid(sourceUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, sourceUuid));
        if (source.isArchived()) {
            throw new ValidationException(ValidationError
                    .create("Cannot register a successor of an archived certificate. Certificate: %s"
                            .formatted(source.toStringShort())));
        }
        if (source.getState() != CertificateState.ISSUED && source.getState() != CertificateState.REVOKED) {
            throw new ValidationException(ValidationError
                    .create("Cannot register a successor of a certificate in state %s; the source must be issued or revoked. Certificate: %s"
                            .formatted(source.getState().getLabel(), source.toStringShort())));
        }
        return source;
    }

    /**
     * Removes the PENDING relation a failed successor registration left on its source certificate — the placeholder
     * went FAILED pre-acceptance, so the source must not keep advertising it as a pending successor. Best-effort like
     * the sibling authorization cleanup: a cleanup failure must not mask the registration failure being surfaced. No-op
     * for a registration without a source.
     */
    private void removeRegistrationSourceRelationBestEffort(UUID certificateUuid, Certificate sourceCertificate) {
        if (sourceCertificate == null) {
            return;
        }
        try {
            certificateRelationRepository
                    .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(certificateUuid,
                            CertificateRelationType.PENDING)
                    .ifPresent(certificateRelationRepository::delete);
        } catch (RuntimeException e) {
            logger
                    .warn("Failed to remove the successor relation for failed registration {}: {}", certificateUuid,
                            e.getMessage());
        }
    }

    private void deleteRegistrationAuthorizationBestEffort(UUID certificateUuid) {
        // The writer opens its own transaction (registerCertificate is NOT_SUPPORTED). Best-effort: swallow a
        // cleanup failure so it never masks the caller's registration failure. A no-op when there is no
        // authorization row (e.g. a registration with no challenge).
        try {
            registrationAuthorizationWriter.deleteByCertificateUuid(certificateUuid);
        } catch (RuntimeException e) {
            logger
                    .warn("Failed to remove the registration authorization for failed certificate {}: {}",
                            certificateUuid, e.getMessage());
        }
    }

    private void fireRegistrationEventIfChallengeProtected(UUID certificateUuid) {
        // Fire the Certificate Registered event only for challenge-protected pre-registrations (those with an
        // authorization row); an operator registration without a challenge has no credential to deliver.
        // Best-effort: the certificate is already committed REGISTERED, so neither the authorization lookup nor the
        // produce may fail the caller (a false failure could drive a re-registration). Delivery durability is
        // tracked separately. The whole side effect — lookup included — is inside the guard.
        try {
            if (registrationAuthorizationRepository.existsByCertificateUuid(certificateUuid)) {
                eventProducer.produceMessage(CertificateRegisteredEventHandler.constructEventMessage(certificateUuid));
            }
        } catch (RuntimeException e) {
            logger.warn("Failed to produce CERTIFICATE_REGISTERED event for cert {}", certificateUuid, e);
        }
    }

    private static boolean hasStructuredIdentity(List<RequestAttribute> csrAttributes) {
        return csrAttributes != null && csrAttributes.stream().anyMatch(Objects::nonNull);
    }

    private static boolean hasFlatIdentity(ClientCertificateRegistrationDto request) {
        return isNotBlank(request.getSubjectDn()) || isNotBlank(request.getSubjectAltName())
                || (request.getExtensions() != null && !request.getExtensions().isEmpty());
    }

    private static boolean isNotBlank(String value) {
        return value != null && !value.isBlank();
    }

    /**
     * Persists connector-returned tracking metadata against the certificate so a later status poll or cancel can replay
     * it. Registration has already been accepted upstream by the time this runs, so a persistence failure must not roll
     * local state back (state-divergence rule): it is recorded to cert-event history and the flow proceeds, with later
     * tracking falling back to queryable metadata.
     */
    private void persistRegistrationMeta(Certificate certificate, List<MetadataAttribute> meta) {
        if (meta == null || meta.isEmpty()) {
            return;
        }
        try {
            attributeEngine
                    .updateMetadataAttributes(meta, ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, certificate.getUuid())
                            .connector(certificate.getRaProfile().getAuthorityInstanceReference().getConnectorUuid())
                            .build());
        } catch (Exception metaEx) {
            logger
                    .warn("Failed to persist registration metadata for cert {}: {}", certificate.getUuid(),
                            metaEx.getMessage(), metaEx);
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_STATE,
                            CertificateEventStatus.FAILED,
                            "Failed to persist connector registration metadata; later status tracking may be limited. Cause: "
                                    + safeMessage(metaEx, INTERNAL_ERROR),
                            "");
        }
    }

    /**
     * Persists the register->issue binding carrying the CA handle the later issue replays. Registration is already
     * accepted upstream, so a failure is surfaced (state-divergence rule) rather than rolled back.
     */
    private void persistRegistrationBinding(Certificate certificate, List<MetadataAttribute> meta)
            throws ConnectorAcceptedButLocalFailureException {
        try {
            certificateRegistrationWriter.upsert(certificate.getUuid(), meta);
        } catch (RuntimeException e) {
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_STATE,
                            CertificateEventStatus.FAILED,
                            "Connector accepted the registration but persisting the register->issue binding failed; left in "
                                    + certificate.getState().getLabel() + " for reconciliation. Cause: "
                                    + safeMessage(e, "persisting the registration binding failed"),
                            "");
            throw new ConnectorAcceptedButLocalFailureException(
                    "Connector accepted the registration but persisting the register->issue binding failed", e);
        }
    }

    @Override
    @Transactional(readOnly = true)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public AvailableOperationsDto listAvailableOperations(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid)
            throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        AuthorityProviderAdapter adapter = adapterFactory.forAuthority(authority);

        // Capability-derived support flags, gated defense-in-depth — protocol-level (instanceof) AND the
        // opt-in FeatureFlag advertised by the connector interface: register needs RegisterCapability +
        // CERTIFICATE_REGISTRATION; async completion + cancellation need AsyncOperationCapability +
        // CERTIFICATE_STATUS_POLLING.
        boolean register = adapter instanceof RegisterCapability
                && capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REGISTRATION);
        boolean async = adapter instanceof AsyncOperationCapability
                && capabilityService.supports(authority, FeatureFlag.CERTIFICATE_STATUS_POLLING);
        List<OperationSupport> operations = List
                .of(new OperationSupport(CertificateOperationKind.ISSUE, true, async, async),
                        new OperationSupport(CertificateOperationKind.RENEW, true, async, async),
                        new OperationSupport(CertificateOperationKind.REVOKE, true, async, async),
                        // REGISTER cancel is not advertised: determineCancelTarget handles only PENDING_ISSUE /
                        // PENDING_REVOKE, so cancelling a PENDING_REGISTRATION cert is not yet implemented.
                        new OperationSupport(CertificateOperationKind.REGISTER, register, register && async, false));
        return new AvailableOperationsDto(operations);
    }

    @Override
    public void approvalCreatedAction(UUID certificateUuid) throws NotFoundException {
        final Certificate certificate = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        // Only REQUESTED (issue approval), REGISTERED (issue approval for a registered placeholder)
        // and ISSUED (revoke approval) can enter PENDING_APPROVAL.
        // A redelivered approval-created message for a certificate that already advanced past those
        // states is a no-op: without this guard the SM would reject the now-illegal transition and
        // fail the message. The APPROVAL_REQUEST history entry is owned by ApprovalRequestedEventHandler,
        // so the SM only gates and mutates the state here — transitionAuditedExternally avoids a
        // duplicate history row.
        if (certificate.getState() != CertificateState.REQUESTED
                && certificate.getState() != CertificateState.REGISTERED
                && certificate.getState() != CertificateState.ISSUED) {
            logger
                    .debug("Certificate {} is in state {}, not awaiting an approval request; skipping PENDING_APPROVAL transition",
                            certificateUuid, certificate.getState().getLabel());
            return;
        }
        stateMachine.transitionAuditedExternally(certificate, CertificateState.PENDING_APPROVAL);
    }

    @Override
    public void requestApproval(ApprovalProfileVersion approvalProfileVersion, ActionMessage actionMessage)
            throws NotFoundException {
        final UUID certificateUuid = actionMessage.getResourceUuid();
        final Certificate certificate = certificateRepository
                .findAndLockWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        if (actionMessage.getResourceAction() == ResourceAction.ISSUE
                && !awaitsIssue(certificate, IssueActionData.certificateRequestUuidOf(actionMessage.getData()))) {
            logger
                    .info("Requesting no approval for the issue of certificate {}: it holds nothing this issue can issue",
                            certificateUuid);
            return;
        }
        createCertificateApproval(approvalProfileVersion, actionMessage);
    }

    @Override
    public void requestRequiredApproval(ActionMessage actionMessage) throws NotFoundException {
        UUID successorUuid = actionMessage.getResourceUuid();
        Certificate successor = certificateRepository
                .findAndLockWithAssociationsByUuid(successorUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, successorUuid));
        if (successor.getState() != CertificateState.REQUESTED) {
            return;
        }

        ApprovalProfileVersion version = approvalProfileRelationRepository
                .findHoldingApprovalVersion(successor.getRaProfileUuid(), Resource.RA_PROFILE)
                .orElse(null);
        if (version == null) {
            handleFailedOrRejectedEvent(successor, null, CertificateState.REJECTED, null, null,
                    REQUIRED_APPROVAL_UNAVAILABLE);
            return;
        }
        createCertificateApproval(version, actionMessage);
    }

    private void createCertificateApproval(ApprovalProfileVersion approvalProfileVersion, ActionMessage actionMessage)
            throws NotFoundException {
        UUID certificateUuid = actionMessage.getResourceUuid();
        Approval approval = approvalService
                .createApproval(approvalProfileVersion, Resource.CERTIFICATE, actionMessage.getResourceAction(),
                        certificateUuid, actionMessage.getUserUuid(), actionMessage.getData());
        if (actionMessage.isManualApprovalRequired() && approval.getStatus() != ApprovalStatusEnum.PENDING) {
            // The profile can be edited between selecting it and creating the first step. Roll back so an automatic
            // decision cannot publish its issuance action after commit. Redelivery rechecks the current policy.
            throw new ValidationException(REQUIRED_APPROVAL_UNAVAILABLE);
        }
        logger.info("Created new Approval {} for object {}", approval.getUuid(), certificateUuid);
        approvalCreatedAction(certificateUuid);
    }

    @Override
    public boolean hasNothingToIssue(UUID certificateUuid, UUID certificateRequestUuid) {
        return certificateRepository
                .findByUuid(certificateUuid)
                .map(certificate -> !awaitsIssue(certificate, certificateRequestUuid))
                .orElse(true);
    }

    /**
     * A submitted request, or a registration holding the request of a completion, and when the issue names the request
     * it was queued for, that request.
     */
    private static boolean awaitsIssue(Certificate certificate, UUID queuedRequestUuid) {
        boolean awaitsIssue = certificate.getState() == CertificateState.REQUESTED
                || (certificate.getState() == CertificateState.REGISTERED
                        && certificate.getCertificateRequestUuid() != null);
        return awaitsIssue && holdsQueuedRequest(certificate, queuedRequestUuid);
    }

    /** Whether the certificate holds the request an issue was queued for; an issue that names none accepts any. */
    private static boolean holdsQueuedRequest(Certificate certificate, UUID queuedRequestUuid) {
        return queuedRequestUuid == null || queuedRequestUuid.equals(certificate.getCertificateRequestUuid());
    }

    /** Whether an ISSUE action queued for the given request may still claim the certificate for issuance. */
    private static boolean isClaimableForIssue(Certificate certificate, UUID queuedRequestUuid) {
        CertificateState state = certificate.getState();
        boolean claimableState = state == CertificateState.REQUESTED || state == CertificateState.PENDING_APPROVAL
                || state == CertificateState.REGISTERED;
        return claimableState && holdsQueuedRequest(certificate, queuedRequestUuid);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void issueCertificateAction(final UUID certificateUuid, final UUID certificateRequestUuid,
            boolean isApproved) throws CertificateOperationException, NotFoundException {
        issueCertificate(certificateUuid, certificateRequestUuid, isApproved);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void issueCertificateAction(final UUID certificateUuid, boolean isApproved)
            throws CertificateOperationException, NotFoundException {
        issueCertificate(certificateUuid, null, isApproved);
    }

    private void issueCertificate(final UUID certificateUuid, final UUID certificateRequestUuid, boolean isApproved)
            throws CertificateOperationException, NotFoundException {
        if (!isApproved) {
            certificateService.checkIssuePermissions();
        }

        // A pre-registered placeholder (binding present) issues register-bound only when its authority actually
        // does connector-backed registration — a RegisterCapability adapter advertising CERTIFICATE_REGISTRATION.
        // A platform-level placeholder carries a binding too but no such connector support, so it issues plainly.
        // The register-bound path re-locks and re-asserts state; this only picks the route.
        if (certificateRegistrationRepository.findByCertificateUuid(certificateUuid).isPresent()) {
            Certificate placeholder = certificateRepository
                    .findWithAuthorityAssociationsByUuid(certificateUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
            AuthorityInstanceReference authority = placeholder.getRaProfile() != null
                    ? placeholder.getRaProfile().getAuthorityInstanceReference()
                    : null;
            if (authority != null
                    && adapterFactory.forAuthority(authority) instanceof RegisterCapability registerCapability
                    && capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REGISTRATION)) {
                issueRegisteredCertificateAction(placeholder, registerCapability, certificateRequestUuid);
                return;
            }
        }
        issuePlainCertificateAction(certificateUuid, certificateRequestUuid);
    }

    private void issuePlainCertificateAction(final UUID certificateUuid, final UUID certificateRequestUuid)
            throws CertificateOperationException, NotFoundException {
        // Claim the certificate under a pessimistic row lock, committing before the connector call so the lock never
        // spans HTTP.
        // Two ISSUE actions can race; serializing the claim lets one win the PENDING_ISSUE transition and the loser
        // skip.
        // Post-commit code uses data captured here because the entity detaches on commit.
        Certificate certificate;
        AuthorityInstanceReference authority;
        ClientCertificateIssueRequestDto req = new ClientCertificateIssueRequestDto();
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            certificate = certificateRepository
                    .findAndLockWithAssociationsByUuid(certificateUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
            if (certificate.isArchived()) {
                if (!isClaimableForIssue(certificate, certificateRequestUuid)
                        || certificate.getState() == CertificateState.REQUESTED
                        || certificateRegistrationRepository.findByCertificateUuid(certificateUuid).isEmpty()) {
                    throw archivedIssueRefusal(certificate);
                }
                restoreArchivedRegistration(certificate);
                transactionManager.commit(tx);
                return;
            }

            // If the certificate is no longer claimable, a concurrent ISSUE already claimed it to PENDING_ISSUE (or it
            // reached a terminal state), or another completion replaced the request this issue was queued for.
            // Commit and return rather than letting it fall into the connector catch, because PENDING_ISSUE -> FAILED
            // is a *legal* transition.
            if (!isClaimableForIssue(certificate, certificateRequestUuid)) {
                logger
                        .info("Certificate {} in state {} holds nothing this ISSUE action can claim; a concurrent ISSUE action won the claim or another completion replaced its request — skipping",
                                certificateUuid, certificate.getState().getLabel());
                transactionManager.commit(tx);
                return;
            }
            if (certificate.getRaProfile() == null) {
                throw new ValidationException(ValidationError
                        .create(String
                                .format("Cannot issue certificate with no RA Profile associated. Certificate: %s",
                                        certificate)));
            }
            if (certificate.getCertificateRequest() == null) {
                throw new ValidationException(ValidationError
                        .create(String
                                .format("Cannot issue certificate with no certificate request. Certificate: %s",
                                        certificate)));
            }

            authority = certificate.getRaProfile().getAuthorityInstanceReference();

            // Force-load the CSR content while the session is still open.
            certificate.getCertificateRequest().getContent();

            // Move to PENDING_ISSUE before calling the connector so every path (sync 200 or async
            // 202) reaches issueRequestedCertificate / the poll cycle from a uniform PENDING_ISSUE
            // state via the state machine.
            certificate.setPendingIssueClaimedAt(OffsetDateTime.now(ZoneOffset.UTC));
            stateMachine
                    .transition(certificate, CertificateState.PENDING_ISSUE, CertificateEvent.ISSUE,
                            CERTIFICATE_REQUESTED_EVENT_MESSAGE);
            transactionManager.commit(tx);
        } catch (NotFoundException | RuntimeException e) {
            transactionManager.rollback(tx);
            throw e;
        }

        callConnectorAndFinalizeIssue(certificateUuid, certificate, req, authority);
    }

    /**
     * Post-commit issuance phase: dispatch through the adapter factory after the claim tx has released its lock (the
     * certificate is now detached), then finalize.
     */
    private void callConnectorAndFinalizeIssue(final UUID certificateUuid, Certificate certificate,
            ClientCertificateIssueRequestDto req, AuthorityInstanceReference authority)
            throws CertificateOperationException {
        AdapterOperationResult result;
        try {
            result = adapterFactory.forAuthority(authority).issue(certificate, req);
        } catch (ConnectorAcceptedButLocalFailureException e) {
            // Connector accepted (v3 acceptance guard) but a local step failed: honour the state-divergence rule.
            clearPendingIssueClaimBestEffort(certificate);
            String pendingIssueLabel = CertificateState.PENDING_ISSUE.getLabel();
            certificateEventHistoryService
                    .addEventHistory(certificateUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Connector accepted the issue but a local step failed; left %s for reconciliation. Cause: %s"
                                    .formatted(pendingIssueLabel, safeMessage(e, "issuance failed")),
                            "");
            throw new CertificateOperationException(
                    "Connector accepted the issue for certificate %s but a local step failed; left %s for reconciliation."
                            .formatted(certificateUuid, pendingIssueLabel));
        } catch (Exception e) {
            logger
                    .warn("Pre-acceptance issuance failure for certificate {}; failing the claimed placeholder",
                            certificateUuid, RedactedFailure.forLog(e));
            failClaimedCertificate(certificateUuid, e);
            throw new CertificateOperationException(
                    "Failed to issue certificate with UUID %s: ".formatted(certificateUuid)
                            + propagatedReason(e, "issuance failed"));
        }

        boolean issuedSynchronously;
        try {
            issuedSynchronously = finalizeIssuance(certificateUuid, certificate, result);
        } catch (CertificateOperationException e) {
            clearPendingIssueClaimBestEffort(certificate);
            certificateEventHistoryService
                    .addEventHistory(certificateUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Certificate was issued by the authority but completing local state failed; reconcile manually. Cause: "
                                    + historyReason(e, ISSUANCE_COMPLETION_FAILED),
                            "");
            throw e;
        }
        if (issuedSynchronously) {
            afterSynchronousIssue(certificateUuid);
        }
    }

    /**
     * Records the authority's answer to an issue: parks the certificate on an asynchronous acceptance, or records the
     * certificate it returned. The caller runs the post-issue steps after its own failure handling, so their failure is
     * never reported as a failed issuance.
     *
     * @return {@code true} when the certificate was issued synchronously
     */
    private boolean finalizeIssuance(final UUID certificateUuid, Certificate certificate, AdapterOperationResult result)
            throws CertificateOperationException {
        if (result.isAsync() || result.outcome() == AdapterOperationOutcome.SYNC_NO_CONTENT) {
            onAsyncAccepted(certificate, result.meta(), ResourceAction.ISSUE);
            return false;
        }
        if (result.certificateData() == null || result.certificateData().isEmpty()) {
            throw new CertificateOperationException(
                    "Response from authority did not contain certificate data; certificate %s left in %s for reconciliation."
                            .formatted(certificateUuid, CertificateState.PENDING_ISSUE.getLabel()));
        }
        logger.info("Certificate {} was issued by authority", certificateUuid);
        try {
            // The connector already returned the certificate synchronously (post-acceptance).
            certificateService
                    .issueRequestedCertificate(certificateUuid, result.certificateData(), result.meta(),
                            result.certificateType());
        } catch (Exception e) {
            logger
                    .warn("Certificate {} was issued by the authority but completing local state failed; reconcile manually",
                            certificateUuid, RedactedFailure.forLog(e));
            String failure = "Certificate %s was issued by the authority but completing local state failed; reconcile manually. Cause: "
                    .formatted(certificateUuid);
            throw new IssuanceCompletionException(failure + propagatedReason(e, ISSUANCE_COMPLETION_FAILED),
                    failure + safeMessage(e, ISSUANCE_COMPLETION_FAILED));
        }
        return true;
    }

    /**
     * A failed issuance completion whose message leaves out connector text, while {@code historyReason} keeps it for
     * the certificate's event history.
     */
    private static final class IssuanceCompletionException extends CertificateOperationException {

        private final String historyReason;

        private IssuanceCompletionException(String message, String historyReason) {
            super(message);
            this.historyReason = historyReason;
        }
    }

    /**
     * The reason the certificate's event history records for {@code e}: an issuance completion keeps the connector text
     * its message leaves out.
     */
    private static String historyReason(Exception e, String fallback) {
        return e instanceof IssuanceCompletionException completion
                ? completion.historyReason
                : safeMessage(e, fallback);
    }

    /**
     * Re-reads the certificate under a short row lock and transitions it to FAILED: a claimed one in PENDING_ISSUE, or
     * a REQUESTED one whose issue was never queued.
     */
    private void failClaimedCertificate(final UUID certificateUuid, Exception cause) {
        failClaimedCertificate(certificateUuid, cause, "issuance failed");
    }

    /**
     * As {@link #failClaimedCertificate(UUID, Exception)}, but with the fallback reason recorded when {@code cause} is
     * not one of our shaped domain exceptions (so its raw message must not be exposed).
     */
    private void failClaimedCertificate(final UUID certificateUuid, Exception cause, String fallbackReason) {
        failCertificate(certificateUuid, Issuance.ISSUE, cause, fallbackReason, claimed -> true);
    }

    /**
     * Fails a certificate whose action was not queued, unless its action has picked it up from REQUESTED: a publish
     * that threw may still have reached the broker.
     *
     * @return whether the action had picked the certificate up, so that it was queued after all
     */
    private boolean failUnlessPickedUp(final UUID certificateUuid, Issuance issuance, Exception cause) {
        return !failIfStillRequested(certificateUuid, issuance, cause,
                "queuing the %s failed".formatted(issuance.name()));
    }

    /**
     * Fails a certificate whose action was not queued while it is still REQUESTED.
     *
     * @return false only when the certificate was read and found no longer REQUESTED
     */
    private boolean failIfStillRequested(final UUID certificateUuid, Issuance issuance, Exception cause,
            String fallbackReason) {
        return failCertificate(certificateUuid, issuance, cause, fallbackReason,
                unqueued -> unqueued.getState() == CertificateState.REQUESTED);
    }

    /**
     * Re-reads the certificate under a short row lock and transitions it to FAILED when it is still {@code failable},
     * recording the fallback reason when {@code cause} is not one of our shaped domain exceptions. Failing it deletes
     * its relation to the certificate it replaces, and a failed renewal or rekey is recorded on that certificate too.
     *
     * @return false only when the certificate was read and found not failable
     */
    private boolean failCertificate(final UUID certificateUuid, Issuance issuance, Exception cause,
            String fallbackReason, Predicate<Certificate> failable) {
        TransactionStatus failTx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Certificate managed = certificateRepository
                    .findAndLockFreshByUuid(certificateUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
            boolean isFailable = failable.test(managed);
            if (isFailable) {
                handleFailedOrRejectedEvent(managed, issuance.predecessorUuid(), CertificateState.FAILED,
                        issuance.event(), issuance.failureDetails(certificateUuid), safeMessage(cause, fallbackReason));
            }
            transactionManager.commit(failTx);
            return isFailable;
        } catch (Exception failEx) {
            transactionManager.rollback(failTx);
            logger
                    .error("Failed to record issuance failure for certificate {}: {}", certificateUuid,
                            failEx.getMessage(), failEx);
            return true;
        }
    }

    /**
     * Issues against a prior registration. The phases keep the pessimistic lock off the connector call and honour the
     * state-divergence rule once the connector has accepted.
     */
    private void issueRegisteredCertificateAction(Certificate certificate, RegisterCapability registerCapability,
            UUID queuedRequestUuid) throws CertificateOperationException, NotFoundException {
        Optional<RegisterReplayContext> replay = captureRegisterReplayContext(certificate, queuedRequestUuid);
        if (replay.isEmpty()) {
            return;
        }
        AdapterOperationResult result = callRegisterBoundIssue(certificate, registerCapability, replay.get());
        completeAcceptedRegisterBoundIssue(certificate, result);
        clearBindingBestEffort(certificate.getUuid());
    }

    /** The binding's replayable CA handle plus the optional identity-override content, captured under the lock. */
    private record RegisterReplayContext(List<MetadataAttribute> replayMeta,
            CertificateRequestContent identityContent) {
    }

    /**
     * Phase 1 of register-bound issuance: prepare the connector call under a short pessimistic-write lock.
     *
     * <p>
     * Holding the lock, this captures the replay handle and identity-override content, then re-asserts that the
     * certificate is still in an issuable state ({@code REGISTERED} or {@code PENDING_APPROVAL}). Any other state means
     * a concurrent operation won the race, and this throws. On success it claims the placeholder into
     * {@code PENDING_ISSUE} and releases the lock before the connector call in Phase 2.
     *
     * @return the replay context, or empty if archiving interrupted the completion
     */
    private Optional<RegisterReplayContext> captureRegisterReplayContext(Certificate certificate,
            UUID queuedRequestUuid) throws CertificateOperationException, NotFoundException {
        final UUID certUuid = certificate.getUuid();
        final AuthorityInstanceReference authority = certificate.getRaProfile().getAuthorityInstanceReference();
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            CertificateRegistration binding = certificateRegistrationRepository
                    .findAndLockByCertificateUuid(certUuid)
                    .orElseThrow(() -> new CertificateOperationException(
                            "Certificate %s has no registration binding; cannot issue against a missing registration (reconcile manually)."
                                    .formatted(certUuid)));
            // Lock the certificate row too: the binding lock alone does not stop concurrent certificate mutators.
            Certificate managed = certificateRepository
                    .findAndLockFreshByUuid(certUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certUuid));
            CertificateState state = managed.getState();
            if (state != CertificateState.REGISTERED && state != CertificateState.PENDING_APPROVAL) {
                throw new CertificateOperationException(
                        "Register-bound issue for certificate %s raced with another operation; state is now %s."
                                .formatted(certUuid, state.getLabel()));
            }
            // The connector is sent the request this action was queued for, or else the one it read before the lock.
            // An undone completion's late action finds none, or another completion's since; the registration waits
            // for its current issue.
            UUID expectedRequestUuid = queuedRequestUuid != null
                    ? queuedRequestUuid
                    : certificate.getCertificateRequestUuid();
            if (managed.getCertificateRequest() == null
                    || !Objects.equals(managed.getCertificateRequestUuid(), expectedRequestUuid)) {
                throw new CertificateOperationException(
                        "Register-bound issue for certificate %s has no current certificate signing request to issue."
                                .formatted(certUuid));
            }
            if (managed.isArchived()) {
                restoreArchivedRegistration(managed);
                transactionManager.commit(tx);
                return Optional.empty();
            }
            List<MetadataAttribute> replayMeta = binding.getMeta() == null || binding.getMeta().isBlank()
                    ? List.of()
                    : AttributeDefinitionUtils.deserialize(binding.getMeta(), MetadataAttribute.class);
            CertificateRequestContent identityContent = capabilityService
                    .supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)
                    && capabilityService.supports(authority, FeatureFlag.CERTIFICATE_IDENTITY_OVERRIDE)
                            ? RegisterWireBuilder
                                    .buildIdentityContent(X509CertificateEntity.from(certificate).getSubjectDn())
                            : null;
            managed.setPendingIssueClaimedAt(OffsetDateTime.now(ZoneOffset.UTC));
            stateMachine
                    .transition(managed, CertificateState.PENDING_ISSUE, CertificateEvent.ISSUE,
                            CERTIFICATE_REQUESTED_EVENT_MESSAGE);
            transactionManager.commit(tx);
            return Optional.of(new RegisterReplayContext(replayMeta, identityContent));
        } catch (RuntimeException | NotFoundException | CertificateOperationException e) {
            if (!tx.isCompleted()) {
                transactionManager.rollback(tx);
            }
            throw e; // pre-acceptance, local — nothing upstream in flight
        }
    }

    /**
     * Phase 2 — call the connector with no tx/lock held.
     */
    private AdapterOperationResult callRegisterBoundIssue(Certificate certificate,
            RegisterCapability registerCapability, RegisterReplayContext replay) throws CertificateOperationException {
        final UUID certUuid = certificate.getUuid();
        final String pendingIssueLabel = CertificateState.PENDING_ISSUE.getLabel();
        try {
            return registerCapability.issueRegistered(certificate, replay.replayMeta(), replay.identityContent());
        } catch (ConnectorAcceptedButLocalFailureException e) {
            clearPendingIssueClaimBestEffort(certificate);
            logger
                    .warn("Connector accepted the register-bound issue for cert {} but a local adapter step failed; "
                            + "left {} for reconciliation", certUuid, pendingIssueLabel, RedactedFailure.forLog(e));
            certificateEventHistoryService
                    .addEventHistory(certUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Connector accepted the register-bound issue but a local step failed; left %s for reconciliation. Cause: %s"
                                    .formatted(pendingIssueLabel, safeMessage(e, "register-bound issuance failed")),
                            "");
            throw new CertificateOperationException(
                    "Connector accepted the register-bound issue for certificate %s but a local step failed; left %s for reconciliation."
                            .formatted(certUuid, pendingIssueLabel));
        } catch (ConnectorException | RuntimeException e) {
            logger
                    .warn("Register-bound issue for cert {} failed before the connector accepted it", certUuid,
                            RedactedFailure.forLog(e));
            failClaimedCertificate(certUuid, e, "register-bound issuance failed");
            clearBindingBestEffort(certUuid);
            throw new CertificateOperationException("Failed to issue register-bound certificate %s: %s"
                    .formatted(certUuid, propagatedReason(e, "register-bound issuance failed")));
        }
    }

    /**
     * Phase 3 — the connector has accepted, so this phase only finalizes.
     */
    private void completeAcceptedRegisterBoundIssue(Certificate certificate, AdapterOperationResult result)
            throws CertificateOperationException {
        final UUID certUuid = certificate.getUuid();
        boolean issuedSynchronously;
        try {
            issuedSynchronously = finalizeIssuance(certUuid, certificate, result);
        } catch (Exception e) {
            clearPendingIssueClaimBestEffort(certificate);
            logger
                    .warn("Connector accepted the register-bound issue for cert {} but completing local state failed; "
                            + "reconcile manually", certUuid, RedactedFailure.forLog(e));
            certificateEventHistoryService
                    .addEventHistory(certUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Connector accepted the register-bound issue but completing local state failed; reconcile manually. Cause: "
                                    + historyReason(e, "register-bound issuance failed"),
                            "");
            throw new CertificateOperationException(
                    "Connector accepted the register-bound issue for certificate %s but completing local state failed; reconcile manually."
                            .formatted(certUuid));
        }
        if (issuedSynchronously) {
            afterSynchronousIssue(certUuid);
        }
    }

    /**
     * Phase 4 — clear the binding. Best-effort: a lingering row is harmless (the state guard prevents re-issue), so a
     * failure is logged, not surfaced.
     */
    private void clearBindingBestEffort(UUID certUuid) {
        try {
            certificateRegistrationWriter.clear(certUuid);
        } catch (RuntimeException e) {
            logger
                    .warn("Connector accepted the register-bound issue for cert {} but clearing the binding failed: {}",
                            certUuid, e.getMessage());
        }
    }

    /**
     * Post-issuance side effects shared by the v2 and sync register-bound paths: push to the certificate's locations
     * (best-effort), then raise {@code CERTIFICATE_ACTION_PERFORMED}. The locations are read here and not captured at
     * claim, because a certificate that is still pending can be linked to a location at any time before it is issued.
     */
    private void afterSynchronousIssue(UUID certificateUuid) {
        List<CertificateLocation> certificateLocations = List.of();
        try {
            certificateLocations = certificateLocationRepository.findByCertificateUuid(certificateUuid);
        } catch (RuntimeException e) {
            logger
                    .error("Failed to look up the locations of issued certificate {}: {}", certificateUuid,
                            e.getMessage());
        }
        for (CertificateLocation certificateLocation : certificateLocations) {
            try {
                locationInternalService.pushRequestedCertificateToLocationAction(certificateLocation.getId(), false);
            } catch (Exception e) {
                logger.error("Failed to push issued certificate to location", RedactedFailure.forLog(e));
            }
        }
        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificateUuid, ResourceAction.ISSUE));
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void replaceRenewedCertificateInLocations(UUID renewedCertificateUuid, UUID certificateUuid)
            throws NotFoundException, CertificateOperationException {
        Certificate oldCertificate = certificateRepository
                .findByUuid(renewedCertificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, renewedCertificateUuid));
        Certificate certificate = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        replaceRenewedInLocations(oldCertificate, certificate);
    }

    private void replaceRenewedInLocations(Certificate oldCertificate, Certificate certificate)
            throws CertificateOperationException {
        try {
            replaceInLocations(oldCertificate, certificate, RENEW_OPERATION_NAME);
        } catch (CertificateOperationException e) {
            locationReplacementFailureRecorder
                    .recordFailure(oldCertificate.getUuid(), certificate.getUuid(), e.getMessage());
            throw e;
        }
    }

    /**
     * Moves the predecessor's locations to its successor: removes the predecessor from each location and pushes the
     * successor there with the same push attributes. A failure stops the move and surfaces without its runtime detail.
     */
    private void replaceInLocations(Certificate oldCertificate, Certificate certificate, String operation)
            throws CertificateOperationException {
        Location location = null;
        try {
            logger.info("Replacing certificates in locations for certificate: {}", certificate);
            for (CertificateLocation cl : oldCertificate.getLocations()) {
                location = cl.getLocation();
                PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
                pushRequest.setAttributes(AttributeDefinitionUtils.getClientAttributes(cl.getPushAttributes()));

                locationService
                        .removeCertificateFromLocation(
                                SecuredParentUUID.fromUUID(cl.getLocation().getEntityInstanceReferenceUuid()),
                                cl.getLocation().getSecuredUuid(), oldCertificate.getUuid().toString());

                locationService
                        .pushCertificateToLocation(
                                SecuredParentUUID.fromUUID(cl.getLocation().getEntityInstanceReferenceUuid()),
                                cl.getLocation().getSecuredUuid(), certificate.getUuid().toString(), pushRequest);
            }
        } catch (Exception e) {
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.UPDATE_LOCATION,
                            CertificateEventStatus.FAILED,
                            "Failed to replace certificate in location %s: %s"
                                    .formatted(location != null ? location.getName() : "",
                                            safeMessage(e, INTERNAL_ERROR)),
                            "");
            logger
                    .error("Failed to replace certificate in all locations during {} operation", operation,
                            RedactedFailure.forLog(e));
            throw new CertificateOperationException(
                    "Failed to replace certificate in all locations during %s operation: %s"
                            .formatted(operation, propagatedReason(e, INTERNAL_ERROR)));
        }
    }

    /**
     * Includes the message only from our shaped domain exceptions (connector/operation/validation); other causes (e.g.
     * JPA) fall back to {@code fallback}.
     */
    private static String safeMessage(Exception e, String fallback) {
        return (e instanceof ConnectorException || e instanceof CertificateOperationException
                || e instanceof ValidationException || e instanceof IssuedCertificateRefusedException)
                && e.getMessage() != null ? e.getMessage() : fallback;
    }

    /**
     * The reason an exception carries out of the service: {@link #safeMessage}, except that a failure a connector wrote
     * part of gives only {@code fallback}, since a connector's text can echo the secrets the request carried. The
     * certificate's event history still records that text.
     */
    private static String propagatedReason(Exception e, String fallback) {
        return RedactedFailure.isConnectorWritten(e) ? fallback : safeMessage(e, fallback);
    }

    private static ValidationException alreadyRevoked(Certificate certificate) {
        return new ValidationException("Certificate is already revoked. Certificate: " + certificate.toStringShort());
    }

    /** Delegates with the metadata from the connector's {@code 202 Accepted} response body. */
    private void onAsyncAccepted(Certificate certificate, AdapterOperationResult result,
            ResourceAction originatingAction) {
        onAsyncAccepted(certificate, result != null ? result.meta() : null, originatingAction);
    }

    /**
     * Records the connector's async acceptance ({@code 202}) of an issue/renew/rekey: persists returned metadata,
     * schedules the status poll, clears the pending-issue claim, raises the action-performed event, and writes the
     * event-log entry. The claim is cleared only after the poll is scheduled, so a crash in between leaves a claimed
     * certificate with a poll row, which the poller owns, rather than one nothing will ever touch. The cert is already
     * in {@code PENDING_ISSUE}, so the state is unchanged; {@code originatingAction} drives
     * {@code CERTIFICATE_ACTION_PERFORMED} so subscribers see the actual operation.
     */
    private void onAsyncAccepted(Certificate certificate, List<MetadataAttribute> meta,
            ResourceAction originatingAction) {
        if (meta != null && !meta.isEmpty()) {
            try {
                attributeEngine
                        .updateMetadataAttributes(meta, ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(
                                        certificate.getRaProfile().getAuthorityInstanceReference().getConnectorUuid())
                                .build());
            } catch (Exception metaEx) {
                // Metadata persistence failed, but the connector has already accepted the operation
                // asynchronously (HTTP 202): the async operation is real, so the certificate stays in
                // PENDING_ISSUE. Record a FAILED cert-event-history entry so the operator sees the
                // metadata gap — a later cancel may not fully reconstruct the connector's original
                // request (it falls back to whatever the attribute engine can still return).
                logger
                        .warn("Failed to persist metadata from 202 response for cert {}: {}", certificate.getUuid(),
                                metaEx.getMessage(), metaEx);
                try {
                    certificateEventHistoryService
                            .addEventHistory(certificate.getUuid(), CertificateEvent.ISSUE,
                                    CertificateEventStatus.FAILED,
                                    "Failed to persist connector metadata returned with HTTP 202; "
                                            + "cancellation of this pending operation may be limited if "
                                            + "the connector requires the original metadata. Cause: "
                                            + safeMessage(metaEx, INTERNAL_ERROR),
                                    "");
                } catch (RuntimeException historyEx) {
                    // The poll and the claim clear below must still run for an accepted operation.
                    logger
                            .warn("Failed to record the metadata failure of cert {}: {}", certificate.getUuid(),
                                    historyEx.getMessage(), historyEx);
                }
            }
        }

        scheduleStatusPoll(certificate, pollOperationFor(originatingAction));
        clearPendingIssueClaimBestEffort(certificate);

        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificate.getUuid(), originatingAction));

        eventLogger
                .logEvent(operationForAction(originatingAction), OperationResult.SUCCESS, null,
                        List.of(new ResourceObjectIdentity(certificate.identityLabel(), certificate.getUuid())),
                        "Connector accepted asynchronously (HTTP 202); certificate is in PENDING_ISSUE, awaiting poll completion");

        logger
                .info("Certificate {} accepted asynchronously by connector; parked in PENDING_ISSUE (originating action: {})",
                        certificate.getUuid(), originatingAction.getCode());
    }

    /**
     * Rejects a request whose RA profile does not belong to the authority named in the path. The RA profile's
     * authorityInstanceReferenceUuid is an eager column, so this is safe to call with no transaction held.
     */
    private static void assertRaProfileUnderAuthority(RaProfile raProfile, SecuredParentUUID authorityUuid) {
        if (!Objects.equals(authorityUuid.getValue(), raProfile.getAuthorityInstanceReferenceUuid())) {
            throw new ValidationException(
                    String.format("RA profile %s does not belong to the requested authority.", raProfile.getName()));
        }
    }

    private static void assertCertificateBelongsToRaProfile(Certificate certificate, SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String operation) {
        UUID certRaProfileUuid = certificate.getRaProfileUuid();
        if (certRaProfileUuid == null || !certRaProfileUuid.toString().equals(raProfileUuid.toString())) {
            throw new ValidationException(String
                    .format("Cannot %s on certificate. Existing certificate RA profile is different than the RA profile of the request. Certificate: %s",
                            operation, certificate.toStringShort()));
        }
        UUID certAuthorityUuid = certificate.getRaProfile() != null
                ? certificate.getRaProfile().getAuthorityInstanceReferenceUuid()
                : null;
        if (certAuthorityUuid == null || !certAuthorityUuid.toString().equals(authorityUuid.toString())) {
            throw new ValidationException(String
                    .format("Cannot %s on certificate. Existing certificate authority is different than the authority of the request. Certificate: %s",
                            operation, certificate.toStringShort()));
        }
    }

    /**
     * Map a {@link ResourceAction} originating from the v2 client API to the matching {@link Operation} used by the
     * structured event-log surface. Keeps audit-log and event-log operation tags consistent (ISSUE → ISSUE, RENEW →
     * RENEW, etc.).
     */
    private static Operation operationForAction(ResourceAction action) {
        return switch (action) {
            case ISSUE -> Operation.ISSUE;
            case RENEW -> Operation.RENEW;
            case REKEY -> Operation.REKEY;
            case REVOKE -> Operation.REVOKE;
            default -> Operation.UNKNOWN;
        };
    }

    private ComplianceStatus checkRequestCompliance(UUID certificateUuid, UUID certificateRequestUuid)
            throws NotFoundException {
        logger.debug("Checking compliance of certificate request for certificate {}", certificateUuid);
        complianceService
                .checkResourceObjectsComplianceValidationAsSystem(Resource.CERTIFICATE, List.of(certificateUuid));
        complianceService.checkCertificateRequestComplianceAsSystem(certificateUuid, certificateRequestUuid);
        return complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE_REQUEST, certificateRequestUuid)
                .getStatus();
    }

    // FAILED gives no policy verdict. Leave the existing certificate available for retry.
    private boolean existingRequestViolatesPolicy(UUID certificateUuid, UUID certificateRequestUuid)
            throws NotFoundException, CertificateException {
        ComplianceStatus status = checkRequestCompliance(certificateUuid, certificateRequestUuid);
        if (status == ComplianceStatus.FAILED) {
            throw new CertificateException(REQUEST_COMPLIANCE_CHECK_FAILED);
        }
        return status == ComplianceStatus.NOK;
    }

    /**
     * Fresh issuance, renewal and rekey reject a new request on either failure or refusal.
     *
     * @return whether the request failed compliance, even if the certificate had already moved on
     */
    private boolean rejectNonCompliantRequest(UUID certificateUuid, UUID certificateRequestUuid,
            CertificateEvent certificateEvent) throws NotFoundException {
        ComplianceStatus status = checkRequestCompliance(certificateUuid, certificateRequestUuid);
        if (status != ComplianceStatus.NOK && status != ComplianceStatus.FAILED) {
            return false;
        }
        rejectIfStillRequested(certificateUuid, certificateRequestUuid, certificateEvent);
        return true;
    }

    /**
     * A concurrent issue may already have reached approval or the authority. Location cleanup runs after releasing the
     * lock because it can call a connector.
     */
    private void rejectIfStillRequested(UUID certificateUuid, UUID certificateRequestUuid,
            CertificateEvent certificateEvent) throws NotFoundException {
        List<CertificateLocation> locations = List.of();
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Certificate current = certificateRepository
                    .findAndLockFreshByUuid(certificateUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
            if (current.getState() == CertificateState.REQUESTED
                    && certificateRequestUuid.equals(current.getCertificateRequestUuid())) {
                locations = List.copyOf(current.getLocations());
                recordFailedOrRejectedEvent(current, null, CertificateState.REJECTED, certificateEvent, null,
                        REQUEST_NOT_COMPLIANT);
            }
            transactionManager.commit(tx);
        } catch (NotFoundException | RuntimeException e) {
            if (!tx.isCompleted()) {
                transactionManager.rollback(tx);
            }
            throw e;
        }
        removeFromLocations(certificateUuid, locations);
    }

    private void handleFailedOrRejectedEvent(Certificate certificate, UUID oldCertificateUuid, CertificateState state,
            CertificateEvent event, Map<String, Object> additionalInformation, String message) {
        // Idempotent on redelivery / state races: if the certificate can no longer transition to the
        // target state (e.g. a redelivered reject for an already-REJECTED cert — REJECTED->REJECTED
        // has no row), skip rather than letting the SM throw and fail the JMS message. Mirrors the
        // guards on approvalCreatedAction and revokeCertificateRejectedAction.
        if (!stateMachine.canTransition(certificate.getState(), state)) {
            logger
                    .debug("Certificate {} is in state {}; no transition to {} — skipping failed/rejected handling",
                            certificate.getUuid(), certificate.getState().getLabel(), state.getLabel());
            return;
        }
        removeFromLocations(certificate.getUuid(), certificate.getLocations());
        recordFailedOrRejectedEvent(certificate, oldCertificateUuid, state, event, additionalInformation, message);
    }

    private void removeFromLocations(UUID certificateUuid, Iterable<CertificateLocation> locations) {
        for (CertificateLocation location : locations) {
            try {
                locationInternalService.removeRejectedOrFailedCertificateFromLocationAction(location.getId());
            } catch (ConnectorException | NotFoundException | ValidationException ex) {
                logger
                        .error("Failed to remove certificate with UUID {} from location with UUID {}", certificateUuid,
                                location.getId().getLocationUuid(), RedactedFailure.forLog(ex));
            }
        }
    }

    private void recordFailedOrRejectedEvent(Certificate certificate, UUID oldCertificateUuid, CertificateState state,
            CertificateEvent event, Map<String, Object> additionalInformation, String message) {
        CertificateState oldState = certificate.getState();

        // The SM writes the state-change audit; its status comes from the transition row (FAILED
        // for both the failed-issue and the rejected rows). Preserve the original event, message,
        // and detail: a rejection with no caller message keeps the UPDATE_STATE "state changed"
        // wording with no detail; every other case records an ISSUE event with the failure message
        // and the serialized additional information.
        final CertificateEvent auditEvent;
        final String auditMessage;
        final String auditDetail;
        if (state == CertificateState.REJECTED && message == null) {
            auditEvent = CertificateEvent.UPDATE_STATE;
            auditMessage = "Certificate state changed from %s to %s."
                    .formatted(oldState.getLabel(), CertificateState.REJECTED.getLabel());
            auditDetail = "";
        } else {
            auditEvent = CertificateEvent.ISSUE;
            auditMessage = message;
            auditDetail = additionalInformation != null ? MetaDefinitions.serialize(additionalInformation) : "";
        }
        stateMachine.transition(certificate, state, auditEvent, auditMessage, auditDetail);

        // Fate-coupling: a pre-registered certificate that reached a terminal FAILED/REJECTED verdict no longer has
        // a live registration — close its authorization in the same transaction (guarded, so it is a no-op for
        // non-self-service certs and for renew/rekey successors that carry no authorization).
        if (registrationAuthorizationRepository.existsByCertificateUuid(certificate.getUuid())) {
            registrationAuthorizationWriter.close(certificate.getUuid());
        }

        certificateRelationRepository.deleteAll(certificate.getPredecessorRelations());

        // A failed renew/rekey also records the failure against the predecessor certificate so its
        // history reflects the abandoned operation (the SM call above only audits the new cert).
        if (state == CertificateState.FAILED) {
            if (event == CertificateEvent.RENEW) {
                certificateEventHistoryService
                        .addEventHistory(oldCertificateUuid, CertificateEvent.RENEW, CertificateEventStatus.FAILED,
                                message, MetaDefinitions.serialize(additionalInformation));
            }
            if (event == CertificateEvent.REKEY) {
                certificateEventHistoryService
                        .addEventHistory(oldCertificateUuid, CertificateEvent.REKEY, CertificateEventStatus.FAILED,
                                message, MetaDefinitions.serialize(additionalInformation));
            }
        }
    }

    /**
     * Compensation for a failed authorization copy on the challenge-verified renew/rekey path. The successor and its
     * PENDING relation are already committed when the copy runs, so a copy failure would otherwise either orphan a
     * REQUESTED successor (abort before enqueue) or complete a renewal whose successor silently fell out of the
     * challenge regime (ignore and enqueue). Nothing external has been called yet — the connector runs later, from the
     * action — so failing the successor locally is a clean abort: {@code handleFailedOrRejectedEvent} transitions it to
     * FAILED, removes the relation and records the failure on the predecessor. The predecessor and its authorization
     * are untouched, so the holder retries the operation. Submit+copy atomicity is deliberately not used instead: the
     * compliance gate between the two writes can reach compliance connectors, and a transaction must not span an
     * external call.
     */
    private void failSuccessorAfterCopyFailure(UUID successorUuid, UUID predecessorUuid, CertificateEvent event,
            RuntimeException cause) throws CertificateOperationException {
        logger
                .error("Failed to copy the registration authorization to successor {} of certificate {}", successorUuid,
                        predecessorUuid, cause);
        certificateRepository
                .findWithAssociationsByUuid(successorUuid)
                .ifPresent(successor -> handleFailedOrRejectedEvent(successor, predecessorUuid, CertificateState.FAILED,
                        event, successorDetails(successorUuid),
                        "Failed to copy the registration authorization to the successor certificate"));
        // Generic message on the wire — the cause can carry driver/SQL detail that must not reach the caller.
        throw new CertificateOperationException(
                "Failed to transfer the registration authorization to the new certificate; the operation was aborted and can be retried.");
    }

    /** The details the failure of a renewal or rekey records about the successor it was to issue. */
    private static Map<String, Object> successorDetails(UUID successorUuid) {
        Map<String, Object> details = new HashMap<>();
        details.put(NEW_CERTIFICATE_UUID_DETAIL, successorUuid);
        return details;
    }

    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto issueExistingCertificate(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final String certificateUuid,
            final ClientCertificateIssueRequestDto request) throws NotFoundException, CertificateException {
        return issueExisting(authorityUuid, raProfileUuid, certificateUuid, request, requestUuid -> {
        });
    }

    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto issueExistingCertificate(final SecuredParentUUID authorityUuid,
            final SecuredUUID raProfileUuid, final String certificateUuid,
            final ClientCertificateIssueRequestDto request, final Consumer<UUID> onRequestAttached)
            throws NotFoundException, CertificateException {
        return issueExisting(authorityUuid, raProfileUuid, certificateUuid, request, onRequestAttached);
    }

    private ClientCertificateDataResponseDto issueExisting(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCertificateIssueRequestDto request, Consumer<UUID> onRequestAttached)
            throws NotFoundException, CertificateException {
        // The attach must commit before compliance and dispatch. A protocol may already hold the placeholder
        // without its CSR in the request's EntityManager, so both entry points set that context aside.
        RaProfile raProfile = raProfileRepository
                .findByUuid(raProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        if (Boolean.FALSE.equals(raProfile.getEnabled())) {
            throw new ValidationException(
                    "Cannot issue certificate with disabled RA profile. Ra Profile: %s".formatted(raProfile.getName()));
        }
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        Certificate certificate = certificateService.getCertificateEntity(SecuredUUID.fromString(certificateUuid));
        if (request != null) {
            request.setFormat(requestFormatResolver.resolve(request.getFormat(), certificate.getCertificateType()));
        }
        if (!raProfileUuid.getValue().equals(certificate.getRaProfileUuid())) {
            throw new ValidationException(
                    "Cannot issue a certificate that belongs to a different RA profile. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }
        CertificateState state = certificate.getState();
        boolean hasCsr = request != null && request.getRequest() != null && !request.getRequest().isBlank();
        boolean namesSigningKey = request != null && request.getKeyUuid() != null
                && request.getTokenProfileUuid() != null;

        // State-keyed, body-optional contract: a REQUESTED cert already carries its (protocol-attached) CSR
        // and must not be given another; a REGISTERED placeholder has no CSR yet and requires the operator's,
        // or the key to sign one with.
        if (state != CertificateState.REGISTERED && state != CertificateState.REQUESTED) {
            throw new ValidationException(ValidationError
                    .create("Cannot issue certificate with state %s. Certificate: %s"
                            .formatted(state.getLabel(), certificate.toStringShort())));
        }
        if (certificate.isArchived()) {
            throw archivedIssueRefusal(certificate);
        }
        boolean registered = state == CertificateState.REGISTERED;
        if (registered && !hasCsr && !namesSigningKey) {
            throw new ValidationException(ValidationError
                    .create("A certificate signing request is required to issue a registered certificate. Certificate: %s"
                            .formatted(certificate.toStringShort())));
        }
        if (!registered && hasCsr) {
            throw new ValidationException(ValidationError
                    .create("This certificate already has a signing request and cannot accept another. Certificate: %s"
                            .formatted(certificate.toStringShort())));
        }

        // Self-service gate: verify the operator challenge before the CSR attach and the async enqueue, so a bad
        // challenge rejects the caller synchronously and the secret never rides the ActionMessage. No-op when the
        // certificate carries no registration authorization.
        String presentedSecret = request != null ? request.getAuthorizationSecret() : null;
        boolean challengeAuthorized = registrationChallengeGate
                .verify(certificate.getUuid(), presentedSecret, CertificateEvent.ISSUE);

        // A presented secret must verify. Falling back to the caller's permission when no ACTIVE
        // authorization exists (never created, closed, or raced away between a protocol match and this
        // gate) would complete the registration without its challenge ever being checked — and would
        // silently ignore a credential the caller clearly expected to be validated.
        if (!challengeAuthorized && RegistrationChallengeGate.isPresented(presentedSecret)) {
            throw new ValidationException(ValidationError
                    .create("An authorization secret was presented but the certificate has no active registration authorization to verify it against. Certificate: %s"
                            .formatted(certificate.toStringShort())));
        }

        List<String> requestAttributeWarnings = List.of();
        if (registered) {
            requestAttributeWarnings = completeRegistration(certificate.getCertificateType(), raProfile,
                    certificate.getUuid(), request, challengeAuthorized, onRequestAttached);
        } else {
            issueStoredRequest(certificate, raProfile);
        }

        final ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setCertificateData("");
        response.setUuid(certificateUuid);
        response.setRequestAttributeWarnings(requestAttributeWarnings);
        return response;
    }

    private void issueStoredRequest(Certificate certificate, RaProfile raProfile)
            throws NotFoundException, CertificateException {
        UUID requestUuid = certificate.getCertificateRequestUuid();
        if (requestUuid == null) {
            throw new ValidationException("Cannot issue a requested certificate with no certificate request.");
        }

        // An approval requester may submit for review without holding ISSUE. Direct issuance needs it before
        // compliance records a result, and the listener checks again if the approval profile changes.
        boolean requiresApproval = approvalProfileRelationRepository
                .existsByResourceAndResourceUuid(Resource.RA_PROFILE, raProfile.getUuid());
        if (!requiresApproval) {
            certificateService.checkIssuePermissions();
        }
        authorityCertificateTypes.requireSupport(certificate.getCertificateType(), raProfile);
        recordRequestedKeyUsage(requestUuid);
        if (!existingRequestViolatesPolicy(certificate.getUuid(), requestUuid)) {
            queueIssue(raProfile.getUuid(), certificate.getUuid(), requestUuid);
            return;
        }

        // A refusal is final here and never goes to an approver.
        if (requiresApproval) {
            certificateService.checkIssuePermissions();
        }
        rejectIfStillRequested(certificate.getUuid(), requestUuid, CertificateEvent.ISSUE);
    }

    /**
     * An X.509 request stored before the platform recorded the key usage a request asks for holds none, so a compliance
     * condition on its key usage would be checked against an empty set. Its CSR is read again, as for a new request,
     * and what it asks for is recorded before the check; a key usage that cannot be read refuses the issue.
     */
    private void recordRequestedKeyUsage(UUID requestUuid) {
        Optional<StoredCsr> withoutKeyUsage = certificateRequestRepository.findCsrWhereNoKeyUsage(requestUuid);
        if (withoutKeyUsage.isEmpty()) {
            return;
        }
        StoredCsr stored = withoutKeyUsage.get();
        CertificateTypeHandler handler = handlerOf(CertificateType.X509);
        CertificateRequestEntity reread;
        try {
            ParsedRequest parsed = handler.readRequest(stored.getContent(), stored.getFormat());
            reread = handler.newCertificateRequest(parsed);
        } catch (CertificateRequestException | NoSuchAlgorithmException e) {
            throw new ValidationException(
                    ValidationError.create("Invalid certificate signing request: " + e.getMessage()));
        }
        if (reread instanceof X509CertificateRequestEntity rereadX509 && rereadX509.getKeyUsageBitMask() != 0) {
            certificateRequestWriter.recordKeyUsage(requestUuid, rereadX509.getKeyUsageBitMask());
        }
    }

    /**
     * Completes a registered certificate with the caller's CSR, or with one signed here with the key the caller names,
     * and queues its issue. The CSR attach commits before the issue is queued, so the queued action finds it, and is
     * undone when the issue is not queued, so the holder's retry can complete the registration, as after a refused
     * issuance approval.
     *
     * @return the request-attribute warnings of the completion CSR
     */
    private List<String> completeRegistration(CertificateType certificateType, RaProfile raProfile,
            UUID certificateUuid, ClientCertificateIssueRequestDto request, boolean challengeAuthorized,
            Consumer<UUID> onRequestAttached) throws NotFoundException, CertificateException {
        CertificateTypeHandler handler = handlerOf(certificateType);
        // a completion without a CSR names the key to sign one with
        boolean signsRequest = request.getRequest() == null || request.getRequest().isBlank();
        // The CSR attach and completion attributes commit before the async ISSUE probe can deny, so gate here.
        // A verified challenge is itself the holder's authorization; demanding the operator permission on top
        // would make challenge-based self-service unusable for the identities it exists for.
        if (!challengeAuthorized) {
            certificateService.checkCreatePermissions();
        }
        // Runs after the challenge gate above, so a caller who cannot authorize cannot probe the policy, and
        // before the attach below, so a strict violation rejects with nothing persisted.
        // A request signed here derives from the resolved set, so it raises no warnings. Its issue attributes are
        // validated first, so the key signs nothing for a completion the authority refuses.
        List<String> requestAttributeWarnings = List.of();
        String signedRequest = null;
        if (signsRequest) {
            mergeAndValidateCompletionIssueAttributes(raProfile.getUuid(), request.getAttributes());
            signedRequest = signCompletionRequest(certificateType, raProfile.getUuid(), request);
        } else {
            requestAttributeWarnings = validateCompletionRequestAttributes(handler, request, raProfile);
            mergeAndValidateCompletionIssueAttributes(raProfile.getUuid(), request.getAttributes());
        }
        UUID certificateRequestUuid = attachCompletionRequest(certificateUuid, request, signedRequest);
        try {
            onRequestAttached.accept(certificateRequestUuid);
            // Attribute resolution and compliance can call connectors, so neither runs under the attach lock.
            persistCompletionRequestValues(raProfile, certificateRequestUuid, request);
            checkCompletionCompliance(certificateUuid, certificateRequestUuid);
        } catch (CertificateException | RuntimeException e) {
            undoCompletionUnlessPickedUp(certificateUuid, certificateRequestUuid);
            throw e;
        }
        try {
            queueIssue(raProfile.getUuid(), certificateUuid, certificateRequestUuid);
        } catch (RuntimeException e) {
            boolean pickedUp = undoCompletionUnlessPickedUp(certificateUuid, certificateRequestUuid);
            if (!pickedUp) {
                throw e;
            }
            logger
                    .warn("Queuing the issue of registration {} reported a failure, but its issue action has picked it up",
                            certificateUuid);
        }
        return requestAttributeWarnings;
    }

    /** A refusal must reach the protocol caller so it does not start polling a registration that can be retried. */
    private void checkCompletionCompliance(UUID certificateUuid, UUID certificateRequestUuid)
            throws CertificateException {
        boolean refused;
        try {
            refused = existingRequestViolatesPolicy(certificateUuid, certificateRequestUuid);
        } catch (NotFoundException | RuntimeException e) {
            logger
                    .error("Could not check request compliance for registration {}", certificateUuid,
                            RedactedFailure.forLog(e));
            throw new CertificateException(REQUEST_COMPLIANCE_CHECK_FAILED);
        }
        if (refused) {
            certificateEventHistoryService
                    .addEventHistory(certificateUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            REQUEST_NOT_COMPLIANT, "");
            throw new NonCompliantCertificateRequestException();
        }
    }

    /**
     * Signs the request of a completion that names a key instead of carrying one, outside any transaction, as
     * {@link #submitCertificateRequestInternal} does for a new request.
     */
    private String signCompletionRequest(CertificateType certificateType, UUID raProfileUuid,
            ClientCertificateIssueRequestDto request) throws NotFoundException, CertificateException {
        // CRMF is accepted for an uploaded request only; a request to sign in it is the caller's to correct
        if (request.getFormat() == CertificateRequestFormat.CRMF) {
            throw new ValidationException(
                    ValidationError.create("CRMF format is not supported for a request signed with an existing key"));
        }
        CertificateTypeHandler handler = handlerOf(certificateType);
        // The issuer chain is read from the authority and its connector outside any transaction.
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        RequestSigning signing = new RequestSigning(request.getKeyUuid(), request.getTokenProfileUuid(),
                request.getSignatureAttributes(), request.getAltKeyUuid(), request.getAltTokenProfileUuid(),
                request.getAltSignatureAttributes());
        try {
            List<ParsedCertificate> issuerChain = handler.needsIssuerChain()
                    ? authorityIssuerChain.read(raProfile, handler)
                    : List.of();
            String certificateRequest = normalizeRequest(handler, generateRequest(handler, raProfile,
                    request.getFormat(), request.getCsrAttributes(), signing, issuerChain), request.getFormat());
            checkAgainstAuthorityChain(handler, certificateRequest, request.getFormat(), issuerChain);
            claimSignAttributeSchemas(certificateRequest, request.getFormat(), signing, certificateType);
            return certificateRequest;
        } catch (AttributeException | CertificateRequestException | NoSuchAlgorithmException e) {
            throw new ValidationException(ValidationError.create(e.getMessage()));
        } catch (ConnectorException e) {
            // A connector's message can repeat what the request sent, so it is logged by its class only.
            logger
                    .error("The request of a registration completion could not be signed for RA profile {}: {}",
                            raProfile.getName(), e.getClass().getName());
            throw new CertificateException("The certificate signing request could not be generated");
        }
    }

    /**
     * Has the authority validate a completion's issue attributes outside any transaction, as
     * {@link #submitCertificateRequestInternal} does for a new request. An operator's refused attributes are invalid
     * input; a protocol's come from its profile, which its client cannot correct, so their refusal is the authority's
     * failure, like a connector's.
     */
    private void mergeAndValidateCompletionIssueAttributes(UUID raProfileUuid, List<RequestAttribute> issueAttributes)
            throws NotFoundException, CertificateException {
        // The validation reads the authority and its connector outside any transaction.
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        try {
            extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, issueAttributes);
        } catch (ValidationException e) {
            if (AuthHelper.isLoggedProtocolUser()) {
                throw unvalidatedIssueAttributes(raProfile, e);
            }
            throw e;
        } catch (AttributeException e) {
            if (AuthHelper.isLoggedProtocolUser()) {
                throw unvalidatedIssueAttributes(raProfile, e);
            }
            throw new ValidationException(ValidationError.create(e.getMessage()));
        } catch (ConnectorException e) {
            throw unvalidatedIssueAttributes(raProfile, e);
        }
    }

    /**
     * The failure is logged by its class and answered with a fixed message: a connector's message can repeat what the
     * request sent, and the CertificateException advice appends a cause's message to the response.
     */
    private CertificateException unvalidatedIssueAttributes(RaProfile raProfile, Exception cause) {
        logger
                .error("The issue attributes of a registration completion could not be validated with the authority of RA profile {}: {}",
                        raProfile.getName(), cause.getClass().getName());
        return new CertificateException("The issue attributes could not be validated with the authority");
    }

    /** Attaches the completion CSR and its issue attributes to the registration in a transaction of their own. */
    private UUID attachCompletionRequest(UUID certificateUuid, ClientCertificateIssueRequestDto request,
            String signedRequest) throws NotFoundException {
        try {
            return signedRequest != null
                    ? certificateService.addSignedCertificateRequestToExisting(certificateUuid, signedRequest, request)
                    : certificateService.addCertificateRequestToExisting(certificateUuid, request);
        } catch (CertificateRequestException | NoSuchAlgorithmException e) {
            throw new ValidationException(
                    ValidationError.create("Invalid certificate signing request: " + e.getMessage()));
        } catch (AttributeException e) {
            throw new ValidationException(ValidationError.create(e.getMessage()));
        }
    }

    /**
     * Undoes the attach of a completion whose issue was not queued, leaving the registration REGISTERED without a
     * request as a refused issuance approval does. A publish that threw may still have reached the broker, so a
     * registration its issue action has picked up is left to that action. A failure of the undo itself is only logged.
     *
     * @return whether the issue action had picked the registration up, so that the issue was queued after all
     */
    private boolean undoCompletionUnlessPickedUp(UUID certificateUuid, UUID certificateRequestUuid) {
        TransactionStatus undoTx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Optional<Certificate> completed = certificateRepository
                    .findAndLockFreshByUuid(certificateUuid)
                    .filter(registration -> certificateRequestUuid.equals(registration.getCertificateRequestUuid()));
            boolean pickedUp = completed.isPresent() && completed.get().getState() != CertificateState.REGISTERED;
            if (!pickedUp) {
                completed.ifPresent(ClientOperationServiceImpl::detachCertificateRequest);
                certificateRequestWriter.deleteUnreferenced(List.of(certificateRequestUuid));
            }
            transactionManager.commit(undoTx);
            return pickedUp;
        } catch (RuntimeException undoFailure) {
            if (!undoTx.isCompleted()) {
                transactionManager.rollback(undoTx);
            }
            logger
                    .error("Failed to undo the completion of registration {} whose issue was not queued",
                            certificateUuid, undoFailure);
            return false;
        }
    }

    private static ValidationException archivedIssueRefusal(Certificate certificate) {
        return new ValidationException("Cannot issue certificate that has been archived. Certificate: %s"
                .formatted(certificate.toStringShort()));
    }

    /**
     * Called under the claim lock after matching the queued request. A registration archived while waiting for approval
     * or dispatch must accept another completion after unarchiving.
     */
    private void restoreArchivedRegistration(Certificate certificate) {
        UUID certificateUuid = certificate.getUuid();
        String reason = "Certificate archived before issuance. Registration restored.";
        UUID requestUuid = detachCertificateRequest(certificate);
        if (certificate.getState() == CertificateState.PENDING_APPROVAL) {
            stateMachine.transition(certificate, CertificateState.REGISTERED, CertificateEvent.APPROVAL_CLOSE, reason);
        } else {
            certificateEventHistoryService
                    .addEventHistory(certificateUuid, CertificateEvent.ISSUE, CertificateEventStatus.FAILED, reason,
                            "");
        }
        certificateRequestWriter.deleteUnreferenced(Stream.ofNullable(requestUuid).toList());
    }

    /**
     * Clears the request and key a completion attached to a registration, so that "REGISTERED with a request attached"
     * stays reserved for a completion in flight, the invariant addCertificateRequestToExisting relies on.
     *
     * @return the detached request, which no certificate refers to any more
     */
    private static UUID detachCertificateRequest(Certificate registration) {
        UUID detachedRequestUuid = registration.getCertificateRequestUuid();
        registration.setCertificateRequest(null);
        registration.setCertificateRequestUuid(null);
        registration.setKeyUuid(null);
        return detachedRequestUuid;
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void issueCertificateRejectedAction(final UUID certificateUuid, final UUID certificateRequestUuid)
            throws NotFoundException {
        rejectIssue(certificateUuid, certificateRequestUuid);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void issueCertificateRejectedAction(final UUID certificateUuid) throws NotFoundException {
        rejectIssue(certificateUuid, null);
    }

    private void rejectIssue(final UUID certificateUuid, final UUID certificateRequestUuid) throws NotFoundException {
        // Transactional so the reject transition and the fate-coupling auto-CLOSE (or the approval-reject
        // restore) commit atomically — this entry point (invoked by ActionsListener) has no ambient transaction
        // of its own, unlike the failClaimedCertificate / poll-listener FAILED paths. The pessimistic lock
        // satisfies the state-machine contract: re-assert state under SELECT ... FOR UPDATE before transitioning,
        // so a concurrent issuance claim cannot be clobbered by a stale read.
        final Certificate certificate = certificateRepository
                .findAndLockWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        // A rejection delivered again, after the holder completed the registration anew, names the earlier request.
        if (!holdsQueuedRequest(certificate, certificateRequestUuid)) {
            logger
                    .info("Leaving certificate {} as it is: the rejected approval was for a request it no longer holds",
                            certificateUuid);
            return;
        }
        // A pre-registered placeholder whose issuance approval was rejected is restored to REGISTERED so the holder
        // can retry, rather than terminally rejected. Every pre-registration — connector-backed or platform-level —
        // carries a register->issue binding, so that is the marker; any challenge authorization stays ACTIVE.
        // Non-registered certs (no binding) keep the terminal REJECTED behaviour.
        if (certificate.getState() == CertificateState.PENDING_APPROVAL
                && certificateRegistrationRepository.findByCertificateUuid(certificateUuid).isPresent()) {
            // The holder's retry re-attaches cleanly. A never-completed placeholder carries no request, so this is a
            // no-op for it.
            UUID detachedRequestUuid = detachCertificateRequest(certificate);
            stateMachine
                    .transition(certificate, CertificateState.REGISTERED, CertificateEvent.APPROVAL_CLOSE,
                            "Issuance approval was rejected; certificate restored to "
                                    + CertificateState.REGISTERED.getLabel() + ".");
            certificateRequestWriter.deleteUnreferenced(Stream.ofNullable(detachedRequestUuid).toList());
            return;
        }
        handleFailedOrRejectedEvent(certificate, null, CertificateState.REJECTED, null, null, null);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto renewCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCertificateRenewRequestDto request) throws NotFoundException,
            CertificateOperationException, CertificateRequestException, ConnectorException, AttributeException {
        return submitAndQueueRenewal(authorityUuid, raProfileUuid, certificateUuid, request, null, null);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED, rollbackFor = Exception.class)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto renewCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCertificateRenewRequestDto request, CertificateProtocolInfo protocolInfo,
            Consumer<UUID> beforeDispatch) throws NotFoundException, CertificateOperationException,
            CertificateRequestException, ConnectorException, AttributeException {
        return submitAndQueueRenewal(authorityUuid, raProfileUuid, certificateUuid, request, protocolInfo,
                beforeDispatch);
    }

    /** The request of a renewal: the one sent, or the stored one of the certificate, checked as a successor request. */
    ParsedRequest chooseRenewalRequest(CertificateTypeHandler handler, ClientCertificateRenewRequestDto request,
            Certificate oldCertificate) throws CertificateRequestException {
        ParsedCertificate current = currentCertificateOf(handler, oldCertificate);
        ParsedRequest certificateRequest;
        if (request.getRequest() != null) {
            certificateRequest = handler.readRequest(request.getRequest(), request.getFormat());
            handler.requireSameKey(certificateRequest, current);
        } else {
            if (!handler.reusesStoredRequest()) {
                throw new ValidationException(
                        "A renewal of a certificate of type " + oldCertificate.getCertificateType().getLabel()
                                + " needs a new request authenticated with the current certificate");
            }
            certificateRequest = getExistingCsr(handler, oldCertificate);
        }
        handler.checkSuccessiveRequest(certificateRequest, current);
        return certificateRequest;
    }

    /**
     * A request sent for a rekey: it carries a new key, and it is checked as a successor request of the certificate.
     */
    void checkRekeyRequest(CertificateTypeHandler handler, ClientCertificateRekeyRequestDto request,
            Certificate oldCertificate) throws CertificateRequestException {
        ParsedRequest certificateRequest = handler.readRequest(request.getRequest(), request.getFormat());
        ParsedCertificate current = currentCertificateOf(handler, oldCertificate);
        handler.checkRekeyRequest(certificateRequest, current);
        handler.checkSuccessiveRequest(certificateRequest, current);
    }

    private ClientCertificateDataResponseDto submitAndQueueRenewal(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, ClientCertificateRenewRequestDto request,
            CertificateProtocolInfo protocolInfo, Consumer<UUID> beforeDispatch) throws NotFoundException,
            CertificateOperationException, CertificateRequestException, ConnectorException, AttributeException {
        Certificate oldCertificate = validateOldCertificateForOperation(certificateUuid, raProfileUuid.toString(),
                ResourceAction.RENEW, authorityUuid);
        typeHandlerRegistry.requireSupport(oldCertificate, RENEW);
        requireEnrollmentSupport(oldCertificate.getCertificateType(), protocolInfo);
        requireAuthoritySupport(oldCertificate.getCertificateType(), oldCertificate.getRaProfile(),
                protocolInfo != null);
        if (request != null) {
            // the old certificate is removed from its locations before the new one is pushed, so a type that cannot
            // be pushed is refused here and not after the removal
            if (request.isReplaceInLocations()) {
                typeHandlerRegistry.requireSupport(oldCertificate, PUSH_TO_LOCATION);
            }
            request.setFormat(requestFormatResolver.resolve(request.getFormat(), oldCertificate.getCertificateType()));
        }

        // Self-service gate: a certificate with a live registration authorization renews only against its
        // challenge; a wrong or missing secret is denied before any successor exists. A verified challenge
        // lets the authorization follow the successor (copied below). Protocols that need the challenge to
        // deliver the successor also require an active authorization.
        boolean challengeAuthorized = verifySuccessorRegistrationChallenge(oldCertificate.getUuid(),
                request != null ? request.getAuthorizationSecret() : null, CertificateEvent.RENEW, protocolInfo);

        // Validate the connector's renew-operation attributes against the schema before any successor exists —
        // always, so a required renew attribute is enforced even when the client sends none — mirroring
        // revokeCertificate. An invalid submission fails here with 422 instead of stranding a successor later.
        extendedAttributeService
                .mergeAndValidateRenewAttributes(oldCertificate.getRaProfile(), request.getAttributes());

        // CSR decision making
        CertificateTypeHandler handler = handlerOf(oldCertificate.getCertificateType());
        ParsedRequest certificateRequest = chooseRenewalRequest(handler, request, oldCertificate);

        ClientCertificateRequestDto certificateRequestDto = new ClientCertificateRequestDto();
        certificateRequestDto.setRaProfileUuid(raProfileUuid.getValue());
        certificateRequestDto.setRequest(Base64.getEncoder().encodeToString(certificateRequest.encoded()));
        certificateRequestDto.setFormat(certificateRequest.format());
        certificateRequestDto.setKeyUuid(oldCertificate.getKeyUuid());

        SubmittedRequest submitted = submitAndShapeFailure(certificateRequestDto, protocolInfo,
                oldCertificate.getCertificateType(),
                new SuccessorSource(oldCertificate.getUuid(), authorityUuid.getValue()),
                "Failed to submit certificate request for certificate renewal");
        CertificateDetail newCertificate = submitted.certificate();

        final ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setCertificateData("");
        response.setUuid(newCertificate.getUuid());
        response.setRequestAttributeWarnings(submitted.requestAttributeWarnings());

        queueSuccessor(oldCertificate.getRaProfile(), newCertificate,
                Issuance.renewalOf(oldCertificate.getUuid(), protocolInfo), request.getAttributes(),
                challengeAuthorized, beforeDispatch, request);
        return response;
    }

    private boolean verifySuccessorRegistrationChallenge(UUID predecessorUuid, String secret, CertificateEvent event,
            CertificateProtocolInfo protocolInfo) {
        if (protocolInfo != null && protocolInfo.isRegistrationChallengeRequired()) {
            registrationChallengeGate.require(predecessorUuid, secret, event);
            return true;
        }
        return registrationChallengeGate.verify(predecessorUuid, secret, event);
    }

    /**
     * Completes a renewal or rekey once its successor's request is stored, and queues its action. A failing step fails
     * a successor that is still REQUESTED and is rethrown.
     *
     * @param raProfile the RA profile of the predecessor, which the request names
     * @param renewAttributes the renew attributes of the request, already validated against the connector's schema
     * @param challengeAuthorized whether the predecessor's registration challenge was verified for this operation
     * @param actionData the renew or rekey request, as the action reads it
     */
    private void queueSuccessor(RaProfile raProfile, CertificateDetail successor, Issuance issuance,
            List<RequestAttribute> renewAttributes, boolean challengeAuthorized, Consumer<UUID> beforeDispatch,
            Object actionData) throws NotFoundException, AttributeException, CertificateOperationException {
        UUID successorUuid = UUID.fromString(successor.getUuid());
        UUID predecessorUuid = issuance.predecessorUuid();
        try {
            persistRenewAttributes(raProfile, successorUuid, renewAttributes);
            if (rejectNonCompliantRequest(successorUuid, successor.getCertificateRequest().getUuid(),
                    issuance.event())) {
                logger
                        .warn("Certificate request is not compliant, not issuing certificate {} as {} of certificate {}",
                                successorUuid, issuance.name(), predecessorUuid);
                return;
            }
            if (challengeAuthorized) {
                copyAuthorizationToSuccessor(predecessorUuid, successorUuid, issuance.event());
            }
            runBeforeDispatch(beforeDispatch, successorUuid, issuance);
        } catch (NotFoundException | AttributeException | RuntimeException e) {
            // Nothing is published yet: a successor no longer REQUESTED was moved on by the failing step, as by a
            // rejection or a compensation whose later writes threw, never by its action.
            failIfStillRequested(successorUuid, issuance, e, "queuing the %s failed".formatted(issuance.name()));
            throw e;
        }
        publishSuccessorAction(raProfile.getUuid(), successorUuid, issuance, actionData);
    }

    /**
     * Publishes the action that issues the successor. A publish that threw may still have reached the broker, so a
     * successor that its action has picked up counts as queued and the failure is only logged; otherwise the successor
     * is failed and the failure rethrown.
     */
    private void publishSuccessorAction(UUID raProfileUuid, UUID successorUuid, Issuance issuance, Object actionData) {
        try {
            queueAction(raProfileUuid, successorUuid, issuance.action(), actionData, issuance.manualApprovalRequired());
        } catch (RuntimeException e) {
            boolean pickedUp = failUnlessPickedUp(successorUuid, issuance, e);
            if (!pickedUp) {
                throw e;
            }
            logger
                    .warn("Queuing the {} of certificate {} reported a failure ({}), but its action has picked up the successor {}",
                            issuance.name(), issuance.predecessorUuid(), e.getClass().getName(), successorUuid);
        }
    }

    /**
     * Lets the predecessor's verified registration authorization follow the successor, so the same challenge protects
     * the successor's own follow-up operations. A later terminal failure of the successor closes the copy
     * (fate-coupling in handleFailedOrRejectedEvent).
     */
    private void copyAuthorizationToSuccessor(UUID predecessorUuid, UUID successorUuid, CertificateEvent event)
            throws CertificateOperationException {
        try {
            registrationAuthorizationWriter.copyToSuccessor(predecessorUuid, successorUuid);
        } catch (RuntimeException e) {
            failSuccessorAfterCopyFailure(successorUuid, predecessorUuid, event, e);
        }
    }

    private AuthorityInstanceReference renewalAuthority(Certificate successor, RaProfile raProfile)
            throws CertificateOperationException {
        // Both adapters use this same authority association on the successor's RA profile.
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        CertificateProtocolAssociation association = certificateProtocolAssociationRepository
                .findByCertificateUuid(successor.getUuid())
                .orElse(null);
        if (association == null || !association.hasScepRenewalRoute()) {
            return authority;
        }
        UUID boundRaProfile = association.getScepRenewalRaProfileUuid();
        UUID boundAuthority = association.getScepRenewalAuthorityUuid();
        if (!raProfile.getUuid().equals(boundRaProfile) || authority == null
                || !authority.getUuid().equals(boundAuthority)
                || !raProfileRepository
                        .hasAuthorityBinding(boundRaProfile, boundAuthority,
                                association.getScepRenewalAuthorityRevision())) {
            throw new CertificateOperationException("The SCEP renewal authority binding changed before submission.");
        }
        return authority;
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void renewCertificateAction(final UUID certificateUuid, ClientCertificateRenewRequestDto request,
            boolean isApproved) throws NotFoundException, CertificateOperationException {
        if (!isApproved) {
            certificateService.checkRenewPermissions();
        }
        if (!claimSuccessor(certificateUuid, CertificateEvent.RENEW, RENEW_OPERATION_NAME)) {
            return;
        }
        Certificate certificate = certificateRepository
                .findWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        CertificateRelation certificateRelation = certificateRelationRepository
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(certificateUuid,
                        CertificateRelationType.PENDING)
                .orElseThrow(() -> new NotFoundException(
                        "No certificate renewal relation has been found for certificate with UUID %s"
                                .formatted(certificateUuid)));
        Certificate oldCertificate = certificateRepository
                .findByUuid(certificateRelation.getId().getPredecessorCertificateUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class,
                        certificateRelation.getId().getPredecessorCertificateUuid()));
        RaProfile raProfile = certificate.getRaProfile();

        logger.debug("Renewing Certificate: {}", oldCertificate);

        HashMap<String, Object> additionalInformation = new HashMap<>();
        additionalInformation.put(NEW_CERTIFICATE_UUID_DETAIL, certificate.getUuid());
        boolean connectorAccepted = false;
        try {
            AuthorityProviderAdapter adapter = adapterFactory.forAuthority(renewalAuthority(certificate, raProfile));
            AdapterOperationResult renewResult = adapter.renew(oldCertificate, certificate, request);
            connectorAccepted = true;

            if (renewResult.isAsync()) {
                // The connector accepted the renewal but completion is asynchronous; the new
                // certificate stays in PENDING_ISSUE while the predecessor remains ISSUED.
                onAsyncAccepted(certificate, renewResult, ResourceAction.RENEW);
                certificateEventHistoryService
                        .addEventHistory(oldCertificate.getUuid(), CertificateEvent.RENEW,
                                CertificateEventStatus.SUCCESS, "Renewal accepted; awaiting asynchronous completion.",
                                MetaDefinitions.serialize(additionalInformation));
                return;
            }

            if (StringUtils.isBlank(renewResult.certificateData())) {
                throw new CertificateOperationException("Response from authority did not contain certificate data");
            }

            logger.info("Certificate {} was renewed by authority", certificateUuid);

            CertificateDetail certificateDetailDto = certificateService
                    .issueRequestedCertificate(certificateUuid, renewResult.certificateData(), renewResult.meta(),
                            renewResult.certificateType());

            recordNewCertificate(additionalInformation, certificateDetailDto);
            certificateEventHistoryService
                    .addEventHistory(oldCertificate.getUuid(), CertificateEvent.RENEW, CertificateEventStatus.SUCCESS,
                            "Renewed using RA Profile " + raProfile.getName(),
                            MetaDefinitions.serialize(additionalInformation));
        } catch (Exception e) {
            // Once the connector has accepted (2xx) — whether reported as a returned result or surfaced as a
            // ConnectorAcceptedButLocalFailureException from the adapter's own response mapping — a subsequent
            // local failure (mapping, persistence, event history) must NOT drive the successor to FAILED. Leave it
            // in PENDING_ISSUE so reconciliation/polling can resolve it against the authority that already accepted;
            // record the failure against the predecessor and surface it. (state-divergence rule)
            logger.error("Failed to renew certificate {}", certificateUuid, RedactedFailure.forLog(e));
            if (connectorAccepted || e instanceof ConnectorAcceptedButLocalFailureException) {
                clearPendingIssueClaimBestEffort(certificate);
                certificateEventHistoryService
                        .addEventHistory(oldCertificate.getUuid(), CertificateEvent.RENEW,
                                CertificateEventStatus.FAILED,
                                "Connector accepted renewal but local update failed: " + safeMessage(e, INTERNAL_ERROR),
                                MetaDefinitions.serialize(additionalInformation));
                throw new CertificateOperationException(
                        "Connector accepted renewal but local update failed for certificate %s: "
                                .formatted(certificateUuid) + propagatedReason(e, INTERNAL_ERROR));
            }
            handleFailedOrRejectedEvent(certificate, oldCertificate.getUuid(), CertificateState.FAILED,
                    CertificateEvent.RENEW, additionalInformation, safeMessage(e, "Renewal failed"));
            throw new CertificateOperationException(
                    "Failed to renew certificate with UUID %s: ".formatted(certificateUuid)
                            + propagatedReason(e, INTERNAL_ERROR));
        }

        if (request.isReplaceInLocations()) {
            replaceRenewedInLocations(oldCertificate, certificate);
        } else {
            pushRenewedToLocations(certificate);
        }

        // raise event
        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificate.getUuid(), ResourceAction.RENEW));

        logger.debug("Certificate Renewed: {}", certificate);
    }

    /**
     * Pushes a renewed or rekeyed certificate to the locations it was linked to when it was requested, each in place of
     * the certificate it replaces there.
     */
    private void pushRenewedToLocations(Certificate certificate) {
        for (CertificateLocation cl : certificate.getLocations()) {
            try {
                locationInternalService.pushRequestedCertificateToLocationAction(cl.getId(), true);
            } catch (Exception e) {
                logger.error("Failed to push renewed certificate to location", RedactedFailure.forLog(e));
            }
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto rekeyCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCertificateRekeyRequestDto request)
            throws NotFoundException, CertificateException, CertificateOperationException, CertificateRequestException,
            ConnectorException, AttributeException {
        return submitAndQueueRekey(authorityUuid, raProfileUuid, certificateUuid, request, null, null, false);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto rekeyCertificateThroughProtocol(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, ClientCertificateRekeyRequestDto request)
            throws NotFoundException, CertificateException, CertificateOperationException, CertificateRequestException,
            ConnectorException, AttributeException {
        return submitAndQueueRekey(authorityUuid, raProfileUuid, certificateUuid, request, null, null, true);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED, rollbackFor = Exception.class)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCertificateDataResponseDto rekeyCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ClientCertificateRekeyRequestDto request, CertificateProtocolInfo protocolInfo,
            Consumer<UUID> beforeDispatch) throws NotFoundException, CertificateException,
            CertificateOperationException, CertificateRequestException, ConnectorException, AttributeException {
        return submitAndQueueRekey(authorityUuid, raProfileUuid, certificateUuid, request, protocolInfo, beforeDispatch,
                protocolInfo != null);
    }

    private ClientCertificateDataResponseDto submitAndQueueRekey(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, ClientCertificateRekeyRequestDto request,
            CertificateProtocolInfo protocolInfo, Consumer<UUID> beforeDispatch, boolean throughProtocol)
            throws NotFoundException, CertificateOperationException, CertificateRequestException, ConnectorException,
            AttributeException {
        Certificate oldCertificate = validateOldCertificateForOperation(certificateUuid, raProfileUuid.toString(),
                ResourceAction.REKEY, authorityUuid);
        typeHandlerRegistry.requireSupport(oldCertificate, REKEY);
        requireEnrollmentSupport(oldCertificate.getCertificateType(), protocolInfo);
        requireAuthoritySupport(oldCertificate.getCertificateType(), oldCertificate.getRaProfile(), throughProtocol);
        if (request != null) {
            // the old certificate is removed from its locations before the new one is pushed, so a type that cannot
            // be pushed is refused here and not after the removal
            if (request.isReplaceInLocations()) {
                typeHandlerRegistry.requireSupport(oldCertificate, PUSH_TO_LOCATION);
            }
            request.setFormat(requestFormatResolver.resolve(request.getFormat(), oldCertificate.getCertificateType()));
        }

        // Self-service gate, symmetric with renew: a certificate with a live registration authorization rekeys
        // only against its challenge, and a verified challenge lets the authorization follow the successor.
        boolean challengeAuthorized = verifySuccessorRegistrationChallenge(oldCertificate.getUuid(),
                request != null ? request.getAuthorizationSecret() : null, CertificateEvent.REKEY, protocolInfo);

        // Rekey is a renew at the authority — no separate connector operation — so its values validate against
        // the renew schema, before any successor exists, mirroring revokeCertificate.
        extendedAttributeService
                .mergeAndValidateRenewAttributes(oldCertificate.getRaProfile(), request.getAttributes());

        // CSR decision making
        CertificateTypeHandler handler = handlerOf(oldCertificate.getCertificateType());
        ClientCertificateRequestDto certificateRequestDto = new ClientCertificateRequestDto();
        if (request.getRequest() != null) {
            checkRekeyRequest(handler, request, oldCertificate);

            certificateRequestDto.setRequest(request.getRequest());
            certificateRequestDto.setFormat(request.getFormat());
        } else {
            createRequestFromKeys(handler, request, oldCertificate, certificateRequestDto);
        }

        certificateRequestDto.setRaProfileUuid(raProfileUuid.getValue());

        SubmittedRequest submitted = submitAndShapeFailure(certificateRequestDto, protocolInfo,
                oldCertificate.getCertificateType(),
                new SuccessorSource(oldCertificate.getUuid(), authorityUuid.getValue()),
                "Failed to submit certificate request for certificate rekey");
        CertificateDetail newCertificate = submitted.certificate();

        final ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setCertificateData("");
        response.setUuid(newCertificate.getUuid());
        response.setRequestAttributeWarnings(submitted.requestAttributeWarnings());

        queueSuccessor(oldCertificate.getRaProfile(), newCertificate,
                Issuance.rekeyOf(oldCertificate.getUuid(), protocolInfo), request.getAttributes(), challengeAuthorized,
                beforeDispatch, request);
        return response;
    }

    private void createRequestFromKeys(CertificateTypeHandler handler, ClientCertificateRekeyRequestDto request,
            Certificate oldCertificate, ClientCertificateRequestDto certificateRequestDto) throws NotFoundException {
        UUID keyUuid = existingKeyValidation(request.getKeyUuid(), request.getSignatureAttributes(), oldCertificate);
        ParsedCertificate current = currentCertificateOf(handler, oldCertificate);
        // Gather the signature attributes either provided in the request or get it from the old certificate
        List<RequestAttribute> signatureAttributes;
        if (request.getSignatureAttributes() != null) {
            signatureAttributes = request.getSignatureAttributes();
        } else {
            if (oldCertificate.getCertificateRequest() != null) {
                signatureAttributes = attributeEngine
                        .getRequestOperationDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE_REQUEST, oldCertificate.getCertificateRequest().getUuid())
                                .operation(AttributeOperation.SIGN)
                                .build());
            } else {
                signatureAttributes = null;
            }
        }

        UUID altTokenProfileUuid = null;
        List<RequestAttribute> altSignatureAttributes = null;
        if (request.getAltKeyUuid() != null) {
            existingAltKeyValidation(request.getAltKeyUuid(), request.getAltSignatureAttributes(), oldCertificate);
            if (request.getAltSignatureAttributes() != null) {
                altSignatureAttributes = request.getAltSignatureAttributes();
            } else {
                if (oldCertificate.getCertificateRequest() != null) {
                    altSignatureAttributes = attributeEngine
                            .getRequestOperationDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE_REQUEST,
                                            oldCertificate.getCertificateRequest().getUuid())
                                    .operation(AttributeOperation.SIGN)
                                    .purpose(AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY)
                                    .build());
                }
            }
            altTokenProfileUuid = getAltTokenProfileUuid(request.getAltTokenProfileUuid(), oldCertificate);

        }

        String requestContent = handler
                .generateRekeyRequest(current,
                        new RequestSigning(keyUuid, getTokenProfileUuid(request.getTokenProfileUuid(), oldCertificate),
                                signatureAttributes, request.getAltKeyUuid(), altTokenProfileUuid,
                                altSignatureAttributes));

        certificateRequestDto.setKeyUuid(keyUuid);
        certificateRequestDto.setRequest(requestContent);
        certificateRequestDto.setFormat(handler.defaultRequestFormat());
        certificateRequestDto.setSignatureAttributes(signatureAttributes);
        certificateRequestDto.setAltKeyUuid(request.getAltKeyUuid());
        certificateRequestDto.setAltTokenProfileUuid(altTokenProfileUuid);
        certificateRequestDto.setAltSignatureAttributes(altSignatureAttributes);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void rekeyCertificateAction(final UUID certificateUuid, ClientCertificateRekeyRequestDto request,
            boolean isApproved) throws NotFoundException, CertificateOperationException {
        if (!isApproved) {
            certificateService.checkRenewPermissions();
        }
        if (!claimSuccessor(certificateUuid, CertificateEvent.REKEY, REKEY_OPERATION_NAME)) {
            return;
        }
        Certificate certificate = certificateRepository
                .findWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));

        CertificateRelation certificateRelation = certificateRelationRepository
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(certificateUuid,
                        CertificateRelationType.PENDING)
                .orElseThrow(() -> new NotFoundException(
                        "No certificate renewal relation has been found for certificate with UUID %s"
                                .formatted(certificateUuid)));
        UUID sourceCertificateUuid = certificateRelation.getId().getPredecessorCertificateUuid();
        Certificate oldCertificate = certificateRepository
                .findByUuid(sourceCertificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, sourceCertificateUuid));
        RaProfile raProfile = certificate.getRaProfile();

        logger.debug("Rekeying Certificate: {}", oldCertificate);
        HashMap<String, Object> additionalInformation = new HashMap<>();
        additionalInformation.put(NEW_CERTIFICATE_UUID_DETAIL, certificate.getUuid());
        boolean connectorAccepted = false;
        try {
            AuthorityProviderAdapter adapter = adapterFactory.forAuthority(renewalAuthority(certificate, raProfile));
            // Rekey reaches the connector as a renew. An uploaded CSR is the operator's own statement of identity,
            // so it has to travel with the call; a CSR regenerated from the predecessor carries none.
            ClientCertificateRenewRequestDto renewEquivalent = ClientCertificateRenewRequestDto
                    .builder()
                    .request(request == null ? null : request.getRequest())
                    .build();
            AdapterOperationResult rekeyResult = adapter.renew(oldCertificate, certificate, renewEquivalent);
            connectorAccepted = true;

            if (rekeyResult.isAsync()) {
                // The connector accepted the rekey but completion is asynchronous; the new
                // certificate stays in PENDING_ISSUE while the predecessor remains ISSUED.
                onAsyncAccepted(certificate, rekeyResult, ResourceAction.REKEY);
                certificateEventHistoryService
                        .addEventHistory(oldCertificate.getUuid(), CertificateEvent.REKEY,
                                CertificateEventStatus.SUCCESS, "Rekey accepted; awaiting asynchronous completion.",
                                MetaDefinitions.serialize(additionalInformation));
                return;
            }

            if (StringUtils.isBlank(rekeyResult.certificateData())) {
                throw new CertificateOperationException("Response from authority did not contain certificate data");
            }

            logger.info("Certificate {} was rekeyed by authority", certificateUuid);

            CertificateDetail certificateDetailDto = certificateService
                    .issueRequestedCertificate(certificateUuid, rekeyResult.certificateData(), rekeyResult.meta(),
                            rekeyResult.certificateType());

            recordNewCertificate(additionalInformation, certificateDetailDto);
            certificateEventHistoryService
                    .addEventHistory(oldCertificate.getUuid(), CertificateEvent.REKEY, CertificateEventStatus.SUCCESS,
                            "Rekeyed using RA Profile " + raProfile.getName(),
                            MetaDefinitions.serialize(additionalInformation));
        } catch (Exception e) {
            // Once the connector has accepted (2xx) — whether reported as a returned result or surfaced as a
            // ConnectorAcceptedButLocalFailureException from the adapter's own response mapping — a subsequent
            // local failure (mapping, persistence, event history) must NOT drive the successor to FAILED. Leave it
            // in PENDING_ISSUE so reconciliation/polling can resolve it against the authority that already accepted;
            // record the failure against the predecessor and surface it. (state-divergence rule)
            logger.error("Failed to rekey certificate {}", certificateUuid, RedactedFailure.forLog(e));
            if (connectorAccepted || e instanceof ConnectorAcceptedButLocalFailureException) {
                clearPendingIssueClaimBestEffort(certificate);
                certificateEventHistoryService
                        .addEventHistory(oldCertificate.getUuid(), CertificateEvent.REKEY,
                                CertificateEventStatus.FAILED,
                                "Connector accepted rekey but local update failed: " + safeMessage(e, INTERNAL_ERROR),
                                MetaDefinitions.serialize(additionalInformation));
                throw new CertificateOperationException(
                        "Connector accepted rekey but local update failed for certificate %s: "
                                .formatted(certificateUuid) + propagatedReason(e, INTERNAL_ERROR));
            }
            handleFailedOrRejectedEvent(certificate, oldCertificate.getUuid(), CertificateState.FAILED,
                    CertificateEvent.REKEY, additionalInformation, safeMessage(e, "Rekey failed"));
            throw new CertificateOperationException(
                    "Failed to rekey certificate with UUID %s: ".formatted(certificateUuid)
                            + propagatedReason(e, INTERNAL_ERROR));
        }

        if (request.isReplaceInLocations()) {
            replaceInLocations(oldCertificate, certificate, REKEY_OPERATION_NAME);
        } else {
            pushRenewedToLocations(certificate);
        }

        // raise event
        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificate.getUuid(), ResourceAction.REKEY));

        logger.debug("Certificate rekeyed: {}", certificate);
    }

    /**
     * Validates the revocation and queues its action. Runs outside any transaction, as the other operations that queue
     * an action do: the listener reads on another thread as soon as the action is queued, so the revoke attribute
     * definitions written here commit before it. A caller's transaction is suspended, so a refused revocation does not
     * mark it rollback-only.
     */
    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    @OutsideTransaction
    public void revokeCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid,
            ClientCertificateRevocationDto request) throws ConnectorException, AttributeException, NotFoundException {
        Objects.requireNonNull(raProfileUuid, RA_PROFILE_UUID);
        Certificate certificate = certificateRepository
                .findWithAuthorityAssociationsByUuid(UUID.fromString(certificateUuid))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        validateOldCertificateForOperation(certificate, raProfileUuid.toString(), ResourceAction.REVOKE, authorityUuid);
        typeHandlerRegistry.requireSupport(certificate, REVOKE);

        // validate revoke attributes
        extendedAttributeService.mergeAndValidateRevokeAttributes(certificate.getRaProfile(), request.getAttributes());

        final ActionMessage actionMessage = new ActionMessage();
        actionMessage.setApprovalProfileResource(Resource.RA_PROFILE);
        actionMessage.setApprovalProfileResourceUuid(raProfileUuid.getValue());
        actionMessage.setData(request);
        actionMessage.setUserUuid(UUID.fromString(AuthHelper.getUserProfile().getUser().getUuid()));
        actionMessage.setResource(Resource.CERTIFICATE);
        actionMessage.setResourceAction(ResourceAction.REVOKE);
        actionMessage.setResourceUuid(UUID.fromString(certificateUuid));

        actionProducer.produceMessage(actionMessage);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void revokeCertificateAction(final UUID certificateUuid, ClientCertificateRevocationDto request,
            boolean isApproved) throws NotFoundException, CertificateOperationException {
        if (!isApproved) {
            certificateService.checkRevokePermissions();
        }
        final Certificate certificate = certificateRepository
                .findWithAssociationsByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        if (certificate.getState() == CertificateState.REVOKED) {
            throw alreadyRevoked(certificate);
        }
        if (certificate.getState() != CertificateState.ISSUED
                && certificate.getState() != CertificateState.PENDING_APPROVAL) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Cannot revoke certificate in state %s. Certificate: %s",
                                    certificate.getState().getLabel(), certificate.toStringShort())));
        }

        RaProfile raProfile = certificate.getRaProfile();

        logger.debug("Revoking Certificate: {}", certificate);

        // Once the connector returns a non-error status, the upstream operation is in flight
        // (200 = revoked, 202 = will revoke asynchronously). A failure in any subsequent local
        // step (entity save, attribute persistence, event history) MUST NOT roll back the cert
        // to its entry state — doing so would leave the platform DB out of sync with an authority
        // that has already accepted (or completed) the revocation.
        boolean connectorAccepted = false;
        try {
            AuthorityProviderAdapter adapter = adapterFactory.forAuthority(raProfile.getAuthorityInstanceReference());
            AdapterOperationResult revokeResult = adapter.revoke(certificate, request);
            connectorAccepted = true;

            if (revokeResult.isAsync()) {
                if (!transitionToPendingRevoke(certificate, request)) {
                    destroyKeyIfRequested(certificate, request);
                }
                return;
            }

            // Connector revoked synchronously (200). Drive state to REVOKED before the fallible
            // attribute write so a later local failure cannot leave the cert out of sync with an
            // authority that has already revoked it (state-divergence rule). The SM gates the
            // transition but writes no audit here; the REVOKE/SUCCESS history is recorded only after
            // the attribute write succeeds, so an attribute failure surfaces as the single
            // connector-accepted-but-local-failure entry below, not a misleading SUCCESS+FAILED pair.
            if (!applyUnlessRevoked(certificate.getUuid(),
                    locked -> stateMachine.transitionAuditedExternally(locked, CertificateState.REVOKED))) {
                destroyKeyIfRequested(certificate, request);
                return;
            }

            attributeEngine
                    .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, certificate.getUuid())
                            .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                            .operation(AttributeOperation.CERTIFICATE_REVOKE)
                            .build(), request.getAttributes());
            String reason = request.getReason() == null
                    ? CertificateRevocationReason.UNSPECIFIED.getLabel()
                    : request.getReason().getLabel();
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.REVOKE, CertificateEventStatus.SUCCESS,
                            "Certificate revoked. Reason: " + reason, "");
        } catch (ConnectorAcceptedButLocalFailureException e) {
            // The adapter reports the connector accepted the revoke (2xx) but its local response mapping failed,
            // so connectorAccepted was never set. Treat it as connector-accepted: do NOT roll the certificate back
            // to its entry state — the upstream is committed — and surface the local failure for reconciliation.
            String msg = "Connector accepted revoke but local state update failed: " + e.getMessage();
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.REVOKE, CertificateEventStatus.FAILED, msg,
                            "");
            logger
                    .error("Local mapping failed after connector accepted revoke for cert {}: {}",
                            certificate.getUuid(), e.getMessage(), e);
            throw new CertificateOperationException(msg);
        } catch (Exception e) {
            if (connectorAccepted) {
                // Connector accepted the operation (200/202) but a subsequent local step failed.
                // Leave the cert state as-is — the upstream is committed and rolling back here
                // would create state divergence between the platform and the authority. Surface
                // the local failure but do not mask the upstream success.
                String msg = "Connector accepted revoke but local state update failed: "
                        + safeMessage(e, INTERNAL_ERROR);
                certificateEventHistoryService
                        .addEventHistory(certificate.getUuid(), CertificateEvent.REVOKE, CertificateEventStatus.FAILED,
                                msg, "");
                logger
                        .error("Local state update failed after connector accepted revoke for cert {}: {}",
                                certificate.getUuid(), e.getMessage(), e);
                throw new CertificateOperationException(msg);
            }
            // Connector itself failed. This action changed no state before the connector call, so it writes none
            // back: the entry state would undo a revocation a concurrent action has committed since this one read
            // the certificate.
            String reason = AuthorityRevokeFailures.describe(e);
            String msg = "Failed to revoke certificate: " + reason;
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.REVOKE, CertificateEventStatus.FAILED, msg,
                            "");
            if (e instanceof ConnectorException connectorFailure) {
                logger
                        .error("Failed to revoke certificate {}: {} ({})", certificate.getUuid(), reason,
                                AuthorityRevokeFailures.logDetail(connectorFailure));
            } else {
                logger.error("Failed to revoke certificate {}: {}", certificate.getUuid(), reason, e);
            }
            if (certificate.getState() == CertificateState.PENDING_APPROVAL) {
                returnFailedApprovedRevokeToIssued(certificate.getUuid());
            }
            throw new CertificateOperationException(msg);
        }

        destroyKeyIfRequested(certificate, request);

        // raise event
        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificate.getUuid(), ResourceAction.REVOKE));

        logger.debug("Certificate revoked: {}", certificate);
    }

    /**
     * Applies the authority's answer to the certificate re-read under a row lock. A concurrent action may have revoked
     * it while this one waited on the authority; the copy read before the call does not know, and applying the answer
     * to it would move a revoked certificate back or record its revocation twice, so the answer is dropped then.
     *
     * @return whether the answer was applied
     */
    private boolean applyUnlessRevoked(UUID certificateUuid, Consumer<Certificate> applyAnswer) {
        Boolean applied = new TransactionTemplate(transactionManager).execute(status -> {
            Optional<Certificate> locked = certificateRepository.findAndLockWithAssociationsByUuid(certificateUuid);
            // Rarely, the certificate is deleted while the authority answers: an accepted revocation is then
            // only logged below and the requester is not told that Core could not record it, though the callers
            // still destroy the key it asked to destroy, as nothing would complete the revocation later.
            if (locked.isEmpty() || locked.get().getState() == CertificateState.REVOKED) {
                logger
                        .info("Certificate {} was revoked or removed by a concurrent action while the authority answered; leaving it as it is",
                                certificateUuid);
                return false;
            }
            applyAnswer.accept(locked.get());
            return true;
        });
        return Boolean.TRUE.equals(applied);
    }

    /**
     * The approval of a revocation the authority did not carry out is already closed, so nothing would ever move the
     * certificate out of {@code PENDING_APPROVAL}. Returns it to {@code ISSUED} under a row lock, unless a concurrent
     * action has moved it on since. The failed revoke is already in the history, so the restore records nothing more.
     */
    private void returnFailedApprovedRevokeToIssued(UUID certificateUuid) {
        // Nothing here may escape: the caller's sanitized failure is what reaches the requester's notification.
        TransactionStatus tx = null;
        try {
            tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
            certificateRepository
                    .findAndLockWithAssociationsByUuid(certificateUuid)
                    .filter(locked -> locked.getState() == CertificateState.PENDING_APPROVAL)
                    .ifPresent(locked -> stateMachine.transitionAuditedExternally(locked, CertificateState.ISSUED));
            transactionManager.commit(tx);
        } catch (RuntimeException e) {
            if (tx != null && !tx.isCompleted()) {
                try {
                    transactionManager.rollback(tx);
                } catch (RuntimeException rollbackFailure) {
                    e.addSuppressed(rollbackFailure);
                }
            }
            logger
                    .error("Failed to restore certificate {} to {} after a failed approved revocation: {}",
                            certificateUuid, CertificateState.ISSUED.getLabel(), e.getMessage(), e);
        }
    }

    @Override
    public void revokeCertificateRejectedAction(final UUID certificateUuid) throws NotFoundException {
        final Certificate certificate = certificateRepository
                .findByUuid(certificateUuid)
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        if (certificate.getState() != CertificateState.PENDING_APPROVAL) {
            logger
                    .debug("Certificate {} is in state {}, not PENDING_APPROVAL; skipping revoke-rejection state restore",
                            certificateUuid, certificate.getState().getLabel());
            return;
        }
        stateMachine
                .transition(certificate, CertificateState.ISSUED, CertificateEvent.REVOKE,
                        "Revocation approval was rejected; certificate restored to "
                                + CertificateState.ISSUED.getLabel() + ".");
    }

    /**
     * Destroys the certificate's key when the revocation asked for it. An action whose answer was dropped because a
     * concurrent action revoked the certificate first still honours it: the authority accepted this request too.
     */
    private void destroyKeyIfRequested(Certificate certificate, ClientCertificateRevocationDto request) {
        if (certificate.getKey() != null && request.isDestroyKey()) {
            try {
                logger.debug("Certificate revoked. Proceeding to check and destroy key");
                keyService.destroyKey(List.of(certificate.getKeyUuid().toString()));
            } catch (Exception e) {
                logger.warn("Failed to destroy certificate key: {}", e.getMessage());
            }
        }
    }

    /**
     * Transitions the certificate to {@code PENDING_REVOKE} and preserves the parameters needed to finalize the
     * revocation later (destroy-key flag, revoke attributes). Key destruction is deliberately deferred until the
     * revocation is confirmed by the operator. The connector's {@code 202 Accepted} response carries no body for revoke
     * (per the v2 contract); the platform tracks the operation by transactionId / certificate identity.
     *
     * <p>
     * A concurrent action whose authority also answered 202 may have moved the certificate to {@code PENDING_REVOKE}
     * first. The revocation is then already awaited, so this answer only adds its request to destroy the key, which the
     * completion carries out.
     *
     * @return whether the certificate is awaiting the revocation; false when the answer was dropped
     */
    private boolean transitionToPendingRevoke(Certificate certificate, ClientCertificateRevocationDto request) {
        AtomicBoolean alreadyPending = new AtomicBoolean();
        boolean pending = applyUnlessRevoked(certificate.getUuid(), locked -> {
            if (locked.getState() == CertificateState.PENDING_REVOKE) {
                alreadyPending.set(true);
                if (request.isDestroyKey()) {
                    locked.setPendingRevokeDestroyKey(true);
                }
                return;
            }
            locked.setPendingRevokeDestroyKey(request.isDestroyKey());
            pendingRevokeWriter.save(locked.getUuid(), request.getAttributes());
            stateMachine
                    .transition(locked, CertificateState.PENDING_REVOKE, CertificateEvent.REVOKE,
                            "Revocation accepted; awaiting asynchronous completion.");
        });
        if (!pending) {
            return false;
        }
        if (alreadyPending.get()) {
            logger
                    .info("Certificate {} was already awaiting revocation by a concurrent action when the authority accepted this one",
                            certificate.getUuid());
            return true;
        }

        scheduleStatusPoll(certificate, CertificateOperation.REVOKE);

        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(certificate.getUuid(), ResourceAction.REVOKE));

        eventLogger
                .logEvent(Operation.REVOKE, OperationResult.SUCCESS, null,
                        List.of(new ResourceObjectIdentity(certificate.identityLabel(), certificate.getUuid())),
                        "Connector accepted asynchronously (HTTP 202); certificate transitioned to PENDING_REVOKE");

        logger.info("Certificate {} transitioned to PENDING_REVOKE", certificate.getUuid());
        return true;
    }

    /**
     * Retries a claim clear that met a transient database error, each attempt in a transaction of its own: for an
     * authority that cannot be polled, the clear is the only record that the authority accepted.
     */
    private static final RetryTemplate CLAIM_CLEAR_RETRY = RetryTemplate
            .builder()
            .maxAttempts(3)
            .exponentialBackoff(200, 2, 1000)
            .retryOn(List
                    .of(TransientDataAccessException.class, RecoverableDataAccessException.class,
                            CannotCreateTransactionException.class))
            .traversingCauses()
            .build();

    /**
     * Clears the claim stamp of a certificate the authority answered but that stays in {@code PENDING_ISSUE} (accepted
     * asynchronously, or parked after a local failure), on the held instance too so a later save cannot write it back.
     * Best-effort: the authority has accepted, so a failure is logged and leaves the certificate to the reaper.
     */
    private void clearPendingIssueClaimBestEffort(Certificate certificate) {
        certificate.setPendingIssueClaimedAt(null);
        try {
            if (CLAIM_CLEAR_RETRY.execute(retry -> pendingIssueClaimWriter.clear(certificate.getUuid())) == 0
                    && certificateRepository
                            .findStateByUuid(certificate.getUuid())
                            .orElse(null) != CertificateState.ISSUED) {
                // The certificate left PENDING_ISSUE without being issued while the call was in flight (reaped or
                // cancelled), so the platform has ended an operation the authority accepted.
                logger
                        .warn("Certificate {} was no longer {} when the authority's acceptance was recorded; "
                                + "the authority may still complete it", certificate.getUuid(),
                                CertificateState.PENDING_ISSUE.getLabel());
            }
        } catch (RuntimeException e) {
            logger
                    .warn("Failed to clear the pending-issue claim of certificate {}; the reaper may fail it: {}",
                            certificate.getUuid(), e.getMessage(), e);
        }
    }

    /**
     * Schedules an async status poll, reloading the certificate with the polling entity graph — for callers whose own
     * load did not fetch the authority's connector interface (issue/renew/rekey/revoke).
     *
     * @return {@code true} iff a poll was scheduled.
     */
    private boolean scheduleStatusPoll(Certificate certificate, CertificateOperation operation) {
        return scheduleStatusPoll(certificate, operation, () -> isAsyncPollable(certificate.getUuid()));
    }

    /**
     * Schedules an async status poll using an already-resolved adapter and authority (no reload) — for callers that
     * loaded the certificate with the polling graph and resolved the adapter already (registration).
     *
     * @return {@code true} iff a poll was scheduled.
     */
    private boolean scheduleStatusPoll(Certificate certificate, AuthorityProviderAdapter adapter,
            AuthorityInstanceReference authority, CertificateOperation operation) {
        return scheduleStatusPoll(certificate, operation, () -> isAsyncPollable(adapter, authority));
    }

    /**
     * Defense-in-depth gate: schedule a poll only when the authority is v3 (the status endpoint exists — instanceof
     * AsyncOperationCapability) AND advertises CERTIFICATE_STATUS_POLLING ("poll me"). A v2 or non-advertising v3
     * authority (e.g. an out-of-band / manual-completion connector that 202s then 404s its status endpoint) is left
     * PENDING with no poll row, no queue message and no listener WARN.
     *
     * <p>
     * Best-effort: the connector has already accepted the operation, so neither the gate evaluation nor the scheduling
     * may roll it back (state-divergence rule). Any failure degrades to "no poll".
     *
     * @return {@code true} iff a poll was scheduled.
     */
    private boolean scheduleStatusPoll(Certificate certificate, CertificateOperation operation,
            BooleanSupplier pollable) {
        try {
            if (!pollable.getAsBoolean()) {
                logger
                        .debug("Authority for certificate {} is not pollable (not v3, or does not advertise "
                                + "CERTIFICATE_STATUS_POLLING); no poll scheduled (left PENDING for manual/out-of-band completion)",
                                certificate.getUuid());
                return false;
            }
            pollWriter.schedule(certificate.getUuid(), operation, OffsetDateTime.now(ZoneOffset.UTC));
            return true;
        } catch (Exception e) {
            logger
                    .warn("Failed to evaluate or schedule async status poll for certificate {} (operation {}): {}",
                            certificate.getUuid(), operation, e.getMessage(), e);
            return false;
        }
    }

    /**
     * Whether the authority should be polled for asynchronous completion: it is v3 (the status endpoint exists —
     * instanceof AsyncOperationCapability) AND advertises {@code CERTIFICATE_STATUS_POLLING}.
     */
    private boolean isAsyncPollable(AuthorityProviderAdapter adapter, AuthorityInstanceReference authority) {
        return adapter instanceof AsyncOperationCapability
                && capabilityService.supports(authority, FeatureFlag.CERTIFICATE_STATUS_POLLING);
    }

    /**
     * Reloads with the polling entity graph so the authority's connector interface is initialized in this tx-less path,
     * resolves the adapter, then applies the gate.
     */
    private boolean isAsyncPollable(UUID certificateUuid) {
        return certificateRepository.findForPollingByUuid(certificateUuid).map(cert -> {
            AuthorityInstanceReference authority = cert.getRaProfile().getAuthorityInstanceReference();
            return isAsyncPollable(adapterFactory.forAuthority(authority), authority);
        }).orElse(false);
    }

    private static CertificateOperation pollOperationFor(ResourceAction originatingAction) {
        return originatingAction == ResourceAction.ISSUE ? CertificateOperation.ISSUE : CertificateOperation.RENEW;
    }

    private Certificate validateOldCertificateForOperation(String certificateUuid, String raProfileUuid,
            ResourceAction action, SecuredParentUUID authorityUuid) throws NotFoundException {
        Certificate oldCertificate = certificateRepository
                .findByUuid(UUID.fromString(certificateUuid))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        validateOldCertificateForOperation(oldCertificate, raProfileUuid, action, authorityUuid);
        return oldCertificate;
    }

    private void validateOldCertificateForOperation(Certificate oldCertificate, String raProfileUuid,
            ResourceAction action, SecuredParentUUID authorityUuid) throws NotFoundException {
        if (oldCertificate.getRaProfileUuid() == null
                || !oldCertificate.getRaProfileUuid().toString().equals(raProfileUuid)) {
            throw new ValidationException(String
                    .format("Cannot perform operation %s on certificate. Existing Certificate RA profile is different than RA profile of request. Certificate: %s",
                            action.getCode(), oldCertificate.getUuid()));
        }
        assertRaProfileUnderAuthority(oldCertificate.getRaProfile(), authorityUuid);
        if (oldCertificate.isArchived()) {
            throw new ValidationException("Cannot perform operation %s on archived certificate. Certificate: %s"
                    .formatted(action.getCode(), oldCertificate.toStringShort()));
        }
        if (oldCertificate.getState() == CertificateState.PENDING_ISSUE
                || oldCertificate.getState() == CertificateState.PENDING_REVOKE) {
            throw new ValidationException(
                    "Cannot perform operation %s on certificate with a pending operation. Finalize or cancel the pending operation first. Certificate: %s"
                            .formatted(action.getCode(), oldCertificate.toStringShort()));
        }
        if (action == ResourceAction.REVOKE && oldCertificate.getState() == CertificateState.REVOKED) {
            throw alreadyRevoked(oldCertificate);
        }
        if (!oldCertificate.getState().equals(CertificateState.ISSUED)) {
            throw new ValidationException(String
                    .format("Cannot perform operation %s on certificate in state %s. Certificate: %s", action.getCode(),
                            oldCertificate.getState().getLabel(), oldCertificate.toStringShort()));
        }
        if (Boolean.FALSE.equals(oldCertificate.getRaProfile().getEnabled())) {
            throw new ValidationException(String
                    .format("Cannot perform operation %s on certificate with disabled RA profile. Certificate: %s",
                            action.getCode(), oldCertificate.toStringShort()));
        }
        extendedAttributeService
                .validateLegacyConnector(oldCertificate.getRaProfile().getAuthorityInstanceReference().getConnector());
    }

    /**
     * Claims the successor of a renewal or rekey for its action: under the successor's row lock, in a transaction that
     * commits before the authority is called, it moves the successor to PENDING_ISSUE. Of several deliveries of one
     * action only the first finds the successor claimable. A predecessor that since the request was archived or is no
     * longer issued (revoked, or with a revocation pending) fails the successor instead.
     *
     * @param operation how the operation is called in the claim's log lines and failure messages
     * @return false when the successor is no longer claimable, which leaves this action nothing to do
     * @throws CertificateOperationException when the predecessor can no longer be replaced, or the claim failed
     * unexpectedly, whose cause stays out of the message
     */
    private boolean claimSuccessor(UUID successorUuid, CertificateEvent event, String operation)
            throws NotFoundException, CertificateOperationException {
        String refusal;
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Certificate successor = certificateRepository
                    .findAndLockWithAssociationsByUuid(successorUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, successorUuid));
            if (successor.isArchived()) {
                throw new ValidationException(ValidationError
                        .create(String
                                .format("Cannot issue requested certificate that has been archived. Certificate: %s",
                                        successor.toStringShort())));
            }
            if (successor.getState() != CertificateState.REQUESTED
                    && successor.getState() != CertificateState.PENDING_APPROVAL) {
                logger
                        .info("Certificate {} in state {} is not claimable for its {}; another delivery of the action claimed it or it was closed — skipping",
                                successorUuid, successor.getState().getLabel(), operation);
                transactionManager.commit(tx);
                return false;
            }
            if (successor.getRaProfile() == null) {
                throw new ValidationException(ValidationError
                        .create(String
                                .format("Cannot issue requested certificate with no RA Profile associated. Certificate: %s",
                                        successor)));
            }
            if (successor.getCertificateRequest() == null) {
                throw new ValidationException(ValidationError
                        .create(String
                                .format("Cannot issue requested certificate with no certificate request set. Certificate: %s",
                                        successor)));
            }
            UUID predecessorUuid = certificateRelationRepository
                    .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(successorUuid,
                            CertificateRelationType.PENDING)
                    .orElseThrow(() -> new NotFoundException(
                            "No certificate renewal relation has been found for certificate with UUID %s"
                                    .formatted(successorUuid)))
                    .getId()
                    .getPredecessorCertificateUuid();
            Certificate predecessor = certificateRepository
                    .findByUuid(predecessorUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, predecessorUuid));

            refusal = refusalToReplace(predecessor);
            if (refusal == null) {
                successor.setPendingIssueClaimedAt(OffsetDateTime.now(ZoneOffset.UTC));
                stateMachine
                        .transition(successor, CertificateState.PENDING_ISSUE, CertificateEvent.ISSUE,
                                CERTIFICATE_REQUESTED_EVENT_MESSAGE);
            } else {
                handleFailedOrRejectedEvent(successor, predecessorUuid, CertificateState.FAILED, event,
                        successorDetails(successorUuid), refusal);
            }
            transactionManager.commit(tx);
        } catch (NotFoundException | ValidationException e) {
            rollbackClaim(tx, successorUuid);
            throw e;
        } catch (RuntimeException e) {
            rollbackClaim(tx, successorUuid);
            logger
                    .error("Failed to claim certificate {} for its {}", successorUuid, operation,
                            RedactedFailure.forLog(e));
            throw new CertificateOperationException("Failed to %s certificate with UUID %s: %s"
                    .formatted(operation, successorUuid, propagatedReason(e, INTERNAL_ERROR)));
        }
        if (refusal != null) {
            throw new CertificateOperationException(
                    "Failed to %s certificate with UUID %s: %s".formatted(operation, successorUuid, refusal));
        }
        return true;
    }

    /** Rolls a failed claim back; a failing rollback is logged, so the claim's own failure is the one reported. */
    private void rollbackClaim(TransactionStatus tx, UUID successorUuid) {
        if (tx.isCompleted()) {
            return;
        }
        try {
            transactionManager.rollback(tx);
        } catch (RuntimeException rollbackFailure) {
            logger.error("Failed to roll back the claim of certificate {}", successorUuid, rollbackFailure);
        }
    }

    /** Why the certificate can no longer be renewed or rekeyed, or null when it still can. */
    private static String refusalToReplace(Certificate predecessor) {
        if (predecessor.isArchived()) {
            return "The certificate to replace is archived";
        }
        if (predecessor.getState() != CertificateState.ISSUED) {
            return "The certificate to replace is no longer issued";
        }
        return null;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    @OutsideTransaction
    public List<BaseAttribute> listRevokeCertificateAttributes(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        Objects.requireNonNull(raProfileUuid, RA_PROFILE_UUID);
        RaProfile raProfile = findEnabledRaProfileWithAuthority(raProfileUuid);
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        return extendedAttributeService.listRevokeCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    @OutsideTransaction
    public void validateRevokeCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            List<RequestAttribute> attributes) throws ConnectorException, ValidationException, NotFoundException {
        Objects.requireNonNull(raProfileUuid, RA_PROFILE_UUID);
        RaProfile raProfile = findEnabledRaProfileWithAuthority(raProfileUuid);
        assertRaProfileUnderAuthority(raProfile, authorityUuid);
        extendedAttributeService.validateRevokeCertificateAttributes(raProfile, attributes);
    }

    /**
     * Reads the RA profile with its authority and connector in one query, so no lazy load keeps a connection through
     * the authority call that follows outside a transaction.
     */
    private RaProfile findEnabledRaProfileWithAuthority(SecuredUUID raProfileUuid) throws NotFoundException {
        return raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid.getValue())
                .filter(raProfile -> Boolean.TRUE.equals(raProfile.getEnabled()))
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
    }

    /**
     * Persists renew-operation attribute values on the successor certificate, where
     * {@code AuthorityProviderV3Adapter.renewAttributesFor} reads them onto the wire. Shared by renew and rekey — rekey
     * is a renew at the authority, so both persist under {@code CERTIFICATE_RENEW}. Values were already validated
     * against the renew schema by the caller; the successor is freshly created, so there is no stale slot to clear on
     * an empty submission.
     */
    private void persistRenewAttributes(RaProfile raProfile, UUID successorUuid, List<RequestAttribute> attributes)
            throws NotFoundException, AttributeException {
        if (attributes == null || attributes.isEmpty()) {
            return;
        }
        attributeEngine
                .createObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, successorUuid)
                        .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                        .operation(AttributeOperation.CERTIFICATE_RENEW)
                        .build(), attributes);
    }

    /**
     * Check and get the CSR from the existing certificate
     *
     * @param certificate Old certificate
     * @return Base64 encoded CSR string
     */
    private ParsedRequest getExistingCsr(CertificateTypeHandler handler, Certificate certificate)
            throws CertificateRequestException {
        if (certificate.getCertificateRequest() == null || certificate.getCertificateRequest().getContent() == null) {
            // If the CSR is not found for the existing certificate, then throw error
            throw new ValidationException(
                    ValidationError.create("CSR does not available for the existing certificate"));
        }
        return handler
                .readRequest(certificate.getCertificateRequest().getContent(),
                        certificate.getCertificateRequest().getCertificateRequestFormat());
    }

    private void requireEnrollmentSupport(CertificateType certificateType, CertificateProtocolInfo protocolInfo) {
        if (protocolInfo != null) {
            requireEnrollmentSupportOf(certificateType, protocolInfo.getProtocol());
        }
    }

    // NOT_SUPPORTED so that the refusal does not mark the transaction of the protocol that asks for rollback
    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void requireEnrollmentSupport(CertificateType certificateType, CertificateProtocol protocol) {
        requireEnrollmentSupportOf(certificateType, protocol);
    }

    private void requireEnrollmentSupportOf(CertificateType certificateType, CertificateProtocol protocol) {
        handlerOf(certificateType).requireSupport(switch (protocol) {
            case ACME -> ENROLL_ACME;
            case SCEP -> ENROLL_SCEP;
            case CMP -> ENROLL_CMP;
            case EST -> ENROLL_EST;
        });
    }

    private CertificateTypeHandler handlerOf(CertificateType certificateType) {
        return typeHandlerRegistry
                .require((certificateType != null ? certificateType : CertificateType.X509).getCode());
    }

    /** The current certificate as its handler reads it, for a request that is checked against it or built from it. */
    private static ParsedCertificate currentCertificateOf(CertificateTypeHandler handler, Certificate certificate) {
        CertificateContent content = certificate.getCertificateContent();
        return readCertificate(handler, content == null ? null : content.getContent(), certificate);
    }

    private static ParsedCertificate readCertificate(CertificateTypeHandler handler, String content,
            Certificate certificate) {
        String refusal = "The certificate content cannot be read as a certificate of type "
                + certificate.getCertificateType().getLabel();
        if (content == null) {
            throw new ValidationException(refusal);
        }
        try {
            return handler
                    .parseCertificate(CertificateUtil.decodeCertificateContent(content))
                    .orElseThrow(() -> new ValidationException(refusal));
        } catch (IllegalArgumentException e) {
            throw new ValidationException(refusal);
        }
    }

    private UUID getTokenProfileUuid(UUID tokenProfileUuid, Certificate certificate) {
        if (certificate.getKeyUuid() == null && tokenProfileUuid == null) {
            throw new ValidationException(ValidationError.create("Token Profile cannot be empty for creating new CSR"));
        }
        return tokenProfileUuid != null ? tokenProfileUuid : certificate.getKey().getTokenProfile().getUuid();
    }

    private UUID getAltTokenProfileUuid(UUID tokenProfileUuid, Certificate certificate) {
        if (certificate.getAltKeyUuid() == null && tokenProfileUuid == null) {
            throw new ValidationException(ValidationError
                    .create("Alternative Token Profile cannot be empty for creating new CSR with alternative key"));
        }
        return tokenProfileUuid != null ? tokenProfileUuid : certificate.getAltKey().getTokenProfile().getUuid();
    }

    /**
     * Validate existing key from the old certificate
     *
     * @param keyUuid Key UUID
     * @param signatureAttributes Signature Attributes
     * @param certificate Existing certificate to be renewed
     * @return UUID of the key from the old certificate
     */
    private UUID existingKeyValidation(UUID keyUuid, List<RequestAttribute> signatureAttributes,
            Certificate certificate) {
        // If the signature attributes are not provided in the request and not available in the old certificate, then
        // throw error
        final CertificateRequestEntity certificateRequestEntity = certificate.getCertificateRequest();
        if (signatureAttributes == null && certificateRequestEntity == null) {
            throw new ValidationException(
                    ValidationError.create("Signature Attributes are not provided in request and old certificate"));
        }

        // If the key UUID is not provided and if the old certificate does not contain a key UUID, then throw error
        if (keyUuid == null && certificate.getKeyUuid() == null) {
            throw new ValidationException(ValidationError
                    .create("Key UUID is not provided in the request and old certificate does not have key reference"));
        } else if (keyUuid == null && !certificate.mapToDto().isPrivateKeyAvailability()) {
            // If the status of the private key is not valid, then throw error
            throw new ValidationException(
                    "Old certificate does not have private key or private key is in incorrect state");
        } else if (keyUuid != null && keyUuid.equals(certificate.getKeyUuid())) {
            throw new ValidationException(
                    ValidationError.create("Rekey operation not permitted. Cannot use same key to rekey certificate"));
        } else if (keyUuid != null) {
            return keyUuid;
        } else {
            throw new ValidationException(ValidationError.create("Invalid key information"));
        }
    }

    private void existingAltKeyValidation(UUID altKeyUuid, List<RequestAttribute> altSignatureAttributes,
            Certificate certificate) {
        // If the signature attributes are not provided in the request and not available in the old certificate, then
        // throw error
        final CertificateRequestEntity certificateRequestEntity = certificate.getCertificateRequest();
        if (altSignatureAttributes == null && certificateRequestEntity == null) {
            throw new ValidationException(
                    ValidationError.create("Signature Attributes are not provided in request and old certificate"));
        }
        // Since altKeyUuid will not be null at this point, we only need to check if for hybrid certificate there is a
        // different key used for rekey
        // only an X.509 certificate has an alternative key
        if (X509CertificateEntity.fromOrNull(certificate) instanceof X509CertificateEntity x509Certificate
                && x509Certificate.isHybridCertificate()) {
            if (altKeyUuid != null && altKeyUuid.equals(certificate.getAltKeyUuid())) {
                throw new ValidationException(ValidationError
                        .create("Rekey operation not permitted. Cannot use same alternative key to rekey certificate"));
            } else if (certificate.getAltKeyUuid() == null) {
                compareAltKeysBasedOnContent(altKeyUuid, certificate);
            }
        }
    }

    private void compareAltKeysBasedOnContent(UUID altKeyUuid, Certificate certificate) {
        try {
            X509Certificate x509Certificate = CertificateUtil
                    .parseCertificate(certificate.getCertificateContent().getContent());
            byte[] altKeyEncoded = x509Certificate.getExtensionValue(Extension.subjectAltPublicKeyInfo.getId());
            if (altKeyEncoded != null) {
                PublicKey publicKey = CertificateUtil.getAltPublicKey(altKeyEncoded);
                String fingerprint = CertificateUtil.getThumbprint(publicKey.getEncoded());
                UUID keyWithSameFingerprintUuid = keyInternalService.findKeyByFingerprint(fingerprint);
                if (altKeyUuid.equals(keyWithSameFingerprintUuid)) {
                    throw new ValidationException(ValidationError
                            .create("Rekey operation not permitted. Cannot use same alternative key to rekey certificate"));
                }

            }
        } catch (CertificateException e) {
            throw new ValidationException(ValidationError.create("Cannot parse certificate to check key for re-key"));
        } catch (IOException | NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new ValidationException(
                    ValidationError.create("Cannot parse alternative key extension to check key for re-key"));
        }
    }

    /**
     * Claims the signing schemas for the keys the request's signature attributes are stored under, the ones the
     * certificate service resolves for storage.
     */
    private void claimSignAttributeSchemas(String certificateRequest, CertificateRequestFormat format,
            RequestSigning signing, CertificateType certificateType) throws NotFoundException, ConnectorException,
            AttributeException, NoSuchAlgorithmException, CertificateRequestException {
        if (isEmpty(signing.signatureAttributes()) && isEmpty(signing.altSignatureAttributes())) {
            return;
        }
        CertificateRequestKeys keys = certificateService
                .findRequestKeys(certificateRequest, format, signing.keyUuid(), signing.altKeyUuid(), certificateType);
        claimSignAttributeSchema(keys.keyUuid(), signing.signatureAttributes());
        claimSignAttributeSchema(keys.altKeyUuid(), signing.altSignatureAttributes());
    }

    private static RequestSigning signingOf(ClientCertificateRequestDto request) {
        return new RequestSigning(request.getKeyUuid(), request.getTokenProfileUuid(), request.getSignatureAttributes(),
                request.getAltKeyUuid(), request.getAltTokenProfileUuid(), request.getAltSignatureAttributes());
    }

    private static boolean isEmpty(List<RequestAttribute> attributes) {
        return attributes == null || attributes.isEmpty();
    }

    /**
     * Validates a v2 key's signing attributes against its connector's schema and claims that schema for signing, so the
     * certificate request can store them under the connector and read them back, whether Core signed the request or it
     * was uploaded. A v1 key signs with Core's registry, which is stored for signing already.
     */
    private void claimSignAttributeSchema(UUID keyUuid, List<RequestAttribute> signatureAttributes)
            throws NotFoundException, ConnectorException, AttributeException {
        if (signatureAttributes == null || signatureAttributes.isEmpty()
                || keyInternalService.getSignAttributeOwner(keyUuid) == null) {
            return;
        }
        AttributesWithOwner schema = cryptographicOperationService
                .validateAttributesAndGetSchema(keyUuid, signatureAttributes);
        attributeEngine
                .validateUpdateDataAttributes(schema.ownerConnectorUuid(), AttributeOperation.SIGN,
                        schema.definitions(), signatureAttributes);
    }

    /**
     * Validates the operator's completion CSR for a registered certificate against the resolved request-attribute set.
     *
     * <p>
     * The format is already resolved to the default of the type by {@code issueExistingCertificate}, the only caller.
     * Only the parse is a client fault — a strict profile whose attribute set cannot be resolved is a server-side
     * inability, so that {@link CertificateException} propagates to the caller unshaped.
     */
    private List<String> validateCompletionRequestAttributes(CertificateTypeHandler handler,
            ClientCertificateIssueRequestDto request, RaProfile raProfile) throws CertificateException {
        ParsedRequest parsedRequest;
        try {
            parsedRequest = handler.readRequest(request.getRequest(), request.getFormat());
        } catch (CertificateRequestException | IllegalArgumentException e) {
            // Fixed text: an IllegalArgumentException here carries JDK or third-party wording (a base64 decoder's
            // "Illegal base64 character", an internal class name) that the global advice deliberately withholds.
            logger.debug("Failed to parse completion CSR for request-attribute validation", e);
            throw new ValidationException(ValidationError.create("Certificate signing request could not be parsed"));
        }
        try {
            return handler.validateRequestAttributes(parsedRequest, raProfile);
        } catch (CertificateException e) {
            // The cause is the connector failure, whose message is the authority's raw response body, and the
            // CertificateException advice appends cause messages to the response. Keep the platform-authored
            // message, drop the cause.
            logger
                    .error("Request-attribute set unavailable while completing certificate registration (RA profile {})",
                            raProfile.getName(), e);
            throw new CertificateException(e.getMessage());
        }
    }

    /**
     * Has the handler of the type read the uploaded request and check it against the request attributes of the RA
     * profile. A policy violation propagates as {@link RequestAttributePolicyViolationException} unchanged.
     */
    private List<String> validateUploadedRequestAttributes(CertificateTypeHandler handler, String csr,
            CertificateRequestFormat requestFormat, RaProfile raProfile) throws CertificateException {
        if (raProfile == null) {
            return List.of();
        }
        try {
            return handler.validateRequestAttributes(handler.readRequest(csr, requestFormat), raProfile);
        } catch (CertificateRequestException | IllegalArgumentException e) {
            logger.debug("Failed to parse uploaded CSR for request-attribute validation", e);
            throw new CertificateException("Uploaded certificate request could not be parsed for validation", e);
        }
    }

    /** Has the handler build a request from the request attributes of the RA profile and sign it with the keys. */
    private String generateRequest(CertificateTypeHandler handler, RaProfile raProfile,
            CertificateRequestFormat requestFormat, List<RequestAttribute> requestAttributes, RequestSigning signing,
            List<ParsedCertificate> issuerChain)
            throws NotFoundException, CertificateException, AttributeException, ConnectorException {
        // TODO: support for the CRMF should be handled also in case it should be generated
        if (requestFormat == CertificateRequestFormat.CRMF) {
            throw new CertificateException("CRMF format is not supported for CSR generation");
        }
        // Without its token profile the alternative key signs nothing, and the request would still be linked to it.
        if (signing.altKeyUuid() != null && signing.altTokenProfileUuid() == null) {
            throw new ValidationException(ValidationError
                    .create("Cannot sign a certificate request with an alternative key without its token profile"));
        }
        // Without an alternative key nothing is signed with them, and they would still be stored with the request.
        if (signing.altKeyUuid() == null && !isEmpty(signing.altSignatureAttributes())) {
            throw new ValidationException(ValidationError
                    .create("Alternative signature attributes require an alternative key and its token profile"));
        }
        List<DataAttributeV3> definitions = handler.fixedRequestAttributes().orElse(null);
        if (definitions == null) {
            definitions = issuanceDefinitionResolver.resolve(raProfile);
        }

        List<RequestAttribute> csrAttributes = Objects.requireNonNullElse(requestAttributes, List.of());

        // validate and update definitions of certificate request attributes with the attribute engine
        attributeEngine.validateUpdateDataAttributes(null, null, definitions, csrAttributes);

        return handler.generateRequest(definitions, csrAttributes, requestFormat, signing, issuerChain);
    }

    private PreparedRequest prepareRequest(CertificateTypeHandler handler, ClientCertificateRequestDto request,
            RaProfile raProfile, List<ParsedCertificate> issuerChain)
            throws NotFoundException, CertificateException, AttributeException, ConnectorException {
        CertificateRequestFormat requestFormat = request.getFormat();
        String csr;
        // The platform-built branch below derives the CSR from the resolved set, so it raises no warnings.
        List<String> warnings = List.of();
        if (request.getRequest() != null && !request.getRequest().isEmpty()) {
            csr = request.getRequest();
            warnings = validateUploadedRequestAttributes(handler, csr, requestFormat, raProfile);
        } else {
            // The platform-built (key generation) path needs an RA profile to resolve issuance attributes.
            if (raProfile == null) {
                throw new ValidationException("Cannot generate certificate request without specifying RA profile");
            }
            csr = generateRequest(handler, raProfile, requestFormat, request.getCsrAttributes(), signingOf(request),
                    issuerChain);
        }
        // TODO: CRMF request should be checked and encoded, not just blindly returned
        if (requestFormat == CertificateRequestFormat.CRMF) {
            return new PreparedRequest(csr, warnings);
        }
        return new PreparedRequest(normalizeRequest(handler, csr, requestFormat), warnings);
    }

    /** The Base64 of the encoding the handler reads from a request, which is what is stored and sent on. */
    private static String normalizeRequest(CertificateTypeHandler handler, String csr,
            CertificateRequestFormat requestFormat) throws CertificateException {
        try {
            return Base64.getEncoder().encodeToString(handler.readRequest(csr, requestFormat).encoded());
        } catch (CertificateRequestException e) {
            logger.debug("Failed to parse CSR", e);
            throw new CertificateException(e);
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    /**
     * Two-layer authorization. The annotation gates use of the RA profile (RA_PROFILE with action DETAIL); the call to
     * checkIssuePermissions below gates the actual issuance authority on CERTIFICATE. Mirrors what
     * issueCertificateAction does before persisting in the synchronous flow.
     */
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public CertificateDetail manuallyIssueCertificate(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, ManuallyIssueCertificateRequestDto request) throws NotFoundException,
            CertificateException, AlreadyExistException, ConnectorException, AttributeException {
        certificateService.checkIssuePermissions();

        Certificate certificate = certificateRepository
                .findWithAssociationsByUuid(UUID.fromString(certificateUuid))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        assertCertificateBelongsToRaProfile(certificate, authorityUuid, raProfileUuid, "finalize issuance");
        assertCertificateInPendingIssueWithCsr(certificate);

        CertificateTypeHandler handler = handlerOf(certificate.getCertificateType());
        handler
                .requireSameKey(parseStoredCsr(handler, certificate),
                        readCertificate(handler, request.getCertificate(), certificate));

        List<MetadataAttribute> identifyMeta = identifyUploadedCertificateOrReject(certificate, request);

        // The PENDING_ISSUE -> ISSUED finalize runs in a short transaction under a pessimistic row lock
        // so two concurrent uploads of the same certificate cannot both finalize it. The connector
        // identify above ran before this lock; the location pushes and best-effort async cancel below run
        // after it commits — the lock is never held across a connector call. PENDING_ISSUE is re-asserted
        // under the lock: the losing upload blocks here, re-reads ISSUED, and is rejected rather than
        // driving a second finalize (duplicate location pushes / events). Mirrors issueCertificateAction /
        // manuallyConfirmRevoke.
        UUID certUuid = certificate.getUuid();
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Certificate locked = certificateRepository
                    .findAndLockWithAssociationsByUuid(certUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certUuid));
            assertCertificateInPendingIssueWithCsr(locked);
            certificateService.issueRequestedCertificate(certUuid, request.getCertificate(), identifyMeta);
            transactionManager.commit(tx);
        } catch (NoSuchAlgorithmException e) {
            transactionManager.rollback(tx);
            throw new CertificateException(e);
        } catch (NotFoundException | CertificateException | AlreadyExistException | AttributeException
                | RuntimeException e) {
            transactionManager.rollback(tx);
            throw e;
        }

        if (request.getCustomAttributes() != null && !request.getCustomAttributes().isEmpty()) {
            attributeEngine
                    .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certUuid, request.getCustomAttributes());
        }

        pushFinalizedCertificateToAllLocations(certificate);

        eventProducer
                .produceMessage(
                        CertificateActionPerformedEventHandler.constructEventMessage(certUuid, ResourceAction.ISSUE));

        cancelInFlightAsyncIssueBestEffort(certUuid);

        return readDetailInNewTransaction(certUuid);
    }

    /**
     * Outside a transaction, the caller's reads share one EntityManager, which returns the certificate as it first
     * loaded it even after another transaction has changed the row. The new transaction reads on an EntityManager of
     * its own.
     */
    private CertificateDetail readDetailInNewTransaction(UUID certificateUuid) throws NotFoundException {
        TransactionTemplate readOnlyTransaction = new TransactionTemplate(transactionManager);
        readOnlyTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        readOnlyTransaction.setReadOnly(true);
        CertificateDetail detail = readOnlyTransaction
                .execute(status -> certificateRepository.findByUuid(certificateUuid).map(Certificate::mapToDto))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        typeHandlerRegistry.declareSupportedOperations(detail);
        return detail;
    }

    /**
     * Operator finalized issuance out-of-band; if a v3 connector still has an in-flight asynchronous issue for this
     * certificate, best-effort tell it to cancel so the upstream operation is not left orphaned. Reloads with the full
     * adapter graph (the manual-issue finder omits the authority interface) and runs with no transaction held. Failures
     * are swallowed — the certificate is already issued locally.
     */
    private void cancelInFlightAsyncIssueBestEffort(UUID certificateUuid) {
        try {
            Certificate certificate = certificateRepository.findForPollingByUuid(certificateUuid).orElse(null);
            if (certificate == null) {
                return;
            }
            AuthorityProviderAdapter adapter = adapterFactory
                    .forAuthority(certificate.getRaProfile().getAuthorityInstanceReference());
            if (adapter instanceof AsyncOperationCapability async) {
                async.cancel(certificate, CertificateOperation.ISSUE);
            }
        } catch (Exception e) {
            logger
                    .warn("Best-effort cancel of in-flight async issue after manual issue failed (cert {}): {}",
                            certificateUuid, e.getMessage(), e);
        }
    }

    private static void assertCertificateInPendingIssueWithCsr(Certificate certificate) {
        if (certificate.getState() != CertificateState.PENDING_ISSUE) {
            throw new ValidationException(
                    "Cannot finalize issuance: certificate is not in PENDING_ISSUE. Current state: %s. Certificate: %s"
                            .formatted(certificate.getState().getLabel(), certificate.toStringShort()));
        }
        if (certificate.getCertificateRequest() == null) {
            throw new ValidationException(
                    "Cannot finalize issuance: certificate has no associated certificate request. Certificate: %s"
                            .formatted(certificate.toStringShort()));
        }
    }

    private static ParsedRequest parseStoredCsr(CertificateTypeHandler handler, Certificate certificate) {
        try {
            return handler
                    .readRequest(certificate.getCertificateRequest().getContent(),
                            certificate.getCertificateRequest().getCertificateRequestFormat());
        } catch (CertificateRequestException e) {
            throw new ValidationException("Cannot parse stored certificate request: " + e.getMessage());
        }
    }

    /**
     * The connector owns the decision whether the uploaded certificate was actually issued by the configured authority
     * — call identify (version-dispatched via the authority adapter) and surface only the user-input failure mode (422
     * → {@link ValidationException}). Connector infrastructure failures (5xx, auth, network) propagate so the client
     * sees the appropriate upstream error and can retry; the certificate stays in {@code PENDING_ISSUE} for the next
     * attempt. Returns the connector's identification meta, never {@code null}.
     */
    private List<MetadataAttribute> identifyUploadedCertificateOrReject(Certificate certificate,
            ManuallyIssueCertificateRequestDto request) throws ConnectorException, NotFoundException {
        // The caller's finder omits the authority's connectorInterface (lazy) and the caller
        // holds no session — reload with the full adapter graph for adapter dispatch.
        Certificate certForAdapter = certificateRepository
                .findForPollingByUuid(certificate.getUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificate.getUuid()));
        RaProfile raProfile = certForAdapter.getRaProfile();
        // Validate the connector's identify-operation attributes against the schema — always, so a required
        // identify attribute is enforced even when the client sends none. Kept outside the connector try below,
        // so a platform-side schema rejection (ValidationException from the engine) is never reported as a
        // connector rejection.
        try {
            extendedAttributeService.mergeAndValidateIdentifyAttributes(raProfile, request.getIdentifyAttributes());
        } catch (ValidationException | AttributeException e) {
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Identify attributes rejected by schema: " + e.getMessage(), "");
            throw new ValidationException("Identify attributes rejected by schema: " + e.getMessage());
        }
        List<MetadataAttribute> identifiedMeta;
        try {
            identifiedMeta = adapterFactory
                    .forAuthority(raProfile.getAuthorityInstanceReference())
                    .identify(raProfile, request.getCertificate(),
                            request.getIdentifyAttributes() != null ? request.getIdentifyAttributes() : List.of());
        } catch (ValidationException e) {
            certificateEventHistoryService
                    .addEventHistory(certificate.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.FAILED,
                            "Manual upload rejected by connector identify: " + e.getMessage(), "");
            throw new ValidationException("Manual upload rejected by connector identify: " + e.getMessage());
        }
        // Persist only after the authority accepted the identification — a rejected upload attempt leaves no
        // write behind, and a later successful attempt's values replace the slot.
        try {
            attributeEngine
                    .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, certificate.getUuid())
                            .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                            .operation(AttributeOperation.CERTIFICATE_IDENTIFY)
                            .build(), request.getIdentifyAttributes());
        } catch (AttributeException e) {
            throw new ValidationException("Failed to persist identify attributes: " + e.getMessage());
        }
        return identifiedMeta;
    }

    private void pushFinalizedCertificateToAllLocations(Certificate certificate) {
        for (CertificateLocation cl : certificate.getLocations()) {
            try {
                locationInternalService.pushRequestedCertificateToLocationAction(cl.getId(), false);
            } catch (Exception e) {
                logger
                        .error("Failed to push manually-finalized certificate {} to location {}: {}",
                                certificate.getUuid(), cl.getId().getLocationUuid(), e.getMessage(), e);
            }
        }
    }

    @Override
    /**
     * Two-layer authorization, same shape as manuallyIssueCertificate above: the annotation gates RA profile use;
     * checkRevokePermissions gates the actual revocation authority on CERTIFICATE.
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void manuallyConfirmRevoke(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid) throws NotFoundException {
        certificateService.checkRevokePermissions();

        // The state-transition writes run in an explicit transaction with a pessimistic
        // row lock; destroyKey is a connector-side HTTP call and runs OUTSIDE the locked
        // transaction so a slow or unresponsive key connector does not hold a SELECT … FOR
        // UPDATE on the cert row for the duration of its call (which would block every
        // other operator action on the same cert). The lock is released as soon as the
        // REVOKED state and cleared pending-revoke fields are committed.
        UUID certUuid = UUID.fromString(certificateUuid);
        boolean destroyKey;
        UUID keyUuid;
        TransactionStatus tx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            Certificate cert = certificateRepository
                    .findAndLockWithAssociationsByUuid(certUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
            assertCertificateBelongsToRaProfile(cert, authorityUuid, raProfileUuid, "confirm revocation");
            if (cert.getState() != CertificateState.PENDING_REVOKE) {
                throw new ValidationException(
                        "Cannot confirm revocation: certificate is not in PENDING_REVOKE. Current state: %s. Certificate: %s"
                                .formatted(cert.getState().getLabel(), cert.toStringShort()));
            }

            applyPreservedRevokeAttributes(cert);

            destroyKey = Boolean.TRUE.equals(cert.getPendingRevokeDestroyKey());
            keyUuid = cert.getKey() != null ? cert.getKeyUuid() : null;
            cert.setPendingRevokeDestroyKey(null);
            pendingRevokeWriter.clear(cert.getUuid());
            stateMachine
                    .transition(cert, CertificateState.REVOKED, CertificateEvent.REVOKE,
                            "Revocation confirmed manually");
            transactionManager.commit(tx);
        } catch (NotFoundException | RuntimeException e) {
            transactionManager.rollback(tx);
            throw e;
        }

        // Slow connector calls outside the lock — failures here are logged but do not
        // affect the already-committed state transition.
        if (destroyKey && keyUuid != null) {
            destroyKeyBestEffort(certUuid, keyUuid);
        }
        eventProducer
                .produceMessage(
                        CertificateActionPerformedEventHandler.constructEventMessage(certUuid, ResourceAction.REVOKE));
        logger.info("Certificate {} revocation confirmed manually", certUuid);
    }

    /**
     * Re-apply the revoke-attributes captured when the cert entered PENDING_REVOKE so the cert detail reflects the
     * revocation parameters. Best-effort: a failure here does not block the state transition (the connector revoke
     * already succeeded upstream).
     */
    private void applyPreservedRevokeAttributes(Certificate cert) throws NotFoundException {
        if (cert.getPendingRevokeAttributes() == null || cert.getPendingRevokeAttributes().isEmpty()) {
            return;
        }
        RaProfile raProfile = cert.getRaProfile();
        try {
            attributeEngine
                    .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.CERTIFICATE, cert.getUuid())
                            .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                            .operation(AttributeOperation.CERTIFICATE_REVOKE)
                            .build(), cert.getPendingRevokeAttributes());
        } catch (AttributeException e) {
            logger
                    .warn("Failed to apply preserved revoke attributes on manual revoke confirm for cert {}: {}",
                            cert.getUuid(), e.getMessage(), e);
        }
    }

    private void destroyKeyBestEffort(UUID certUuid, UUID keyUuid) {
        try {
            logger.debug("Manual revoke confirm: destroying key for cert {}", certUuid);
            keyService.destroyKey(List.of(keyUuid.toString()));
        } catch (Exception e) {
            logger
                    .warn("Failed to destroy certificate key on manual revoke confirm for cert {}: {}", certUuid,
                            e.getMessage(), e);
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public CertificateDetail cancelPendingCertificateOperation(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, CancelPendingCertificateRequestDto request)
            throws NotFoundException {
        return cancelPending(authorityUuid, raProfileUuid, certificateUuid, request).certificate();
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public CancelConfirmation cancelPendingCertificateOperationWithConfirmation(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, CancelPendingCertificateRequestDto request)
            throws NotFoundException {
        return cancelPending(authorityUuid, raProfileUuid, certificateUuid, request).confirmation();
    }

    /** The certificate after a local cancel, and what the connector confirmed about the cancel. */
    private record CancelResult(CertificateDetail certificate, CancelConfirmation confirmation) {
    }

    private CancelResult cancelPending(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            String certificateUuid, CancelPendingCertificateRequestDto request) throws NotFoundException {
        Certificate cert = certificateRepository
                .findWithAssociationsByUuid(UUID.fromString(certificateUuid))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        assertCertificateBelongsToRaProfile(cert, authorityUuid, raProfileUuid, "cancel pending operation");

        CancelTarget target = determineCancelTarget(cert);
        String reason = request != null && request.getReason() != null ? request.getReason() : "";

        CancelConfirmation confirmation = invokeConnectorCancelOrThrow(cert, target);
        CertificateDetail result = commitLocalCancel(cert, target, reason);

        eventProducer
                .produceMessage(CertificateActionPerformedEventHandler
                        .constructEventMessage(cert.getUuid(), ResourceAction.UPDATE));
        logger
                .info("Pending {} for certificate {} cancelled (target state: {})", target.pendingOpLabel(),
                        cert.getUuid(), target.targetState());

        return new CancelResult(result, confirmation);
    }

    /**
     * Carries the per-state choices for {@link #cancelPendingCertificateOperation}: which connector cancel endpoint to
     * call, what local target state to transition the certificate to, which {@link CertificateEvent} kind to record,
     * and the human-readable label for log/event messages. {@code pendingOpLabel} is the single source of truth for
     * "issuance" / "revocation" — kept consistent across all log lines and event-log descriptions.
     */
    private record CancelTarget(boolean isCancelIssue, CertificateState targetState, CertificateEvent eventKind,
            String pendingOpLabel) {
    }

    private CancelTarget determineCancelTarget(Certificate cert) {
        if (cert.getState() == CertificateState.PENDING_ISSUE) {
            certificateService.checkIssuePermissions();
            return new CancelTarget(true, CertificateState.FAILED, CertificateEvent.ISSUE, "issuance");
        }
        if (cert.getState() == CertificateState.PENDING_REVOKE) {
            certificateService.checkRevokePermissions();
            return new CancelTarget(false, CertificateState.ISSUED, CertificateEvent.REVOKE, "revocation");
        }
        throw new ValidationException(
                "Cannot cancel: certificate is not in a pending state. Current state: %s. Certificate: %s"
                        .formatted(cert.getState().getLabel(), cert.toStringShort()));
    }

    /**
     * Connector cancel dispatch: resolves the authority's adapter and, when it exposes {@link AsyncOperationCapability}
     * (v3), uses the outcome-mapped {@code cancel} operation — {@code CANCELLED} proceeds, {@code NOT_TRACKED} is a
     * soft failure (proceed locally), {@code REFUSED_PAST_POINT_OF_NO_RETURN} is a hard refusal. Adapters without the
     * capability (v2) call the dedicated v2 cancel endpoints directly.
     *
     * <p>
     * Shared error contract (both paths):
     * <ul>
     * <li>Cancelled upstream (v2 {@code 204}, v3 {@code CANCELLED}) — proceed with local transition.</li>
     * <li>Operation not tracked (v2 {@code 404}, v3 {@code NOT_TRACKED}) — soft failure, proceed locally.</li>
     * <li>Refusal (v2 {@code 422}, v3 {@code REFUSED_PAST_POINT_OF_NO_RETURN}) → {@link ValidationException} — HARD
     * refusal, surface the upstream reason and abort the local cancel (cert stays in PENDING_*).</li>
     * <li>{@code 5xx} / network / timeout — infrastructure error, soft failure, proceed locally (the connector may
     * recover and we can reconcile via status).</li>
     * <li>{@code 3xx} redirect → {@code ConnectionServiceException} — the cancel is not confirmed: soft failure,
     * proceed locally.</li>
     * <li>Other {@code 4xx} (400, 401, 403) → {@link ConnectorClientException} — request was wrong or unauthorised. NOT
     * a soft failure: silently transitioning the cert state would be incorrect because the connector never cancelled
     * the upstream operation.</li>
     * <li>Any other {@link ConnectorException} subtype — defensive soft failure path so a future
     * {@code ConnectorXxxException} doesn't crash the cancel flow.</li>
     * </ul>
     * The list classifies only what the cancel request itself answers. A failure before the request is sent — loading
     * the connector, resolving the stored attributes and secrets that the request carries — is no answer of the
     * connector and is handled by {@link #cancelNotSent}.
     *
     * <p>
     * Throws {@link ValidationException} on hard refusal (422 or other 4xx). Returns normally on every soft-failure
     * path so the caller can proceed with the local transition.
     * </p>
     *
     * @return {@link CancelConfirmation#CANCELLED} when the connector cancelled the operation,
     * {@link CancelConfirmation#NOT_TRACKED} when it does not track it, and {@link CancelConfirmation#UNCONFIRMED} on
     * every other soft failure
     */
    private CancelConfirmation invokeConnectorCancelOrThrow(Certificate cert, CancelTarget target)
            throws NotFoundException {
        ConnectorCancel cancel;
        try {
            cancel = prepareConnectorCancel(cert, target);
        } catch (NotFoundException entityMissing) {
            // A local lookup failed — the certificate vanished on the adapter-graph reload, or the connector record is
            // missing. Both are local/configuration problems, not connector responses, so propagate unchanged.
            throw entityMissing;
        } catch (Exception notPrepared) {
            return cancelNotSent(cert, target, notPrepared);
        }
        try {
            return cancel.send();
        } catch (CancelNotSentException notSent) {
            return cancelNotSent(cert, target, notSent.reason());
        } catch (ValidationException upstreamRefused) {
            recordCancelFailure(cert, target, "Cancel rejected by authority: " + upstreamRefused.getMessage(),
                    "Authority refused to cancel pending " + target.pendingOpLabel() + ": "
                            + upstreamRefused.getMessage(),
                    upstreamRefused);
            throw new ValidationException("Authority refused to cancel the operation: " + upstreamRefused.getMessage());
        } catch (ConnectorEntityNotFoundException notTracked) {
            recordCancelSoftFailure(cert, target,
                    "Connector did not track this operation (404); proceeding with local cancel: "
                            + notTracked.getMessage(),
                    "Connector did not track the operation (404); proceeded with local cancel",
                    "Connector cancel returned 404 for cert {} — proceeding with local cancel: {}",
                    notTracked.getMessage(), notTracked);
            return CancelConfirmation.NOT_TRACKED;
        } catch (ConnectorClientException badRequest) {
            int status = badRequest.getHttpStatus().value();
            recordCancelFailure(cert, target, "Connector cancel rejected by " + status + ": " + badRequest.getMessage(),
                    "Connector cancel rejected with HTTP " + status + "; certificate stays in " + cert.getState(),
                    badRequest);
            throw new ValidationException("Connector cancel rejected (" + status + "): " + badRequest.getMessage());
        } catch (ConnectorServerException | ConnectorCommunicationException infra) {
            recordCancelSoftFailure(cert, target,
                    "Connector cancel call failed with infrastructure error (proceeding with local cancel): "
                            + infra.getMessage(),
                    "Connector cancel call failed (" + infra.getClass().getSimpleName()
                            + CANCEL_PROCEEDED_LOCALLY_SUFFIX,
                    "Connector cancel call failed for cert {} ({}: {}) — proceeding with local cancel",
                    infra.getClass().getSimpleName() + ": " + infra.getMessage(), infra);
            return CancelConfirmation.UNCONFIRMED;
        } catch (Exception unexpected) {
            // Defensive catch-all. Covers any ConnectorException subtype not handled above
            // (e.g. ConnectorProblemException or future additions) plus any unchecked
            // exception leaking from the connector client / API layer. We intentionally widen
            // to Exception rather than ConnectorException so a NPE / IllegalState from the
            // client stack does not silently propagate as an HTTP 500 to the caller —
            // cancel is a local-state operation and a connector hiccup should not strand
            // the cert in PENDING_*.
            recordCancelSoftFailure(cert, target,
                    "Connector cancel call failed (proceeding with local cancel): "
                            + safeMessage(unexpected, INTERNAL_ERROR),
                    "Connector cancel call failed (" + unexpected.getClass().getSimpleName()
                            + CANCEL_PROCEEDED_LOCALLY_SUFFIX,
                    "Connector cancel call failed for cert {} ({}: {}) — proceeding with local cancel",
                    unexpected.getClass().getSimpleName() + ": " + unexpected.getMessage(), unexpected);
            return CancelConfirmation.UNCONFIRMED;
        }
    }

    /** The cancel request to the connector, prepared and ready to be sent. */
    @FunctionalInterface
    private interface ConnectorCancel {
        CancelConfirmation send() throws ConnectorException;
    }

    /**
     * Resolves everything the cancel request needs before anything is sent: the certificate with its adapter graph, the
     * authority's adapter and, for v2, the connector and the request. The v3 adapter resolves its attributes when it is
     * called and reports a failure there as {@link CancelNotSentException}.
     */
    private ConnectorCancel prepareConnectorCancel(Certificate cert, CancelTarget target) throws NotFoundException {
        // The caller's finder omits the authority's connectorInterface (lazy) and this method holds no session —
        // reload with the full adapter graph for adapter dispatch, mirroring cancelInFlightAsyncIssueBestEffort.
        Certificate certForAdapter = certificateRepository
                .findForPollingByUuid(cert.getUuid())
                .orElseThrow(() -> new NotFoundException(Certificate.class, cert.getUuid()));
        AuthorityProviderAdapter adapter = adapterFactory
                .forAuthority(certForAdapter.getRaProfile().getAuthorityInstanceReference());
        if (adapter instanceof AsyncOperationCapability asyncCapable) {
            CertificateOperation operation = target.isCancelIssue()
                    ? CertificateOperation.ISSUE
                    : CertificateOperation.REVOKE;
            return () -> confirmationOf(cert, target, asyncCapable.cancel(certForAdapter, operation).outcome());
        }
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorService.getConnectorForApiClient(authority.getConnectorUuid());
        CertificateOperationCancelRequestDto cancelReq = assembleCancelRequest(cert, raProfile);
        return () -> {
            if (target.isCancelIssue()) {
                connectorApiFactory
                        .getCertificateApiClientV2(connectorDto)
                        .cancelIssueCertificate(connectorDto, authority.getAuthorityInstanceUuid(), cancelReq);
            } else {
                connectorApiFactory
                        .getCertificateApiClientV2(connectorDto)
                        .cancelRevokeCertificate(connectorDto, authority.getAuthorityInstanceUuid(), cancelReq);
            }
            return CancelConfirmation.CANCELLED;
        };
    }

    private CancelConfirmation confirmationOf(Certificate cert, CancelTarget target, CancelOutcome outcome) {
        if (outcome == CancelOutcome.REFUSED_PAST_POINT_OF_NO_RETURN) {
            // Routed through the ValidationException handler of the send — same hard-refusal recording and rethrow
            // as a v2 connector 422.
            throw new ValidationException("operation is past the point of no return");
        }
        if (outcome == CancelOutcome.NOT_TRACKED) {
            recordCancelSoftFailure(cert, target,
                    "Connector does not track this operation; proceeding with local cancel",
                    "Connector did not track the operation; proceeded with local cancel",
                    "Connector cancel reported operation not tracked for cert {} — proceeding with local cancel ({})",
                    "adapter outcome NOT_TRACKED", null);
            return CancelConfirmation.NOT_TRACKED;
        }
        return CancelConfirmation.CANCELLED;
    }

    /**
     * A cancel that failed before its request was sent carries no answer of the connector, so it is never a refusal nor
     * a report that the operation is not tracked. A request that the platform cannot build as stored (an invalid stored
     * reference, or a client error of a service it reads from) aborts the local cancel, as it did before the send was
     * told apart; every other failure proceeds locally, unconfirmed.
     */
    private CancelConfirmation cancelNotSent(Certificate cert, CancelTarget target, Exception cause) {
        String reason = safeMessage(cause, INTERNAL_ERROR);
        if (cause instanceof ValidationException || cause instanceof ConnectorClientException) {
            recordCancelFailure(cert, target, "Cancel request could not be prepared: " + reason,
                    "Cancel request for pending " + target.pendingOpLabel()
                            + " could not be prepared; certificate stays in " + cert.getState(),
                    cause);
            throw new ValidationException("The cancel request could not be prepared: " + reason);
        }
        recordCancelSoftFailure(cert, target,
                "Connector cancel could not be sent (proceeding with local cancel): " + reason,
                "Connector cancel could not be sent (" + cause.getClass().getSimpleName()
                        + CANCEL_PROCEEDED_LOCALLY_SUFFIX,
                "Connector cancel for cert {} could not be sent ({}) — proceeding with local cancel",
                cause.getClass().getSimpleName() + ": " + cause.getMessage(), cause);
        return CancelConfirmation.UNCONFIRMED;
    }

    private CertificateOperationCancelRequestDto assembleCancelRequest(Certificate cert, RaProfile raProfile) {
        CertificateOperationCancelRequestDto cancelReq = new CertificateOperationCancelRequestDto();
        try {
            cancelReq
                    .setRaProfileAttributes(attributeEngine
                            .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.RA_PROFILE, raProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .build()));
            cancelReq
                    .setMeta(attributeEngine
                            .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, cert.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .build()));
        } catch (Exception attrEx) {
            logger
                    .warn("Failed to assemble cancel request attributes for cert {}: {}", cert.getUuid(),
                            attrEx.getMessage(), attrEx);
        }
        return cancelReq;
    }

    private void recordCancelFailure(Certificate cert, CancelTarget target, String historyMsg, String eventLogMsg,
            Exception cause) {
        certificateEventHistoryService
                .addEventHistory(cert.getUuid(), target.eventKind(), CertificateEventStatus.FAILED, historyMsg, "");
        logger
                .warn("Cancel failed for cert {} ({}): {}", cert.getUuid(), target.pendingOpLabel(), cause.getMessage(),
                        cause);
        eventLogger
                .logEvent(Operation.CANCEL, OperationResult.FAILURE, null,
                        List.of(new ResourceObjectIdentity(cert.identityLabel(), cert.getUuid())), eventLogMsg);
    }

    private void recordCancelSoftFailure(Certificate cert, CancelTarget target, String historyMsg, String eventLogMsg,
            String logFormat, String logDetail, Exception cause) {
        certificateEventHistoryService
                .addEventHistory(cert.getUuid(), target.eventKind(), CertificateEventStatus.FAILED, historyMsg, "");
        logger.warn(logFormat, cert.getUuid(), logDetail, cause);
        eventLogger
                .logEvent(Operation.CANCEL, OperationResult.SUCCESS, null,
                        List.of(new ResourceObjectIdentity(cert.identityLabel(), cert.getUuid())), eventLogMsg);
    }

    /**
     * Local cancel transition. The connector call ran with no transaction held (the method is
     * {@code @Transactional(NOT_SUPPORTED)}); this brackets the cleanup writes — predecessor relation deletion + state
     * save — in an explicit transaction so they commit or roll back atomically. Mirrors {@code renewCertificate}.
     *
     * <p>
     * Cancel-issue terminates the certificate as {@code FAILED}; like the other failure paths in this class
     * ({@code handleFailedOrRejectedEvent}) it deletes predecessor relations to prevent dangling {@code PENDING}
     * relations on the predecessor — a renew/rekey predecessor would otherwise still link to a now-{@code FAILED}
     * successor.
     * </p>
     */
    private CertificateDetail commitLocalCancel(Certificate cert, CancelTarget target, String reason) {
        TransactionStatus cleanupTx = transactionManager.getTransaction(new DefaultTransactionDefinition());
        try {
            // Re-read the cert under the new transaction. The method runs as
            // @Transactional(NOT_SUPPORTED) and the connector cancel call between the initial
            // read at the top of cancelPendingCertificateOperation and this point holds no
            // database lock — a concurrent operator action (e.g. manuallyConfirmRevoke
            // committing REVOKED, manuallyIssueCertificate committing ISSUED) could have
            // transitioned the cert in the meantime. Without this re-read + state assertion
            // we would blindly overwrite a valid concurrent transition with the cancel's
            // target state, producing a state divergence between the platform and the
            // operator's intent. The expected pre-cancel state is recorded on the
            // CancelTarget (PENDING_ISSUE for cancel-issue, PENDING_REVOKE for cancel-revoke).
            CertificateState expectedPendingState = target.isCancelIssue()
                    ? CertificateState.PENDING_ISSUE
                    : CertificateState.PENDING_REVOKE;
            // findAndLockWithAssociationsByUuid issues SELECT ... FOR UPDATE inside this
            // transaction. A concurrent manuallyConfirmRevoke / manuallyIssueCertificate
            // attempting to update the same row blocks until this transaction commits or
            // rolls back, so the state assertion below cannot be defeated by an interleaving
            // commit between our reload and our save.
            Certificate fresh = certificateRepository
                    .findAndLockWithAssociationsByUuid(cert.getUuid())
                    .orElseThrow(
                            () -> new ValidationException("Certificate disappeared during cancel: " + cert.getUuid()));
            if (fresh.getState() != expectedPendingState) {
                throw new ValidationException("Cancel raced with another operation: certificate " + cert.getUuid()
                        + " is in state " + fresh.getState() + " (expected " + expectedPendingState
                        + "); refusing to overwrite. The connector cancel call may have completed"
                        + " upstream — verify and reconcile manually if needed.");
            }
            if (target.isCancelIssue()) {
                certificateRelationRepository.deleteAll(fresh.getPredecessorRelations());
                fresh.getPredecessorRelations().clear();
            } else {
                fresh.setPendingRevokeDestroyKey(null);
                pendingRevokeWriter.clear(fresh.getUuid());
            }
            // Cancelling a pending operation is a non-success outcome. Routing through the SM records
            // the audit with the transition row's status — FAILED for both PENDING_ISSUE→FAILED and
            // the PENDING_REVOKE→ISSUED restore — so a cancelled issue is no longer logged SUCCESS.
            String label = target.isCancelIssue() ? "Pending issue cancelled" : "Pending revocation cancelled";
            String auditMessage = reason.isEmpty() ? label : (label + ". Reason: " + reason);
            stateMachine.transition(fresh, target.targetState(), target.eventKind(), auditMessage);
            // Build the response DTO while the session is open so it reflects the committed
            // post-cancel state (the locked `fresh`, not the stale pre-cancel `cert`) and its lazy
            // associations resolve here rather than after the session closes.
            CertificateDetail dto = fresh.mapToDto();
            typeHandlerRegistry.declareSupportedOperations(dto);
            transactionManager.commit(cleanupTx);
            return dto;
        } catch (RuntimeException e) {
            transactionManager.rollback(cleanupTx);
            throw e;
        }
    }
}
