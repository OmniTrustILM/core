package com.otilm.core.service.scep.impl;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ScepException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scep.FailInfo;
import com.otilm.api.model.core.scep.MessageType;
import com.otilm.api.model.core.scep.PkiStatus;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRequestDto;
import com.otilm.core.aop.AuditOperationOverride;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.request.NonCompliantCertificateRequestException;
import com.otilm.core.certificate.request.RequestAttributePolicyViolationException;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository.RenewalBinding;
import com.otilm.core.intune.scepvalidation.IntuneConfigProperties;
import com.otilm.core.intune.scepvalidation.IntuneScepServiceClient;
import com.otilm.core.logging.LoggingHelper;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.model.request.Pkcs10CertificateRequest;
import com.otilm.core.provider.PlatformProvider;
import com.otilm.core.provider.key.PlatformPrivateKey;
import com.otilm.core.security.authz.ProtocolEndpoint;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.service.handler.key.KeyProviderAdapterFactory;
import com.otilm.core.service.protocol.ProtocolRaProfileAttributes;
import com.otilm.core.service.registration.RegistrationChallengeException;
import com.otilm.core.service.registration.RegistrationChallengeGate;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.service.registration.RegistrationIdentityMatcher;
import com.otilm.core.service.scep.ScepExternalService;
import com.otilm.core.service.scep.message.ScepRequest;
import com.otilm.core.service.scep.message.ScepResponse;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.CertificateEligibilityUtil;
import com.otilm.core.util.CertificateRequestUtils;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.CryptographyUtil;
import com.otilm.core.util.RandomUtil;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.Strings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Scope;
import org.springframework.context.annotation.ScopedProxyMode;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.NoTransactionException;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.interceptor.TransactionAspectSupport;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@Service
// init stores per-request state in fields, so each HTTP request gets an instance of its own.
@Scope(value = WebApplicationContext.SCOPE_REQUEST, proxyMode = ScopedProxyMode.TARGET_CLASS)
// noRollbackFor keeps Spring's default (no rollback on checked exceptions): SCEP surfaces
// these as protocol error responses rather than treating them as transaction failures.
@Transactional(noRollbackFor = {ScepException.class, NotFoundException.class})
public class ScepServiceImpl implements ScepExternalService {

    public static final String SCEP_URL_PREFIX = "/v1/protocols/scep";
    public static final String SCEP_OPERATION_GET_CA_CERT = "GetCACert";
    public static final String SCEP_OPERATION_GET_CA_CAPS = "GetCACaps";
    public static final String SCEP_OPERATION_PKI_OPERATION = "PKIOperation";

    private static final Logger logger = LoggerFactory.getLogger(ScepServiceImpl.class);
    private static final List<String> SCEP_CA_CAPABILITIES = List
            .of("POSTPKIOperation", "SHA-1", "SHA-256", "SHA-512", "DES3", "AES", "Renewal", "SCEPStandard");
    // The principle: reject only on evidence that the certificate itself is unusable. EnumSet is used
    // deliberately here and below: unlike Set.of it tolerates a null argument to contains().
    private static final Set<CertificateValidationStatus> NON_RENEWABLE_VALIDATION_STATUSES = EnumSet
            .of(CertificateValidationStatus.REVOKED, CertificateValidationStatus.EXPIRED,
                    CertificateValidationStatus.INVALID);
    // FAILED means the platform could not complete validation. A legacy PKCSReq can still use the enrollment gate.
    private static final Set<CertificateValidationStatus> INCONCLUSIVE_VALIDATION_STATUSES = EnumSet
            .of(CertificateValidationStatus.FAILED);

    private IntuneConfigProperties intuneConfigProperties;

    private List<X509Certificate> caCertificateChain = new ArrayList<>();
    private X509Certificate recipient;
    private boolean raProfileBased;
    private RaProfile raProfile;
    private List<RequestAttribute> issueAttributes;
    private ScepProfile scepProfile;
    private String pkiOperationProfilePassword;
    private RaProfileRepository raProfileRepository;
    private ScepProfileRepository scepProfileRepository;
    private ScepTransactionRepository scepTransactionRepository;
    private ScepRegistrationTrackingWriter scepRegistrationTrackingWriter;
    private X509CertificateRepository x509CertificateRepository;
    private CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository;
    private RegistrationChallengeStore registrationChallengeStore;
    private RegistrationChallengeGate registrationChallengeGate;
    private CertificateEventHistoryInternalService certificateEventHistoryService;
    private ClientOperationInternalService clientOperationService;
    private ClientOperationExternalService clientOperationExternalService;
    private CertificateInternalService certificateService;
    private CertificateValidationStatusPoller validationStatusPoller;
    private InventoryIssuerPathFinder issuerPathFinder;
    private CryptographicKeyInternalService cryptographicKeyService;
    private KeyProviderAdapterFactory keyProviderAdapterFactory;
    private AttributeEngine attributeEngine;
    private AuditOperationOverride auditOperationOverride;

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setIntuneConfigProperties(IntuneConfigProperties intuneConfigProperties) {
        this.intuneConfigProperties = intuneConfigProperties;
    }

    @Autowired
    public void setScepProfileRepository(ScepProfileRepository scepProfileRepository) {
        this.scepProfileRepository = scepProfileRepository;
    }

    @Autowired
    public void setScepTransactionRepository(ScepTransactionRepository scepTransactionRepository) {
        this.scepTransactionRepository = scepTransactionRepository;
    }

    @Autowired
    public void setScepRegistrationTrackingWriter(ScepRegistrationTrackingWriter scepRegistrationTrackingWriter) {
        this.scepRegistrationTrackingWriter = scepRegistrationTrackingWriter;
    }

    @Autowired
    public void setClientOperationService(ClientOperationInternalService clientOperationService) {
        this.clientOperationService = clientOperationService;
    }

    @Autowired
    public void setClientOperationExternalService(ClientOperationExternalService clientOperationExternalService) {
        this.clientOperationExternalService = clientOperationExternalService;
    }

    @Autowired
    public void setX509CertificateRepository(X509CertificateRepository x509CertificateRepository) {
        this.x509CertificateRepository = x509CertificateRepository;
    }

    @Autowired
    public void setRegistrationAuthorizationRepository(
            CertificateRegistrationAuthorizationRepository registrationAuthorizationRepository) {
        this.registrationAuthorizationRepository = registrationAuthorizationRepository;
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
    public void setCertificateEventHistoryService(
            CertificateEventHistoryInternalService certificateEventHistoryService) {
        this.certificateEventHistoryService = certificateEventHistoryService;
    }

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setValidationStatusPoller(CertificateValidationStatusPoller validationStatusPoller) {
        this.validationStatusPoller = validationStatusPoller;
    }

    @Autowired
    public void setIssuerPathFinder(InventoryIssuerPathFinder issuerPathFinder) {
        this.issuerPathFinder = issuerPathFinder;
    }

    @Autowired
    public void setCryptographicKeyInternalService(CryptographicKeyInternalService cryptographicKeyService) {
        this.cryptographicKeyService = cryptographicKeyService;
    }

    @Autowired
    public void setAuditOperationOverride(AuditOperationOverride auditOperationOverride) {
        this.auditOperationOverride = auditOperationOverride;
    }

    @Autowired
    public void setKeyProviderAdapterFactory(KeyProviderAdapterFactory keyProviderAdapterFactory) {
        this.keyProviderAdapterFactory = keyProviderAdapterFactory;
    }

    public void setRecipient(String certificateContent) {
        try {
            this.recipient = CertificateUtil.parseCertificate(certificateContent);
        } catch (CertificateException e) {
            // This should not occur
            throw new IllegalArgumentException("Error converting the certificate to x509 object");
        }
    }

    @Override
    @ProtocolEndpoint
    public ResponseEntity<Object> handleGet(String profileName, String operation, String message) throws ScepException {
        logger
                .debug("SCEP GET request received for profile: {}, operation: {}, message: {}", profileName, operation,
                        message);
        byte[] encoded = new byte[0];
        if (message != null) {
            encoded = message.getBytes();
        }
        return service(profileName, operation, encoded);
    }

    @Override
    @ProtocolEndpoint
    public ResponseEntity<Object> handlePost(String profileName, String operation, byte[] message)
            throws ScepException {
        if (logger.isDebugEnabled()) {
            logger
                    .debug("SCEP POST request received for profile: {}, operation: {}, message: {}", profileName,
                            operation, Base64.getEncoder().encodeToString(message));
        }
        return service(profileName, operation, message);
    }

    private ResponseEntity<Object> service(String profileName, String operation, byte[] message) throws ScepException {
        recordAuditOperation(queryAuditOperation(operation));
        init(profileName);
        validateProfile();
        logger.info("SCEP request received for profile: {}, operation: {}", profileName, operation);
        return switch (operation) {
            case SCEP_OPERATION_GET_CA_CERT -> getCaCerts();
            case SCEP_OPERATION_GET_CA_CAPS -> getCaCaps();
            case SCEP_OPERATION_PKI_OPERATION -> pkiOperation(message);
            default -> buildResponse(null,
                    buildFailedResponse(new ScepException("Unsupported Operation", FailInfo.BAD_REQUEST), null));
        };
    }

    /** The audit operation the query names, or {@code null} when the PKI message decides it. */
    private static Operation queryAuditOperation(String operation) {
        if (SCEP_OPERATION_GET_CA_CERT.equals(operation)) {
            return Operation.LIST_PROTOCOL_CERTIFICATES;
        }
        return SCEP_OPERATION_GET_CA_CAPS.equals(operation) ? Operation.SCEP_CA_CAPABILITIES : null;
    }

    /** Outside an HTTP request there is no audit record to hand the operation to. */
    private void recordAuditOperation(Operation operation) {
        if (RequestContextHolder.getRequestAttributes() != null) {
            auditOperationOverride.set(operation);
        }
    }

    private void init(String profileName) throws ScepException {
        this.raProfileBased = ServletUriComponentsBuilder
                .fromCurrentRequestUri()
                .build()
                .toUriString()
                .contains("/raProfile/");
        if (raProfileBased) {
            raProfile = raProfileRepository.findByName(profileName).orElse(null);
            if (raProfile == null) {
                return;
            }
            scepProfile = raProfile.getScepProfile();
            String attributesJson = raProfile.getProtocolAttribute() != null
                    ? raProfile.getProtocolAttribute().getScepIssueCertificateAttributes()
                    : null;
            issueAttributes = AttributeDefinitionUtils
                    .getClientAttributes(AttributeDefinitionUtils.deserialize(attributesJson, DataAttributeV2.class));
        } else {
            scepProfile = scepProfileRepository.findByName(profileName).orElse(null);
            if (scepProfile == null) {
                return;
            }
            raProfile = scepProfile.getRaProfile();
            UUID connectorUuid = ProtocolRaProfileAttributes.connectorUuid(raProfile);
            if (connectorUuid == null) {
                // No RA Profile, or one without a connector: the profile validation reports either.
                return;
            }

            issueAttributes = attributeEngine
                    .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(Resource.SCEP_PROFILE, scepProfile.getUuid())
                            .connector(connectorUuid)
                            .operation(AttributeOperation.CERTIFICATE_ISSUE)
                            .build());
        }
        LoggingHelper
                .putLogResourceInfo(Resource.SCEP_PROFILE, true, scepProfile.getUuid().toString(),
                        scepProfile.getName());

        Certificate scepCaCertificate = scepProfile.getCaCertificate();
        if (scepCaCertificate == null) {
            throw new ScepException("SCEP Profile does not have any associated CA certificate", FailInfo.BAD_REQUEST);
        }

        setRecipient(scepCaCertificate.getCertificateContent().getContent());
        try {
            this.caCertificateChain = loadCertificateChain(scepCaCertificate, true);
        } catch (NotFoundException e) {
            throw new ScepException("Failed to load certificate chain of SCEP profile CA certificate");
        }

        logger
                .debug("SCEP service initialized: isRaProfileBased: {}, raProfile: {}, scepProfile: {}", raProfileBased,
                        raProfile, scepProfile);
    }

    private void validateProfile() throws ScepException {
        validateScepProfile();
        validateRaProfile();
    }

    private void validateScepProfile() throws ScepException {
        if (scepProfile == null) {
            throw new ScepException("Requested SCEP Profile not found", FailInfo.BAD_REQUEST);
        }
        if (scepProfile.isEnabled() == null || Boolean.FALSE.equals(scepProfile.isEnabled())) {
            throw new ScepException("SCEP Profile is not enabled", FailInfo.BAD_REQUEST);
        }
        if (scepProfile.getCaCertificate() == null) {
            throw new ScepException("SCEP Profile does not have any associated CA certificate", FailInfo.BAD_REQUEST);
        }
        if (!CertificateEligibilityUtil
                .isCertificateScepCaCertAcceptable(scepProfile.getCaCertificate(), scepProfile.isIntuneEnabled())) {
            throw new ScepException("SCEP Profile does not have associated acceptable CA certificate",
                    FailInfo.BAD_REQUEST);
        }
        if (!raProfileBased && scepProfile.getRaProfile() == null) {
            throw new ScepException("SCEP Profile does not contain associated RA Profile", FailInfo.BAD_REQUEST);
        }
    }

    private void validateRaProfile() throws ScepException {
        if (raProfile == null) {
            throw new ScepException("Requested RA Profile not found", FailInfo.BAD_REQUEST);
        }
        if (raProfile.getEnabled() == null || Boolean.FALSE.equals(raProfile.getEnabled())) {
            throw new ScepException("RA Profile is not enabled", FailInfo.BAD_REQUEST);
        }
        if (raProfileBased && raProfile.getScepProfile() == null) {
            throw new ScepException("RA Profile does not contain associated SCEP Profile", FailInfo.BAD_REQUEST);
        }
        if (!raProfileBased && ProtocolRaProfileAttributes.connectorUuid(raProfile) == null) {
            throw new ScepException("RA Profile does not have an authority with a connector", FailInfo.BAD_REQUEST);
        }
    }

    private ResponseEntity<Object> getCaCerts() {
        byte[] encoded;
        try {
            if (caCertificateChain.size() > 1) {
                logger.debug("Certificate chain is more than one, returning CA-RA certificate");
                CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
                generator.addCertificates(new JcaCertStore(caCertificateChain));
                encoded = generator.generate(new CMSProcessableByteArray(new byte[0])).getEncoded();
                return getResponseEntity(encoded, "application/x-x509-ca-ra-cert", encoded.length);
            } else {
                logger.debug("Certificate chain is one, returning CA certificate");
                encoded = recipient.getEncoded();
                return getResponseEntity(encoded, "application/x-x509-ca-cert", encoded.length);
            }
        } catch (CertificateException | CMSException | IOException e) {
            // This should not happen
            throw new IllegalArgumentException("Error converting the certificate to x509 object");
        }
    }

    private ResponseEntity<Object> getCaCaps() {
        logger.debug("Returning CA capabilities");
        return getResponseEntity(String.join(System.lineSeparator(), SCEP_CA_CAPABILITIES), "text/plain", null);
    }

    private ResponseEntity<Object> getResponseEntity(Object body, String contentType, Integer contentLength) {
        HttpHeaders responseHeaders = new HttpHeaders();
        responseHeaders.set("Content-Type", contentType);
        if (contentLength != null) {
            responseHeaders.set("Content-Length", String.valueOf(contentLength));
        }
        return new ResponseEntity<>(body, responseHeaders, HttpStatus.OK);
    }

    private ResponseEntity<Object> pkiOperation(byte[] body) throws ScepException {
        ScepRequest scepRequest = null;
        try {
            // Parsing the request belongs inside the guard: the body is attacker-supplied DER and
            // BouncyCastle reports malformed structures with unchecked exceptions.
            scepRequest = new ScepRequest(body);
            return processPkiOperation(scepRequest);
        } catch (Exception e) {
            // Any failure here would otherwise escape to the generic error handler and leave the client with a
            // JSON body it cannot parse — including the checked ScepException that response building raises
            // when signing fails. Answer with a SCEP FAILURE instead, so the endpoint responds in
            // application/x-pki-message. The failInfoText is generic on purpose: internal exception messages
            // are not shaped for the wire.
            if (scepRequest == null) {
                // The message did not parse, so there is no transaction id or nonce to echo and no SCEP
                // response can be formed. Surface it as a protocol-level error instead.
                logger.error("Failed to parse the SCEP PKIOperation request", e);
                throw e instanceof ScepException scepException
                        ? scepException
                        : new ScepException("Failed to parse the SCEP request", FailInfo.BAD_REQUEST);
            }
            String transactionId = scepRequest.getTransactionId();
            logger.error("Unexpected failure while processing SCEP PKIOperation: transactionId={}", transactionId, e);
            // Discard whatever the failed attempt wrote before answering.
            markCurrentTransactionRollbackOnly();
            try {
                return buildResponse(scepRequest, buildFailedResponse(
                        new ScepException("SCEP request processing failed", FailInfo.BAD_REQUEST), transactionId));
            } catch (Exception failureResponseError) { // NOSONAR - the fallback must not itself escape
                // Building the failure needs the profile's CA key through the token connector; when that is
                // what broke, no SCEP message can be produced at all. Answer with a bare status rather than
                // a JSON body the client cannot parse.
                logger.error("Failed to build the SCEP failure response", failureResponseError);
                return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
            }
        } finally {
            pkiOperationProfilePassword = null;
        }
    }

    /**
     * Rolls back the work of a failed PKIOperation without discarding the failure response: a locally set rollback-only
     * flag makes Spring roll the transaction back at the boundary and still return this method's value. A flag already
     * set by a nested transactional collaborator is global, and that commit fails with
     * {@code UnexpectedRollbackException} regardless — guaranteeing the protocol format for a failure raised inside a
     * nested transaction needs the boundary to sit outside the transaction.
     */
    private void markCurrentTransactionRollbackOnly() {
        try {
            TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
        } catch (NoTransactionException e) {
            // No active transaction (e.g. a unit test driving the service directly) — nothing to roll back.
            logger.debug("No active transaction to roll back for the failed SCEP request");
        }
    }

    private ResponseEntity<Object> processPkiOperation(ScepRequest scepRequest) throws ScepException {
        logger.debug("Processing SCEP request: transactionId={}", scepRequest.getTransactionId());
        if (MessageType.PKCS_REQ.equals(scepRequest.getMessageType())) {
            recordAuditOperation(enrollmentOperation(registrationMode()));
        } else if (MessageType.CERT_POLL.equals(scepRequest.getMessageType())) {
            recordAuditOperation(Operation.SCEP_CERTIFICATE_POLL);
        }

        AuthenticatedPasswordPoll authenticatedPoll;
        try {
            authenticatedPoll = decryptRequestData(scepRequest);
        } catch (ScepException | CMSException e) {
            // ScepException covers the undecryptable cases decryptData rejects itself (e.g. a password
            // recipient with no challenge password configured); answering here keeps the response in the
            // SCEP format instead of letting it reach the generic JSON error handler.
            ScepException failure;
            if (e instanceof ScepException scepException) {
                failure = scepException;
            } else {
                // The CMS detail stays in the log: failInfoText is read by an unauthenticated client and
                // parsing internals are not shaped for the wire.
                logger.error("Failed to decrypt the SCEP request: transactionId={}", scepRequest.getTransactionId(), e);
                failure = new ScepException("Unable to decrypt the request data", FailInfo.BAD_REQUEST);
            }
            return buildResponse(scepRequest, buildFailedResponse(failure, scepRequest.getTransactionId()));
        }

        IntuneScepServiceClient intuneClient = scepProfile.isIntuneEnabled()
                ? buildIntuneClient(getIntuneConfiguration())
                : null;

        ScepResponse response;
        try {
            response = authenticatedPoll == null
                    ? authenticatedResponse(scepRequest, intuneClient)
                    : answerAuthenticatedPoll(scepRequest, intuneClient, authenticatedPoll);
        } catch (ScepException e) {
            response = buildFailedResponse(e, scepRequest.getTransactionId());
        }
        return buildResponse(scepRequest, response);
    }

    private ScepResponse authenticatedResponse(ScepRequest request, IntuneScepServiceClient intuneClient)
            throws ScepException {
        ScepTransaction renewal = getRenewalTransaction(request.getTransactionId(), requestSignerFingerprint(request));
        if (renewal != null) {
            if (isEnrollment(request)) {
                recordAuditOperation(Operation.SCEP_TRANSACTION_CHECK);
            }
            return answerRenewal(request, intuneClient, renewal);
        }
        Certificate matchedRegistration = null;
        if (isEnrollment(request)) {
            Certificate predecessor = authenticateRenewal(request);
            if (!registrationMode()) {
                validateChallengePassword(request.getChallengePassword(), predecessor != null);
            }
            verifyProofOfPossession(request);
            if (predecessor != null) {
                try {
                    return submitRenewal(request, intuneClient, predecessor);
                } catch (ScepException e) {
                    return enrollmentFailureResponse(request, intuneClient, e);
                }
            }
            if (registrationMode()) {
                matchedRegistration = matchRegistration(request);
            }
        }
        return resolveResponse(request, intuneClient, matchedRegistration);
    }

    private static boolean isEnrollment(ScepRequest request) {
        return request.getMessageType() == MessageType.PKCS_REQ || request.getMessageType() == MessageType.RENEWAL_REQ;
    }

    private AuthenticatedPasswordPoll decryptRequestData(ScepRequest request) throws ScepException, CMSException {
        CryptographicKey key = scepProfile.getCaCertificate().getKey();
        CryptographicKeyItem item = cryptographicKeyService.getKeyItemFromKey(key, KeyType.PRIVATE_KEY);
        PlatformPrivateKey privateKey = getPlatformPrivateKey(item);
        PlatformProvider provider = PlatformProvider
                .getInstance(scepProfile.getName(), true, keyProviderAdapterFactory);

        // Only a CertPoll to a CA that cannot do key transport can use a previously accepted password to
        // open the incoming envelope. Other requests still use the current profile configuration.
        ScepTransaction transaction = item.getKeyAlgorithm() != KeyAlgorithm.RSA
                && request.getMessageType() == MessageType.CERT_POLL ? authenticatePasswordPoll(request) : null;
        String password = transaction == null
                ? scepProfile.getChallengePassword()
                : trackedEnvelopePassword(request, transaction);
        request.decryptData(privateKey, provider, item.getKeyAlgorithm(), password);
        if (transaction == null) {
            pkiOperationProfilePassword = password;
            return null;
        }
        return new AuthenticatedPasswordPoll(transaction, password);
    }

    private ScepTransaction authenticatePasswordPoll(ScepRequest request) throws ScepException {
        String transactionId = request.getTransactionId();
        ScepTransaction renewal = getRenewalTransaction(transactionId, requestSignerFingerprint(request));
        ScepTransaction transaction = renewal != null ? renewal : getTransaction(transactionId);
        if (transaction == null
                || transaction.getDeliveryChallengeSource() != ProtocolChallengeSource.PROTOCOL_DEFAULT) {
            return null;
        }
        if (renewal != null) {
            requireRenewalBinding(request, renewal);
        } else {
            requireLegacyBinding(request, transaction);
        }
        return transaction;
    }

    private ScepResponse answerAuthenticatedPoll(ScepRequest request, IntuneScepServiceClient intuneClient,
            AuthenticatedPasswordPoll poll) throws ScepException {
        ScepTransaction transaction = poll.transaction;
        if (Boolean.TRUE.equals(transaction.getRenewal())) {
            return answerBoundRenewal(request, intuneClient, transaction, poll.password);
        }
        recordAuditOperation(Operation.SCEP_TRANSACTION_CHECK);
        return existingTransactionResponse(request, transaction, poll.password);
    }

    private static final class AuthenticatedPasswordPoll {
        private final ScepTransaction transaction;
        private final String password;

        private AuthenticatedPasswordPoll(ScepTransaction transaction, String password) {
            this.transaction = transaction;
            this.password = password;
        }
    }

    private PlatformPrivateKey getPlatformPrivateKey(CryptographicKeyItem item) throws ScepException {
        try {
            return new PlatformPrivateKey(cryptographicKeyService.getKeyItemModel(item.getUuid()));
        } catch (NotFoundException e) {
            throw new ScepException("The SCEP certificate's private key or connector was not found.", e,
                    FailInfo.BAD_REQUEST);
        }
    }

    /** Produces the response body for a request that has been decrypted and, where applicable, authenticated. */
    private ScepResponse resolveResponse(ScepRequest scepRequest, IntuneScepServiceClient intuneClient,
            Certificate matchedRegistration) throws ScepException {
        ScepTransaction transaction = getTransaction(scepRequest.getTransactionId());
        if (transaction != null) {
            recordAuditOperation(Operation.SCEP_TRANSACTION_CHECK);
            // The registration was matched on identity alone, so anything but a verified retry is refused like an
            // unknown identity: answering it would let a known transaction ID reveal registered identities.
            if (matchedRegistration != null && !isVerifiedRetry(scepRequest, matchedRegistration, transaction)) {
                return buildFailedResponse(new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK),
                        scepRequest.getTransactionId());
            }
            requireLegacyBinding(scepRequest, transaction);
            return existingTransactionResponse(scepRequest, transaction, null);
        }
        if (scepRequest.getMessageType().equals(MessageType.PKCS_REQ)) {
            return enrollmentResponse(scepRequest, intuneClient, matchedRegistration);
        }
        if (scepRequest.getMessageType().equals(MessageType.CERT_POLL)) {
            if (scepTransactionRepository
                    .existsByTransactionIdAndScepProfileAndRenewalIsTrue(scepRequest.getTransactionId(), scepProfile)) {
                return buildFailedResponse(renewalBindingFailure(), scepRequest.getTransactionId());
            }
            return pollCertificate(scepRequest, intuneClient);
        }
        return buildFailedResponse(new ScepException("Unsupported Operation. The requested operation is not supported",
                FailInfo.BAD_REQUEST), scepRequest.getTransactionId());
    }

    private ScepResponse existingTransactionResponse(ScepRequest request, ScepTransaction transaction,
            String authenticatedPollPassword) throws ScepException {
        ScepResponse response;
        try {
            response = answerTrackedTransaction(transaction);
        } catch (ScepException e) {
            return buildFailedResponse(new ScepException("Error while formatting certificate", FailInfo.BAD_REQUEST),
                    request.getTransactionId());
        } catch (NotFoundException e) {
            return buildFailedResponse(new ScepException("Transaction certificate not found", FailInfo.BAD_REQUEST),
                    request.getTransactionId());
        }
        setTrackedResponseChallenge(request, transaction, response, authenticatedPollPassword);
        return response;
    }

    private void requireLegacyBinding(ScepRequest request, ScepTransaction transaction) throws ScepException {
        String fingerprint = transaction.getLegacySignerKeyFingerprint();
        if (fingerprint == null && transaction.getDeliveryChallengeSource() == null) {
            return;
        }
        if (!requestSignerKeyFingerprint(request).equals(fingerprint)) {
            throw new ScepException("The request does not match the certificate transaction",
                    FailInfo.BAD_MESSAGE_CHECK);
        }
        verifyRequestSignature(request);
    }

    private ScepResponse enrollmentResponse(ScepRequest scepRequest, IntuneScepServiceClient intuneClient,
            Certificate matchedRegistration) {
        recordAuditOperation(enrollmentOperation(matchedRegistration != null));
        try {
            // Reject before issuing when the response could never be delivered, so the platform
            // does not commit a certificate the client can never retrieve (RFC 8894 §3.2.2).
            String envelopePassword = verifyResponseEnvelopable(scepRequest);
            String signerKeyFingerprint;
            if (envelopePassword == null) {
                signerKeyFingerprint = null;
            } else {
                if (scepRequest.getTransactionId() == null || scepRequest.getTransactionId().isBlank()) {
                    throw new ScepException("A transaction ID is required", FailInfo.BAD_REQUEST);
                }
                verifyRequestSignature(scepRequest);
                signerKeyFingerprint = requestSignerKeyFingerprint(scepRequest);
            }
            try {
                requireEnrollable(matchedRegistration);
            } catch (ScepException e) {
                // answered here, as the refusal concerns no request that Intune would have validated
                return buildFailedResponse(e, scepRequest.getTransactionId());
            }
            if (matchedRegistration != null) {
                return completeRegistration(scepRequest, matchedRegistration, signerKeyFingerprint);
            }
            CertificateProtocolInfo protocol = CertificateProtocolInfo.Scep(scepProfile.getUuid());
            AtomicReference<UUID> storedTransactionUuid = signerKeyFingerprint == null ? null : new AtomicReference<>();
            if (storedTransactionUuid != null) {
                String ciphertext = encryptDeliveryChallenge(envelopePassword);
                protocol
                        .setOnStored(certificateUuid -> storedTransactionUuid
                                .set(scepRegistrationTrackingWriter
                                        .recordSharedPasswordPollMapping(scepRequest.getTransactionId(),
                                                certificateUuid, scepProfile.getUuid(), signerKeyFingerprint,
                                                ciphertext)));
            }
            if (issuesWithoutApproval()) {
                ScepResponse response = issueCertificate(scepRequest, intuneClient, protocol, storedTransactionUuid);
                if (response.getPkiStatus() == PkiStatus.SUCCESS) {
                    response.setChallengePassword(envelopePassword);
                }
                return response;
            }
            return generateCsr(scepRequest, intuneClient, protocol);
        } catch (ScepException e) {
            return enrollmentFailureResponse(scepRequest, intuneClient, e);
        }
    }

    private ScepResponse enrollmentFailureResponse(ScepRequest request, IntuneScepServiceClient intuneClient,
            ScepException failure) {
        if (scepProfile.isIntuneEnabled()) {
            // Intune uses a vendor-specific 32-bit error code.
            FailInfo failInfo = failure.getFailInfo() != null ? failure.getFailInfo() : FailInfo.BAD_REQUEST;
            String detail = failure.getMessage() != null ? failure.getMessage() : failure.getClass().getSimpleName();
            sendIntuneFailureMessage(intuneClient, request, 0x20000000L + failInfo.getValue(),
                    detail.substring(0, Math.min(detail.length(), 255)));
        }
        return buildFailedResponse(failure, request.getTransactionId());
    }

    private ScepResponse submitRenewal(ScepRequest request, IntuneScepServiceClient intuneClient,
            Certificate predecessor) throws ScepException {
        String transactionId = request.getTransactionId();
        if (transactionId == null || transactionId.isBlank()) {
            throw renewalBindingFailure();
        }
        String envelopePassword = verifyResponseEnvelopable(request);
        if (intuneClient != null) {
            validateIntuneRequest(intuneClient, request);
        }

        try {
            byte[] csr = request.getPkcs10Request().getEncoded();
            String csrFingerprint = CertificateUtil.getThumbprint(csr);
            CertificateProtocolInfo protocol = CertificateProtocolInfo.Scep(scepProfile.getUuid());
            protocol.setManualApprovalRequired(!issuesWithoutApproval());
            ProtocolChallengeSource source = deliveryChallengeSource(envelopePassword);
            String ciphertext = source == ProtocolChallengeSource.PROTOCOL_DEFAULT
                    ? encryptDeliveryChallenge(envelopePassword)
                    : null;
            protocol.setRegistrationChallengeRequired(source == ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
            UUID raProfileUuid = raProfile.getUuid();
            UUID authorityUuid = raProfile.getAuthorityInstanceReferenceUuid();
            UUID authorityRevision = raProfile.getAuthorityBindingRevision();
            protocol.setScepRenewalAuthorityRevision(authorityRevision);
            // The mapping commits with the successor, before Core publishes its action. A competing transaction
            // cannot store a second successor, and a compliance refusal can still be polled.
            protocol.setOnStored(successorUuid -> {
                // Core already holds the RA profile lock. A move away and back can leave the same authority UUID.
                if (!raProfileRepository.hasAuthorityBinding(raProfileUuid, authorityUuid, authorityRevision)) {
                    throw new ValidationException("The SCEP renewal authority binding changed during submission.");
                }
                RenewalBinding binding = new RenewalBinding(transactionId, successorUuid, scepProfile.getUuid(),
                        raProfileUuid, authorityUuid, predecessor.getFingerprint(), csrFingerprint);
                scepRegistrationTrackingWriter.bindRenewal(binding, source, ciphertext);
            });
            queueRenewal(request, predecessor, protocol, csr);
        } catch (Exception e) {
            ScepTransaction bound = getRenewalTransaction(transactionId, predecessor.getFingerprint());
            if (bound != null) {
                // A competing request won the binding, or Core may already have published this successor's action.
                // Inspect the durable outcome under the same authorization as a repeat or poll.
                return answerRenewal(request, intuneClient, bound);
            }
            logger
                    .warn("SCEP renewal of certificate {} could not be submitted ({})", predecessor.getUuid(),
                            e.getClass().getSimpleName());
            FailInfo failInfo = e instanceof RegistrationChallengeException
                    ? FailInfo.BAD_MESSAGE_CHECK
                    : FailInfo.BAD_REQUEST;
            throw new ScepException("Unable to submit certificate renewal", failInfo);
        }
        return answerRenewal(request, intuneClient, getRenewalTransaction(transactionId, predecessor.getFingerprint()));
    }

    private void queueRenewal(ScepRequest request, Certificate predecessor, CertificateProtocolInfo protocol,
            byte[] csr) throws NotFoundException, CertificateException, CertificateOperationException,
            CertificateRequestException, ConnectorException, AttributeException, NoSuchAlgorithmException,
            InvalidKeySpecException, InvalidKeyException, IOException {
        boolean sameKey = Arrays
                .equals(request.getSignerCertificate().getPublicKey().getEncoded(),
                        CryptographyUtil
                                .decodePublicKey(request.getPkcs10Request().getSubjectPublicKeyInfo())
                                .getEncoded());
        var authorityUuid = raProfile.getAuthorityInstanceReference().getSecuredParentUuid();
        var profileUuid = raProfile.getSecuredUuid();
        String predecessorUuid = predecessor.getUuid().toString();
        String encodedCsr = Base64.getEncoder().encodeToString(csr);
        String authorizationSecret = request.getChallengePassword();
        Consumer<UUID> beforeDispatch = protocol.isRegistrationChallengeRequired()
                ? this::requireRenewalDeliveryAuthorization
                : null;
        if (sameKey) {
            recordAuditOperation(Operation.RENEW);
            ClientCertificateRenewRequestDto renewal = new ClientCertificateRenewRequestDto();
            renewal.setRequest(encodedCsr);
            renewal.setFormat(CertificateRequestFormat.PKCS10);
            renewal.setAuthorizationSecret(authorizationSecret);
            clientOperationService
                    .renewCertificate(authorityUuid, profileUuid, predecessorUuid, renewal, protocol, beforeDispatch);
        } else {
            recordAuditOperation(Operation.REKEY);
            ClientCertificateRekeyRequestDto rekey = new ClientCertificateRekeyRequestDto();
            rekey.setRequest(encodedCsr);
            rekey.setFormat(CertificateRequestFormat.PKCS10);
            rekey.setAuthorizationSecret(authorizationSecret);
            clientOperationService
                    .rekeyCertificate(authorityUuid, profileUuid, predecessorUuid, rekey, protocol, beforeDispatch);
        }
    }

    private void requireRenewalDeliveryAuthorization(UUID successorUuid) {
        if (registrationAuthorizationRepository
                .findByCertificateUuid(successorUuid)
                .filter(authorization -> authorization.getState() == RegistrationState.ACTIVE)
                .isEmpty()) {
            throw new ValidationException("The SCEP renewal has no active registration challenge for delivery.");
        }
    }

    private ScepResponse answerRenewal(ScepRequest request, IntuneScepServiceClient intuneClient, ScepTransaction bound)
            throws ScepException {
        requireRenewalBinding(request, bound);
        return answerBoundRenewal(request, intuneClient, bound, null);
    }

    private ScepResponse answerBoundRenewal(ScepRequest request, IntuneScepServiceClient intuneClient,
            ScepTransaction bound, String authenticatedPollPassword) throws ScepException {
        try {
            ScepResponse response = answerTrackedTransaction(bound);
            setTrackedResponseChallenge(request, bound, response, authenticatedPollPassword);
            if (intuneClient != null && response.getPkiStatus() == PkiStatus.SUCCESS) {
                Certificate issued = bound.getCertificate();
                sendIntuneSuccessNotification(intuneClient, request,
                        parseResponseCertificate(issued.getCertificateContent().getContent()),
                        issued.getCertificateRequest().getContent());
            }
            return response;
        } catch (NotFoundException e) {
            throw new ScepException("Transaction certificate not found", FailInfo.BAD_REQUEST);
        }
    }

    private void requireRenewalBinding(ScepRequest request, ScepTransaction bound) throws ScepException {
        if (bound == null || !bound.getRenewalRaProfileUuid().equals(raProfile.getUuid())
                || !bound.getRenewalAuthorityUuid().equals(raProfile.getAuthorityInstanceReferenceUuid())) {
            throw renewalBindingFailure();
        }
        try {
            // CertPoll carries the transaction ID and the original signer, but no CSR.
            if (!bound
                    .getRenewalSignerFingerprint()
                    .equals(CertificateUtil.getThumbprint(request.getSignerCertificate()))
                    || (isEnrollment(request) && !bound
                            .getRenewalRequestFingerprint()
                            .equals(CertificateUtil.getThumbprint(request.getPkcs10Request().getEncoded())))) {
                throw renewalBindingFailure();
            }
        } catch (IOException | CertificateEncodingException | NoSuchAlgorithmException e) {
            throw renewalBindingFailure();
        }
        verifyRequestSignature(request);
        if (isEnrollment(request)) {
            verifyProofOfPossession(request);
            if (!registrationMode()) {
                validateChallengePassword(request.getChallengePassword(), true);
            }
        }
    }

    private static ScepException renewalBindingFailure() {
        return new ScepException("The request does not match the certificate renewal transaction",
                FailInfo.BAD_MESSAGE_CHECK);
    }

    /** An enrolment issues at once when it completes a registration or its profile needs no manual approval. */
    private Operation enrollmentOperation(boolean completesRegistration) {
        return completesRegistration || issuesWithoutApproval() ? Operation.ISSUE : Operation.REQUEST;
    }

    // Manual approval for the SCEP clients are configured in the SCEP Profile.
    // If the SCEP Profile has the manual approval set to true, only the CSR will be generated
    private boolean issuesWithoutApproval() {
        return scepProfile.getRequireManualApproval() != null && !scepProfile.getRequireManualApproval();
    }

    private ScepResponse buildFailedResponse(ScepException scepException, String transactionId) {
        ScepResponse scepResponse = new ScepResponse();
        scepResponse.setPkiStatus(PkiStatus.FAILURE);
        // Not every ScepException constructor sets a failInfo, and the response attributes require one.
        scepResponse
                .setFailInfo(scepException.getFailInfo() != null ? scepException.getFailInfo() : FailInfo.BAD_REQUEST);
        scepResponse.setFailInfoText(scepException.getMessage());
        if (transactionId != null) {
            scepResponse.setTransactionId(transactionId);
        }

        logger
                .debug("SCEP request failed: {}, failInfo={}, cause={}, transactionId={}, scepProfile={}, raProfile={}",
                        scepException.getMessage(), scepException.getFailInfo(),
                        scepException.getCause() != null ? scepException.getCause().getMessage() : null, transactionId,
                        this.scepProfile.getName(), this.raProfileBased ? this.raProfile.getName() : null);

        return scepResponse;
    }

    private ResponseEntity<Object> buildResponse(ScepRequest scepRequest, ScepResponse scepResponse)
            throws ScepException {
        prepareMessage(scepRequest, scepResponse);
        CryptographicKey key = scepProfile.getCaCertificate().getKey();
        PlatformProvider provider = PlatformProvider
                .getInstance(scepProfile.getName(), true, keyProviderAdapterFactory);
        CryptographicKeyItem item = cryptographicKeyService.getKeyItemFromKey(key, KeyType.PRIVATE_KEY);
        PlatformPrivateKey privateKey = getPlatformPrivateKey(item);
        try {
            scepResponse
                    .setSigningAttributes(CertificateUtil
                            .getX509Certificate(scepProfile.getCaCertificate().getCertificateContent().getContent()),
                            privateKey, provider

                    );
        } catch (CertificateException e) {
            throw new ScepException("Unable to set certificate for signing SCEP response", e, FailInfo.BAD_REQUEST);
        }
        scepResponse.generate();
        byte[] responseBody;
        try {
            responseBody = scepResponse.getSignedResponseData().getEncoded();
        } catch (IOException e) {
            throw new ScepException("Error generating SCEP response", e, FailInfo.BAD_REQUEST);
        }
        return getResponseEntity(responseBody, "application/x-pki-message", responseBody.length);
    }

    // Checked before any submission: a refusal raised inside one that joins this transaction would roll it back, and
    // the client would get no SCEP answer.
    private void requireEnrollable(Certificate matchedRegistration) throws ScepException {
        CertificateType type = matchedRegistration != null ? matchedRegistration.getCertificateType() : null;
        try {
            clientOperationService.requireEnrollmentSupport(type, CertificateProtocol.SCEP);
        } catch (UnsupportedCertificateTypeException e) {
            throw new ScepException(e.getMessage(), e, FailInfo.BAD_REQUEST); // platform-authored, safe
        }
    }

    private ScepResponse issueCertificate(ScepRequest scepRequest, IntuneScepServiceClient intuneClient,
            CertificateProtocolInfo protocol, AtomicReference<UUID> storedTransactionUuid) throws ScepException {
        if (scepProfile.isIntuneEnabled()) {
            validateIntuneRequest(intuneClient, scepRequest);
        }
        ClientCertificateIssueRequestDto requestDto = new ClientCertificateIssueRequestDto();
        try {
            requestDto.setRequest(new String(Base64.getEncoder().encode(scepRequest.getPkcs10Request().getEncoded())));
            requestDto.setFormat(CertificateRequestFormat.PKCS10);
            requestDto.setAttributes(issueAttributes);
        } catch (IOException e) {
            throw new ScepException("Unable to decode PKCS#10 request", e, FailInfo.BAD_REQUEST);
        }
        ClientCertificateDataResponseDto response;
        try {
            response = clientOperationService
                    .issueCertificate(raProfile.getAuthorityInstanceReference().getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), requestDto, protocol);
        } catch (RequestAttributePolicyViolationException | UnsupportedCertificateTypeException e) {
            throw new ScepException(e.getMessage(), e, FailInfo.BAD_REQUEST); // platform-authored, safe
        } catch (CertificateException | NotFoundException | CertificateOperationException e) {
            throw new ScepException("Unable to issue certificate", e, FailInfo.BAD_REQUEST);
        } catch (NoSuchAlgorithmException e) {
            throw new ScepException("Wrong algorithm to issue certificate", e, FailInfo.BAD_ALG);
        } catch (IOException | CertificateRequestException e) {
            throw new ScepException("Unable to issue certificate. Error parsing CSR.", e, FailInfo.BAD_REQUEST);
        } catch (InvalidKeyException e) {
            throw new ScepException("Unable to issue certificate. Invalid key", e, FailInfo.BAD_REQUEST);
        } catch (RuntimeException e) {
            UUID transactionUuid = storedTransactionUuid == null ? null : storedTransactionUuid.get();
            if (transactionUuid == null) {
                throw e;
            }
            // The publish may have reached the broker even if Core could not record the failure.
            try {
                scepRegistrationTrackingWriter.discardFailedEnrollmentMapping(transactionUuid);
            } catch (RuntimeException cleanupFailure) {
                logger
                        .warn("Unable to discard failed SCEP enrollment mapping {} ({})", transactionUuid,
                                cleanupFailure.getClass().getSimpleName());
            }
            logger
                    .warn("Unable to queue SCEP enrollment for transactionId={} ({})", scepRequest.getTransactionId(),
                            e.getClass().getSimpleName());
            throw new ScepException("Unable to issue certificate", e, FailInfo.BAD_REQUEST);
        }

        ScepResponse scepResponse = new ScepResponse();
        if (response.getCertificateData() == null || response.getCertificateData().isEmpty()) {
            // certificate is not yet issued
            storeUntrackedEnrollment(scepRequest.getTransactionId(), response.getUuid(), protocol);
            scepResponse.setPkiStatus(PkiStatus.PENDING);
            return scepResponse;
        }

        X509Certificate certificate;
        try {
            certificate = CertificateUtil.parseCertificate(response.getCertificateData());
        } catch (CertificateException e) {
            throw new ScepException("Unable to parse certificate", e, FailInfo.BAD_REQUEST);
        }

        Certificate certificateEntity;
        try {
            certificateEntity = certificateService.getCertificateEntity(SecuredUUID.fromString(response.getUuid()));
            // Stored before delivery is checked, so a retry with this transaction ID reaches the issued certificate
            // instead of issuing another.
            storeUntrackedEnrollment(scepRequest.getTransactionId(), response.getUuid(), protocol);
            scepResponse.setCertificateChain(getIssuedCertificateChain(certificateEntity));
        } catch (NotFoundException e) {
            throw new ScepException(
                    String.format("Issued certificate not found in inventory: uuid=%s", response.getUuid()),
                    FailInfo.BAD_REQUEST);
        }

        scepResponse.setPkiStatus(PkiStatus.SUCCESS);
        if (scepProfile.isIntuneEnabled()) {
            sendIntuneSuccessNotification(intuneClient, scepRequest, certificate);
        }
        return scepResponse;
    }

    private ScepResponse generateCsr(ScepRequest scepRequest, IntuneScepServiceClient intuneClient,
            CertificateProtocolInfo protocol) throws ScepException {
        if (scepProfile.isIntuneEnabled()) {
            validateIntuneRequest(intuneClient, scepRequest);
        }
        ScepResponse scepResponse = new ScepResponse();
        ClientCertificateRequestDto requestDto = new ClientCertificateRequestDto();
        if (raProfile != null) {
            requestDto.setRaProfileUuid(raProfile.getUuid());
        }
        try {
            requestDto.setRequest(new String(Base64.getEncoder().encode(scepRequest.getPkcs10Request().getEncoded())));
            requestDto.setFormat(CertificateRequestFormat.PKCS10);
        } catch (IOException e) {
            throw new ScepException("Unable to decode PKCS#10 request", e, FailInfo.BAD_REQUEST);
        }
        CertificateDetail response;
        try {
            response = clientOperationService.submitCertificateRequest(requestDto, protocol);
        } catch (RequestAttributePolicyViolationException | UnsupportedCertificateTypeException e) {
            throw new ScepException(e.getMessage(), e, FailInfo.BAD_REQUEST); // platform-authored, safe
        } catch (CertificateException | NotFoundException | NoSuchAlgorithmException | AttributeException
                | ConnectorException | CertificateRequestException e) {
            throw new ScepException("Unable to submit certificate request", e, FailInfo.BAD_REQUEST);
        }

        storeUntrackedEnrollment(scepRequest.getTransactionId(), response.getUuid(), protocol);
        scepResponse.setPkiStatus(PkiStatus.PENDING);

        return scepResponse;
    }

    /**
     * Maps a {@link CertificateState} to the {@link PkiStatus} that SCEP should report per RFC 8894 §3.3.2.
     *
     * @return {@code SUCCESS} for the only positive terminal state (ISSUED); {@code FAILURE} for negative terminal
     * states (REJECTED, FAILED, REVOKED); {@code PENDING} for in-progress states (REQUESTED, PENDING_APPROVAL,
     * PENDING_ISSUE, PENDING_REVOKE).
     */
    static PkiStatus pkiStatusForCertState(CertificateState state) {
        return switch (state) {
            case ISSUED -> PkiStatus.SUCCESS;
            case REJECTED, FAILED, REVOKED -> PkiStatus.FAILURE;
            default -> PkiStatus.PENDING;
        };
    }

    private ScepResponse answerTrackedTransaction(ScepTransaction transaction) throws ScepException, NotFoundException {
        String transactionId = transaction.getTransactionId();
        Certificate certificate = transaction.getCertificate();

        PkiStatus pkiStatus = pkiStatusForCertState(certificate.getState());
        if (pkiStatus == PkiStatus.FAILURE) {
            String reason = certificate.getState() == CertificateState.REJECTED
                    ? "Certificate issuance was rejected"
                    : "Certificate issuance failed";
            return buildFailedResponse(new ScepException(reason, FailInfo.BAD_REQUEST), transactionId);
        }

        ScepResponse scepResponse = new ScepResponse();
        scepResponse.setPkiStatus(pkiStatus);
        if (pkiStatus == PkiStatus.SUCCESS) {
            scepResponse.setCertificateChain(getIssuedCertificateChain(certificate));
        } else if (pkiStatus == PkiStatus.PENDING) {
            logger
                    .debug("SCEP transactionId={} returning PENDING (cert {} state={})", transactionId,
                            certificate.getUuid(), certificate.getState());
        }
        return scepResponse;
    }

    private void storeUntrackedEnrollment(String transactionId, String certificateUuid,
            CertificateProtocolInfo protocol) {
        if (protocol.getOnStored() == null) {
            ScepTransaction transaction = new ScepTransaction();
            transaction.setTransactionId(transactionId);
            transaction.setCertificateUuid(UUID.fromString(certificateUuid));
            transaction.setScepProfile(scepProfile);
            scepTransactionRepository.save(transaction);
        }
    }

    private ProtocolChallengeSource deliveryChallengeSource(String envelopePassword) {
        if (envelopePassword == null) {
            return null;
        }
        return registrationMode()
                ? ProtocolChallengeSource.CERTIFICATE_REGISTRATION
                : ProtocolChallengeSource.PROTOCOL_DEFAULT;
    }

    private static String encryptDeliveryChallenge(String password) {
        return SecretsUtil.encryptAndEncodeSecretString(password, SecretEncodingVersion.V1);
    }

    private ScepResponse pollCertificate(ScepRequest request, IntuneScepServiceClient intuneClient)
            throws ScepException {
        ScepTransaction transaction;
        try {
            transaction = getTransaction(request.getTransactionId());
        } catch (RuntimeException e) {
            return retryPoll(request, e);
        }
        if (transaction == null) {
            // The originating request may still be in the queue.
            return pendingPoll();
        }

        // A mapping may have appeared after the initial lookup in resolveResponse.
        requireLegacyBinding(request, transaction);
        ScepResponse response;
        X509Certificate issued;
        try {
            response = answerTrackedTransaction(transaction);
            issued = response.getPkiStatus() == PkiStatus.SUCCESS
                    ? parseResponseCertificate(transaction.getCertificate().getCertificateContent().getContent())
                    : null;
        } catch (Exception e) {
            return retryPoll(request, e);
        }
        setTrackedResponseChallenge(request, transaction, response, null);
        if (issued != null) {
            sendIntuneSuccessNotification(intuneClient, request, issued);
        }
        return response;
    }

    private ScepResponse retryPoll(ScepRequest request, Exception e) {
        logger.error("SCEP poll failed for transactionId={}: {}", request.getTransactionId(), e.getMessage(), e);
        return pendingPoll();
    }

    private static ScepResponse pendingPoll() {
        ScepResponse response = new ScepResponse();
        response.setPkiStatus(PkiStatus.PENDING);
        return response;
    }

    private List<X509Certificate> loadCertificateChain(Certificate certificate, boolean includeLeaf)
            throws ScepException, NotFoundException {
        List<X509Certificate> chain = new ArrayList<>();
        for (CertificateDetail ca : certificateService
                .getCertificateChain(certificate.getSecuredUuid(), includeLeaf)
                .getCertificates()) {
            checkCertificateValidity(ca, false);
            chain.add(parseResponseCertificate(ca.getCertificateContent()));
        }
        return chain;
    }

    private List<X509Certificate> getIssuedCertificateChain(Certificate certificate)
            throws ScepException, NotFoundException {
        CertificateValidationStatus status = checkCertificateValidity(certificate.mapToChainDto(), true);
        boolean includeChain = scepProfile.isIncludeCaCertificateChain();
        boolean includeCa = includeChain || scepProfile.isIncludeCaCertificate();
        List<X509Certificate> chain = new ArrayList<>();
        chain.add(parseResponseCertificate(certificate.getCertificateContent().getContent()));
        if (status == CertificateValidationStatus.FAILED) {
            if (includeCa) {
                // Apply the same certificate and RA profile authorization as getCertificateChain.
                certificateService.getCertificateEntity(certificate.getSecuredUuid());
            }
            // The profile CA and the actual issuer can differ. Check the entire path even for a leaf-only response.
            List<Certificate> issuers;
            try {
                issuers = issuerPathFinder.findCompleteIssuerPath(certificate);
            } catch (InventoryIssuerPathFinder.SearchLimitException e) {
                throw new ScepException("Could not verify the issued certificate's issuer chain", FailInfo.BAD_REQUEST);
            }
            if (issuers.isEmpty()) {
                throw new ScepException("Issued certificate has no acceptable issuer chain", FailInfo.BAD_REQUEST);
            }
            if (includeCa) {
                for (Certificate issuer : issuers) {
                    chain.add(parseResponseCertificate(issuer.getCertificateContent().getContent()));
                }
            }
        } else if (includeCa) {
            chain.addAll(loadCertificateChain(certificate, false));
        }
        return includeChain ? chain : chain.subList(0, Math.min(2, chain.size()));
    }

    private static X509Certificate parseResponseCertificate(String content) throws ScepException {
        try {
            return CertificateUtil.parseCertificate(content);
        } catch (CertificateException e) {
            throw new ScepException("Unable to parse certificate", e, FailInfo.BAD_REQUEST);
        }
    }

    /**
     * A SUCCESS CertRep is enveloped to the client's own key: RSA keys via key transport, every other key type (e.g.
     * EC) via the RFC 8894 password recipient, which needs a challenge password — the profile's shared one, or in
     * registration mode the matched registration's challenge. When the client key cannot do key transport and no
     * envelope password is available, the issued certificate could never be delivered — reject the request before
     * issuing rather than committing an unretrievable certificate.
     */
    String verifyResponseEnvelopable(ScepRequest scepRequest) throws ScepException {
        X509Certificate signerCertificate = scepRequest.getSignerCertificate();
        if (signerCertificate == null || supportsKeyTransport(signerCertificate)) {
            return null;
        }
        String envelopePassword = resolveEnvelopePassword(scepRequest);
        if (envelopePassword == null) {
            throw new ScepException(
                    "A challenge password must be configured on the SCEP profile, or the enrolment must complete a certificate registration, to issue certificates to non-RSA client keys",
                    FailInfo.BAD_ALG);
        }
        return envelopePassword;
    }

    private static boolean supportsKeyTransport(X509Certificate certificate) {
        return "RSA".equalsIgnoreCase(certificate.getPublicKey().getAlgorithm());
    }

    private byte[] resolveRecipientKeyInfo(ScepRequest scepRequest) {
        // Envelope the response to the resolved signer certificate (the entity that holds the private
        // key to decrypt it), not the first element of the request's certificate SET, which is not
        // guaranteed to be the signer.
        X509Certificate signerCertificate = scepRequest.getSignerCertificate();
        if (signerCertificate == null) {
            return scepRequest.getRequestKeyInfo();
        }
        try {
            return signerCertificate.getEncoded();
        } catch (CertificateException e) {
            return scepRequest.getRequestKeyInfo();
        }
    }

    private void prepareMessage(ScepRequest scepRequest, ScepResponse scepResponse) {
        if (scepRequest == null) {
            return;
        }
        // As per the SCEP RFC the fields are not to be null. EVen if they are null, these
        // are handled when generating the attributes for the CMS signed data for the response
        scepResponse.setRecipientNonce(scepRequest.getSenderNonce());
        scepResponse.setTransactionId(scepRequest.getTransactionId());
        scepResponse.setCaCertificate(recipient);
        scepResponse.setRecipientKeyInfo(resolveRecipientKeyInfo(scepRequest));
        scepResponse.setDigestAlgorithmOid(scepRequest.getDigestAlgorithmOid());
        scepResponse.setSenderNonce(RandomUtil.generateRandomNonceBase64(16));
        scepResponse.setContentEncryptionAlgorithm(scepRequest.getContentEncryptionAlgorithm());
    }

    private String resolveEnvelopePassword(ScepRequest request) {
        String password = registrationMode() ? request.getChallengePassword() : currentProfileChallengePassword();
        return password == null || password.isEmpty() ? null : password;
    }

    private String currentProfileChallengePassword() {
        return pkiOperationProfilePassword == null ? scepProfile.getChallengePassword() : pkiOperationProfilePassword;
    }

    private void setTrackedResponseChallenge(ScepRequest request, ScepTransaction transaction, ScepResponse response,
            String authenticatedPollPassword) throws ScepException {
        if (response.getPkiStatus() == PkiStatus.SUCCESS && !supportsKeyTransport(request.getSignerCertificate())) {
            response
                    .setChallengePassword(authenticatedPollPassword == null
                            ? trackedEnvelopePassword(request, transaction)
                            : authenticatedPollPassword);
        }
    }

    private String trackedEnvelopePassword(ScepRequest request, ScepTransaction transaction) throws ScepException {
        ProtocolChallengeSource source = transaction.getDeliveryChallengeSource();
        if (source == ProtocolChallengeSource.PROTOCOL_DEFAULT) {
            String ciphertext = transaction.getDeliveryChallengeCiphertext();
            return readDeliveryChallenge(transaction,
                    () -> ciphertext == null
                            ? null
                            : SecretsUtil.decodeAndDecryptSecretString(ciphertext, SecretEncodingVersion.V1));
        }

        var authorization = registrationAuthorizationRepository.findByCertificateUuid(transaction.getCertificateUuid());
        if (source == null) {
            if (authorization.isEmpty()) {
                return registrationMode() ? null : resolveEnvelopePassword(request);
            }
            // Historical registration enrolments did not bind the transaction to an original CMS signer.
            // Renewal mappings have already checked the signer, route and signature.
            if (!Boolean.TRUE.equals(transaction.getRenewal())) {
                verifyRequestSignature(request);
            }
        }
        return readDeliveryChallenge(transaction,
                () -> authorization.map(registrationChallengeStore::resolvePlaintext).orElse(null));
    }

    private static String readDeliveryChallenge(ScepTransaction transaction, Supplier<String> readPassword)
            throws ScepException {
        String password;
        try {
            password = readPassword.get();
        } catch (RuntimeException e) {
            logger
                    .warn("Cannot read the SCEP delivery challenge for transactionId={} ({})",
                            transaction.getTransactionId(), e.getClass().getSimpleName());
            throw deliveryChallengeFailure();
        }
        if (password == null || password.isEmpty()) {
            logger.warn("No SCEP delivery challenge for transactionId={}", transaction.getTransactionId());
            throw deliveryChallengeFailure();
        }
        return password;
    }

    private static ScepException deliveryChallengeFailure() {
        return new ScepException("Unable to resolve the SCEP delivery challenge", FailInfo.BAD_REQUEST);
    }

    private ScepTransaction getTransaction(String transactionId) {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(transactionId, scepProfile)
                .orElse(null);
    }

    private ScepTransaction getRenewalTransaction(String transactionId, String signerFingerprint) {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(transactionId,
                        scepProfile, signerFingerprint)
                .orElse(null);
    }

    private static String requestSignerFingerprint(ScepRequest request) throws ScepException {
        try {
            return CertificateUtil.getThumbprint(request.getSignerCertificate());
        } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
            throw new ScepException("Unable to identify the SCEP request signer", FailInfo.BAD_MESSAGE_CHECK);
        }
    }

    private static String requestSignerKeyFingerprint(ScepRequest request) throws ScepException {
        try {
            return CertificateUtil.getThumbprint(request.getSignerCertificate().getPublicKey().getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new ScepException("Unable to identify the SCEP request signer", FailInfo.BAD_MESSAGE_CHECK);
        }
    }

    /**
     * Whether a request matched to a registration retries that registration's own completion: its transaction belongs
     * to the registration and its challenge verifies. The challenge goes through the gate, so a wrong one is counted
     * towards the lockout as at the completion.
     */
    private boolean isVerifiedRetry(ScepRequest scepRequest, Certificate registration, ScepTransaction transaction) {
        if (!registration.getUuid().equals(transaction.getCertificateUuid())) {
            logger
                    .info("SCEP registration enrolment rejected: transaction {} belongs to another certificate than registration {}",
                            scepRequest.getTransactionId(), registration.getUuid());
            return false;
        }
        try {
            return registrationChallengeGate
                    .verify(registration.getUuid(), scepRequest.getChallengePassword(), CertificateEvent.ISSUE);
        } catch (ValidationException e) {
            logger.info("SCEP registration retry rejected: {}", e.getMessage());
            return false;
        }
    }

    /** The single wire message for every registration-mode rejection, so a prober cannot enumerate registrations. */
    private static final String REGISTRATION_REJECTION = "The request does not match an active certificate registration.";

    private boolean registrationMode() {
        return scepProfile.getChallengeSource() == ProtocolChallengeSource.CERTIFICATE_REGISTRATION;
    }

    /**
     * Binds a registration-mode initial enrolment to its pre-registered certificate: the CSR identity is matched
     * against the RA profile's REGISTERED placeholders holding an ACTIVE authorization, and only the single matched
     * registration later has its challenge verified (inside the completion, so each wrong challenge is counted exactly
     * once against exactly one authorization). Every rejection carries {@link #REGISTRATION_REJECTION}; the reason
     * stays in the log and, when the failed candidate is known, in its certificate event history. Only a PKCSReq can
     * complete a registration, so a RenewalReq is refused before the lookup, the same for every identity.
     */
    private Certificate matchRegistration(ScepRequest scepRequest) throws ScepException {
        if (scepRequest.getMessageType() == MessageType.RENEWAL_REQ) {
            logger.info("SCEP registration enrolment rejected: a RenewalReq cannot complete a registration");
            throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
        }
        String presented = scepRequest.getChallengePassword();
        if (presented == null || presented.isEmpty()) {
            logger.info("SCEP registration enrolment rejected: no challenge password presented");
            throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
        }
        Map<String, List<String>> csrSans;
        try {
            csrSans = CertificateUtil.getSAN(new Pkcs10CertificateRequest(scepRequest.getPkcs10Request().getEncoded()));
        } catch (IOException | CertificateRequestException e) {
            logger.info("SCEP registration enrolment rejected: unable to read the CSR identity", e);
            throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
        }
        List<X509CertificateEntity> candidates = x509CertificateRepository
                .findRegisteredWithActiveRegistrationAuthorizationByRaProfileUuidAndSubjectDnNormalized(
                        raProfile.getUuid(),
                        CertificateUtil.normalizeSubjectDn(scepRequest.getPkcs10Request().getSubject()));
        RegistrationIdentityMatcher.MatchResult result = RegistrationIdentityMatcher
                .match(scepRequest.getPkcs10Request().getSubject(), csrSans,
                        candidates
                                .stream()
                                .map(c -> new RegistrationIdentityMatcher.Candidate(c.getUuid(), c.getSubjectDn(),
                                        c.getSubjectAlternativeNames()))
                                .toList());
        // The wire carries only the generic rejection, so these lines are the operator's whole diagnostic
        // surface: they must name the identity the matcher actually compared. A SAN-only enrolment has no
        // subject, rendered as the empty string rather than dereferenced.
        X500Name csrSubjectDn = scepRequest.getPkcs10Request().getSubject();
        String csrSubject = csrSubjectDn == null ? "" : csrSubjectDn.toString();
        switch (result.outcome()) {
            case MATCHED -> {
                return candidates
                        .stream()
                        .filter(c -> c.getUuid().equals(result.certificateUuid()))
                        .findFirst()
                        .orElseThrow();
            }
            case SAN_MISMATCH -> {
                certificateEventHistoryService
                        .addEventHistory(result.certificateUuid(), CertificateEvent.ISSUE,
                                CertificateEventStatus.FAILED,
                                "SCEP enrolment subject alternative names do not match the registered ones", "");
                logger
                        .info("SCEP registration enrolment rejected: SAN mismatch with registration {} (CSR subject={}, CSR SANs={})",
                                result.certificateUuid(), csrSubject, csrSans);
            }
            case AMBIGUOUS -> logger
                    .info("SCEP registration enrolment rejected: several registrations match the CSR identity (CSR subject={}, CSR SANs={})",
                            csrSubject, csrSans);
            case NO_MATCH -> logger
                    .info("SCEP registration enrolment rejected: no registration matches the CSR identity (CSR subject={}, CSR SANs={}, {} subject-matching REGISTERED candidate(s) with an active authorization under RA profile {})",
                            csrSubject, csrSans, candidates.size(), raProfile.getName());
        }
        throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
    }

    /**
     * Completes the matched pre-registration through the standard completion operation, presenting the CSR's challenge
     * as the authorization secret — the challenge gate, CSR attach and ISSUE enqueue are the same as for an operator
     * completion. Registration completion is always asynchronous: the client receives PENDING and polls the
     * transaction.
     */
    private ScepResponse completeRegistration(ScepRequest scepRequest, Certificate matchedRegistration,
            String signerKeyFingerprint) throws ScepException {
        ClientCertificateIssueRequestDto requestDto = new ClientCertificateIssueRequestDto();
        try {
            requestDto.setRequest(Base64.getEncoder().encodeToString(scepRequest.getPkcs10Request().getEncoded()));
        } catch (IOException e) {
            throw new ScepException("Unable to decode PKCS#10 request", e, FailInfo.BAD_REQUEST);
        }
        requestDto.setFormat(CertificateRequestFormat.PKCS10);
        requestDto.setAttributes(issueAttributes);
        requestDto.setAuthorizationSecret(scepRequest.getChallengePassword());

        // Record the poll mapping in its own committed transaction before issueExistingCertificate publishes the
        // ISSUE message: the publish is a non-transactional JMS send, so a mapping durable only with this request's
        // outer transaction could be rolled back after the message is on the broker — the certificate would issue
        // while the client's transactionId resolves to nothing. Nothing throws after the enqueue, so any failure
        // below means no ISSUE was published; discard the staged mapping on every failure path.
        scepRegistrationTrackingWriter
                .recordPollMapping(scepRequest.getTransactionId(), matchedRegistration.getUuid(), scepProfile.getUuid(),
                        signerKeyFingerprint);
        try {
            clientOperationExternalService
                    .issueExistingCertificate(raProfile.getAuthorityInstanceReference().getSecuredParentUuid(),
                            raProfile.getSecuredUuid(), matchedRegistration.getUuid().toString(), requestDto);
        } catch (RequestAttributePolicyViolationException | NonCompliantCertificateRequestException e) {
            // Both refusals follow challenge verification and precede queueing, so there is nothing to poll.
            scepRegistrationTrackingWriter.discardPollMapping(scepRequest.getTransactionId(), scepProfile.getUuid());
            throw new ScepException(e.getMessage(), e, FailInfo.BAD_REQUEST); // platform-authored, safe
        } catch (ValidationException | NotFoundException e) {
            // Denial detail (locked authorization, expired window, wrong challenge) stays in the log and
            // the certificate event history; the wire carries the anti-enumeration text so challenge
            // failures are indistinguishable from lookup misses.
            scepRegistrationTrackingWriter.discardPollMapping(scepRequest.getTransactionId(), scepProfile.getUuid());
            logger.info("SCEP registration completion rejected: {}", e.getMessage());
            throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
        } catch (CertificateException e) {
            // A strict RA profile whose request-attribute set cannot be resolved is an authority-side outage, not
            // a client fault: no ISSUE reached the broker, so drop the staged mapping rather than leaving a retry
            // short-circuited to a poll. SCEP has no server-failure failInfo, so BAD_REQUEST is the closest the
            // protocol allows — passed explicitly, as every other ScepException in this file does.
            scepRegistrationTrackingWriter.discardPollMapping(scepRequest.getTransactionId(), scepProfile.getUuid());
            logger.error("SCEP registration completion could not be validated", e);
            throw new ScepException("Unable to complete certificate registration", e, FailInfo.BAD_REQUEST);
        } catch (RuntimeException e) {
            // A row-lock timeout, a data-integrity error, an authorization error, or a failed publish also
            // means no ISSUE reached the broker. Drop the staged mapping so a retry is not short-circuited to
            // a poll that never completes, then let the unexpected failure surface generically upstream.
            scepRegistrationTrackingWriter.discardPollMapping(scepRequest.getTransactionId(), scepProfile.getUuid());
            throw e;
        }
        applyProtocolAssociationBestEffort(matchedRegistration);
        ScepResponse scepResponse = new ScepResponse();
        scepResponse.setPkiStatus(PkiStatus.PENDING);
        return scepResponse;
    }

    /**
     * Protocol attribution is cosmetic and the completion is already committed and published, so an attribution failure
     * must not fail the enrolment — a retry would no longer match and the client would be stranded. Applied in its own
     * transaction so the tag survives an outer rollback; best-effort with the failure logged.
     */
    private void applyProtocolAssociationBestEffort(Certificate matchedRegistration) {
        try {
            certificateService
                    .applyProtocolAssociations(matchedRegistration.getUuid(),
                            CertificateProtocolInfo.Scep(scepProfile.getUuid()));
        } catch (Exception e) {
            logger
                    .warn("Failed to apply SCEP protocol associations to completed registration {}: {}",
                            matchedRegistration.getUuid(), e.getMessage());
        }
    }

    /**
     * Enforces the challenge password configured on the SCEP profile. A renewal request is signed with the key of the
     * certificate being replaced and carries no challengePassword attribute (RFC 8894 §3.3.1.2), so an absent password
     * is accepted once {@link #authenticateRenewal} has proven possession of that certificate's key. Absent covers a
     * blank attribute too — clients are commonly configured to send an empty challengePassword on renewal. A password
     * that carries a value must still match, so a wrong shared secret is never silently accepted.
     *
     * @throws ScepException with {@link FailInfo#BAD_MESSAGE_CHECK} when the password is missing where required, or
     * does not match the one configured on the profile
     */
    // package-private for unit tests
    void validateChallengePassword(String requestChallengePassword, boolean authenticatedRenewal) throws ScepException {
        String profileChallengePassword = currentProfileChallengePassword();
        if (profileChallengePassword == null || profileChallengePassword.isEmpty()) {
            return;
        }
        if (requestChallengePassword == null || requestChallengePassword.isEmpty()) {
            if (authenticatedRenewal) {
                logger.debug("Challenge password waived for an authenticated renewal request");
                return;
            }
            throw new ScepException(
                    "The SCEP profile requires a challenge password but the request does not contain one.",
                    FailInfo.BAD_MESSAGE_CHECK);
        }
        // Constant-time comparison: the endpoint is unauthenticated and the shared secret is long-lived.
        if (!MessageDigest
                .isEqual(profileChallengePassword.getBytes(StandardCharsets.UTF_8),
                        requestChallengePassword.getBytes(StandardCharsets.UTF_8))) {
            throw new ScepException("Challenge password validation failed.", FailInfo.BAD_MESSAGE_CHECK);
        }
    }

    /**
     * Checks the signature of the PKCS#10 request, which proves possession of the key it asks a certificate for. A
     * RenewalReq is signed with the key of the certificate it renews, not the key its PKCS#10 request names, so the
     * signature is checked for both message types (RFC 8894 §7.6).
     */
    // package-private for unit tests
    void verifyProofOfPossession(ScepRequest scepRequest) throws ScepException {

        // Throw exception if the request type is not renewal or issuing a new certificate
        if (!scepRequest.getMessageType().equals(MessageType.RENEWAL_REQ)
                && !scepRequest.getMessageType().equals(MessageType.PKCS_REQ)) {
            throw new ScepException("Unsupported Operation", FailInfo.BAD_REQUEST);
        }

        try {
            if (!scepRequest.verifyRequest()) {
                throw new ScepException("Failed to verify PKCS#10 request POP, invalid signature",
                        FailInfo.BAD_REQUEST);
            }
        } catch (PKCSException | NoSuchAlgorithmException | InvalidKeySpecException | OperatorCreationException e) {
            throw new ScepException("Failed to verify PKCS#10 request POP", e, FailInfo.BAD_REQUEST);
        }
    }

    /** Authenticates the predecessor named by the signer of a standard or legacy renewal request. */
    // package-private for unit tests
    Certificate authenticateRenewal(ScepRequest scepRequest) throws ScepException {
        Certificate renewedCertificate = resolveRenewedCertificate(scepRequest);
        if (renewedCertificate == null) {
            return unverifiedRenewal(scepRequest);
        }
        recordAuditOperation(enrollmentOperation(false));
        // Verify possession before exposing the certificate's state or other inventory details.
        verifyRequestSignature(scepRequest);
        validateRenewal(scepRequest, renewedCertificate);
        if (INCONCLUSIVE_VALIDATION_STATUSES.contains(renewedCertificate.getValidationStatus())) {
            logger
                    .debug("Renewal authentication refused: validation of certificate {} is inconclusive (status={})",
                            renewedCertificate.getUuid(), renewedCertificate.getValidationStatus());
            return unverifiedRenewal(scepRequest);
        }
        if (!requestedNamesAreAlreadyHeld(scepRequest)) {
            logger.debug("Renewal authentication refused: the request asks for unissued subject alternative names");
            return unverifiedRenewal(scepRequest);
        }
        if (!wasIssuedForRoute(renewedCertificate)) {
            logger
                    .debug("Renewal authentication refused: no matching issuance provenance for certificate {}",
                            renewedCertificate.getUuid());
            return unverifiedRenewal(scepRequest);
        }
        return renewedCertificate;
    }

    private boolean wasIssuedForRoute(Certificate certificate) {
        UUID authorityUuid = raProfile.getAuthorityInstanceReferenceUuid();
        return raProfile.getUuid().equals(certificate.getRaProfileUuid()) && authorityUuid != null
                && hasAuthorityProvenance(certificate, authorityUuid)
                && certificateEventHistoryService.hasCompletedIssuance(certificate.getUuid(), raProfile.getName());
    }

    private boolean hasAuthorityProvenance(Certificate certificate, UUID authorityUuid) {
        var association = certificate.getProtocolAssociation();
        if (association != null && association.hasScepRenewalRoute()) {
            return raProfile.getUuid().equals(association.getScepRenewalRaProfileUuid())
                    && authorityUuid.equals(association.getScepRenewalAuthorityUuid())
                    && Objects
                            .equals(raProfile.getAuthorityBindingRevision(),
                                    association.getScepRenewalAuthorityRevision());
        }
        // Older issuance history names the RA profile. The binding must predate the inventory record.
        return raProfileRepository
                .wasAuthorityBoundBeforeCertificate(raProfile.getUuid(), authorityUuid, certificate.getUuid());
    }

    private Certificate unverifiedRenewal(ScepRequest request) throws ScepException {
        if (MessageType.RENEWAL_REQ.equals(request.getMessageType())) {
            if (registrationMode()) {
                throw new ScepException(REGISTRATION_REJECTION, FailInfo.BAD_MESSAGE_CHECK);
            }
            throw new ScepException("Certificate renewal could not be authenticated", FailInfo.BAD_REQUEST);
        }
        return null;
    }

    /**
     * Whether every subject alternative name the request asks for is already present in the certificate being renewed —
     * which is the request's signer certificate, so no second parse of the inventory content is needed. DNS names
     * compare case-insensitively using ASCII case folding. Other name types use DER equality because their string
     * renderings can differ (for example, IP address text and hex octets). Unreadable names withhold the waiver.
     */
    private boolean requestedNamesAreAlreadyHeld(ScepRequest scepRequest) {
        try {
            return subjectAlternativeNames(scepRequest.getSignerCertificate())
                    .containsAll(subjectAlternativeNames(scepRequest.getPkcs10Request()));
        } catch (RuntimeException e) {
            logger.debug("Unable to compare the subject alternative names of the renewal request", e);
            return false;
        }
    }

    /** The names carried by the certificate being renewed, represented for the renewal comparison. */
    private static Set<GeneralName> subjectAlternativeNames(X509Certificate certificate) {
        byte[] extension = certificate.getExtensionValue(Extension.subjectAlternativeName.getId());
        if (extension == null) {
            return Set.of();
        }
        return namesOf(GeneralNames.getInstance(ASN1OctetString.getInstance(extension).getOctets()));
    }

    /** The names the request asks for, read from its extensionRequest attribute. */
    private static Set<GeneralName> subjectAlternativeNames(JcaPKCS10CertificationRequest pkcs10Request) {
        for (Attribute attribute : pkcs10Request.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
            if (attribute.getAttrValues().size() == 0) {
                continue;
            }
            GeneralNames names = GeneralNames
                    .fromExtensions(Extensions.getInstance(attribute.getAttrValues().getObjectAt(0)),
                            Extension.subjectAlternativeName);
            if (names != null) {
                return namesOf(names);
            }
        }
        return Set.of();
    }

    private static Set<GeneralName> namesOf(GeneralNames names) {
        Set<GeneralName> comparisonNames = new HashSet<>();
        for (GeneralName name : names.getNames()) {
            if (name.getTagNo() == GeneralName.dNSName) {
                String dnsName = ASN1IA5String.getInstance(name.getName()).getString();
                comparisonNames.add(new GeneralName(GeneralName.dNSName, Strings.toLowerCase(dnsName)));
            } else {
                comparisonNames.add(name);
            }
        }
        return comparisonNames;
    }

    /**
     * Resolves the inventory certificate the request is signed with, or {@code null} when the platform does not know it
     * — meaning this is not a renewal. {@code ScepRequest} rejects a message with no resolvable signer certificate at
     * construction, so the null check below is defense in depth.
     */
    private Certificate resolveRenewedCertificate(ScepRequest scepRequest) throws ScepException {
        X509Certificate signerCertificate = scepRequest.getSignerCertificate();
        if (signerCertificate == null) {
            return null;
        }
        try {
            return certificateService
                    .getCertificateEntityByFingerprint(CertificateUtil.getThumbprint(signerCertificate));
        } catch (NotFoundException e) {
            return null;
        } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
            throw new ScepException("Unable to parse the signer certificate");
        }
    }

    private void verifyRequestSignature(ScepRequest scepRequest) throws ScepException {
        try {
            if (!scepRequest.verifySignature(scepRequest.getSignerCertificate().getPublicKey())) {
                throw new ScepException("SCEP Request signature verification failed", FailInfo.BAD_MESSAGE_CHECK);
            }
        } catch (OperatorCreationException | CMSException | InvalidAlgorithmParameterException e) {
            logger.debug("Failed to verify the signature of the SCEP request", e);
            throw new ScepException("Failed to verify the SCEP request signature", FailInfo.BAD_MESSAGE_CHECK);
        }
    }

    private void validateRenewal(ScepRequest scepRequest, Certificate renewedCertificate) throws ScepException {
        if (renewedCertificate.isArchived()) {
            throw new ScepException("Certificate with UUID %s is archived. Cannot be renewed by SCEP."
                    .formatted(renewedCertificate.getUuid()), FailInfo.BAD_REQUEST);
        }
        if (renewedCertificate.getState() == CertificateState.PENDING_ISSUE
                || renewedCertificate.getState() == CertificateState.PENDING_REVOKE) {
            throw new ScepException(
                    "Cannot renew certificate with a pending operation. Finalize or cancel "
                            + "the pending operation first. Certificate UUID: " + renewedCertificate.getUuid(),
                    FailInfo.BAD_REQUEST);
        }
        // A certificate that is no longer usable must not be renewable — and must certainly not authenticate
        // the request in place of the challenge password. checkRenewalTimeframe applies the revoked/expired
        // test only on the branch where a renewal threshold is configured, so enforce it for every
        // configuration here, before the timeframe policy runs.
        if (renewedCertificate.getState() != CertificateState.ISSUED
                || NON_RENEWABLE_VALIDATION_STATUSES.contains(renewedCertificate.getValidationStatus())) {
            throw new ScepException(
                    "Cannot renew certificate with UUID %s: it is not in a renewable state (state=%s, validation status=%s)"
                            .formatted(renewedCertificate.getUuid(), renewedCertificate.getState(),
                                    renewedCertificate.getValidationStatus()),
                    FailInfo.BAD_REQUEST);
        }
        // The recorded validation status trails the validity period until the next scheduled validation, and
        // is never updated when validation is turned off for the RA profile, so compare the dates themselves.
        rejectOutsideValidityPeriod(renewedCertificate);
        // A subject DN mismatch rejects the request rather than merely withholding the waiver, which is the
        // behaviour that predates the waiver: signing with a certificate and then asking for a different
        // subject is treated as a malformed renewal, not as an enrollment the shared secret could authorize.
        if (!(new X500Name(X509CertificateEntity.from(renewedCertificate).getSubjectDn()))
                .equals(scepRequest.getPkcs10Request().getSubject())) {
            throw new ScepException("Subject DN for the renewal request does not match the original certificate",
                    FailInfo.BAD_REQUEST);
        }
        checkRenewalTimeframe(renewedCertificate);
    }

    private static void rejectOutsideValidityPeriod(Certificate certificate) throws ScepException {
        Date now = new Date();
        String reason = null;
        if (certificate.getNotBefore() == null || certificate.getNotAfter() == null) {
            reason = "has no validity period";
        } else if (now.before(certificate.getNotBefore())) {
            reason = "is not yet valid";
        } else if (now.after(certificate.getNotAfter())) {
            reason = "has expired";
        }
        if (reason != null) {
            throw new ScepException(
                    "Cannot renew certificate with UUID %s: it %s".formatted(certificate.getUuid(), reason),
                    FailInfo.BAD_REQUEST);
        }
    }

    /**
     * Applies the profile's renewal window. Callers must have established that the certificate is in a renewable state
     * — {@link #validateRenewal} rejects revoked, expired and otherwise unusable certificates for every threshold
     * configuration, which is also why this method no longer repeats that test on the configured-threshold branch: it
     * was unreachable there, and dereferenced a nullable validation status to do it.
     */
    private void checkRenewalTimeframe(Certificate certificate) throws ScepException {
        // Empty renewal threshold or the value 0 will be considered as null value and the half life of the certificate
        // will be assumed
        if (scepProfile.getRenewalThreshold() == null || scepProfile.getRenewalThreshold() == 0) {
            // If the renewal timeframe is not given, we consider that renewal is possible only after the certificate
            // crosses its half lime time
            if (certificate.getValidity() / 2 < certificate.getExpiryInDays()) {
                throw new ScepException("Cannot renew certificate. Validity exceeds the half life time of certificate",
                        FailInfo.BAD_REQUEST);
            }
        } else if (certificate.getExpiryInDays() > scepProfile.getRenewalThreshold()) {
            throw new ScepException("Cannot renew certificate. Validity exceeds the configured value in SCEP profile",
                    FailInfo.BAD_REQUEST);
        }
    }

    private Properties getIntuneConfiguration() {
        return intuneConfigProperties.forScepProfile(scepProfile);
    }

    private IntuneScepServiceClient buildIntuneClient(Properties configProperties) {
        return new IntuneScepServiceClient(configProperties);
    }

    private void validateIntuneRequest(IntuneScepServiceClient client, ScepRequest scepRequest) throws ScepException {
        if (scepRequest.getTransactionId() == null || scepRequest.getTransactionId().isEmpty()) {
            throw new ScepException("Transaction ID cannot be empty for Intune requests");
        }
        if (scepRequest.getPkcs10Request() == null) {
            throw new ScepException("Cannot initiate Intune validation. PKCS#10 request is empty");
        }
        try {
            client
                    .ValidateRequest(scepRequest.getTransactionId(),
                            CertificateRequestUtils.byteArrayCsrToString(scepRequest.getPkcs10Request().getEncoded()));
        } catch (Exception e) {
            throw new ScepException("Validation failed for Intune request.", e, FailInfo.BAD_REQUEST);
        }
    }

    private void sendIntuneSuccessNotification(IntuneScepServiceClient client, ScepRequest request,
            X509Certificate certificate) {
        sendIntuneSuccessNotification(client, request, certificate, null);
    }

    private void sendIntuneSuccessNotification(IntuneScepServiceClient client, ScepRequest request,
            X509Certificate certificate, String storedRequest) {
        String pattern = "yyyy-MM-dd'T'HH:mm:ss.SSSXXX";
        SimpleDateFormat simpleDateFormat = new SimpleDateFormat(pattern);
        String expiryDate = simpleDateFormat.format(certificate.getNotAfter());
        String serialNumber = certificate.getSerialNumber().toString(16);
        String issuingAuthority = certificate.getIssuerX500Principal().getName();

        try {
            String sha1Thumbprint = CertificateUtil.getSha1Thumbprint(certificate.getEncoded());
            String requestContent = storedRequest != null
                    ? storedRequest
                    : CertificateRequestUtils.byteArrayCsrToString(request.getPkcs10Request().getEncoded());
            client
                    .SendSuccessNotification(request.getTransactionId(), requestContent, sha1Thumbprint, serialNumber,
                            expiryDate, issuingAuthority, "", "");
        } catch (Exception e) {
            logger.error("Unable to update Intune with success notification: {}", e.getMessage());
        }
    }

    private void sendIntuneFailureMessage(IntuneScepServiceClient client, ScepRequest request, long errorCode,
            String error) {
        if (client != null) {
            try {
                client
                        .SendFailureNotification(request.getTransactionId(),
                                CertificateRequestUtils.byteArrayCsrToString(request.getPkcs10Request().getEncoded()),
                                errorCode, error);
            } catch (Exception e) {
                logger.error("Unable to update Intune with failed notification: {}", e.getMessage());
            }
        } else {
            logger.error("Unable to update Intune because the client is not available.");
        }
    }

    /** Only the newly issued leaf may have pending validation or an inconclusive revocation check. */
    private CertificateValidationStatus checkCertificateValidity(CertificateDetail certificate,
            boolean freshlyIssuedLeaf) throws ScepException {
        CertificateValidationStatus validationStatus = freshlyIssuedLeaf
                ? validationStatusPoller.resolveOrKeep(certificate)
                : certificate.getValidationStatus();
        if (freshlyIssuedLeaf && validationStatus == CertificateValidationStatus.FAILED) {
            Optional<CertificateValidationStatus> current = validationStatusPoller
                    .resolveFailedLeafForDelivery(UUID.fromString(certificate.getUuid()));
            if (current.isPresent()) {
                return current.get();
            }
        }
        boolean acceptable = validationStatus == CertificateValidationStatus.VALID
                || validationStatus == CertificateValidationStatus.EXPIRING
                || (freshlyIssuedLeaf && validationStatus == CertificateValidationStatus.NOT_CHECKED);
        if (!acceptable) {
            throw new ScepException(
                    String
                            .format("Certificate is not valid. UUID: %s, Fingerprint: %s, Status: %s",
                                    certificate.getUuid(), certificate.getFingerprint(), validationStatus.getLabel()),
                    FailInfo.BAD_REQUEST);
        }
        return validationStatus;
    }
}
