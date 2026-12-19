package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.interfaces.core.cmp.error.CmpBaseException;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.interfaces.core.cmp.error.CmpProcessingException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.cmp.CmpTransactionState;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.cmp.CmpTransaction;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.logging.RedactedFailure;
import com.otilm.core.service.cmp.configurations.ConfigurationContext;
import com.otilm.core.service.cmp.message.CmpTransactionService;
import com.otilm.core.service.cmp.message.PkiMessageDumper;
import com.otilm.core.service.cmp.message.builder.PkiMessageBuilder;
import com.otilm.core.service.cmp.message.validator.impl.POPValidator;
import com.otilm.core.util.CertificateUtil;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.CertOrEncCert;
import org.bouncycastle.asn1.cmp.CertResponse;
import org.bouncycastle.asn1.cmp.CertifiedKeyPair;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.crmf.CertReqMessages;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Handle (ILM) supported CRMF-based message - ir/cr/kur; concrete handle (how to get/update certificate) delegates to
 * another specific handlers, e.g. {@link CrmfIrCrMessageHandler} or {@link CrmfKurMessageHandler}.
 *
 * @see CrmfIrCrMessageHandler
 * @see CrmfKurMessageHandler
 */
// Neither @Transactional nor NOT_SUPPORTED, because the certificate is polled for up to the poll budget;
// see CmpServiceImpl#handlePost.
@Component
public class CrmfMessageHandler implements MessageHandler<PKIMessage> {

    private static final Logger LOG = LoggerFactory.getLogger(CrmfMessageHandler.class.getName());

    private static final List<Integer> ALLOWED_TYPES = List
            .of(PKIBody.TYPE_INIT_REQ, // ir [0] CertReqMessages, --Initialization Req
                    PKIBody.TYPE_CERT_REQ, // cr [2] CertReqMessages, --Certification Req
                    PKIBody.TYPE_KEY_UPDATE_REQ, // kur [7] CertReqMessages, --Key Update Request
                    PKIBody.TYPE_KEY_RECOVERY_REQ, // krr [9] CertReqMessages, --Key Recovery Req (not implemented)
                    PKIBody.TYPE_CROSS_CERT_REQ); // ccr [13] CertReqMessages, --Cross-Cert. Request (not implemented)

    private CaPubsBuilder caPubsBuilder;

    @Autowired
    public void setCaPubsBuilder(CaPubsBuilder caPubsBuilder) {
        this.caPubsBuilder = caPubsBuilder;
    }

    private PollFeature pollFeature;

    @Autowired
    public void setPollFeature(PollFeature pollFeature) {
        this.pollFeature = pollFeature;
    }

    private CmpTransactionService cmpTransactionService;

    private CertificateRepository certificateRepository;

    @Autowired
    public void setCmpTransactionService(CmpTransactionService cmpTransactionService) {
        this.cmpTransactionService = cmpTransactionService;
    }

    private CrmfIrCrMessageHandler crmfIrCrMessageHandler;

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setCrmfIrCrMessageHandler(CrmfIrCrMessageHandler crmfIrCrMessageHandler) {
        this.crmfIrCrMessageHandler = crmfIrCrMessageHandler;
    }

    private CrmfKurMessageHandler kurMessageHandler;

    @Autowired
    public void setKurMessageHandler(CrmfKurMessageHandler crmfKurMessageHandler) {
        this.kurMessageHandler = crmfKurMessageHandler;
    }

    /**
     * <pre>
     * CertRequest ::= SEQUENCE {
     *      certReqId     INTEGER,        -- ID for matching request and reply
     *      certTemplate  CertTemplate, --Selected fields of cert to be issued
     * 	    controls      Controls OPTIONAL
     * } -- Attributes affecting issuance
     *
     * CertTemplate ::= SEQUENCE {
     *      version      [0] Version               OPTIONAL,
     * 		    version MUST be 2 if supplied. It SHOULD be omitted.
     * 	    serialNumber [1] INTEGER               OPTIONAL,
     * 		    serialNumber MUST be omitted. This field is assigned by the CA during certificate creation.
     * 		signingAlg   [2] AlgorithmIdentifier   OPTIONAL,
     * 		    signingAlg MUST be omitted. This field is assigned by the CA during certificate creation.
     * 		issuer       [3] Name                  OPTIONAL,
     * 		    issuer is normally omitted.  It would be filled in with the CA that the requester
     * 		    desires to issue the certificate in situations where an RA is servicing more than one CA.
     * 		validity     [4] OptionalValidity      OPTIONAL,
     *          validity is normally omitted.  It can be used to request that
     * 		    certificates either start at some point in the future or expire at
     * 		    some specific time.  A case where this field would commonly be
     * 		    used is when a cross certificate is issued for a CA.  In this case
     * 			the validity of an existing certificate would be placed in this
     * 			field so that the new certificate would have the same validity
     * 			period as the existing certificate.  If validity is not omitted,
     * 			then at least one of the sub-fields MUST be specified.
     * 		subject      [5] Name                  OPTIONAL,
     * 		    subject is filled in with the suggested name for the requester.
     * 			This would normally be filled in by a name that has been
     * 			previously issued to the requester by the CA.
     * 		publicKey    [6] SubjectPublicKeyInfo  OPTIONAL,
     * 		issuerUID    [7] UniqueIdentifier      OPTIONAL,
     * 		subjectUID   [8] UniqueIdentifier      OPTIONAL,
     * 		extensions   [9] Extensions            OPTIONAL
     * }
     *
     * 			OptionalValidity ::= SEQUENCE {
     * 			  notBefore  [0] Time OPTIONAL,
     * 			  notAfter   [1] Time OPTIONAL } --at least one must be present
     *
     * 			Time ::= CHOICE {
     * 			  utcTime        UTCTime,
     * 			  generalTime    GeneralizedTime }
     * </pre>
     *
     * @param request crmf-base message as ir, cr, kur, krr, ccr
     * @return response message related <code>request</code> message
     * @see <a href="https://www.rfc-editor.org/rfc/rfc4211#section-5">...</a>
     */
    @Override
    public PKIMessage handle(PKIMessage request, ConfigurationContext configuration) throws CmpBaseException {
        ASN1OctetString tid = request.getHeader().getTransactionID();
        int bodyType = request.getBody().getType();
        String msgBodyType = PkiMessageDumper.msgTypeAsString(request);
        if (!ALLOWED_TYPES.contains(bodyType)) {
            throw new CmpProcessingException(tid, PKIFailureInfo.systemFailure,
                    "CRMF message cannot be handled - wrong type, type=" + msgBodyType);
        }

        new POPValidator().validate(request, configuration);

        CertReqMessages certReqMessages = (CertReqMessages) request.getBody().getContent();
        CertReqMsg[] certRequests = certReqMessages.toCertReqMsgArray();

        List<CertResponse> listOfCertResponses = new ArrayList<>();
        // -- ilm is (right now) able to handle only (first) one, see {@link CrmfCertificateRequest}
        // for(var certRequest : certRequests) {

        List<CmpTransaction> trx = cmpTransactionService.findByTransactionId(tid.toString());
        if (!trx.isEmpty()) {
            throw new CmpCrmfValidationException(tid, request.getBody().getType(), PKIFailureInfo.transactionIdInUse,
                    "crmf processing failed - given transaction is already used");
        }

        CertRequest crmf = certRequests[0].getCertReq();
        ASN1Integer serialNumber = crmf.getCertTemplate().getSerialNumber();

        ClientCertificateDataResponseDto requestedCert = switch (request.getBody().getType()) {
            case PKIBody.TYPE_INIT_REQ, PKIBody.TYPE_CERT_REQ -> crmfIrCrMessageHandler.handle(request, configuration);
            case PKIBody.TYPE_KEY_UPDATE_REQ -> kurMessageHandler.handle(request, configuration);
            default -> throw new CmpProcessingException(tid, PKIFailureInfo.badRequest,
                    "CRMF message cannot be handled - type is not supported, type=" + msgBodyType);
        };
        if (requestedCert == null) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.badDataFormat,
                    "certificate was not provided");
        }
        // -- polling against the database
        PollResult pollResult;
        try {
            pollResult = pollFeature
                    .pollCertificate(tid, serialNumber == null ? null : serialNumber.getValue().toString(16),
                            requestedCert.getUuid(), CertificateState.ISSUED);
        } catch (CmpProcessingException e) {
            throw new CmpCrmfValidationException(tid, bodyType, e.getFailureInfo(), e.getMessage());
        }

        if (pollResult instanceof PollResult.StillPending) {
            return handleAsynchronousAcceptance(tid, request, configuration, msgBodyType, requestedCert, crmf);
        }
        if (pollResult instanceof PollResult.Diverted(CertificateState currentState)) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure, "certificate diverted to "
                    + currentState + " while waiting for ISSUED — operation no longer in progress");
        }
        Certificate polledCert = ((PollResult.Reached) pollResult).certificate();
        UUID submittedRequestUuid = configuration.getSubmittedRequestUuid() == null
                ? polledCert.getCertificateRequestUuid()
                : requireSubmittedRequestHeld(tid, request, configuration, requestedCert.getUuid());

        // Record issuance before building the response so a delivery error still has a transaction.
        CmpTransactionState trxState = transactionStateForRequestBodyType(tid, msgBodyType,
                request.getBody().getType());
        CmpTransaction transaction = cmpTransactionService
                .createTransactionEntity(tid.toString(), configuration.getCmpProfile(), polledCert.getUuid().toString(),
                        trxState, request.getBody().getType());
        transaction.setCertificateRequestUuid(submittedRequestUuid);
        cmpTransactionService.save(transaction);

        // -- parse polled certificate (as X509)
        X509Certificate parsedCert = parseCertificate(tid, bodyType, polledCert);
        // -- field: caPubs
        List<CMPCertificate> listOfCaCerts = caPubsBuilder.build(tid, bodyType, polledCert);

        // -- create cert response
        try {
            CMPCertificate cmpCertificate = CMPCertificate.getInstance(parsedCert.getEncoded());
            listOfCertResponses
                    .add(new CertResponse(crmf.getCertReqId(), new PKIStatusInfo(PKIStatus.granted),
                            new CertifiedKeyPair(new CertOrEncCert(cmpCertificate)), null));
        } catch (CertificateEncodingException e) {
            LOG.error(String.format("SN=%s | CRMF cmp certificate encoding error", parsedCert.getSerialNumber()), e);
            throw new CmpCrmfValidationException(tid, request.getBody().getType(), PKIFailureInfo.badRequest,
                    "SN=" + parsedCert.getSerialNumber() + " | CRMF cmp certificate encoding error");
        }
        // }

        // -- field 'caPubs'
        CMPCertificate[] caPubs = null;
        if (!listOfCaCerts.isEmpty()) {
            caPubs = new CMPCertificate[listOfCaCerts.size()];
            listOfCaCerts.toArray(caPubs);
        }
        // -- field 'certResMessages'
        CertResponse[] certResponses = new CertResponse[listOfCertResponses.size()];
        listOfCertResponses.toArray(certResponses);

        // -- create response
        try {
            return new PkiMessageBuilder(configuration)
                    .addHeader(PkiMessageBuilder.buildBasicHeaderTemplate(request))
                    .addBody(PkiMessageBuilder.createIpCpKupBody(request.getBody(), certResponses, caPubs))
                    .addExtraCerts(null)
                    .build();
        } catch (Exception e) {
            LOG.error("CRMF message cannot be handled", RedactedFailure.forLog(e));
            throw new CmpCrmfValidationException(tid, request.getBody().getType(), PKIFailureInfo.badDataFormat,
                    "CRMF message cannot be build, type="
                            + PkiMessageDumper.msgTypeAsString(request.getBody().getType()));
        }
    }

    /**
     * Returns the UUID of the request the certificate holds, when it is the one this message submitted. A certificate
     * that holds another request, or none, had it refused or replaced while the poll budget ran, so the client is told
     * now instead of polling for it. A completed registration is matched by the UUID of the request it attached, since
     * a retry can attach a request with the same bytes.
     */
    private UUID requireSubmittedRequestHeld(ASN1OctetString tid, PKIMessage request,
            ConfigurationContext configuration, String certificateUuid) throws CmpCrmfValidationException {
        String submittedFingerprint = fingerprintOfSubmittedRequest(tid, request);
        UUID attachedRequestUuid = configuration.getSubmittedRequestUuid();
        return certificateRepository
                .findCertificateRequestByCertificateUuid(UUID.fromString(certificateUuid))
                .filter(held -> submittedFingerprint.equals(held.getFingerprint()))
                .filter(held -> attachedRequestUuid == null || attachedRequestUuid.equals(held.getUuid()))
                .map(CertificateRequestEntity::getUuid)
                .orElseThrow(() -> new CmpCrmfValidationException(tid, request.getBody().getType(),
                        PKIFailureInfo.systemFailure,
                        "the certificate request is no longer pending (refused or replaced)"));
    }

    /**
     * Fingerprints the request as the stored certificate request is fingerprinted: the issuing handlers submit exactly
     * these bytes.
     */
    private static String fingerprintOfSubmittedRequest(ASN1OctetString tid, PKIMessage request)
            throws CmpCrmfValidationException {
        try {
            return CertificateUtil.getThumbprint(((CertReqMessages) request.getBody().getContent()).getEncoded());
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new CmpCrmfValidationException(tid, request.getBody().getType(), PKIFailureInfo.systemFailure,
                    "the submitted certificate request cannot be fingerprinted");
        }
    }

    /**
     * The certificate is still pending after the poll budget: persist the transaction so a subsequent {@code pollReq}
     * can be correlated back to the in-flight cert, then answer the ir/cr/kur with an ip/cp/kup whose
     * {@code PKIStatusInfo} is {@code waiting}. Per RFC 4210 §5.3.22 the polling exchange is initiated by exactly this
     * response — the client then sends {@code pollReq} (handled by {@link PollReqMessageHandler}). A bare
     * {@code pollRep} here would be out-of-state and conformant clients reject it.
     */
    private PKIMessage handleAsynchronousAcceptance(ASN1OctetString tid, PKIMessage request,
            ConfigurationContext configuration, String msgBodyType, ClientCertificateDataResponseDto requestedCert,
            CertRequest crmf) throws CmpBaseException {
        CmpTransactionState trxState = transactionStateForRequestBodyType(tid, msgBodyType,
                request.getBody().getType());
        UUID submittedRequestUuid = requireSubmittedRequestHeld(tid, request, configuration, requestedCert.getUuid());
        CmpTransaction transaction = cmpTransactionService
                .createTransactionEntity(tid.toString(), configuration.getCmpProfile(), requestedCert.getUuid(),
                        trxState, request.getBody().getType());
        transaction.setCertificateRequestUuid(submittedRequestUuid);
        cmpTransactionService.save(transaction);
        try {
            LOG
                    .info("TID={} | CRMF {} still pending after poll budget (cert {}); returning response with status 'waiting'",
                            tid, msgBodyType, requestedCert.getUuid());
            CertResponse waitingResponse = new CertResponse(crmf.getCertReqId(), new PKIStatusInfo(PKIStatus.waiting));
            return new PkiMessageBuilder(configuration)
                    .addHeader(PkiMessageBuilder.buildBasicHeaderTemplate(request))
                    .addBody(PkiMessageBuilder
                            .createIpCpKupBody(request.getBody(), new CertResponse[]{waitingResponse}, null))
                    .addExtraCerts(null)
                    .build();
        } catch (Exception e) {
            LOG
                    .error("TID={} | CRMF waiting response cannot be built (type={})", tid, msgBodyType,
                            RedactedFailure.forLog(e));
            throw new CmpCrmfValidationException(tid, request.getBody().getType(), PKIFailureInfo.systemFailure,
                    "CRMF waiting response cannot be built, type="
                            + PkiMessageDumper.msgTypeAsString(request.getBody().getType()));
        }
    }

    private CmpTransactionState transactionStateForRequestBodyType(ASN1OctetString tid, String msgBodyType,
            int requestBodyType) throws CmpProcessingException {
        return switch (requestBodyType) {
            case PKIBody.TYPE_INIT_REQ, PKIBody.TYPE_CERT_REQ -> crmfIrCrMessageHandler.getTransactionState();
            case PKIBody.TYPE_KEY_UPDATE_REQ -> kurMessageHandler.getTransactionState();
            default -> throw new CmpProcessingException(tid, PKIFailureInfo.badRequest,
                    "CRMF message cannot be handled - type is not supported, type=" + msgBodyType);
        };
    }

    /**
     * <p>
     * Parse given certificate (as {@link Certificate}) to {@link X509Certificate}.
     * </p>
     *
     * @param tid transactionID of given flow (request/response)
     * @param bodyType type of given message (ir, cr, kur, krr, ccr)
     * @param polledCert which is parsed
     * @return parsed (entity) certificate into certificate in x509 format
     * @throws CmpCrmfValidationException if any problem is raised
     */
    private X509Certificate parseCertificate(ASN1OctetString tid, int bodyType, Certificate polledCert)
            throws CmpCrmfValidationException {
        if (polledCert == null) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.badDataFormat,
                    "unable to parse empty certificate");
        }
        String serialNumber = polledCert.getSerialNumber();
        CertificateContent polledCertContent = polledCert.getCertificateContent();
        if (polledCertContent == null || polledCertContent.getContent().isEmpty()) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.badDataFormat,
                    "SN=" + serialNumber + " | unable to parse empty certificate content");
        }

        try {
            return CertificateUtil.parseCertificate(polledCertContent.getContent());
        } catch (CertificateException e) {
            LOG.error(String.format("SN=%s | unable to parse given certificate content", serialNumber), e);
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.badDataFormat,
                    "SN=" + serialNumber + " | unable to parse given certificate content");
        }
    }
}
