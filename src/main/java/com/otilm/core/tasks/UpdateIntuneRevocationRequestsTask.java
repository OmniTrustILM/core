package com.otilm.core.tasks;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.model.core.authority.CertificateRevocationReason;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.v2.ClientCertificateRevocationDto;
import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.intune.carequest.CARequestErrorCodes;
import com.otilm.core.intune.carequest.CARevocationRequest;
import com.otilm.core.intune.carequest.CARevocationResult;
import com.otilm.core.intune.scepvalidation.IntuneConfigProperties;
import com.otilm.core.intune.scepvalidation.IntuneRevocationClient;
import com.otilm.core.logging.RedactedFailure;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.PlatformX500NameStyle;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import javax.security.auth.x500.X500Principal;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MarkerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
@NoArgsConstructor
public class UpdateIntuneRevocationRequestsTask implements ScheduledJobTask {

    private static final Logger logger = LoggerFactory.getLogger(UpdateIntuneRevocationRequestsTask.class);

    // scheduled for every hour, to process revocation requests from Intune enabled SCEP profiles
    private static final String CRON_EXPRESSION = "0 30 * ? * *";

    private static final String JOB_NAME = "updateIntuneRevocationRequestsJob";

    private static final int MAX_CA_REQUESTS_TO_DOWNLOAD = 500;

    private IntuneConfigProperties intuneConfigProperties;

    private ScepProfileRepository scepProfileRepository;

    private X509CertificateRepository certificateRepository;

    private TransactionHandler transactionHandler;

    private ClientOperationInternalService clientOperationService;

    private AuthHelper authHelper;

    @Autowired
    public void setIntuneConfigProperties(IntuneConfigProperties intuneConfigProperties) {
        this.intuneConfigProperties = intuneConfigProperties;
    }

    @Autowired
    public void setAuthHelper(AuthHelper authHelper) {
        this.authHelper = authHelper;
    }

    @Autowired
    public void setScepProfileRepository(ScepProfileRepository scepProfileRepository) {
        this.scepProfileRepository = scepProfileRepository;
    }

    @Autowired
    public void setCertificateRepository(X509CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setTransactionHandler(TransactionHandler transactionHandler) {
        this.transactionHandler = transactionHandler;
    }

    @Autowired
    public void setClientOperationService(ClientOperationInternalService clientOperationService) {
        this.clientOperationService = clientOperationService;
    }

    public String getDefaultJobName() {
        return JOB_NAME;
    }

    public String getDefaultCronExpression() {
        return CRON_EXPRESSION;
    }

    public boolean isDefaultOneTimeJob() {
        return false;
    }

    public boolean isSystemJob() {
        return true;
    }

    /**
     * Runs with no transaction around the run: it calls Intune and queues revocations, which contact the authority
     * outside any transaction, so one held here would keep a connection idle in transaction for the whole run. Each
     * certificate is read in a transaction of its own.
     */
    @OutsideTransaction
    public ScheduledTaskResult performJob(final ScheduledJobInfo scheduledJobInfo, final Object taskData) {
        logger.info(MarkerFactory.getMarker("scheduleInfo"), "Executing Intune revocation requests update task");
        authHelper.authenticateAsSystemUser(AuthHelper.SCEP_USERNAME);

        List<ScepProfile> scepProfiles = scepProfileRepository.findByIntuneEnabled(true);
        for (ScepProfile scepProfile : scepProfiles) {
            logger
                    .info(MarkerFactory.getMarker("scheduleInfo"),
                            "Processing Intune revocation requests for SCEP profile: {}", scepProfile.getName());

            Properties configProperties = intuneConfigProperties.forScepProfile(scepProfile);

            IntuneRevocationClient intuneRevocationClient = new IntuneRevocationClient(configProperties);

            List<CARevocationRequest> revocationRequests;
            try {
                revocationRequests = downloadRevocationRequests(intuneRevocationClient);
            } catch (Exception e) {
                logger.error(MarkerFactory.getMarker("scheduleInfo"), "Error downloading CA revocation requests", e);
                return new ScheduledTaskResult(SchedulerJobExecutionStatus.FAILED,
                        "Error downloading CA revocation requests");
            }

            List<CARevocationResult> revocationResults = processRevocationRequests(revocationRequests);

            try {
                uploadRevocationResults(intuneRevocationClient, revocationResults);
            } catch (Exception e) {
                logger.error(MarkerFactory.getMarker("scheduleInfo"), "Error uploading revocation results", e);
            }
        }
        return new ScheduledTaskResult(SchedulerJobExecutionStatus.SUCCESS,
                "Processed Intune revocation requests for %d SCEP profiles".formatted(scepProfiles.size()));
    }

    private List<CARevocationRequest> downloadRevocationRequests(IntuneRevocationClient intuneRevocationClient)
            throws Exception {
        String downloadTransactionId = UUID.randomUUID().toString();

        if (logger.isDebugEnabled()) {
            logger
                    .debug(MarkerFactory.getMarker("scheduleInfo"),
                            "Downloading CA revocation requests: transactionId={}, maxCARequestsToDownload={}, issuerDN={}",
                            downloadTransactionId, MAX_CA_REQUESTS_TO_DOWNLOAD, null);
        }

        List<CARevocationRequest> revocationRequests = intuneRevocationClient
                .DownloadCARevocationRequests(downloadTransactionId, MAX_CA_REQUESTS_TO_DOWNLOAD, null);

        if (logger.isDebugEnabled()) {
            logger
                    .debug(MarkerFactory.getMarker("scheduleInfo"), "Downloaded {} revocation requests",
                            revocationRequests.size());
        }

        return revocationRequests;
    }

    private List<CARevocationResult> processRevocationRequests(List<CARevocationRequest> revocationRequests) {
        List<CARevocationResult> revocationResults = new ArrayList<>();

        for (CARevocationRequest revocationRequest : revocationRequests) {
            RevocationTarget target = null;
            try {
                String issuerName = X500Name
                        .getInstance(new PlatformX500NameStyle(true),
                                new X500Principal(revocationRequest.issuerName, OidHandler.getCodeToOidMap())
                                        .getEncoded())
                        .toString();
                Optional<RevocationTarget> found = readRevocationTarget(issuerName, revocationRequest.serialNumber);
                if (found.isEmpty()) {
                    logger
                            .debug(MarkerFactory.getMarker("scheduleInfo"),
                                    "Certificate for Intune revocation not found in inventory: issuerDN={}, serialNumber={}",
                                    revocationRequest.issuerName, revocationRequest.serialNumber);
                    revocationResults
                            .add(new CARevocationResult(revocationRequest.requestContext, false,
                                    CARequestErrorCodes.CertificateNotFoundError,
                                    "Certificate not found in inventory"));
                    continue;
                }
                target = found.get();
                // TODO: Improve handling of certificate status and revocation reason
                // there may be different certificate status we need to handle
                // when the certificate is already revoked, we just need to send the message to Intune
                if (target.state().equals(CertificateState.REVOKED)) {
                    revocationResults
                            .add(new CARevocationResult(revocationRequest.requestContext, true,
                                    CARequestErrorCodes.None, ""));
                    continue;
                }
                // this should not happen, but if the certificate is expired, Intune should not try to revoke it
                if (target.validationStatus().equals(CertificateValidationStatus.EXPIRED)) {
                    revocationResults
                            .add(new CARevocationResult(revocationRequest.requestContext, false,
                                    CARequestErrorCodes.NonRetryableServiceException, "Certificate already expired"));
                    continue;
                }
                // a deleted RA profile leaves its certificates without an authority to revoke them at
                if (target.raProfileUuid() == null) {
                    revocationResults
                            .add(new CARevocationResult(revocationRequest.requestContext, false,
                                    CARequestErrorCodes.NonRetryableServiceException, "Certificate has no RA profile"));
                    continue;
                }
                if (target.authorityUuid() == null) {
                    revocationResults
                            .add(new CARevocationResult(revocationRequest.requestContext, false,
                                    CARequestErrorCodes.NonRetryableServiceException,
                                    "The RA profile of the certificate has no authority"));
                    continue;
                }

                ClientCertificateRevocationDto revocationDto = new ClientCertificateRevocationDto();
                revocationDto.setReason(CertificateRevocationReason.UNSPECIFIED);
                revocationDto.setAttributes(new ArrayList<>());

                // if certificate is already revoked, do not try to revoke by CA
                if (target.state() != CertificateState.REVOKED) {
                    clientOperationService
                            .revokeCertificate(SecuredParentUUID.fromUUID(target.authorityUuid()),
                                    SecuredUUID.fromUUID(target.raProfileUuid()), target.uuid().toString(),
                                    revocationDto);
                }

                revocationResults
                        .add(new CARevocationResult(revocationRequest.requestContext, true, CARequestErrorCodes.None,
                                ""));
                logger
                        .debug(MarkerFactory.getMarker("scheduleInfo"),
                                "Certificate for Intune revocation processed successfully: UUID={}, serialNumber={}, fingerprint={}",
                                target.uuid(), target.serialNumber(), target.fingerprint());
            } catch (Exception e) {
                logger
                        .warn(MarkerFactory.getMarker("scheduleInfo"),
                                "Failed to revoke certificate for Intune request: issuerDN={}, serialNumber={}, {}",
                                revocationRequest.issuerName, revocationRequest.serialNumber, describeForLog(target),
                                RedactedFailure.forLog(e));
                revocationResults
                        .add(new CARevocationResult(revocationRequest.requestContext, false,
                                CARequestErrorCodes.RetryableServiceException, messageForIntune(e)));
            }
        }

        return revocationResults;
    }

    /** What the platform knows of the certificate a failed request concerns; none of it comes from a connector. */
    private static String describeForLog(RevocationTarget target) {
        return target == null
                ? "certificate not read"
                : "certificate=%s, state=%s, raProfile=%s"
                        .formatted(target.uuid(), target.state(), target.raProfileUuid());
    }

    /**
     * Intune is an outside party, so it gets fixed text only. A connector's words may name hosts, URLs or the secrets
     * the call carried, and a connector's 422 arrives as the same {@code ValidationException} the platform refuses
     * with, so no exception's own text is safe to forward. The log keeps the failure with the certificate, its state
     * and its RA profile, but through {@link RedactedFailure}, without its text, whenever a connector may have written
     * part of it, which includes every {@code ValidationException}.
     */
    private static String messageForIntune(Exception failure) {
        return failure instanceof ConnectorException
                ? "The authority could not revoke the certificate"
                : "Failed to revoke certificate";
    }

    private Optional<RevocationTarget> readRevocationTarget(String issuerDnNormalized, String serialNumber) {
        return transactionHandler
                .runInTransaction(() -> certificateRepository
                        .findByIssuerDnNormalizedAndSerialNumber(issuerDnNormalized, serialNumber)
                        .map(RevocationTarget::of));
    }

    private void uploadRevocationResults(IntuneRevocationClient intuneRevocationClient,
            List<CARevocationResult> revocationResults) throws Exception {
        // we upload only when there are some results
        if (!revocationResults.isEmpty()) {
            String uploadTransactionId = UUID.randomUUID().toString();

            if (logger.isDebugEnabled()) {
                logger
                        .debug(MarkerFactory.getMarker("scheduleInfo"),
                                "Uploading {} revocation results: transactionId={}", revocationResults.size(),
                                uploadTransactionId);
            }

            intuneRevocationClient.UploadRevocationResults(uploadTransactionId, revocationResults);
        }
    }

    /**
     * What revoking a certificate needs, read while its RA profile can still be loaded. The RA profile and authority
     * are null for a certificate whose RA profile was deleted.
     */
    private record RevocationTarget(UUID uuid, UUID raProfileUuid, UUID authorityUuid, CertificateState state,
            CertificateValidationStatus validationStatus, String serialNumber, String fingerprint) {

        static RevocationTarget of(X509CertificateEntity certificate) {
            // Rarely, an RA profile deleted between the certificate query and this lazy load fails the load, and the
            // request is answered as retryable even when the certificate is already revoked; the next run reads the
            // certificate without the RA profile and answers it as usual.
            RaProfile raProfile = certificate.getRaProfile();
            UUID authorityUuid = raProfile == null ? null : raProfile.getAuthorityInstanceReferenceUuid();
            return new RevocationTarget(certificate.getUuid(), certificate.getRaProfileUuid(), authorityUuid,
                    certificate.getState(), certificate.getValidationStatus(), certificate.getSerialNumber(),
                    certificate.getFingerprint());
        }
    }

}
