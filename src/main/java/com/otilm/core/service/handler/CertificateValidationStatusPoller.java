package com.otilm.core.service.handler;

import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.IssuedLeafValidation;
import com.otilm.core.util.MetaDefinitions;
import java.util.Date;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Resolves a freshly-issued certificate's {@link CertificateValidationStatus}, waiting briefly for the asynchronous
 * post-issuance validation to land. Shared by the CMP and SCEP handlers so the wait budget and the resolve/fallback
 * policy live in one place.
 */
@Slf4j
@Component
public class CertificateValidationStatusPoller {

    /**
     * Sampling interval. The event-driven post-issuance validation typically lands ~100 ms after the certificate
     * reaches ISSUED, so a sub-second interval avoids overshooting.
     */
    private static final long POLL_INTERVAL_MS = 250L;

    /**
     * Default wait budget for {@link #resolveOrKeep(CertificateDetail)}. The validation listener typically lands within
     * ~100 ms of issuance; 3 s covers slow OCSP/CRL checks without stretching the request unreasonably.
     */
    private static final long DEFAULT_WAIT_MS = 3_000L;

    private CertificateRepository certificateRepository;

    private TransactionTemplate sampleTransaction;

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        TransactionTemplate readOnlyTransaction = new TransactionTemplate(transactionManager);
        readOnlyTransaction.setReadOnly(true);
        this.sampleTransaction = readOnlyTransaction;
    }

    /**
     * Resolve {@code certificate}'s validation status, waiting up to the default budget if it is still
     * {@code NOT_CHECKED}.
     *
     * <p>
     * Validation is advanced asynchronously — event-driven on the validation-listener thread right after issuance, with
     * the hourly batch as fallback. An already-resolved status is returned as-is (no DB hit). A {@code NOT_CHECKED}
     * status is polled so a definitively bad status can still be caught; if it never resolves within the budget (or the
     * certificate can no longer be found, or the thread is interrupted) the caller gets {@code NOT_CHECKED} back and
     * decides the fallback — it is a transient state, not a verdict.
     * </p>
     *
     * <p>
     * Each sample reads only the status ({@link CertificateRepository#findValidationStatusByUuid}): under open-in-view
     * the request's EntityManager may hold the certificate as the caller loaded it, and an entity read would return
     * that copy for the whole budget. The caller's transaction is suspended ({@link Propagation#NOT_SUPPORTED}) so a
     * sample cannot flush the caller's changes and hold their row locks across the sleeps; each sample runs in its own
     * short read-only transaction.
     * </p>
     *
     * @param certificate the certificate whose status to resolve (its DTO status is the starting point)
     * @return the validation status observed when the wait ended
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public CertificateValidationStatus resolveOrKeep(CertificateDetail certificate) {
        return resolveOrKeep(certificate, DEFAULT_WAIT_MS);
    }

    /**
     * Budget-parameterised variant of {@link #resolveOrKeep(CertificateDetail)}. Package-private so unit tests can
     * drive a short wait; not the transactional entry point — it is invoked from the public method, which has already
     * suspended the caller's transaction.
     */
    CertificateValidationStatus resolveOrKeep(CertificateDetail certificate, long budgetMs) {
        return resolveOrKeep(UUID.fromString(certificate.getUuid()), certificate.getValidationStatus(), budgetMs);
    }

    /**
     * Variant of {@link #resolveOrKeep(CertificateDetail)} for a caller that holds only the certificate's UUID and the
     * validation status it last read.
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public CertificateValidationStatus resolveOrKeep(UUID certUuid, CertificateValidationStatus currentStatus) {
        return resolveOrKeep(certUuid, currentStatus, DEFAULT_WAIT_MS);
    }

    private CertificateValidationStatus resolveOrKeep(UUID certUuid, CertificateValidationStatus currentStatus,
            long budgetMs) {
        if (currentStatus != CertificateValidationStatus.NOT_CHECKED) {
            return currentStatus;
        }
        long deadline = System.currentTimeMillis() + budgetMs;
        try {
            Optional<CertificateValidationStatus> status = readStatus(certUuid);
            while (status.isPresent() && status.get() == CertificateValidationStatus.NOT_CHECKED) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    break;
                }
                // Clamp to the remaining budget so total wait never exceeds budgetMs, even
                // when budgetMs is smaller than one sampling interval.
                TimeUnit.MILLISECONDS.sleep(Math.min(POLL_INTERVAL_MS, remaining));
                status = readStatus(certUuid);
            }
            if (status.isEmpty()) {
                log.warn("UUID={} | certificate not found while waiting for validation status", certUuid);
                return currentStatus;
            }
            return status.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.debug("UUID={} | validation-status wait interrupted; keeping current status", certUuid);
            return currentStatus;
        }
    }

    /**
     * Recheck an apparent failure before delivery. A concurrent revalidation may already have cleared it. The scalar
     * projection sees committed updates even when SCEP has the leaf managed in its transaction. Only a returned FAILED
     * status still requires a complete, acceptable issuer path before delivery.
     */
    @Transactional(readOnly = true)
    public Optional<CertificateValidationStatus> resolveFailedLeafForDelivery(UUID uuid) {
        return certificateRepository
                .findIssuedLeafValidation(uuid, new Date())
                .filter(leaf -> leaf.status() == CertificateValidationStatus.VALID
                        || leaf.status() == CertificateValidationStatus.EXPIRING
                        || (leaf.status() == CertificateValidationStatus.FAILED && leaf.checks() != null
                                && isRevocationOnlyFailure(leaf.checks())))
                .map(IssuedLeafValidation::status);
    }

    private boolean isRevocationOnlyFailure(String json) {
        Map<CertificateValidationCheck, CertificateValidationCheckDto> checks;
        try {
            checks = MetaDefinitions.deserializeValidation(json);
        } catch (IllegalStateException e) {
            return false;
        }
        if (checks == null || checks.isEmpty() || checks.containsValue(null)) {
            return false;
        }

        Map<CertificateValidationCheck, CertificateValidationStatus> statuses = new EnumMap<>(
                CertificateValidationCheck.class);
        checks.forEach((check, result) -> statuses.put(check, result.getStatus()));
        CertificateValidationStatus validity = statuses.get(CertificateValidationCheck.CERTIFICATE_VALIDITY);
        CertificateValidationStatus ocsp = statuses.get(CertificateValidationCheck.OCSP_VERIFICATION);
        CertificateValidationStatus crl = statuses.get(CertificateValidationCheck.CRL_VERIFICATION);
        return statuses.get(CertificateValidationCheck.CERTIFICATE_CHAIN) == CertificateValidationStatus.VALID
                && statuses.get(CertificateValidationCheck.SIGNATURE_VERIFICATION) == CertificateValidationStatus.VALID
                && statuses.get(CertificateValidationCheck.BASIC_CONSTRAINTS) == CertificateValidationStatus.VALID
                && statuses.get(CertificateValidationCheck.KEY_USAGE) == CertificateValidationStatus.NOT_CHECKED
                && (validity == CertificateValidationStatus.VALID || validity == CertificateValidationStatus.EXPIRING)
                && (ocsp == CertificateValidationStatus.FAILED || crl == CertificateValidationStatus.FAILED)
                && (ocsp == CertificateValidationStatus.FAILED || ocsp == CertificateValidationStatus.NOT_CHECKED)
                && (crl == CertificateValidationStatus.FAILED || crl == CertificateValidationStatus.NOT_CHECKED);
    }

    private Optional<CertificateValidationStatus> readStatus(UUID certUuid) {
        return sampleTransaction.execute(status -> certificateRepository.findValidationStatusByUuid(certUuid));
    }
}
