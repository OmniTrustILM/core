package com.otilm.core.service.scep.impl;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.service.writer.Writer;
import java.util.UUID;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Commits SCEP registration tracking in its own transaction, independent of the request's outer transaction.
 *
 * <p>
 * Registration completion publishes the ISSUE message non-transactionally (a direct JMS send), so any tracking that
 * only becomes durable when the request's outer transaction commits could be rolled back after the message is already
 * on the broker — the certificate would then issue while the client's transactionId resolves to nothing. The poll
 * mapping is therefore recorded here, under {@code REQUIRES_NEW}, before the publish; a rejected completion (nothing
 * published) discards it again. A separate bean is required because {@code REQUIRES_NEW} advice is skipped on
 * self-invocation within the completing service.
 */
@Writer
public class ScepRegistrationTrackingWriter {

    private final ScepTransactionRepository scepTransactionRepository;

    public ScepRegistrationTrackingWriter(ScepTransactionRepository scepTransactionRepository) {
        this.scepTransactionRepository = scepTransactionRepository;
    }

    /**
     * Records the transactionId -> certificate mapping the client polls against, committed before the ISSUE publish.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordPollMapping(String transactionId, UUID certificateUuid, UUID scepProfileUuid,
            String signerKeyFingerprint) {
        ProtocolChallengeSource source = signerKeyFingerprint == null
                ? null
                : ProtocolChallengeSource.CERTIFICATE_REGISTRATION;
        saveEnrollment(transactionId, certificateUuid, scepProfileUuid, signerKeyFingerprint, source, null);
    }

    /** Stores the shared-password mapping in the transaction storing the enrollment. */
    public UUID recordSharedPasswordPollMapping(String transactionId, UUID certificateUuid, UUID scepProfileUuid,
            String signerKeyFingerprint, @Sensitive String ciphertext) {
        return saveEnrollment(transactionId, certificateUuid, scepProfileUuid, signerKeyFingerprint,
                ProtocolChallengeSource.PROTOCOL_DEFAULT, ciphertext);
    }

    private UUID saveEnrollment(String transactionId, UUID certificateUuid, UUID scepProfileUuid,
            String signerKeyFingerprint, ProtocolChallengeSource source, String ciphertext) {
        ScepTransaction scepTransaction = new ScepTransaction();
        scepTransaction.setTransactionId(transactionId);
        scepTransaction.setCertificateUuid(certificateUuid);
        scepTransaction.setScepProfileUuid(scepProfileUuid);
        scepTransaction.setLegacySignerKeyFingerprint(signerKeyFingerprint);
        scepTransaction.setDeliveryChallengeSource(source);
        scepTransaction.setDeliveryChallengeCiphertext(ciphertext);
        return scepTransactionRepository.save(scepTransaction).getUuid();
    }

    /**
     * Records the renewal in the transaction storing the successor. A concurrent claimant rolls back its own submission
     * and can answer from the winner's mapping instead.
     */
    public void bindRenewal(RenewalBinding binding, ProtocolChallengeSource source, @Sensitive String ciphertext) {
        if (scepTransactionRepository
                .bindRenewal(binding.scepProfileUuid(), binding.transactionId(), binding.certificateUuid(),
                        binding.raProfileUuid(), binding.authorityUuid(), binding.signerFingerprint(),
                        binding.requestFingerprint(), source == null ? null : source.name(), ciphertext) == 0) {
            throw new IllegalStateException("SCEP transaction was already claimed");
        }
    }

    public record RenewalBinding(String transactionId, UUID certificateUuid, UUID scepProfileUuid, UUID raProfileUuid,
            UUID authorityUuid, String signerFingerprint, String requestFingerprint) {
    }

    /** Drops only the enrollment mapping created by the failed submission. */
    public void discardUnpublishedEnrollment(UUID transactionUuid) {
        scepTransactionRepository.deleteById(transactionUuid);
    }

    /** Drops a mapping staged for a completion that was then rejected before anything was published. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void discardPollMapping(String transactionId, UUID scepProfileUuid) {
        scepTransactionRepository
                .deleteByTransactionIdAndScepProfileUuidAndRenewalIsNull(transactionId, scepProfileUuid);
    }
}
