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
        ScepTransaction scepTransaction = new ScepTransaction();
        scepTransaction.setTransactionId(transactionId);
        scepTransaction.setCertificateUuid(certificateUuid);
        scepTransaction.setScepProfileUuid(scepProfileUuid);
        if (signerKeyFingerprint != null) {
            scepTransaction.setLegacySignerKeyFingerprint(signerKeyFingerprint);
            scepTransaction.setDeliveryChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        }
        scepTransactionRepository.save(scepTransaction);
    }

    /**
     * Records the renewal in the transaction storing the successor. A concurrent claimant rolls back its own submission
     * and can answer from the winner's mapping instead.
     */
    public void bindRenewal(@Sensitive ScepTransaction transaction) {
        ProtocolChallengeSource source = transaction.getDeliveryChallengeSource();
        if (scepTransactionRepository
                .bindRenewal(transaction.getScepProfileUuid(), transaction.getTransactionId(),
                        transaction.getCertificateUuid(), transaction.getRenewalRaProfileUuid(),
                        transaction.getRenewalAuthorityUuid(), transaction.getRenewalSignerFingerprint(),
                        transaction.getRenewalRequestFingerprint(), source == null ? null : source.name(),
                        transaction.getDeliveryChallengeCiphertext()) == 0) {
            throw new IllegalStateException("SCEP transaction was already claimed");
        }
    }

    /** Drops a mapping staged for a completion that was then rejected before anything was published. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void discardPollMapping(String transactionId, UUID scepProfileUuid) {
        scepTransactionRepository
                .deleteByTransactionIdAndScepProfileUuidAndRenewalIsNull(transactionId, scepProfileUuid);
    }
}
