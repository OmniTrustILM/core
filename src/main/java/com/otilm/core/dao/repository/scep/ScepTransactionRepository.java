package com.otilm.core.dao.repository.scep;

import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface ScepTransactionRepository extends SecurityFilterRepository<ScepTransaction, UUID> {
    Optional<ScepProfile> findByUuid(UUID uuid);

    Optional<ScepTransaction> findByTransactionId(String transactionId);

    Optional<ScepTransaction> findByTransactionIdAndScepProfile(String transactionId, ScepProfile scepProfile);

    boolean existsByTransactionIdAndScepProfileAndRenewalIsNull(String transactionId, ScepProfile scepProfile);

    Optional<ScepTransaction> findByTransactionIdAndScepProfileAndRenewalIsNull(String transactionId,
            ScepProfile scepProfile);

    Optional<ScepTransaction> findByTransactionIdAndScepProfileAndRenewalIsTrue(String transactionId,
            ScepProfile scepProfile);

    void deleteByTransactionIdAndScepProfileUuidAndRenewalIsNull(String transactionId, UUID scepProfileUuid);

    /**
     * Binds a renewal to its successor in the submission transaction. Flush first for the successor foreign key. The
     * unique constraint arbitrates concurrent renewals without requiring old enrolment rows to be rewritten.
     */
    @Modifying(flushAutomatically = true)
    @Query(value = """
            INSERT INTO {h-schema}scep_transaction
                (uuid, scep_profile_uuid, transaction_id, certificate_uuid, renewal, renewal_ra_profile_uuid,
                 renewal_authority_uuid, renewal_signer_fingerprint, renewal_request_fingerprint)
            SELECT :uuid, :scepProfileUuid, :transactionId, :certificateUuid, TRUE, :raProfileUuid,
                :authorityUuid, :signerFingerprint, :requestFingerprint
            WHERE NOT EXISTS (SELECT 1 FROM {h-schema}scep_transaction
                WHERE scep_profile_uuid = :scepProfileUuid AND transaction_id = :transactionId)
            ON CONFLICT (scep_profile_uuid, transaction_id, renewal) DO NOTHING
            """, nativeQuery = true)
    int bindRenewal(@Param("uuid") UUID uuid, @Param("scepProfileUuid") UUID scepProfileUuid,
            @Param("transactionId") String transactionId, @Param("certificateUuid") UUID certificateUuid,
            @Param("raProfileUuid") UUID raProfileUuid, @Param("authorityUuid") UUID authorityUuid,
            @Param("signerFingerprint") String signerFingerprint,
            @Param("requestFingerprint") String requestFingerprint);
}
