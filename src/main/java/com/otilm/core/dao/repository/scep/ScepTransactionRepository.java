package com.otilm.core.dao.repository.scep;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface ScepTransactionRepository extends SecurityFilterRepository<ScepTransaction, UUID> {
    Optional<ScepProfile> findByUuid(UUID uuid);

    List<ScepTransaction> findAllByTransactionIdAndScepProfile(String transactionId, ScepProfile scepProfile);

    boolean existsByTransactionIdAndScepProfileAndRenewalIsNull(String transactionId, ScepProfile scepProfile);

    boolean existsByTransactionIdAndScepProfileAndRenewalIsTrue(String transactionId, ScepProfile scepProfile);

    Optional<ScepTransaction> findByTransactionIdAndScepProfileAndRenewalIsNull(String transactionId,
            ScepProfile scepProfile);

    Optional<ScepTransaction> findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(
            String transactionId, ScepProfile scepProfile, String renewalSignerFingerprint);

    void deleteByTransactionIdAndScepProfileUuidAndRenewalIsNull(String transactionId, UUID scepProfileUuid);

    /**
     * Binds a renewal to its successor in the submission transaction. Flush first for the successor foreign key. The
     * unique constraint arbitrates concurrent submissions by the same signer. Other signers and legacy enrolments can
     * share the transaction ID.
     */
    @Modifying(flushAutomatically = true)
    @Query(value = """
            INSERT INTO {h-schema}scep_transaction
                (uuid, scep_profile_uuid, transaction_id, certificate_uuid, renewal, renewal_ra_profile_uuid,
                 renewal_authority_uuid, renewal_signer_fingerprint, renewal_request_fingerprint,
                 delivery_challenge_source, delivery_challenge_ciphertext)
            VALUES (gen_random_uuid(), :scepProfileUuid, :transactionId, :certificateUuid, TRUE, :raProfileUuid,
                :authorityUuid, :signerFingerprint, :requestFingerprint, :deliveryChallengeSource,
                :deliveryChallengeCiphertext)
            ON CONFLICT (scep_profile_uuid, transaction_id, renewal_signer_fingerprint) DO NOTHING
            """, nativeQuery = true)
    int bindRenewal(@Param("scepProfileUuid") UUID scepProfileUuid, @Param("transactionId") String transactionId,
            @Param("certificateUuid") UUID certificateUuid, @Param("raProfileUuid") UUID raProfileUuid,
            @Param("authorityUuid") UUID authorityUuid, @Param("signerFingerprint") String signerFingerprint,
            @Param("requestFingerprint") String requestFingerprint,
            @Param("deliveryChallengeSource") String deliveryChallengeSource,
            @Param("deliveryChallengeCiphertext") @Sensitive String deliveryChallengeCiphertext);
}
