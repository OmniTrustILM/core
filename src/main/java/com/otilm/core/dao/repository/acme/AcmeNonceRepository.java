package com.otilm.core.dao.repository.acme;

import com.otilm.core.dao.entity.acme.AcmeNonce;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.util.Date;
import java.util.Optional;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AcmeNonceRepository extends SecurityFilterRepository<AcmeNonce, Long> {
    Optional<AcmeNonce> findByNonce(String nonce);

    /**
     * Deletes the nonces that expired before the given time, in one statement, so a nonce a request uses up at the same
     * time is skipped rather than failing the delete.
     *
     * @return the number of nonces deleted
     */
    @Modifying(flushAutomatically = true)
    @Query("DELETE FROM acme_nonce n WHERE n.expires < :expires")
    Long deleteByExpiresBefore(@Param("expires") Date expires);

    /**
     * Deletes the nonce if it has not expired yet.
     *
     * @return 1 when the nonce was there and still valid, 0 otherwise
     */
    @Modifying(flushAutomatically = true)
    @Query("DELETE FROM acme_nonce n WHERE n.nonce = :nonce AND n.expires > :now")
    int deleteUnexpired(@Param("nonce") String nonce, @Param("now") Date now);
}
