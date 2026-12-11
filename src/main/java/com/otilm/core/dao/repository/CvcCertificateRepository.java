package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.CvcCertificateEntity;
import java.util.List;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

/** Repository of card verifiable certificates. It inherits the queries every certificate type shares. */
@Repository
public interface CvcCertificateRepository extends CertificateBaseRepository<CvcCertificateEntity> {

    /**
     * The certificates with the holder reference, in no order. There is more than one when a rollover or a renewal kept
     * the reference, and a request that is still pending carries it too, without content.
     */
    @EntityGraph(attributePaths = {"certificateContent"})
    List<CvcCertificateEntity> findByHolderReference(String holderReference);

    /**
     * The terminal types the stored certificates state, across every certificate, so a caller must be allowed to see
     * all.
     */
    @Query("select distinct c.terminalType from CvcCertificateEntity c where c.terminalType is not null")
    List<String> findDistinctTerminalType();
}
