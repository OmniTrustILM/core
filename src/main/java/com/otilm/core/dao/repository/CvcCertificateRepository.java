package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.CvcCertificateEntity;
import java.util.List;
import org.springframework.data.jpa.repository.EntityGraph;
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
}
