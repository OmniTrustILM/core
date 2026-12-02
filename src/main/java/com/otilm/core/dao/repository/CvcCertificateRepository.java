package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.CvcCertificateEntity;
import java.util.List;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.stereotype.Repository;

/** Repository of card verifiable certificates. It inherits the queries every certificate type shares. */
@Repository
public interface CvcCertificateRepository extends CertificateBaseRepository<CvcCertificateEntity> {

    /** The certificates with the holder reference: more than one when a rollover kept the reference of a CVCA. */
    @EntityGraph(attributePaths = {"certificateContent"})
    List<CvcCertificateEntity> findByHolderReference(String holderReference);

    /** The certificates that name the holder reference as their authority, which are those it issued. */
    @EntityGraph(attributePaths = {"certificateContent"})
    List<CvcCertificateEntity> findByAuthorityReference(String authorityReference);
}
