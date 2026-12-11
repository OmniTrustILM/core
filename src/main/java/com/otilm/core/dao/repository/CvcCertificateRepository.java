package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.CvcCertificateEntity;
import java.util.List;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

/** Repository of card verifiable certificates. It inherits the queries every certificate type shares. */
@Repository
public interface CvcCertificateRepository extends CertificateBaseRepository<CvcCertificateEntity> {

    @Modifying
    @Query(value = """
            INSERT INTO {h-schema}certificate (
                uuid, i_author, i_cre, i_upd, certificate_content_id, certificate_type, fingerprint,
                state, validation_status, compliance_status, subject_type, archived,
                common_name, issuer_common_name, not_before, not_after,
                public_key_fingerprint, public_key_algorithm, key_size, signature_algorithm,
                holder_reference, authority_reference, role, terminal_type, access_rights)
            VALUES (
                :#{#cert.uuid}, :#{#cert.author}, :#{#cert.created}, :#{#cert.updated}, :#{#cert.certificateContentId},
                :#{#cert.certificateType.name()}, :#{#cert.fingerprint}, :#{#cert.state.name()}, :#{#cert.validationStatus.name()},
                :#{#cert.complianceStatus.name()}, :#{#cert.subjectType.name()}, :#{#cert.archived},
                :#{#cert.commonName}, :#{#cert.issuerCommonName}, :#{#cert.notBefore}, :#{#cert.notAfter},
                :#{#cert.publicKeyFingerprint}, :#{#cert.publicKeyAlgorithm}, :#{#cert.keySize}, :#{#cert.signatureAlgorithm},
                :#{#cert.holderReference}, :#{#cert.authorityReference}, :#{#cert.role}, :#{#cert.terminalType}, :#{#cert.accessRights})
            ON CONFLICT (fingerprint) DO NOTHING
            """,
            nativeQuery = true)
    int insertWithFingerprintConflictResolve(@Param("cert") CvcCertificateEntity certificate);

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
