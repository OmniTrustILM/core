package com.otilm.core.dao.repository;

import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface CertificateRequestRepository extends ComplianceSubjectRepository<CertificateRequestEntity> {

    Optional<CertificateRequestEntity> findByUuid(final UUID uuid);

    Optional<CertificateRequestEntity> findByUuidIn(final List<UUID> uuids);

    @Query("SELECT r.uuid FROM CertificateRequestEntity r WHERE r.uuid IN :uuids"
            + " AND NOT EXISTS (SELECT 1 FROM Certificate c WHERE c.certificateRequestUuid = r.uuid)")
    List<UUID> findUuidsWithoutCertificate(@Param("uuids") Collection<UUID> uuids);

    @Modifying
    @Query("DELETE FROM CertificateRequestEntity r WHERE r.uuid IN :uuids")
    int deleteByUuidIn(@Param("uuids") Collection<UUID> uuids);

    /**
     * The CSR of an X.509 request that holds no key usage, read as values so that the request does not become managed
     * in the caller's persistence context, where a later read would return it as it was before its key usage is
     * recorded.
     */
    @Query("""
            SELECT r.certificateRequestFormat AS format, r.content AS content
              FROM X509CertificateRequestEntity r
             WHERE r.uuid = :uuid AND r.keyUsage = 0
            """)
    Optional<StoredCsr> findCsrWhereNoKeyUsage(@Param("uuid") UUID uuid);

    @Modifying
    @Query("UPDATE X509CertificateRequestEntity r SET r.keyUsage = :keyUsage, r.updated = :now"
            + " WHERE r.uuid = :uuid AND r.keyUsage = 0")
    int recordKeyUsageWhereNone(@Param("uuid") UUID uuid, @Param("keyUsage") int keyUsage,
            @Param("now") OffsetDateTime now);

    interface StoredCsr {

        CertificateRequestFormat getFormat();

        String getContent();
    }
}
