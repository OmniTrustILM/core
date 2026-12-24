package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateEventHistory;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface CertificateEventHistoryRepository extends SecurityFilterRepository<CertificateEventHistory, Long> {
    List<CertificateEventHistory> findByCertificateOrderByCreatedDesc(Certificate certificate);

    @Query("""
            SELECT COUNT(issued) > 0 FROM CertificateEventHistory issued
            WHERE issued.certificateUuid = :certificateUuid AND issued.event = ISSUE AND issued.status = SUCCESS
                AND issued.message = :issueMessage
                AND NOT EXISTS (SELECT changed FROM CertificateEventHistory changed
                    WHERE changed.certificateUuid = issued.certificateUuid AND changed.event = UPDATE_RA_PROFILE
                        AND changed.status = SUCCESS AND changed.created >= issued.created)
            """)
    boolean hasCompletedIssuance(@Param("certificateUuid") UUID certificateUuid,
            @Param("issueMessage") String issueMessage);
}
