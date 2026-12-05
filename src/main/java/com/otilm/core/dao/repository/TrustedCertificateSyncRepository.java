package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.TrustedCertificateSync;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface TrustedCertificateSyncRepository extends JpaRepository<TrustedCertificateSync, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT s FROM TrustedCertificateSync s WHERE s.uuid = :uuid")
    Optional<TrustedCertificateSync> findByUuidForUpdate(@Param("uuid") UUID uuid);
}
