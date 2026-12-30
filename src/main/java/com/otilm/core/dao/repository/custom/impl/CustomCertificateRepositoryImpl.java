package com.otilm.core.dao.repository.custom.impl;

import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.custom.CustomCertificateRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

public class CustomCertificateRepositoryImpl implements CustomCertificateRepository {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public void bulkUpdateQuery(String query) {
        entityManager.createQuery(query).executeUpdate();
    }

    @Override
    public Optional<Certificate> findAndLockFreshByUuid(UUID uuid) {
        return refreshUnderLock(uuid, LockModeType.PESSIMISTIC_WRITE, Map.of());
    }

    @Override
    public Optional<Certificate> findAndShareFreshByUuidNoWait(UUID uuid) {
        return refreshUnderLock(uuid, LockModeType.PESSIMISTIC_READ, Map.of("jakarta.persistence.lock.timeout", 0));
    }

    private Optional<Certificate> refreshUnderLock(UUID uuid, LockModeType lockMode, Map<String, Object> properties) {
        Certificate certificate = entityManager.find(Certificate.class, uuid);
        if (certificate == null) {
            return Optional.empty();
        }
        entityManager.refresh(certificate, lockMode, properties);
        return Optional.of(certificate);
    }
}
