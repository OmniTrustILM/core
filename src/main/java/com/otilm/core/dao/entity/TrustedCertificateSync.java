package com.otilm.core.dao.entity;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificateApplyState;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;
import java.util.UUID;
import lombok.Getter;
import lombok.Setter;

/**
 * Health of the comparison between the trusted certificates and the platform: one row, inserted by the migration.
 */
@Getter
@Setter
@Entity
@Table(name = "trusted_certificate_sync")
public class TrustedCertificateSync extends UniquelyIdentified {

    public static final UUID SINGLETON_UUID = UUID.fromString("00000000-0000-0000-0000-000000000001");

    @Column(name = "initial_import_done", nullable = false)
    private boolean initialImportDone;

    @Column(name = "last_successful_check_at")
    private OffsetDateTime lastSuccessfulCheckAt;

    @Column(name = "last_error", columnDefinition = "TEXT")
    private String lastError;

    /** The last platform deployment of the trusted certificates, absent until Core starts or sees one. */
    @Column(name = "last_apply_deployment_id")
    private Long lastApplyDeploymentId;

    @Enumerated(EnumType.STRING)
    @Column(name = "last_apply_state", columnDefinition = "TEXT")
    private TrustedCertificateApplyState lastApplyState;

    @Column(name = "last_apply_started_at")
    private OffsetDateTime lastApplyStartedAt;

    @Column(name = "last_apply_finished_at")
    private OffsetDateTime lastApplyFinishedAt;

    // No-op overrides required by S2160: identity and hashing stay UUID-based, and the added columns never affect
    // equality.
    @Override
    public boolean equals(Object o) {
        return super.equals(o);
    }

    @Override
    public int hashCode() {
        return super.hashCode();
    }
}
