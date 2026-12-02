package com.otilm.core.dao.entity;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.Check;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * What ILM trusts an inventory certificate for, and what the platform last reported about it.
 *
 * <p>
 * {@code validation} and {@code platform} are the intent an administrator set. A row with both false exists only while
 * {@code platformRemovalPending} is set: the platform was asked to drop the certificate and has not confirmed it yet.
 * The {@code platformState} columns hold the last observed platform state, never intent.
 */
@Getter
@Setter
@Entity
@Table(name = "trusted_certificate")
@Check(name = "ck_trusted_certificate_purpose", constraints = "validation OR platform OR platform_removal_pending")
// Intent and observation are written by different actors; a save writes only the columns it changed.
@DynamicUpdate
public class TrustedCertificate extends UniquelyIdentified {

    @Column(name = "certificate_uuid", nullable = false, unique = true)
    private UUID certificateUuid;

    // Typed to the X.509 subclass: trust is X.509 only, and only that subclass maps the DNs and SANs a trust list
    // shows.
    @ToString.Exclude
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "certificate_uuid", insertable = false, updatable = false)
    private X509CertificateEntity certificate;

    @Column(name = "validation", nullable = false)
    private boolean validation;

    @Column(name = "platform", nullable = false)
    private boolean platform;

    @Column(name = "platform_removal_pending", nullable = false)
    private boolean platformRemovalPending;

    /**
     * The purposes {@code validation} and {@code platform} hold, as the certificate and trusted certificate filters
     * read them. The database derives it on every write, so a row read before a change keeps the value it was read
     * with.
     */
    @Setter(AccessLevel.NONE)
    @Column(name = "purposes", columnDefinition = "text[] generated always as (array_remove(array["
            + "case when validation then 'VALIDATION' end, case when platform then 'PLATFORM' end], null)) stored",
            insertable = false, updatable = false)
    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.ARRAY)
    private List<TrustedCertificatePurpose> purposes = new ArrayList<>();

    @Column(name = "platform_uuid", length = 36)
    private String platformUuid;

    @Enumerated(EnumType.STRING)
    @Column(name = "platform_state", columnDefinition = "TEXT")
    private TrustedCertificatePlatformState platformState;

    @Column(name = "platform_state_message", columnDefinition = "TEXT")
    private String platformStateMessage;

    @Column(name = "platform_state_checked_at")
    private OffsetDateTime platformStateCheckedAt;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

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
