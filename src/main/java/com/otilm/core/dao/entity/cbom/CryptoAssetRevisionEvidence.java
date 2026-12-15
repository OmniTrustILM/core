package com.otilm.core.dao.entity.cbom;

import com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.UniquelyIdentified;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.util.Map;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.Check;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;
import org.hibernate.type.SqlTypes;

/** An occurrence kept after its original revision stopped contributing to the current inventory. */
@Entity
@Getter
@Setter
@Table(name = "crypto_asset_revision_evidence",
        uniqueConstraints = @UniqueConstraint(name = "uq_crypto_asset_revision_evidence",
                columnNames = {"asset_uuid", "observed_cbom_uuid", "position_key"}))
@Check(constraints = "status IN ('HISTORICAL', 'UNVERIFIED', 'CONFIRMED_REMOVED')")
public class CryptoAssetRevisionEvidence extends UniquelyIdentified {

    // History stays readable even when the asset's final live source has been confirmed removed.
    @Column(name = "asset_uuid", nullable = false)
    private UUID assetUuid;

    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    @Column(name = "asset_identity_key", nullable = false, updatable = false, columnDefinition = "TEXT")
    private String assetIdentityKey;

    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    @Column(name = "asset_ruleset_version", nullable = false, updatable = false)
    private int assetRulesetVersion;

    @Column(name = "asset_name", columnDefinition = "TEXT")
    private String assetName;

    @Column(name = "observed_cbom_uuid", nullable = false)
    private UUID observedCbomUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @OnDelete(action = OnDeleteAction.CASCADE)
    @JoinColumn(name = "observed_cbom_uuid", insertable = false, updatable = false)
    private Cbom observedCbom;

    @Column(name = "assessed_cbom_uuid")
    private UUID assessedCbomUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @OnDelete(action = OnDeleteAction.SET_NULL)
    @JoinColumn(name = "assessed_cbom_uuid", insertable = false, updatable = false)
    private Cbom assessedCbom;

    @Column(name = "location", nullable = false, columnDefinition = "TEXT")
    private String location;

    @Column(name = "position_key", nullable = false, columnDefinition = "TEXT")
    private String positionKey;

    @SuppressWarnings("java:S1948")
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "evidence", nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> evidence;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, columnDefinition = "TEXT")
    private CbomRevisionEvidenceStatus status;

    @Override
    public boolean equals(Object other) {
        return super.equals(other);
    }

    @Override
    public int hashCode() {
        return super.hashCode();
    }
}
