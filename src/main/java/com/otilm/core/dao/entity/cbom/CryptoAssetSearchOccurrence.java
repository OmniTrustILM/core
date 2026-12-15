package com.otilm.core.dao.entity.cbom;

import com.otilm.core.dao.entity.UniquelyIdentified;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.util.UUID;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.Check;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;

/** Searchable facts that belong to one observed occurrence of an asset in an exact CBOM revision. */
@Getter
@Setter
@Entity
@Table(name = "crypto_asset_search_occurrence",
        indexes = @Index(name = "idx_crypto_asset_search_occurrence_source", columnList = "source_uuid"))
@Check(name = "ck_crypto_asset_search_occurrence_port", constraints = "port BETWEEN 1 AND 65535")
public class CryptoAssetSearchOccurrence extends UniquelyIdentified {

    @Column(name = "source_uuid", nullable = false)
    private UUID sourceUuid;

    @OnDelete(action = OnDeleteAction.CASCADE)
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "source_uuid", insertable = false, updatable = false,
            foreignKey = @ForeignKey(name = "crypto_asset_search_occurrence_to_source_key"))
    private CryptoAssetSource source;

    @Column(name = "evidence_index")
    private Integer evidenceIndex;

    @Column(name = "component_ref", columnDefinition = "TEXT")
    private String componentRef;

    @Column(name = "occurrence_index", nullable = false)
    private int occurrenceIndex;

    @Column(name = "location", columnDefinition = "TEXT")
    private String location;

    @Column(name = "producer_host", columnDefinition = "TEXT")
    private String producerHost;

    @Column(name = "service", columnDefinition = "TEXT")
    private String service;

    @Column(name = "port")
    private Integer port;

    @Override
    public boolean equals(Object other) {
        return super.equals(other);
    }

    @Override
    public int hashCode() {
        return super.hashCode();
    }
}
