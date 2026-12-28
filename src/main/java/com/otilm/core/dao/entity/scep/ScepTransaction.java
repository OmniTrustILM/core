package com.otilm.core.dao.entity.scep;

import com.fasterxml.jackson.annotation.JsonBackReference;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.UniquelyIdentified;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.util.Objects;
import java.util.UUID;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.proxy.HibernateProxy;

@Getter
@Setter
@ToString
@RequiredArgsConstructor
@Entity
@Table(name = "scep_transaction", uniqueConstraints = @UniqueConstraint(name = "scep_renewal_transaction_scope_key",
        columnNames = {"scep_profile_uuid", "transaction_id", "renewal_signer_fingerprint"}))
public class ScepTransaction extends UniquelyIdentified {

    @Column(name = "transaction_id")
    private String transactionId;

    @OneToOne(fetch = FetchType.LAZY)
    @JsonBackReference
    @JoinColumn(name = "certificate_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private Certificate certificate;

    @Column(name = "certificate_uuid")
    private UUID certificateUuid;

    @OneToOne(fetch = FetchType.LAZY)
    @JsonBackReference
    @JoinColumn(name = "scep_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private ScepProfile scepProfile;

    @Column(name = "scep_profile_uuid")
    private UUID scepProfileUuid;

    /** Null for legacy enrolments, so their pre-existing transaction IDs need no deduplication. */
    @Column(name = "renewal")
    private Boolean renewal;

    @Column(name = "renewal_ra_profile_uuid")
    private UUID renewalRaProfileUuid;

    @Column(name = "renewal_authority_uuid")
    private UUID renewalAuthorityUuid;

    @Column(name = "renewal_signer_fingerprint")
    private String renewalSignerFingerprint;

    @Column(name = "renewal_request_fingerprint")
    private String renewalRequestFingerprint;

    @Column(name = "legacy_signer_key_fingerprint", length = 64)
    private String legacySignerKeyFingerprint;

    @Enumerated(EnumType.STRING)
    @Column(name = "delivery_challenge_source")
    private ProtocolChallengeSource deliveryChallengeSource;

    @Column(name = "delivery_challenge_ciphertext")
    @JsonIgnore
    @ToString.Exclude
    private String deliveryChallengeCiphertext;

    public void setCertificate(Certificate certificate) {
        this.certificate = certificate;
        if (certificate != null) {
            certificateUuid = certificate.getUuid();
        }
    }

    public void setScepProfile(ScepProfile scepProfile) {
        this.scepProfile = scepProfile;
        if (scepProfile != null) {
            this.scepProfileUuid = scepProfile.getUuid();
        }
    }

    @Override
    public final boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null) {
            return false;
        }
        Class<?> oEffectiveClass = o instanceof HibernateProxy
                ? ((HibernateProxy) o).getHibernateLazyInitializer().getPersistentClass()
                : o.getClass();
        Class<?> thisEffectiveClass = this instanceof HibernateProxy
                ? ((HibernateProxy) this).getHibernateLazyInitializer().getPersistentClass()
                : this.getClass();
        if (thisEffectiveClass != oEffectiveClass) {
            return false;
        }
        ScepTransaction that = (ScepTransaction) o;
        return getUuid() != null && Objects.equals(getUuid(), that.getUuid());
    }

    @Override
    public final int hashCode() {
        return this instanceof HibernateProxy
                ? ((HibernateProxy) this).getHibernateLazyInitializer().getPersistentClass().hashCode()
                : getClass().hashCode();
    }
}
