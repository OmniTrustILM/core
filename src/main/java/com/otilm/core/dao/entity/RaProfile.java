package com.otilm.core.dao.entity;

import com.fasterxml.jackson.annotation.JsonBackReference;
import com.otilm.api.model.client.raprofile.RaProfileAcmeDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileCmpDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileScepDetailResponseDto;
import com.otilm.api.model.client.raprofile.SimplifiedRaProfileDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.raprofile.RaProfileCertificateValidationSettingsDto;
import com.otilm.api.model.core.raprofile.RaProfileDto;
import com.otilm.api.model.core.raprofile.RaProfileRenewalSettingsDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.est.EstProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.cmp.CmpConstants;
import com.otilm.core.service.model.Securable;
import com.otilm.core.service.scep.impl.ScepServiceImpl;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.DtoMapper;
import com.otilm.core.util.ObjectAccessControlMapper;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.io.Serializable;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.proxy.HibernateProxy;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@Getter
@Setter
@ToString
@RequiredArgsConstructor
@Entity
@Table(name = "ra_profile")
// Protocol activations and edits run on copies read long before they are written, across connector calls or a
// request's persistence context; writing only what each changed keeps what another wrote meanwhile.
@DynamicUpdate
public class RaProfile extends UniquelyIdentifiedAndAudited
        implements
            Serializable,
            DtoMapper<RaProfileDto>,
            Securable,
            ObjectAccessControlMapper<NameAndUuidDto> {

    @Column(name = "name")
    private String name;

    @Column(name = "description")
    private String description;

    @Column(name = "authority_instance_name")
    private String authorityInstanceName;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "authority_instance_ref_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    @JsonBackReference
    private AuthorityInstanceReference authorityInstanceReference;

    @Column(name = "authority_instance_ref_uuid")
    private UUID authorityInstanceReferenceUuid;

    @Setter(AccessLevel.NONE)
    @Column(name = "authority_binding_revision")
    private UUID authorityBindingRevision;

    @Setter(AccessLevel.NONE)
    @Column(name = "authority_bound_since", columnDefinition = "timestamp")
    private OffsetDateTime authorityBoundSince;

    @Column(name = "enabled")
    private Boolean enabled;

    @Column(name = "authority_certificate_uuid")
    private UUID authorityCertificateUuid;

    @OneToOne(mappedBy = "raProfile", fetch = FetchType.LAZY)
    @ToString.Exclude
    private RaProfileProtocolAttribute protocolAttribute;

    @OneToOne(mappedBy = "raProfile", fetch = FetchType.LAZY)
    @ToString.Exclude
    private RaProfileCertificateRequestAttribute requestAttribute;

    /**
     * Acme related objects for RA Profile
     */
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "acme_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private AcmeProfile acmeProfile;

    @Column(name = "acme_profile_uuid")
    private UUID acmeProfileUuid;

    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scep_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private ScepProfile scepProfile;

    @Column(name = "scep_profile_uuid")
    private UUID scepProfileUuid;

    /**
     * CMP protocol related objects for RA Profile
     */
    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "cmp_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private CmpProfile cmpProfile;

    @Column(name = "cmp_profile_uuid")
    private UUID cmpProfileUuid;

    /**
     * EST protocol related objects for RA Profile
     */
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "est_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private EstProfile estProfile;

    @Column(name = "est_profile_uuid")
    private UUID estProfileUuid;

    /**
     * Configuration of validation of certificates linked to the RA profile
     */

    @Column(name = "validation_enabled")
    private Boolean validationEnabled;

    @Column(name = "validation_frequency")
    private Integer validationFrequency;

    @Column(name = "expiring_threshold")
    private Integer expiringThreshold;

    @Column(name = "renewal_window_enabled", nullable = false)
    private boolean renewalWindowEnabled = false;

    @Column(name = "renewal_window_start_percent", nullable = false)
    private int renewalWindowStartPercent = 67;

    @Column(name = "renewal_window_end_percent", nullable = false)
    private int renewalWindowEndPercent = 80;

    @Column(name = "renewal_use_authority_info", nullable = false)
    private boolean renewalUseAuthorityInfo = false;

    @Column(name = "auto_renewal_enabled", nullable = false)
    private boolean autoRenewalEnabled = false;

    @Column(name = "auto_renewal_max_attempts", nullable = false)
    private int autoRenewalMaxAttempts = 5;

    public RaProfileAcmeDetailResponseDto mapToAcmeDto() {
        RaProfileAcmeDetailResponseDto dto = new RaProfileAcmeDetailResponseDto();
        if (acmeProfile == null) {
            dto.setAcmeAvailable(false);
            return dto;
        }
        dto.setName(acmeProfile.getName());
        dto.setUuid(acmeProfile.getUuid().toString());
        dto
                .setIssueCertificateAttributes(AttributeEngine
                        .getResponseAttributesFromBaseAttributes(AttributeDefinitionUtils
                                .deserialize(protocolAttribute.getAcmeIssueCertificateAttributes(),
                                        BaseAttribute.class)));
        dto
                .setRevokeCertificateAttributes(AttributeEngine
                        .getResponseAttributesFromBaseAttributes(AttributeDefinitionUtils
                                .deserialize(protocolAttribute.getAcmeRevokeCertificateAttributes(),
                                        BaseAttribute.class)));
        dto
                .setDirectoryUrl(ServletUriComponentsBuilder.fromCurrentContextPath().build().toUriString()
                        + AcmeConstants.ACME_URI_HEADER + "/raProfile/" + name + "/directory");
        dto.setAcmeAvailable(true);
        return dto;
    }

    public RaProfileScepDetailResponseDto mapToScepDto() {
        RaProfileScepDetailResponseDto dto = new RaProfileScepDetailResponseDto();
        if (scepProfile == null) {
            dto.setScepAvailable(false);
            return dto;
        }
        dto.setScepAvailable(true);
        dto
                .setUrl(ServletUriComponentsBuilder.fromCurrentContextPath().build().toUriString()
                        + ScepServiceImpl.SCEP_URL_PREFIX + "/raProfile/" + name + "/pkiclient.exe");
        dto.setName(scepProfile.getName());
        dto.setUuid(scepProfile.getUuid().toString());
        dto
                .setIssueCertificateAttributes(AttributeEngine
                        .getResponseAttributesFromBaseAttributes(AttributeDefinitionUtils
                                .deserialize(protocolAttribute.getScepIssueCertificateAttributes(),
                                        BaseAttribute.class)));
        return dto;
    }

    public RaProfileCmpDetailResponseDto mapToCmpDto() {
        RaProfileCmpDetailResponseDto dto = new RaProfileCmpDetailResponseDto();
        if (cmpProfile == null) {
            dto.setCmpAvailable(false);
            return dto;
        }
        dto.setName(cmpProfile.getName());
        dto.setUuid(cmpProfile.getUuid().toString());
        dto
                .setIssueCertificateAttributes(AttributeEngine
                        .getResponseAttributesFromBaseAttributes(AttributeDefinitionUtils
                                .deserialize(protocolAttribute.getCmpIssueCertificateAttributes(),
                                        BaseAttribute.class)));
        dto
                .setRevokeCertificateAttributes(AttributeEngine
                        .getResponseAttributesFromBaseAttributes(AttributeDefinitionUtils
                                .deserialize(protocolAttribute.getCmpRevokeCertificateAttributes(),
                                        BaseAttribute.class)));
        dto
                .setCmpUrl(ServletUriComponentsBuilder.fromCurrentContextPath().build().toUriString()
                        + CmpConstants.CMP_BASE_CONTEXT + "/raProfile/" + name);
        dto.setCmpAvailable(true);
        return dto;
    }

    public RaProfileDto mapToDtoSimple() {
        RaProfileDto dto = new RaProfileDto();
        dto.setUuid(this.uuid.toString());
        dto.setName(this.name);
        List<String> enabledProtocols = new ArrayList<>();
        if (acmeProfile != null) {
            enabledProtocols.add("ACME");
        }
        if (scepProfile != null) {
            enabledProtocols.add("SCEP");
        }
        if (cmpProfile != null) {
            enabledProtocols.add("CMP");
        }
        if (estProfile != null) {
            enabledProtocols.add("EST");
        }
        dto.setEnabledProtocols(enabledProtocols);
        dto.setDescription(this.description);
        dto.setAuthorityInstanceName(this.authorityInstanceName);
        try {
            dto.setAuthorityInstanceUuid(this.authorityInstanceReference.getUuid().toString());
        } catch (NullPointerException e) {
            dto.setAuthorityInstanceUuid(null);
        }
        dto.setEnabled(this.enabled);

        return dto;
    }

    public SimplifiedRaProfileDto mapToDtoSimplified() {
        SimplifiedRaProfileDto dto = new SimplifiedRaProfileDto();
        dto.setUuid(this.uuid.toString());
        dto.setName(this.name);
        dto.setEnabled(this.enabled);
        try {
            dto.setAuthorityInstanceUuid(this.authorityInstanceReference.getUuid().toString());
        } catch (NullPointerException e) {
            dto.setAuthorityInstanceUuid(null);
        }
        return dto;
    }

    @Override
    @Transient
    public RaProfileDto mapToDto() {
        RaProfileDto dto = new RaProfileDto();
        dto.setUuid(uuid.toString());
        dto.setName(name);
        dto.setDescription(this.description);
        dto.setEnabled(enabled);

        if (authorityInstanceReference != null) {
            dto.setAuthorityInstanceUuid(authorityInstanceReference.getUuid().toString());
            dto.setAuthorityInstanceName(this.authorityInstanceName);
            dto
                    .setLegacyAuthority(authorityInstanceReference.getConnector() == null
                            ? null
                            : authorityInstanceReference
                                    .getConnector()
                                    .getFunctionGroups()
                                    .stream()
                                    .anyMatch(fg -> fg
                                            .getFunctionGroup()
                                            .getCode()
                                            .equals(FunctionGroupCode.LEGACY_AUTHORITY_PROVIDER)));
        }

        RaProfileCertificateValidationSettingsDto validationSettingsDto = new RaProfileCertificateValidationSettingsDto();
        validationSettingsDto.setEnabled(validationEnabled);
        validationSettingsDto.setFrequency(validationFrequency);
        validationSettingsDto.setExpiringThreshold(expiringThreshold);
        dto.setCertificateValidationSettings(validationSettingsDto);

        RaProfileRenewalSettingsDto renewalSettingsDto = new RaProfileRenewalSettingsDto();
        renewalSettingsDto.setWindowEnabled(renewalWindowEnabled);
        renewalSettingsDto.setWindowStartPercent(renewalWindowStartPercent);
        renewalSettingsDto.setWindowEndPercent(renewalWindowEndPercent);
        renewalSettingsDto.setUseAuthorityRenewalInfo(renewalUseAuthorityInfo);
        renewalSettingsDto.setAutoRenewalEnabled(autoRenewalEnabled);
        renewalSettingsDto.setAutoRenewalMaxAttempts(autoRenewalMaxAttempts);
        dto.setRenewalSettings(renewalSettingsDto);

        return dto;
    }

    @Override
    public NameAndUuidDto mapToAccessControlObjects() {
        return new NameAndUuidDto(uuid.toString(), name);
    }

    public void setAuthorityInstanceReference(AuthorityInstanceReference authorityInstanceReference) {
        setAuthorityInstanceReferenceUuid(
                authorityInstanceReference == null ? null : authorityInstanceReference.getUuid());
        this.authorityInstanceReference = authorityInstanceReference;
    }

    public void setAuthorityInstanceReferenceUuid(UUID authorityUuid) {
        if (!Objects.equals(authorityInstanceReferenceUuid, authorityUuid)) {
            authorityInstanceReference = null;
            authorityInstanceReferenceUuid = authorityUuid;
            authorityBindingRevision = UUID.randomUUID();
            authorityBoundSince = authorityUuid == null ? null : OffsetDateTime.now(ZoneOffset.UTC);
        }
    }

    public void setAcmeProfile(AcmeProfile acmeProfile) {
        this.acmeProfile = acmeProfile;
        if (acmeProfile != null) {
            this.acmeProfileUuid = acmeProfile.getUuid();
        } else {
            this.acmeProfileUuid = null;
        }
    }

    public void setScepProfile(ScepProfile scepProfile) {
        this.scepProfile = scepProfile;
        if (scepProfile != null) {
            this.scepProfileUuid = scepProfile.getUuid();
        } else {
            this.scepProfileUuid = null;
        }
    }

    public void setCmpProfile(CmpProfile cmpProfile) {
        this.cmpProfile = cmpProfile;
        if (cmpProfile != null) {
            this.cmpProfileUuid = cmpProfile.getUuid();
        } else {
            this.cmpProfileUuid = null;
        }
    }

    public void setEstProfile(EstProfile estProfile) {
        this.estProfile = estProfile;
        if (estProfile != null) {
            this.estProfileUuid = estProfile.getUuid();
        } else {
            this.estProfileUuid = null;
        }
    }

    public RaProfileProtocolAttribute getProtocolAttribute() {
        if (protocolAttribute == null) {
            return new RaProfileProtocolAttribute();
        }
        return protocolAttribute;
    }

    public RaProfileCertificateRequestAttribute getRequestAttribute() {
        if (requestAttribute == null) {
            return new RaProfileCertificateRequestAttribute();
        }
        return requestAttribute;
    }

    @Override
    public final boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null) {
            return false;
        }
        Class<?> oEffectiveClass = o instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass()
                : o.getClass();
        Class<?> thisEffectiveClass = this instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass()
                : this.getClass();
        if (thisEffectiveClass != oEffectiveClass) {
            return false;
        }
        if (!(o instanceof RaProfile that)) {
            return false;
        }
        return getUuid() != null && Objects.equals(getUuid(), that.getUuid());
    }

    @Override
    public final int hashCode() {
        return this instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass().hashCode()
                : getClass().hashCode();
    }
}
