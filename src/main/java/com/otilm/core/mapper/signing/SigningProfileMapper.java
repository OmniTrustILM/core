package com.otilm.core.mapper.signing;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.signing.profile.SigningProfileDto;
import com.otilm.api.model.client.signing.profile.SigningProfileListDto;
import com.otilm.api.model.client.signing.profile.SimplifiedSigningProfileDto;
import com.otilm.api.model.client.signing.profile.record.SigningRecordPolicyDto;
import com.otilm.api.model.client.signing.profile.scheme.DelegatedSigningDto;
import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningType;
import com.otilm.api.model.client.signing.profile.scheme.OneTimeKeyManagedSigningDto;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.scheme.StaticKeyManagedSigningDto;
import com.otilm.api.model.client.signing.profile.workflow.CodeSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.CustomSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.DocumentSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.RawSigningWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.signing.profile.workflow.TimestampingWorkflowDto;
import com.otilm.api.model.client.signing.profile.workflow.timestamp.InternalTimestampSourceDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspActivationDetailDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.SigningRecordPolicyModel;
import com.otilm.core.model.signing.scheme.ManagedSigning;
import com.otilm.core.model.signing.scheme.OneTimeKeyManagedSigning;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.model.signing.workflow.ManagedContentSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedRawSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedTimestampingWorkflow;
import com.otilm.core.util.TspProtocolUrlFactory;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import org.jspecify.annotations.NonNull;

public class SigningProfileMapper {

    private static final String NOT_A_MANAGED_SCHEME = "Signing Profile '%s' does not use a managed signing scheme";

    private SigningProfileMapper() {
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Public mappers — DTO
    // ──────────────────────────────────────────────────────────────────────────

    /**
     * Transforms a {@link SigningProfile} and {@link SigningProfileVersion} entities to a full
     * {@link SigningProfileDto}, populating custom attributes, connector signing-operation attributes, and workflow
     * formatting attributes.
     */
    public static SigningProfileDto toDto(SigningProfile header, SigningProfileVersion version,
            List<ResponseAttribute> customAttributes, List<ResponseAttribute> signingOperationAttributes,
            List<ResponseAttribute> signatureFormattingConnectorAttributes, String timestampSourceProfileName) {
        SigningProfileDto dto = new SigningProfileDto();
        dto.setUuid(header.getUuid().toString());
        dto.setName(header.getName());
        dto.setDescription(header.getDescription());
        dto.setVersion(version.getVersion());
        dto.setEnabled(header.isEnabled());
        dto.setCustomAttributes(safeList(customAttributes));

        // Build signing scheme DTO from version
        if (version.getSigningScheme() == SigningScheme.DELEGATED) {
            DelegatedSigningDto delegatedDto = new DelegatedSigningDto();
            if (version.getDelegatedSignerConnectorUuid() != null) {
                NameAndUuidDto ref = new NameAndUuidDto();
                ref.setUuid(version.getDelegatedSignerConnectorUuid().toString());
                delegatedDto.setConnector(ref);
            }
            dto.setSigningScheme(delegatedDto);
        } else if (version.getSigningScheme() == SigningScheme.MANAGED && version.getManagedSigningType() != null) {
            if (version.getManagedSigningType() == ManagedSigningType.STATIC_KEY) {
                StaticKeyManagedSigningDto staticDto = new StaticKeyManagedSigningDto();
                if (version.getCertificateUuid() != null && version.getCertificate() != null) {
                    staticDto.setCertificate(version.getCertificate().mapToSimpleDto(null));
                }
                staticDto.setSigningOperationAttributes(safeList(signingOperationAttributes));
                dto.setSigningScheme(staticDto);
            } else if (version.getManagedSigningType() == ManagedSigningType.ONE_TIME_KEY) {
                OneTimeKeyManagedSigningDto oneTimeDto = new OneTimeKeyManagedSigningDto();
                if (version.getTokenProfileUuid() != null) {
                    NameAndUuidDto ref = new NameAndUuidDto();
                    ref.setUuid(version.getTokenProfileUuid().toString());
                    oneTimeDto.setTokenProfile(ref);
                }
                if (version.getRaProfileUuid() != null) {
                    NameAndUuidDto ref = new NameAndUuidDto();
                    ref.setUuid(version.getRaProfileUuid().toString());
                    oneTimeDto.setRaProfile(ref);
                }
                if (version.getCsrTemplateUuid() != null) {
                    NameAndUuidDto ref = new NameAndUuidDto();
                    ref.setUuid(version.getCsrTemplateUuid().toString());
                    oneTimeDto.setCsrTemplate(ref);
                }
                dto.setSigningScheme(oneTimeDto);
            }
        }

        // Build workflow DTO from version (timestamping also reads unversioned fields from header)
        dto.setWorkflow(switch (version.getWorkflowType()) {
            case DOCUMENT_SIGNING -> populateContentSigningWorkflow(new DocumentSigningWorkflowDto(), version,
                    signatureFormattingConnectorAttributes, timestampSourceProfileName);
            case CODE_SIGNING -> populateContentSigningWorkflow(new CodeSigningWorkflowDto(), version,
                    signatureFormattingConnectorAttributes, timestampSourceProfileName);
            case CUSTOM_SIGNING -> populateContentSigningWorkflow(new CustomSigningWorkflowDto(), version,
                    signatureFormattingConnectorAttributes, timestampSourceProfileName);
            case RAW_SIGNING -> buildRawSigningWorkflowDto(version);
            case TIMESTAMPING -> buildTimestampingWorkflowDto(header, version, signatureFormattingConnectorAttributes);
        });

        dto.setEnabledProtocols(detectEnabledProtocols(header));

        SigningRecordPolicyDto policy = getSigningRecordPolicyDto(version);
        dto.setRecordPolicy(policy);
        return dto;
    }

    private static @NonNull SigningRecordPolicyDto getSigningRecordPolicyDto(SigningProfileVersion version) {
        SigningRecordPolicyDto policy = new SigningRecordPolicyDto();
        policy.setRecordingEnabled(version.isRecordingEnabled());
        policy.setRecordRequestMetadata(version.isRecordRequestMetadata());
        policy.setRecordSignature(version.isRecordSignature());
        policy.setRecordSignedDocument(version.isRecordSignedDocument());
        policy.setRecordDtbs(version.isRecordDtbs());
        policy.setRetentionDays(version.getRetentionDays());
        policy.setDeleteAfterRetrieval(version.isDeleteAfterRetrieval());
        policy.setPersistenceMode(version.getPersistenceMode());
        return policy;
    }

    /**
     * Detects the protocols a Signing Profile is enabled for (header-level, unversioned state).
     */
    private static List<SigningProtocol> detectEnabledProtocols(SigningProfile header) {
        List<SigningProtocol> protocols = new ArrayList<>();
        if (header.getTspProfileUuid() != null) {
            protocols.add(SigningProtocol.TSP);
        }
        if (header.isIlmNativeEnabled()) {
            protocols.add(SigningProtocol.ILM_NATIVE);
        }
        return List.copyOf(protocols);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Public mappers — model layer
    // ──────────────────────────────────────────────────────────────────────────

    /**
     * Transforms a {@link SigningProfile} and {@link SigningProfileVersion} pair to a {@link SigningProfileModel} typed
     * with {@link ManagedTimestampingWorkflow}. The caller must ensure the profile uses a managed timestamping
     * workflow.
     *
     * <p>
     * This assembler reads UUID columns only (e.g. {@code version.getCertificateUuid()},
     * {@code header.getTimeQualityConfigurationUuid()}) and never dereferences the lazy JPA associations, so it is safe
     * to invoke on detached entities and outside an open Session.
     * </p>
     *
     * @throws IllegalArgumentException if the profile's workflow type is not {@code TIMESTAMPING} or its signing scheme
     * is not {@code MANAGED}
     * @throws IllegalStateException if the version's {@code managedSigningType} is {@code null} despite declaring a
     * managed scheme (DB integrity violation)
     */
    public static SigningProfileModel<ManagedTimestampingWorkflow, ManagedSigning> toManagedTimestampingModel(
            SigningProfile header, SigningProfileVersion version, List<RequestAttribute> signingOperationAttributes,
            List<RequestAttribute> signatureFormattingConnectorAttributes) {
        if (version.getWorkflowType() != SigningWorkflowType.TIMESTAMPING) {
            throw new IllegalArgumentException(
                    "Signing Profile '%s' does not use a timestamping workflow".formatted(header.getName()));
        }
        if (version.getSigningScheme() != SigningScheme.MANAGED) {
            throw new IllegalArgumentException(NOT_A_MANAGED_SCHEME.formatted(header.getName()));
        }

        return new SigningProfileModel<>(header.getUuid(), header.getName(), header.getDescription(),
                version.getVersion(), header.isEnabled(), detectEnabledProtocols(header), header.getTspProfileUuid(),
                buildManagedTimestampingWorkflowModel(header, version, signatureFormattingConnectorAttributes),
                buildManagedSchemeModel(version, signingOperationAttributes), buildRecordPolicyModel(version));
    }

    /**
     * Maps a managed content-signing profile version to its cacheable model. Reads UUID columns only, so it is safe on
     * a detached entity.
     *
     * @throws IllegalArgumentException if the profile's workflow type is not a content-signing one or its signing
     * scheme is not {@code MANAGED}
     * @throws IllegalStateException if the version's {@code managedSigningType} is {@code null} despite declaring a
     * managed scheme (DB integrity violation)
     */
    public static SigningProfileModel<ManagedContentSigningWorkflow, ManagedSigning> toManagedContentSigningModel(
            SigningProfile header, SigningProfileVersion version, List<RequestAttribute> signingOperationAttributes,
            List<RequestAttribute> signatureFormattingConnectorAttributes) {
        if (!version.getWorkflowType().isContentSigning()) {
            throw new IllegalArgumentException(
                    "Signing Profile '%s' does not use a content-signing workflow".formatted(header.getName()));
        }
        if (version.getSigningScheme() != SigningScheme.MANAGED) {
            throw new IllegalArgumentException(NOT_A_MANAGED_SCHEME.formatted(header.getName()));
        }

        return new SigningProfileModel<>(header.getUuid(), header.getName(), header.getDescription(),
                version.getVersion(), header.isEnabled(), detectEnabledProtocols(header), header.getTspProfileUuid(),
                new ManagedContentSigningWorkflow(version.getWorkflowType(),
                        version.getSignatureFormattingConnectorUuid(),
                        cacheSafeList(signatureFormattingConnectorAttributes), version.getSignatureFamily(),
                        version.getSignatureLevel(), version.getTimestampSourceProfileUuid(),
                        toCertificatePurpose(version),
                        Set.copyOf(safeList(version.getAllowedSigningRequestAttributes()))),
                buildManagedSchemeModel(version, signingOperationAttributes), buildRecordPolicyModel(version));
    }

    /**
     * Maps a managed raw-signing profile version to its cacheable model. Reads UUID columns only, so it is safe on a
     * detached entity. A raw profile has no formatting connector, so no formatting attributes are read.
     *
     * @throws IllegalArgumentException if the profile's workflow type is not {@code RAW_SIGNING} or its signing scheme
     * is not {@code MANAGED}
     */
    public static SigningProfileModel<ManagedRawSigningWorkflow, ManagedSigning> toManagedRawSigningModel(
            SigningProfile header, SigningProfileVersion version, List<RequestAttribute> signingOperationAttributes) {
        if (version.getWorkflowType() != SigningWorkflowType.RAW_SIGNING) {
            throw new IllegalArgumentException(
                    "Signing Profile '%s' does not use a raw-signing workflow".formatted(header.getName()));
        }
        if (version.getSigningScheme() != SigningScheme.MANAGED) {
            throw new IllegalArgumentException(NOT_A_MANAGED_SCHEME.formatted(header.getName()));
        }

        return new SigningProfileModel<>(header.getUuid(), header.getName(), header.getDescription(),
                version.getVersion(), header.isEnabled(), detectEnabledProtocols(header), header.getTspProfileUuid(),
                new ManagedRawSigningWorkflow(toCertificatePurpose(version)),
                buildManagedSchemeModel(version, signingOperationAttributes), buildRecordPolicyModel(version));
    }

    public static SigningProfileListDto toListDto(SigningProfile profile) {
        SigningProfileListDto dto = new SigningProfileListDto();
        dto.setUuid(profile.getUuid().toString());
        dto.setName(profile.getName());
        dto.setDescription(profile.getDescription());
        dto.setVersion(profile.getLatestVersion());
        dto.setSigningScheme(profile.getSigningScheme());
        dto.setSigningWorkflowType(profile.getWorkflowType());
        dto.setEnabled(profile.isEnabled());
        dto.setEnabledProtocols(detectEnabledProtocols(profile));
        return dto;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Public mappers — list / simple / TSP
    // ──────────────────────────────────────────────────────────────────────────

    public static TspActivationDetailDto toTspActivationDto(SigningProfile profile, String baseUrl) {
        TspActivationDetailDto dto = new TspActivationDetailDto();
        if (profile.getTspProfile() != null) {
            dto.setUuid(profile.getTspProfile().getUuid().toString());
            dto.setName(profile.getTspProfile().getName());
            dto.setAvailable(true);
            dto.setSigningUrl(TspProtocolUrlFactory.forSigningProfile(baseUrl, profile.getName()));
        } else {
            dto.setAvailable(false);
        }
        return dto;
    }

    public static SimplifiedSigningProfileDto toSimpleDto(SigningProfile signingProfile) {
        SimplifiedSigningProfileDto signingProfileDto = new SimplifiedSigningProfileDto();
        signingProfileDto.setUuid(signingProfile.getUuid().toString());
        signingProfileDto.setName(signingProfile.getName());
        signingProfileDto.setEnabled(signingProfile.isEnabled());
        return signingProfileDto;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // DTO builders (read from version)
    // ──────────────────────────────────────────────────────────────────────────

    private static RawSigningWorkflowDto buildRawSigningWorkflowDto(SigningProfileVersion version) {
        RawSigningWorkflowDto wf = new RawSigningWorkflowDto();
        wf.setRequireNonRepudiation(version.isRequireNonRepudiation());
        wf.setRequiredExtendedKeyUsageOids(new LinkedHashSet<>(safeList(version.getRequiredExtendedKeyUsageOids())));
        return wf;
    }

    private static ContentSigningWorkflowDto populateContentSigningWorkflow(ContentSigningWorkflowDto wf,
            SigningProfileVersion version, List<ResponseAttribute> signatureFormattingConnectorAttributes,
            String timestampSourceProfileName) {
        setFormattingRef(version, wf::setSignatureFormattingConnector);
        wf.setSignatureFormattingConnectorAttributes(safeList(signatureFormattingConnectorAttributes));
        wf.setFamily(version.getSignatureFamily());
        wf.setLevel(version.getSignatureLevel());
        wf.setRequireNonRepudiation(version.isRequireNonRepudiation());
        wf.setRequiredExtendedKeyUsageOids(new LinkedHashSet<>(safeList(version.getRequiredExtendedKeyUsageOids())));
        wf
                .setAllowedSigningRequestAttributes(
                        new LinkedHashSet<>(safeList(version.getAllowedSigningRequestAttributes())));
        if (version.getTimestampSourceProfileUuid() != null) {
            NameAndUuidDto timestampSourceProfile = new NameAndUuidDto();
            timestampSourceProfile.setUuid(version.getTimestampSourceProfileUuid().toString());
            timestampSourceProfile.setName(timestampSourceProfileName);
            wf.setTimestampSource(new InternalTimestampSourceDto(timestampSourceProfile));
        }
        return wf;
    }

    private static TimestampingWorkflowDto buildTimestampingWorkflowDto(SigningProfile header,
            SigningProfileVersion version, List<ResponseAttribute> signatureFormattingConnectorAttributes) {
        TimestampingWorkflowDto wf = new TimestampingWorkflowDto();
        setFormattingRef(version, wf::setSignatureFormattingConnector);
        wf.setSignatureFormattingConnectorAttributes(safeList(signatureFormattingConnectorAttributes));
        wf.setQualifiedTimestamp(version.getQualifiedTimestamp());
        wf.setDefaultPolicyId(version.getDefaultPolicyId());
        wf.setAllowedPolicyIds(safeList(version.getAllowedPolicyIds()));
        if (version.getAllowedDigestAlgorithms() != null && !version.getAllowedDigestAlgorithms().isEmpty()) {
            wf
                    .setAllowedDigestAlgorithms(
                            version.getAllowedDigestAlgorithms().stream().map(DigestAlgorithm::findByCode).toList());
        }
        wf.setValidateTokenSignature(Boolean.TRUE.equals(version.getValidateTokenSignature()));
        if (header.getTimeQualityConfiguration() != null) {
            wf
                    .setTimeQualityConfiguration(
                            TimeQualityConfigurationMapper.toDto(header.getTimeQualityConfiguration(), List.of()));
        }
        return wf;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Model-layer workflow builders (read UUID columns only)
    // ──────────────────────────────────────────────────────────────────────────

    private static ManagedTimestampingWorkflow buildManagedTimestampingWorkflowModel(SigningProfile header,
            SigningProfileVersion version, List<RequestAttribute> signatureFormattingConnectorAttributes) {
        return new ManagedTimestampingWorkflow(version.getSignatureFormattingConnectorUuid(),
                cacheSafeList(signatureFormattingConnectorAttributes), version.getQualifiedTimestamp(),
                header.getTimeQualityConfigurationUuid(), version.getDefaultPolicyId(),
                cacheSafeList(version.getAllowedPolicyIds()), timestampingDigestAlgorithms(version),
                version.getValidateTokenSignature());
    }

    public static List<DigestAlgorithm> timestampingDigestAlgorithms(SigningProfileVersion version) {
        return version.getAllowedDigestAlgorithms() != null
                ? version.getAllowedDigestAlgorithms().stream().map(DigestAlgorithm::findByCode).toList()
                : List.of();
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Model-layer scheme builder (read UUID columns only)
    // ──────────────────────────────────────────────────────────────────────────

    public static ManagedSigning buildManagedSchemeModel(SigningProfileVersion version,
            List<RequestAttribute> signingOperationAttributes) {
        if (version.getManagedSigningType() == null) {
            throw new IllegalStateException("MANAGED signing profile version has no managedSigningType");
        }
        return switch (version.getManagedSigningType()) {
            case STATIC_KEY ->
                new StaticKeyManagedSigning(version.getCertificateUuid(), cacheSafeList(signingOperationAttributes));
            case ONE_TIME_KEY -> new OneTimeKeyManagedSigning(version.getRaProfileUuid(), version.getTokenProfileUuid(),
                    version.getCsrTemplateUuid(), cacheSafeList(signingOperationAttributes));
        };
    }

    private static SigningRecordPolicyModel buildRecordPolicyModel(SigningProfileVersion version) {
        return new SigningRecordPolicyModel(version.isRecordingEnabled(), version.isRecordRequestMetadata(),
                version.isRecordSignature(), version.isRecordSignedDocument(), version.isRecordDtbs(),
                version.getRetentionDays(), version.isDeleteAfterRetrieval(), version.getPersistenceMode());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Shared utilities
    // ──────────────────────────────────────────────────────────────────────────

    private static void setFormattingRef(SigningProfileVersion profileVersion, Consumer<NameAndUuidDto> setter) {
        if (profileVersion.getSignatureFormattingConnector() == null
                || profileVersion.getSignatureFormattingConnectorUuid() == null) {
            setter.accept(null);
            return;
        }
        NameAndUuidDto ref = new NameAndUuidDto();
        ref.setName(profileVersion.getSignatureFormattingConnector().getName());
        ref.setUuid(profileVersion.getSignatureFormattingConnectorUuid().toString());
        setter.accept(ref);
    }

    private static CertificatePurposeRequirements toCertificatePurpose(SigningProfileVersion version) {
        return CertificatePurposeRequirements
                .of(version.isRequireNonRepudiation(), version.getRequiredExtendedKeyUsageOids());
    }

    private static <T> List<T> safeList(List<T> list) {
        return list != null ? list : new ArrayList<>();
    }

    /**
     * Returns an immutable, defensive copy of {@code list}, or an empty immutable list when {@code list} is
     * {@code null}.
     */
    private static <T> List<T> cacheSafeList(List<T> list) {
        return list != null ? List.copyOf(list) : List.of();
    }
}
