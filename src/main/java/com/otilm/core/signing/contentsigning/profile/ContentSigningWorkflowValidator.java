package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowRequestDto;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.mapper.signing.SigningProfileMapper;
import com.otilm.core.signing.contentsigning.declaration.ContentSigningDeclarations;
import com.otilm.core.signing.contentsigning.declaration.FamilyAlgorithms;
import com.otilm.core.signing.contentsigning.state.ContentSigningTransitions;
import com.otilm.core.signing.formatting.SignatureFormattingInterfaces;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Validates a managed content-signing workflow against the declaration of its formatting connector. A saved profile
 * then advertises only a family, level, signer and timestamp source that signing accepts.
 */
@Component
public class ContentSigningWorkflowValidator {

    private final SigningProfileVersionRepository versionRepository;
    private final ContentSigningDeclarations declarations;
    private final ConnectorInterfaceRepository connectorInterfaceRepository;
    private final TimestampSourceSignatureAlgorithm timestampSourceSignatureAlgorithm;

    public ContentSigningWorkflowValidator(SigningProfileVersionRepository versionRepository,
            ContentSigningDeclarations declarations, ConnectorInterfaceRepository connectorInterfaceRepository,
            TimestampSourceSignatureAlgorithm timestampSourceSignatureAlgorithm) {
        this.versionRepository = versionRepository;
        this.declarations = declarations;
        this.connectorInterfaceRepository = connectorInterfaceRepository;
        this.timestampSourceSignatureAlgorithm = timestampSourceSignatureAlgorithm;
    }

    /**
     * @param signatureAlgorithm the algorithm the profile's key and signing attributes sign with
     * @param targetProfileUuid the profile being written, or {@code null} when the profile is being created
     */
    public void validate(ContentSigningWorkflowRequestDto workflow, Connector connector,
            SignatureAlgorithm signatureAlgorithm, @Nullable UUID targetProfileUuid) {
        SignatureFamilyDeclarationDto declared = requireConnectorServes(connector, workflow.getFamily(),
                workflow.getLevel());
        requireFamilyAcceptsAlgorithm(declared, signatureAlgorithm);
        validateTimestampSource(workflow, declared, targetProfileUuid);
    }

    /**
     * Finds the content-signing profiles whose latest version names the source and whose family could not embed its
     * timestamps under the given algorithm and digests, judged against the declarations Core holds. The profiles are
     * grouped by reason.
     *
     * @param tokenSignatureAlgorithm the algorithm the source would sign with, or {@code null} when it cannot be
     * resolved
     */
    public Map<String, List<SigningProfile>> profilesUnableToEmbed(UUID sourceUuid,
            @Nullable SignatureAlgorithm tokenSignatureAlgorithm, List<DigestAlgorithm> allowedImprintDigests) {
        Optional<SignatureAlgorithm> signedWith = Optional.ofNullable(tokenSignatureAlgorithm);
        Map<String, List<SigningProfile>> unableByReason = new LinkedHashMap<>();
        for (SigningProfileVersion referencing : versionRepository
                .findLatestVersionsUsingTimestampSourceProfile(sourceUuid)) {
            familyOf(referencing)
                    .flatMap(family -> TimestampSourceCompatibility
                            .violation(family, () -> signedWith, allowedImprintDigests))
                    .ifPresent(reason -> unableByReason
                            .computeIfAbsent(reason, r -> new ArrayList<>())
                            .add(referencing.getSigningProfile()));
        }
        return unableByReason;
    }

    /**
     * Checks that the connector serves content signing and declares the family and the level, and that Core executes
     * the level. Formatting-attribute discovery and profile save share this check.
     *
     * @return the connector's declaration of the family
     */
    public SignatureFamilyDeclarationDto requireConnectorServes(Connector connector, String family,
            SignatureLevel level) {
        requireFamily(family);
        requireLevel(level);
        requireContentSigning(connector);
        SignatureFamilyDeclarationDto declared = requireDeclaredFamily(connector, family);
        requireDeclaredLevel(connector, declared, level);
        requireExecutableLevel(level);
        return declared;
    }

    /** Discovery runs outside a transaction, where the connector's lazy interfaces cannot load. */
    private void requireContentSigning(Connector connector) {
        List<ConnectorInterfaceEntity> formattingInterfaces = connectorInterfaceRepository
                .findByConnectorUuidAndInterfaceCode(connector.getUuid(), ConnectorInterface.SIGNATURE_FORMATTING);
        SignatureFormattingInterfaces
                .requireServes(formattingInterfaces, connector.getName(), FeatureFlag.CONTENT_SIGNING);
    }

    private SignatureFamilyDeclarationDto requireDeclaredFamily(Connector connector, String family) {
        return declarations
                .family(connector.getUuid(), family)
                .orElseThrow(() -> new ValidationException(
                        "Signature Formatting Provider '%s' does not declare the %s family"
                                .formatted(connector.getName(), family)));
    }

    private static void requireFamily(String family) {
        if (family == null) {
            throw new ValidationException("Signature family is required for a managed content signing workflow");
        }
    }

    private static void requireLevel(SignatureLevel level) {
        if (level == null) {
            throw new ValidationException("level is required for a managed content signing workflow");
        }
    }

    /**
     * The engine trusts the saved level to be executable, so a level above what it executes is refused here.
     */
    private static void requireExecutableLevel(SignatureLevel level) {
        if (!level.isWithin(ContentSigningTransitions.HIGHEST_EXECUTABLE_LEVEL)) {
            throw new ValidationException(
                    "Signature level %s is not available yet; the highest level this version supports is %s"
                            .formatted(level.name(), ContentSigningTransitions.HIGHEST_EXECUTABLE_LEVEL.name()));
        }
    }

    private static void requireDeclaredLevel(Connector connector, SignatureFamilyDeclarationDto declared,
            SignatureLevel level) {
        boolean reached = declared
                .getLevels()
                .stream()
                .map(SignatureLevelDeclarationDto::getLevel)
                .anyMatch(level::equals);
        if (!reached) {
            throw new ValidationException("Signature Formatting Provider '%s' does not reach level %s for %s"
                    .formatted(connector.getName(), level.name(), declared.getLabel()));
        }
    }

    /** A family that restricts its algorithms cannot embed a signature made with any other. */
    private static void requireFamilyAcceptsAlgorithm(SignatureFamilyDeclarationDto declared,
            SignatureAlgorithm signatureAlgorithm) {
        FamilyAlgorithms
                .restriction(declared)
                .filter(accepted -> !accepted.contains(signatureAlgorithm))
                .ifPresent(accepted -> {
                    throw new ValidationException(
                            "The signature algorithm %s is not accepted by the %s family, which accepts %s"
                                    .formatted(signatureAlgorithm.getCode(), declared.getLabel(), codesOf(accepted)));
                });
    }

    private static String codesOf(Set<SignatureAlgorithm> signatureAlgorithms) {
        return signatureAlgorithms.stream().map(SignatureAlgorithm::getCode).sorted().collect(Collectors.joining(", "));
    }

    private void validateTimestampSource(ContentSigningWorkflowRequestDto workflow,
            SignatureFamilyDeclarationDto declared, @Nullable UUID targetProfileUuid) {
        SignatureLevel level = workflow.getLevel();
        UUID referenced = TimestampSourceRequests.internalProfileUuid(workflow.getTimestampSource());
        boolean timestampsEmbedded = level != SignatureLevel.SIGNED;

        if (!timestampsEmbedded) {
            if (referenced != null) {
                throw new ValidationException(
                        "A level of SIGNED embeds no timestamp, so a timestamp source must be omitted");
            }
            return;
        }
        if (referenced == null) {
            throw new ValidationException("A timestamp source is required at level %s".formatted(level.name()));
        }
        requireDistinctTimestampSource(referenced, targetProfileUuid);
        requireUsableTimestampSource(referenced, declared);
    }

    /**
     * A self-reference outlives the version that made it: once superseded it holds the profile's own deletion open with
     * no way to release it.
     */
    private static void requireDistinctTimestampSource(UUID referenced, @Nullable UUID targetProfileUuid) {
        if (referenced.equals(targetProfileUuid)) {
            throw new ValidationException(
                    "A Signing Profile cannot name itself as its timestamp source; name a TIMESTAMPING Signing Profile instead");
        }
    }

    /**
     * @throws ValidationException if the profile does not exist, cannot issue timestamps, or does not suit the family
     */
    private void requireUsableTimestampSource(UUID referenced, SignatureFamilyDeclarationDto declared) {
        SigningProfileVersion version = versionRepository
                .findLatestByProfileUuid(referenced)
                .orElseThrow(() -> new ValidationException(
                        "The Signing Profile named as the timestamp source does not exist: " + referenced));
        TimestampSourceEligibility.violation(version).or(() -> disabledReason(version)).ifPresent(reason -> {
            throw new ValidationException(
                    "The Signing Profile named as the timestamp source cannot issue timestamps: " + reason);
        });
        TimestampSourceCompatibility
                .violation(declared, () -> timestampSourceSignatureAlgorithm.resolve(version),
                        SigningProfileMapper.timestampingDigestAlgorithms(version))
                .ifPresent(reason -> {
                    throw new ValidationException(
                            "The Signing Profile named as the timestamp source does not suit the %s family: %s"
                                    .formatted(declared.getLabel(), reason));
                });
    }

    private Optional<SignatureFamilyDeclarationDto> familyOf(SigningProfileVersion contentSigningVersion) {
        return declarations
                .family(contentSigningVersion.getSignatureFormattingConnectorUuid(),
                        contentSigningVersion.getSignatureFamily());
    }

    private static Optional<String> disabledReason(SigningProfileVersion version) {
        return version.getSigningProfile().isEnabled() ? Optional.empty() : Optional.of("it is disabled");
    }
}
