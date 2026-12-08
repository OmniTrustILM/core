package com.otilm.core.model.signing.resolved;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.signing.contentsigning.formatting.ContentSigningFormattingDefinitions;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Request-time resolved view of a managed content-signing Signing Profile. Transient, per-request, and never cached.
 *
 * @param uuid Signing Profile UUID.
 * @param name Signing Profile name.
 * @param description Optional description.
 * @param version Profile version.
 * @param enabled Whether the profile is enabled.
 * @param enabledProtocols Enabled protocols.
 * @param signatureFormattingConnectorAttributes Attributes controlling DTBS construction.
 * @param formattingDefinitions The formatter's listing of signing profile and signing request attributes.
 * @param allowedSigningRequestAttributes Names of the groups and ungrouped signing request attributes a signing request
 * may set.
 * @param familyDeclaration The formatting connector's declaration of the family this profile produces.
 * @param level Signature level at which the profile signs every document.
 * @param timestampSourceProfileName Name of the TIMESTAMPING profile that issues embedded timestamps, or {@code null}.
 * @param certificatePurpose Per-profile constraints on what the signing certificate is for.
 * @param signatureFormattingConnector Resolved Signature Formatting Provider routing info.
 * @param resolvedScheme Resolved scheme (e.g. resolved certificate).
 */
public record ResolvedManagedContentSigningProfile(UUID uuid, String name, String description, int version,
        boolean enabled, List<SigningProtocol> enabledProtocols,
        List<RequestAttribute> signatureFormattingConnectorAttributes,
        ContentSigningFormattingDefinitions formattingDefinitions, Set<String> allowedSigningRequestAttributes,
        SignatureFamilyDeclarationDto familyDeclaration, SignatureLevel level, String timestampSourceProfileName,
        CertificatePurposeRequirements certificatePurpose, ApiClientConnectorInfo signatureFormattingConnector,
        ResolvedManagedScheme resolvedScheme) implements ResolvedSigningProfile {

    @Override
    public SigningWorkflowType workflowType() {
        return SigningWorkflowType.CONTENT_SIGNING;
    }

    public String family() {
        return familyDeclaration.getCode();
    }

    /** Returns what the family calls the profile's level, such as PAdES-B-T. */
    public String levelName() {
        return familyDeclaration
                .getLevels()
                .stream()
                .filter(declared -> declared.getLevel() == level)
                .map(SignatureLevelDeclarationDto::getName)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException(
                        "The %s family declares no level %s".formatted(family(), level)));
    }
}
