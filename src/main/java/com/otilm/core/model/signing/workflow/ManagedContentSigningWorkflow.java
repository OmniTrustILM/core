package com.otilm.core.model.signing.workflow;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.core.model.signing.CertificatePurposeRequirements;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Content-signing workflow for ILM-managed signing.
 *
 * @param workflowType Content-signing type of the profile.
 * @param signatureFormattingConnectorUuid UUID of the Signature Formatting Provider.
 * @param signatureFormattingConnectorAttributes Attributes controlling DTBS construction.
 * @param family Signature family this profile produces.
 * @param level Signature level at which the profile signs every document.
 * @param timestampSourceProfileUuid TIMESTAMPING Signing Profile that issues the embedded timestamps. Time quality is
 * gated on that profile's own configuration; a content-signing profile never names one directly.
 * @param certificatePurpose Per-profile constraints on what the signing certificate is for.
 * @param allowedSigningRequestAttributes Names of the permission groups and signing request attributes allowed by the
 * Signing Profile.
 */
public record ManagedContentSigningWorkflow(SigningWorkflowType workflowType, UUID signatureFormattingConnectorUuid,
        List<RequestAttribute> signatureFormattingConnectorAttributes, String family, SignatureLevel level,
        UUID timestampSourceProfileUuid, CertificatePurposeRequirements certificatePurpose,
        Set<String> allowedSigningRequestAttributes) implements ContentSigningWorkflow {
}
