package com.otilm.core.util.builders;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.signature.DocumentTransferMode;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import com.otilm.core.util.SignatureFamilyFixtures;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds a family declaration the way a connector serving the family would send it, by default PAdES up to TIMESTAMPED
 * with no algorithm list, which accepts every algorithm. An AdES family carries its ETSI label and baseline level
 * names, and states document signing where any other family states custom signing. PAdES accepts only the document
 * itself where other families also accept its digest.
 */
public final class SignatureFamilyDeclarationDtoBuilder {

    private static final Map<String, String> ADES_LABELS = Map
            .of(SignatureFamilyFixtures.PADES, "PAdES", SignatureFamilyFixtures.XADES, "XAdES",
                    SignatureFamilyFixtures.CADES, "CAdES", SignatureFamilyFixtures.JADES, "JAdES");

    private static final Map<SignatureLevel, String> BASELINE_SUFFIXES = Map
            .of(SignatureLevel.SIGNED, "B", SignatureLevel.TIMESTAMPED, "T");

    private String code = SignatureFamilyFixtures.PADES;
    private SigningWorkflowType workflowType;
    private boolean workflowTypeStated = true;
    private SignatureLevel highestLevel = SignatureLevel.TIMESTAMPED;
    private Set<DocumentTransferMode> transferModes;
    private Set<SignatureAlgorithm> signatureAlgorithms;
    private Set<SignatureAlgorithm> timestampSignatureAlgorithms;
    private Set<DigestAlgorithm> timestampImprintDigestAlgorithms;
    private final Map<SignatureLevel, String> levelNames = new EnumMap<>(SignatureLevel.class);

    public static SignatureFamilyDeclarationDtoBuilder aFamilyDeclaration() {
        return new SignatureFamilyDeclarationDtoBuilder();
    }

    public static SignatureFamilyDeclarationDtoBuilder aFamilyDeclaration(String code) {
        return new SignatureFamilyDeclarationDtoBuilder().withCode(code);
    }

    public SignatureFamilyDeclarationDtoBuilder withCode(String code) {
        this.code = code;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withWorkflowType(SigningWorkflowType workflowType) {
        this.workflowType = workflowType;
        return this;
    }

    /** Leaves the type out, as a connector built before 2.22.0 does. */
    public SignatureFamilyDeclarationDtoBuilder withoutWorkflowType() {
        this.workflowTypeStated = false;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withHighestLevel(SignatureLevel highestLevel) {
        this.highestLevel = highestLevel;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withTransferModes(Set<DocumentTransferMode> transferModes) {
        this.transferModes = transferModes;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withSignatureAlgorithms(Set<SignatureAlgorithm> signatureAlgorithms) {
        this.signatureAlgorithms = signatureAlgorithms;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withTimestampSignatureAlgorithms(
            Set<SignatureAlgorithm> timestampSignatureAlgorithms) {
        this.timestampSignatureAlgorithms = timestampSignatureAlgorithms;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withTimestampImprintDigestAlgorithms(
            Set<DigestAlgorithm> timestampImprintDigestAlgorithms) {
        this.timestampImprintDigestAlgorithms = timestampImprintDigestAlgorithms;
        return this;
    }

    public SignatureFamilyDeclarationDtoBuilder withLevelName(SignatureLevel level, String name) {
        this.levelNames.put(level, name);
        return this;
    }

    public SignatureFamilyDeclarationDto build() {
        String label = ADES_LABELS.getOrDefault(code, code);
        List<SignatureLevelDeclarationDto> levels = Arrays
                .stream(SignatureLevel.values())
                .filter(level -> level.isWithin(highestLevel))
                .map(level -> new SignatureLevelDeclarationDto(level,
                        levelNames.getOrDefault(level, label + "-B-" + BASELINE_SUFFIXES.get(level))))
                .toList();
        return SignatureFamilyDeclarationDto
                .builder()
                .code(code)
                .label(label)
                .description(label + " signatures")
                .workflowType(statedWorkflowType())
                .levels(new ArrayList<>(levels))
                .transferModes(transferModes != null ? transferModes : defaultTransferModes())
                .signatureAlgorithms(signatureAlgorithms)
                .timestampSignatureAlgorithms(timestampSignatureAlgorithms)
                .timestampImprintDigestAlgorithms(timestampImprintDigestAlgorithms)
                .build();
    }

    public SignatureFormattingDeclarationDto buildDeclaration() {
        return new SignatureFormattingDeclarationDto(new ArrayList<>(List.of(build())));
    }

    private SigningWorkflowType statedWorkflowType() {
        if (!workflowTypeStated) {
            return null;
        }
        if (workflowType != null) {
            return workflowType;
        }
        return ADES_LABELS.containsKey(code)
                ? SigningWorkflowType.DOCUMENT_SIGNING
                : SigningWorkflowType.CUSTOM_SIGNING;
    }

    private Set<DocumentTransferMode> defaultTransferModes() {
        return SignatureFamilyFixtures.PADES.equals(code)
                ? EnumSet.of(DocumentTransferMode.INLINE)
                : EnumSet.of(DocumentTransferMode.INLINE, DocumentTransferMode.DIGEST_ONLY);
    }
}
