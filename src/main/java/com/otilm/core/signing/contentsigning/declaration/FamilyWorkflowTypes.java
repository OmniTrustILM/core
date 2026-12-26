package com.otilm.core.signing.contentsigning.declaration;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import java.util.Locale;
import java.util.Set;

/** Connectors built before 2.22.0 declare families without a workflow type. Core derives it from the family code. */
public final class FamilyWorkflowTypes {

    private static final Set<String> DOCUMENT_FAMILIES = Set.of("pades", "xades", "cades", "jades");

    private FamilyWorkflowTypes() {
    }

    /** Returns a copy, so the declaration a connector entity holds stays as the connector sent it. */
    public static SignatureFormattingDeclarationDto withEveryTypeStated(SignatureFormattingDeclarationDto declaration) {
        return new SignatureFormattingDeclarationDto(
                declaration.getFamilies().stream().map(FamilyWorkflowTypes::withTypeStated).toList());
    }

    private static SignatureFamilyDeclarationDto withTypeStated(SignatureFamilyDeclarationDto family) {
        return family.getWorkflowType() != null ? family : family.withWorkflowType(derivedFrom(family.getCode()));
    }

    private static SigningWorkflowType derivedFrom(String familyCode) {
        return DOCUMENT_FAMILIES.contains(familyCode.toLowerCase(Locale.ROOT))
                ? SigningWorkflowType.DOCUMENT_SIGNING
                : SigningWorkflowType.CUSTOM_SIGNING;
    }
}
