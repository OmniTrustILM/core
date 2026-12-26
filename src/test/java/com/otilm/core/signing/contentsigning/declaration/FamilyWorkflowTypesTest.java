package com.otilm.core.signing.contentsigning.declaration;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;

class FamilyWorkflowTypesTest {

    @ParameterizedTest
    @CsvSource({
            "pades, DOCUMENT_SIGNING",
            "xades, DOCUMENT_SIGNING",
            "cades, DOCUMENT_SIGNING",
            "jades, DOCUMENT_SIGNING",
            "PAdES, DOCUMENT_SIGNING",
            "mrtd, CUSTOM_SIGNING",
            "authenticode, CUSTOM_SIGNING"})
    void derivesTheTypeFromTheFamilyCode_whenTheConnectorStatesNone(String family, SigningWorkflowType derived) {
        // given
        SignatureFormattingDeclarationDto declaration = aFamilyDeclaration(family)
                .withoutWorkflowType()
                .buildDeclaration();

        // when
        SignatureFormattingDeclarationDto result = FamilyWorkflowTypes.withEveryTypeStated(declaration);

        // then
        assertThat(result.getFamilies().getFirst().getWorkflowType()).isEqualTo(derived);
    }

    @Test
    void keepsTheStatedType_whenItDiffersFromTheDerivedOne() {
        // given
        SignatureFormattingDeclarationDto declaration = aFamilyDeclaration("authenticode")
                .withWorkflowType(SigningWorkflowType.CODE_SIGNING)
                .buildDeclaration();

        // when
        SignatureFormattingDeclarationDto result = FamilyWorkflowTypes.withEveryTypeStated(declaration);

        // then
        assertThat(result.getFamilies().getFirst().getWorkflowType()).isEqualTo(SigningWorkflowType.CODE_SIGNING);
    }

    @Test
    void leavesTheStoredDeclarationUnchanged_whenItStatesATypeOnTheCopy() {
        // given
        SignatureFormattingDeclarationDto stored = aFamilyDeclaration().withoutWorkflowType().buildDeclaration();

        // when
        FamilyWorkflowTypes.withEveryTypeStated(stored);

        // then
        assertThat(stored.getFamilies().getFirst().getWorkflowType()).isNull();
    }
}
