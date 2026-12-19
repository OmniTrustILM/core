package com.otilm.core.signing.contentsigning.declaration;

import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import java.util.List;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder.aFamilyDeclaration;
import static org.assertj.core.api.Assertions.assertThat;

class SignatureLevelNamesTest {

    @Test
    void keepsTheDeclaredNames_whenTheConnectorNamedEveryLevel() {
        // given
        var named = aFamilyDeclaration().withHighestLevel(SignatureLevel.TIMESTAMPED).buildDeclaration();

        // when
        SignatureFormattingDeclarationDto result = SignatureLevelNames.withEveryLevelNamed(named);

        // then
        assertThat(extractLevelNames(result)).containsExactly("PAdES-B-B", "PAdES-B-T");
    }

    @Test
    void namesTheLevelAfterItsFamily_whenTheFamilyDeclaresItAlone() {
        // given
        var soleUnnamedLevel = aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.SIGNED)
                .withLevelName(SignatureLevel.SIGNED, null)
                .buildDeclaration();

        // when
        SignatureFormattingDeclarationDto result = SignatureLevelNames.withEveryLevelNamed(soleUnnamedLevel);

        // then
        assertThat(extractLevelNames(result)).containsExactly("PAdES");
    }

    @Test
    void namesTheLevelAfterItsFamilyAndItself_whenTheFamilyDeclaresSeveralLevels() {
        // given
        var unnamedTimestampedLevel = aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.TIMESTAMPED)
                .withLevelName(SignatureLevel.TIMESTAMPED, null)
                .buildDeclaration();

        // when
        SignatureFormattingDeclarationDto result = SignatureLevelNames.withEveryLevelNamed(unnamedTimestampedLevel);

        // then
        assertThat(extractLevelNames(result)).containsExactly("PAdES-B-B", "PAdES Timestamped");
    }

    @Test
    void leavesTheDeclaredLevelsUnchanged_whenItComposesAName() {
        // given
        var stored = aFamilyDeclaration()
                .withHighestLevel(SignatureLevel.SIGNED)
                .withLevelName(SignatureLevel.SIGNED, null)
                .buildDeclaration();

        // when
        SignatureLevelNames.withEveryLevelNamed(stored);

        // then
        assertThat(extractLevelNames(stored)).containsExactly((String) null);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static List<String> extractLevelNames(SignatureFormattingDeclarationDto declaration) {
        return declaration
                .getFamilies()
                .getFirst()
                .getLevels()
                .stream()
                .map(SignatureLevelDeclarationDto::getName)
                .toList();
    }
}
