package com.otilm.core.signing.contentsigning.declaration;

import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureLevelDeclarationDto;
import java.util.List;

/** Names every level a connector left unnamed, so each client shows the same name for a level. */
public final class SignatureLevelNames {

    private SignatureLevelNames() {
    }

    /**
     * Returns a copy, so loading a declaration never changes the one a connector entity holds. An unnamed level takes
     * its family's label, followed by the level's own label when the family declares several levels.
     */
    public static SignatureFormattingDeclarationDto withEveryLevelNamed(SignatureFormattingDeclarationDto declaration) {
        return new SignatureFormattingDeclarationDto(
                declaration.getFamilies().stream().map(SignatureLevelNames::withLevelsNamed).toList());
    }

    private static SignatureFamilyDeclarationDto withLevelsNamed(SignatureFamilyDeclarationDto family) {
        List<SignatureLevelDeclarationDto> namedLevels = family
                .getLevels()
                .stream()
                .map(declared -> new SignatureLevelDeclarationDto(declared.getLevel(),
                        declaredOrComposedName(declared, family)))
                .toList();
        return family.withLevels(namedLevels);
    }

    private static String declaredOrComposedName(SignatureLevelDeclarationDto declared,
            SignatureFamilyDeclarationDto family) {
        if (declared.getName() != null) {
            return declared.getName();
        }
        if (family.getLevels().size() == 1) {
            return family.getLabel();
        }
        return family.getLabel() + " " + declared.getLevel().getLabel();
    }
}
