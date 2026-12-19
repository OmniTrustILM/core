package com.otilm.core.attribute;

import com.otilm.api.model.common.attribute.common.constraint.RegexpAttributeConstraint;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class CvcRequestAttributesTest {

    @Test
    void holdsOneRequiredHolderReference_whenAskedForTheRequestAttributes() {
        // given — the attribute set of a CVC request

        // when
        List<DataAttributeV3> attributes = CvcRequestAttributes.cvcRequestAttributes();

        // then
        assertThat(attributes).hasSize(1);
        assertThat(attributes.getFirst().getName()).isEqualTo(CvcRequestAttributes.HOLDER_REFERENCE_ATTRIBUTE_NAME);
        assertThat(attributes.getFirst().getProperties().isRequired()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "SEILMTERM00001",
            "SEILMDV00001",
            "DEA00001",
            "SEILMTERMAB12Z",
            "SEABCDEFGHI00001",
            "SE ILM00001",
            "SEILM TERM00001"})
    void acceptsTheReference_whenItFollowsTheFormat(String reference) {
        // given — a reference of country, mnemonic and sequence number

        // when
        boolean accepted = compileHolderReferencePattern().matcher(reference).matches();

        // then
        assertThat(accepted).isTrue();
    }

    @ParameterizedTest
    @ValueSource(
            strings = {"seILMTERM00001", "DEBÜRO00001", "SEIL", "SEILMTERM0000a", "SEABCDEFGHIJ00001", "SE00001", ""})
    void refusesTheReference_whenItBreaksTheFormat(String reference) {
        // given — a reference with a lower case country, a sequence too short for the mnemonic or lower case, or a
        // mnemonic longer than 9 characters, or a mnemonic with a character beyond ASCII

        // when
        boolean accepted = compileHolderReferencePattern().matcher(reference).matches();

        // then
        assertThat(accepted).isFalse();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Pattern compileHolderReferencePattern() {
        var constraint = (RegexpAttributeConstraint) CvcRequestAttributes
                .holderReferenceAttribute()
                .getConstraints()
                .getFirst();
        return Pattern.compile(constraint.getData());
    }
}
