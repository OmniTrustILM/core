package com.otilm.core.oid;

import com.otilm.api.model.core.oid.OidCategory;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class OidNamesTest {

    private static final String CUSTOM = "1.2.3.4.5.6.7.8.1";

    private Map<String, OidRecord> before;

    @BeforeEach
    void rememberTheRegistry() {
        before = OidHandler.getOidCache(OidCategory.RDN_ATTRIBUTE_TYPE);
    }

    @AfterEach
    void restoreTheRegistry() {
        OidHandler.cacheOidCategory(OidCategory.RDN_ATTRIBUTE_TYPE, before == null ? Map.of() : before);
    }

    @ParameterizedTest
    @CsvSource({
            "2.5.29.35, Authority Key Identifier",
            "1.2.840.113549.1.1.11, SHA256WITHRSA",
            "2.16.840.1.101.3.4.3.18, ML-DSA-65",
            "1.2.840.10045.3.1.7, prime256v1"})
    void namesAStandardIdentifier(String oid, String name) {
        // given — no registration shadows the standard identifier

        // when
        Optional<String> found = OidNames.find(oid);

        // then
        assertThat(found).contains(name);
    }

    @Test
    void namesACustomIdentifier_whenItIsRegistered() {
        // given
        register(CUSTOM, "My Custom Attribute");

        // when
        Optional<String> found = OidNames.find(CUSTOM);

        // then
        assertThat(found).contains("My Custom Attribute");
    }

    @Test
    void namesNothing_whenACustomIdentifierIsNotRegistered() {
        // given — no registration of the custom identifier

        // when
        Optional<String> found = OidNames.find(CUSTOM);

        // then
        assertThat(found).isEmpty();
    }

    @Test
    void prefersTheRegisteredName_whenTheIdentifierIsAlsoStandard() {
        // given
        var standard = "2.5.29.35";
        register(standard, "Registered name");

        // when
        Optional<String> found = OidNames.find(standard);

        // then
        assertThat(found).contains("Registered name");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void register(String oid, String name) {
        Map<String, OidRecord> entries = new HashMap<>(before == null ? Map.of() : before);
        entries.put(oid, new OidRecord(name, "code", null, null, null, null, false));
        OidHandler.cacheOidCategory(OidCategory.RDN_ATTRIBUTE_TYPE, entries);
    }
}
