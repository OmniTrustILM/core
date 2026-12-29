package com.otilm.core.oid;

import com.otilm.api.model.core.oid.OidCategory;
import java.util.HashMap;
import java.util.Map;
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
        assertThat(OidNames.find(oid)).contains(name);
    }

    @Test
    void namesACustomIdentifier_onceItIsRegistered() {
        // given
        assertThat(OidNames.find(CUSTOM)).isEmpty();

        // when
        register(CUSTOM, "My Custom Attribute");

        // then
        assertThat(OidNames.find(CUSTOM)).contains("My Custom Attribute");
    }

    @Test
    void prefersTheRegisteredName() {
        // when
        register("2.5.29.35", "Registered name");

        // then
        assertThat(OidNames.find("2.5.29.35")).contains("Registered name");
    }

    private void register(String oid, String name) {
        Map<String, OidRecord> entries = new HashMap<>(before == null ? Map.of() : before);
        entries.put(oid, new OidRecord(name, "code", null, null, null, null, false));
        OidHandler.cacheOidCategory(OidCategory.RDN_ATTRIBUTE_TYPE, entries);
    }
}
