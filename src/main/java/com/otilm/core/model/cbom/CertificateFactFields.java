package com.otilm.core.model.cbom;

import java.util.LinkedHashMap;
import java.util.Map;

/** Textual certificate facts used to check a SHA-256 claim, with their normalization and storage encoding state. */
public record CertificateFactFields(String subjectName, String issuerName, String serialNumber, String notValidBefore,
        String notValidAfter, boolean normalized, boolean nulEscaped) {

    /** PostgreSQL JSONB rejects NUL even when JSON escapes it. Mark private facts that need a reversible encoding. */
    public static Map<String, String> encodeNulForStorage(Map<String, String> facts) {
        if (facts == null || facts.values().stream().noneMatch(value -> value.indexOf('\0') >= 0)) {
            return facts;
        }
        Map<String, String> encoded = new LinkedHashMap<>();
        facts.forEach((key, value) -> encoded.put(key, value.replace("%", "%25").replace("\0", "%00")));
        encoded.put("nulEncoding", "percent");
        return encoded;
    }

    public CertificateFactFields decodeStoredEscapes() {
        if (!nulEscaped) {
            return this;
        }
        return new CertificateFactFields(decode(subjectName), decode(issuerName), decode(serialNumber),
                decode(notValidBefore), decode(notValidAfter), normalized, false);
    }

    private static String decode(String value) {
        return value == null ? null : value.replace("%00", "\0").replace("%25", "%");
    }

    @Override
    public String toString() {
        return "CertificateFactFields";
    }
}
