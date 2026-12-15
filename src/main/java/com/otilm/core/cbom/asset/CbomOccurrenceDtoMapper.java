package com.otilm.core.cbom.asset;

import com.otilm.api.model.core.cryptoasset.CryptographicAssetEvidenceDto;
import java.util.Map;
import java.util.Objects;

public final class CbomOccurrenceDtoMapper {

    private CbomOccurrenceDtoMapper() {
    }

    /** Stored evidence is the capped producer occurrence array; the keys are CycloneDX occurrence field names. */
    public static CryptographicAssetEvidenceDto toEvidenceDto(Map<String, Object> occurrence) {
        CryptographicAssetEvidenceDto dto = new CryptographicAssetEvidenceDto();
        // location is contract-REQUIRED; the write side (OccurrenceEvidenceCapper#sanitizeLocation) already
        // established "" as the absent-location representation, so the read side must not serve null here either.
        dto.setLocation(Objects.requireNonNullElse(asServedText(occurrence.get("location")), ""));
        dto.setLine(asServedInteger(occurrence.get("line")));
        dto.setOffset(asServedInteger(occurrence.get("offset")));
        dto.setSymbol(asServedText(occurrence.get("symbol")));
        return dto;
    }

    /** A producer occasionally emits a numeric evidence field as a string; the value still names a real position. */
    private static Integer asServedInteger(Object value) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String text) {
            try {
                return Integer.valueOf(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    /** A locator or symbol served verbatim when textual, or in its decimal form when a producer emitted a number. */
    private static String asServedText(Object value) {
        if (value instanceof String text) {
            return text;
        }
        if (value instanceof Number number) {
            return String.valueOf(number);
        }
        return null;
    }
}
