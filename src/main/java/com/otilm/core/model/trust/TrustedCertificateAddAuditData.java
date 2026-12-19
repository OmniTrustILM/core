package com.otilm.core.model.trust;

import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import java.io.Serializable;
import java.util.List;

/**
 * What an Add asked for and which certificates it trusted, as the audit record keeps it.
 *
 * @param requestedCertificateUuids the inventory certificates requested, empty for an uploaded certificate
 * @param trusted the certificates the Add trusted
 */
public record TrustedCertificateAddAuditData(List<String> requestedCertificateUuids,
        List<Trusted> trusted) implements Serializable {

    /**
     * @param reference the requested certificate: its uuid, or the SHA-256 fingerprint of an uploaded certificate
     * @param trustedCertificateUuid the Trusted Certificate the Add created or restored
     */
    public record Trusted(String reference, String trustedCertificateUuid) implements Serializable {
    }

    public static TrustedCertificateAddAuditData requested(TrustedCertificateAddRequestDto request) {
        List<String> requested = request.getCertificateUuids() == null
                ? List.of()
                : List.copyOf(request.getCertificateUuids());
        return new TrustedCertificateAddAuditData(requested, List.of());
    }

    public static TrustedCertificateAddAuditData of(TrustedCertificateAddRequestDto request,
            TrustedCertificateBulkResultDto result) {
        List<Trusted> trusted = result
                .getItems()
                .stream()
                .filter(TrustedCertificateBulkItemDto::isSuccess)
                .map(item -> new Trusted(item.getReference(), item.getUuid()))
                .toList();
        return new TrustedCertificateAddAuditData(requested(request).requestedCertificateUuids(), trusted);
    }
}
