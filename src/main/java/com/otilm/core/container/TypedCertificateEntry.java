package com.otilm.core.container;

import com.otilm.api.model.client.inspection.InspectedEntryKind;
import com.otilm.core.certificate.type.ParsedCertificate;

/**
 * A certificate of a type other than X.509, which is the whole file and was read by the handler of its type.
 *
 * @param reference the lowercase hex SHA-256 of the certificate as its type encodes it
 * @param certificate the certificate as its handler read it
 */
public record TypedCertificateEntry(String reference, ParsedCertificate certificate) implements ContainerEntry {

    @Override
    public InspectedEntryKind kind() {
        return InspectedEntryKind.CERTIFICATE;
    }
}
