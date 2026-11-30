package com.otilm.core.container;

import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import java.util.Optional;
import org.springframework.stereotype.Component;

/**
 * Reads a file that is one certificate or certificate request of a type other than X.509, by asking the handlers of
 * those types.
 *
 * <p>
 * The X.509 handler is not asked: an X.509 file is the container formats' to read, and what they refuse, such as a
 * certificate past their limits, must stay refused.
 * </p>
 */
@Component
class TypedEntryReader {

    private final CertificateTypeHandlerRegistry typeHandlerRegistry;

    TypedEntryReader(CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    /**
     * The file as the one entry it is.
     *
     * @param file the uploaded file
     * @return the certificate or the certificate request the file is, or nothing when no handler asked takes it
     */
    Optional<ContainerEntry> read(byte[] file) {
        Optional<ContainerEntry> certificate = typeHandlerRegistry
                .detectCertificate(file, TypedEntryReader::isOfAnotherType)
                .map(detected -> new TypedCertificateEntry(EntryReference.of(detected.certificate().encoded()),
                        detected.certificate()));
        if (certificate.isPresent()) {
            return certificate;
        }
        return typeHandlerRegistry
                .detectRequest(file, TypedEntryReader::isOfAnotherType)
                .map(detected -> new TypedRequestEntry(EntryReference.of(detected.request().encoded()),
                        detected.request()));
    }

    private static boolean isOfAnotherType(CertificateTypeHandler handler) {
        return !CertificateType.X509.getCode().equals(handler.typeCode());
    }
}
