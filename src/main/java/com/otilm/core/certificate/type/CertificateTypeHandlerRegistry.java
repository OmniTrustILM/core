package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.core.dao.entity.Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;
import org.springframework.stereotype.Component;

/** Finds the handler of a certificate type, by its code or by recognising the content of an uploaded certificate. */
@Component
public class CertificateTypeHandlerRegistry {

    private final Map<String, CertificateTypeHandler> handlersByTypeCode = new LinkedHashMap<>();

    public CertificateTypeHandlerRegistry(List<CertificateTypeHandler> handlers) {
        for (CertificateTypeHandler handler : handlers) {
            CertificateTypeHandler registered = handlersByTypeCode.putIfAbsent(handler.typeCode(), handler);
            if (registered != null) {
                throw new IllegalStateException(
                        "Two certificate type handlers are registered for the type " + handler.typeCode() + ": "
                                + registered.getClass().getName() + " and " + handler.getClass().getName());
            }
        }
    }

    public Optional<CertificateTypeHandler> find(String typeCode) {
        return Optional.ofNullable(handlersByTypeCode.get(typeCode));
    }

    /** @throws UnsupportedCertificateTypeException naming the type, when no handler is registered for it */
    public CertificateTypeHandler require(String typeCode) {
        return find(typeCode).orElseThrow(() -> UnsupportedCertificateTypeException.unknownType(typeCode));
    }

    /** Fills the detail with the operations its type declares; a type without a handler declares none. */
    public void declareSupportedOperations(CertificateDetail detail) {
        find(detail.getCertificateType().getCode())
                .ifPresent(handler -> detail
                        .setSupportedOperations(handler.supportedOperations().stream().sorted().toList()));
    }

    /** Whether the type of the certificate has a handler and that handler supports the operation. */
    public boolean supports(Certificate certificate, CertificateOperation operation) {
        return find(certificate.getCertificateType().getCode())
                .map(handler -> handler.supports(operation))
                .orElse(false);
    }

    /**
     * @throws UnsupportedCertificateTypeException naming the type, when it has no handler or does not support the
     * operation
     */
    public void requireSupport(Certificate certificate, CertificateOperation operation) {
        require(certificate.getCertificateType().getCode()).requireSupport(operation);
    }

    /** The first handler that recognises the content as a certificate, with what it read. */
    public Optional<DetectedCertificate> detectCertificate(byte[] content) {
        return detectCertificate(content, handler -> true);
    }

    /** The first of the handlers asked that recognises the content as a certificate, with what it read. */
    public Optional<DetectedCertificate> detectCertificate(byte[] content, Predicate<CertificateTypeHandler> asked) {
        for (CertificateTypeHandler handler : handlersByTypeCode.values()) {
            Optional<ParsedCertificate> parsed = asked.test(handler)
                    ? handler.parseCertificate(content)
                    : Optional.empty();
            if (parsed.isPresent()) {
                return Optional.of(new DetectedCertificate(handler, parsed.get()));
            }
        }
        return Optional.empty();
    }

    /** The first handler that recognises the content as a certificate request, with what it read. */
    public Optional<DetectedRequest> detectRequest(byte[] content) {
        return detectRequest(content, handler -> true);
    }

    /** The first of the handlers asked that recognises the content as a certificate request, with what it read. */
    public Optional<DetectedRequest> detectRequest(byte[] content, Predicate<CertificateTypeHandler> asked) {
        for (CertificateTypeHandler handler : handlersByTypeCode.values()) {
            Optional<ParsedRequest> parsed = asked.test(handler) ? handler.parseRequest(content) : Optional.empty();
            if (parsed.isPresent()) {
                return Optional.of(new DetectedRequest(handler, parsed.get()));
            }
        }
        return Optional.empty();
    }

    public record DetectedCertificate(CertificateTypeHandler handler, ParsedCertificate certificate) {
    }

    public record DetectedRequest(CertificateTypeHandler handler, ParsedRequest request) {
    }
}
