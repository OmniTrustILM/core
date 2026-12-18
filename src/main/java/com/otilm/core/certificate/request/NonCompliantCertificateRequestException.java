package com.otilm.core.certificate.request;

import com.otilm.api.exception.ValidationException;

/**
 * A request refused after authentication. Protocols can expose this fixed message without disclosing policy details.
 */
public final class NonCompliantCertificateRequestException extends ValidationException {

    public static final String REQUEST_NOT_COMPLIANT = "Certificate request is not compliant";

    public NonCompliantCertificateRequestException() {
        super(REQUEST_NOT_COMPLIANT);
    }
}
