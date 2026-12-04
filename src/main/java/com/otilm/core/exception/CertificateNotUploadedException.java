package com.otilm.core.exception;

import java.security.cert.CertificateException;

/**
 * A synchronous upload that stored no certificate because the Certificate Uploaded event discarded it or failed. It
 * stays a {@link CertificateException}, so callers that handle that type keep doing so; the API answers it with 422.
 */
public class CertificateNotUploadedException extends CertificateException {
    public CertificateNotUploadedException(String message) {
        super(message);
    }
}
