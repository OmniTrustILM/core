package com.otilm.core.service;

import com.otilm.api.model.core.certificate.CertificateTrustDto;
import java.util.Optional;
import java.util.UUID;

/**
 * Trust as other services read it; callers authorize their own operation, so no trusted certificate permission is
 * checked here.
 */
public interface TrustedCertificateInternalService {

    /**
     * The trust of an inventory certificate.
     *
     * @param certificateUuid the inventory certificate
     * @return its trust, empty when it is not trusted
     */
    Optional<CertificateTrustDto> trustOf(UUID certificateUuid);
}
