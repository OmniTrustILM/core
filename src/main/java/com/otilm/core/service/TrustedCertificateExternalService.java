package com.otilm.core.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateRequestDto;
import com.otilm.core.security.authz.SecuredUUID;

import java.util.List;

/**
 * The deprecated v1 trusted certificates API: what the platform trusts, under the platform's uuids.
 */
public interface TrustedCertificateExternalService {

    /**
     * Lists all trusted certificates.
     *
     * @return list of trusted certificate DTOs
     */
    List<TrustedCertificateDto> listTrustedCertificates();

    /**
     * Retrieves a trusted certificate by its UUID.
     *
     * @param uuid the trusted certificate UUID
     * @return trusted certificate DTO
     * @throws NotFoundException if certificate not found
     */
    TrustedCertificateDto getTrustedCertificate(SecuredUUID uuid) throws NotFoundException;

    /**
     * Creates a new trusted certificate.
     *
     * @param request trusted certificate creation request
     * @return the created trusted certificate; only its uuid, the platform's, is set
     * @throws AlreadyExistException if the certificate is already trusted for the platform
     */
    TrustedCertificateDto createTrustedCertificate(TrustedCertificateRequestDto request) throws AlreadyExistException;

    /**
     * Drops the platform purpose of the certificate; validation trust stays.
     *
     * @param uuid the trusted certificate UUID
     * @throws NotFoundException if certificate not found
     */
    void deleteTrustedCertificate(SecuredUUID uuid) throws NotFoundException;
}
