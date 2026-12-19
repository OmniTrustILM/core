package com.otilm.core.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.certificate.CertificateTrustDto;
import com.otilm.core.service.trust.PlatformTrustEntry;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Trust as other services read it; callers authorize their own operation, so no trusted certificate permission is
 * checked here.
 */
public interface TrustedCertificateInternalService {

    /**
     * Sets or drops the validation purpose of a certificate, for the deprecated {@code trustedCa} field of the
     * certificate update. Setting it applies the trust rules unless the purpose is set already; dropping it has no
     * checks. Platform intent is never touched. Joins the caller's transaction.
     *
     * @param certificateUuid the inventory certificate
     * @param trusted whether the certificate is trusted for validation
     * @throws NotFoundException when the certificate does not exist
     * @throws com.otilm.api.exception.ValidationException when the certificate cannot be trusted
     */
    void setValidationPurpose(UUID certificateUuid, boolean trusted) throws NotFoundException;

    /**
     * Lists what the platform trusts, for the deprecated v1 API; empty where platform trust is not managed.
     *
     * @throws com.otilm.core.service.trust.PlatformTrustImportPendingException until the platform's trust is imported
     */
    List<PlatformTrustEntry> listPlatformTrust();

    /**
     * Reads one certificate the platform trusts, by the platform's uuid, for the deprecated v1 API.
     *
     * @throws NotFoundException when no certificate has the platform purpose under that uuid, or where platform trust
     * is not managed
     * @throws com.otilm.core.service.trust.PlatformTrustImportPendingException until the platform's trust is imported
     */
    PlatformTrustEntry getPlatformTrustEntry(String platformUuid) throws NotFoundException;

    /**
     * Trusts a certificate for the platform, for the deprecated v1 API: the trust rules of an Add by file apply, and a
     * platform that refuses the certificate leaves no platform intent behind, so a retry behaves as in 2.20.0.
     *
     * @param certificateContent the certificate as PEM or DER
     * @return the platform's uuid of the certificate
     * @throws AlreadyExistException when the certificate is already trusted for the platform
     * @throws com.otilm.api.exception.ValidationException when the certificate cannot be trusted, or where platform
     * trust is not managed
     * @throws com.otilm.core.service.trust.PlatformTrustImportPendingException until the platform's trust is imported
     * @throws com.otilm.core.provisioning.ProvisioningException when the platform refuses the certificate
     */
    String addPlatformTrust(byte[] certificateContent) throws AlreadyExistException;

    /**
     * Drops the platform purpose of the certificate with that platform uuid, for the deprecated v1 API; validation
     * trust stays. A delete the platform does not receive keeps the platform purpose.
     *
     * @throws NotFoundException when no certificate has the platform purpose under that uuid, or where platform trust
     * is not managed
     * @throws com.otilm.core.service.trust.PlatformTrustImportPendingException until the platform's trust is imported
     * @throws com.otilm.core.provisioning.ProvisioningException when the platform did not receive the delete
     */
    void removePlatformTrust(String platformUuid) throws NotFoundException;

    /**
     * The trust of an inventory certificate.
     *
     * @param certificateUuid the inventory certificate
     * @return its trust, empty when it is not trusted
     */
    Optional<CertificateTrustDto> trustOf(UUID certificateUuid);
}
