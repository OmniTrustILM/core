package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.core.config.TrustedCertificatesConfig;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.provisioning.ProvisioningApplyStatusDTO;
import com.otilm.core.util.CertificateUtil;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Platform trust set in the deployment configuration, the bundle Core parsed at startup. ILM shows it and cannot change
 * it; a change goes through the helm values or the Platform resource.
 */
@Component
@ConditionalOnProperty(name = "provisioning.trusted-certificates.enabled", havingValue = "false", matchIfMissing = true)
public class DeploymentBundlePlatformTrust implements PlatformTrustManager {

    public static final String NOT_MANAGED_MESSAGE = "Platform trust is set in the deployment configuration";

    private final TrustedCertificatesConfig trustedCertificatesConfig;

    public DeploymentBundlePlatformTrust(TrustedCertificatesConfig trustedCertificatesConfig) {
        this.trustedCertificatesConfig = trustedCertificatesConfig;
    }

    @Override
    public boolean isManaged() {
        return false;
    }

    @Override
    public TrustedCertificatePlatformSource source() {
        return trustedCertificatesConfig.getTrustedCertificates().isEmpty()
                ? TrustedCertificatePlatformSource.NONE
                : TrustedCertificatePlatformSource.DEPLOYMENT;
    }

    @Override
    public boolean isPlatformTrustFromDeployment(TrustedCertificate row) {
        return true;
    }

    /**
     * The bundle's certificates once each: a bundle can carry one certificate several times, as the chart's generated
     * administrator CA can be. An entry the parser could not read is not here, so Core does not trust it.
     */
    @Override
    public List<BundleCertificate> bundle() {
        Map<String, BundleCertificate> byFingerprint = new LinkedHashMap<>();
        for (X509Certificate certificate : trustedCertificatesConfig.getTrustedCertificates()) {
            String fingerprint = fingerprintOf(certificate);
            byFingerprint.putIfAbsent(fingerprint, new BundleCertificate(fingerprint, certificate));
        }
        return List.copyOf(byFingerprint.values());
    }

    @Override
    public PlatformRecord create(String pem) {
        throw new PlatformTrustNotManagedException(NOT_MANAGED_MESSAGE);
    }

    @Override
    public void delete(String platformUuid) {
        throw new PlatformTrustNotManagedException(NOT_MANAGED_MESSAGE);
    }

    @Override
    public PlatformApplyResult apply() {
        throw new PlatformTrustNotManagedException(NOT_MANAGED_MESSAGE);
    }

    @Override
    public List<PlatformRecord> list() {
        return List.of();
    }

    @Override
    public Optional<ProvisioningApplyStatusDTO> applyStatus() {
        return Optional.empty();
    }

    private static String fingerprintOf(X509Certificate certificate) {
        try {
            return CertificateUtil.getThumbprint(certificate);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot compute the fingerprint of a parsed bundle certificate", e);
        }
    }
}
