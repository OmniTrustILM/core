package com.otilm.core.service.trust;

import java.security.cert.X509Certificate;

/**
 * A certificate of the deployment's trust bundle.
 *
 * @param fingerprint SHA-256 fingerprint of the certificate, which matches it with the inventory and the trust rows
 * @param certificate the certificate as Core parsed it at startup
 */
public record BundleCertificate(String fingerprint, X509Certificate certificate) {
}
