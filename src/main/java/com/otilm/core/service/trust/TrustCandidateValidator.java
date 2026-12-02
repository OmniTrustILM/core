package com.otilm.core.service.trust;

import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.Set;

/**
 * What may become trusted: an X.509 CA or self-signed certificate that is not archived, not expired, valid for at least
 * one more hour and not trusted yet. The rules apply when trust is added, never to trust that exists.
 */
public final class TrustCandidateValidator {

    public static final String ALREADY_TRUSTED = "Certificate is already trusted";

    private static final Set<CertificateSubjectType> TRUSTABLE_SUBJECT_TYPES = Set
            .of(CertificateSubjectType.ROOT_CA, CertificateSubjectType.INTERMEDIATE_CA,
                    CertificateSubjectType.SELF_SIGNED_END_ENTITY);
    private static final Duration MINIMUM_REMAINING_VALIDITY = Duration.ofHours(1);

    private TrustCandidateValidator() {
    }

    /**
     * @param certificate the certificate to trust
     * @param alreadyTrusted whether the certificate is trusted already
     * @param now the time validity is checked against
     * @return why the certificate cannot be trusted, empty when it can
     */
    public static Optional<String> check(Certificate certificate, boolean alreadyTrusted, OffsetDateTime now) {
        X509CertificateEntity x509 = X509CertificateEntity.fromOrNull(certificate);
        if (x509 == null) {
            return Optional.of("Certificate is not an X.509 certificate");
        }
        if (x509.isArchived()) {
            return Optional.of("Certificate is archived");
        }
        if (!TRUSTABLE_SUBJECT_TYPES.contains(x509.getSubjectType())) {
            return Optional.of("Certificate is not a CA or self-signed certificate");
        }
        if (x509.getNotAfter() == null) {
            return Optional.of("Certificate must be valid for at least one more hour");
        }
        Instant notAfter = x509.getNotAfter().toInstant();
        if (!notAfter.isAfter(now.toInstant())) {
            return Optional.of("Certificate has expired");
        }
        if (notAfter.isBefore(now.plus(MINIMUM_REMAINING_VALIDITY).toInstant())) {
            return Optional.of("Certificate must be valid for at least one more hour");
        }
        if (alreadyTrusted) {
            return Optional.of(ALREADY_TRUSTED);
        }
        return Optional.empty();
    }
}
