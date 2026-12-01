package com.otilm.core.certificate.type;

import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcFormatException;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRelationId;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Relates the certificates of a CVCA key rollover as they arrive, in any order and from any source (TR-03110 Part 3,
 * 2.3 and 2.4). A link certificate carries the holder reference and the public key of the new CVCA and the authority
 * reference of the previous CVCA, and the previous CVCA's key signed it. The previous CVCA is related to the link
 * certificate and to the new CVCA certificate by a link relation. A certificate counts as a link only when the key of
 * the previous CVCA verifies it and differs from its own, so a certificate that merely looks like one is not related,
 * and certificates that share a holder reference are told apart by their keys and signatures.
 */
@Component
public class CvcRolloverRelator {

    private static final Logger logger = LoggerFactory.getLogger(CvcRolloverRelator.class);
    private static final String ROLE_CVCA = "cvca";

    private final CvcCertificateRepository cvcCertificateRepository;
    private final CertificateRelationRepository certificateRelationRepository;

    public CvcRolloverRelator(CvcCertificateRepository cvcCertificateRepository,
            CertificateRelationRepository certificateRelationRepository) {
        this.cvcCertificateRepository = cvcCertificateRepository;
        this.certificateRelationRepository = certificateRelationRepository;
    }

    /**
     * Relates the certificate to the ones of its rollover that are in the inventory, as the link, previous or new CVCA.
     */
    @Transactional
    public void relate(Certificate certificate) {
        CvcCertificateEntity arrived = CvcCertificateEntity.fromOrNull(certificate);
        if (arrived == null || !ROLE_CVCA.equals(arrived.getRole()) || arrived.getHolderReference() == null) {
            return;
        }
        Set<CvcCertificateEntity> links = new LinkedHashSet<>();
        links.add(arrived);
        links.addAll(cvcaCertificatesWithAuthority(arrived.getHolderReference()));
        links.addAll(cvcaCertificatesWithHolder(arrived.getHolderReference()));
        for (CvcCertificateEntity link : links) {
            relateLink(link);
        }
    }

    private void relateLink(CvcCertificateEntity link) {
        if (link.getAuthorityReference() == null) {
            return;
        }
        for (CvcCertificateEntity previous : cvcaCertificatesWithHolder(link.getAuthorityReference())) {
            if (!isLinkOf(link, previous)) {
                continue;
            }
            relateByLink(previous, link);
            for (CvcCertificateEntity newCvca : cvcaCertificatesWithHolder(link.getHolderReference())) {
                if (isNewCvcaOf(newCvca, link)) {
                    relateByLink(previous, newCvca);
                }
            }
        }
    }

    /** The key of the previous CVCA signed the certificate, and it certifies another key than the previous one's. */
    private boolean isLinkOf(CvcCertificateEntity link, CvcCertificateEntity previous) {
        if (link.getUuid() != null && link.getUuid().equals(previous.getUuid())
                || Objects.equals(link.getPublicKeyFingerprint(), previous.getPublicKeyFingerprint())) {
            return false;
        }
        Optional<CvcCertificate> parsedLink = parse(link);
        Optional<CvcCertificate> parsedPrevious = parse(previous);
        return parsedLink.isPresent() && parsedPrevious.isPresent()
                && parsedPrevious.get().body().holderReference().equals(parsedLink.get().body().authorityReference())
                && CvcCrypto.verify(parsedLink.get(), parsedPrevious.get().body().publicKey());
    }

    /** The certificate of the new key is signed with it, and carries the holder reference and key of the link. */
    private boolean isNewCvcaOf(CvcCertificateEntity candidate, CvcCertificateEntity link) {
        if (candidate.getUuid() != null && candidate.getUuid().equals(link.getUuid())
                || !Objects.equals(candidate.getPublicKeyFingerprint(), link.getPublicKeyFingerprint())) {
            return false;
        }
        return parse(candidate)
                .filter(parsed -> parsed.body().holderReference().equals(parsed.body().authorityReference())
                        && CvcCrypto.verify(parsed, parsed.body().publicKey()))
                .isPresent();
    }

    private Set<CvcCertificateEntity> cvcaCertificatesWithHolder(String holderReference) {
        return withRoleCvca(cvcCertificateRepository.findByHolderReference(holderReference));
    }

    private Set<CvcCertificateEntity> cvcaCertificatesWithAuthority(String authorityReference) {
        return withRoleCvca(cvcCertificateRepository.findByAuthorityReference(authorityReference));
    }

    private static Set<CvcCertificateEntity> withRoleCvca(Iterable<CvcCertificateEntity> certificates) {
        Set<CvcCertificateEntity> cvcas = new LinkedHashSet<>();
        for (CvcCertificateEntity certificate : certificates) {
            if (ROLE_CVCA.equals(certificate.getRole())) {
                cvcas.add(certificate);
            }
        }
        return cvcas;
    }

    private void relateByLink(CvcCertificateEntity predecessor, CvcCertificateEntity successor) {
        CertificateRelationId id = new CertificateRelationId(successor.getUuid(), predecessor.getUuid());
        if (certificateRelationRepository.existsById(id)) {
            return;
        }
        if (predecessor.getHolderReference().equals(successor.getHolderReference())) {
            logger
                    .warn("CVCA certificates {} and {} share the holder reference {}: the rollover kept the reference "
                            + "of the old key, which a CVCA key change does not do", predecessor.getUuid(),
                            successor.getUuid(), predecessor.getHolderReference());
        }
        CertificateRelation relation = new CertificateRelation();
        relation.setId(id);
        relation.setPredecessorCertificate(predecessor);
        relation.setSuccessorCertificate(successor);
        relation.setRelationType(CertificateRelationType.LINK);
        certificateRelationRepository.save(relation);
    }

    private Optional<CvcCertificate> parse(CvcCertificateEntity certificate) {
        if (certificate.getCertificateContent() == null || certificate.getCertificateContent().getContent() == null) {
            return Optional.empty();
        }
        try {
            return Optional
                    .of(CvcCodec
                            .parseCertificate(
                                    Base64.getDecoder().decode(certificate.getCertificateContent().getContent())));
        } catch (CvcFormatException | IllegalArgumentException e) {
            logger.debug("The stored CVC {} cannot be read again", certificate.getUuid());
            return Optional.empty();
        }
    }
}
