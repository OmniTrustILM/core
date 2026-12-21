package com.otilm.core.service.handler;

import com.otilm.api.exception.PlatformException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository.IssuerEligibility;
import com.otilm.core.util.CaIssuerCheck;
import com.otilm.core.util.CertificateUtil;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Limit;
import org.springframework.stereotype.Component;

/**
 * Finds the issuers of an X.509 certificate in the inventory for a client that may take them as trust anchors. It only
 * reads: it links no issuer and downloads none, so it leaves the stored chains as they are.
 */
@Component
public class InventoryIssuerPathFinder {

    private static final Logger logger = LoggerFactory.getLogger(InventoryIssuerPathFinder.class);

    /** How many issuer candidates one search tries at most, so an inventory full of cross-certificates stays cheap. */
    @Value("${certificate.chain.max-issuer-search-attempts:1000}")
    private int maxAttempts;

    /** How many certificates one lookup reads for an issuer's name; a name that has more cannot be searched. */
    @Value("${certificate.chain.max-issuer-candidates-per-name:100}")
    private int maxCandidatesPerName;

    private X509CertificateRepository x509CertificateRepository;

    @Value("${certificate.chain.max-depth:20}")
    private int maxDepth;

    @Autowired
    public void setX509CertificateRepository(X509CertificateRepository x509CertificateRepository) {
        this.x509CertificateRepository = x509CertificateRepository;
    }

    /**
     * Returns the issuers of the certificate, nearest first. Each one signed the certificate before it, is not revoked,
     * was found valid by its validation and passes {@link CaIssuerCheck#refusalOf}. Among several, the one whose key
     * identifier the certificate names, then the one valid the longest, is tried first, and a path that reaches a
     * self-signed root goes before one that stops where the inventory holds no issuer. When the inventory holds a
     * signer but no acceptable path, the path returned ends with the refused issuer, so the caller refuses it with its
     * own reason. Runs in the caller's transaction.
     *
     * @throws SearchLimitException when every path needs more issuers than the chain depth limit allows, or the
     * inventory holds more candidates than the search may read
     */
    public List<Certificate> find(Certificate certificate) {
        return findPath(certificate).issuers();
    }

    /** Return the selected issuers only when the entire path to a root is acceptable. */
    public List<Certificate> findCompleteIssuerPath(Certificate certificate) {
        Path path = findPath(certificate);
        return path.complete() && path.acceptable() ? path.issuers() : List.of();
    }

    private Path findPath(Certificate certificate) {
        X509Certificate x509 = parseOrNull(certificate);
        if (x509 == null) {
            return Path.ENDS_HERE;
        }
        Search search = new Search();
        search.onPath.add(certificate.getUuid());
        search.chain.add(x509);
        Path path = extend(certificate, x509, 0, search);
        if (path.beyondDepth()) {
            throw new SearchLimitException("The issuer path is longer than %d certificates".formatted(maxDepth));
        }
        return path;
    }

    /**
     * The inventory holds more issuer candidates than a search may read, so the search cannot tell an issuer that is
     * missing from one it did not reach.
     */
    public static final class SearchLimitException extends RuntimeException implements PlatformException {

        public SearchLimitException(String message) {
            super(message);
        }
    }

    private final class Search {
        private final Set<UUID> onPath = new HashSet<>();
        /** The certificate and the issuers on the path so far, nearest last. */
        private final List<X509Certificate> chain = new ArrayList<>();
        private int attemptsLeft = maxAttempts;
    }

    /**
     * A certificate whose name and key signed the one below it; {@code verified} when it also passes the rest of
     * {@link CaIssuerCheck#signed}, as its authority key identifier and alternative key; {@code identified} when its
     * subject key identifier is the one the certificate below names.
     */
    private record Signer(Certificate certificate, X509Certificate x509, boolean verified, boolean identified) {
    }

    /**
     * Issuers past a certificate. Not acceptable when they end with an issuer the caller must refuse; complete when
     * they end with a self-signed root.
     */
    private record Path(List<Certificate> issuers, boolean acceptable, boolean complete, boolean beyondDepth) {

        private static final Path ENDS_HERE = new Path(List.of(), true, false, false);
        private static final Path AT_ROOT = new Path(List.of(), true, true, false);
        /** Every path tried here needed more issuers than the chain depth limit allows. */
        private static final Path BEYOND_DEPTH = new Path(List.of(), false, false, true);
    }

    private Path extend(Certificate certificate, X509Certificate x509, int casBelow, Search search) {
        if (CaIssuerCheck.signed(x509, x509)) {
            return Path.AT_ROOT;
        }
        Path partial = null;
        Path firstRefused = null;
        boolean beyondDepth = false;
        List<Signer> signers = signersOf(certificate, x509, search);
        Map<UUID, IssuerEligibility> eligibility = readEligibility(signers);
        for (Signer signer : signers) {
            Path tried = trySigner(x509, signer, eligibility.get(signer.certificate().getUuid()), casBelow, search);
            if (tried.acceptable() && tried.complete()) {
                return tried;
            }
            if (tried.beyondDepth()) {
                beyondDepth = true;
            } else if (tried.acceptable() && partial == null) {
                partial = tried;
            } else if (!tried.acceptable() && firstRefused == null) {
                firstRefused = tried;
            }
        }
        if (partial != null) {
            return partial;
        }
        if (firstRefused != null) {
            return firstRefused;
        }
        return beyondDepth ? Path.BEYOND_DEPTH : Path.ENDS_HERE;
    }

    private Path trySigner(X509Certificate x509, Signer signer, IssuerEligibility eligibility, int casBelow,
            Search search) {
        if (!signer.verified() || !isUsable(signer, eligibility)
                || CaIssuerCheck.refusalOf(x509, signer.x509(), casBelow) != null
                || allowsNoNameBelow(signer, search)) {
            return new Path(List.of(signer.certificate()), false, false, false);
        }
        // The path holds the certificate and its issuers so far: one more issuer must stay within the limit.
        if (search.onPath.size() > maxDepth) {
            return Path.BEYOND_DEPTH;
        }
        search.onPath.add(signer.certificate().getUuid());
        search.chain.add(signer.x509());
        Path rest = extend(signer.certificate(), signer.x509(), CaIssuerCheck.casBelowNext(signer.x509(), casBelow),
                search);
        search.chain.removeLast();
        search.onPath.remove(signer.certificate().getUuid());
        List<Certificate> issuers = new ArrayList<>();
        issuers.add(signer.certificate());
        issuers.addAll(rest.issuers());
        return new Path(issuers, rest.acceptable(), rest.complete(), rest.beyondDepth());
    }

    /**
     * The candidates and the issuer the certificate's chain is linked to, when the lookup by name did not read it: a
     * name stored with another letter case still names it.
     */
    private List<X509CertificateEntity> withLinkedIssuer(Certificate certificate,
            List<X509CertificateEntity> candidates) {
        UUID linkedIssuerUuid = certificate.getIssuerCertificateUuid();
        if (linkedIssuerUuid == null
                || candidates.stream().anyMatch(candidate -> candidate.getUuid().equals(linkedIssuerUuid))) {
            return candidates;
        }
        return x509CertificateRepository
                .findById(linkedIssuerUuid)
                .filter(linked -> linked.getCertificateContent() != null)
                .map(linked -> Stream.concat(candidates.stream(), Stream.of(linked)).toList())
                .orElse(candidates);
    }

    /** Whether the name constraints of the signer and the issuers below it refuse a name of a certificate below it. */
    private static boolean allowsNoNameBelow(Signer signer, Search search) {
        List<X509Certificate> issuers = new ArrayList<>(search.chain.subList(1, search.chain.size()));
        issuers.add(signer.x509());
        return CaIssuerCheck.nameConstraintRefusalOf(search.chain.getFirst(), issuers) != null;
    }

    /**
     * The inventory certificates whose name and key signed the certificate and that are not in the path yet: those that
     * pass every check of {@link CaIssuerCheck#signed} first, then the one valid the longest. Each certificate read
     * spends one attempt of the search.
     */
    private List<Signer> signersOf(Certificate certificate, X509Certificate x509, Search search) {
        X509CertificateEntity entity = X509CertificateEntity.fromOrNull(certificate);
        if (entity == null || entity.getIssuerDnNormalized() == null) {
            return List.of();
        }
        List<X509CertificateEntity> candidates = x509CertificateRepository
                .findBySubjectDnNormalizedAndCertificateContentIdIsNotNullOrderByNotAfterDescUuidAsc(
                        entity.getIssuerDnNormalized(), Limit.of(maxCandidatesPerName + 1));
        if (candidates.size() > maxCandidatesPerName) {
            throw new SearchLimitException("The inventory holds more than %d certificates named as the issuer of %s"
                    .formatted(maxCandidatesPerName, certificate.getUuid()));
        }
        candidates = withLinkedIssuer(certificate, candidates);
        search.attemptsLeft -= candidates.size();
        if (search.attemptsLeft < 0) {
            throw new SearchLimitException("The issuer search read more than %d candidates".formatted(maxAttempts));
        }
        List<Signer> signers = new ArrayList<>();
        for (Certificate candidate : candidates) {
            X509Certificate candidateX509 = search.onPath.contains(candidate.getUuid()) ? null : parseOrNull(candidate);
            if (candidateX509 != null && CaIssuerCheck.signedWithKey(x509, candidateX509)) {
                signers
                        .add(new Signer(candidate, candidateX509, CaIssuerCheck.signed(x509, candidateX509),
                                CaIssuerCheck.identifiedByKeyIdentifier(x509, candidateX509)));
            }
        }
        signers
                .sort(Comparator
                        .comparing(Signer::verified)
                        .thenComparing(Signer::identified)
                        .thenComparing(signer -> signer.x509().getNotAfter())
                        .reversed());
        return signers;
    }

    /** Read fresh state once per candidate set, including any signer found only through the stored issuer link. */
    private Map<UUID, IssuerEligibility> readEligibility(List<Signer> signers) {
        List<UUID> uuids = signers
                .stream()
                .filter(Signer::verified)
                .map(signer -> signer.certificate().getUuid())
                .toList();
        if (uuids.isEmpty()) {
            return Map.of();
        }
        return x509CertificateRepository
                .findIssuerEligibility(uuids)
                .stream()
                .collect(Collectors.toMap(IssuerEligibility::uuid, Function.identity()));
    }

    /**
     * Whether the stored record lets the signer be sent as an issuer: not revoked, found valid, and trusted as
     * {@link CaIssuerCheck#trustRefusalOf} reads its mark.
     */
    private static boolean isUsable(Signer signer, IssuerEligibility issuer) {
        return issuer != null && issuer.state() != CertificateState.REVOKED
                && (issuer.status() == CertificateValidationStatus.VALID
                        || issuer.status() == CertificateValidationStatus.EXPIRING)
                && CaIssuerCheck.trustRefusalOf(signer.x509(), issuer.trustedCa()) == null;
    }

    private static X509Certificate parseOrNull(Certificate certificate) {
        if (certificate.getCertificateContent() == null) {
            return null;
        }
        try {
            return CertificateUtil.parseCertificate(certificate.getCertificateContent().getContent());
        } catch (CertificateException e) {
            logger.debug("Certificate {} cannot be parsed as an issuer candidate", certificate.getUuid(), e);
            return null;
        }
    }
}
