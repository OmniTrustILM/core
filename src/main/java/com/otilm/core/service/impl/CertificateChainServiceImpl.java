package com.otilm.core.service.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.CertificateChainWriter;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LdapUtils;
import com.otilm.core.util.OcspUtil;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.StringWriter;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;

/**
 * <p>
 * <b>Transactional contract:</b> the bean carries no class-level {@code @Transactional}. Methods inherit the caller's
 * ambient transaction (REQUIRED) or run without one (NOT_SUPPORTED) depending on where they are invoked from.
 */
@Service
public class CertificateChainServiceImpl implements CertificateChainService {

    private static final Logger logger = LoggerFactory.getLogger(CertificateChainServiceImpl.class);

    @Value("${certificate.chain.max-depth:20}")
    private int certificateChainMaxDepth;

    private final CertificateRepository certificateRepository;
    private final X509CertificateRepository x509CertificateRepository;
    private final CertificateChainWriter chainWriter;
    private final CertificateInternalService certificateService;
    private final CertificateTypeHandlerRegistry typeHandlerRegistry;

    @Autowired
    public CertificateChainServiceImpl(CertificateRepository certificateRepository,
            X509CertificateRepository x509CertificateRepository, CertificateChainWriter chainWriter,
            @Lazy CertificateInternalService certificateService,
            @Lazy CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.certificateRepository = certificateRepository;
        this.x509CertificateRepository = x509CertificateRepository;
        this.chainWriter = chainWriter;
        this.certificateService = certificateService;
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    @Override
    public void updateCertificateChain(Certificate certificate) throws CertificateException {
        if (certificate.getCertificateContent() == null) {
            return;
        }
        if (certificate.getCertificateType() != CertificateType.X509) {
            linkIssuerThroughHandler(certificate, new HashSet<>());
            return;
        }
        X509Certificate subCert;
        try {
            subCert = CertificateUtil.parseCertificate(certificate.getCertificateContent().getContent());
        } catch (Exception e) {
            return;
        }
        updateCertificateChain(certificate, subCert);
    }

    @Override
    public void updateCertificateChain(Certificate certificate, X509Certificate subCert) throws CertificateException {
        if (isSelfSigned(subCert, certificate.getUuid())) {
            return;
        }
        boolean issuerInInventory = linkIssuerFromInventory(certificate, subCert, true);
        if (!issuerInInventory) {
            int downloadedCertificates = 0;
            List<String> aiaChain = downloadChainFromAia(certificate, subCert);
            Certificate previousCertificate = certificate;
            for (String chainCertificate : aiaChain) {
                Certificate nextInChain;
                try {
                    nextInChain = certificateService.createCertificateAtomic(chainCertificate, false);
                    assert nextInChain != null;
                    previousCertificate.setIssuerCertificateUuid(nextInChain.getUuid());
                    X509CertificateEntity
                            .from(previousCertificate)
                            .setIssuerSerialNumber(nextInChain.getSerialNumber());
                    chainWriter
                            .applyIssuerReference(previousCertificate.getUuid(), nextInChain.getSerialNumber(),
                                    nextInChain.getUuid());
                    previousCertificate = nextInChain;
                    ++downloadedCertificates;
                } catch (NoSuchAlgorithmException | CertificateException | NotFoundException e) {
                    break;
                }
            }
            if (downloadedCertificates > 0) {
                updateCertificateChain(previousCertificate);
            }
        }
    }

    @Override
    public List<Certificate> getCertificateChainFromInventory(Certificate certificate) {
        List<Certificate> certificateChain = getCertificateChainInternal(certificate, true);
        if (certificateChain.isEmpty()) {
            return certificateChain;
        }
        Certificate lastCertificate = certificateChain.getLast();
        try {
            // a chain that stopped at an issuer link ended at the depth limit, so only an unlinked end is extended
            if (lastCertificate.getIssuerCertificateUuid() == null && linkIssuerFromInventory(lastCertificate)) {
                List<Certificate> issuers = new ArrayList<>();
                constructCertificateChainFromInventory(lastCertificate, issuers);
                appendWithinLimits(certificateChain, issuers);
            }
        } catch (CertificateException e) {
            logger
                    .debug("Certificate {} cannot be checked for an issuer: {}", lastCertificate.getUuid(),
                            e.getMessage());
        }
        return certificateChain;
    }

    /** Appends the issuers that are not in the chain yet, until a cycle or the depth limit ends it. */
    private void appendWithinLimits(List<Certificate> certificateChain, List<Certificate> issuers) {
        Set<UUID> inChain = new HashSet<>();
        certificateChain.forEach(certificate -> inChain.add(certificate.getUuid()));
        for (Certificate issuer : issuers) {
            if (certificateChain.size() > certificateChainMaxDepth || !inChain.add(issuer.getUuid())) {
                return;
            }
            certificateChain.add(issuer);
        }
    }

    private boolean linkIssuerFromInventory(Certificate certificate) throws CertificateException {
        if (certificate.getCertificateType() != CertificateType.X509) {
            return false;
        }
        X509Certificate subCert = parseOrNull(certificate.getCertificateContent().getContent());
        return subCert != null && !isSelfSigned(subCert, certificate.getUuid())
                && linkIssuerFromInventory(certificate, subCert, false);
    }

    /**
     * Links {@code certificate} to the issuer in the inventory whose key signed it, then that issuer up the same way;
     * an issuer missing from the inventory is downloaded over AIA only when {@code downloadMissing} is set.
     */
    private boolean linkIssuerFromInventory(Certificate certificate, X509Certificate subCert, boolean downloadMissing)
            throws CertificateException {
        for (Certificate issuer : x509CertificateRepository
                .findBySubjectDnNormalized(X509CertificateEntity.from(certificate).getIssuerDnNormalized())) {
            if (issuer.getCertificateContent() == null) {
                // a request or registration that shares the issuer's subject
                continue;
            }
            X509Certificate issCert = parseOrNull(issuer.getCertificateContent().getContent());
            if (issCert != null && verifySignature(subCert, issCert)) {
                X509CertificateEntity.from(certificate).setIssuerSerialNumber(issuer.getSerialNumber());
                certificate.setIssuerCertificateUuid(issuer.getUuid());
                chainWriter.applyIssuerReference(certificate.getUuid(), issuer.getSerialNumber(), issuer.getUuid());
                if (issuer.getIssuerCertificateUuid() == null) {
                    if (downloadMissing) {
                        updateCertificateChain(issuer);
                    } else {
                        linkIssuerFromInventory(issuer);
                    }
                }
                return true;
            }
        }
        return false;
    }

    @Override
    public List<Certificate> getCertificateChainInternal(Certificate certificate, boolean withEndCertificate) {
        List<Certificate> certificateChain = new ArrayList<>();
        if (certificate.getCertificateContent() == null) {
            return certificateChain;
        }
        if (withEndCertificate) {
            certificateChain.add(certificate);
        }
        constructCertificateChainFromInventory(certificate, certificateChain);
        return certificateChain;
    }

    @Override
    public boolean completeCertificateChain(Certificate lastCertificate, List<Certificate> certificateChain) {
        if (lastCertificate.getCertificateType() != CertificateType.X509) {
            return completeChainThroughHandler(lastCertificate, certificateChain);
        }
        try {
            X509Certificate x509 = CertificateUtil
                    .parseCertificate(lastCertificate.getCertificateContent().getContent());
            if (isSelfSigned(x509, lastCertificate.getUuid())) {
                return true;
            } else {
                updateCertificateChain(lastCertificate, x509);
                if (lastCertificate.getIssuerCertificateUuid() != null) {
                    lastCertificate = constructCertificateChainFromInventory(lastCertificate, certificateChain);
                    return isSelfSigned(lastCertificate);
                }
            }
        } catch (CertificateException e) {
            // If it cannot be verified whether certificate is self-signed or updateCertificateChain fails,
            // we end certificate chain building and return partial result
        }
        return false;
    }

    @Override
    public Certificate constructCertificateChainFromInventory(Certificate certificate,
            List<Certificate> certificateChain) {
        List<String> chainUuidStrings = certificateRepository
                .findCertificateChainUuids(certificate.getUuid(), certificateChainMaxDepth);
        if (chainUuidStrings.size() <= 1) {
            return certificate;
        }

        List<UUID> ancestorUuids = chainUuidStrings
                .subList(1, chainUuidStrings.size())
                .stream()
                .map(UUID::fromString)
                .toList();

        Map<UUID, Certificate> byUuid = certificateRepository
                .findChainWithAssociationsByUuidIn(ancestorUuids)
                .stream()
                .collect(Collectors.toMap(Certificate::getUuid, c -> c));

        Certificate lastCertificate = certificate;
        for (UUID ancestorUuid : ancestorUuids) {
            Certificate issuerCertificate = byUuid.get(ancestorUuid);
            if (issuerCertificate != null) {
                certificateChain.add(issuerCertificate);
                lastCertificate = issuerCertificate;
            } else {
                // Dangling FK — clear the references and return an incomplete chain.
                lastCertificate.setIssuerCertificateUuid(null);
                X509CertificateEntity x509 = X509CertificateEntity.fromOrNull(lastCertificate);
                if (x509 != null) {
                    x509.setIssuerSerialNumber(null);
                    chainWriter.clearIssuerReference(lastCertificate.getUuid());
                } else {
                    chainWriter.applyIssuerReference(lastCertificate.getUuid(), null);
                }
                break;
            }
        }
        return lastCertificate;
    }

    /**
     * Finds the issuer of a certificate of a type other than X.509 among the candidates its handler names and links it,
     * then does the same for the issuer, unless it is linked already. A candidate counts as the issuer only when its
     * key verifies the certificate, which also tells apart certificates that share a reference.
     */
    private void linkIssuerThroughHandler(Certificate certificate, Set<UUID> visited) {
        if (!visited.add(certificate.getUuid()) || certificate.getCertificateContent() == null) {
            return;
        }
        Optional<CertificateTypeHandler> handler = typeHandlerRegistry.find(certificate.getCertificateType().getCode());
        Optional<ParsedCertificate> parsed = handler.flatMap(h -> parsedOrEmpty(h, certificate));
        if (parsed.isEmpty() || handler.get().isIssuedBy(parsed.get(), parsed.get())) {
            return;
        }
        for (Certificate candidate : handler.get().issuerCandidates(certificate)) {
            Optional<ParsedCertificate> issuer = parsedOrEmpty(handler.get(), candidate);
            if (issuer.isPresent() && handler.get().isIssuedBy(parsed.get(), issuer.get())) {
                // The link is the last write: a linked certificate is never linked again, so one that failed to get its
                // algorithm after the link would keep none for good.
                handler.get().signatureAlgorithmOf(issuer.get()).ifPresent(algorithm -> {
                    certificate.setSignatureAlgorithm(algorithm);
                    chainWriter.applySignatureAlgorithm(certificate.getUuid(), algorithm);
                });
                certificate.setIssuerCertificateUuid(candidate.getUuid());
                chainWriter.applyIssuerReference(certificate.getUuid(), candidate.getUuid());
                if (candidate.getIssuerCertificateUuid() == null) {
                    linkIssuerThroughHandler(candidate, visited);
                }
                return;
            }
        }
    }

    private boolean completeChainThroughHandler(Certificate lastCertificate, List<Certificate> certificateChain) {
        return completeChainThroughHandler(lastCertificate, certificateChain, new HashSet<>());
    }

    private boolean completeChainThroughHandler(Certificate lastCertificate, List<Certificate> certificateChain,
            Set<UUID> reached) {
        Optional<CertificateTypeHandler> handler = typeHandlerRegistry
                .find(lastCertificate.getCertificateType().getCode());
        if (handler.isEmpty() || lastCertificate.getCertificateContent() == null
                || !reached.add(lastCertificate.getUuid())) {
            return false;
        }
        Optional<ParsedCertificate> parsed = parsedOrEmpty(handler.get(), lastCertificate);
        if (parsed.isPresent() && handler.get().isIssuedBy(parsed.get(), parsed.get())) {
            return true;
        }
        linkIssuerThroughHandler(lastCertificate, new HashSet<>());
        UUID issuerUuid = lastCertificate.getIssuerCertificateUuid();
        if (issuerUuid == null || reached.contains(issuerUuid)
                || certificateChain.stream().anyMatch(c -> issuerUuid.equals(c.getUuid()))) {
            return false;
        }
        return completeChainThroughHandler(constructCertificateChainFromInventory(lastCertificate, certificateChain),
                certificateChain, reached);
    }

    private static Optional<ParsedCertificate> parsedOrEmpty(CertificateTypeHandler handler, Certificate certificate) {
        try {
            return handler
                    .parseCertificate(Base64.getDecoder().decode(certificate.getCertificateContent().getContent()));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    private boolean isSelfSigned(Certificate certificate) throws CertificateException {
        return isSelfSigned(getX509(certificate.getCertificateContent().getContent()), certificate.getUuid());
    }

    private boolean isSelfSigned(X509Certificate x509Certificate, UUID certificateUuid) throws CertificateException {
        try {
            x509Certificate.verify(x509Certificate.getPublicKey());
            return true;
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            logger.debug("Unable to verify if the certificate {} is self-signed: {}", certificateUuid, e.getMessage());
            throw new CertificateException(e);
        } catch (SignatureException | InvalidKeyException e) {
            return false;
        }
    }

    private X509Certificate parseOrNull(String content) {
        try {
            return CertificateUtil.parseCertificate(content);
        } catch (Exception e) {
            return null;
        }
    }

    private boolean verifySignature(X509Certificate subjectCertificate, X509Certificate issuerCertificate) {
        try {
            subjectCertificate.verify(issuerCertificate.getPublicKey());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private X509Certificate getX509(String certificate) throws CertificateException {
        return CertificateUtil
                .getX509Certificate(certificate
                        .replace("-----BEGIN CERTIFICATE-----", "")
                        .replace("\r", "")
                        .replace("\n", "")
                        .replace("-----END CERTIFICATE-----", ""));
    }

    private List<String> downloadChainFromAia(Certificate certificate, X509Certificate certX509) {
        List<String> chainCertificates = new ArrayList<>();
        try {
            String chainUrl = OcspUtil.getChainFromAia(certX509);
            while (chainUrl != null && !chainUrl.isEmpty()) {
                String chainContent = downloadChain(chainUrl);
                if (chainContent.isEmpty()) {
                    chainUrl = null;
                } else {
                    logger
                            .info("Certificate {} downloaded from Authority Information Access extension URL {}",
                                    certX509.getSubjectX500Principal().getName(), chainUrl);
                    chainCertificates.add(chainContent);
                    certX509 = getX509(chainContent);
                    chainUrl = verifySignature(certX509, certX509) ? null : OcspUtil.getChainFromAia(certX509);
                }
            }
        } catch (Exception e) {
            logger
                    .debug("Unable to get the chain of certificate {} from Authority Information Access",
                            certificate.getUuid(), e);
        }
        return chainCertificates;
    }

    private String downloadChain(String chainUrl) {
        try {
            CertificateFactory fac = CertificateFactory.getInstance("X509");
            X509Certificate cert;

            if (chainUrl.startsWith("ldap://") || chainUrl.startsWith("ldaps://")) {
                byte[] certificate = LdapUtils.downloadFromLdap(chainUrl);
                if (certificate == null) {
                    return "";
                }
                cert = (X509Certificate) fac.generateCertificate(new ByteArrayInputStream(certificate));
            } else {
                URL url = URI.create(chainUrl).toURL();
                URLConnection urlConnection = url.openConnection();
                urlConnection.setConnectTimeout(1000);
                urlConnection.setReadTimeout(1000);
                try (InputStream in = urlConnection.getInputStream()) {
                    cert = (X509Certificate) fac.generateCertificate(in);
                }
            }
            try (StringWriter writer = new StringWriter(); JcaPEMWriter pemWriter = new JcaPEMWriter(writer)) {
                pemWriter.writeObject(cert);
                pemWriter.flush();
                return writer.toString();
            }
        } catch (Exception e) {
            logger.error("Failed to download certificate chain from {}", chainUrl, e);
        }
        return "";
    }
}
