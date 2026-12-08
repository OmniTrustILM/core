package com.otilm.core.validation.certificate;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.writer.CertificateValidationWriter;
import com.otilm.core.settings.SettingsCache;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Sets the validation status of a CVC from its dates, its signature and its chain. A CVC is not revoked, so the status
 * says whether the certificate is valid, not yet valid, expiring or expired, counting the whole expiration date as
 * valid, unless its signature does not verify or its chain is refused, which makes it invalid. A certificate whose
 * signature or chain could not be checked, for want of its issuer, is not valid either: it stays "not checked" unless
 * its dates already make it expired, expiring or not yet valid. A terminal certificate that exceeds the access rights
 * or the validity of its Document Verifier is invalid, and one that has expired stays expired when its Document
 * Verifier has expired as well. A CVCA link certificate is never expiring or expired, because chips accept it after it
 * expired. Without this validator the status stays "not checked", and a CVC is never reported as expiring or expired,
 * and gets no expiry notification.
 */
@Service("CVC")
public class CvcCertificateValidator implements ICertificateValidator {

    private static final Logger logger = LoggerFactory.getLogger(CvcCertificateValidator.class);
    private static final ObjectMapper OBJECT_MAPPER = ObjectMapperFactory.storage();

    private CertificateValidationWriter validationWriter;

    private CvcCertificateRepository cvcCertificateRepository;

    @Autowired
    public void setCvcCertificateRepository(CvcCertificateRepository cvcCertificateRepository) {
        this.cvcCertificateRepository = cvcCertificateRepository;
    }

    @Autowired
    public void setValidationWriter(CertificateValidationWriter validationWriter) {
        this.validationWriter = validationWriter;
    }

    @Override
    public CertificateValidationStatus validateCertificate(List<Certificate> certificateChain, boolean isCompleteChain)
            throws CertificateException {
        CertificateValidationStatus firstStatus = CertificateValidationStatus.NOT_CHECKED;
        CertificateValidationStatus issuerStatus = CertificateValidationStatus.NOT_CHECKED;
        RaProfile raProfile = certificateChain.getFirst().getRaProfile();
        for (int i = certificateChain.size() - 1; i >= 0; i--) {
            Certificate issuer = i + 1 < certificateChain.size() ? certificateChain.get(i + 1) : null;
            issuerStatus = validate(certificateChain.get(i), issuer, issuerStatus, raProfile, isCompleteChain);
            if (i == 0) {
                firstStatus = issuerStatus;
            }
        }
        if (logger.isDebugEnabled()) {
            logger
                    .debug("Validation of CVC {} finalized with result: {}",
                            certificateChain.getFirst().toStringShort(), firstStatus);
        }
        return firstStatus;
    }

    private CertificateValidationStatus validate(Certificate certificate, Certificate issuer,
            CertificateValidationStatus issuerStatus, RaProfile raProfile, boolean isCompleteChain)
            throws CertificateException {
        Instant now = Instant.now();
        CvcCertificateEntity cvc = CvcCertificateEntity.fromOrNull(certificate);
        CvcCertificate parsed = parse(certificate);
        CvcCertificate parsedIssuer = issuer == null ? null : parse(issuer);
        CertificateValidationCheckDto validity = cvc != null && isLinkCertificate(cvc, parsed, parsedIssuer)
                ? CvcValidityCheck.checkLinkCertificate(certificate.getNotBefore().toInstant(), now)
                : CvcValidityCheck
                        .check(certificate.getNotBefore().toInstant(), certificate.getNotAfter().toInstant(), now,
                                expiringThreshold(raProfile));
        Map<CertificateValidationCheck, CertificateValidationCheckDto> output = new LinkedHashMap<>();
        output.put(CertificateValidationCheck.CERTIFICATE_VALIDITY, validity);
        CertificateValidationCheckDto signature = signatureCheck(cvc, parsed, parsedIssuer);
        CertificateValidationCheckDto chain = CvcChainCheck.chain(parsed, parsedIssuer, issuerStatus, isCompleteChain);
        output.put(CertificateValidationCheck.SIGNATURE_VERIFICATION, signature);
        CertificateValidationCheckDto authorization = authorizationCheck(cvc, CvcCertificateEntity.fromOrNull(issuer));
        output
                .put(CertificateValidationCheck.CERTIFICATE_CHAIN,
                        authorization == null ? chain : both(chain, authorization));
        CertificateValidationCheckDto check = validity;
        boolean expired = validity.getStatus() == CertificateValidationStatus.EXPIRED;
        if (signature.getStatus() == CertificateValidationStatus.INVALID) {
            check = signature;
        } else if (chain.getStatus() == CertificateValidationStatus.INVALID && (!expired
                || !CvcChainCheck.isRefusedForTheDatesOfTheIssuerOnly(parsed, parsedIssuer, issuerStatus))) {
            check = chain;
        } else if (authorization != null && authorization.getStatus() == CertificateValidationStatus.INVALID
                && !expired) {
            check = authorization;
        } else if (validity.getStatus() == CertificateValidationStatus.VALID) {
            check = firstNotChecked(signature, chain, validity);
        }
        String resultJson;
        try {
            resultJson = OBJECT_MAPPER.writeValueAsString(output);
        } catch (JsonProcessingException e) {
            logger.warn("The validation output of certificate {} cannot be serialized", certificate.getUuid(), e);
            throw new CertificateException("Error in serialization of validation output for " + certificate, e);
        }
        OffsetDateTime validatedAt = OffsetDateTime.now();
        validationWriter.applyValidationResult(certificate.getUuid(), check.getStatus(), validatedAt, resultJson);
        certificate.setValidationStatus(check.getStatus());
        certificate.setStatusValidationTimestamp(validatedAt);
        certificate.setCertificateValidationResult(resultJson);
        return check.getStatus();
    }

    private static CvcCertificate parse(Certificate certificate) {
        return CvcCodec.parseCertificate(Base64.getDecoder().decode(certificate.getCertificateContent().getContent()));
    }

    /** The two results reported under the one check: invalid when either is, otherwise the status of the chain. */
    private static CertificateValidationCheckDto both(CertificateValidationCheckDto chain,
            CertificateValidationCheckDto authorization) {
        boolean invalid = chain.getStatus() == CertificateValidationStatus.INVALID
                || authorization.getStatus() == CertificateValidationStatus.INVALID;
        return new CertificateValidationCheckDto(CertificateValidationCheck.CERTIFICATE_CHAIN,
                invalid ? CertificateValidationStatus.INVALID : chain.getStatus(),
                chain.getMessage() + " " + authorization.getMessage());
    }

    /**
     * A CVCA certificate that is not the root of its own chain: one that names another authority than itself, or has an
     * issuer in the inventory or in the chain given, which is how a link certificate of a rollover that kept the
     * reference shows.
     */
    private static boolean isLinkCertificate(CvcCertificateEntity certificate, CvcCertificate parsed,
            CvcCertificate parsedIssuer) {
        if (!"cvca".equals(certificate.getRole())) {
            return false;
        }
        boolean signedByAnotherKey = parsedIssuer != null
                && !Arrays.equals(parsedIssuer.body().publicKey().point(), parsed.body().publicKey().point());
        return certificate.getIssuerCertificateUuid() != null || signedByAnotherKey
                || !Objects.equals(certificate.getHolderReference(), certificate.getAuthorityReference());
    }

    /**
     * The signature against the issuer. A certificate without an issuer in the chain whose authority reference names
     * certificates of the inventory that hold content, none of which verifies it, has a signature that does not verify,
     * and is not just waiting for its issuer. A request that is still pending holds no content, and a certificate that
     * verifies it was stored after the chain was built.
     */
    private CertificateValidationCheckDto signatureCheck(CvcCertificateEntity cvc, CvcCertificate parsed,
            CvcCertificate parsedIssuer) {
        CertificateValidationCheckDto signature = CvcChainCheck.signature(parsed, parsedIssuer);
        if (parsedIssuer == null && cvc != null && signature.getStatus() == CertificateValidationStatus.NOT_CHECKED
                && cvcCertificateRepository != null && cvc.getAuthorityReference() != null) {
            List<CvcCertificateEntity> candidates = cvcCertificateRepository
                    .findByHolderReference(cvc.getAuthorityReference())
                    .stream()
                    .filter(candidate -> !candidate.getUuid().equals(cvc.getUuid())
                            && candidate.getCertificateContent() != null)
                    .toList();
            boolean noneVerifies = candidates
                    .stream()
                    .noneMatch(candidate -> CvcCrypto.verify(parsed, parse(candidate).body().publicKey()));
            if (!candidates.isEmpty() && noneVerifies) {
                return new CertificateValidationCheckDto(CertificateValidationCheck.SIGNATURE_VERIFICATION,
                        CertificateValidationStatus.INVALID,
                        "The certificate is signed by no key of the certificates that carry its authority reference.");
            }
        }
        return signature;
    }

    /** The check that could not be made, since dates alone do not make a certificate valid without its issuer. */
    private static CertificateValidationCheckDto firstNotChecked(CertificateValidationCheckDto signature,
            CertificateValidationCheckDto chain, CertificateValidationCheckDto validity) {
        if (signature.getStatus() == CertificateValidationStatus.NOT_CHECKED) {
            return signature;
        }
        return chain.getStatus() == CertificateValidationStatus.NOT_CHECKED ? chain : validity;
    }

    private static CertificateValidationCheckDto authorizationCheck(CvcCertificateEntity subject,
            CvcCertificateEntity issuer) {
        if (subject == null || issuer == null || !"terminal".equals(subject.getRole()) || !isDocumentVerifier(issuer)) {
            return null;
        }
        return CvcAuthorizationCheck
                .check(subject.getTerminalType(), subject.getAccessRights(), subject.getNotAfter().toInstant(),
                        issuer.getTerminalType(), issuer.getAccessRights(), issuer.getNotAfter().toInstant());
    }

    private static boolean isDocumentVerifier(CvcCertificateEntity certificate) {
        return "dv-domestic".equals(certificate.getRole()) || "dv-foreign".equals(certificate.getRole());
    }

    private static int expiringThreshold(RaProfile raProfile) {
        if (raProfile == null || raProfile.getValidationEnabled() == null) {
            PlatformSettingsDto platformSettings = SettingsCache.getSettings(SettingsSection.PLATFORM);
            CertificateValidationSettingsDto validationSettings = platformSettings.getCertificates().getValidation();
            return validationSettings.getExpiringThreshold();
        }
        return raProfile.getExpiringThreshold();
    }
}
