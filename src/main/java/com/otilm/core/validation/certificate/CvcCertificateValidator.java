package com.otilm.core.validation.certificate;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.writer.CertificateValidationWriter;
import com.otilm.core.settings.SettingsCache;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Sets the validation status of a CVC from its dates. A CVC has no chain of issuer names to validate and is not
 * revoked, so the status says whether the certificate is valid, not yet valid, expiring or expired, counting the whole
 * expiration date as valid. Without this validator the status stays "not checked", and a CVC is never reported as
 * expiring or expired, and gets no expiry notification.
 */
@Service("CVC")
public class CvcCertificateValidator implements ICertificateValidator {

    private static final Logger logger = LoggerFactory.getLogger(CvcCertificateValidator.class);
    private static final ObjectMapper OBJECT_MAPPER = ObjectMapperFactory.storage();

    private CertificateValidationWriter validationWriter;

    @Autowired
    public void setValidationWriter(CertificateValidationWriter validationWriter) {
        this.validationWriter = validationWriter;
    }

    @Override
    public CertificateValidationStatus validateCertificate(List<Certificate> certificateChain, boolean isCompleteChain)
            throws CertificateException {
        CertificateValidationStatus firstStatus = CertificateValidationStatus.NOT_CHECKED;
        RaProfile raProfile = certificateChain.getFirst().getRaProfile();
        for (int i = certificateChain.size() - 1; i >= 0; i--) {
            CertificateValidationStatus status = validate(certificateChain.get(i), raProfile);
            if (i == 0) {
                firstStatus = status;
            }
        }
        if (logger.isDebugEnabled()) {
            logger
                    .debug("Validation of CVC {} finalized with result: {}",
                            certificateChain.getFirst().toStringShort(), firstStatus);
        }
        return firstStatus;
    }

    private CertificateValidationStatus validate(Certificate certificate, RaProfile raProfile)
            throws CertificateException {
        CertificateValidationCheckDto check = CvcValidityCheck
                .check(certificate.getNotBefore().toInstant(), certificate.getNotAfter().toInstant(), Instant.now(),
                        expiringThreshold(raProfile));
        Map<CertificateValidationCheck, CertificateValidationCheckDto> output = new LinkedHashMap<>();
        output.put(CertificateValidationCheck.CERTIFICATE_VALIDITY, check);
        String resultJson;
        try {
            resultJson = OBJECT_MAPPER.writeValueAsString(output);
        } catch (JsonProcessingException e) {
            logger.warn("The validation output of certificate {} cannot be serialized", certificate.getUuid(), e);
            throw new CertificateException("Error in serialization of validation output for " + certificate, e);
        }
        OffsetDateTime now = OffsetDateTime.now();
        validationWriter.applyValidationResult(certificate.getUuid(), check.getStatus(), now, resultJson);
        certificate.setValidationStatus(check.getStatus());
        certificate.setStatusValidationTimestamp(now);
        certificate.setCertificateValidationResult(resultJson);
        return check.getStatus();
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
