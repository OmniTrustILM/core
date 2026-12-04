package com.otilm.core.integration.service;

import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.Validity;
import com.otilm.core.certificate.type.ValidityPrecision;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.validation.certificate.ICertificateValidator;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;

class CvcCertificateValidationITest extends BaseSpringBootTest {

    // the sample is read for its signature; the dates of each test are the ones set on the stored certificate
    private static final String SAMPLE_CONTENT = Base64.getEncoder().encodeToString(read("cvca.cvc-der"));

    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Autowired
    private Map<String, ICertificateValidator> certificateValidators;

    @Test
    void marksTheCertificateExpiring_whenItsExpirationDateIsAFewDaysAway() {
        // given
        Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Certificate stored = storeCvc("fp-expiring", today.minus(60, ChronoUnit.DAYS), today.plus(3, ChronoUnit.DAYS));

        // when
        certificateService.validate(stored);

        // then
        assertThat(readStatus(stored)).isEqualTo(CertificateValidationStatus.EXPIRING);
    }

    @Test
    void marksTheCertificateExpired_whenItsExpirationDateHasPassed() {
        // given
        Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Certificate stored = storeCvc("fp-expired", today.minus(60, ChronoUnit.DAYS), today.minus(1, ChronoUnit.DAYS));

        // when
        certificateService.validate(stored);

        // then
        assertThat(readStatus(stored)).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void marksTheCertificateValid_whenItsExpirationDateIsFarAway() {
        // given
        Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Certificate stored = storeCvc("fp-valid", today.minus(10, ChronoUnit.DAYS), today.plus(700, ChronoUnit.DAYS));

        // when
        certificateService.validate(stored);

        // then
        assertThat(readStatus(stored)).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void offersACvcValidator_whenTheTypeIsValidated() {
        // given — the beans of the platform

        // when
        boolean supportsValidation = typeHandlerRegistry
                .find("CVC")
                .map(handler -> handler.supports(CertificateOperation.VALIDATE))
                .orElse(false);

        // then
        assertThat(supportsValidation).isTrue();
        assertThat(certificateValidators).containsKey("CVC");
    }

    @Test
    void selectsTheCertificateForScheduledValidation_whenItsTypeIsValidated() {
        // given
        Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Certificate stored = storeCvc("fp-scheduled", today.minus(10, ChronoUnit.DAYS),
                today.plus(700, ChronoUnit.DAYS));
        var platformValidationEnabled = true;

        // when
        List<UUID> toCheck = certificateRepository
                .findCertificatesToCheckStatus(OffsetDateTime.now(), List.of(), List.of(CertificateType.CVC),
                        platformValidationEnabled, PageRequest.of(0, 1000));

        // then
        assertThat(toCheck).contains(stored.getUuid());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Certificate storeCvc(String fingerprint, Instant effectiveDay, Instant lastDay) {
        CertificateContent content = certificateContentRepository
                .save(aCertificateContent().withContent(SAMPLE_CONTENT).withFingerprint(fingerprint).build());
        CvcCertificateEntity certificate = new CvcCertificateEntity();
        certificate.setCertificateContent(content);
        certificate.setFingerprint(fingerprint);
        certificate.setHolderReference("SEILMTERM00001");
        certificate.setCommonName("SEILMTERM00001");
        certificate.setRole("terminal");
        certificate.setAccessRights("03");
        certificate.setState(CertificateState.ISSUED);
        certificate.setValidationStatus(CertificateValidationStatus.NOT_CHECKED);
        certificate.applyValidity(new Validity(effectiveDay, lastDay, ValidityPrecision.DATE));
        return certificateRepository.save(certificate);
    }

    private CertificateValidationStatus readStatus(Certificate certificate) {
        return certificateRepository.findById(certificate.getUuid()).orElseThrow().getValidationStatus();
    }
}
