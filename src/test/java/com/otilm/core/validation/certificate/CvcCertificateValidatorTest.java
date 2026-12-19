package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.certificate.type.Validity;
import com.otilm.core.certificate.type.ValidityPrecision;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.service.writer.CertificateValidationWriter;
import com.otilm.core.util.CvcMutatedFixtures;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.TimeZone;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.AdditionalMatchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The validation of CVCs, with the sample certificates for the signatures and the chain, and dates set on each stored
 * certificate for the validity.
 */
@ExtendWith(MockitoExtension.class)
class CvcCertificateValidatorTest {

    private static final int EXPIRING_THRESHOLD_DAYS = 30;
    private static final int FAR_PAST = 100;
    private static final int FAR_FUTURE = 700;

    @Mock
    private CertificateValidationWriter validationWriter;
    @Mock
    private CvcCertificateRepository cvcCertificateRepository;

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();
    private final Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
    private final TimeZone defaultZone = TimeZone.getDefault();
    private CvcCertificateValidator validator;
    private RaProfile raProfile;

    @BeforeEach
    void createTheValidator() {
        validator = new CvcCertificateValidator();
        validator.setValidationWriter(validationWriter);
        validator.setCvcCertificateRepository(cvcCertificateRepository);
        raProfile = new RaProfile();
        raProfile.setValidationEnabled(true);
        raProfile.setExpiringThreshold(EXPIRING_THRESHOLD_DAYS);
    }

    @AfterEach
    void restoreTheTimeZone() {
        TimeZone.setDefault(defaultZone);
    }

    @Test
    void isValid_whenTheChainIsCompleteAndTheTerminalStaysWithinItsDv() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInvalid_whenTheTerminalHasARightItsDvDoesNot() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);
        dv.setAccessRights("03");
        terminal.setAccessRights("07");

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.INVALID), any(),
                        contains("access rights"));
    }

    @Test
    void isInvalid_whenTheTerminalExpiresAfterItsDv() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, 300);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 400);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isInvalid_whenTheTerminalIsNotEffectiveYetAndHasARightItsDvDoesNot() throws Exception {
        // given
        int effectiveInTenDays = -10;
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", effectiveInTenDays, 300);
        dv.setAccessRights("03");
        terminal.setAccessRights("07");

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isExpired_whenTheTerminalExpiredAndAlsoExceedsItsDv() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, 200);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, -1);
        dv.setAccessRights("03");
        terminal.setAccessRights("07");

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isValid_whenALinkCertificateHasExpired() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity link = createStoredCvc("rollover-link.cvc-der", 400, -1);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(link, oldCvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isNotChecked_whenAnExpiredLinkCertificateIsValidatedWithoutTheCvcaItFollows() throws Exception {
        // given — the link names another authority than itself, and the inventory holds no certificate of that one
        int expiredYesterday = -1;
        CvcCertificateEntity link = createStoredCvc("rollover-link.cvc-der", 400, expiredYesterday);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(link), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
    }

    @Test
    void isExpired_whenARootCvcaHasExpired() throws Exception {
        // given
        CvcCertificateEntity root = createStoredCvc("cvca.cvc-der", 400, -1);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(root), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isInvalid_whenTheSignatureDoesNotVerifyWithTheKeyOfTheNamedIssuer() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity damagedLink = createStoredCvc(
                CvcMutatedFixtures.certificateWithDamagedSignature("rollover-link.cvc-der"), FAR_PAST, FAR_FUTURE);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(damagedLink, oldCvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isInvalid_whenNoCertificateOfTheInventoryThatNamesTheIssuerVerifiesTheSignature() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity damagedLink = createStoredCvc(
                CvcMutatedFixtures.certificateWithDamagedSignature("rollover-link.cvc-der"), FAR_PAST, FAR_FUTURE);
        when(cvcCertificateRepository.findByHolderReference(damagedLink.getAuthorityReference()))
                .thenReturn(List.of(oldCvca));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(damagedLink), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isNotChecked_whenTheOnlyCertificateWithTheAuthorityReferenceIsTheLinkItself() throws Exception {
        // given — the link kept the holder reference of the CVCA it follows, which is not in the inventory yet
        CvcCertificateEntity link = createStoredCvc("link-same-reference.cvc-der", FAR_PAST, FAR_FUTURE);
        when(cvcCertificateRepository.findByHolderReference(link.getAuthorityReference())).thenReturn(List.of(link));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(link), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
    }

    @Test
    void isNotChecked_whenTheInventoryHoldsNoCertificateThatNamesTheIssuer() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.NOT_CHECKED), any(),
                        contains("not in the inventory"));
    }

    @Test
    void isExpired_whenTheIssuerIsNotInTheInventoryAndTheTerminalHasExpired() throws Exception {
        // given
        int expiredYesterday = -1;
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", 400, expiredYesterday);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isExpiring_whenTheIssuerIsNotInTheInventoryAndTheTerminalExpiresWithinTheThreshold() throws Exception {
        // given
        int daysLeftBelowTheThreshold = 10;
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, daysLeftBelowTheThreshold);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRING);
    }

    @Test
    void isInactive_whenTheIssuerIsNotInTheInventoryAndTheTerminalIsNotEffectiveYet() throws Exception {
        // given
        int effectiveInTenDays = -10;
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", effectiveInTenDays, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INACTIVE);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.INACTIVE), any(), any());
    }

    @Test
    void isValid_whenTheCertificateIsASelfSignedCvca() throws Exception {
        // given
        CvcCertificateEntity root = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(root), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInvalid_whenTheIssuerOfTheTerminalIsNotEffectiveYet() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", -10, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void exemptsTheLinkFromExpiry_whenItsIssuerIsInTheChainButNotStoredAsItsIssuer() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity expiredLink = createStoredCvc("link-same-reference.cvc-der", FAR_PAST, -5);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(expiredLink, oldCvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void reportsTheNonConformance_whenTheLinkKeptTheHolderReferenceOfTheCvcaItFollows() throws Exception {
        // given — the link certificate has the holder reference of the old CVCA and another key
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity link = createStoredCvc("link-same-reference.cvc-der", FAR_PAST, FAR_FUTURE);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(link, oldCvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
        verify(validationWriter)
                .applyValidationResult(eq(link.getUuid()), eq(CertificateValidationStatus.VALID), any(),
                        contains("does not conform"));
    }

    @Test
    void reportsNoNonConformance_whenTheLinkHasTheNewHolderReference() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity link = createStoredCvc("rollover-link.cvc-der", FAR_PAST, FAR_FUTURE);

        // when
        validator.validateCertificate(List.of(link, oldCvca), true);

        // then
        verify(validationWriter)
                .applyValidationResult(eq(link.getUuid()), eq(CertificateValidationStatus.VALID), any(),
                        not(contains("does not conform")));
    }

    @Test
    void isInvalid_whenTheAuthorityReferenceIsNotTheHolderReferenceOfTheIssuer() throws Exception {
        // given
        CvcCertificateEntity oldCvca = createStoredCvc("rollover-old-cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, oldCvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isNotChecked_whenTheIssuerIsNotInTheInventoryYet() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.NOT_CHECKED), any(),
                        contains("incomplete"));
    }

    @Test
    void isInvalid_whenTheDvThatIssuedTheTerminalHasADamagedSignature() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity damagedDv = createStoredCvc(
                CvcMutatedFixtures.certificateWithDamagedSignature("dv.cvc-der"), FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, damagedDv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isNotChecked_whenTheCvcaAboveTheDvOfTheTerminalIsNotInTheInventory() throws Exception {
        // given
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.NOT_CHECKED), any(),
                        contains("incomplete"));
    }

    @Test
    void isNotChecked_whenTheOnlyCertificateWithTheAuthorityReferenceIsARequestWithoutContent() throws Exception {
        // given
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);
        CvcCertificateEntity pendingIssuer = new CvcCertificateEntity();
        pendingIssuer.setUuid(UUID.randomUUID());
        pendingIssuer.setHolderReference(terminal.getAuthorityReference());
        when(cvcCertificateRepository.findByHolderReference(terminal.getAuthorityReference()))
                .thenReturn(List.of(pendingIssuer));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
    }

    @Test
    void isNotChecked_whenAnIssuerThatVerifiesTheSignatureWasStoredAfterTheChainWasBuilt() throws Exception {
        // given
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);
        when(cvcCertificateRepository.findByHolderReference(terminal.getAuthorityReference())).thenReturn(List.of(dv));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
    }

    @Test
    void isInvalid_whenTheDvThatIssuedTheTerminalHasExpired() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", 400, -1);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isExpired_whenTheTerminalAndItsDvExpiredOnTheSameDay() throws Exception {
        // given
        int expiredYesterday = -1;
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", 400, expiredYesterday);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", FAR_PAST, expiredYesterday);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isInvalid_whenTheTerminalIsNotEffectiveYetAndItsDvHasExpired() throws Exception {
        // given
        int effectiveInTenDays = -10;
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", 400, -1);
        CvcCertificateEntity terminal = createStoredCvc("terminal-00001.cvc-der", effectiveInTenDays, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isValid_whenTheCvcaThatIssuedTheDvHasExpired() throws Exception {
        // given
        CvcCertificateEntity cvca = createStoredCvc("cvca.cvc-der", 400, -1);
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(dv, cvca), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInvalid_whenTheKeyOfTheTerminalIsOnAnotherCurveThanTheKeyOfItsDv() throws Exception {
        // given
        CvcCertificateEntity dv = createStoredCvc("dv.cvc-der", FAR_PAST, FAR_FUTURE);
        CvcCertificateEntity terminal = createStoredCvc("terminal-p384-00005.cvc-der", FAR_PAST, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.INVALID), any(),
                        contains("domain parameters"));
    }

    @Test
    void isExpiring_whenTheThresholdOfTheRaProfileIsLongerThanTheDaysLeft() throws Exception {
        // given
        int daysLeft = 20;
        raProfile.setExpiringThreshold(daysLeft + 10);
        CvcCertificateEntity root = createStoredCvc("cvca.cvc-der", FAR_PAST, daysLeft);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(root), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRING);
    }

    @Test
    void isValid_whenTheThresholdOfTheRaProfileIsShorterThanTheDaysLeft() throws Exception {
        // given
        int daysLeft = 20;
        raProfile.setExpiringThreshold(daysLeft - 10);
        CvcCertificateEntity root = createStoredCvc("cvca.cvc-der", FAR_PAST, daysLeft);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(root), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Pacific/Kiritimati", "America/Los_Angeles", "Pacific/Pago_Pago", "UTC"})
    void isValid_whenTheDayIsTheExpirationDateInAnyTimeZone(String zone) throws Exception {
        // given
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        CvcCertificateEntity expiresToday = createStoredCvc("cvca.cvc-der", FAR_PAST, 0);
        raProfile.setExpiringThreshold(0);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(expiresToday), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Pacific/Kiritimati", "America/Los_Angeles", "Pacific/Pago_Pago", "UTC"})
    void isExpired_whenTheDayIsTheDayAfterTheExpirationDateInAnyTimeZone(String zone) throws Exception {
        // given
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        CvcCertificateEntity expiredYesterday = createStoredCvc("cvca.cvc-der", FAR_PAST, -1);
        raProfile.setExpiringThreshold(0);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(expiredYesterday), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * A certificate stored from the sample, with the validity of the given days: it became effective that many days
     * before today, and its expiration date is that many days from today.
     */
    private CvcCertificateEntity createStoredCvc(String sample, int effectiveDaysAgo, int expirationDaysFromToday) {
        return createStoredCvc(read(sample), effectiveDaysAgo, expirationDaysFromToday);
    }

    private CvcCertificateEntity createStoredCvc(byte[] encoded, int effectiveDaysAgo, int expirationDaysFromToday) {
        CvcCertificateEntity certificate = (CvcCertificateEntity) handler
                .stampIssued(new CvcCertificateEntity(), handler.parseCertificate(encoded).orElseThrow());
        certificate.setUuid(UUID.randomUUID());
        certificate.setRaProfile(raProfile);
        certificate
                .setCertificateContent(
                        aCertificateContent().withContent(Base64.getEncoder().encodeToString(encoded)).build());
        certificate
                .applyValidity(new Validity(today.minus(effectiveDaysAgo, ChronoUnit.DAYS),
                        today.plus(expirationDaysFromToday, ChronoUnit.DAYS), ValidityPrecision.DATE));
        return certificate;
    }
}
