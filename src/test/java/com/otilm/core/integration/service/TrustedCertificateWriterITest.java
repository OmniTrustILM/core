package com.otilm.core.integration.service;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.settings.CertificateSettingsDto;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.messaging.jms.producers.ValidationProducer;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TrustedCertificateWriterITest extends BaseSpringBootTest {

    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private TrustedCertificateSyncRepository trustedCertificateSyncRepository;
    @Autowired
    private X509CertificateRepository x509CertificateRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ValidationProducer validationProducer;
    @Autowired
    private SettingsCache settingsCache;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void enablePlatformValidation() {
        cachePlatformValidation(true);
    }

    @Test
    void trustsTheCa_whenInsertingWithValidation() {
        // given
        X509CertificateEntity untrustedCa = persistCa(false);

        // when
        writer.insert(untrustedCa, true, false, null);

        // then
        assertThat(x509CertificateRepository.findByUuid(untrustedCa.getUuid()).orElseThrow().getTrustedCa()).isTrue();
        verify(validationProducer)
                .produceMessage(argThat(message -> message.getUuids().contains(untrustedCa.getUuid())));
    }

    @Test
    void dropsValidationAtOnce_whenMarkingRemovalPending() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        clearInvocations(validationProducer);

        // when
        writer.markRemovalPending(row.getUuid());

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isFalse();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
        verify(validationProducer).produceMessage(argThat(message -> message.getUuids().contains(ca.getUuid())));
    }

    @Test
    void holdsBothPurposes_whenInsertedForValidationAndThePlatform() {
        // given
        X509CertificateEntity ca = persistCa(false);

        // when
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.getPurposes())
                .containsExactly(TrustedCertificatePurpose.VALIDATION, TrustedCertificatePurpose.PLATFORM);
    }

    @Test
    void holdsNoPurpose_whenItsPlatformRemovalIsPending() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);

        // when
        writer.markRemovalPending(row.getUuid());

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.getPurposes()).isEmpty();
    }

    @Test
    void keepsValidationTrust_whenInsertingForThePlatformOnly() {
        // given
        X509CertificateEntity caTrustedWithoutRow = persistCa(true);

        // when
        writer.insert(caTrustedWithoutRow, false, true, TrustedCertificatePlatformState.APPLIED);

        // then
        assertThat(x509CertificateRepository.findByUuid(caTrustedWithoutRow.getUuid()).orElseThrow().getTrustedCa())
                .isTrue();
        verify(validationProducer, never()).produceMessage(any());
    }

    @Test
    void leavesTheFlagAlone_whenTheCertificateIsNotACa() {
        // given
        X509CertificateEntity endEntity = certificateRepository
                .saveAndFlush(aCertificate().withFingerprint(UUID.randomUUID().toString()).build());

        // when
        writer.insert(endEntity, true, false, null);

        // then
        assertThat(x509CertificateRepository.findByUuid(endEntity.getUuid()).orElseThrow().getTrustedCa()).isNull();
        verify(validationProducer, never()).produceMessage(any());
    }

    @Test
    void queuesRevalidation_whenTheCaBelongsToAnRaProfile() {
        // given — validation is enabled on the RA profile only, so the revalidation depends on reading it
        cachePlatformValidation(false);
        RaProfile raProfile = new RaProfile();
        raProfile.setName("rp-" + UUID.randomUUID());
        raProfile.setValidationEnabled(true);
        raProfile = raProfileRepository.saveAndFlush(raProfile);
        X509CertificateEntity caUnderRaProfile = persistCa(false, raProfile.getUuid());

        // when
        writer.insert(caUnderRaProfile, true, false, null);

        // then
        verify(validationProducer)
                .produceMessage(argThat(message -> message.getUuids().contains(caUnderRaProfile.getUuid())));
    }

    @Test
    void clearsThePendingRemoval_whenThePlatformPurposeIsAddedBack() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());

        // when
        writer.setPurposes(row.getUuid(), false, true);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
    }

    @Test
    void recordsThePlatformStatePending_whenThePlatformPurposeIsAdded() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate validationOnly = writer.insert(ca, true, false, null);

        // when
        writer.setPurposes(validationOnly.getUuid(), true, true);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.PENDING);
        assertThat(reloaded.getPlatformStateCheckedAt()).isNotNull();
    }

    @Test
    void keepsValidationWithRemovalPending_whenThePlatformPurposeIsDropped() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        clearInvocations(validationProducer);

        // when
        writer.setPurposes(row.getUuid(), true, false);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
        verify(validationProducer, never()).produceMessage(any());
    }

    @Test
    void leavesThePlatformUuidUnset_whenThePlatformPurposeWasDroppedBeforeTheCreateAnswered() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING);
        writer.markRemovalPending(row.getUuid());

        // when
        boolean recorded = writer.recordPlatformUuidWhileTrustedForThePlatform(row.getUuid(), "p1");

        // then
        assertThat(recorded).isFalse();
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid()).isNull();
    }

    @Test
    void recordsThePlatformUuid_whenTheRowIsStillTrustedForThePlatform() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.PENDING);

        // when
        boolean recorded = writer.recordPlatformUuidWhileTrustedForThePlatform(row.getUuid(), "p1");

        // then
        assertThat(recorded).isTrue();
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid())
                .isEqualTo("p1");
    }

    @Test
    void pendsTheRemoval_whenAnUpdateAddedThePlatformPurposeAfterTheRowWasRead() {
        // given — Remove read a validation-only row; an update then trusted it for the platform
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, false, null);
        writer.setPurposes(row.getUuid(), true, true);

        // when
        Optional<TrustedCertificateWriter.PendingRemoval> pending = writer.removeAllTrust(row.getUuid(), true);

        // then
        assertThat(pending).isPresent();
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isValidation()).isFalse();
    }

    @Test
    void returnsWhatTheLockedRowHeld_whenAnUpdateReTrustedAPendingRemoval() {
        // given — Remove read the row with its removal pending under p0; an update then re-trusted it under p1
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), "p0");
        writer.markRemovalPending(row.getUuid());
        writer.setPurposes(row.getUuid(), false, true);
        writer.recordPlatformUuid(row.getUuid(), "p1");

        // when
        Optional<TrustedCertificateWriter.PendingRemoval> pending = writer.removeAllTrust(row.getUuid(), true);

        // then
        assertThat(pending).contains(new TrustedCertificateWriter.PendingRemoval("p1"));
    }

    @Test
    void deletesTheRow_whenItHoldsNoPlatformPurpose() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, false, null);

        // when
        Optional<TrustedCertificateWriter.PendingRemoval> pending = writer.removeAllTrust(row.getUuid(), true);

        // then
        assertThat(pending).isEmpty();
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
    }

    @Test
    void deletesThePlatformRow_whenPlatformTrustIsNotManaged() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);

        // when
        Optional<TrustedCertificateWriter.PendingRemoval> pending = writer.removeAllTrust(row.getUuid(), false);

        // then
        assertThat(pending).isEmpty();
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
    }

    @Test
    void keepsTheRemovalRemoving_whenADeploymentCarriesIt() {
        // given — a Remove deleted the row; the delete undoing the create is on its way to the platform
        X509CertificateEntity ca = persistCa(false);

        // when
        writer
                .keepPendingRemoval(ca.getUuid(), "p1", TrustedCertificatePlatformState.REMOVING, null,
                        OffsetDateTime.now(ZoneOffset.UTC));

        // then
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.isPlatformRemovalPending()).isTrue();
        assertThat(row.getPlatformUuid()).isEqualTo("p1");
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
    }

    @Test
    void keepsTheRemovalOnTheRowAddedMeanwhile_whenTheFirstRowIsBeingAdded() throws Exception {
        // given
        X509CertificateEntity ca = persistCa(false);
        Runnable addTheFirstRow = () -> {
            // the advisory lock insert takes before the row
            jdbcTemplate
                    .queryForList("SELECT pg_advisory_xact_lock(hashtext(?))",
                            "trusted-certificate-first-row:" + ca.getUuid());
            jdbcTemplate.update("""
                    INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                     platform_removal_pending, created_at, updated_at)
                    VALUES (?, ?, true, false, false, now(), now())
                    """, UUID.randomUUID(), ca.getUuid());
        };
        Runnable keepTheRemoval = () -> writer
                .keepPendingRemoval(ca.getUuid(), "p1", TrustedCertificatePlatformState.REMOVING, null,
                        OffsetDateTime.now(ZoneOffset.UTC));

        // when
        Future<?> kept = lockContention.runBlockedBy(addTheFirstRow, keepTheRemoval);
        kept.get(30, TimeUnit.SECONDS);

        // then
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatformRemovalPending()).isTrue();
    }

    @Test
    void keepsTheKnownPlatformUuid_whenTheRetryHasNone() {
        // given — a create whose answer was lost names no uuid, but the row already knows one
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, false, null);
        writer.recordPlatformUuid(row.getUuid(), "p0");

        // when
        writer
                .keepRemovalToRetry(ca.getUuid(), null, "The platform removal failed",
                        OffsetDateTime.now(ZoneOffset.UTC));

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.getPlatformUuid()).isEqualTo("p0");
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void recreatesTheRowWithTheRemovalPending_whenTheRowIsGone() {
        // given — a Remove deleted the row while the platform stored the certificate
        X509CertificateEntity ca = persistCa(false);

        // when
        writer
                .keepRemovalToRetry(ca.getUuid(), "p1", "The platform removal failed",
                        OffsetDateTime.now(ZoneOffset.UTC));

        // then
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.isPlatformRemovalPending()).isTrue();
        assertThat(row.isPlatform()).isFalse();
        assertThat(row.isValidation()).isFalse();
        assertThat(row.getPlatformUuid()).isEqualTo("p1");
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void keepsTheValidationPurposeAndPendsTheRemoval_whenOnlyThePlatformPurposeWasDropped() {
        // given — an update dropped the platform purpose while the platform stored the certificate
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, false, null);

        // when
        writer
                .keepRemovalToRetry(ca.getUuid(), "p1", "The platform removal failed",
                        OffsetDateTime.now(ZoneOffset.UTC));

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
        assertThat(reloaded.getPlatformUuid()).isEqualTo("p1");
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void leavesTheRow_whenItIsTrustedForThePlatformAgain() {
        // given — an Add restored the platform purpose before the failed delete was recorded
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLYING);

        // when
        writer
                .keepRemovalToRetry(ca.getUuid(), "p1", "The platform removal failed",
                        OffsetDateTime.now(ZoneOffset.UTC));

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
        assertThat(reloaded.getPlatformUuid()).isNull();
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
    }

    @Test
    void forgetsThePlatform_whenClearingAPendingRemoval() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), "p1");
        writer.setPurposes(row.getUuid(), true, false);

        // when
        writer.clearRemovalPending(row.getUuid());

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.getPlatformUuid()).isNull();
        assertThat(reloaded.getPlatformState()).isNull();
    }

    @Test
    void refusesToClearThePendingRemoval_whenNoPurposeIsLeft() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());

        // when
        ThrowingCallable clear = () -> writer.clearRemovalPending(row.getUuid());

        // then
        assertThatThrownBy(clear).isInstanceOf(IllegalArgumentException.class);
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().isPlatformRemovalPending())
                .isTrue();
    }

    @Test
    void keepsARestoredRow_whenSettlingARemovalReadBeforeTheRestore() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());
        writer.setPurposes(row.getUuid(), false, true);

        // when
        writer.settleConfirmedRemoval(row.getUuid());

        // then
        TrustedCertificate restored = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(restored.isPlatform()).isTrue();
        assertThat(restored.isPlatformRemovalPending()).isFalse();
    }

    @Test
    void doesNothing_whenSettlingTheRemovalOfARowAlreadyGone() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());
        writer.delete(row.getUuid());

        // when
        ThrowingCallable settleAgain = () -> writer.settleConfirmedRemoval(row.getUuid());

        // then
        assertThatNoException().isThrownBy(settleAgain);
    }

    @Test
    void deletesTheRow_whenSettlingARemovalThatLeftNoPurpose() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());

        // when
        writer.settleConfirmedRemoval(row.getUuid());

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
    }

    @Test
    void keepsTheState_whenTheIntentChangedSinceTheObservationWasRead() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLYING);
        writer.setPurposes(row.getUuid(), true, false);
        writer.recordObserved(row.getUuid(), TrustedCertificatePlatformState.REMOVING, null, OffsetDateTime.now());

        // when
        writer
                .recordObservedIfIntentUnchanged(row.getUuid(), true, false, TrustedCertificatePlatformState.APPLIED,
                        null, OffsetDateTime.now());

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.REMOVING);
    }

    @Test
    void keepsValidationAsTheRowHasItNow_whenAddingThePlatformPurpose() {
        // given — validation was dropped after the caller read the row
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        writer.setPurposes(row.getUuid(), false, true);

        // when
        writer.addPurposes(row.getUuid(), false, true);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isFalse();
        assertThat(reloaded.isPlatform()).isTrue();
    }

    @Test
    void endsThePendingRemoval_whenAddingThePlatformPurposeBack() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        writer.setPurposes(row.getUuid(), true, false);

        // when
        writer.addPurposes(row.getUuid(), false, true);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
    }

    @Test
    void keepsThePlatformPurposeAnUpdateAdded_whenAValidationRestoreTakesTheLockAfterIt() {
        // given — an Add read the row with its removal pending; an Update then trusted it for the platform as p1
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());
        writer.setPurposes(row.getUuid(), false, true);
        writer.recordPlatformUuid(row.getUuid(), "p1");

        // when
        writer.addPurposes(row.getUuid(), true, false);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
        assertThat(reloaded.getPlatformUuid()).isEqualTo("p1");
    }

    @Test
    void startsTheRemovalAndKeepsValidation_whenDroppingThePlatformPurpose() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);

        // when
        writer.dropPurposes(row.getUuid(), false, true);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
    }

    @Test
    void deletesTheRowAndWithdrawsCaTrust_whenDroppingItsOnlyPurpose() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate validationOnly = writer.insert(ca, true, false, null);

        // when
        writer.dropPurposes(validationOnly.getUuid(), true, false);

        // then
        assertThat(trustedCertificateRepository.findById(validationOnly.getUuid())).isEmpty();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
    }

    @Test
    void keepsThePlatformAsTheRowHasItNow_whenDroppingValidation() {
        // given — the platform purpose was dropped after the caller read the row
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        writer.setPurposes(row.getUuid(), true, false);

        // when
        writer.dropPurposes(row.getUuid(), true, false);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isValidation()).isFalse();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isPlatformRemovalPending()).isTrue();
    }

    @Test
    void withdrawsCaTrust_whenTheValidationPurposeIsDropped() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, true, TrustedCertificatePlatformState.APPLIED);
        clearInvocations(validationProducer);

        // when
        writer.setPurposes(row.getUuid(), false, true);

        // then
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
        verify(validationProducer).produceMessage(argThat(message -> message.getUuids().contains(ca.getUuid())));
    }

    @Test
    void refusesToDropTheLastPurpose_whenNoRemovalIsPending() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate validationOnly = writer.insert(ca, true, false, null);

        // when
        ThrowingCallable dropEverything = () -> writer.setPurposes(validationOnly.getUuid(), false, false);

        // then
        assertThatThrownBy(dropEverything).isInstanceOf(IllegalArgumentException.class);
        assertThat(trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow().isValidation())
                .isTrue();
    }

    @Test
    void withdrawsCaTrust_whenDeletingAValidationRow() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, true, false, null);
        clearInvocations(validationProducer);

        // when
        writer.delete(row.getUuid());

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
        verify(validationProducer).produceMessage(argThat(message -> message.getUuids().contains(ca.getUuid())));
    }

    @Test
    void storesThePlatformUuid_whenRecorded() {
        // given
        TrustedCertificate row = writer.insert(persistCa(false), false, true, TrustedCertificatePlatformState.PENDING);

        // when
        writer.recordPlatformUuid(row.getUuid(), "p1");

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid())
                .isEqualTo("p1");
    }

    @Test
    void replacesThePlatformUuid_whenTheRowStillHoldsTheOneSeen() {
        // given
        TrustedCertificate row = writer.insert(persistCa(false), false, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), "p1");

        // when
        writer.recordPlatformUuidIfUnchanged(row.getUuid(), "p1", "p2");

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid())
                .isEqualTo("p2");
    }

    @Test
    void keepsThePlatformUuid_whenTheRowMovedOnSinceItWasSeen() {
        // given — the comparison saw no uuid, and a create recorded one meanwhile
        TrustedCertificate row = writer.insert(persistCa(false), false, true, TrustedCertificatePlatformState.PENDING);
        writer.recordPlatformUuid(row.getUuid(), "p-created");

        // when
        writer.recordPlatformUuidIfUnchanged(row.getUuid(), null, "p-listed");

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid())
                .isEqualTo("p-created");
    }

    @Test
    void recordsNoPlatformUuid_whenTheRowLostItsPlatformIntent() {
        // given — a validation-only row: the platform's uuid belongs to no intent of it
        TrustedCertificate row = writer.insert(persistCa(false), true, false, null);

        // when
        writer.recordPlatformUuidIfUnchanged(row.getUuid(), null, "p1");

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformUuid()).isNull();
    }

    @Test
    void storesTheObservedState_whenRecorded() {
        // given
        TrustedCertificate row = writer.insert(persistCa(false), false, true, TrustedCertificatePlatformState.PENDING);
        var checkedAt = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);

        // when
        writer.recordObserved(row.getUuid(), TrustedCertificatePlatformState.FAILED, "Deployment failed", checkedAt);

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.FAILED);
        assertThat(reloaded.getPlatformStateMessage()).isEqualTo("Deployment failed");
        assertThat(reloaded.getPlatformStateCheckedAt().toInstant()).isEqualTo(checkedAt.toInstant());
    }

    @Test
    void keepsAConcurrentObservation_whenTheRowIsSavedFromAnEarlierRead() {
        // given
        TrustedCertificate row = writer.insert(persistCa(false), false, true, TrustedCertificatePlatformState.PENDING);
        var outer = new TransactionTemplate(transactionManager);
        var concurrent = new TransactionTemplate(transactionManager);
        concurrent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        // when
        outer.executeWithoutResult(status -> {
            TrustedCertificate readBefore = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
            concurrent
                    .executeWithoutResult(inner -> writer
                            .recordObserved(row.getUuid(), TrustedCertificatePlatformState.APPLIED, null,
                                    OffsetDateTime.now()));
            readBefore.setPlatformUuid("p1");
            trustedCertificateRepository.saveAndFlush(readBefore);
        });

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
        assertThat(reloaded.getPlatformUuid()).isEqualTo("p1");
    }

    @Test
    void dropsOnlyValidation_whenTheRowGainedThePlatformPurposeAfterThisTransactionReadIt() {
        // given — the deprecated trusted CA update read a validation-only row; an import then added the platform
        TrustedCertificate row = writer.insert(persistCa(false), true, false, null);
        var outer = new TransactionTemplate(transactionManager);
        var concurrent = new TransactionTemplate(transactionManager);
        concurrent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        // when
        outer.executeWithoutResult(status -> {
            trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
            concurrent.executeWithoutResult(inner -> writer.addPurposes(row.getUuid(), false, true));
            writer.dropPurposes(row.getUuid(), true, false);
        });

        // then
        TrustedCertificate reloaded = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.isValidation()).isFalse();
    }

    @Test
    void withdrawsCaTrust_whenAnotherTransactionTrustedTheCaAfterThisOneReadIt() {
        // given — the deprecated trusted CA update read the CA untrusted; a v2 Add then trusted it for validation
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate row = writer.insert(ca, false, true, TrustedCertificatePlatformState.APPLIED);
        var outer = new TransactionTemplate(transactionManager);
        var concurrent = new TransactionTemplate(transactionManager);
        concurrent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        // when
        outer.executeWithoutResult(status -> {
            x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow();
            concurrent.executeWithoutResult(inner -> writer.addPurposes(row.getUuid(), true, false));
            writer.dropPurposes(row.getUuid(), true, false);
        });

        // then
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().isValidation()).isFalse();
    }

    @Test
    void keepsTheLastDeployment_whenADeploymentStartsWhileAComparisonRecordsItsOutcome() throws Exception {
        // given — the sync record exists; a deployment starts on another thread while the comparison's write is open
        writer.recordSyncSucceeded(OffsetDateTime.now(ZoneOffset.UTC));
        var comparison = new TransactionTemplate(transactionManager);
        ExecutorService deployments = Executors.newSingleThreadExecutor();

        try {
            // when
            comparison.executeWithoutResult(status -> {
                writer.recordSyncSucceeded(OffsetDateTime.now(ZoneOffset.UTC));
                Future<?> started = deployments
                        .submit(() -> writer.recordApplyStarted(4512L, OffsetDateTime.now(ZoneOffset.UTC)));
                giveTimeToFinish(started);
            });
            deployments.shutdown();
            assertThat(deployments.awaitTermination(20, TimeUnit.SECONDS)).isTrue();
        } finally {
            deployments.shutdownNow();
        }

        // then
        TrustedCertificateSync sync = trustedCertificateSyncRepository
                .findById(TrustedCertificateSync.SINGLETON_UUID)
                .orElseThrow();
        assertThat(sync.getLastApplyDeploymentId()).isEqualTo(4512L);
    }

    @Test
    void createsTheSyncRecord_whenTheSchemaHasNone() {
        // given — the test schema is built from the entities, without the row the migration inserts
        var checkedAt = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);

        // when
        writer.recordSyncSucceeded(checkedAt);

        // then
        TrustedCertificateSync sync = trustedCertificateSyncRepository
                .findById(TrustedCertificateSync.SINGLETON_UUID)
                .orElseThrow();
        assertThat(sync.isInitialImportDone()).isTrue();
        assertThat(sync.getLastSuccessfulCheckAt().toInstant()).isEqualTo(checkedAt.toInstant());
        assertThat(sync.getLastError()).isNull();
    }

    @Test
    void deletesTheRow_whenItHasOnlyTheValidationPurpose() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate validationOnly = writer.insert(ca, true, false, null);

        // when
        boolean gone = writer.deleteUnlessTrustedForThePlatform(validationOnly.getUuid());

        // then
        assertThat(gone).isTrue();
        assertThat(trustedCertificateRepository.findById(validationOnly.getUuid())).isEmpty();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
    }

    @Test
    void keepsTheRow_whenItHasThePlatformPurpose() {
        // given
        TrustedCertificate bundleRow = writer.insert(persistCa(false), true, true, null);

        // when
        boolean gone = writer.deleteUnlessTrustedForThePlatform(bundleRow.getUuid());

        // then
        assertThat(gone).isFalse();
        assertThat(trustedCertificateRepository.findById(bundleRow.getUuid())).isPresent();
    }

    @Test
    void addsThePlatformPurposeWithoutAState_whenAddingDeploymentPlatformTrustToAValidationRow() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate validationOnly = writer.insert(ca, true, false, null);
        clearInvocations(validationProducer);

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer
                .addDeploymentPlatformTrust(validationOnly.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.UPDATED);
        TrustedCertificate reloaded = trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.getPlatformState()).isNull();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
        verify(validationProducer, never()).produceMessage(any());
    }

    @Test
    void clearsWhatManagedTrustLeft_whenAddingDeploymentPlatformTrustToAManagedRow() {
        // given
        TrustedCertificate managed = writer
                .insert(persistCa(false), false, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(managed.getUuid(), "p1");

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer.addDeploymentPlatformTrust(managed.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.UPDATED);
        TrustedCertificate reloaded = trustedCertificateRepository.findById(managed.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isTrue();
        assertThat(reloaded.getPlatformUuid()).isNull();
        assertThat(reloaded.getPlatformState()).isNull();
        assertThat(reloaded.getPlatformStateCheckedAt()).isNull();
    }

    @Test
    void answersUnchanged_whenTheRowAlreadyHasDeploymentPlatformTrust() {
        // given
        TrustedCertificate bundleRow = writer.insert(persistCa(false), false, true, null);
        OffsetDateTime updatedAt = trustedCertificateRepository
                .findById(bundleRow.getUuid())
                .orElseThrow()
                .getUpdatedAt();

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer.addDeploymentPlatformTrust(bundleRow.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.UNCHANGED);
        assertThat(trustedCertificateRepository.findById(bundleRow.getUuid()).orElseThrow().getUpdatedAt())
                .isEqualTo(updatedAt);
    }

    @Test
    void answersMissing_whenAddingDeploymentPlatformTrustToARowThatIsGone() {
        // given
        TrustedCertificate removed = writer.insert(persistCa(false), true, false, null);
        writer.delete(removed.getUuid());

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer.addDeploymentPlatformTrust(removed.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.MISSING);
    }

    @Test
    void keepsTheRowWithValidation_whenDroppingDeploymentPlatformTrust() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate bothPurposes = writer.insert(ca, true, true, null);
        clearInvocations(validationProducer);

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer
                .dropDeploymentPlatformTrust(bothPurposes.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.UPDATED);
        TrustedCertificate reloaded = trustedCertificateRepository.findById(bothPurposes.getUuid()).orElseThrow();
        assertThat(reloaded.isPlatform()).isFalse();
        assertThat(reloaded.isValidation()).isTrue();
        assertThat(reloaded.isPlatformRemovalPending()).isFalse();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isTrue();
        verify(validationProducer, never()).produceMessage(any());
    }

    @Test
    void deletesThePlatformOnlyRow_whenDroppingDeploymentPlatformTrust() {
        // given
        X509CertificateEntity ca = persistCa(false);
        TrustedCertificate platformOnly = writer.insert(ca, false, true, null);

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer
                .dropDeploymentPlatformTrust(platformOnly.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.DELETED);
        assertThat(trustedCertificateRepository.findById(platformOnly.getUuid())).isEmpty();
        assertThat(certificateRepository.findById(ca.getUuid())).isPresent();
    }

    @Test
    void deletesAPendingRemovalLeftByManagedTrust_whenDroppingDeploymentPlatformTrust() {
        // given
        TrustedCertificate removal = writer
                .insert(persistCa(false), false, true, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(removal.getUuid());

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer.dropDeploymentPlatformTrust(removal.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.DELETED);
        assertThat(trustedCertificateRepository.findById(removal.getUuid())).isEmpty();
    }

    @Test
    void answersUnchanged_whenDroppingDeploymentPlatformTrustFromAValidationRow() {
        // given
        TrustedCertificate validationOnly = writer.insert(persistCa(false), true, false, null);

        // when
        TrustedCertificateWriter.DeploymentTrustChange change = writer
                .dropDeploymentPlatformTrust(validationOnly.getUuid());

        // then
        assertThat(change).isEqualTo(TrustedCertificateWriter.DeploymentTrustChange.UNCHANGED);
        assertThat(trustedCertificateRepository.findById(validationOnly.getUuid())).isPresent();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * Waits a moment for a concurrent write: one that takes no lock commits within it, one that waits for a lock does
     * not.
     */
    private static void giveTimeToFinish(Future<?> write) {
        try {
            write.get(2, TimeUnit.SECONDS);
        } catch (TimeoutException waitingForALock) {
            // the write commits once the caller's transaction ends
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        }
    }

    private void cachePlatformValidation(boolean enabled) {
        CertificateValidationSettingsDto validation = new CertificateValidationSettingsDto();
        validation.setEnabled(enabled);
        CertificateSettingsDto certificates = new CertificateSettingsDto();
        certificates.setValidation(validation);
        PlatformSettingsDto platform = new PlatformSettingsDto();
        platform.setCertificates(certificates);
        settingsCache.cacheSettings(SettingsSection.PLATFORM, platform);
    }

    private X509CertificateEntity persistCa(boolean trustedCa) {
        return persistCa(trustedCa, null);
    }

    private X509CertificateEntity persistCa(boolean trustedCa, UUID raProfileUuid) {
        CertificateContent content = certificateContentRepository
                .saveAndFlush(aCertificateContent()
                        .withFingerprint(UUID.randomUUID().toString())
                        .withContent("ca-content")
                        .build());
        X509CertificateEntity ca = aCertificate()
                .withFingerprint(UUID.randomUUID().toString())
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withTrustedCa(trustedCa)
                .withRaProfileUuid(raProfileUuid)
                .build();
        ca.setCertificateContentId(content.getId());
        return certificateRepository.saveAndFlush(ca);
    }
}
