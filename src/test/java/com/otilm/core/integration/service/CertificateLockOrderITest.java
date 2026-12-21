package com.otilm.core.integration.service;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.RemoveCertificateDto;
import com.otilm.api.model.core.acme.OrderStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.handler.CertificateHandler;
import com.otilm.core.service.renewal.RenewalWindowWriter;
import com.otilm.core.service.renewal.Window;
import com.otilm.core.service.renewal.WindowWrite;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.seeders.AcmeAccountSeeder;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextRunnable;
import org.springframework.security.core.context.SecurityContextHolder;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CryptographicKeyBuilder.aCryptographicKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Writers of several certificates lock them in UUID order, a key before the certificates bound to it, and a certificate
 * before what its RA profile switch writes of it. Each race holds the other transaction open until the call under test
 * waits for it.
 */
class CertificateLockOrderITest extends BaseSpringBootTest {

    @Autowired
    private CertificateExternalService certificateService;
    @Autowired
    private CertificateInternalService certificateInternalService;
    @Autowired
    private CertificateHandler certificateHandler;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private CryptographicKeyRepository cryptographicKeyRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private RenewalWindowWriter renewalWindowWriter;
    @Autowired
    private AcmeOrderRepository acmeOrderRepository;
    @Autowired
    private AcmeAccountSeeder acmeAccountSeeder;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void locksTheCertificatesInUuidOrder_whenTheyAreArchivedInBulk() throws Exception {
        // given
        RaProfile raProfile = saveRaProfile("raProfileOfTheArchived");
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificate(aCertificate().withUuid(lockedLast).build(), raProfile);
        saveCertificate(aCertificate().withUuid(lockedFirst).build(), raProfile);
        List<SecuredUUID> archived = SecuredUUID.fromUuidList(List.of(lockedLast, lockedFirst));

        // when
        Future<Object> archiving = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        Executors.callable(asAdministrator(() -> certificateService.bulkArchiveCertificates(archived))),
                        lockWithoutWaiting("certificate", lockedLast));

        // then
        archiving.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM certificate WHERE uuid IN (?, ?) AND archived", Long.class,
                        lockedFirst, lockedLast))
                .isEqualTo(2);
    }

    @Test
    void refusesTheSwitch_whenTheRaProfileOfTheCertificateChangesWhileTheSwitchWaits() {
        // given
        RaProfile readRaProfile = saveRaProfile("readRaProfile");
        RaProfile movedTo = saveRaProfile("movedToRaProfile");
        Certificate certificate = saveCertificate(aCertificate().build(), readRaProfile);
        Runnable moveTheCertificate = () -> jdbcTemplate
                .update("UPDATE certificate SET ra_profile_uuid = ? WHERE uuid = ?", movedTo.getUuid(),
                        certificate.getUuid());
        Callable<Object> detach = Executors.callable(asAdministrator(() -> detachFromItsRaProfile(certificate)));

        // when
        Future<Object> detached = lockContention.callBlockedBy(moveTheCertificate, detach);
        ThrowingCallable theDetach = () -> detached.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theDetach).rootCause().isInstanceOf(ValidationException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM certificate WHERE uuid = ?", UUID.class,
                        certificate.getUuid()))
                .isEqualTo(movedTo.getUuid());
    }

    @Test
    void locksTheCertificatesOfAKeyInUuidOrder_whenItsAssociationsAreCleared() throws Exception {
        // given
        CryptographicKey key = cryptographicKeyRepository.save(aCryptographicKey().build());
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificate(aCertificate().withUuid(lockedLast).withKey(key).withKeyUuid(key.getUuid()).build(), null);
        saveCertificate(aCertificate().withUuid(lockedFirst).withAltKey(key).withAltKeyUuid(key.getUuid()).build(),
                null);

        // when
        Future<Object> cleared = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        Executors.callable(() -> certificateInternalService.clearKeyAssociations(key.getUuid())),
                        lockWithoutWaiting("certificate", lockedLast));

        // then
        cleared.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM certificate WHERE key_uuid = ? OR alt_key_uuid = ?", Long.class,
                        key.getUuid(), key.getUuid()))
                .isZero();
    }

    @Test
    void refusesTheSwitch_whenTheCertificateIsArchivedWhileTheSwitchWaits() {
        // given
        Certificate certificate = saveCertificate(aCertificate().build(), saveRaProfile("raProfileOfTheArchived"));
        Runnable archiveIt = () -> jdbcTemplate
                .update("UPDATE certificate SET archived = true WHERE uuid = ?", certificate.getUuid());
        Callable<Object> detach = Executors.callable(asAdministrator(() -> detachFromItsRaProfile(certificate)));

        // when
        Future<Object> detached = lockContention.callBlockedBy(archiveIt, detach);
        ThrowingCallable theDetach = () -> detached.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theDetach).rootCause().isInstanceOf(ValidationException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM certificate WHERE uuid = ?", UUID.class,
                        certificate.getUuid()))
                .isEqualTo(certificate.getRaProfileUuid());
    }

    @Test
    void locksTheCertificatesInUuidOrder_whenDiscoveryBindsThemToAKey() throws Exception {
        // given
        PublicKey publicKey = generatePublicKey();
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificate(aCertificate().withUuid(lockedLast).withCommonName("discoveredLast").build(), null);
        saveCertificate(aCertificate().withUuid(lockedFirst).withCommonName("discoveredFirst").build(), null);
        List<UUID> boundInReverse = List.of(lockedLast, lockedFirst);

        // when
        Future<Boolean> bound = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        () -> certificateHandler.uploadDiscoveredCertificateKey(publicKey, boundInReverse),
                        lockWithoutWaiting("certificate", lockedLast));

        // then
        assertThat(bound.get(30, TimeUnit.SECONDS)).isTrue();
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM certificate WHERE uuid IN (?, ?) AND key_uuid IS NOT NULL",
                        Long.class, lockedFirst, lockedLast))
                .isEqualTo(2);
    }

    @Test
    void locksTheKeyBeforeTheCertificates_whenDiscoveryBindsThemToIt() throws Exception {
        // given
        PublicKey publicKey = generatePublicKey();
        Certificate boundBefore = saveCertificate(aCertificate().withCommonName("discovered").build(), null);
        certificateHandler.uploadDiscoveredCertificateKey(publicKey, List.of(boundBefore.getUuid()));
        UUID keyUuid = jdbcTemplate
                .queryForObject("SELECT key_uuid FROM certificate WHERE uuid = ?", UUID.class, boundBefore.getUuid());
        Certificate boundNow = saveCertificate(aCertificate().withCommonName("discovered").build(), null);

        // when
        Future<Boolean> bound = lockContention
                .callBlockedBy(lockAsAKeyDeletionDoes(keyUuid),
                        () -> certificateHandler.uploadDiscoveredCertificateKey(publicKey, List.of(boundNow.getUuid())),
                        lockWithoutWaiting("certificate", boundNow.getUuid()));

        // then
        assertThat(bound.get(30, TimeUnit.SECONDS)).isTrue();
        assertThat(jdbcTemplate
                .queryForObject("SELECT key_uuid FROM certificate WHERE uuid = ?", UUID.class, boundNow.getUuid()))
                .isEqualTo(keyUuid);
    }

    @Test
    void bindsNothing_whenTheCertificatesAreDeletedWhileDiscoveryWaits() throws Exception {
        // given
        PublicKey publicKey = generatePublicKey();
        Certificate deletedMeanwhile = saveCertificate(aCertificate().withCommonName("deletedMeanwhile").build(), null);
        Runnable deleteIt = () -> jdbcTemplate
                .update("DELETE FROM certificate WHERE uuid = ?", deletedMeanwhile.getUuid());

        // when
        Future<Boolean> bound = lockContention
                .callBlockedBy(deleteIt, () -> certificateHandler
                        .uploadDiscoveredCertificateKey(publicKey, List.of(deletedMeanwhile.getUuid())));

        // then
        assertThat(bound.get(30, TimeUnit.SECONDS)).isFalse();
    }

    @Test
    void keepsNoKey_whenTheCertificatesAreDeletedWhileDiscoveryWaits() throws Exception {
        // given
        PublicKey publicKey = generatePublicKey();
        Certificate deletedMeanwhile = saveCertificate(aCertificate().withCommonName("deletedMeanwhile").build(), null);
        long keysBefore = cryptographicKeyRepository.count();
        Runnable deleteIt = () -> jdbcTemplate
                .update("DELETE FROM certificate WHERE uuid = ?", deletedMeanwhile.getUuid());

        // when
        Future<Boolean> bound = lockContention
                .callBlockedBy(deleteIt, () -> certificateHandler
                        .uploadDiscoveredCertificateKey(publicKey, List.of(deletedMeanwhile.getUuid())));
        bound.get(30, TimeUnit.SECONDS);

        // then
        assertThat(cryptographicKeyRepository.count()).isEqualTo(keysBefore);
    }

    @Test
    void locksTheCertificatesInUuidOrder_whenTheyAreBoundToAKeyByFingerprint() throws Exception {
        // given
        String sharedFingerprint = "sharedPublicKeyFingerprint";
        CryptographicKey key = cryptographicKeyRepository.save(aCryptographicKey().build());
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificate(aCertificate().withUuid(lockedLast).withPublicKeyFingerprint(sharedFingerprint).build(), null);
        saveCertificate(aCertificate().withUuid(lockedFirst).withPublicKeyFingerprint(sharedFingerprint).build(), null);

        // when
        Future<?> bound = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        Executors
                                .callable(() -> certificateInternalService
                                        .updateCertificateKeys(key.getUuid(), sharedFingerprint)),
                        lockWithoutWaiting("certificate", lockedLast));
        bound.get(30, TimeUnit.SECONDS);

        // then
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM certificate WHERE key_uuid = ?", Long.class, key.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void locksTheCertificatesInUuidOrder_whenACustomOidRenamesTheirDns() throws Exception {
        // given
        String oid = "1.2.3.4.5.6.7";
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificate(aCertificate()
                .withUuid(lockedLast)
                .withIssuerDn(oid + "=issuer")
                .withIssuerDnNormalized(oid + "=issuer")
                .build(), null);
        saveCertificate(aCertificate()
                .withUuid(lockedFirst)
                .withSubjectDn(oid + "=subject")
                .withSubjectDnNormalized(oid + "=subject")
                .build(), null);

        // when
        Future<?> renamed = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        Executors.callable(() -> certificateInternalService.updateCertificateDNs(oid, "myOid", oid)),
                        lockWithoutWaiting("certificate", lockedLast));
        renamed.get(30, TimeUnit.SECONDS);

        // then
        assertThat(jdbcTemplate
                .queryForObject("SELECT subject_dn FROM certificate WHERE uuid = ?", String.class, lockedFirst))
                .isEqualTo("myOid=subject");
    }

    @Test
    void leavesACertificateThatMatchesOnlyOnceTheOthersAreLocked_whenACustomOidRenamesTheirDns() throws Exception {
        // given
        String oid = "1.2.3.4.5.6.8";
        Certificate matching = saveCertificate(
                aCertificate().withSubjectDn(oid + "=subject").withSubjectDnNormalized(oid + "=subject").build(), null);
        Certificate matchingLater = saveCertificate(aCertificate().withSubjectDn("CN=later").build(), null);
        Runnable makeItMatch = () -> jdbcTemplate
                .update("UPDATE certificate SET subject_dn = ?, subject_dn_normalized = ? WHERE uuid = ?",
                        oid + "=later", oid + "=later", matchingLater.getUuid());

        // when
        Future<?> renamed = lockContention
                .callBlockedBy(lockTheRow("certificate", matching.getUuid()),
                        Executors.callable(() -> certificateInternalService.updateCertificateDNs(oid, "myOid", oid)),
                        makeItMatch);
        renamed.get(30, TimeUnit.SECONDS);

        // then
        assertThat(jdbcTemplate
                .queryForObject("SELECT subject_dn FROM certificate WHERE uuid = ?", String.class,
                        matchingLater.getUuid()))
                .isEqualTo(oid + "=later");
    }

    @Test
    void leavesACertificateThatMatchesOnlyOnceTheOthersAreLocked_whenTheyAreBoundToAKeyByFingerprint()
            throws Exception {
        // given
        String sharedFingerprint = "fingerprintMatchedLater";
        CryptographicKey key = cryptographicKeyRepository.save(aCryptographicKey().build());
        Certificate matching = saveCertificate(aCertificate().withPublicKeyFingerprint(sharedFingerprint).build(),
                null);
        Certificate matchingLater = saveCertificate(aCertificate().withPublicKeyFingerprint("another").build(), null);
        Runnable makeItMatch = () -> jdbcTemplate
                .update("UPDATE certificate SET public_key_fingerprint = ? WHERE uuid = ?", sharedFingerprint,
                        matchingLater.getUuid());

        // when
        Future<?> bound = lockContention
                .callBlockedBy(lockTheRow("certificate", matching.getUuid()),
                        Executors
                                .callable(() -> certificateInternalService
                                        .updateCertificateKeys(key.getUuid(), sharedFingerprint)),
                        makeItMatch);
        bound.get(30, TimeUnit.SECONDS);

        // then
        assertThat(jdbcTemplate
                .queryForObject("SELECT key_uuid FROM certificate WHERE uuid = ?", UUID.class, matchingLater.getUuid()))
                .isNull();
    }

    @Test
    void deletesNothingOfTheCertificate_beforeItIsLocked() throws Exception {
        // given
        Certificate deleted = saveCertificate(aCertificate().build(), null);
        AtomicLong commentDeletesWhileWaiting = new AtomicLong(-1);
        Runnable countCommentDeletes = () -> commentDeletesWhileWaiting.set(jdbcTemplate.queryForObject("""
                SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
                 WHERE c.relname = 'comment' AND l.mode = 'RowExclusiveLock' AND l.pid <> pg_backend_pid()
                """, Long.class));
        Callable<Object> deleteIt = Executors
                .callable(asAdministrator(() -> deleteCertificate(deleted.getSecuredUuid())));

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(lockTheRow("certificate", deleted.getUuid()), deleteIt, countCommentDeletes);
        deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThat(commentDeletesWhileWaiting.get()).isZero();
    }

    @Test
    void refusesTheDeletion_whenTheCertificateIsTrustedWhileTheDeletionWaits() {
        // given
        Certificate trustedMeanwhile = saveCertificate(aCertificate().build(), null);
        Runnable addATrustRow = () -> jdbcTemplate.update("""
                INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                 platform_removal_pending, created_at, updated_at)
                VALUES (?, ?, true, false, false, now(), now())
                """, UUID.randomUUID(), trustedMeanwhile.getUuid());
        Runnable flagTheCertificate = () -> jdbcTemplate
                .update("UPDATE certificate SET trusted_ca = true WHERE uuid = ?", trustedMeanwhile.getUuid());
        Callable<Object> deleteIt = Executors
                .callable(asAdministrator(() -> deleteCertificate(trustedMeanwhile.getSecuredUuid())));

        // when
        Future<Object> deletion = lockContention.callBlockedBy(addATrustRow, deleteIt, flagTheCertificate);
        ThrowingCallable theDeletion = () -> deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theDeletion).rootCause().isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.existsById(trustedMeanwhile.getUuid())).isTrue();
    }

    @Test
    void deletesTheOthers_whenOneOfTheBatchIsTrustedWhileTheDeletionWaits() {
        // given
        Certificate trustedMeanwhile = saveCertificate(aCertificate().build(), null);
        Certificate deletable = saveCertificate(aCertificate().build(), null);
        Runnable addATrustRow = () -> jdbcTemplate.update("""
                INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                 platform_removal_pending, created_at, updated_at)
                VALUES (?, ?, true, false, false, now(), now())
                """, UUID.randomUUID(), trustedMeanwhile.getUuid());
        Runnable flagTheCertificate = () -> jdbcTemplate
                .update("UPDATE certificate SET trusted_ca = true WHERE uuid = ?", trustedMeanwhile.getUuid());
        var request = new RemoveCertificateDto();
        request.setUuids(List.of(trustedMeanwhile.getUuid().toString(), deletable.getUuid().toString()));
        Callable<Object> deleteBoth = Executors.callable(asAdministrator(() -> bulkDelete(request)));

        // when
        Future<Object> deletion = lockContention.callBlockedBy(addATrustRow, deleteBoth, flagTheCertificate);
        ThrowingCallable theDeletion = () -> deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThatCode(theDeletion).doesNotThrowAnyException();
        assertThat(certificateRepository.existsById(deletable.getUuid())).isFalse();
        assertThat(certificateRepository.existsById(trustedMeanwhile.getUuid())).isTrue();
    }

    @Test
    void keepsTheCrlLink_whenTheCertificateIsTrustedWhileTheBatchWaits() {
        // given
        Certificate trustedMeanwhile = saveCertificate(aCertificate().build(), null);
        Certificate deletable = saveCertificate(aCertificate().build(), null);
        UUID crlOfTheKeptCa = UUID.randomUUID();
        jdbcTemplate.update("""
                INSERT INTO crl (uuid, ca_certificate_uuid, issuer_dn, serial_number, crl_issuer_dn, crl_number,
                                 next_update)
                VALUES (?, ?, 'CN=Kept CA', '01', 'CN=Kept CA', '1', now() + interval '1 day')
                """, crlOfTheKeptCa, trustedMeanwhile.getUuid());
        Runnable addATrustRow = () -> jdbcTemplate.update("""
                INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                 platform_removal_pending, created_at, updated_at)
                VALUES (?, ?, true, false, false, now(), now())
                """, UUID.randomUUID(), trustedMeanwhile.getUuid());
        var request = new RemoveCertificateDto();
        request.setUuids(List.of(trustedMeanwhile.getUuid().toString(), deletable.getUuid().toString()));
        Callable<Object> deleteBoth = Executors.callable(asAdministrator(() -> bulkDelete(request)));

        // when
        Future<Object> deletion = lockContention.callBlockedBy(addATrustRow, deleteBoth);
        ThrowingCallable theDeletion = () -> deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThatCode(theDeletion).doesNotThrowAnyException();
        assertThat(jdbcTemplate
                .queryForObject("SELECT ca_certificate_uuid FROM crl WHERE uuid = ?", UUID.class, crlOfTheKeptCa))
                .isEqualTo(trustedMeanwhile.getUuid());
    }

    @Test
    void writesNoRefusalHistory_beforeItLocksTheBatch() throws Exception {
        // given
        Certificate refused = saveCertificate(aCertificate().build(), null);
        Certificate deletable = saveCertificate(aCertificate().build(), null);
        jdbcTemplate.update("""
                INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                 platform_removal_pending, created_at, updated_at)
                VALUES (?, ?, true, false, false, now(), now())
                """, UUID.randomUUID(), refused.getUuid());
        AtomicLong historyWritesWhileWaiting = new AtomicLong(-1);
        Runnable countHistoryWrites = () -> historyWritesWhileWaiting.set(jdbcTemplate.queryForObject("""
                SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
                 WHERE c.relname = 'certificate_event_history' AND l.mode = 'RowExclusiveLock'
                   AND l.pid <> pg_backend_pid()
                """, Long.class));
        var request = new RemoveCertificateDto();
        request.setUuids(List.of(refused.getUuid().toString(), deletable.getUuid().toString()));
        Callable<Object> deleteBoth = Executors.callable(asAdministrator(() -> bulkDelete(request)));

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(lockTheRow("certificate", deletable.getUuid()), deleteBoth, countHistoryWrites);
        deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThat(historyWritesWhileWaiting.get()).isZero();
    }

    @Test
    void deletesTheOthers_whenARefusedCertificateIsDeletedWhileTheBatchWaits() {
        // given
        Certificate deletedMeanwhile = saveCertificate(aCertificate().build(), null);
        Certificate deletable = saveCertificate(aCertificate().build(), null);
        jdbcTemplate.update("""
                INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform,
                                                 platform_removal_pending, created_at, updated_at)
                VALUES (?, ?, true, false, false, now(), now())
                """, UUID.randomUUID(), deletedMeanwhile.getUuid());
        Runnable untrustAndDeleteIt = () -> {
            jdbcTemplate
                    .update("DELETE FROM trusted_certificate WHERE certificate_uuid = ?", deletedMeanwhile.getUuid());
            jdbcTemplate.update("DELETE FROM certificate WHERE uuid = ?", deletedMeanwhile.getUuid());
        };
        var request = new RemoveCertificateDto();
        request.setUuids(List.of(deletedMeanwhile.getUuid().toString(), deletable.getUuid().toString()));
        Callable<Object> deleteBoth = Executors.callable(asAdministrator(() -> bulkDelete(request)));

        // when
        Future<Object> deletion = lockContention.callBlockedBy(untrustAndDeleteIt, deleteBoth);
        ThrowingCallable theDeletion = () -> deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThatCode(theDeletion).doesNotThrowAnyException();
        assertThat(certificateRepository.existsById(deletable.getUuid())).isFalse();
    }

    @Test
    void locksTheCertificateBeforeItsRenewalRow_whenItsRenewalWindowIsWritten() throws Exception {
        // given
        Certificate certificate = saveCertificate(aCertificate().build(), null);
        UUID renewalRowUuid = UUID.randomUUID();
        jdbcTemplate
                .update("INSERT INTO certificate_renewal_info (uuid, certificate_uuid, updated_at, advanced) VALUES (?, ?, now(), false)",
                        renewalRowUuid, certificate.getUuid());
        Instant now = Instant.now();
        var advice = new WindowWrite.Authority(new Window(now.plus(1, ChronoUnit.DAYS), now.plus(2, ChronoUnit.DAYS)),
                null);
        Callable<Object> writeTheAdvice = Executors
                .callable(() -> renewalWindowWriter.write(certificate.getUuid(), advice));

        // when
        Future<Object> written = lockContention
                .callBlockedBy(lockTheRow("certificate", certificate.getUuid()), writeTheAdvice,
                        lockWithoutWaiting("certificate_renewal_info", renewalRowUuid));

        // then
        written.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForList(
                        "SELECT window_start FROM certificate_renewal_info WHERE uuid = ? AND window_start IS NOT NULL",
                        renewalRowUuid))
                .hasSize(1);
    }

    @Test
    void writesNoRenewalWindow_whenTheCertificateIsDeletedWhileTheWriteWaits() {
        // given
        Certificate deletedMeanwhile = saveCertificate(aCertificate().build(), null);
        Instant now = Instant.now();
        var advice = new WindowWrite.Authority(new Window(now.plus(1, ChronoUnit.DAYS), now.plus(2, ChronoUnit.DAYS)),
                null);
        Runnable deleteIt = () -> jdbcTemplate
                .update("DELETE FROM certificate WHERE uuid = ?", deletedMeanwhile.getUuid());
        Callable<Object> writeTheAdvice = Executors
                .callable(() -> renewalWindowWriter.write(deletedMeanwhile.getUuid(), advice));

        // when
        Future<Object> written = lockContention.callBlockedBy(deleteIt, writeTheAdvice);
        ThrowingCallable theWrite = () -> written.get(30, TimeUnit.SECONDS);

        // then
        assertThatCode(theWrite).doesNotThrowAnyException();
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM certificate_renewal_info WHERE certificate_uuid = ?", Long.class,
                        deletedMeanwhile.getUuid()))
                .isZero();
    }

    @Test
    void locksTheOrdersReferringToTheCertificateInUuidOrder_whenItIsDeleted() throws Exception {
        // given
        RaProfile raProfile = saveRaProfile("raProfileOfTheOrders");
        AcmeAccount account = acmeAccountSeeder.seedAcmeAccount("lockOrderAccount", raProfile);
        Certificate certificate = saveCertificate(aCertificate().build(), raProfile);
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        clearTheReferenceOfAnOrderOnDeletionAsProductionDoes();
        saveOrderReferringTo(lockedLast, account, certificate);
        saveOrderReferringTo(lockedFirst, account, certificate);
        Callable<Object> deleteIt = Executors
                .callable(asAdministrator(() -> deleteCertificate(certificate.getSecuredUuid())));

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(lockTheRow("acme_order", lockedFirst), deleteIt,
                        lockWithoutWaiting("acme_order", lockedLast));

        // then
        deletion.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE uuid IN (?, ?) AND certificate_ref IS NULL",
                        Long.class, lockedFirst, lockedLast))
                .isEqualTo(2);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private RaProfile saveRaProfile(String name) {
        RaProfile raProfile = new RaProfile();
        raProfile.setName(name);
        raProfile.setEnabled(true);
        return raProfileRepository.save(raProfile);
    }

    /** Stored in the order called, which is the order a scan of the table meets them in. */
    private Certificate saveCertificate(Certificate certificate, RaProfile raProfile) {
        certificate.setCertificateContent(certificateContentRepository.save(new CertificateContent()));
        certificate.setRaProfile(raProfile);
        return certificateRepository.save(certificate);
    }

    private void detachFromItsRaProfile(Certificate certificate) {
        try {
            certificateInternalService.switchRaProfile(certificate.getSecuredUuid(), null, List.of());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void deleteCertificate(SecuredUUID uuid) {
        try {
            certificateService.deleteCertificate(uuid);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void bulkDelete(RemoveCertificateDto request) {
        try {
            certificateService.bulkDeleteCertificate(SecurityFilter.create(), request);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The schema the tests build gives the reference of an order to its certificate no delete action, where the
     * migrations give it {@code ON DELETE SET NULL}.
     */
    private void clearTheReferenceOfAnOrderOnDeletionAsProductionDoes() {
        String constraint = jdbcTemplate.queryForObject("""
                SELECT c.conname FROM pg_constraint c
                  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
                 WHERE c.conrelid = 'acme_order'::regclass AND c.contype = 'f' AND a.attname = 'certificate_ref'
                """, String.class);
        jdbcTemplate
                .execute("ALTER TABLE acme_order DROP CONSTRAINT " + constraint + ", ADD CONSTRAINT " + constraint
                        + " FOREIGN KEY (certificate_ref) REFERENCES certificate (uuid) ON DELETE SET NULL");
    }

    private void saveOrderReferringTo(UUID uuid, AcmeAccount account, Certificate certificate) {
        AcmeOrder order = new AcmeOrder();
        order.setUuid(uuid);
        order.setOrderId("order-" + uuid);
        order.setAcmeAccount(account);
        order.setStatus(OrderStatus.VALID);
        order.setExpires(new Date(System.currentTimeMillis() + 60_000));
        acmeOrderRepository.saveAndFlush(order);
        jdbcTemplate.update("UPDATE acme_order SET certificate_ref = ? WHERE uuid = ?", certificate.getUuid(), uuid);
    }

    private static PublicKey generatePublicKey() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair().getPublic();
    }

    private Runnable lockTheRow(String table, UUID uuid) {
        return () -> jdbcTemplate.queryForList("SELECT uuid FROM " + table + " WHERE uuid = ? FOR UPDATE", uuid);
    }

    private Runnable lockAsAKeyDeletionDoes(UUID keyUuid) {
        return () -> jdbcTemplate
                .queryForList("SELECT uuid FROM cryptographic_key WHERE uuid = ? FOR NO KEY UPDATE", keyUuid);
    }

    private Runnable lockWithoutWaiting(String table, UUID uuid) {
        return () -> jdbcTemplate.queryForList("SELECT uuid FROM " + table + " WHERE uuid = ? FOR UPDATE NOWAIT", uuid);
    }

    private static Runnable asAdministrator(Runnable runnable) {
        return DelegatingSecurityContextRunnable.create(runnable, SecurityContextHolder.getContext());
    }
}
