package com.otilm.core.integration.service;

import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.IssuedLeafValidation;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.cmp.message.handler.CaPubsBuilder;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.SqlCapture;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * CMP waits for a fresh certificate's validation with no transaction, while the request's open-in-view EntityManager
 * may already hold the certificate; SCEP waits inside its own transaction.
 */
class CertificateValidationStatusPollerITest extends BaseSpringBootTest {

    private static final long VALIDATION_DELAY_MS = 300L;
    private static final String REVOCATION_ONLY_FAILURE = """
            {
              "certificate_chain": {"status": "valid"},
              "signature": {"status": "valid"},
              "basic_constraints": {"status": "valid"},
              "key_usage": {"status": "not_checked"},
              "certificate_validity": {"status": "valid"},
              "ocsp_verification": {"status": "failed"},
              "crl_verification": {"status": "not_checked"}
            }
            """;

    @Autowired
    private CertificateValidationStatusPoller poller;
    @Autowired
    private InventoryIssuerPathFinder issuerPathFinder;
    @Autowired
    private CaPubsBuilder caPubsBuilder;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private EntityManagerFactory entityManagerFactory;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private DataSource dataSource;

    private EntityManager requestEntityManager;

    @BeforeEach
    void bindRequestEntityManager() {
        requestEntityManager = entityManagerFactory.createEntityManager();
        TransactionSynchronizationManager
                .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));
    }

    @AfterEach
    void unbindRequestEntityManager() {
        TransactionSynchronizationManager.unbindResource(entityManagerFactory);
        requestEntityManager.close();
    }

    @Test
    void rejectsCmpDelivery_whenRequestStillHoldsPreviouslyValidRoot() {
        // given
        var root = PkiFixtures.rootCa("CN=Revalidated CMP issuer");
        UUID issuerUuid = storeValidRoot(root);
        Certificate leaf = certificateService.createCertificateEntity(PkiFixtures.clientCertificate(root));
        leaf.setValidationStatus(CertificateValidationStatus.FAILED);
        leaf.setCertificateValidationResult(REVOCATION_ONLY_FAILURE);
        Certificate stored = certificateRepository.save(leaf);
        Certificate loaded = requestEntityManager.find(Certificate.class, issuerUuid);
        failIssuerInAnotherTransaction(issuerUuid);

        // when
        ThrowingCallable deliver = () -> caPubsBuilder
                .build(new DEROctetString(new byte[]{1}), PKIBody.TYPE_INIT_REQ, stored);

        // then
        assertThat(loaded.getValidationStatus()).isEqualTo(CertificateValidationStatus.VALID);
        assertThatThrownBy(deliver)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("no complete issuer chain");
    }

    @Test
    void batchesEligibility_whenSeveralCrossCertificatesAreRefused() throws Exception {
        // given
        var signer = PkiFixtures.rootCa("CN=Cross-signed issuer");
        Certificate leaf = certificateService.createCertificateEntity(PkiFixtures.clientCertificate(signer));
        for (String name : List.of("CN=First", "CN=Second", "CN=Third")) {
            var cross = PkiFixtures.crossCertificateOf(signer, PkiFixtures.rootCa(name));
            Certificate refused = certificateService.createCertificateEntity(cross);
            refused.setValidationStatus(CertificateValidationStatus.FAILED);
            certificateRepository.save(refused);
        }

        // when
        SqlCapture.Captured<List<Certificate>> search = SqlCapture.during(() -> issuerPathFinder.find(leaf));

        // then
        assertThat(search.result()).hasSize(1);
        // One candidate lookup and one eligibility query, regardless of how many signers are tried.
        assertThat(search.statements())
                .filteredOn(sql -> sql.contains("validation_status") && sql.contains("trusted_ca"))
                .hasSize(2);
    }

    @Test
    void rejectsDelivery_whenIssuerRevalidationCommitsAfterTheRequestLoadedIt() {
        // given
        var root = PkiFixtures.rootCa("CN=Revalidated issuer");
        UUID issuerUuid = storeValidRoot(root);
        Certificate leaf = certificateService.createCertificateEntity(PkiFixtures.clientCertificate(root));
        Certificate loaded = requestEntityManager.find(Certificate.class, issuerUuid);

        // when
        List<Certificate> original = issuerPathFinder.findCompleteIssuerPath(leaf);
        failIssuerInAnotherTransaction(issuerUuid);
        List<Certificate> current = issuerPathFinder.findCompleteIssuerPath(leaf);

        // then
        assertThat(original).containsExactly(loaded);
        assertThat(loaded.getValidationStatus()).isEqualTo(CertificateValidationStatus.VALID);
        assertThat(current).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"-120, -60", "60, 120"})
    void rejectsDelivery_whenStoredValidityResultIsOutsideCurrentWindow(long startSeconds, long endSeconds) {
        // given
        Certificate leaf = storeFailedLeaf(false, CertificateState.ISSUED, CertificateSubjectType.END_ENTITY);
        Instant now = Instant.now();
        leaf.setNotBefore(Date.from(now.plusSeconds(startSeconds)));
        leaf.setNotAfter(Date.from(now.plusSeconds(endSeconds)));
        certificateRepository.saveAndFlush(leaf);

        // when
        Optional<CertificateValidationStatus> delivery = poller.resolveFailedLeafForDelivery(leaf.getUuid());

        // then
        assertThat(delivery).isEmpty();
    }

    @Test
    void returnsStatusCommittedMeanwhile_whenTheRequestHoldsTheCertificate() {
        // given
        UUID certificateUuid = seedCertificateNotYetValidated();
        Certificate heldByRequest = requestEntityManager.find(Certificate.class, certificateUuid);
        CertificateDetail issued = detailOf(heldByRequest);
        CompletableFuture<Void> validationLands = markValidAfter(certificateUuid, VALIDATION_DELAY_MS);

        // when
        long start = System.nanoTime();
        CertificateValidationStatus resolved = poller.resolveOrKeep(issued);
        Duration waited = Duration.ofNanos(System.nanoTime() - start);

        // then
        validationLands.join();
        assertThat(resolved).isEqualTo(CertificateValidationStatus.VALID);
        assertThat(waited).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void returnsStatusCommittedMeanwhile_whenTheCallerHoldsATransaction() {
        // given — SCEP waits from inside its own transaction
        UUID certificateUuid = seedCertificateNotYetValidated();
        CompletableFuture<Void> validationLands = markValidAfter(certificateUuid, VALIDATION_DELAY_MS);
        TransactionTemplate callerTransaction = new TransactionTemplate(transactionManager);

        // when
        CertificateValidationStatus resolved = callerTransaction
                .execute(status -> poller
                        .resolveOrKeep(detailOf(requestEntityManager.find(Certificate.class, certificateUuid))));

        // then
        validationLands.join();
        assertThat(resolved).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void holdsNoSecondConnectionBetweenSamples_whenTheCallerHoldsATransaction() throws Exception {
        // given — validation never lands, so the wait runs its whole budget
        UUID certificateUuid = seedCertificateNotYetValidated();
        HikariPoolMXBean pool = dataSource.unwrap(HikariDataSource.class).getHikariPoolMXBean();
        TransactionTemplate callerTransaction = new TransactionTemplate(transactionManager);

        // when
        ConnectionCounts counts = callerTransaction.execute(status -> {
            CertificateDetail unchecked = detailOf(requestEntityManager.find(Certificate.class, certificateUuid));
            long heldByTheCaller = pool.getActiveConnections();
            ActiveConnectionWatch watch = ActiveConnectionWatch.startAfterFirstSample(pool);
            try {
                poller.resolveOrKeep(unchecked);
            } finally {
                watch.stop();
            }
            return new ConnectionCounts(heldByTheCaller, watch.fewest());
        });

        // then
        assertThat(counts.fewestDuringTheWait())
                .as("connections checked out between samples")
                .isEqualTo(counts.heldByTheCaller());
    }

    @ParameterizedTest
    @CsvSource({"VALID, true", "EXPIRING, true", "REVOKED, false", "INVALID, false", "NOT_CHECKED, false"})
    void determinesDeliveryEligibility_whenRevalidationReplacesFailure(CertificateValidationStatus current,
            boolean expected) {
        // given
        Certificate leaf = storeFailedLeaf(false, CertificateState.ISSUED, CertificateSubjectType.END_ENTITY);
        UUID uuid = leaf.getUuid();

        // when
        CertificateValidationStatus initial = poller.resolveOrKeep(uuid, leaf.getValidationStatus());
        CompletableFuture.runAsync(() -> new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            Certificate revalidated = certificateRepository.findByUuid(uuid).orElseThrow();
            revalidated.setValidationStatus(current);
            revalidated.setCertificateValidationResult(null);
        })).join();
        Optional<CertificateValidationStatus> delivery = poller.resolveFailedLeafForDelivery(uuid);

        // then
        assertThat(initial).isEqualTo(CertificateValidationStatus.FAILED);
        assertThat(delivery).isEqualTo(expected ? Optional.of(current) : Optional.empty());
    }

    @Test
    void rejectsDelivery_whenCallerHasArchivedTheLeafInItsTransaction() {
        // given
        Certificate leaf = storeFailedLeaf(false, CertificateState.ISSUED, CertificateSubjectType.END_ENTITY);
        TransactionTemplate caller = new TransactionTemplate(transactionManager);

        // when
        Optional<CertificateValidationStatus> initial = poller.resolveFailedLeafForDelivery(leaf.getUuid());
        Optional<CertificateValidationStatus> delivery = caller.execute(status -> {
            requestEntityManager.find(Certificate.class, leaf.getUuid()).setArchived(true);
            requestEntityManager.flush();
            return poller.resolveFailedLeafForDelivery(leaf.getUuid());
        });

        // then
        assertThat(initial).contains(CertificateValidationStatus.FAILED);
        assertThat(delivery).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"true, ISSUED, END_ENTITY", "false, REVOKED, END_ENTITY", "false, ISSUED, ROOT_CA"})
    void excludesValidationSnapshot_whenCertificateIsIneligible(boolean archived, CertificateState state,
            CertificateSubjectType subjectType) {
        // given
        Certificate ineligible = storeFailedLeaf(archived, state, subjectType);

        // when
        Optional<IssuedLeafValidation> snapshot = certificateRepository
                .findIssuedLeafValidation(ineligible.getUuid(), new Date());

        // then
        assertThat(snapshot).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private UUID storeValidRoot(PkiFixtures.Ca root) {
        var issuer = X509CertificateEntity.from(certificateService.createCertificateEntity(root.certificate()));
        issuer.setTrustedCa(true);
        issuer.setValidationStatus(CertificateValidationStatus.VALID);
        return certificateRepository.save(issuer).getUuid();
    }

    private void failIssuerInAnotherTransaction(UUID issuerUuid) {
        CompletableFuture
                .runAsync(() -> new TransactionTemplate(transactionManager)
                        .executeWithoutResult(status -> certificateRepository
                                .findByUuid(issuerUuid)
                                .orElseThrow()
                                .setValidationStatus(CertificateValidationStatus.FAILED)))
                .join();
    }

    private Certificate storeFailedLeaf(boolean archived, CertificateState state, CertificateSubjectType subjectType) {
        return certificateRepository
                .save(aCertificate()
                        .withUuid(UUID.randomUUID())
                        .withState(state)
                        .withSubjectType(subjectType)
                        .withArchived(archived)
                        .withNotBefore(Date.from(Instant.now().minusSeconds(60)))
                        .withNotAfter(Date.from(Instant.now().plusSeconds(3600)))
                        .withValidationStatus(CertificateValidationStatus.FAILED)
                        .withCertificateValidationResult(REVOCATION_ONLY_FAILURE)
                        .build());
    }

    private UUID seedCertificateNotYetValidated() {
        Certificate certificate = aCertificate()
                .withUuid(UUID.randomUUID())
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.NOT_CHECKED)
                .build();
        return certificateRepository.save(certificate).getUuid();
    }

    private CompletableFuture<Void> markValidAfter(UUID certificateUuid, long delayMs) {
        Executor delayed = CompletableFuture.delayedExecutor(delayMs, TimeUnit.MILLISECONDS);
        TransactionTemplate validationTransaction = new TransactionTemplate(transactionManager);
        return CompletableFuture.runAsync(() -> validationTransaction.executeWithoutResult(status -> {
            Certificate validated = certificateRepository.findByUuid(certificateUuid).orElseThrow();
            validated.setValidationStatus(CertificateValidationStatus.VALID);
        }), delayed);
    }

    private static CertificateDetail detailOf(Certificate certificate) {
        CertificateDetail detail = new X509CertificateDetail();
        detail.setUuid(certificate.getUuid().toString());
        detail.setValidationStatus(certificate.getValidationStatus());
        return detail;
    }

    /** Checked-out connections when the wait began, and the fewest seen between its samples. */
    private record ConnectionCounts(long heldByTheCaller, long fewestDuringTheWait) {
    }

    /**
     * Samples the pool's checked-out connections every 50 ms, from after the wait's first sample, and keeps the fewest
     * seen; a sample's own read adds a connection only while it runs.
     */
    private static final class ActiveConnectionWatch {

        private static final long FIRST_SAMPLE_TAKEN_MS = 500L;

        private final ScheduledExecutorService sampler = Executors.newSingleThreadScheduledExecutor();
        private final AtomicLong fewestSeen = new AtomicLong(Long.MAX_VALUE);
        private ScheduledFuture<?> sampling;

        static ActiveConnectionWatch startAfterFirstSample(HikariPoolMXBean pool) {
            ActiveConnectionWatch watch = new ActiveConnectionWatch();
            watch.sampling = watch.sampler
                    .scheduleAtFixedRate(
                            () -> watch.fewestSeen.accumulateAndGet(pool.getActiveConnections(), Math::min),
                            FIRST_SAMPLE_TAKEN_MS, 50L, TimeUnit.MILLISECONDS);
            return watch;
        }

        void stop() {
            sampling.cancel(false);
            sampler.shutdownNow();
        }

        long fewest() {
            return fewestSeen.get();
        }
    }
}
