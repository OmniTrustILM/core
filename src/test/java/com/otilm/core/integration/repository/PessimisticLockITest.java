package com.otilm.core.integration.repository;

import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RaProfileProtocolAttribute;
import com.otilm.core.dao.entity.est.EstProfile;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.RaProfileProtocolAttributeRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.dao.repository.est.EstProfileRepository;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.SqlCapture;
import java.sql.SQLException;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CryptographicKeyBuilder.aCryptographicKey;
import static com.otilm.core.util.builders.EstProfileBuilder.anEstProfile;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Proves each pessimistic lock query on an entity with an inverse {@code @OneToOne} really takes the row lock. */
public class PessimisticLockITest extends BaseSpringBootTest {

    /**
     * The lock queries the cases below exercise; LockedInverseOneToOneGuardTest keeps it complete. The query declared
     * on the shared certificate repository is exercised through each repository that inherits it.
     */
    public static final Set<String> LOCK_QUERIES = Set
            .of("CertificateRepository#findAndLockWithAssociationsByUuid",
                    "CertificateBaseRepository#findAndLockWithAssociationsByUuid",
                    "X509CertificateRepository#findAndLockWithAssociationsByUuid",
                    "CvcCertificateRepository#findAndLockWithAssociationsByUuid",
                    "CryptographicKeyRepository#findForUpdateByUuid", "CryptographicKeyRepository#findForShareByUuid",
                    "RaProfileRepository#findWithLockByUuid", "RaProfileRepository#findWithLockByEstProfileUuid",
                    "RaProfileRepository#findEnabledUnderAuthorityForShareNoWait");

    /** PostgreSQL's SQLSTATE for a NOWAIT lock request on a row another transaction holds. */
    private static final String LOCK_NOT_AVAILABLE = "55P03";

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private X509CertificateRepository x509CertificateRepository;

    @Autowired
    private CvcCertificateRepository cvcCertificateRepository;

    @Autowired
    private CertificateUploadService certificateUploadService;

    @Autowired
    private CvcCertificateTypeHandler cvcCertificateTypeHandler;

    @Autowired
    private CryptographicKeyRepository cryptographicKeyRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    @Autowired
    private AuthorityInstanceReferenceRepository authorityRepository;

    @Autowired
    private RaProfileProtocolAttributeRepository protocolAttributeRepository;

    @Autowired
    private EstProfileRepository estProfileRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private DataSource dataSource;

    @Test
    void locksTheCertificateRow_whenFindingItForUpdate() {
        // given
        UUID uuid = certificateRepository.save(aCertificate().build()).getUuid();

        // when
        Runnable findForUpdate = () -> certificateRepository.findAndLockWithAssociationsByUuid(uuid).orElseThrow();

        // then
        assertRowLockedWhile("certificate", uuid, findForUpdate);
    }

    @Test
    void locksTheCertificateRow_whenFindingItForUpdateThroughTheX509Repository() {
        // given
        UUID uuid = x509CertificateRepository.save(aCertificate().build()).getUuid();

        // when
        Runnable findForUpdate = () -> x509CertificateRepository.findAndLockWithAssociationsByUuid(uuid).orElseThrow();

        // then
        assertRowLockedWhile("certificate", uuid, findForUpdate);
    }

    @Test
    void locksTheCertificateRow_whenFindingItForUpdateThroughTheCvcRepository() throws Exception {
        // given
        byte[] sample = read("cvca.cvc-der");
        certificateUploadService.upload(Base64.getEncoder().encodeToString(sample), List.of(), true);
        String fingerprint = cvcCertificateTypeHandler
                .parseCertificate(sample)
                .orElseThrow()
                .properties()
                .fingerprint();
        UUID uuid = certificateRepository.findByFingerprint(fingerprint).orElseThrow().getUuid();

        // when
        Runnable findForUpdate = () -> cvcCertificateRepository.findAndLockWithAssociationsByUuid(uuid).orElseThrow();

        // then
        assertRowLockedWhile("certificate", uuid, findForUpdate);
    }

    @Test
    void locksTheCertificateRow_whenReadingItFreshForUpdate() {
        // given
        UUID uuid = certificateRepository.save(aCertificate().build()).getUuid();

        // when
        Runnable findFreshForUpdate = () -> certificateRepository.findAndLockFreshByUuid(uuid).orElseThrow();

        // then
        assertRowLockedWhile("certificate", uuid, findFreshForUpdate);
    }

    @Test
    void cryptographicKeyLockQueryTakesTheRowLock() {
        UUID uuid = cryptographicKeyRepository.save(new CryptographicKey()).getUuid();
        assertRowLockedWhile("cryptographic_key", uuid,
                () -> cryptographicKeyRepository.findForUpdateByUuid(uuid).orElseThrow());
    }

    @Test
    void locksTheCryptographicKeyRow_whenFindingItForShare() {
        // given
        UUID uuid = cryptographicKeyRepository.save(aCryptographicKey().build()).getUuid();

        // when
        Runnable findForShare = () -> cryptographicKeyRepository.findForShareByUuid(uuid).orElseThrow();

        // then
        assertRowLockedWhile("cryptographic_key", uuid, findForShare);
    }

    @Test
    void raProfileLockQueryTakesTheRowLock() {
        UUID uuid = raProfileRepository.save(new RaProfile()).getUuid();
        assertRowLockedWhile("ra_profile", uuid, () -> raProfileRepository.findWithLockByUuid(uuid).orElseThrow());
    }

    @Test
    void locksTheRaProfileRowForShareWithoutWaiting_whenFindingItUnderItsAuthority() throws Exception {
        // given
        var authority = authorityRepository.save(new AuthorityInstanceReference());
        var enabledProfile = new RaProfile();
        enabledProfile.setAuthorityInstanceReference(authority);
        enabledProfile.setEnabled(true);
        UUID profileUuid = raProfileRepository.save(enabledProfile).getUuid();
        var protocolAttribute = new RaProfileProtocolAttribute();
        protocolAttribute.setRaProfileUuid(profileUuid);
        UUID protocolAttributeUuid = protocolAttributeRepository.save(protocolAttribute).getUuid();

        // when
        SqlCapture.Captured<Void> query = SqlCapture.during(() -> {
            assertRowLockedWhile("ra_profile", profileUuid, () -> {
                RaProfile locked = raProfileRepository
                        .findEnabledUnderAuthorityForShareNoWait(profileUuid, authority.getUuid())
                        .orElseThrow();
                assertThat(locked.getProtocolAttribute().getUuid()).isEqualTo(protocolAttributeUuid);
            });
            return null;
        });

        // then
        assertThat(query.statements())
                .anySatisfy(sql -> assertThat(sql).containsPattern("\\bfor share(?: of \\S+)? nowait\\b"));
    }

    @Test
    void locksRaProfileRows_whenTheyAreFoundByEstProfile() {
        // given
        EstProfile estProfile = estProfileRepository.save(anEstProfile().build());
        UUID estProfileUuid = estProfile.getUuid();
        RaProfile activatedRaProfile = new RaProfile();
        activatedRaProfile.setEstProfile(estProfile);
        UUID activatedRaProfileUuid = raProfileRepository.save(activatedRaProfile).getUuid();

        // when
        Runnable findRaProfilesWithLock = () -> assertThat(
                raProfileRepository.findWithLockByEstProfileUuid(estProfileUuid)).hasSize(1);

        // then
        assertRowLockedWhile("ra_profile", activatedRaProfileUuid, findRaProfilesWithLock);
    }

    private void assertRowLockedWhile(String table, UUID uuid, Runnable lockingQuery) {
        JdbcTemplate otherConnection = new JdbcTemplate(dataSource);
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            lockingQuery.run();
            CompletableFuture<?> probe = CompletableFuture
                    .runAsync(() -> otherConnection
                            .queryForList(
                                    "SELECT uuid FROM " + dbSchema + "." + table + " WHERE uuid = ? FOR UPDATE NOWAIT",
                                    uuid));
            ExecutionException e = assertThrows(ExecutionException.class, () -> probe.get(10, TimeUnit.SECONDS),
                    "the row was not locked");
            Throwable cause = NestedExceptionUtils.getMostSpecificCause(e.getCause());
            assertEquals(LOCK_NOT_AVAILABLE, assertInstanceOf(SQLException.class, cause).getSQLState(),
                    cause.getMessage());
        });
    }
}
