package com.otilm.core.integration.service.acme;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeProfileEditRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.UniquelyIdentifiedObject;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeAccountExternalService;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.sql.SQLException;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.concurrent.DelegatingSecurityContextRunnable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

/**
 * What an administrator's change or deletion of an ACME profile leaves behind when it races another transaction on the
 * same profile. Each race holds the other transaction open until the administrator's call waits for it, so the call
 * commits after it.
 */
class AcmeProfileDefaultRaProfileLockITest extends BaseSpringBootTest {

    /** The SQL state PostgreSQL answers a NOWAIT lock it cannot take at once with. */
    private static final String LOCK_NOT_AVAILABLE = "55P03";

    @Autowired
    private AcmeProfileExternalService acmeProfileService;
    @Autowired
    private RaProfileExternalService raProfileService;
    @Autowired
    private AcmeAccountExternalService acmeAccountService;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private AcmeAccountRepository acmeAccountRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private CommentRepository commentRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private AcmeProfile acmeProfile;
    private RaProfile defaultRaProfile;

    @BeforeEach
    void createAcmeProfileWithDefaultRaProfile() {
        defaultRaProfile = saveRaProfile("defaultRaProfile");

        acmeProfile = new AcmeProfile();
        acmeProfile.setName("lockedAcmeProfile");
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(defaultRaProfile);
        acmeProfileRepository.save(acmeProfile);
    }

    @Test
    void leavesTheProfileAndItsDefaultAccountsOnOneRaProfile_whenAnUnchangedSaveRacesASwitch() throws Exception {
        // given
        acmeAccountRepository.save(createDefaultAccount(defaultRaProfile));
        UUID switchedToRaProfileUuid = saveRaProfile("switchedToRaProfile").getUuid();
        Runnable switchDefaultRaProfile = () -> {
            jdbcTemplate
                    .update("UPDATE acme_profile SET ra_profile_uuid = ? WHERE uuid = ?", switchedToRaProfileUuid,
                            acmeProfile.getUuid());
            jdbcTemplate
                    .update("UPDATE acme_account SET ra_profile_uuid = ? WHERE acme_profile_uuid = ?",
                            switchedToRaProfileUuid, acmeProfile.getUuid());
        };

        // when
        Future<?> saved = lockContention
                .runBlockedBy(switchDefaultRaProfile, asAdministrator(this::saveTheDefaultRaProfileItWasRead));

        // then
        saved.get(30, TimeUnit.SECONDS);
        assertThat(readStoredDefaultAccountRaProfileUuid()).isEqualTo(readStoredProfileRaProfileUuid());
    }

    @Test
    void refusesToRemoveTheDefaultRaProfile_whenADefaultAccountIsCreatedWhileTheEditRuns() {
        // given
        attachAuthorityToTheDefaultRaProfile();
        Runnable createDefaultAccountUnderProfileLock = () -> {
            acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
            acmeAccountRepository.saveAndFlush(createDefaultAccount(defaultRaProfile));
        };

        // when
        Future<?> edited = lockContention
                .runBlockedBy(createDefaultAccountUnderProfileLock, asAdministrator(this::removeTheDefaultRaProfile));
        ThrowingCallable awaitEdit = () -> edited.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitEdit)
                .isInstanceOf(ExecutionException.class)
                .rootCause()
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Cannot remove the RA Profile");
        assertThat(readStoredProfileRaProfileUuid()).isEqualTo(defaultRaProfile.getUuid());
    }

    @Test
    void deletesTheProfile_whenItsLockHolderRemovesRowsTheDeleteRemovesToo() throws Exception {
        // given
        commentRepository.save(commentOn(acmeProfile));
        Runnable lockTheProfile = () -> acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
        Runnable removeTheCommentsUnderTheLock = () -> jdbcTemplate
                .update("DELETE FROM comment WHERE object_uuid = ?", acmeProfile.getUuid());

        // when
        Future<Object> deleted = lockContention
                .callBlockedBy(lockTheProfile, Executors.callable(asAdministrator(this::deleteTheProfile)),
                        removeTheCommentsUnderTheLock);

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_profile WHERE uuid = ?", Long.class, acmeProfile.getUuid()))
                .isZero();
    }

    @Test
    void treatsTheProfileAsDeleted_whenItIsDeletedWhileTheDeleteWaitsForItsLock() throws Exception {
        // given
        Runnable deleteTheProfileRow = () -> jdbcTemplate
                .update("DELETE FROM acme_profile WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<?> deleted = lockContention.runBlockedBy(deleteTheProfileRow, asAdministrator(this::deleteTheProfile));

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_profile WHERE uuid = ?", Long.class, acmeProfile.getUuid()))
                .isZero();
    }

    @Test
    void keepsTheActivation_whenItLocksOneForceDeletedProfileBeforeAnRaProfileOfAnother() throws Exception {
        // given
        List<AcmeProfile> inLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        AcmeProfile lockedFirst = inLockOrder.getFirst();
        AcmeProfile heldByTheActivation = inLockOrder.getLast();
        RaProfile raProfileOfTheFirst = saveRaProfileUsing("raProfileOfTheFirst", lockedFirst);
        Runnable lockAsAnActivationOfTheLastDoes = () -> acmeProfileRepository
                .findAndLockByUuid(heldByTheActivation.getUuid());
        Runnable activateTheLastOnTheRaProfileOfTheFirst = () -> {
            raProfileRepository.findWithLockByUuid(raProfileOfTheFirst.getUuid());
            moveTheRaProfileTo(raProfileOfTheFirst, heldByTheActivation);
        };
        List<SecuredUUID> forceDeleted = List.of(lockedFirst.getSecuredUuid(), heldByTheActivation.getSecuredUuid());

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockAsAnActivationOfTheLastDoes,
                        callAsAdministrator(() -> acmeProfileService.bulkForceRemoveACMEProfiles(forceDeleted)),
                        activateTheLastOnTheRaProfileOfTheFirst);

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures)
                .extracting(BulkActionMessageDto::getUuid)
                .containsExactly(heldByTheActivation.getUuid().toString());
        assertThat(countStoredProfiles(List.of(lockedFirst.getSecuredUuid()))).isZero();
        assertThat(readStoredAcmeProfileUuidOf(raProfileOfTheFirst)).isEqualTo(heldByTheActivation.getUuid());
    }

    @Test
    void reportsTheProfile_whenAnActivationOnItCommitsWhileTheForceDeleteWaits() throws Exception {
        // given
        RaProfile activatedRaProfile = saveRaProfile("activatedRaProfile");
        List<SecuredUUID> forceDeleted = List.of(acmeProfile.getSecuredUuid());

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockAsAnActivationDoes(activatedRaProfile),
                        callAsAdministrator(() -> acmeProfileService.bulkForceRemoveACMEProfiles(forceDeleted)),
                        () -> moveTheRaProfileTo(activatedRaProfile, acmeProfile));

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures)
                .extracting(BulkActionMessageDto::getUuid)
                .containsExactly(acmeProfile.getUuid().toString());
        assertThat(readStoredAcmeProfileUuidOf(activatedRaProfile)).isEqualTo(acmeProfile.getUuid());
    }

    @Test
    void keepsAnRaProfileOnTheProfileAnActivationMovesItTo_whenTheForceDeleteWaitsForIt() throws Exception {
        // given
        RaProfile movedRaProfile = saveRaProfileUsing("movedRaProfile", acmeProfile);
        AcmeProfile movedToAcmeProfile = saveAcmeProfile("movedToAcmeProfile");
        Runnable lockAsAnActivationOfTheOtherProfileDoes = () -> {
            acmeProfileRepository.findAndLockByUuid(movedToAcmeProfile.getUuid());
            raProfileRepository.findWithLockByUuid(movedRaProfile.getUuid());
        };
        List<SecuredUUID> forceDeleted = List.of(acmeProfile.getSecuredUuid());

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockAsAnActivationOfTheOtherProfileDoes,
                        callAsAdministrator(() -> acmeProfileService.bulkForceRemoveACMEProfiles(forceDeleted)),
                        () -> moveTheRaProfileTo(movedRaProfile, movedToAcmeProfile));

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures).isEmpty();
        assertThat(countStoredProfiles(forceDeleted)).isZero();
        assertThat(readStoredAcmeProfileUuidOf(movedRaProfile)).isEqualTo(movedToAcmeProfile.getUuid());
    }

    @Test
    void refusesToDeleteTheProfile_whenAnActivationOnItCommitsWhileTheDeleteWaits() {
        // given
        RaProfile activatedRaProfile = saveRaProfile("activatedRaProfile");

        // when
        Future<?> deleted = lockContention
                .callBlockedBy(lockAsAnActivationDoes(activatedRaProfile),
                        Executors.callable(asAdministrator(this::deleteTheProfile)),
                        () -> moveTheRaProfileTo(activatedRaProfile, acmeProfile));
        ThrowingCallable awaitDelete = () -> deleted.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitDelete)
                .isInstanceOf(ExecutionException.class)
                .rootCause()
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("repeat the request");
        assertThat(readStoredAcmeProfileUuidOf(activatedRaProfile)).isEqualTo(acmeProfile.getUuid());
    }

    @Test
    void reportsTheProfile_whenAnActivationOnItCommitsWhileTheBulkDeleteWaits() throws Exception {
        // given
        RaProfile activatedRaProfile = saveRaProfile("activatedRaProfile");
        List<SecuredUUID> deleted = List.of(acmeProfile.getSecuredUuid());

        // when
        Future<List<BulkActionMessageDto>> deletion = lockContention
                .callBlockedBy(lockAsAnActivationDoes(activatedRaProfile),
                        callAsAdministrator(() -> acmeProfileService.bulkDeleteAcmeProfile(deleted)),
                        () -> moveTheRaProfileTo(activatedRaProfile, acmeProfile));

        // then
        List<BulkActionMessageDto> failures = deletion.get(30, TimeUnit.SECONDS);
        assertThat(failures)
                .extracting(BulkActionMessageDto::getUuid)
                .containsExactly(acmeProfile.getUuid().toString());
        assertThat(readStoredAcmeProfileUuidOf(activatedRaProfile)).isEqualTo(acmeProfile.getUuid());
    }

    @Test
    void deletesEveryProfile_whenAnotherDeletionLocksThemInTheSameOrder() throws Exception {
        // given
        List<AcmeProfile> inLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        Runnable lockTheFirst = () -> acmeProfileRepository.findAndLockByUuid(inLockOrder.getFirst().getUuid());
        Runnable lockTheSecond = () -> acmeProfileRepository.findAndLockByUuid(inLockOrder.getLast().getUuid());
        List<SecuredUUID> deletedInReverse = List
                .of(inLockOrder.getLast().getSecuredUuid(), inLockOrder.getFirst().getSecuredUuid());

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockTheFirst,
                        callAsAdministrator(() -> acmeProfileService.bulkDeleteAcmeProfile(deletedInReverse)),
                        lockTheSecond);

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures).isEmpty();
        assertThat(countStoredProfiles(deletedInReverse)).isZero();
    }

    @Test
    void keepsTheDefaultRaProfileItWasSwitchedTo_whenTheProfileIsEnabledMeanwhile() throws Exception {
        // given
        jdbcTemplate.update("UPDATE acme_profile SET is_enabled = false WHERE uuid = ?", acmeProfile.getUuid());
        UUID switchedToRaProfileUuid = saveRaProfile("switchedToRaProfile").getUuid();

        // when
        Future<?> enabled = lockContention
                .runBlockedBy(switchTheDefaultRaProfileTo(switchedToRaProfileUuid),
                        asAdministrator(this::enableTheProfile));

        // then
        enabled.get(30, TimeUnit.SECONDS);
        assertThat(readStoredProfileRaProfileUuid()).isEqualTo(switchedToRaProfileUuid);
    }

    @Test
    void disablesEveryProfile_whenAnotherTransactionLocksThemInTheSameOrder() throws Exception {
        // given
        List<AcmeProfile> inLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        Runnable lockTheFirst = () -> acmeProfileRepository.findAndLockByUuid(inLockOrder.getFirst().getUuid());
        Runnable lockTheSecond = () -> acmeProfileRepository.findAndLockByUuid(inLockOrder.getLast().getUuid());
        List<SecuredUUID> disabledInReverse = List
                .of(inLockOrder.getLast().getSecuredUuid(), inLockOrder.getFirst().getSecuredUuid());

        // when
        Future<Object> disabled = lockContention
                .callBlockedBy(lockTheFirst, Executors
                        .callable(asAdministrator(() -> acmeProfileService.bulkDisableAcmeProfile(disabledInReverse))),
                        lockTheSecond);

        // then
        disabled.get(30, TimeUnit.SECONDS);
        assertThat(countStoredEnabledProfiles(disabledInReverse)).isZero();
    }

    @Test
    void keepsAnEditOfTheAcmeProfile_whenItsDefaultRaProfileIsDeletedMeanwhile() throws Exception {
        // given
        Runnable disableNewOrders = () -> jdbcTemplate
                .update("UPDATE acme_profile SET disable_new_orders = true WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<?> deleted = lockContention
                .runBlockedBy(disableNewOrders, asAdministrator(this::deleteTheDefaultRaProfile));

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT disable_new_orders FROM acme_profile WHERE uuid = ?", Boolean.class,
                        acmeProfile.getUuid()))
                .isTrue();
        assertThat(readStoredProfileRaProfileUuid()).isNull();
    }

    @Test
    void keepsTheDefaultRaProfileItWasSwitchedTo_whenTheOldDefaultIsDeletedMeanwhile() throws Exception {
        // given
        UUID switchedToRaProfileUuid = saveRaProfile("switchedToRaProfile").getUuid();

        // when
        Future<?> deleted = lockContention
                .runBlockedBy(switchTheDefaultRaProfileTo(switchedToRaProfileUuid),
                        asAdministrator(this::deleteTheDefaultRaProfile));

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(readStoredProfileRaProfileUuid()).isEqualTo(switchedToRaProfileUuid);
    }

    @Test
    void leavesAProfileMovedToTheRaProfileAfterTheLock_whenTheRaProfileIsDeleted() {
        // given
        AcmeProfile movedAfterTheLock = saveAcmeProfile("movedAfterTheLock");
        Runnable lockAsAnEditDoes = () -> acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
        Runnable moveAnotherProfileToTheRaProfile = () -> jdbcTemplate
                .update("UPDATE acme_profile SET ra_profile_uuid = ? WHERE uuid = ?", defaultRaProfile.getUuid(),
                        movedAfterTheLock.getUuid());

        // when
        Future<Object> deleted = lockContention
                .callBlockedBy(lockAsAnEditDoes, Executors.callable(asAdministrator(this::deleteTheDefaultRaProfile)),
                        moveAnotherProfileToTheRaProfile);
        ThrowingCallable awaitDelete = () -> deleted.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitDelete)
                .rootCause()
                .hasMessageContaining("violates foreign key constraint")
                .hasMessageContaining("on table \"acme_profile\"");
        assertThat(jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM acme_profile WHERE uuid = ?", UUID.class,
                        movedAfterTheLock.getUuid()))
                .isEqualTo(defaultRaProfile.getUuid());
    }

    @Test
    void locksTheAcmeProfilesBeforeAnyRaProfile_whenRaProfilesAreDeletedInBulk() throws Exception {
        // given
        List<RaProfile> inDeletionOrder = Stream
                .of(defaultRaProfile, saveRaProfile("otherRaProfile"))
                .sorted(Comparator.comparing(RaProfile::getUuid))
                .toList();
        RaProfile deletedFirst = inDeletionOrder.getFirst();
        switchTheDefaultRaProfileTo(inDeletionOrder.getLast().getUuid()).run();
        Runnable lockAsAForceDeleteDoes = () -> acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
        Runnable lockTheRaProfileDeletedFirstWithoutWaiting = () -> jdbcTemplate
                .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR UPDATE NOWAIT", deletedFirst.getUuid());
        List<SecuredUUID> deletedRaProfiles = inDeletionOrder.stream().map(RaProfile::getSecuredUuid).toList();

        // when
        Future<Object> deleted = lockContention
                .callBlockedBy(lockAsAForceDeleteDoes, Executors
                        .callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deletedRaProfiles))),
                        lockTheRaProfileDeletedFirstWithoutWaiting);

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM ra_profile WHERE uuid IN (?, ?)", Long.class,
                        inDeletionOrder.getFirst().getUuid(), inDeletionOrder.getLast().getUuid()))
                .isZero();
        assertThat(readStoredProfileRaProfileUuid()).isNull();
    }

    @Test
    void locksTheRaProfilesInUuidOrder_whenForceDeletedProfilesAreActivatedOnThemCrosswise() throws Exception {
        // given
        List<AcmeProfile> profilesInLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        List<RaProfile> raProfilesInLockOrder = sortByLockOrder(saveRaProfile("firstRaProfile"),
                saveRaProfile("secondRaProfile"));
        RaProfile lockedFirst = raProfilesInLockOrder.getFirst();
        RaProfile lockedLast = raProfilesInLockOrder.getLast();
        moveTheRaProfileTo(lockedLast, profilesInLockOrder.getFirst());
        moveTheRaProfileTo(lockedFirst, profilesInLockOrder.getLast());
        List<SecuredUUID> forceDeleted = profilesInLockOrder.stream().map(AcmeProfile::getSecuredUuid).toList();

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockTheRow("ra_profile", lockedFirst.getUuid()),
                        callAsAdministrator(() -> acmeProfileService.bulkForceRemoveACMEProfiles(forceDeleted)),
                        lockWithoutWaiting("ra_profile", lockedLast.getUuid()));

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures).isEmpty();
        assertThat(countStoredProfiles(forceDeleted)).isZero();
        assertThat(readStoredAcmeProfileUuidOf(lockedFirst)).isNull();
        assertThat(readStoredAcmeProfileUuidOf(lockedLast)).isNull();
    }

    @Test
    void deletesNoProfile_untilTheForceDeleteHoldsTheRaProfilesOfAll() throws Exception {
        // given
        List<AcmeProfile> profilesInLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        AcmeProfile deletedFirst = profilesInLockOrder.getFirst();
        RaProfile raProfileOfTheLast = saveRaProfileUsing("raProfileOfTheLast", profilesInLockOrder.getLast());
        Runnable checkTheProfileAsAForeignKeyCheckDoes = () -> jdbcTemplate
                .queryForList("SELECT uuid FROM acme_profile WHERE uuid = ? FOR KEY SHARE NOWAIT",
                        deletedFirst.getUuid());
        List<SecuredUUID> forceDeleted = profilesInLockOrder.stream().map(AcmeProfile::getSecuredUuid).toList();

        // when
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(lockTheRow("ra_profile", raProfileOfTheLast.getUuid()),
                        callAsAdministrator(() -> acmeProfileService.bulkForceRemoveACMEProfiles(forceDeleted)),
                        checkTheProfileAsAForeignKeyCheckDoes);

        // then
        List<BulkActionMessageDto> failures = deleted.get(30, TimeUnit.SECONDS);
        assertThat(failures).isEmpty();
        assertThat(countStoredProfiles(forceDeleted)).isZero();
        assertThat(readStoredAcmeProfileUuidOf(raProfileOfTheLast)).isNull();
    }

    @Test
    void locksTheAccountsInUuidOrder_whenRaProfilesAreDeletedInBulk() throws Exception {
        // given
        List<RaProfile> raProfilesInLockOrder = sortByLockOrder(saveRaProfile("firstRaProfile"),
                saveRaProfile("secondRaProfile"));
        List<AcmeAccount> accountsInLockOrder = sortByLockOrder(
                saveAccount("firstAccount", acmeProfile, raProfilesInLockOrder.getLast()),
                saveAccount("secondAccount", acmeProfile, raProfilesInLockOrder.getFirst()));
        AcmeAccount lockedFirst = accountsInLockOrder.getFirst();
        AcmeAccount lockedLast = accountsInLockOrder.getLast();
        List<SecuredUUID> deletedRaProfiles = raProfilesInLockOrder.stream().map(RaProfile::getSecuredUuid).toList();

        // when
        Future<Object> deleted = lockContention
                .callBlockedBy(writeAsABulkAccountChangeDoes(lockedFirst), Executors
                        .callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deletedRaProfiles))),
                        lockAndDeleteWithoutWaiting(lockedLast, lockedFirst));

        // then
        deleted.get(30, TimeUnit.SECONDS);
        assertThat(countStoredRaProfiles(raProfilesInLockOrder)).isZero();
    }

    @Test
    void locksTheAccountsInUuidOrder_whenAcmeProfilesAreDeletedInBulk() throws Exception {
        // given
        List<AcmeProfile> profilesInLockOrder = sortByLockOrder(acmeProfile, saveAcmeProfile("secondAcmeProfile"));
        List<AcmeAccount> accountsInLockOrder = sortByLockOrder(
                saveAccount("firstAccount", profilesInLockOrder.getLast(), defaultRaProfile),
                saveAccount("secondAccount", profilesInLockOrder.getFirst(), defaultRaProfile));
        AcmeAccount lockedFirst = accountsInLockOrder.getFirst();
        AcmeAccount lockedLast = accountsInLockOrder.getLast();
        List<SecuredUUID> deleted = profilesInLockOrder.stream().map(AcmeProfile::getSecuredUuid).toList();

        // when
        Future<List<BulkActionMessageDto>> deletion = lockContention
                .callBlockedBy(writeAsABulkAccountChangeDoes(lockedFirst),
                        callAsAdministrator(() -> acmeProfileService.bulkDeleteAcmeProfile(deleted)),
                        lockAndDeleteWithoutWaiting(lockedLast, lockedFirst));

        // then
        List<BulkActionMessageDto> failures = deletion.get(30, TimeUnit.SECONDS);
        assertThat(failures).isEmpty();
        assertThat(countStoredProfiles(deleted)).isZero();
    }

    @ParameterizedTest
    @MethodSource("bulkAccountChanges")
    void writesTheAccountsInUuidOrder_whenAnAdministratorChangesThemInBulk(
            BiConsumer<AcmeAccountExternalService, List<SecuredUUID>> bulkChange) throws Exception {
        // given
        List<AcmeAccount> accountsInLockOrder = sortByLockOrder(
                saveAccount("firstAccount", acmeProfile, defaultRaProfile),
                saveAccount("secondAccount", acmeProfile, defaultRaProfile));
        AcmeAccount lockedFirst = accountsInLockOrder.getFirst();
        AcmeAccount lockedLast = accountsInLockOrder.getLast();
        List<SecuredUUID> changedInReverse = List.of(lockedLast.getSecuredUuid(), lockedFirst.getSecuredUuid());

        // when
        Future<Object> changed = lockContention
                .callBlockedBy(lockTheRow("acme_account", lockedFirst.getUuid()), Executors
                        .callable(asAdministrator(() -> bulkChange.accept(acmeAccountService, changedInReverse))),
                        lockWithoutWaiting("acme_account", lockedLast.getUuid()));

        // then
        changed.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_account WHERE acme_profile_uuid = ? AND is_enabled",
                        Long.class, acmeProfile.getUuid()))
                .isZero();
    }

    @Test
    void writesTheRaProfilesInUuidOrder_whenTheyAreDisabledInBulk() throws Exception {
        // given
        List<RaProfile> inLockOrder = sortByLockOrder(saveRaProfile("firstRaProfile"),
                saveRaProfile("secondRaProfile"));
        RaProfile lockedFirst = inLockOrder.getFirst();
        RaProfile lockedLast = inLockOrder.getLast();
        List<SecuredUUID> disabledInReverse = List.of(lockedLast.getSecuredUuid(), lockedFirst.getSecuredUuid());

        // when
        Future<Object> disabled = lockContention
                .callBlockedBy(lockTheRow("ra_profile", lockedFirst.getUuid()), Executors
                        .callable(asAdministrator(() -> raProfileService.bulkDisableRaProfile(disabledInReverse))),
                        lockWithoutWaiting("ra_profile", lockedLast.getUuid()));

        // then
        disabled.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM ra_profile WHERE uuid IN (?, ?) AND enabled", Long.class,
                        lockedFirst.getUuid(), lockedLast.getUuid()))
                .isZero();
    }

    @Test
    void keepsNewAccountsOffTheRaProfile_onceItsDeletionLocksItsAccounts() throws Exception {
        // given
        RaProfile deletedRaProfile = saveRaProfile("deletedRaProfile");
        AcmeAccount accountOfTheDeleted = saveAccount("accountOfTheDeleted", acmeProfile, deletedRaProfile);
        AtomicBoolean accountAddableMeanwhile = new AtomicBoolean();
        Runnable addAnAccountAsANewAccountDoes = () -> {
            accountAddableMeanwhile.set(canLockWithoutWaiting(deletedRaProfile, "FOR SHARE"));
            jdbcTemplate.update("DELETE FROM acme_account WHERE uuid = ?", accountOfTheDeleted.getUuid());
        };
        List<SecuredUUID> deleted = List.of(deletedRaProfile.getSecuredUuid());

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(writeAsABulkAccountChangeDoes(accountOfTheDeleted),
                        Executors.callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deleted))),
                        addAnAccountAsANewAccountDoes);

        // then
        deletion.get(30, TimeUnit.SECONDS);
        assertThat(accountAddableMeanwhile).isFalse();
        assertThat(countStoredRaProfiles(List.of(deletedRaProfile))).isZero();
    }

    @Test
    void leavesTheRaProfileReferable_whileItsDeletionWaitsForACertificate() throws Exception {
        // given
        RaProfile deletedRaProfile = saveRaProfile("deletedRaProfile");
        Certificate certificateOfTheDeleted = saveCertificateOn(deletedRaProfile);
        Runnable holdTheCertificateAsAMoveDoes = () -> jdbcTemplate
                .update("UPDATE certificate SET archived = archived WHERE uuid = ?", certificateOfTheDeleted.getUuid());
        AtomicBoolean referableMeanwhile = new AtomicBoolean();
        List<SecuredUUID> deleted = List.of(deletedRaProfile.getSecuredUuid());

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(holdTheCertificateAsAMoveDoes,
                        Executors.callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deleted))),
                        () -> referableMeanwhile.set(canLockWithoutWaiting(deletedRaProfile, "FOR KEY SHARE")));

        // then
        deletion.get(30, TimeUnit.SECONDS);
        assertThat(referableMeanwhile).isTrue();
        assertThat(countStoredRaProfiles(List.of(deletedRaProfile))).isZero();
    }

    @Test
    void keepsTheMoveOfACertificate_thatLeavesTheRaProfileWhileItsDeletionWaits() throws Exception {
        // given
        RaProfile deletedRaProfile = saveRaProfile("deletedRaProfile");
        RaProfile movedTo = saveRaProfile("movedToRaProfile");
        Certificate movedAway = saveCertificateOn(deletedRaProfile);
        Runnable moveItAway = () -> jdbcTemplate
                .update("UPDATE certificate SET ra_profile_uuid = ? WHERE uuid = ?", movedTo.getUuid(),
                        movedAway.getUuid());
        List<SecuredUUID> deleted = List.of(deletedRaProfile.getSecuredUuid());

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(moveItAway,
                        Executors.callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deleted))));

        // then
        deletion.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM certificate WHERE uuid = ?", UUID.class,
                        movedAway.getUuid()))
                .isEqualTo(movedTo.getUuid());
    }

    @Test
    void locksTheCertificatesOfAllRaProfilesInUuidOrder_whenTheyAreDeletedInBulk() throws Exception {
        // given
        List<RaProfile> inDeletionOrder = sortByJavaUuidOrder(saveRaProfile("firstRaProfile"),
                saveRaProfile("secondRaProfile"));
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveCertificateOn(inDeletionOrder.getFirst(), lockedLast);
        saveCertificateOn(inDeletionOrder.getLast(), lockedFirst);
        List<SecuredUUID> deleted = inDeletionOrder.stream().map(RaProfile::getSecuredUuid).toList();

        // when
        Future<Object> deletion = lockContention
                .callBlockedBy(lockTheRow("certificate", lockedFirst),
                        Executors.callable(asAdministrator(() -> raProfileService.bulkDeleteRaProfile(deleted))),
                        lockWithoutWaiting("certificate", lockedLast));

        // then
        deletion.get(30, TimeUnit.SECONDS);
        assertThat(countStoredRaProfiles(inDeletionOrder)).isZero();
    }

    @Test
    void movesTheDefaultAccountsInUuidOrder_whenTheDefaultRaProfileIsSaved() throws Exception {
        // given
        UUID lockedFirst = UUID.fromString("10000000-0000-0000-0000-000000000001");
        UUID lockedLast = UUID.fromString("90000000-0000-0000-0000-000000000002");
        saveDefaultAccount(lockedLast);
        saveDefaultAccount(lockedFirst);

        // when
        Future<Object> saved = lockContention
                .callBlockedBy(lockTheRow("acme_account", lockedFirst),
                        Executors.callable(asAdministrator(this::saveTheDefaultRaProfileItWasRead)),
                        lockWithoutWaiting("acme_account", lockedLast));

        // then
        saved.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_account WHERE acme_profile_uuid = ? AND ra_profile_uuid = ?",
                        Long.class, acmeProfile.getUuid(), defaultRaProfile.getUuid()))
                .isEqualTo(2);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private RaProfile saveRaProfile(String name) {
        RaProfile raProfile = new RaProfile();
        raProfile.setName(name);
        raProfile.setEnabled(true);
        return raProfileRepository.save(raProfile);
    }

    private RaProfile saveRaProfileUsing(String name, AcmeProfile usedAcmeProfile) {
        RaProfile raProfile = saveRaProfile(name);
        raProfile.setAcmeProfile(usedAcmeProfile);
        return raProfileRepository.save(raProfile);
    }

    private AcmeProfile saveAcmeProfile(String name) {
        AcmeProfile saved = new AcmeProfile();
        saved.setName(name);
        saved.setEnabled(true);
        saved.setDisableNewOrders(false);
        return acmeProfileRepository.save(saved);
    }

    /** The edit clears the data attributes the profile kept for the connector of the RA profile it removes. */
    private void attachAuthorityToTheDefaultRaProfile() {
        Connector connector = aConnector().withGeneratedUuid().withVersion(ConnectorVersion.V1).build();
        connectorRepository.save(connector);
        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setConnectorUuid(connector.getUuid());
        authorityInstanceReferenceRepository.save(authority);
        defaultRaProfile.setAuthorityInstanceReference(authority);
        raProfileRepository.save(defaultRaProfile);
    }

    private AcmeAccount createDefaultAccount(RaProfile raProfile) {
        AcmeAccount account = new AcmeAccount();
        account.setAccountId("defaultAccount");
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(acmeProfile);
        account.setRaProfile(raProfile);
        account.setDefaultRaProfile(true);
        return account;
    }

    /** Stored in the order given, which is the order a scan of the table meets them in. */
    private void saveDefaultAccount(UUID uuid) {
        AcmeAccount account = createDefaultAccount(defaultRaProfile);
        account.setUuid(uuid);
        account.setAccountId("defaultAccount-" + uuid);
        acmeAccountRepository.save(account);
    }

    private void saveTheDefaultRaProfileItWasRead() {
        try {
            acmeProfileService.updateRaProfile(acmeProfile.getSecuredUuid(), defaultRaProfile.getUuid().toString());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void removeTheDefaultRaProfile() {
        try {
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), new AcmeProfileEditRequestDto());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void deleteTheProfile() {
        try {
            acmeProfileService.deleteAcmeProfile(acmeProfile.getSecuredUuid());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void enableTheProfile() {
        try {
            acmeProfileService.enableAcmeProfile(acmeProfile.getSecuredUuid());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void deleteTheDefaultRaProfile() {
        try {
            raProfileService.deleteRaProfile(defaultRaProfile.getSecuredUuid());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private Runnable switchTheDefaultRaProfileTo(UUID raProfileUuid) {
        return () -> jdbcTemplate
                .update("UPDATE acme_profile SET ra_profile_uuid = ? WHERE uuid = ?", raProfileUuid,
                        acmeProfile.getUuid());
    }

    private long countStoredEnabledProfiles(List<SecuredUUID> acmeProfileUuids) {
        return acmeProfileUuids
                .stream()
                .map(uuid -> jdbcTemplate
                        .queryForObject("SELECT count(*) FROM acme_profile WHERE uuid = ? AND is_enabled", Long.class,
                                uuid.getValue()))
                .mapToLong(Long::longValue)
                .sum();
    }

    private static Comment commentOn(AcmeProfile acmeProfile) {
        Comment comment = new Comment();
        comment.setResource(Resource.ACME_PROFILE);
        comment.setObjectUuid(acmeProfile.getUuid());
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("administrator");
        comment.setBody("Kept until the profile is deleted");
        return comment;
    }

    private UUID readStoredProfileRaProfileUuid() {
        return jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM acme_profile WHERE uuid = ?", UUID.class,
                        acmeProfile.getUuid());
    }

    private UUID readStoredDefaultAccountRaProfileUuid() {
        return jdbcTemplate
                .queryForObject("SELECT ra_profile_uuid FROM acme_account WHERE acme_profile_uuid = ?", UUID.class,
                        acmeProfile.getUuid());
    }

    /** As the deletions lock them, which a race must follow to reach the row they lock last. */
    /** In the order a bulk deletion goes through RA profiles, which is not the order PostgreSQL sorts UUIDs in. */
    private static List<RaProfile> sortByJavaUuidOrder(RaProfile... raProfiles) {
        return Stream.of(raProfiles).sorted(Comparator.comparing(RaProfile::getUuid)).toList();
    }

    @SafeVarargs
    private static <T extends UniquelyIdentifiedObject> List<T> sortByLockOrder(T... rows) {
        return Stream.of(rows).sorted(Comparator.comparing(row -> row.getUuid().toString())).toList();
    }

    private AcmeAccount saveAccount(String accountId, AcmeProfile ofProfile, RaProfile raProfile) {
        AcmeAccount account = new AcmeAccount();
        account.setAccountId(accountId);
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(ofProfile);
        account.setRaProfile(raProfile);
        return acmeAccountRepository.save(account);
    }

    private Runnable lockTheRow(String table, UUID uuid) {
        return () -> jdbcTemplate.queryForList("SELECT uuid FROM " + table + " WHERE uuid = ? FOR UPDATE", uuid);
    }

    private Runnable lockWithoutWaiting(String table, UUID uuid) {
        return () -> jdbcTemplate.queryForList("SELECT uuid FROM " + table + " WHERE uuid = ? FOR UPDATE NOWAIT", uuid);
    }

    private Runnable writeAsABulkAccountChangeDoes(AcmeAccount account) {
        return () -> jdbcTemplate
                .update("UPDATE acme_account SET is_enabled = false WHERE uuid = ?", account.getUuid());
    }

    /**
     * The test schema has no cascade from the profiles to their accounts, so the lock holder deletes them as the
     * database would once the deletion goes on.
     */
    private Runnable lockAndDeleteWithoutWaiting(AcmeAccount notLockedYet, AcmeAccount lockedAlready) {
        return () -> {
            lockWithoutWaiting("acme_account", notLockedYet.getUuid()).run();
            jdbcTemplate
                    .update("DELETE FROM acme_account WHERE uuid IN (?, ?)", notLockedYet.getUuid(),
                            lockedAlready.getUuid());
        };
    }

    /**
     * Whether another transaction could lock the RA profile at once: for key share, as a foreign key to it does, or for
     * share, as adding an ACME account to it does.
     */
    private boolean canLockWithoutWaiting(RaProfile raProfile, String lockClause) {
        TransactionTemplate another = new TransactionTemplate(transactionManager);
        another.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        try {
            another
                    .executeWithoutResult(status -> jdbcTemplate
                            .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? " + lockClause + " NOWAIT",
                                    raProfile.getUuid()));
            return true;
        } catch (DataAccessException e) {
            if (e.getMostSpecificCause() instanceof SQLException sqlException
                    && LOCK_NOT_AVAILABLE.equals(sqlException.getSQLState())) {
                return false;
            }
            throw e;
        }
    }

    private Certificate saveCertificateOn(RaProfile raProfile) {
        return saveCertificateOn(raProfile, UUID.randomUUID());
    }

    /** Stored in the order called, which is the order a scan of the table meets them in. */
    private Certificate saveCertificateOn(RaProfile raProfile, UUID uuid) {
        Certificate certificate = aCertificate().withUuid(uuid).build();
        certificate.setRaProfile(raProfile);
        return saveCertificate(certificate);
    }

    private Certificate saveCertificate(Certificate certificate) {
        certificate.setCertificateContent(certificateContentRepository.save(new CertificateContent()));
        return certificateRepository.save(certificate);
    }

    private long countStoredRaProfiles(List<RaProfile> raProfiles) {
        return raProfiles
                .stream()
                .map(raProfile -> jdbcTemplate
                        .queryForObject("SELECT count(*) FROM ra_profile WHERE uuid = ?", Long.class,
                                raProfile.getUuid()))
                .mapToLong(Long::longValue)
                .sum();
    }

    private static Stream<Arguments> bulkAccountChanges() {
        BiConsumer<AcmeAccountExternalService, List<SecuredUUID>> disable = AcmeAccountExternalService::bulkDisableAccount;
        BiConsumer<AcmeAccountExternalService, List<SecuredUUID>> revoke = AcmeAccountExternalService::bulkRevokeAccount;
        return Stream.of(Arguments.of(named("disable", disable)), Arguments.of(named("revoke", revoke)));
    }

    private Runnable lockAsAnActivationDoes(RaProfile activatedRaProfile) {
        return () -> {
            acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
            raProfileRepository.findWithLockByUuid(activatedRaProfile.getUuid());
        };
    }

    private void moveTheRaProfileTo(RaProfile raProfile, AcmeProfile movedTo) {
        jdbcTemplate
                .update("UPDATE ra_profile SET acme_profile_uuid = ? WHERE uuid = ?", movedTo.getUuid(),
                        raProfile.getUuid());
    }

    private long countStoredProfiles(List<SecuredUUID> acmeProfileUuids) {
        return acmeProfileUuids
                .stream()
                .map(uuid -> jdbcTemplate
                        .queryForObject("SELECT count(*) FROM acme_profile WHERE uuid = ?", Long.class,
                                uuid.getValue()))
                .mapToLong(Long::longValue)
                .sum();
    }

    private UUID readStoredAcmeProfileUuidOf(RaProfile raProfile) {
        return jdbcTemplate
                .queryForObject("SELECT acme_profile_uuid FROM ra_profile WHERE uuid = ?", UUID.class,
                        raProfile.getUuid());
    }

    private static Runnable asAdministrator(Runnable runnable) {
        return DelegatingSecurityContextRunnable.create(runnable, SecurityContextHolder.getContext());
    }

    private static <T> Callable<T> callAsAdministrator(Callable<T> callable) {
        return DelegatingSecurityContextCallable.create(callable, SecurityContextHolder.getContext());
    }
}
