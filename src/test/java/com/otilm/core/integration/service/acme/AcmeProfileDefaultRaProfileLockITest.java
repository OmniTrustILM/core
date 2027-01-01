package com.otilm.core.integration.service.acme;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeProfileEditRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.concurrent.DelegatingSecurityContextRunnable;
import org.springframework.security.core.context.SecurityContextHolder;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What an administrator's change or deletion of an ACME profile leaves behind when it races another transaction on the
 * same profile. Each race holds the other transaction open until the administrator's call waits for it, so the call
 * commits after it.
 */
class AcmeProfileDefaultRaProfileLockITest extends BaseSpringBootTest {

    @Autowired
    private AcmeProfileExternalService acmeProfileService;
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

    /** As the deletions lock them, which a race must follow to reach the profile they lock last. */
    private static List<AcmeProfile> sortByLockOrder(AcmeProfile... acmeProfiles) {
        return Stream.of(acmeProfiles).sorted(Comparator.comparing(profile -> profile.getUuid().toString())).toList();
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
