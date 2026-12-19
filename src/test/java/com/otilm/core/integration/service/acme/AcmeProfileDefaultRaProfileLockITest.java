package com.otilm.core.integration.service.acme;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeProfileEditRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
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
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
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

    // ── Helpers ───────────────────────────────────────────────────────────────

    private RaProfile saveRaProfile(String name) {
        RaProfile raProfile = new RaProfile();
        raProfile.setName(name);
        raProfile.setEnabled(true);
        return raProfileRepository.save(raProfile);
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

    private static Runnable asAdministrator(Runnable runnable) {
        return DelegatingSecurityContextRunnable.create(runnable, SecurityContextHolder.getContext());
    }
}
