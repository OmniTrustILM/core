package com.otilm.core.integration.service.acme;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AcmeProblemDocumentException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.core.acme.Account;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.acme.AcmeExternalService;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.concurrent.DelegatingSecurityContextRunnable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Which RA profile an account created by newAccount is bound to when an administrator changes the ACME profile's RA
 * profiles while the request runs. Each race holds the profile edit open until newAccount waits for the ACME profile's
 * row lock, so the edit commits after newAccount read the profile and before it writes the account.
 */
class AcmeNewAccountRaProfileITest extends BaseSpringBootTest {

    private static final String ACME_PROFILE_NAME = "switchedAcmeProfile";
    private static final String RA_PROFILE_NAME = "acmeUrlRaProfile";

    @Autowired
    private AcmeExternalService acmeService;
    @Autowired
    private AcmeProfileExternalService acmeProfileService;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private AcmeAccountRepository acmeAccountRepository;
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final ObjectMapper objectMapper = new ObjectMapper();

    private AcmeProfile acmeProfile;
    private RaProfile defaultRaProfile;
    private RaProfile switchedToRaProfile;
    private RaProfile urlRaProfile;
    private KeyPair accountKeyPair;

    @BeforeEach
    void createAcmeProfileWithItsRaProfiles() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        accountKeyPair = generator.generateKeyPair();

        defaultRaProfile = saveRaProfile("defaultRaProfile");
        switchedToRaProfile = saveRaProfile("switchedToRaProfile");

        acmeProfile = new AcmeProfile();
        acmeProfile.setName(ACME_PROFILE_NAME);
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(defaultRaProfile);
        acmeProfileRepository.save(acmeProfile);

        urlRaProfile = saveRaProfile(RA_PROFILE_NAME);
        urlRaProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(urlRaProfile);
    }

    @Test
    void bindsTheAccountToTheNewDefaultRaProfile_whenTheDefaultIsSwitchedWhileTheAccountIsCreated() throws Exception {
        // given
        Runnable switchDefaultRaProfile = asAdministrator(() -> switchDefaultRaProfileTo(switchedToRaProfile));

        // when
        Future<ResponseEntity<Account>> created = lockContention
                .callBlockedBy(switchDefaultRaProfile, callAsAdministrator(this::newAccountThroughAcmeProfileUrl));

        // then
        assertThat(created.get(30, TimeUnit.SECONDS).getStatusCode().value()).isEqualTo(201);
        AcmeAccount stored = storedAccount();
        assertThat(stored.getRaProfileUuid()).isEqualTo(switchedToRaProfile.getUuid());
        assertThat(stored.isDefaultRaProfile()).isTrue();
    }

    @Test
    void refusesTheAccount_whenTheDefaultRaProfileIsRemovedWhileTheAccountIsCreated() {
        // given
        Runnable removeDefaultRaProfile = () -> jdbcTemplate
                .update("UPDATE acme_profile SET ra_profile_uuid = NULL WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<ResponseEntity<Account>> created = lockContention
                .callBlockedBy(removeDefaultRaProfile, callAsAdministrator(this::newAccountThroughAcmeProfileUrl));
        ThrowingCallable awaitCreation = () -> created.get(30, TimeUnit.SECONDS);

        // then
        assertRefusedAsMalformed(awaitCreation);
        assertThat(acmeAccountRepository.findAll()).isEmpty();
    }

    @Test
    void movesTheAccountToTheNewDefaultRaProfile_whenTheDefaultIsSwitchedWhileTheAccountIsInserted() throws Exception {
        // given
        Runnable insertDefaultAccountUnderProfileLock = () -> {
            acmeProfileRepository.findAndLockByUuid(acmeProfile.getUuid());
            acmeAccountRepository.saveAndFlush(defaultAccountOf(defaultRaProfile));
        };

        // when
        Future<?> switched = lockContention
                .runBlockedBy(insertDefaultAccountUnderProfileLock,
                        asAdministrator(() -> switchDefaultRaProfileTo(switchedToRaProfile)));

        // then
        switched.get(30, TimeUnit.SECONDS);
        assertThat(storedAccount().getRaProfileUuid()).isEqualTo(switchedToRaProfile.getUuid());
    }

    @Test
    void bindsTheAccountToTheRaProfileOfTheUrl_whenTheDefaultIsSwitchedWhileTheAccountIsCreated() throws Exception {
        // given
        Runnable switchDefaultRaProfile = asAdministrator(() -> switchDefaultRaProfileTo(switchedToRaProfile));

        // when
        Future<ResponseEntity<Account>> created = lockContention
                .callBlockedBy(switchDefaultRaProfile, callAsAdministrator(this::newAccountThroughRaProfileUrl));

        // then
        assertThat(created.get(30, TimeUnit.SECONDS).getStatusCode().value()).isEqualTo(201);
        AcmeAccount stored = storedAccount();
        assertThat(stored.getRaProfileUuid()).isEqualTo(urlRaProfile.getUuid());
        assertThat(stored.isDefaultRaProfile()).isFalse();
    }

    @Test
    void refusesTheAccount_whenTheRaProfileOfTheUrlLeavesTheAcmeProfileWhileTheAccountIsCreated() {
        // given
        Runnable detachUrlRaProfileUnderProfileLock = () -> {
            jdbcTemplate.queryForList("SELECT uuid FROM acme_profile WHERE uuid = ? FOR UPDATE", acmeProfile.getUuid());
            jdbcTemplate
                    .update("UPDATE ra_profile SET acme_profile_uuid = NULL WHERE uuid = ?", urlRaProfile.getUuid());
        };

        // when
        Future<ResponseEntity<Account>> created = lockContention
                .callBlockedBy(detachUrlRaProfileUnderProfileLock,
                        callAsAdministrator(this::newAccountThroughRaProfileUrl));
        ThrowingCallable awaitCreation = () -> created.get(30, TimeUnit.SECONDS);

        // then
        assertRefusedAsMalformed(awaitCreation);
        assertThat(acmeAccountRepository.findAll()).isEmpty();
    }

    @Test
    void refusesTheAccount_whenTheRaProfileOfTheUrlIsDeletedWhileTheAccountIsCreated() {
        // given
        Runnable deleteUrlRaProfileAsADeletionDoes = () -> {
            jdbcTemplate
                    .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR NO KEY UPDATE",
                            urlRaProfile.getUuid());
            jdbcTemplate.update("DELETE FROM ra_profile WHERE uuid = ?", urlRaProfile.getUuid());
        };

        // when
        Future<ResponseEntity<Account>> created = lockContention
                .callBlockedBy(deleteUrlRaProfileAsADeletionDoes,
                        callAsAdministrator(this::newAccountThroughRaProfileUrl));
        ThrowingCallable awaitCreation = () -> created.get(30, TimeUnit.SECONDS);

        // then
        assertRefusedAsMalformed(awaitCreation);
        assertThat(acmeAccountRepository.findAll()).isEmpty();
    }

    @Test
    void refusesTheSwitch_whenTheNewDefaultRaProfileIsDeletedWhileTheSwitchWaits() {
        // given
        Runnable deleteTheNewDefaultAsADeletionDoes = () -> {
            jdbcTemplate
                    .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR NO KEY UPDATE",
                            switchedToRaProfile.getUuid());
            jdbcTemplate.update("DELETE FROM ra_profile WHERE uuid = ?", switchedToRaProfile.getUuid());
        };
        Callable<Object> switchTheDefault = Executors
                .callable(asAdministrator(() -> switchDefaultRaProfileTo(switchedToRaProfile)));

        // when
        Future<Object> switched = lockContention.callBlockedBy(deleteTheNewDefaultAsADeletionDoes, switchTheDefault);
        ThrowingCallable awaitTheSwitch = () -> switched.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitTheSwitch).rootCause().isInstanceOf(NotFoundException.class);
        assertThat(acmeProfileRepository.findByUuid(acmeProfile.getSecuredUuid()).orElseThrow().getRaProfileUuid())
                .isEqualTo(defaultRaProfile.getUuid());
    }

    @Test
    void refusesTheSwitch_whenTheAuthorityOfTheNewDefaultChangesWhileTheSwitchWaits() {
        // given
        Connector connector = connectorRepository
                .save(aConnector().withGeneratedUuid().withVersion(ConnectorVersion.V1).build());
        AuthorityInstanceReference anotherAuthority = new AuthorityInstanceReference();
        anotherAuthority.setConnectorUuid(connector.getUuid());
        authorityInstanceReferenceRepository.save(anotherAuthority);
        Runnable moveItToAnotherAuthority = () -> jdbcTemplate
                .update("UPDATE ra_profile SET authority_instance_ref_uuid = ? WHERE uuid = ?",
                        anotherAuthority.getUuid(), switchedToRaProfile.getUuid());
        Callable<Object> switchTheDefault = Executors
                .callable(asAdministrator(() -> switchDefaultRaProfileTo(switchedToRaProfile)));

        // when
        Future<Object> switched = lockContention.callBlockedBy(moveItToAnotherAuthority, switchTheDefault);
        ThrowingCallable awaitTheSwitch = () -> switched.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitTheSwitch).rootCause().isInstanceOf(ValidationException.class);
        assertThat(acmeProfileRepository.findByUuid(acmeProfile.getSecuredUuid()).orElseThrow().getRaProfileUuid())
                .isEqualTo(defaultRaProfile.getUuid());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private RaProfile saveRaProfile(String name) {
        RaProfile raProfile = new RaProfile();
        raProfile.setName(name);
        raProfile.setEnabled(true);
        return raProfileRepository.save(raProfile);
    }

    private void switchDefaultRaProfileTo(RaProfile raProfile) {
        try {
            acmeProfileService.updateRaProfile(acmeProfile.getSecuredUuid(), raProfile.getUuid().toString());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private AcmeAccount defaultAccountOf(RaProfile raProfile) {
        AcmeAccount account = new AcmeAccount();
        account.setAccountId("insertedUnderLock");
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(acmeProfile);
        account.setRaProfile(raProfile);
        account.setDefaultRaProfile(true);
        return account;
    }

    private ResponseEntity<Account> newAccountThroughAcmeProfileUrl() throws Exception {
        String path = "/acme/" + ACME_PROFILE_NAME + "/new-account";
        return acmeService.newAccount(ACME_PROFILE_NAME, newAccountJws(path), URI.create(path), false);
    }

    private ResponseEntity<Account> newAccountThroughRaProfileUrl() throws Exception {
        String path = "/acme/raProfile/" + RA_PROFILE_NAME + "/new-account";
        return acmeService.newAccount(RA_PROFILE_NAME, newAccountJws(path), URI.create(path), true);
    }

    private String newAccountJws(String path) throws Exception {
        Map<String, Object> payload = Map.of("termsOfServiceAgreed", true, "contact", List.of("mailto:a@example.com"));
        return AcmeTestUtil
                .createJwsRequest(objectMapper, accountKeyPair, acmeNonceRepository, payload, path, null,
                        ACME_PROFILE_NAME);
    }

    private AcmeAccount storedAccount() {
        List<AcmeAccount> accounts = acmeAccountRepository.findAll();
        assertThat(accounts).hasSize(1);
        return accounts.getFirst();
    }

    private static void assertRefusedAsMalformed(ThrowingCallable call) {
        assertThatThrownBy(call)
                .isInstanceOf(ExecutionException.class)
                .cause()
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, e -> {
                    assertThat(e.getHttpStatusCode()).isEqualTo(400);
                    assertThat(e.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
                });
    }

    private static Runnable asAdministrator(Runnable runnable) {
        return DelegatingSecurityContextRunnable.create(runnable, SecurityContextHolder.getContext());
    }

    /** newAccount builds its URLs from the current request, which the test thread has and the racing thread lacks. */
    private static <T> Callable<T> callAsAdministrator(Callable<T> callable) {
        RequestAttributes request = RequestContextHolder.currentRequestAttributes();
        Callable<T> inRequest = () -> {
            RequestContextHolder.setRequestAttributes(request);
            try {
                return callable.call();
            } finally {
                RequestContextHolder.resetRequestAttributes();
            }
        };
        return DelegatingSecurityContextCallable.create(inRequest, SecurityContextHolder.getContext());
    }
}
