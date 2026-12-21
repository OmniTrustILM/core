package com.otilm.core.integration.service.acme;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.raprofile.ActivateAcmeForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.RaProfileAcmeDetailResponseDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.WireMockResponseGate;
import com.otilm.core.util.builders.AuthorityFixtures;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The bulk delete of ACME profiles and the activation of ACME on an RA profile lock the same two kinds of rows: the
 * delete forces its targets off the RA profiles that point at them and then deletes them, and the activation points its
 * RA profile at an ACME profile, which the foreign key checks against the profile row. Taking the two kinds in opposite
 * orders deadlocks the two calls, so every one of them takes the ACME profile row before the RA profile row, and every
 * bulk call locks all its targets in UUID order before changing any of them. Six of the tests hold a row the raced call
 * must reach while it waits there: five probe without waiting that the call has not reached it yet, which fails when
 * the raced call locked out of order, and one commits a new association the delete must keep and refuse its item for.
 * The remaining test races the delete and the activation themselves and expects the one that loses the profile to fail
 * cleanly.
 */
class AcmeProfileDeleteActivationLockITest extends BaseSpringBootTest {

    // DELETED_LAST has its most significant bit set, so it sorts last in PostgreSQL's unsigned order but first in
    // Java's signed one: an accidental Java-order lock of the targets would be caught by the probes below. The RA
    // targets sort as RA_LAST after RA_FIRST in both orders, so the profile's default is always the later one.
    private static final UUID DELETED_FIRST = UUID.fromString("10000000-0000-0000-0000-000000000001");
    private static final UUID DELETED_LAST = UUID.fromString("F0000000-0000-0000-0000-000000000002");
    private static final UUID ACTIVATED = UUID.fromString("60000000-0000-0000-0000-000000000003");
    private static final UUID DEFAULTING = UUID.fromString("70000000-0000-0000-0000-000000000004");
    private static final UUID RA_FIRST = UUID.fromString("10000000-0000-0000-0000-000000000005");
    private static final UUID RA_LAST = UUID.fromString("50000000-0000-0000-0000-000000000006");
    private static final UUID DEFAULTED_LAST = UUID.fromString("F0000000-0000-0000-0000-000000000007");
    // A pair straddling the sign bit again: PostgreSQL locks ASSOCIATED_EARLIER first, Java's order would lock
    // ASSOCIATED_LATER first — and Hibernate orders its update batch the Java way.
    private static final UUID RA_ASSOCIATED_EARLIER = UUID.fromString("70000000-0000-0000-0000-000000000008");
    private static final UUID RA_ASSOCIATED_LATER = UUID.fromString("F0000000-0000-0000-0000-000000000009");
    // A race pair: the delete waits for RACE_TARGET_FIRST while the lock holder commits an association to it, which
    // the delete's preflight never authorized. RACE_TARGET_FIRST sorts before RACE_TARGET_LAST in both orders.
    private static final UUID RACE_TARGET_FIRST = UUID.fromString("20000000-0000-0000-0000-00000000000a");
    private static final UUID RACE_TARGET_LAST = UUID.fromString("30000000-0000-0000-0000-00000000000b");
    private static final UUID RACE_ASSOCIATED_RA = UUID.fromString("40000000-0000-0000-0000-00000000000c");
    private static final UUID RACE_LATE_RA = UUID.fromString("50000000-0000-0000-0000-00000000000d");
    private static final String CERTIFICATE_TYPES_PATH = "/v3/authorityProvider/authorities/certificateTypes";
    private static final String LOCK_PROFILE_ROW = "SELECT uuid FROM acme_profile WHERE uuid = ? FOR UPDATE";
    private static final String LOCK_RA_PROFILE_ROW = "SELECT uuid FROM ra_profile WHERE uuid = ? FOR UPDATE";
    private static final String LOCK_PROFILE_ROW_WITHOUT_WAITING = "SELECT uuid FROM acme_profile WHERE uuid = ? FOR UPDATE NOWAIT";
    private static final String LOCK_RA_PROFILE_ROW_WITHOUT_WAITING = "SELECT uuid FROM ra_profile WHERE uuid = ? FOR UPDATE NOWAIT";
    private static final String STORED_RA_PROFILE_ACME_UUID = "SELECT acme_profile_uuid FROM ra_profile WHERE uuid = ?";

    @Autowired
    private AcmeProfileExternalService acmeProfileService;
    @Autowired
    private RaProfileExternalService raProfileService;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final WireMockResponseGate responseGate = new WireMockResponseGate();
    private WireMockServer connectorServer;
    private AuthorityFixtures.Fixture authority;
    private AcmeProfile deletedFirst;
    private AcmeProfile deletedLast;
    private AcmeProfile activated;

    @BeforeEach
    void createProfilesAndARaProfileUnderAnAuthorityThatIssuesX509() {
        connectorServer = LoopbackWireMock.start(responseGate);
        WireMock.configureFor(LoopbackWireMock.HOST, connectorServer.port());
        authority = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), connectorServer);
        connectorServer
                .stubFor(post(urlEqualTo(CERTIFICATE_TYPES_PATH))
                        .willReturn(okJson("[{\"certificateType\":\"X.509\"}]")));
        for (String operation : List.of("issue", "revoke")) {
            connectorServer
                    .stubFor(post(urlEqualTo("/v3/authorityProvider/certificates/" + operation + "/attributes"))
                            .willReturn(okJson("[]")));
            connectorServer
                    .stubFor(
                            post(urlEqualTo("/v3/authorityProvider/certificates/" + operation + "/attributes/validate"))
                                    .willReturn(okJson("true")));
        }
        deletedFirst = saveAcmeProfile("deletedFirst", DELETED_FIRST);
        deletedLast = saveAcmeProfile("deletedLast", DELETED_LAST);
        activated = saveAcmeProfile("activated", ACTIVATED);
    }

    @AfterEach
    void stopConnector() {
        connectorServer.stop();
    }

    @Test
    void locksEveryTargetProfileBeforeTheRaProfiles_whenTheForceDeleteNamesThemBackwardsAndTheFirstIsHeld()
            throws Exception {
        // given — the RA profile points at the profile the delete visits first in the request's order only
        associateTheRaProfileWith(authority.raProfile(), deletedLast);

        // when — the delete waits for the profile held below it in UUID order, and while it waits neither the profile
        // ordered after the held one nor the RA profile row is locked yet: it locks every target, in UUID order and
        // not in the request's order, before any of them
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(() -> lockProfileRow(DELETED_FIRST), forceDelete(deletedLast, deletedFirst), () -> {
                    lockProfileRowWithoutWaiting(DELETED_LAST);
                    lockRaProfileRowWithoutWaiting(authority.raProfile().getUuid());
                });

        // then
        assertThat(deleted.get(30, TimeUnit.SECONDS)).isEmpty();
        assertThat(countStoredProfiles(DELETED_FIRST, DELETED_LAST)).isZero();
        assertThat(readStoredRaProfileAcmeUuid()).isNull();
    }

    @Test
    void waitsForTheAcmeProfileBeforeLockingTheRaProfileRow_whenTheActivationRacesAProfileLock() throws Exception {
        // given — the authority's RA profile is not activated for any profile yet, and the profile the activation
        // names exists

        // when — the activation waits for the held profile, and while it waits the RA profile row is locked without
        // waiting: it holds no RA profile row, because it locks the ACME profile before locking that row
        Future<RaProfileAcmeDetailResponseDto> activation = lockContention
                .callBlockedBy(() -> lockProfileRow(ACTIVATED), activateOnTheRaProfile(activated),
                        () -> lockRaProfileRowWithoutWaiting(authority.raProfile().getUuid()));

        // then
        assertThat(activation.get(30, TimeUnit.SECONDS)).isNotNull();
        assertThat(readStoredRaProfileAcmeUuid()).isEqualTo(ACTIVATED);
    }

    @Test
    void refusesTheActivationWithNotFound_whenItsProfileIsForceDeletedWhileTheConnectorAnswers() throws Exception {
        // given — the activation has read its ACME profile and waits for the connector, holding no row lock
        associateTheRaProfileWith(authority.raProfile(), deletedLast);
        CountDownLatch releaseConnector = responseGate.hold();
        try (ExecutorService activator = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<RaProfileAcmeDetailResponseDto> activation = activator.submit(activateOnTheRaProfile(activated));
            responseGate.awaitHeld();

            // when — the bulk force delete removes the profile the activation named, and its connector keeps answering
            List<BulkActionMessageDto> messages;
            try {
                messages = acmeProfileService
                        .bulkForceRemoveACMEProfiles(List.of(activated.getSecuredUuid(), deletedLast.getSecuredUuid()));
            } finally {
                releaseConnector.countDown();
            }
            ThrowingCallable awaitActivation = () -> activation.get(30, TimeUnit.SECONDS);

            // then — the delete was never blocked, and the activation fails cleanly when it learns its profile is gone
            assertThat(messages).isEmpty();
            assertThatThrownBy(awaitActivation)
                    .isInstanceOf(ExecutionException.class)
                    .rootCause()
                    .isInstanceOf(NotFoundException.class);
            assertThat(countStoredProfiles(ACTIVATED, DELETED_LAST)).isZero();
            assertThat(readStoredRaProfileAcmeUuid()).isNull();
        }
    }

    @Test
    void locksTheAcmeProfileDefaultingToATargetBeforeDeletingAnyRaProfileRow_whenThatProfileIsHeld() throws Exception {
        // given — the second target is the default profile of an ACME profile, and the first target is no default
        RaProfile firstRaProfile = saveRaProfile("firstRaProfile", RA_FIRST);
        RaProfile secondRaProfile = saveRaProfile("secondRaProfile", RA_LAST);
        AcmeProfile defaulting = saveAcmeProfile("defaulting", DEFAULTING);
        defaulting.setRaProfile(secondRaProfile);
        acmeProfileRepository.save(defaulting);

        // when — the bulk delete of RA profiles waits for the held profile, and while it waits the first target row is
        // locked without waiting: it locks the profiles that default to any target before it deletes any target row
        Future<?> raProfilesDeleted = lockContention.callBlockedBy(() -> lockProfileRow(DEFAULTING), secured(() -> {
            raProfileService
                    .bulkDeleteRaProfile(List.of(firstRaProfile.getSecuredUuid(), secondRaProfile.getSecuredUuid()));
            return null;
        }), () -> lockRaProfileRowWithoutWaiting(firstRaProfile.getUuid()));

        // then — the delete finishes once the profile is released, having cleared the default
        raProfilesDeleted.get(30, TimeUnit.SECONDS);
        assertThat(countStoredRaProfiles(RA_FIRST, RA_LAST)).isZero();
        assertThat(readStoredAcmeProfileRaUuid(DEFAULTING)).isNull();
    }

    @Test
    void locksTheDefaultsOfADeletedRaProfileInDatabaseUuidOrder_whenTheEarlierIsHeld() throws Exception {
        // given — two profiles default to the one RA profile, the one sorting last in PostgreSQL inserted first, so a
        // delete that locks as it writes would reach it before the profile held below it
        RaProfile defaultedRa = saveRaProfile("defaultedRa", RA_LAST);
        AcmeProfile defaultedLast = saveAcmeProfile("defaultedLast", DEFAULTED_LAST);
        AcmeProfile defaultingFirst = saveAcmeProfile("defaultingFirst", DEFAULTING);
        defaultedLast.setRaProfile(defaultedRa);
        acmeProfileRepository.save(defaultedLast);
        defaultingFirst.setRaProfile(defaultedRa);
        acmeProfileRepository.save(defaultingFirst);

        // when — the delete waits for the profile that sorts first, and while it waits the profile that sorts last is
        // locked without waiting: it locks the defaults in the database's order, not in the order it writes them
        Future<?> raDeleted = lockContention.callBlockedBy(() -> lockProfileRow(DEFAULTING), secured(() -> {
            raProfileService.deleteRaProfile(defaultedRa.getSecuredUuid());
            return null;
        }), () -> lockProfileRowWithoutWaiting(DEFAULTED_LAST));

        // then
        raDeleted.get(30, TimeUnit.SECONDS);
        assertThat(countStoredRaProfiles(RA_FIRST, RA_LAST)).isZero();
        assertThat(readStoredAcmeProfileRaUuid(DEFAULTING)).isNull();
        assertThat(readStoredAcmeProfileRaUuid(DEFAULTED_LAST)).isNull();
    }

    @Test
    void locksTheAssociatedRaProfilesInDatabaseUuidOrderBeforeClearingThem_whenTheEarlierIsHeld() throws Exception {
        // given — two RA profiles use a profile the delete targets, straddling the sign bit so PostgreSQL and Java
        // disagree about which one comes first, and the helper holds the one PostgreSQL locks first
        saveRaProfile("associatedEarlier", RA_ASSOCIATED_EARLIER);
        saveRaProfile("associatedLater", RA_ASSOCIATED_LATER);
        RaProfile associatedEarlier = raProfileRepository.findByUuid(RA_ASSOCIATED_EARLIER).orElseThrow();
        RaProfile associatedLater = raProfileRepository.findByUuid(RA_ASSOCIATED_LATER).orElseThrow();
        associateTheRaProfileWith(associatedEarlier, deletedFirst);
        associateTheRaProfileWith(associatedLater, deletedFirst);

        // when — the delete waits for the held RA profile row, and while it waits the RA profile row that sorts last
        // in PostgreSQL is locked without waiting: it locks the associated rows in the database's order, in one pass
        // over all targets, before clearing any of them
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(() -> lockRaProfileRow(RA_ASSOCIATED_EARLIER), forceDelete(deletedFirst, deletedLast),
                        () -> lockRaProfileRowWithoutWaiting(RA_ASSOCIATED_LATER));

        // then — the delete finishes once the held row is released, having cleared both associations
        assertThat(deleted.get(30, TimeUnit.SECONDS)).isEmpty();
        assertThat(countStoredProfiles(DELETED_FIRST, DELETED_LAST)).isZero();
        assertThat(readStoredRaProfileAcmeUuid(RA_ASSOCIATED_EARLIER)).isNull();
        assertThat(readStoredRaProfileAcmeUuid(RA_ASSOCIATED_LATER)).isNull();
    }

    @Test
    void refusesTheItemAndKeepsTheLateAssociation_whenAnAssociationCommitsWhileTheDeleteWaitsForItsFirstLock()
            throws Exception {
        // given — one target has a profile associated with it before the delete starts, and a second RA profile is
        // free to be associated while the delete waits for the held target
        AcmeProfile raceTargetFirst = saveAcmeProfile("raceTargetFirst", RACE_TARGET_FIRST);
        AcmeProfile raceTargetLast = saveAcmeProfile("raceTargetLast", RACE_TARGET_LAST);
        associateTheRaProfileWith(saveRaProfile("raceAssociatedRa", RACE_ASSOCIATED_RA), raceTargetFirst);
        saveRaProfile("raceLateRa", RACE_LATE_RA);

        // when — the delete waits for the target that sorts first, and while it waits the lock holder commits an
        // association to it: the late association was never authorized in preflight, so the delete keeps it and
        // refuses the item instead of clearing it or following it into a foreign key failure
        Future<List<BulkActionMessageDto>> deleted = lockContention
                .callBlockedBy(() -> lockProfileRow(RACE_TARGET_FIRST), forceDelete(raceTargetFirst, raceTargetLast),
                        () -> jdbcTemplate
                                .update("UPDATE ra_profile SET acme_profile_uuid = ? WHERE uuid = ?", RACE_TARGET_FIRST,
                                        RACE_LATE_RA));

        // then — the item is refused for its late dependent, the late association is unchanged, the one preflight
        // authorized is cleared, and the second target is deleted
        List<BulkActionMessageDto> messages = deleted.get(30, TimeUnit.SECONDS);
        assertThat(messages).hasSize(1);
        assertThat(messages.getFirst().getUuid()).isEqualTo(RACE_TARGET_FIRST.toString());
        // The refusal names the dependency rule and the count of dependents, but not the late profile's name: the
        // caller never authorized it in preflight, and the message must not leak what the listing scope forbids.
        assertThat(messages.getFirst().getMessage()).contains("Dependent RA Profiles (1)");
        assertThat(readStoredRaProfileAcmeUuid(RACE_LATE_RA)).isEqualTo(RACE_TARGET_FIRST);
        assertThat(readStoredRaProfileAcmeUuid(RACE_ASSOCIATED_RA)).isNull();
        assertThat(countStoredProfiles(RACE_TARGET_FIRST)).isOne();
        assertThat(countStoredProfiles(RACE_TARGET_LAST)).isZero();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private AcmeProfile saveAcmeProfile(String name, UUID uuid) {
        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setUuid(uuid);
        acmeProfile.setName(name);
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        return acmeProfileRepository.save(acmeProfile);
    }

    private RaProfile saveRaProfile(String name, UUID uuid) {
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(uuid);
        raProfile.setName(name);
        return raProfileRepository.save(raProfile);
    }

    private void associateTheRaProfileWith(RaProfile raProfile, AcmeProfile acmeProfile) {
        RaProfile stored = raProfileRepository.findByUuid(raProfile.getSecuredUuid()).orElseThrow();
        stored.setAcmeProfile(acmeProfile);
        raProfileRepository.save(stored);
    }

    private void lockProfileRow(UUID uuid) {
        jdbcTemplate.queryForList(LOCK_PROFILE_ROW, uuid);
    }

    private void lockRaProfileRow(UUID uuid) {
        jdbcTemplate.queryForList(LOCK_RA_PROFILE_ROW, uuid);
    }

    private void lockProfileRowWithoutWaiting(UUID uuid) {
        jdbcTemplate.queryForList(LOCK_PROFILE_ROW_WITHOUT_WAITING, uuid);
    }

    private void lockRaProfileRowWithoutWaiting(UUID uuid) {
        jdbcTemplate.queryForList(LOCK_RA_PROFILE_ROW_WITHOUT_WAITING, uuid);
    }

    private Callable<List<BulkActionMessageDto>> forceDelete(AcmeProfile... targets) {
        List<SecuredUUID> uuids = List.of(targets).stream().map(AcmeProfile::getSecuredUuid).toList();
        return secured(() -> acmeProfileService.bulkForceRemoveACMEProfiles(uuids));
    }

    private Callable<RaProfileAcmeDetailResponseDto> activateOnTheRaProfile(AcmeProfile acmeProfile) {
        SecuredParentUUID authorityUuid = authority.authority().getSecuredParentUuid();
        SecuredUUID raProfileUuid = authority.raProfile().getSecuredUuid();
        ActivateAcmeForRaProfileRequestDto request = new ActivateAcmeForRaProfileRequestDto();
        request.setIssueCertificateAttributes(List.of());
        request.setRevokeCertificateAttributes(List.of());
        Callable<RaProfileAcmeDetailResponseDto> activate = () -> raProfileService
                .activateAcmeForRaProfile(authorityUuid, raProfileUuid, acmeProfile.getSecuredUuid(), request);
        // The activation maps its answer through the current request, which the test thread has and the racing thread
        // lacks.
        RequestAttributes requestContext = RequestContextHolder.currentRequestAttributes();
        return secured(() -> {
            RequestContextHolder.setRequestAttributes(requestContext);
            try {
                return activate.call();
            } finally {
                RequestContextHolder.resetRequestAttributes();
            }
        });
    }

    private static <T> Callable<T> secured(Callable<T> callable) {
        return DelegatingSecurityContextCallable.create(callable, SecurityContextHolder.getContext());
    }

    private int countStoredProfiles(UUID... uuids) {
        String placeholders = String.join(", ", Collections.nCopies(uuids.length, "?"));
        Integer count = jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_profile WHERE uuid IN (" + placeholders + ")", Integer.class,
                        uuids);
        return count == null ? 0 : count;
    }

    private int countStoredRaProfiles(UUID... uuids) {
        Integer count = jdbcTemplate
                .queryForObject("SELECT count(*) FROM ra_profile WHERE uuid IN (?, ?)", Integer.class, uuids);
        return count == null ? 0 : count;
    }

    private UUID readStoredRaProfileAcmeUuid(UUID uuid) {
        return jdbcTemplate.queryForObject(STORED_RA_PROFILE_ACME_UUID, UUID.class, uuid);
    }

    private UUID readStoredRaProfileAcmeUuid() {
        return readStoredRaProfileAcmeUuid(authority.raProfile().getUuid());
    }

    private UUID readStoredAcmeProfileRaUuid(UUID uuid) {
        return jdbcTemplate.queryForObject("SELECT ra_profile_uuid FROM acme_profile WHERE uuid = ?", UUID.class, uuid);
    }
}
