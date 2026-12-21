package com.otilm.core.integration.service.acme;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AcmeProblemDocumentException;
import com.otilm.api.model.client.acme.AcmeAccountResponseDto;
import com.otilm.api.model.core.acme.Account;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.Order;
import com.otilm.api.model.core.acme.OrderList;
import com.otilm.api.model.core.acme.OrderStatus;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeAccountExternalService;
import com.otilm.core.service.acme.AcmeExternalService;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.service.writer.AcmeChallengeWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.seeders.AcmeAccountSeeder;
import com.otilm.core.util.seeders.EstRouteSeeder;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Every path that locks several orders of one ACME account takes them in the same order, so two of them running at once
 * cannot each hold an order the other waits for. Each test holds the order every path must take first and, while the
 * path waits for it, takes the other order without waiting: that fails if the path took the other order first.
 *
 * <p>
 * The two order UUIDs sort differently as signed Java longs than in PostgreSQL, and the order taken last is inserted
 * first, so neither {@link UUID#compareTo} nor the table's scan order passes for the order PostgreSQL sorts them in.
 */
class AcmeOrderLockOrderITest extends BaseSpringBootTest {

    private static final String ACCOUNT_ID = "lockOrderAccount";
    private static final String ACME_PROFILE_NAME = "acme-profile-" + ACCOUNT_ID;
    private static final UUID TAKEN_FIRST = UUID.fromString("10000000-0000-0000-0000-000000000001");
    private static final UUID TAKEN_LAST = UUID.fromString("90000000-0000-0000-0000-000000000002");
    private static final String LOCK_ORDER = "SELECT uuid FROM acme_order WHERE uuid = ? FOR UPDATE";
    private static final String LOCK_ORDER_WITHOUT_WAITING = LOCK_ORDER + " NOWAIT";
    private static final String LOCK_ACCOUNT_AS_ITS_DELETION_DOES = "SELECT uuid FROM acme_account WHERE uuid = ? FOR UPDATE";

    @Autowired
    private AcmeExternalService acmeService;
    @Autowired
    private AcmeAccountExternalService acmeAccountService;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private AcmeAccountRepository acmeAccountRepository;
    @Autowired
    private AcmeOrderRepository acmeOrderRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private EstRouteSeeder estRouteSeeder;
    @Autowired
    private AcmeAccountSeeder acmeAccountSeeder;
    @Autowired
    private AcmeChallengeWriter acmeChallengeWriter;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final ObjectMapper objectMapper = new ObjectMapper();

    private AcmeProfile acmeProfile;
    private AcmeAccount account;
    private RaProfile raProfile;
    private KeyPair accountKeyPair;

    @BeforeEach
    void createAccountWithTwoExpiredPendingOrders() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        accountKeyPair = generator.generateKeyPair();

        raProfile = estRouteSeeder.seedRaProfileWithoutAuthority("lockOrderRaProfile");
        account = acmeAccountSeeder.seedAcmeAccount(ACCOUNT_ID, raProfile);
        account.setPublicKey(Base64.getEncoder().encodeToString(accountKeyPair.getPublic().getEncoded()));
        acmeAccountRepository.save(account);

        acmeProfile = account.getAcmeProfile();
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(raProfile);
        acmeProfileRepository.save(acmeProfile);

        saveExpiredPendingOrder(TAKEN_LAST);
        saveExpiredPendingOrder(TAKEN_FIRST);
    }

    @Test
    void expiresTheOrdersInLockOrder_whenTheOrdersAreListed() throws Exception {
        // given
        Callable<ResponseEntity<OrderList>> listOrders = callInRequest(this::listOrdersOverAcme);

        // when
        Future<ResponseEntity<OrderList>> listed = lockContention
                .callBlockedBy(this::lockOrderTakenFirst, listOrders, this::lockOrderTakenLastWithoutWaiting);

        // then
        assertThat(listed.get(30, TimeUnit.SECONDS).getBody().getOrders()).isEmpty();
        assertOrdersAre(OrderStatus.INVALID);
    }

    @Test
    void expiresTheOrdersInLockOrder_whenAnAdministratorViewsTheAccount() throws Exception {
        // given
        Callable<AcmeAccountResponseDto> viewAccount = callInRequest(() -> acmeAccountService
                .getAcmeAccount(SecuredParentUUID.fromUUID(acmeProfile.getUuid()),
                        SecuredUUID.fromUUID(account.getUuid())));

        // when
        Future<AcmeAccountResponseDto> viewed = lockContention
                .callBlockedBy(this::lockOrderTakenFirst, viewAccount, this::lockOrderTakenLastWithoutWaiting);

        // then
        assertThat(viewed.get(30, TimeUnit.SECONDS).getFailedOrders()).isEqualTo(2);
        assertOrdersAre(OrderStatus.INVALID);
    }

    @Test
    void deactivatesTheOrdersInLockOrder_whenTheAccountIsDeactivated() throws Exception {
        // given
        Callable<ResponseEntity<Account>> deactivate = callInRequest(this::deactivateAccountOverAcme);

        // when
        Future<ResponseEntity<Account>> deactivated = lockContention
                .callBlockedBy(this::lockOrderTakenFirst, deactivate, this::lockOrderTakenLastWithoutWaiting);

        // then
        assertThat(deactivated.get(30, TimeUnit.SECONDS).getBody().getStatus()).isEqualTo(AccountStatus.DEACTIVATED);
        assertOrdersAre(OrderStatus.INVALID);
    }

    @Test
    void locksTheAccountBeforeItsOrders_whenTheOrdersAreListed() throws Exception {
        // given
        Callable<ResponseEntity<OrderList>> listOrders = callInRequest(this::listOrdersOverAcme);

        // when
        Future<ResponseEntity<OrderList>> listed = lockContention
                .callBlockedBy(this::lockTheAccount, listOrders, this::lockOrderTakenFirstWithoutWaiting);

        // then
        assertThat(listed.get(30, TimeUnit.SECONDS).getBody().getOrders()).isEmpty();
        assertOrdersAre(OrderStatus.INVALID);
    }

    @Test
    void locksTheAccountBeforeItsOrders_whenAnAdministratorViewsTheAccount() throws Exception {
        // given
        Callable<AcmeAccountResponseDto> viewAccount = callInRequest(() -> acmeAccountService
                .getAcmeAccount(SecuredParentUUID.fromUUID(acmeProfile.getUuid()),
                        SecuredUUID.fromUUID(account.getUuid())));

        // when
        Future<AcmeAccountResponseDto> viewed = lockContention
                .callBlockedBy(this::lockTheAccount, viewAccount, this::lockOrderTakenFirstWithoutWaiting);

        // then
        assertThat(viewed.get(30, TimeUnit.SECONDS).getFailedOrders()).isEqualTo(2);
    }

    @Test
    void locksTheAccountBeforeItsOrders_whenTheAccountIsDeactivated() throws Exception {
        // given
        Callable<ResponseEntity<Account>> deactivate = callInRequest(this::deactivateAccountOverAcme);

        // when
        Future<ResponseEntity<Account>> deactivated = lockContention
                .callBlockedBy(this::lockTheAccount, deactivate, this::lockOrderTakenFirstWithoutWaiting);

        // then
        assertThat(deactivated.get(30, TimeUnit.SECONDS).getBody().getStatus()).isEqualTo(AccountStatus.DEACTIVATED);
    }

    @Test
    void locksTheAccountBeforeTheOrder_whenTheOrderOutcomeIsCounted() throws Exception {
        // given
        jdbcTemplate.update("UPDATE acme_order SET status = 'PROCESSING' WHERE uuid = ?", TAKEN_FIRST);
        Callable<AcmeOrder> failSubmission = () -> acmeChallengeWriter.failFinalizeSubmission(TAKEN_FIRST);

        // when
        Future<AcmeOrder> failed = lockContention
                .callBlockedBy(this::lockTheAccount, failSubmission, this::lockOrderTakenFirstWithoutWaiting);

        // then
        failed.get(30, TimeUnit.SECONDS);
        assertThat(jdbcTemplate
                .queryForObject("SELECT failed_orders FROM acme_account WHERE uuid = ?", Integer.class,
                        account.getUuid()))
                .isEqualTo(1);
    }

    @Test
    void closesAnOrderCreatedWhileTheDeactivationWaits() throws Exception {
        // given
        UUID createdMeanwhile = UUID.fromString("50000000-0000-0000-0000-000000000003");
        Callable<ResponseEntity<Account>> deactivate = callInRequest(this::deactivateAccountOverAcme);
        Date notExpired = new Date(System.currentTimeMillis() + 3_600_000);

        // when
        Future<ResponseEntity<Account>> deactivated = lockContention
                .callBlockedBy(this::lockTheAccountAsANewOrderDoes, deactivate,
                        () -> savePendingOrder(createdMeanwhile, notExpired));

        // then
        deactivated.get(30, TimeUnit.SECONDS);
        assertThat(acmeOrderRepository.findByUuid(createdMeanwhile).orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
    }

    @Test
    void refusesTheOrder_whenTheAccountIsDeactivatedWhileTheOrderWaits() throws Exception {
        // given
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable deactivateTheAccount = () -> jdbcTemplate
                .update("UPDATE acme_account SET status = 'DEACTIVATED' WHERE uuid = ?", account.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheAccountAsANewOrderDoes, newOrder, deactivateTheAccount);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheRaProfileLeavesTheAcmeProfileWhileTheOrderWaits() throws Exception {
        // given
        raProfile.setAcmeProfile(acmeProfile);
        raProfile.setEnabled(true);
        raProfileRepository.save(raProfile);
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverTheRaProfileUrl);
        Runnable detachTheRaProfileAsADeactivationDoes = () -> {
            jdbcTemplate
                    .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR NO KEY UPDATE", raProfile.getUuid());
            jdbcTemplate.update("UPDATE ra_profile SET acme_profile_uuid = NULL WHERE uuid = ?", raProfile.getUuid());
        };

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(detachTheRaProfileAsADeactivationDoes, newOrder);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheAccountIsDeletedWhileTheOrderWaits() throws Exception {
        // given
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable deleteTheAccount = () -> {
            jdbcTemplate.update("DELETE FROM acme_order WHERE account_uuid = ?", account.getUuid());
            jdbcTemplate.update("DELETE FROM acme_account WHERE uuid = ?", account.getUuid());
        };

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheAccountAsANewOrderDoes, newOrder, deleteTheAccount);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder)
                .cause()
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        e -> assertThat(e.getProblemDocument().getType())
                                .isEqualTo(Problem.ACCOUNT_DOES_NOT_EXIST.getType()));
    }

    @Test
    void refusesTheOrder_whenTheAccountIsMovedToAnotherRaProfileWhileTheOrderWaits() throws Exception {
        // given
        raProfile.setAcmeProfile(acmeProfile);
        raProfile.setEnabled(true);
        raProfileRepository.save(raProfile);
        RaProfile movedTo = estRouteSeeder.seedRaProfileWithoutAuthority("lockOrderOtherRaProfile");
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverTheRaProfileUrl);
        Runnable moveTheAccount = () -> jdbcTemplate
                .update("UPDATE acme_account SET ra_profile_uuid = ? WHERE uuid = ?", movedTo.getUuid(),
                        account.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheAccountAsANewOrderDoes, newOrder, moveTheAccount);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheAccountIsMovedToADisabledRaProfileWhileTheOrderWaits() throws Exception {
        // given
        RaProfile disabled = estRouteSeeder.seedRaProfileWithoutAuthority("lockOrderDisabledRaProfile");
        disabled.setEnabled(false);
        raProfileRepository.save(disabled);
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable moveTheAccount = () -> jdbcTemplate
                .update("UPDATE acme_account SET ra_profile_uuid = ? WHERE uuid = ?", disabled.getUuid(),
                        account.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheAccountAsANewOrderDoes, newOrder, moveTheAccount);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenNewOrdersAreDisabledWhileTheOrderWaits() throws Exception {
        // given
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable disableNewOrders = () -> jdbcTemplate
                .update("UPDATE acme_profile SET disable_new_orders = true WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheProfileAsAnEditDoes, newOrder, disableNewOrders);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheAcmeProfileIsDisabledWhileTheOrderWaits() throws Exception {
        // given
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable disableTheProfile = () -> jdbcTemplate
                .update("UPDATE acme_profile SET is_enabled = false WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheProfileAsAnEditDoes, newOrder, disableTheProfile);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheDefaultRaProfileIsRemovedWhileTheOrderWaits() throws Exception {
        // given
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable removeTheDefault = () -> jdbcTemplate
                .update("UPDATE acme_profile SET ra_profile_uuid = NULL WHERE uuid = ?", acmeProfile.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(this::lockTheProfileAsAnEditDoes, newOrder, removeTheDefault);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    @Test
    void refusesTheOrder_whenTheDefaultRaProfileIsDisabledWhileTheOrderWaits() throws Exception {
        // given
        RaProfile ofTheAccount = estRouteSeeder.seedRaProfileWithoutAuthority("lockOrderAccountRaProfile");
        ofTheAccount.setEnabled(true);
        raProfileRepository.save(ofTheAccount);
        jdbcTemplate
                .update("UPDATE acme_account SET ra_profile_uuid = ? WHERE uuid = ?", ofTheAccount.getUuid(),
                        account.getUuid());
        Callable<ResponseEntity<Order>> newOrder = callInRequest(this::newOrderOverAcme);
        Runnable lockTheDefaultAsAnEditDoes = () -> jdbcTemplate
                .queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR NO KEY UPDATE", raProfile.getUuid());
        Runnable disableTheDefault = () -> jdbcTemplate
                .update("UPDATE ra_profile SET enabled = false WHERE uuid = ?", raProfile.getUuid());

        // when
        Future<ResponseEntity<Order>> ordered = lockContention
                .callBlockedBy(lockTheDefaultAsAnEditDoes, newOrder, disableTheDefault);
        ThrowingCallable theOrder = () -> ordered.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theOrder).hasCauseInstanceOf(AcmeProblemDocumentException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT count(*) FROM acme_order WHERE account_uuid = ?", Long.class,
                        account.getUuid()))
                .isEqualTo(2);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void saveExpiredPendingOrder(UUID uuid) {
        savePendingOrder(uuid, new Date(System.currentTimeMillis() - 60_000));
    }

    private void savePendingOrder(UUID uuid, Date expires) {
        AcmeOrder order = new AcmeOrder();
        order.setUuid(uuid);
        order.setOrderId("order-" + uuid);
        order.setAcmeAccount(account);
        order.setStatus(OrderStatus.PENDING);
        order.setExpires(expires);
        acmeOrderRepository.saveAndFlush(order);
    }

    private void lockTheProfileAsAnEditDoes() {
        jdbcTemplate
                .queryForList("SELECT uuid FROM acme_profile WHERE uuid = ? FOR NO KEY UPDATE", acmeProfile.getUuid());
    }

    private void lockTheAccountAsANewOrderDoes() {
        jdbcTemplate.queryForList("SELECT uuid FROM acme_account WHERE uuid = ? FOR NO KEY UPDATE", account.getUuid());
    }

    private ResponseEntity<Order> newOrderOverTheRaProfileUrl() throws Exception {
        String path = "/acme/raProfile/" + raProfile.getName() + "/new-order";
        Map<String, Object> payload = Map
                .of("identifiers", List.of(Map.of("type", "dns", "value", "lock-order.example.com")));
        return acmeService.newOrder(raProfile.getName(), signedRequest(payload, path), URI.create(path), true);
    }

    private ResponseEntity<Order> newOrderOverAcme() throws Exception {
        String path = "/acme/" + ACME_PROFILE_NAME + "/new-order";
        Map<String, Object> payload = Map
                .of("identifiers", List.of(Map.of("type", "dns", "value", "lock-order.example.com")));
        return acmeService.newOrder(ACME_PROFILE_NAME, signedRequest(payload, path), URI.create(path), false);
    }

    private void lockOrderTakenFirst() {
        jdbcTemplate.queryForList(LOCK_ORDER, TAKEN_FIRST);
    }

    private void lockOrderTakenLastWithoutWaiting() {
        jdbcTemplate.queryForList(LOCK_ORDER_WITHOUT_WAITING, TAKEN_LAST);
    }

    private void lockTheAccount() {
        jdbcTemplate.queryForList(LOCK_ACCOUNT_AS_ITS_DELETION_DOES, account.getUuid());
    }

    private void lockOrderTakenFirstWithoutWaiting() {
        jdbcTemplate.queryForList(LOCK_ORDER_WITHOUT_WAITING, TAKEN_FIRST);
    }

    private ResponseEntity<OrderList> listOrdersOverAcme() throws Exception {
        String path = "/acme/" + ACME_PROFILE_NAME + "/acct/" + ACCOUNT_ID + "/orders";
        return acmeService
                .listOrders(ACME_PROFILE_NAME, ACCOUNT_ID, signedRequest(null, path), URI.create(path), false);
    }

    private ResponseEntity<Account> deactivateAccountOverAcme() throws Exception {
        String path = "/acme/" + ACME_PROFILE_NAME + "/acct/" + ACCOUNT_ID;
        String request = signedRequest(Map.of("status", "deactivated"), path);
        return acmeService.updateAccount(ACME_PROFILE_NAME, ACCOUNT_ID, request, URI.create(path), false);
    }

    private String signedRequest(Object payload, String path) throws Exception {
        return AcmeTestUtil
                .createJwsRequest(objectMapper, accountKeyPair, acmeNonceRepository, payload, path, ACCOUNT_ID,
                        ACME_PROFILE_NAME);
    }

    private void assertOrdersAre(OrderStatus expected) {
        assertThat(acmeOrderRepository.findByUuid(TAKEN_FIRST).orElseThrow().getStatus()).isEqualTo(expected);
        assertThat(acmeOrderRepository.findByUuid(TAKEN_LAST).orElseThrow().getStatus()).isEqualTo(expected);
    }

    /** The ACME services build URLs from the current request, which the test thread has and the racing thread lacks. */
    private static <T> Callable<T> callInRequest(Callable<T> callable) {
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
