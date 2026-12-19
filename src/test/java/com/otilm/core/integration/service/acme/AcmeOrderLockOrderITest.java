package com.otilm.core.integration.service.acme;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.client.acme.AcmeAccountResponseDto;
import com.otilm.api.model.core.acme.Account;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.OrderList;
import com.otilm.api.model.core.acme.OrderStatus;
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
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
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

    private static final String ACME_PROFILE_NAME = "lockOrderAcmeProfile";
    private static final String ACCOUNT_ID = "lockOrderAccount";
    private static final UUID TAKEN_FIRST = UUID.fromString("10000000-0000-0000-0000-000000000001");
    private static final UUID TAKEN_LAST = UUID.fromString("90000000-0000-0000-0000-000000000002");
    private static final String LOCK_ORDER = "SELECT uuid FROM acme_order WHERE uuid = ? FOR UPDATE";
    private static final String LOCK_ORDER_WITHOUT_WAITING = LOCK_ORDER + " NOWAIT";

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
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final ObjectMapper objectMapper = new ObjectMapper();

    private AcmeProfile acmeProfile;
    private AcmeAccount account;
    private KeyPair accountKeyPair;

    @BeforeEach
    void createAccountWithTwoExpiredPendingOrders() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        accountKeyPair = generator.generateKeyPair();

        RaProfile raProfile = new RaProfile();
        raProfile.setName("lockOrderRaProfile");
        raProfile.setEnabled(true);
        raProfileRepository.save(raProfile);

        acmeProfile = new AcmeProfile();
        acmeProfile.setName(ACME_PROFILE_NAME);
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(raProfile);
        acmeProfileRepository.save(acmeProfile);

        account = new AcmeAccount();
        account.setAccountId(ACCOUNT_ID);
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(acmeProfile);
        account.setRaProfile(raProfile);
        account.setPublicKey(Base64.getEncoder().encodeToString(accountKeyPair.getPublic().getEncoded()));
        acmeAccountRepository.save(account);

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

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void saveExpiredPendingOrder(UUID uuid) {
        AcmeOrder order = new AcmeOrder();
        order.setUuid(uuid);
        order.setOrderId("order-" + uuid);
        order.setAcmeAccount(account);
        order.setStatus(OrderStatus.PENDING);
        order.setExpires(new Date(System.currentTimeMillis() - 60_000));
        acmeOrderRepository.save(order);
    }

    private void lockOrderTakenFirst() {
        jdbcTemplate.queryForList(LOCK_ORDER, TAKEN_FIRST);
    }

    private void lockOrderTakenLastWithoutWaiting() {
        jdbcTemplate.queryForList(LOCK_ORDER_WITHOUT_WAITING, TAKEN_LAST);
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
