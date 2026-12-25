package com.otilm.core.service.scep.impl;

import com.otilm.api.exception.ScepException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.scep.MessageType;
import com.otilm.api.model.core.scep.PkiStatus;
import com.otilm.core.aop.AuditOperationOverride;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.scep.message.ScepRequest;
import com.otilm.core.service.scep.message.ScepResponse;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mockito;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;

/**
 * Unit tests for {@link ScepServiceImpl} private polling methods (the kernels of the RFC 8894 §3.3 GetCertInitial /
 * pkiPending flow). These cover the asynchronous-acceptance paths added in the 202-Accepted feature: a SCEP-tracked
 * transaction whose certificate is in {@code PENDING_ISSUE} must keep the client polling instead of erroring out.
 *
 * <p>
 * The methods under test are private; they are invoked here via {@link ReflectionTestUtils} after seeding the dependent
 * fields (mocked repository, mocked profile) — no Spring context. The high-level {@code handlePost} path requires a
 * real PKCS#7-enveloped CERT_POLL message which is too heavy for a unit test; the kernels themselves are pure branching
 * on {@link CertificateState}, so the targeted reflection invocation gives the same JaCoCo coverage at a fraction of
 * the setup cost.
 * </p>
 */
class ScepServiceImplPollUnitTest {

    private ScepServiceImpl service;
    private ScepTransactionRepository transactionRepository;
    private ScepProfile profile;

    @BeforeEach
    void setUp() {
        service = new ScepServiceImpl();
        transactionRepository = Mockito.mock(ScepTransactionRepository.class);
        profile = Mockito.mock(ScepProfile.class);
        Mockito.when(profile.getName()).thenReturn("test-scep-profile");

        service.setScepTransactionRepository(transactionRepository);
        ReflectionTestUtils.setField(service, "scepProfile", profile);
        // raProfileBased=false by default (boolean field) — buildFailedResponse will not
        // touch raProfile.getName() under that path.
    }

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    // ==================== audit operation ====================

    @Test
    void recordsTransactionCheckAsTheAuditOperation_whenTheTransactionIdIsKnown() {
        // given
        var auditOperationOverride = Mockito.mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        var knownTransactionId = "tx-known";
        ScepRequest request = Mockito.mock(ScepRequest.class);
        Mockito.when(request.getTransactionId()).thenReturn(knownTransactionId);
        Mockito
                .when(transactionRepository
                        .existsByTransactionIdAndScepProfileAndRenewalIsNull(knownTransactionId, profile))
                .thenReturn(true);
        Mockito
                .when(transactionRepository
                        .findByTransactionIdAndScepProfileAndRenewalIsNull(knownTransactionId, profile))
                .thenReturn(Optional.of(transactionWithCert(certificateInState(CertificateState.PENDING_ISSUE))));

        // when
        ReflectionTestUtils.invokeMethod(service, "resolveResponse", request, null, null);

        // then
        Mockito.verify(auditOperationOverride).set(Operation.SCEP_TRANSACTION_CHECK);
    }

    @Test
    void recordsTransactionCheckAsTheAuditOperation_whenTheRetryIsRejected() {
        // given
        var auditOperationOverride = Mockito.mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        var transactionOfNoRegistration = "tx-of-no-registration";
        ScepRequest request = Mockito.mock(ScepRequest.class);
        Mockito.when(request.getTransactionId()).thenReturn(transactionOfNoRegistration);
        Mockito
                .when(transactionRepository
                        .existsByTransactionIdAndScepProfileAndRenewalIsNull(transactionOfNoRegistration, profile))
                .thenReturn(true);
        Certificate matchedRegistration = aCertificate().build();

        // when
        ReflectionTestUtils.invokeMethod(service, "resolveResponse", request, null, matchedRegistration);

        // then
        Mockito.verify(auditOperationOverride).set(Operation.SCEP_TRANSACTION_CHECK);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("queryOperationsAndTheirAuditOperations")
    void recordsTheQueryOperation_whenTheProfileDoesNotExist(String queryOperation, Operation expectedOperation) {
        // given
        var auditOperationOverride = Mockito.mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        var missingProfileName = "missing-profile";
        var missingProfileRepository = Mockito.mock(ScepProfileRepository.class);
        Mockito.when(missingProfileRepository.findByName(missingProfileName)).thenReturn(Optional.empty());
        service.setScepProfileRepository(missingProfileRepository);
        RequestContextHolder
                .setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest("GET",
                        "/v1/protocols/scep/" + missingProfileName + "/pkiclient.exe")));

        // when
        ThrowingCallable query = () -> service.handleGet(missingProfileName, queryOperation, null);

        // then
        assertThatThrownBy(query).isInstanceOf(ScepException.class);
        Mockito.verify(auditOperationOverride).set(expectedOperation);
    }

    @Test
    void recordsIssueAsTheAuditOperation_whenAnAutoIssuingEnrolmentFailsBeforeAuthentication() {
        // given
        var auditOperationOverride = Mockito.mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        Mockito.when(profile.getRequireManualApproval()).thenReturn(false);
        Mockito.when(profile.getCaCertificate()).thenReturn(aCertificate().build());
        var caKeyFailure = "no key";
        var unavailableCaKey = Mockito.mock(CryptographicKeyInternalService.class);
        Mockito
                .when(unavailableCaKey.getKeyItemFromKey(any(), any()))
                .thenThrow(new IllegalStateException(caKeyFailure));
        service.setCryptographicKeyInternalService(unavailableCaKey);
        ScepRequest enrolment = Mockito.mock(ScepRequest.class);
        Mockito.when(enrolment.getMessageType()).thenReturn(MessageType.PKCS_REQ);

        // when
        ThrowingCallable processEnrolment = () -> ReflectionTestUtils
                .invokeMethod(service, "processPkiOperation", enrolment);

        // then
        assertThatThrownBy(processEnrolment)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(caKeyFailure);
        Mockito.verify(auditOperationOverride).set(Operation.ISSUE);
    }

    @Test
    void recordsCertificatePollAsTheAuditOperation_whenAPollFailsBeforeDecryption() {
        // given
        var auditOperationOverride = Mockito.mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        Mockito.when(profile.getCaCertificate()).thenReturn(aCertificate().build());
        var caKeyFailure = "no key";
        var unavailableCaKey = Mockito.mock(CryptographicKeyInternalService.class);
        Mockito
                .when(unavailableCaKey.getKeyItemFromKey(any(), any()))
                .thenThrow(new IllegalStateException(caKeyFailure));
        service.setCryptographicKeyInternalService(unavailableCaKey);
        ScepRequest poll = Mockito.mock(ScepRequest.class);
        Mockito.when(poll.getMessageType()).thenReturn(MessageType.CERT_POLL);

        // when
        ThrowingCallable processPoll = () -> ReflectionTestUtils.invokeMethod(service, "processPkiOperation", poll);

        // then
        assertThatThrownBy(processPoll).isInstanceOf(IllegalStateException.class).hasMessageContaining(caKeyFailure);
        Mockito.verify(auditOperationOverride).set(Operation.SCEP_CERTIFICATE_POLL);
    }

    // ── GetExistingTransaction ───────────────────────────────────────────

    @Nested
    class GetExistingTransaction {

        @Test
        void returnsPending_whenCertificateIsPendingIssue() {
            // given
            // 202 Accepted from the connector keeps the certificate in PENDING_ISSUE; SCEP must
            // map that to pkiPending so the client retries instead of getting a hard failure.
            Certificate cert = certificateInState(CertificateState.PENDING_ISSUE);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-1", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "getExistingTransaction", "tx-1");

            // then
            assertThat(response).isNotNull();
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.PENDING);
            assertThat(certificateChain(response)).isNullOrEmpty();
        }

        @Test
        void returnsPending_whenCertificateIsPendingApproval() {
            // given
            Certificate cert = certificateInState(CertificateState.PENDING_APPROVAL);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-2", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "getExistingTransaction", "tx-2");

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.PENDING);
        }

        @Test
        void returnsFailureWithRejectedReason_whenCertificateIsRejected() {
            // given
            Certificate cert = certificateInState(CertificateState.REJECTED);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-3", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "getExistingTransaction", "tx-3");

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.FAILURE);
            assertThat(failInfoText(response)).contains("rejected");
        }

        @Test
        void returnsFailureWithFailedReason_whenCertificateHasFailed() {
            // given
            Certificate cert = certificateInState(CertificateState.FAILED);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-4", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "getExistingTransaction", "tx-4");

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.FAILURE);
            assertThat(failInfoText(response)).contains("failed");
        }
    }

    // ── PollCertificate ──────────────────────────────────────────────────

    @Nested
    class PollCertificate {

        @Test
        void returnsPending_whenTransactionIsUntracked() {
            // given
            // The originating request may still be in the queue; the client should keep polling.
            ScepRequest scepRequest = mockScepRequest("tx-5");
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-5", profile))
                    .thenReturn(Optional.empty());

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "pollCertificate", scepRequest, null);

            // then
            assertThat(response).isNotNull();
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.PENDING);
            // prepareMessage was invoked — it copies request fields onto the response.
            assertThat((String) ReflectionTestUtils.getField(response, "transactionId")).isEqualTo("tx-5");
        }

        @Test
        void returnsPending_whenCertificateIsPendingIssue() {
            // given
            ScepRequest scepRequest = mockScepRequest("tx-6");
            Certificate cert = certificateInState(CertificateState.PENDING_ISSUE);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-6", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "pollCertificate", scepRequest, null);

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.PENDING);
            assertThat(certificateChain(response)).isNullOrEmpty();
        }

        @Test
        void returnsFailureWithRejectedReason_whenCertificateIsRejected() {
            // given
            ScepRequest scepRequest = mockScepRequest("tx-7");
            Certificate cert = certificateInState(CertificateState.REJECTED);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-7", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "pollCertificate", scepRequest, null);

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.FAILURE);
            assertThat(failInfoText(response)).contains("rejected");
        }

        @Test
        void returnsFailureWithFailedReason_whenCertificateHasFailed() {
            // given
            ScepRequest scepRequest = mockScepRequest("tx-8");
            Certificate cert = certificateInState(CertificateState.FAILED);
            ScepTransaction trx = transactionWithCert(cert);
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-8", profile))
                    .thenReturn(Optional.of(trx));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "pollCertificate", scepRequest, null);

            // then
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.FAILURE);
            assertThat(failInfoText(response)).contains("failed");
        }

        /**
         * The catch-Exception block must not propagate and must not return a null-status response: it degrades to
         * PENDING so the client keeps polling and response generation never NPEs on a missing pkiStatus. Forced here by
         * making the repository throw on lookup.
         */
        @Test
        void returnsPending_whenRepositoryLookupThrows() {
            // given
            ScepRequest scepRequest = mockScepRequest("tx-9");
            Mockito
                    .when(transactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull("tx-9", profile))
                    .thenThrow(new RuntimeException("simulated repository failure"));

            // when
            ScepResponse response = ReflectionTestUtils.invokeMethod(service, "pollCertificate", scepRequest, null);

            // then
            // No exception escapes, and the response carries a concrete PENDING status.
            assertThat(response).isNotNull();
            assertThat(pkiStatus(response)).isEqualTo(PkiStatus.PENDING);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Certificate certificateInState(CertificateState state) {
        return aCertificate()
                .withUuid(UUID.randomUUID())
                .withState(state)
                .withSerialNumber("01")
                .withSubjectDn("CN=test")
                .build();
    }

    private static ScepTransaction transactionWithCert(Certificate cert) {
        ScepTransaction trx = new ScepTransaction();
        trx.setUuid(UUID.randomUUID());
        trx.setCertificate(cert);
        trx.setCertificateUuid(cert.getUuid());
        trx.setTransactionId("tx-test");
        return trx;
    }

    private static ScepRequest mockScepRequest(String transactionId) {
        ScepRequest req = Mockito.mock(ScepRequest.class);
        Mockito.when(req.getTransactionId()).thenReturn(transactionId);
        Mockito.when(req.getSenderNonce()).thenReturn("MTIz");
        Mockito.when(req.getDigestAlgorithmOid()).thenReturn("2.16.840.1.101.3.4.2.1");
        return req;
    }

    private static PkiStatus pkiStatus(ScepResponse response) {
        return (PkiStatus) ReflectionTestUtils.getField(response, "pkiStatus");
    }

    private static String failInfoText(ScepResponse response) {
        return (String) ReflectionTestUtils.getField(response, "failInfoText");
    }

    @SuppressWarnings("unchecked")
    private static List<?> certificateChain(ScepResponse response) {
        return (List<?>) ReflectionTestUtils.getField(response, "certificateChain");
    }

    private static Stream<Arguments> queryOperationsAndTheirAuditOperations() {
        return Stream
                .of(arguments(ScepServiceImpl.SCEP_OPERATION_GET_CA_CERT, Operation.LIST_PROTOCOL_CERTIFICATES),
                        arguments(ScepServiceImpl.SCEP_OPERATION_GET_CA_CAPS, Operation.SCEP_CA_CAPABILITIES));
    }
}
