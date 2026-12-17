package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.model.core.cmp.CmpTransactionState;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.cmp.CmpTransaction;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.cmp.configurations.ConfigurationContext;
import com.otilm.core.service.cmp.message.CmpTransactionService;
import com.otilm.core.service.cmp.message.protection.ProtectionStrategy;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.SecretLeakProbe;
import java.math.BigInteger;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CertRepMessage;
import org.bouncycastle.asn1.cmp.CertResponse;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.crmf.CertReqMessages;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CrmfMessageHandler}: the waiting answer to a request that is still pending.
 */
class CrmfMessageHandlerTest {

    private CrmfMessageHandler handler;
    private CertificateRepository certificateRepository;

    @BeforeEach
    void createHandler() {
        handler = new CrmfMessageHandler();
        certificateRepository = mock(CertificateRepository.class);
        handler.setCertificateRepository(certificateRepository);
    }

    @Test
    void returnsWaitingIp_whenIssuanceIsStillPending() throws Exception {
        // given — RFC 4210 §5.3.22: the polling exchange is initiated by the server returning an
        // ip/cp/kup whose PKIStatusInfo is 'waiting' — the client then sends pollReq. A bare
        // pollRep as the direct answer to ir is out-of-state and conformant clients
        // (openssl cmp) abort with "unexpected pkibody", orphaning the issued certificate.
        CmpTransactionService cmpTransactionService = mock(CmpTransactionService.class);
        when(cmpTransactionService.createTransactionEntity(anyString(), any(), anyString(), any(), any()))
                .thenReturn(new CmpTransaction());
        CrmfIrCrMessageHandler irCrMessageHandler = mock(CrmfIrCrMessageHandler.class);
        when(irCrMessageHandler.getTransactionState()).thenReturn(CmpTransactionState.CERT_ISSUED);
        handler.setCmpTransactionService(cmpTransactionService);
        handler.setCrmfIrCrMessageHandler(irCrMessageHandler);

        ConfigurationContext configuration = configurationWithMockedProtection();
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        PKIMessage request = irMessage(certRequest);
        holdTheSubmittedRequest(request);
        ClientCertificateDataResponseDto requestedCert = new ClientCertificateDataResponseDto();
        requestedCert.setUuid(UUID.randomUUID().toString());

        // when
        PKIMessage response = (PKIMessage) ReflectionTestUtils
                .invokeMethod(handler, "handleAsynchronousAcceptance", request.getHeader().getTransactionID(), request,
                        configuration, "ir", requestedCert, certRequest);

        // then
        assertThat(response).isNotNull();
        assertThat(response.getBody().getType()).isEqualTo(PKIBody.TYPE_INIT_REP);
        CertRepMessage repMessage = (CertRepMessage) response.getBody().getContent();
        CertResponse certResponse = repMessage.getResponse()[0];
        assertThat(certResponse.getStatus().getStatus().intValue()).isEqualTo(PKIStatus.WAITING);
        assertThat(certResponse.getCertifiedKeyPair()).isNull();
        assertThat(certResponse.getCertReqId().getValue()).isEqualTo(BigInteger.ZERO);
    }

    @Test
    void logsTheFailureWithoutTheConnectorsText_whenTheConnectorRefusesToSignTheWaitingResponse() throws Exception {
        // given
        CmpTransactionService cmpTransactionService = mock(CmpTransactionService.class);
        when(cmpTransactionService.createTransactionEntity(anyString(), any(), anyString(), any(), any()))
                .thenReturn(new CmpTransaction());
        CrmfIrCrMessageHandler irCrMessageHandler = mock(CrmfIrCrMessageHandler.class);
        when(irCrMessageHandler.getTransactionState()).thenReturn(CmpTransactionState.CERT_ISSUED);
        handler.setCmpTransactionService(cmpTransactionService);
        handler.setCrmfIrCrMessageHandler(irCrMessageHandler);
        var echoedSecret = "token-pin-the-connector-echoed";
        ConfigurationContext configuration = configurationWithMockedProtection();
        when(configuration.getProtectionStrategy().createProtection(any(PKIHeader.class), any(PKIBody.class)))
                .thenThrow(new ConnectorException(echoedSecret));
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        PKIMessage request = irMessage(certRequest);
        holdTheSubmittedRequest(request);
        ClientCertificateDataResponseDto requestedCert = new ClientCertificateDataResponseDto();
        requestedCert.setUuid(UUID.randomUUID().toString());

        // when
        List<String> logged;
        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            catchThrowable(() -> ReflectionTestUtils
                    .invokeMethod(handler, "handleAsynchronousAcceptance", request.getHeader().getTransactionID(),
                            request, configuration, "ir", requestedCert, certRequest));
            logged = probe.logged();
        }

        // then
        SecretLeakProbe.assertNoneReveals(logged, echoedSecret);
    }

    @Test
    void rejectsTheRequest_whenTheCertificateNoLongerHoldsIt() {
        // given — the approval was refused while the poll budget ran, so the registration holds no request
        CmpTransactionService cmpTransactionService = mock(CmpTransactionService.class);
        CrmfIrCrMessageHandler irCrMessageHandler = mock(CrmfIrCrMessageHandler.class);
        when(irCrMessageHandler.getTransactionState()).thenReturn(CmpTransactionState.CERT_ISSUED);
        handler.setCmpTransactionService(cmpTransactionService);
        handler.setCrmfIrCrMessageHandler(irCrMessageHandler);
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        PKIMessage request = irMessage(certRequest);
        when(certificateRepository.findCertificateRequestByCertificateUuid(any())).thenReturn(Optional.empty());
        ClientCertificateDataResponseDto requestedCert = new ClientCertificateDataResponseDto();
        requestedCert.setUuid(UUID.randomUUID().toString());

        // when
        ThrowingCallable answer = () -> ReflectionTestUtils
                .invokeMethod(handler, "handleAsynchronousAcceptance", request.getHeader().getTransactionID(), request,
                        configurationWithMockedProtection(), "ir", requestedCert, certRequest);

        // then
        assertThatThrownBy(answer)
                .rootCause()
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("no longer pending");
        verifyNoInteractions(cmpTransactionService);
    }

    @Test
    void rejectsTheRequest_whenARetryAttachedAnotherRequestWithTheSameBytes() throws Exception {
        // given — the registration this message completed holds a request a later attempt attached
        CmpTransactionService cmpTransactionService = mock(CmpTransactionService.class);
        CrmfIrCrMessageHandler irCrMessageHandler = mock(CrmfIrCrMessageHandler.class);
        when(irCrMessageHandler.getTransactionState()).thenReturn(CmpTransactionState.CERT_ISSUED);
        handler.setCmpTransactionService(cmpTransactionService);
        handler.setCrmfIrCrMessageHandler(irCrMessageHandler);
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        PKIMessage request = irMessage(certRequest);
        holdTheSubmittedRequest(request);
        ConfigurationContext configuration = configurationWithMockedProtection();
        when(configuration.getSubmittedRequestUuid()).thenReturn(UUID.randomUUID());
        ClientCertificateDataResponseDto requestedCert = new ClientCertificateDataResponseDto();
        requestedCert.setUuid(UUID.randomUUID().toString());

        // when
        ThrowingCallable answer = () -> ReflectionTestUtils
                .invokeMethod(handler, "handleAsynchronousAcceptance", request.getHeader().getTransactionID(), request,
                        configuration, "ir", requestedCert, certRequest);

        // then
        assertThatThrownBy(answer)
                .rootCause()
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("no longer pending");
        verifyNoInteractions(cmpTransactionService);
    }

    @Test
    void rejectsTheRequest_whenTheCertificateHoldsARequestWithOtherBytes() {
        // given — a later attempt replaced the request with another one
        CmpTransactionService cmpTransactionService = mock(CmpTransactionService.class);
        CrmfIrCrMessageHandler irCrMessageHandler = mock(CrmfIrCrMessageHandler.class);
        when(irCrMessageHandler.getTransactionState()).thenReturn(CmpTransactionState.CERT_ISSUED);
        handler.setCmpTransactionService(cmpTransactionService);
        handler.setCrmfIrCrMessageHandler(irCrMessageHandler);
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        PKIMessage request = irMessage(certRequest);
        holdARequest("fingerprint-of-another-request");
        ClientCertificateDataResponseDto requestedCert = new ClientCertificateDataResponseDto();
        requestedCert.setUuid(UUID.randomUUID().toString());

        // when
        ThrowingCallable answer = () -> ReflectionTestUtils
                .invokeMethod(handler, "handleAsynchronousAcceptance", request.getHeader().getTransactionID(), request,
                        configurationWithMockedProtection(), "ir", requestedCert, certRequest);

        // then
        assertThatThrownBy(answer)
                .rootCause()
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("no longer pending");
        verifyNoInteractions(cmpTransactionService);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void holdTheSubmittedRequest(PKIMessage request) throws Exception {
        holdARequest(CertificateUtil.getThumbprint(request.getBody().getContent().toASN1Primitive().getEncoded()));
    }

    private void holdARequest(String fingerprint) {
        CertificateRequestEntity held = aCertificateRequest().build();
        held.setUuid(UUID.randomUUID());
        held.setFingerprint(fingerprint);
        when(certificateRepository.findCertificateRequestByCertificateUuid(any())).thenReturn(Optional.of(held));
    }

    private static PKIMessage irMessage(CertRequest certRequest) {
        PKIHeader header = new PKIHeaderBuilder(PKIHeader.CMP_2000, new GeneralName(new X500Name("CN=test-sender")),
                new GeneralName(new X500Name("CN=test-recipient")))
                .setTransactionID(new DEROctetString(new byte[]{1, 2, 3, 4}))
                .setSenderNonce(new DEROctetString(new byte[]{5, 6, 7, 8}))
                .build();
        CertReqMessages certReqMessages = new CertReqMessages(new CertReqMsg(certRequest, null, null));
        return new PKIMessage(header, new PKIBody(PKIBody.TYPE_INIT_REQ, certReqMessages));
    }

    private static ConfigurationContext configurationWithMockedProtection() {
        ConfigurationContext cfg = mock(ConfigurationContext.class);
        ProtectionStrategy strategy = mock(ProtectionStrategy.class);
        try {
            when(cfg.getProtectionStrategy()).thenReturn(strategy);
            when(cfg.getRecipient()).thenReturn(new GeneralName(new X500Name("CN=test-recipient")));
            when(strategy.getSender()).thenReturn(new GeneralName(new X500Name("CN=test-sender")));
            when(strategy.getProtectionAlg())
                    .thenReturn(new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.3.6.1.5.5.8.1.2")));
            when(strategy.getSenderKID()).thenReturn(new DEROctetString(new byte[]{1, 2, 3}));
            when(strategy.getProtectingExtraCerts()).thenReturn(List.of());
            when(strategy.createProtection(any(PKIHeader.class), any(PKIBody.class)))
                    .thenReturn(new DERBitString(new byte[]{0x01, 0x02}));
        } catch (Exception e) {
            throw new RuntimeException("test setup failed", e);
        }
        return cfg;
    }
}
