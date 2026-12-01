package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.dao.entity.Certificate;
import java.util.Optional;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The request of a renewal is checked as a successor request of the certificate, whether it is sent or stored. */
@ExtendWith(MockitoExtension.class)
class ClientOperationServiceImplRenewalRequestTest {

    private static final String SENT = "c2VudA==";
    private static final String STORED = "c3RvcmVk";

    @Mock
    private CertificateTypeHandler handler;

    private final ClientOperationServiceImpl service = new ClientOperationServiceImpl();
    private final ParsedCertificate current = new ParsedCertificate("cvc", new byte[0], null);
    private Certificate oldCertificate;

    @BeforeEach
    void createTheCertificate() {
        oldCertificate = aCertificate()
                .withCertificateContent(aCertificateContent().withContent("Y3VycmVudA==").build())
                .build();
        oldCertificate.setCertificateRequest(aCertificateRequest().withContent(STORED).build());
        when(handler.parseCertificate(any())).thenReturn(Optional.of(current));
    }

    @Test
    void checksTheSentRequest_whenTheRenewalCarriesOne() throws Exception {
        // given
        ParsedRequest sent = createRequest();
        when(handler.readRequest(SENT, CertificateRequestFormat.CVC)).thenReturn(sent);

        // when
        ParsedRequest chosen = service.chooseRenewalRequest(handler, createRenewal(SENT), oldCertificate);

        // then
        assertThat(chosen).isSameAs(sent);
        verify(handler).requireSameKey(sent, current);
        verify(handler).checkSuccessiveRequest(sent, current);
    }

    @Test
    void checksTheStoredRequest_whenTheRenewalCarriesNone() throws Exception {
        // given
        ParsedRequest stored = createRequest();
        when(handler.reusesStoredRequest()).thenReturn(true);
        when(handler.readRequest(STORED, oldCertificate.getCertificateRequest().getCertificateRequestFormat()))
                .thenReturn(stored);

        // when
        ParsedRequest chosen = service.chooseRenewalRequest(handler, createRenewal(null), oldCertificate);

        // then
        assertThat(chosen).isSameAs(stored);
        verify(handler).checkSuccessiveRequest(stored, current);
    }

    @Test
    void refusesTheRenewal_whenTheStoredRequestIsNotASuccessorRequest() throws Exception {
        // given
        ParsedRequest stored = createRequest();
        when(handler.reusesStoredRequest()).thenReturn(true);
        when(handler.readRequest(STORED, oldCertificate.getCertificateRequest().getCertificateRequestFormat()))
                .thenReturn(stored);
        doThrow(new ValidationException("no outer signature")).when(handler).checkSuccessiveRequest(stored, current);

        // when
        ThrowingCallable choosing = () -> service.chooseRenewalRequest(handler, createRenewal(null), oldCertificate);

        // then
        assertThatThrownBy(choosing).isInstanceOf(ValidationException.class).hasMessageContaining("outer signature");
    }

    @Test
    void asksForANewRequest_whenTheTypeDoesNotReuseTheStoredOne() throws Exception {
        // given
        when(handler.reusesStoredRequest()).thenReturn(false);

        // when
        ThrowingCallable choosing = () -> service.chooseRenewalRequest(handler, createRenewal(null), oldCertificate);

        // then
        assertThatThrownBy(choosing)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("needs a new request authenticated with the current certificate");
        verify(handler, never()).checkSuccessiveRequest(any(), any());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ParsedRequest createRequest() {
        return new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder", null);
    }

    private static ClientCertificateRenewRequestDto createRenewal(String request) {
        ClientCertificateRenewRequestDto renewal = new ClientCertificateRenewRequestDto();
        renewal.setRequest(request);
        renewal.setFormat(CertificateRequestFormat.CVC);
        return renewal;
    }
}
