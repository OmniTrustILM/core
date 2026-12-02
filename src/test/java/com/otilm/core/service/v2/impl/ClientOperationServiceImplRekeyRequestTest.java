package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A request sent for a rekey is checked as a rekey request and as a successor request of the certificate. */
@ExtendWith(MockitoExtension.class)
class ClientOperationServiceImplRekeyRequestTest {

    private static final String SENT = "c2VudA==";

    @Mock
    private CertificateTypeHandler handler;

    private final ClientOperationServiceImpl service = new ClientOperationServiceImpl();
    private final ParsedCertificate current = new ParsedCertificate("cvc", new byte[0], null);
    private final ParsedRequest sent = new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder",
            null);
    private Certificate oldCertificate;

    @BeforeEach
    void createTheCertificate() throws Exception {
        oldCertificate = aCertificate()
                .withCertificateContent(aCertificateContent().withContent("Y3VycmVudA==").build())
                .build();
        when(handler.parseCertificate(any())).thenReturn(Optional.of(current));
        when(handler.readRequest(SENT, CertificateRequestFormat.CVC)).thenReturn(sent);
    }

    @Test
    void checksTheRequestAsASuccessorRequest_whenARekeyRequestIsSent() throws Exception {
        // given — the current certificate and the parsed rekey request arranged in the setup

        // when
        service.checkRekeyRequest(handler, createRekey(), oldCertificate);

        // then
        verify(handler).checkRekeyRequest(sent, current);
        verify(handler).checkSuccessiveRequest(sent, current);
    }

    @Test
    void refusesTheRekey_whenTheRequestIsNotASuccessorRequest() {
        // given
        doThrow(new ValidationException("no outer signature")).when(handler).checkSuccessiveRequest(sent, current);

        // when
        ThrowingCallable checking = () -> service.checkRekeyRequest(handler, createRekey(), oldCertificate);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("outer signature");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ClientCertificateRekeyRequestDto createRekey() {
        ClientCertificateRekeyRequestDto rekey = new ClientCertificateRekeyRequestDto();
        rekey.setRequest(SENT);
        rekey.setFormat(CertificateRequestFormat.CVC);
        return rekey;
    }
}
