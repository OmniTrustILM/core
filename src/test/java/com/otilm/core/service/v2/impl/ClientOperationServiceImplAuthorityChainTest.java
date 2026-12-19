package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.service.handler.authority.AuthorityIssuerChain;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The check of a request against the certificate chain of the authority, for the types that ask for it. */
@ExtendWith(MockitoExtension.class)
class ClientOperationServiceImplAuthorityChainTest {

    private static final String REQUEST = "Y3Ny";

    @Mock
    private AuthorityIssuerChain authorityIssuerChain;
    @Mock
    private CertificateTypeHandler handler;

    private ClientOperationServiceImpl service;

    @BeforeEach
    void createTheService() {
        service = new ClientOperationServiceImpl();
        service.setAuthorityIssuerChain(authorityIssuerChain);
    }

    @Test
    void checksNothing_whenTheTypeDoesNotCheckAgainstTheChain() throws Exception {
        // given
        List<ParsedCertificate> chain = List.of(new ParsedCertificate("x509", new byte[0], null));
        when(handler.needsIssuerChain()).thenReturn(false);

        // when
        service.checkAgainstAuthorityChain(handler, REQUEST, CertificateRequestFormat.PKCS10, chain);

        // then
        verifyNoInteractions(authorityIssuerChain);
        verify(handler, never()).checkRequestForIssuer(any(), any());
    }

    @Test
    void checksTheRequestAgainstTheChain_whenTheTypeAsksForIt() throws Exception {
        // given
        ParsedRequest parsed = new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder", null);
        List<ParsedCertificate> chain = List.of(new ParsedCertificate("cvc", new byte[0], null));
        when(handler.needsIssuerChain()).thenReturn(true);
        when(handler.readRequest(REQUEST, CertificateRequestFormat.CVC)).thenReturn(parsed);

        // when
        service.checkAgainstAuthorityChain(handler, REQUEST, CertificateRequestFormat.CVC, chain);

        // then
        verify(handler).checkRequestForIssuer(parsed, chain);
    }

    @Test
    void storesTheChain_whenTheTypeAsksForIt() throws Exception {
        // given
        ParsedRequest parsed = new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder", null);
        List<ParsedCertificate> chain = List.of(new ParsedCertificate("cvc", new byte[0], null));
        when(handler.needsIssuerChain()).thenReturn(true);
        when(handler.readRequest(REQUEST, CertificateRequestFormat.CVC)).thenReturn(parsed);

        // when
        service.checkAgainstAuthorityChain(handler, REQUEST, CertificateRequestFormat.CVC, chain);

        // then
        verify(authorityIssuerChain).store(chain);
    }

    @Test
    void refusesTheRequest_whenTheChainCannotBeStored() throws Exception {
        // given
        ParsedRequest parsed = new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder", null);
        List<ParsedCertificate> chain = List.of(new ParsedCertificate("cvc", new byte[0], null));
        when(handler.needsIssuerChain()).thenReturn(true);
        when(handler.readRequest(REQUEST, CertificateRequestFormat.CVC)).thenReturn(parsed);
        doThrow(new CertificateRequestException("cannot be stored")).when(authorityIssuerChain).store(chain);

        // when
        ThrowingCallable checking = () -> service
                .checkAgainstAuthorityChain(handler, REQUEST, CertificateRequestFormat.CVC, chain);

        // then
        assertThatThrownBy(checking).isInstanceOf(CertificateRequestException.class);
    }

    @Test
    void storesNothing_whenTheChainCannotHonourTheRequest() throws Exception {
        // given
        ParsedRequest parsed = new ParsedRequest("cvc", CertificateRequestFormat.CVC, new byte[0], "holder", null);
        List<ParsedCertificate> chain = List.of();
        when(handler.needsIssuerChain()).thenReturn(true);
        when(handler.readRequest(REQUEST, CertificateRequestFormat.CVC)).thenReturn(parsed);
        doThrow(new ValidationException("wrong curve")).when(handler).checkRequestForIssuer(any(), any());

        // when
        ThrowingCallable checking = () -> service
                .checkAgainstAuthorityChain(handler, REQUEST, CertificateRequestFormat.CVC, chain);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("wrong curve");
        verify(authorityIssuerChain, never()).store(any());
    }
}
