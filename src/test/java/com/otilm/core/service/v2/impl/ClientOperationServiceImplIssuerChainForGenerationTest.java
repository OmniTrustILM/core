package com.otilm.core.service.v2.impl;

import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.service.handler.authority.AuthorityIssuerChainCache;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The issuer chain a request is built from, for the types whose requests name their issuer. */
@ExtendWith(MockitoExtension.class)
class ClientOperationServiceImplIssuerChainForGenerationTest {

    @Mock
    private AuthorityIssuerChainCache issuerChainCache;
    @Mock
    private CertificateTypeHandler handler;

    private ClientOperationServiceImpl service;
    private final RaProfile raProfile = new RaProfile();

    @BeforeEach
    void createTheService() {
        service = new ClientOperationServiceImpl();
        service.setAuthorityIssuerChainCache(issuerChainCache);
    }

    @Test
    void returnsTheCachedChain_whenTheTypeNeedsTheIssuerChain() {
        // given
        List<ParsedCertificate> chain = List.of(new ParsedCertificate("cvc", new byte[0], null));
        when(handler.needsIssuerChain()).thenReturn(true);
        when(issuerChainCache.read(raProfile, handler)).thenReturn(chain);

        // when
        List<ParsedCertificate> issuerChain = service.issuerChainForGeneration(handler, raProfile);

        // then
        assertThat(issuerChain).isSameAs(chain);
    }

    @Test
    void returnsNoChainAndAsksNobody_whenTheTypeDoesNotNeedTheIssuerChain() {
        // given
        when(handler.needsIssuerChain()).thenReturn(false);

        // when
        List<ParsedCertificate> issuerChain = service.issuerChainForGeneration(handler, raProfile);

        // then
        assertThat(issuerChain).isEmpty();
        verifyNoInteractions(issuerChainCache);
    }
}
