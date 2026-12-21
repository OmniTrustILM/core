package com.otilm.core.service.handler.authority;

import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.RaProfileWriter;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.QueryTimeoutException;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorityCertificateChainImporterTest {

    @Mock
    private RaProfileRepository raProfileRepository;
    @Mock
    private AuthorityProviderAdapterFactory adapterFactory;
    @Mock
    private AttributeEngine attributeEngine;
    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private RaProfileWriter raProfileWriter;

    private AuthorityCertificateChainImporter importer;

    @BeforeEach
    void createImporter() {
        importer = new AuthorityCertificateChainImporter(raProfileRepository, adapterFactory, attributeEngine,
                certificateService, raProfileWriter);
    }

    @Test
    void logsTheFailure_whenTheRaProfileCannotBeRead() {
        // given
        when(raProfileRepository.findWithAuthorityByUuid(any())).thenThrow(new QueryTimeoutException("timeout"));

        // when
        ThrowingCallable importChain = () -> importer.importChain(UUID.randomUUID());

        // then
        assertThatCode(importChain).doesNotThrowAnyException();
        verifyNoInteractions(adapterFactory, certificateService, raProfileWriter);
    }
}
