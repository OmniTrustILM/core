package com.otilm.core.service.renewal.auto;

import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRenewalInfo;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRenewalInfoRepository;
import com.otilm.core.service.v2.ClientOperationInternalService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IlmKeyRenewalHandlerTest {

    @Mock
    private ClientOperationInternalService clientOperationService;
    @Mock
    private CertificateRenewalInfoRepository renewalInfoRepository;
    @Mock
    private EntityManager entityManager;
    @Mock
    private PlatformTransactionManager transactionManager;
    @Mock
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Mock
    private Query lockTimeoutQuery;

    private IlmKeyRenewalHandler handler;

    @BeforeEach
    void createTheHandler() {
        handler = new IlmKeyRenewalHandler(clientOperationService, renewalInfoRepository, entityManager,
                transactionManager, typeHandlerRegistry);
    }

    @Test
    void asksToReplaceTheCertificateInItsLocations_whenItsTypeCanBePushedToLocations() throws Exception {
        // given
        Certificate certificate = dueCertificate(new X509CertificateEntity());
        when(typeHandlerRegistry.supports(certificate, CertificateOperation.PUSH_TO_LOCATION)).thenReturn(true);

        // when
        ClientCertificateRenewRequestDto request = renew(certificate);

        // then
        assertThat(request.isReplaceInLocations()).isTrue();
    }

    @Test
    void asksForNoReplacementInLocations_whenItsTypeCannotBePushedToLocations() throws Exception {
        // given
        Certificate certificate = dueCertificate(new CvcCertificateEntity());
        when(typeHandlerRegistry.supports(certificate, CertificateOperation.PUSH_TO_LOCATION)).thenReturn(false);

        // when
        ClientCertificateRenewRequestDto request = renew(certificate);

        // then
        assertThat(request.isReplaceInLocations()).isFalse();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ClientCertificateRenewRequestDto renew(Certificate certificate) throws Exception {
        UUID successorUuid = UUID.randomUUID();
        ClientCertificateDataResponseDto response = new ClientCertificateDataResponseDto();
        response.setUuid(successorUuid.toString());
        when(clientOperationService.renewCertificate(any(), any(), anyString(), any(), any(), any()))
                .thenReturn(response);
        when(renewalInfoRepository.findAndLockByCertificateUuid(certificate.getUuid()))
                .thenReturn(Optional.of(new CertificateRenewalInfo()));
        when(entityManager.createNativeQuery(anyString())).thenReturn(lockTimeoutQuery);
        ArgumentCaptor<ClientCertificateRenewRequestDto> sent = ArgumentCaptor
                .forClass(ClientCertificateRenewRequestDto.class);

        handler.renew(certificate, new RenewalContext(UUID.randomUUID(), 3, Instant.now(), null, null));

        verify(clientOperationService).renewCertificate(any(), any(), anyString(), sent.capture(), any(), any());
        return sent.getValue();
    }

    private Certificate dueCertificate(Certificate certificate) {
        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setUuid(UUID.randomUUID());
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        raProfile.setAuthorityInstanceReference(authority);
        certificate.setUuid(UUID.randomUUID());
        certificate.setRaProfile(raProfile);
        when(entityManager.find(Certificate.class, certificate.getUuid())).thenReturn(certificate);
        return certificate;
    }
}
