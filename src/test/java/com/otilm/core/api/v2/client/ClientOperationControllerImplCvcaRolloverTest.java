package com.otilm.core.api.v2.client;

import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareRequestDto;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareResponseDto;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.v2.CvcaRolloverExternalService;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ClientOperationControllerImplCvcaRolloverTest {

    private final String authorityUuid = UUID.randomUUID().toString();
    private final String raProfileUuid = UUID.randomUUID().toString();
    private final String certificateUuid = UUID.randomUUID().toString();

    @Mock
    private CvcaRolloverExternalService rolloverService;

    private ClientOperationControllerImpl controller;

    @BeforeEach
    void createTheController() {
        controller = new ClientOperationControllerImpl();
        controller.setCvcaRolloverService(rolloverService);
    }

    @Test
    void passesTheRequestToTheService_whenARolloverIsPrepared() throws Exception {
        // given
        ClientCvcaRolloverPrepareRequestDto request = new ClientCvcaRolloverPrepareRequestDto();
        request.setNextHolderReference("SEILMCVCA00002");
        ClientCvcaRolloverPrepareResponseDto expected = new ClientCvcaRolloverPrepareResponseDto();
        when(rolloverService.prepareCvcaRollover(any(), any(), anyString(), any())).thenReturn(expected);

        // when
        ClientCvcaRolloverPrepareResponseDto response = controller
                .prepareCvcaRollover(authorityUuid, raProfileUuid, certificateUuid, request);

        // then
        assertThat(response).isSameAs(expected);
        ArgumentCaptor<SecuredParentUUID> authority = ArgumentCaptor.forClass(SecuredParentUUID.class);
        ArgumentCaptor<SecuredUUID> raProfile = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(rolloverService)
                .prepareCvcaRollover(authority.capture(), raProfile.capture(), eq(certificateUuid), eq(request));
        assertThat(authority.getValue().getValue()).hasToString(authorityUuid);
        assertThat(raProfile.getValue().getValue()).hasToString(raProfileUuid);
    }

    @Test
    void passesTheCertificateToTheService_whenARolloverIsActivated() throws Exception {
        // given — a CVCA of an RA profile

        // when
        controller.activateCvcaRollover(authorityUuid, raProfileUuid, certificateUuid);

        // then
        ArgumentCaptor<SecuredParentUUID> authority = ArgumentCaptor.forClass(SecuredParentUUID.class);
        ArgumentCaptor<SecuredUUID> raProfile = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(rolloverService).activateCvcaRollover(authority.capture(), raProfile.capture(), eq(certificateUuid));
        assertThat(authority.getValue().getValue()).hasToString(authorityUuid);
        assertThat(raProfile.getValue().getValue()).hasToString(raProfileUuid);
    }

    @Test
    void passesTheCertificateToTheService_whenARolloverIsCancelled() throws Exception {
        // given — a CVCA of an RA profile

        // when
        controller.cancelCvcaRollover(authorityUuid, raProfileUuid, certificateUuid);

        // then
        ArgumentCaptor<SecuredParentUUID> authority = ArgumentCaptor.forClass(SecuredParentUUID.class);
        ArgumentCaptor<SecuredUUID> raProfile = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(rolloverService).cancelCvcaRollover(authority.capture(), raProfile.capture(), eq(certificateUuid));
        assertThat(authority.getValue().getValue()).hasToString(authorityUuid);
        assertThat(raProfile.getValue().getValue()).hasToString(raProfileUuid);
    }
}
