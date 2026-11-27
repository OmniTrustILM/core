package com.otilm.core.service.handler;

import com.otilm.api.exception.ValidationException;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateInternalService;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CertificateKeystoreSourceTest {

    private final CertificateInternalService certificateService = mock(CertificateInternalService.class);
    private final CertificateChainService chainService = mock(CertificateChainService.class);
    private final CertificateKeystoreSource source = new CertificateKeystoreSource(certificateService, chainService);

    @Test
    void refusesACvcCertificate_whenItHasContent() throws Exception {
        // given
        CvcCertificateEntity cvc = new CvcCertificateEntity();
        cvc.setCertificateContent(new CertificateContent());
        SecuredUUID uuid = SecuredUUID.fromUUID(UUID.randomUUID());
        when(certificateService.getCertificateEntity(uuid)).thenReturn(cvc);

        // when
        ThrowingCallable read = () -> source.read(uuid);

        // then
        assertThatThrownBy(read)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining(CertificateKeystoreSource.NOT_X509);
        verifyNoInteractions(chainService);
    }
}
