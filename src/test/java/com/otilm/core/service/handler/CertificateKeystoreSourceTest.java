package com.otilm.core.service.handler;

import com.otilm.api.exception.ValidationException;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateChainService;
import com.otilm.core.service.CertificateInternalService;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CertificateKeystoreSourceTest {

    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private CertificateChainService chainService;

    private CertificateKeystoreSource source;

    @BeforeEach
    void createTheSource() {
        source = new CertificateKeystoreSource(certificateService, chainService);
    }

    @Test
    void refusesACvcCertificate_whenItHasContent() throws Exception {
        // given
        CvcCertificateEntity cvc = new CvcCertificateEntity();
        cvc.setCertificateContent(aCertificateContent().build());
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
