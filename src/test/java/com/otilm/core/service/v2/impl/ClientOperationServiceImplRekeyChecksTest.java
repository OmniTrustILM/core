package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.certificate.type.RequestFormatResolver;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.registration.RegistrationChallengeGate;
import com.otilm.core.service.v2.ExtendedAttributeService;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The checks a rekey request that carries its own request content must pass before a successor is submitted. */
@ExtendWith(MockitoExtension.class)
class ClientOperationServiceImplRekeyChecksTest {

    private static final String REQUEST = "Y3Ny";

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private ExtendedAttributeService extendedAttributeService;
    @Mock
    private AuthorityCertificateTypes authorityCertificateTypes;
    @Mock
    private RegistrationChallengeGate registrationChallengeGate;
    @Mock
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Mock
    private RequestFormatResolver requestFormatResolver;
    @Mock
    private CertificateTypeHandler handler;
    @Mock
    private CertificateInternalService certificateService;

    private ClientOperationServiceImpl service;
    private Certificate predecessor;
    private SecuredParentUUID authorityUuid;
    private SecuredUUID raProfileUuid;
    private ParsedRequest parsedRequest;
    private ParsedCertificate current;

    @BeforeEach
    void stubAnIssuedPredecessor() throws Exception {
        service = new ClientOperationServiceImpl();
        service.setCertificateRepository(certificateRepository);
        service.setExtendedAttributeService(extendedAttributeService);
        service.setAuthorityCertificateTypes(authorityCertificateTypes);
        service.setRegistrationChallengeGate(registrationChallengeGate);
        service.setTypeHandlerRegistry(typeHandlerRegistry);
        service.setRequestFormatResolver(requestFormatResolver);
        service.setCertificateService(certificateService);

        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setUuid(UUID.randomUUID());
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        raProfile.setEnabled(true);
        raProfile.setAuthorityInstanceReference(authority);
        CertificateContent content = new CertificateContent();
        content.setContent("AQID");
        predecessor = aCertificate()
                .withUuid(UUID.randomUUID())
                .withState(CertificateState.ISSUED)
                .withArchived(false)
                .withRaProfile(raProfile)
                .withRaProfileUuid(raProfile.getUuid())
                .withCertificateContent(content)
                .build();
        authorityUuid = SecuredParentUUID.fromUUID(authority.getUuid());
        raProfileUuid = SecuredUUID.fromUUID(raProfile.getUuid());
        parsedRequest = mock(ParsedRequest.class);
        current = mock(ParsedCertificate.class);

        when(certificateRepository.findByUuid(predecessor.getUuid())).thenReturn(Optional.of(predecessor));
        lenient().when(typeHandlerRegistry.require(CertificateType.X509.getCode())).thenReturn(handler);
        lenient()
                .when(requestFormatResolver.resolve(CertificateRequestFormat.PKCS10, CertificateType.X509))
                .thenReturn(CertificateRequestFormat.PKCS10);
        lenient().when(handler.readRequest(REQUEST, CertificateRequestFormat.PKCS10)).thenReturn(parsedRequest);
        lenient().when(handler.parseCertificate(any())).thenReturn(Optional.of(current));
    }

    @Test
    void refusesTheRekeyBeforeSubmitting_whenTheRequestIsNotAValidSuccessorOfTheCertificate() {
        // given
        doThrow(new ValidationException("The request is not authenticated by the current certificate"))
                .when(handler)
                .checkSuccessiveRequest(parsedRequest, current);

        // when
        ThrowingCallable rekey = this::rekey;

        // then
        assertThatThrownBy(rekey)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("not authenticated by the current certificate");
        verifyNoInteractions(certificateService);
    }

    @Test
    void refusesTheRekeyBeforeSubmitting_whenTheRequestKeepsTheKeyOfTheCertificate() {
        // given
        doThrow(new ValidationException("The request keeps the key of the certificate"))
                .when(handler)
                .checkRekeyRequest(parsedRequest, current);

        // when
        ThrowingCallable rekey = this::rekey;

        // then
        assertThatThrownBy(rekey)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("keeps the key of the certificate");
        verifyNoInteractions(certificateService);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void rekey() throws Exception {
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setRequest(REQUEST);
        request.setFormat(CertificateRequestFormat.PKCS10);
        service.rekeyCertificate(authorityUuid, raProfileUuid, predecessor.getUuid().toString(), request, null, null);
    }
}
