package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.interfaces.core.cmp.error.CmpProcessingException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.cmp.configurations.ConfigurationContext;
import com.otilm.core.service.cmp.registration.CmpRegistrationIdentityVerifier;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.service.v2.ClientOperationInternalService;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIHeaderBuilder;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.crmf.CertReqMessages;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CrmfIrCrMessageHandler}.
 */
class CrmfIrCrMessageHandlerTest {

    private ClientOperationInternalService clientOperationService;
    private CrmfIrCrMessageHandler handler;

    @BeforeEach
    void setUp() {
        clientOperationService = mock(ClientOperationInternalService.class);
        handler = new CrmfIrCrMessageHandler();
        handler.setClientOperationService(clientOperationService);
    }

    @Test
    void recordsCmpProfileUuidAsProtocolProfile() throws Exception {
        UUID cmpProfileUuid = UUID.randomUUID();
        UUID raProfileUuid = UUID.randomUUID();
        ConfigurationContext configuration = configuration(cmpProfileUuid, raProfileUuid);
        when(clientOperationService
                .issueCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class),
                        any(ClientCertificateIssueRequestDto.class), any(CertificateProtocolInfo.class)))
                .thenReturn(new ClientCertificateDataResponseDto());

        handler.handle(irMessage(), configuration);

        ArgumentCaptor<CertificateProtocolInfo> protocolInfo = ArgumentCaptor.forClass(CertificateProtocolInfo.class);
        verify(clientOperationService)
                .issueCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class),
                        any(ClientCertificateIssueRequestDto.class), protocolInfo.capture());
        assertThat(protocolInfo.getValue().getProtocol()).isEqualTo(CertificateProtocol.CMP);
        assertThat(protocolInfo.getValue().getProtocolProfileUuid()).isEqualTo(cmpProfileUuid);
    }

    @Test
    void issuesWithTheProfilesIssueAttributes_whenNotInRegistrationMode() throws Exception {
        // given
        ConfigurationContext configuration = configuration(UUID.randomUUID(), UUID.randomUUID());
        List<RequestAttribute> profileIssueAttributes = List
                .of(new RequestAttributeV2(UUID.randomUUID(), "endEntityProfile", AttributeContentType.STRING,
                        List.of(new StringAttributeContentV2("devices"))));
        when(configuration.getClientOperationAttributes(false)).thenReturn(profileIssueAttributes);
        when(clientOperationService
                .issueCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class),
                        any(ClientCertificateIssueRequestDto.class), any(CertificateProtocolInfo.class)))
                .thenReturn(new ClientCertificateDataResponseDto());

        // when
        handler.handle(irMessage(), configuration);

        // then
        ArgumentCaptor<ClientCertificateIssueRequestDto> issueRequest = ArgumentCaptor
                .forClass(ClientCertificateIssueRequestDto.class);
        verify(clientOperationService)
                .issueCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class), issueRequest.capture(),
                        any(CertificateProtocolInfo.class));
        assertThat(issueRequest.getValue().getAttributes()).isEqualTo(profileIssueAttributes);
    }

    @Test
    void rejectsWithBadRequestNamingTheOperation_whenTheTypeCannotBeEnrolledThroughCmp() throws Exception {
        // given
        var refusal = UnsupportedCertificateTypeException
                .unsupportedOperation(CertificateType.X509.getCode(), CertificateOperation.ENROLL_CMP);
        ConfigurationContext configuration = configuration(UUID.randomUUID(), UUID.randomUUID());
        when(clientOperationService
                .issueCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class),
                        any(ClientCertificateIssueRequestDto.class), any(CertificateProtocolInfo.class)))
                .thenThrow(refusal);
        PKIMessage request = irMessage();

        // when
        ThrowingCallable handle = () -> handler.handle(request, configuration);

        // then
        assertThatThrownBy(handle)
                .isInstanceOfSatisfying(CmpProcessingException.class,
                        e -> assertThat(e.getFailureInfo()).isEqualTo(PKIFailureInfo.badRequest))
                .hasMessageContaining(refusal.getMessage());
    }

    @Test
    void rejectsTheCompletionWithBadRequest_whenTheTypeOfTheRegistrationCannotBeEnrolledThroughCmp() {
        // given
        var refusal = UnsupportedCertificateTypeException
                .unsupportedOperation(CertificateType.X509.getCode(), CertificateOperation.ENROLL_CMP);
        ClientOperationExternalService clientOperationExternalService = mock(ClientOperationExternalService.class);
        handler.setClientOperationExternalService(clientOperationExternalService);
        handler.setRegistrationIdentityVerifier(mock(CmpRegistrationIdentityVerifier.class));
        ConfigurationContext configuration = configuration(UUID.randomUUID(), UUID.randomUUID());
        when(configuration.isRegistrationMode()).thenReturn(true);
        when(configuration.getMatchedRegistration()).thenReturn(aCertificate().withUuid(UUID.randomUUID()).build());
        doThrow(refusal).when(clientOperationService).requireEnrollmentSupport(any(), eq(CertificateProtocol.CMP));
        PKIMessage request = irMessage();

        // when
        ThrowingCallable handle = () -> handler.handle(request, configuration);

        // then
        assertThatThrownBy(handle)
                .isInstanceOfSatisfying(CmpProcessingException.class,
                        e -> assertThat(e.getFailureInfo()).isEqualTo(PKIFailureInfo.badRequest))
                .hasMessageContaining(refusal.getMessage());
        verifyNoInteractions(clientOperationExternalService);
    }

    @Test
    void completesTheRegistrationWithTheProfilesIssueAttributes_whenInRegistrationMode() throws Exception {
        // given
        ClientOperationExternalService clientOperationExternalService = mock(ClientOperationExternalService.class);
        handler.setClientOperationExternalService(clientOperationExternalService);
        handler.setRegistrationIdentityVerifier(mock(CmpRegistrationIdentityVerifier.class));
        handler.setCertificateService(mock(CertificateInternalService.class));
        ConfigurationContext configuration = configuration(UUID.randomUUID(), UUID.randomUUID());
        Certificate registration = aCertificate().withUuid(UUID.randomUUID()).build();
        when(configuration.isRegistrationMode()).thenReturn(true);
        when(configuration.getMatchedRegistration()).thenReturn(registration);
        when(configuration.getMatchedChallenge()).thenReturn("registration-challenge");
        List<RequestAttribute> profileIssueAttributes = List
                .of(new RequestAttributeV2(UUID.randomUUID(), "endEntityProfile", AttributeContentType.STRING,
                        List.of(new StringAttributeContentV2("devices"))));
        when(configuration.getClientOperationAttributes(false)).thenReturn(profileIssueAttributes);
        when(clientOperationExternalService
                .issueExistingCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class), any(String.class),
                        any(ClientCertificateIssueRequestDto.class), any()))
                .thenReturn(new ClientCertificateDataResponseDto());

        // when
        handler.handle(irMessage(), configuration);

        // then
        ArgumentCaptor<ClientCertificateIssueRequestDto> completion = ArgumentCaptor
                .forClass(ClientCertificateIssueRequestDto.class);
        verify(clientOperationExternalService)
                .issueExistingCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class), any(String.class),
                        completion.capture(), any());
        assertThat(completion.getValue().getAttributes()).isEqualTo(profileIssueAttributes);
    }

    @Test
    void recordsTheAttachedRequestOnTheContext_whenCompletingARegistration() throws Exception {
        // given
        ClientOperationExternalService clientOperationExternalService = mock(ClientOperationExternalService.class);
        handler.setClientOperationExternalService(clientOperationExternalService);
        handler.setRegistrationIdentityVerifier(mock(CmpRegistrationIdentityVerifier.class));
        ConfigurationContext configuration = configuration(UUID.randomUUID(), UUID.randomUUID());
        when(configuration.isRegistrationMode()).thenReturn(true);
        when(configuration.getMatchedRegistration()).thenReturn(aCertificate().withUuid(UUID.randomUUID()).build());
        UUID attachedRequestUuid = UUID.randomUUID();
        when(clientOperationExternalService
                .issueExistingCertificate(any(SecuredParentUUID.class), any(SecuredUUID.class), any(String.class),
                        any(ClientCertificateIssueRequestDto.class), any()))
                .thenAnswer(invocation -> {
                    invocation.<Consumer<UUID>>getArgument(4).accept(attachedRequestUuid);
                    return new ClientCertificateDataResponseDto();
                });

        // when
        handler.handle(irMessage(), configuration);

        // then
        verify(configuration).setSubmittedRequestUuid(attachedRequestUuid);
    }

    private static ConfigurationContext configuration(UUID cmpProfileUuid, UUID raProfileUuid) {
        CmpProfile cmpProfile = new CmpProfile();
        cmpProfile.setUuid(cmpProfileUuid);
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(raProfileUuid);
        raProfile.setAuthorityInstanceReferenceUuid(UUID.randomUUID());
        ConfigurationContext configuration = mock(ConfigurationContext.class);
        when(configuration.getCmpProfile()).thenReturn(cmpProfile);
        when(configuration.getRaProfile()).thenReturn(raProfile);
        return configuration;
    }

    private static PKIMessage irMessage() {
        PKIHeader header = new PKIHeaderBuilder(PKIHeader.CMP_2000, new GeneralName(new X500Name("CN=test-sender")),
                new GeneralName(new X500Name("CN=test-recipient")))
                .setTransactionID(new DEROctetString(new byte[]{1, 2, 3, 4}))
                .setSenderNonce(new DEROctetString(new byte[]{5, 6, 7, 8}))
                .build();
        CertRequest certRequest = new CertRequest(new ASN1Integer(0),
                new CertTemplateBuilder().setSubject(new X500Name("CN=cmp-certificate")).build(), null);
        CertReqMessages certReqMessages = new CertReqMessages(new CertReqMsg(certRequest, null, null));
        return new PKIMessage(header, new PKIBody(PKIBody.TYPE_INIT_REQ, certReqMessages));
    }
}
