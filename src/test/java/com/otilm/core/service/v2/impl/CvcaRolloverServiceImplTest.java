package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverPrepareResponseDto;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareRequestDto;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareResponseDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.handler.authority.CvcaKeyRolloverCapability;
import com.otilm.core.util.CvcMutatedFixtures;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

@ExtendWith(MockitoExtension.class)
class CvcaRolloverServiceImplTest {

    private static final String OLD_CVCA = "rollover-old-cvca.cvc-der";
    private static final String NEW_CVCA = "rollover-new-cvca.cvc-der";
    private static final String LINK = "rollover-link.cvc-der";
    private static final String NEXT_HOLDER = "SEILMRCVCA00002";

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private CertificateRelationRepository certificateRelationRepository;
    @Mock
    private AuthorityProviderAdapterFactory adapterFactory;
    @Mock
    private ConnectorCapabilityService capabilityService;
    @Mock
    private CertificateUploadService uploadService;
    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private AttributeEngine attributeEngine;
    @Mock
    private PlatformTransactionManager transactionManager;

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();
    private final AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class,
            withSettings().extraInterfaces(CvcaKeyRolloverCapability.class));
    private final CvcaKeyRolloverCapability capability = (CvcaKeyRolloverCapability) adapter;
    private final UUID authorityUuid = UUID.randomUUID();
    private final UUID raProfileUuid = UUID.randomUUID();

    private CvcaRolloverServiceImpl service;
    private CvcCertificateEntity cvca;
    private AuthorityInstanceReference authority;

    @BeforeEach
    void createTheServiceForACvcaOfTheAuthority() {
        service = new CvcaRolloverServiceImpl(certificateRepository, certificateRelationRepository, adapterFactory,
                capabilityService, new CertificateTypeHandlerRegistry(List.of(handler)), uploadService,
                certificateService, attributeEngine, transactionManager);
        authority = new AuthorityInstanceReference();
        authority.setUuid(authorityUuid);
        Connector connector = new Connector();
        connector.setUuid(UUID.randomUUID());
        authority.setConnector(connector);
        RaProfile raProfile = new RaProfile();
        raProfile.setUuid(raProfileUuid);
        raProfile.setAuthorityInstanceReference(authority);
        cvca = createStoredCvc(OLD_CVCA);
        cvca.setRaProfile(raProfile);
        cvca.setState(CertificateState.ISSUED);
        when(certificateRepository.findWithAuthorityAssociationsByUuid(cvca.getUuid())).thenReturn(Optional.of(cvca));
        // the checks that refuse a request run before the authority is asked, so these are not used by every test
        lenient().when(adapterFactory.forAuthority(authority)).thenReturn(adapter);
        lenient().when(capabilityService.supports(authority, FeatureFlag.CVCA_KEY_ROLLOVER)).thenReturn(true);
    }

    @Test
    void storesBothCertificatesAndRelatesThemToTheCvcaByLink_whenThePrepareSucceeds() throws Exception {
        // given
        CvcaRolloverPrepareResponseDto prepared = createPreparedResponse(NEW_CVCA, LINK);
        when(capability
                .prepareCvcaRollover(authority, cvca.getRaProfile(), cvca.getCertificateContent().getContent(),
                        NEXT_HOLDER))
                .thenReturn(prepared);
        CvcCertificateEntity newCvca = stubTheUploadOf(NEW_CVCA, prepared.getNewCvcaCertificate());
        CvcCertificateEntity link = stubTheUploadOf(LINK, prepared.getLinkCertificate());

        // when
        ClientCvcaRolloverPrepareResponseDto response = prepare(NEXT_HOLDER);

        // then
        assertThat(response.getNewCvcaCertificateUuid()).isEqualTo(newCvca.getUuid().toString());
        assertThat(response.getLinkCertificateUuid()).isEqualTo(link.getUuid().toString());
        ArgumentCaptor<CertificateRelation> relations = ArgumentCaptor.forClass(CertificateRelation.class);
        verify(certificateRelationRepository, times(2)).save(relations.capture());
        assertThat(relations.getAllValues())
                .extracting(CertificateRelation::getRelationType,
                        relation -> relation.getPredecessorCertificate().getUuid(),
                        relation -> relation.getSuccessorCertificate().getUuid())
                .containsExactly(tuple(CertificateRelationType.LINK, cvca.getUuid(), newCvca.getUuid()),
                        tuple(CertificateRelationType.LINK, cvca.getUuid(), link.getUuid()));
    }

    @Test
    void keepsTheMetadataOfThePrepareOnTheCvca_whenTheAuthorityReturnsSome() throws Exception {
        // given
        List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));
        CvcaRolloverPrepareResponseDto prepared = createPreparedResponse(NEW_CVCA, LINK);
        prepared.setMeta(meta);
        when(capability.prepareCvcaRollover(any(), any(), anyString(), eq(NEXT_HOLDER))).thenReturn(prepared);
        stubTheUploadOf(NEW_CVCA, prepared.getNewCvcaCertificate());
        stubTheUploadOf(LINK, prepared.getLinkCertificate());

        // when
        prepare(NEXT_HOLDER);

        // then
        verify(attributeEngine).updateMetadataAttributes(eq(meta), any());
    }

    @Test
    void leavesTheInventoryAsItWas_whenTheAuthorityFails() throws Exception {
        // given
        when(capability.prepareCvcaRollover(any(), any(), anyString(), anyString()))
                .thenThrow(new ConnectorException("unreachable"));

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ConnectorException.class);
        verifyNoInteractions(uploadService, certificateRelationRepository, attributeEngine);
    }

    @Test
    void refusesTheNextHolderReference_whenItIsTheOneOfTheCvca() {
        // given
        String currentHolder = "SEILMRCVCA00001";

        // when
        ThrowingCallable preparing = () -> prepare(currentHolder);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("differ");
        verifyNoInteractions(capability, uploadService);
    }

    @Test
    void refusesTheNewCvca_whenItHasAnotherHolderReferenceThanRequested() throws Exception {
        // given
        CvcaRolloverPrepareResponseDto prepared = createPreparedResponse(OLD_CVCA, LINK);
        when(capability.prepareCvcaRollover(any(), any(), anyString(), eq(NEXT_HOLDER))).thenReturn(prepared);

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("holder reference");
        verifyNoInteractions(uploadService, certificateRelationRepository);
    }

    @Test
    void refusesTheLink_whenItDoesNotLinkTheCvcaToTheNewKey() throws Exception {
        // given
        CvcaRolloverPrepareResponseDto prepared = createPreparedResponse(NEW_CVCA, NEW_CVCA);
        when(capability.prepareCvcaRollover(any(), any(), anyString(), eq(NEXT_HOLDER))).thenReturn(prepared);

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("link");
        verifyNoInteractions(uploadService, certificateRelationRepository);
    }

    @Test
    void refusesTheRollover_whenTheCertificateIsNotACvca() {
        // given
        cvca.setRole("terminal");

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("CVCA");
        verifyNoInteractions(capability);
    }

    @Test
    void refusesTheRollover_whenTheAuthorityDoesNotDeclareTheFlag() {
        // given
        when(capabilityService.supports(authority, FeatureFlag.CVCA_KEY_ROLLOVER)).thenReturn(false);

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("does not support");
        verifyNoInteractions(capability);
    }

    @Test
    void refusesTheRollover_whenTheCertificateBelongsToAnotherRaProfile() {
        // given
        UUID anotherRaProfile = UUID.randomUUID();

        // when
        ThrowingCallable preparing = () -> service
                .prepareCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(anotherRaProfile),
                        cvca.getUuid().toString(), createRequest(NEXT_HOLDER));

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("RA profile");
        verifyNoInteractions(capability);
    }

    @Test
    void sendsTheStoredMetadata_whenTheRolloverIsActivated() throws Exception {
        // given
        List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));
        when(attributeEngine.getMetadataAttributesDefinitionContent(any())).thenReturn(meta);

        // when
        service
                .activateCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        verify(capability)
                .activateCvcaRollover(authority, cvca.getRaProfile(), cvca.getCertificateContent().getContent(), meta);
    }

    @Test
    void sendsTheStoredMetadata_whenTheRolloverIsCancelled() throws Exception {
        // given
        List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));
        when(attributeEngine.getMetadataAttributesDefinitionContent(any())).thenReturn(meta);

        // when
        service
                .cancelCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        verify(capability)
                .cancelCvcaRollover(authority, cvca.getRaProfile(), cvca.getCertificateContent().getContent(), meta);
    }

    @Test
    void refusesTheActivation_whenNoRolloverIsPrepared() throws Exception {
        // given
        doThrow(new ConnectorEntityNotFoundException("none"))
                .when(capability)
                .activateCvcaRollover(any(), any(), anyString(), any());

        // when
        ThrowingCallable activating = () -> service
                .activateCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        assertThatThrownBy(activating).isInstanceOf(ValidationException.class).hasMessageContaining("No rollover");
    }

    @Test
    void refusesTheCancellation_whenNoRolloverIsPrepared() throws Exception {
        // given
        doThrow(new ConnectorEntityNotFoundException("none"))
                .when(capability)
                .cancelCvcaRollover(any(), any(), anyString(), any());

        // when
        ThrowingCallable cancelling = () -> service
                .cancelCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        assertThatThrownBy(cancelling).isInstanceOf(ValidationException.class).hasMessageContaining("No rollover");
    }

    @Test
    void refusesTheRollover_whenTheLinkIsNotSignedWithTheKeyOfTheCvca() throws Exception {
        // given
        CvcaRolloverPrepareResponseDto prepared = createPreparedResponse(NEW_CVCA, LINK);
        prepared
                .setLinkCertificate(
                        Base64.getEncoder().encodeToString(CvcMutatedFixtures.certificateWithDamagedSignature(LINK)));
        when(capability.prepareCvcaRollover(any(), any(), anyString(), eq(NEXT_HOLDER))).thenReturn(prepared);

        // when
        ThrowingCallable preparing = () -> prepare(NEXT_HOLDER);

        // then
        assertThatThrownBy(preparing).isInstanceOf(ValidationException.class).hasMessageContaining("not signed");
        verifyNoInteractions(uploadService, certificateRelationRepository);
    }

    @Test
    void checksThePermissionOfTheCertificateItself_whenTheRolloverIsActivated() throws Exception {
        // when
        service
                .activateCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        ArgumentCaptor<SecuredUUID> checked = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(certificateService).evaluatePermissionChain(checked.capture());
        assertThat(checked.getValue().toString()).isEqualTo(cvca.getUuid().toString());
    }

    @Test
    void checksThePermissionOfTheCertificateItself_whenTheRolloverIsCancelled() throws Exception {
        // when
        service
                .cancelCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        ArgumentCaptor<SecuredUUID> checked = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(certificateService).evaluatePermissionChain(checked.capture());
        assertThat(checked.getValue().toString()).isEqualTo(cvca.getUuid().toString());
    }

    @Test
    void refusesTheActivation_whenTheConnectorAnswersNotFoundWithAProblem() throws Exception {
        // given
        doThrow(createProblem(404)).when(capability).activateCvcaRollover(any(), any(), anyString(), any());

        // when
        ThrowingCallable activating = () -> service
                .activateCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        assertThatThrownBy(activating).isInstanceOf(ValidationException.class).hasMessageContaining("No rollover");
    }

    @Test
    void passesOnTheFailure_whenTheConnectorAnswersAnotherProblemToTheCancellation() throws Exception {
        // given
        doThrow(createProblem(500)).when(capability).cancelCvcaRollover(any(), any(), anyString(), any());

        // when
        ThrowingCallable cancelling = () -> service
                .cancelCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString());

        // then
        assertThatThrownBy(cancelling).isInstanceOf(ConnectorProblemException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ClientCvcaRolloverPrepareResponseDto prepare(String nextHolderReference) throws Exception {
        return service
                .prepareCvcaRollover(SecuredParentUUID.fromUUID(authorityUuid), SecuredUUID.fromUUID(raProfileUuid),
                        cvca.getUuid().toString(), createRequest(nextHolderReference));
    }

    private static ConnectorProblemException createProblem(int status) {
        ProblemDetailExtended problem = new ProblemDetailExtended();
        problem.setStatus(status);
        problem.setDetail("problem");
        return new ConnectorProblemException(problem);
    }

    private static ClientCvcaRolloverPrepareRequestDto createRequest(String nextHolderReference) {
        ClientCvcaRolloverPrepareRequestDto request = new ClientCvcaRolloverPrepareRequestDto();
        request.setNextHolderReference(nextHolderReference);
        return request;
    }

    private static CvcaRolloverPrepareResponseDto createPreparedResponse(String newCvca, String link) {
        CvcaRolloverPrepareResponseDto prepared = new CvcaRolloverPrepareResponseDto();
        prepared.setNewCvcaCertificate(Base64.getEncoder().encodeToString(read(newCvca)));
        prepared.setLinkCertificate(Base64.getEncoder().encodeToString(read(link)));
        return prepared;
    }

    /** Makes the repository find nothing for the certificate, then the stored entity after the upload. */
    private CvcCertificateEntity stubTheUploadOf(String sample, String encoded) throws Exception {
        CvcCertificateEntity entity = createStoredCvc(sample);
        String fingerprint = handler.parseCertificate(read(sample)).orElseThrow().properties().fingerprint();
        when(certificateRepository.findByFingerprint(fingerprint)).thenReturn(Optional.empty(), Optional.of(entity));
        when(uploadService.upload(eq(encoded), any(), anyBoolean())).thenReturn(fingerprint);
        return entity;
    }

    private CvcCertificateEntity createStoredCvc(String sample) {
        CvcCertificateEntity entity = (CvcCertificateEntity) handler
                .stampIssued(new CvcCertificateEntity(), handler.parseCertificate(read(sample)).orElseThrow());
        entity.setUuid(UUID.randomUUID());
        entity
                .setCertificateContent(
                        aCertificateContent().withContent(Base64.getEncoder().encodeToString(read(sample))).build());
        return entity;
    }
}
