package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.cmp.CmpProfileEditRequestDto;
import com.otilm.api.model.client.cmp.CmpProfileRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.cmp.CmpProfileDetailDto;
import com.otilm.api.model.core.cmp.CmpProfileDto;
import com.otilm.api.model.core.cmp.CmpProfileVariant;
import com.otilm.api.model.core.cmp.ProtectionMethod;
import com.otilm.api.model.core.protocol.ProtocolCertificateAssociationsRequestDto;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CmpProfileExternalService;
import com.otilm.core.service.CmpProfileInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.mocks.AuthorityV2ConnectorStubs;
import com.otilm.core.util.seeders.EstRouteSeeder;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

class CmpProfileServiceITest extends BaseSpringBootTest {

    private static final String STORED_ISSUE_ATTRIBUTE = "storedIssueAttribute";

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private CertificateExternalService certificateService;

    @Autowired
    private CmpProfileExternalService cmpProfileService;

    @Autowired
    private CmpProfileInternalService cmpProfileInternalService;

    @Autowired
    private CmpProfileRepository cmpProfileRepository;

    @MockitoSpyBean
    private CmpProfileRepository cmpProfileRepositorySpy;

    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private ProtocolCertificateAssociationsRepository protocolCertificateAssociationsRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private EstRouteSeeder estRouteSeeder;

    private CmpProfile cmpProfile;
    private RequestAttributeV3 domainAttrRequestAttribute;

    @BeforeEach
    public void setUp() throws AttributeException {
        CustomAttributeV3 domainAttr = new CustomAttributeV3();
        domainAttr.setUuid(UUID.randomUUID().toString());
        domainAttr.setName("domain");
        domainAttr.setType(AttributeType.CUSTOM);
        domainAttr.setContentType(AttributeContentType.STRING);
        CustomAttributeProperties customProps = new CustomAttributeProperties();
        customProps.setLabel("Domain of resource");
        domainAttr.setProperties(customProps);
        attributeEngine.updateCustomAttributeDefinition(domainAttr, List.of(Resource.CERTIFICATE));

        domainAttrRequestAttribute = new RequestAttributeV3();
        domainAttrRequestAttribute.setUuid(UUID.fromString(domainAttr.getUuid()));
        domainAttrRequestAttribute.setName(domainAttr.getName());
        domainAttrRequestAttribute.setContentType(domainAttr.getContentType());
        domainAttrRequestAttribute.setContent(List.of(new StringAttributeContentV3("test")));

        cmpProfile = new CmpProfile();
        cmpProfile.setDescription("sample description");
        cmpProfile.setName("sameName");
        cmpProfile.setEnabled(true);
        ProtocolCertificateAssociations protocolCertificateAssociations = new ProtocolCertificateAssociations();
        protocolCertificateAssociations.setOwnerUuid(UUID.randomUUID());
        protocolCertificateAssociations.setGroupUuids(List.of(UUID.randomUUID()));
        protocolCertificateAssociations.setCustomAttributes(List.of(domainAttrRequestAttribute));
        protocolCertificateAssociationsRepository.save(protocolCertificateAssociations);
        cmpProfile.setCertificateAssociations(protocolCertificateAssociations);
        cmpProfile.setCertificateAssociationsUuid(protocolCertificateAssociations.getUuid());
        cmpProfileRepository.save(cmpProfile);
    }

    @Test
    void testGetCmpProfileByUuid() throws NotFoundException {
        CertificateContent certificateContent = new CertificateContent();
        certificateContent.setContent("123456");
        certificateContent = certificateContentRepository.save(certificateContent);

        X509CertificateEntity certificate = aCertificate()
                .withSubjectDn("testCertificate")
                .withIssuerDn("testCertificate")
                .withSerialNumber("123456789")
                .withCertificateContent(certificateContent)
                .withCertificateContentId(certificateContent.getId())
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .build();
        certificateRepository.save(certificate);

        cmpProfile.setEnabled(true);
        cmpProfile.setSigningCertificateUuid(certificate.getUuid());
        CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(cmpProfile.getUuid().toString(), dto.getUuid());
        Assertions.assertNotNull(dto.getCertificateAssociations());
        Assertions
                .assertEquals(cmpProfile.getCertificateAssociations().getOwnerUuid(),
                        dto.getCertificateAssociations().getOwnerUuid());
        Assertions
                .assertEquals(cmpProfile.getCertificateAssociations().getGroupUuids(),
                        dto.getCertificateAssociations().getGroupUuids());
        Assertions
                .assertEquals(cmpProfile.getCertificateAssociations().getCustomAttributes().size(),
                        dto.getCertificateAssociations().getCustomAttributes().size());

        certificateService.deleteCertificate(certificate.getSecuredUuid());
        Assertions.assertDoesNotThrow(() -> cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid()));
    }

    private CmpProfileRequestDto registrationCreateRequest(String name) {
        CmpProfileRequestDto request = new CmpProfileRequestDto();
        request.setName(name);
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        return request;
    }

    @Test
    void registrationSourceRejectsSharedSecret() {
        CmpProfileRequestDto request = registrationCreateRequest("RegWithSecret");
        request.setSharedSecret("secret");

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> cmpProfileService.createCmpProfile(request));
        Assertions.assertTrue(ex.getMessage().contains("shared secret cannot be configured"), ex.getMessage());
    }

    @Test
    void registrationSourceRejectsNonV2Variant() {
        CmpProfileRequestDto request = registrationCreateRequest("RegOn3gpp");
        request.setVariant(CmpProfileVariant.V2_3GPP);
        request.setResponseProtectionMethod(ProtectionMethod.SIGNATURE);

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> cmpProfileService.createCmpProfile(request));
        Assertions.assertTrue(ex.getMessage().contains("v2 variant"), ex.getMessage());
    }

    @Test
    void registrationSourceRejectsSignatureRequestProtection() {
        CmpProfileRequestDto request = registrationCreateRequest("RegSigRequest");
        request.setRequestProtectionMethod(ProtectionMethod.SIGNATURE);
        request.setResponseProtectionMethod(ProtectionMethod.SIGNATURE);

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> cmpProfileService.createCmpProfile(request));
        Assertions.assertTrue(ex.getMessage().contains("shared-secret request protection"), ex.getMessage());
    }

    @Test
    void registrationSourcePersistsWithoutSharedSecret()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        CmpProfileDto dto = cmpProfileService.createCmpProfile(registrationCreateRequest("RegCreate"));

        Assertions.assertEquals(ProtocolChallengeSource.CERTIFICATE_REGISTRATION, dto.getChallengeSource());
        CmpProfile created = cmpProfileRepository.findByUuid(UUID.fromString(dto.getUuid())).orElseThrow();
        Assertions.assertEquals(ProtocolChallengeSource.CERTIFICATE_REGISTRATION, created.getChallengeSource());
        Assertions.assertNull(created.getSharedSecret());
    }

    @Test
    void switchingToRegistrationSourceClearsStoredSecret()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        CmpProfileRequestDto create = new CmpProfileRequestDto();
        create.setName("SwitchToReg");
        create.setVariant(CmpProfileVariant.V2);
        create.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        create.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        create.setSharedSecret("secret");
        CmpProfileDto created = cmpProfileService.createCmpProfile(create);

        CmpProfileEditRequestDto edit = new CmpProfileEditRequestDto();
        edit.setVariant(CmpProfileVariant.V2);
        edit.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        edit.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        edit.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);

        CmpProfileDetailDto edited = cmpProfileService.editCmpProfile(SecuredUUID.fromString(created.getUuid()), edit);

        Assertions.assertEquals(ProtocolChallengeSource.CERTIFICATE_REGISTRATION, edited.getChallengeSource());
        CmpProfile updated = cmpProfileRepository.findByUuid(UUID.fromString(created.getUuid())).orElseThrow();
        Assertions.assertNull(updated.getSharedSecret());
    }

    @Test
    void omittedChallengeSourceKeepsStoredSource()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        CmpProfileDto created = cmpProfileService.createCmpProfile(registrationCreateRequest("KeepReg"));

        CmpProfileEditRequestDto edit = new CmpProfileEditRequestDto();
        edit.setVariant(CmpProfileVariant.V2);
        edit.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        edit.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);

        CmpProfileDetailDto edited = cmpProfileService.editCmpProfile(SecuredUUID.fromString(created.getUuid()), edit);

        Assertions.assertEquals(ProtocolChallengeSource.CERTIFICATE_REGISTRATION, edited.getChallengeSource());
    }

    @Test
    void newProfileDefaultsToProtocolDefaultChallengeSource()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        CmpProfileRequestDto request = new CmpProfileRequestDto();
        request.setName("DefaultChallengeSource");
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("secret");

        CmpProfileDto dto = cmpProfileService.createCmpProfile(request);

        Assertions.assertEquals(ProtocolChallengeSource.PROTOCOL_DEFAULT, dto.getChallengeSource());
        CmpProfile created = cmpProfileRepository.findByUuid(UUID.fromString(dto.getUuid())).orElseThrow();
        Assertions.assertEquals(ProtocolChallengeSource.PROTOCOL_DEFAULT, created.getChallengeSource());
    }

    @Test
    void testAddCmpProfile() throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        CmpProfileRequestDto request = new CmpProfileRequestDto();
        request.setName("Test");
        request.setDescription("sample");
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("secret");

        CmpProfileDto dto = cmpProfileService.createCmpProfile(request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getName(), dto.getName());
        Assertions.assertNotNull(dto.getUuid());
        Assertions.assertEquals(request.getDescription(), dto.getDescription());

        request.setName("Test2");
        ProtocolCertificateAssociationsRequestDto certificateAssociations = new ProtocolCertificateAssociationsRequestDto();
        certificateAssociations.setOwnerUuid(UUID.randomUUID());
        certificateAssociations.setGroupUuids(List.of(UUID.randomUUID()));
        certificateAssociations.setCustomAttributes(List.of(domainAttrRequestAttribute));
        request.setCertificateAssociations(certificateAssociations);
        dto = cmpProfileService.createCmpProfile(request);
        CmpProfile cmpProfileNew = cmpProfileRepository.findByUuid(UUID.fromString(dto.getUuid())).orElse(null);
        Assertions.assertNotNull(cmpProfileNew);
        Assertions.assertNotNull(cmpProfileNew.getCertificateAssociations());

    }

    @Test
    void testEditCmpProfile() throws ConnectorException, AttributeException, NotFoundException {

        cmpProfile.setEnabled(false);
        cmpProfileRepository.save(cmpProfile);

        CmpProfileEditRequestDto request = new CmpProfileEditRequestDto();
        request.setDescription("sample");
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("secret");

        CmpProfileDetailDto dto = cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getDescription(), dto.getDescription());
        Assertions.assertNull(dto.getCertificateAssociations());

        ProtocolCertificateAssociationsRequestDto protocolCertificateAssociationsDto = new ProtocolCertificateAssociationsRequestDto();
        protocolCertificateAssociationsDto.setOwnerUuid(UUID.randomUUID());
        request.setCertificateAssociations(protocolCertificateAssociationsDto);
        dto = cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertNotNull(dto.getCertificateAssociations());
    }

    static Stream<Arguments> sharedSecretEditCases() {
        return Stream
                .of(
                        // stored, requestValue, expectedStored
                        arguments("originalSecret", "newSecret", "newSecret"), // value provided -> replace
                        arguments("originalSecret", null, "originalSecret"), // omitted -> keep
                        arguments("originalSecret", "", "originalSecret"), // blank -> keep
                        arguments("originalSecret", "   ", "originalSecret") // whitespace -> keep
                );
    }

    @ParameterizedTest
    @MethodSource("sharedSecretEditCases")
    void testEditCmpProfile_sharedSecretMatrix(String stored, String requestValue, String expectedStored)
            throws ConnectorException, AttributeException, NotFoundException {
        cmpProfile.setSharedSecret(stored);
        cmpProfileRepository.save(cmpProfile);

        CmpProfileEditRequestDto request = new CmpProfileEditRequestDto();
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret(requestValue);

        cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

        CmpProfile updated = cmpProfileRepository.findByUuid(cmpProfile.getUuid()).orElseThrow();
        Assertions.assertEquals(expectedStored, updated.getSharedSecret());
    }

    @Test
    void testEditCmpProfile_rejectsOmittedSharedSecretWhenNothingStored() {
        CmpProfileEditRequestDto request = new CmpProfileEditRequestDto();
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        // no shared secret in the request and none stored -> reject

        SecuredUUID uuid = cmpProfile.getSecuredUuid();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> cmpProfileService.editCmpProfile(uuid, request));
        Assertions.assertTrue(ex.getMessage().contains("Shared secret is required"), ex.getMessage());
    }

    @Test
    void testAddCmpProfile_rejectsBlankSharedSecret() {
        CmpProfileRequestDto request = new CmpProfileRequestDto();
        request.setName("TestBlankSecret");
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("   ");

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> cmpProfileService.createCmpProfile(request));
        Assertions.assertTrue(ex.getMessage().contains("Shared secret is required"), ex.getMessage());
    }

    @Test
    void testRemoveCmpProfile() throws NotFoundException {
        UUID certificateAssociationsUuid = cmpProfile.getCertificateAssociationsUuid();
        cmpProfileService.deleteCmpProfile(cmpProfile.getSecuredUuid());
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid()));
        Assertions
                .assertTrue(protocolCertificateAssociationsRepository
                        .findByUuid(SecuredUUID.fromUUID(certificateAssociationsUuid))
                        .isEmpty());
    }

    @Test
    void testGetResourceObject() throws NotFoundException {
        NameAndUuidDto nameAndUuidDto = cmpProfileInternalService.getResourceObjectInternal(cmpProfile.getUuid());
        Assertions.assertEquals(cmpProfile.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(cmpProfile.getName(), nameAndUuidDto.getName());

        nameAndUuidDto = cmpProfileInternalService.getResourceObjectExternal(cmpProfile.getSecuredUuid());
        Assertions.assertEquals(cmpProfile.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(cmpProfile.getName(), nameAndUuidDto.getName());
    }

    @Test
    void testBulkDeleteCmpProfile_nonExistentUuid_returnsErrorMessage() {
        SecuredUUID nonExistent = SecuredUUID.fromUUID(UUID.fromString("00000000-0000-0000-0000-000000000001"));

        List<BulkActionMessageDto> messages = cmpProfileService.bulkDeleteCmpProfile(List.of(nonExistent));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals("00000000-0000-0000-0000-000000000001", messages.getFirst().getUuid());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkForceRemoveCmpProfiles_nonExistentUuid_returnsErrorMessage()
            throws NotFoundException, ValidationException {
        SecuredUUID nonExistent = SecuredUUID.fromUUID(UUID.fromString("00000000-0000-0000-0000-000000000001"));

        List<BulkActionMessageDto> messages = cmpProfileService.bulkForceRemoveCmpProfiles(List.of(nonExistent));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals("00000000-0000-0000-0000-000000000001", messages.getFirst().getUuid());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkDeleteCmpProfile_withAssociatedRaProfile_returnsErrorWithEntityName() {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("linkedRaProfile");
        raProfile.setCmpProfile(cmpProfile);
        raProfileRepository.save(raProfile);

        List<BulkActionMessageDto> messages = cmpProfileService
                .bulkDeleteCmpProfile(List.of(cmpProfile.getSecuredUuid()));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals(cmpProfile.getUuid().toString(), messages.getFirst().getUuid());
        Assertions.assertEquals(cmpProfile.getName(), messages.getFirst().getName());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkForceRemoveCmpProfiles_deleteFailure_returnsErrorWithEntityName()
            throws NotFoundException, ValidationException {
        doThrow(new RuntimeException("DB delete error")).when(cmpProfileRepositorySpy).delete(any());

        List<BulkActionMessageDto> messages = cmpProfileService
                .bulkForceRemoveCmpProfiles(List.of(cmpProfile.getSecuredUuid()));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals(cmpProfile.getUuid().toString(), messages.getFirst().getUuid());
        Assertions.assertEquals(cmpProfile.getName(), messages.getFirst().getName());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    // ── DefaultRaProfileWithoutAuthority ─────────────────────────────────────

    @Nested
    class DefaultRaProfileWithoutAuthority {

        @Test
        void returnsDetailWithoutConnectorAttributes() throws Exception {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();

            // when
            CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());

            // then
            assertThat(dto.getRaProfile().getUuid()).isEqualTo(raProfileWithoutAuthority.getUuid().toString());
            assertThat(dto.getRaProfile().getAuthorityInstanceUuid()).isNull();
            assertThat(dto.getIssueCertificateAttributes()).isNullOrEmpty();
        }

        @Test
        void removesDefaultRaProfile_whenEditOmitsIt() throws Exception {
            // given
            setUpDefaultRaProfileWithoutAuthority();
            CmpProfileEditRequestDto request = createEditRequest();

            // when
            CmpProfileDetailDto dto = cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(dto.getRaProfile()).isNull();
        }

        @Test
        void keepsDefaultRaProfile_whenEditNamesIt() throws Exception {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());

            // when
            CmpProfileDetailDto dto = cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(dto.getRaProfile().getUuid()).isEqualTo(raProfileWithoutAuthority.getUuid().toString());
        }

        @Test
        void rejectsEdit_whenItSendsIssueAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setIssueCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable edit = () -> cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThatThrownBy(edit)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("authority has a connector");
        }

        @Test
        void rejectsEdit_whenItSendsRevokeAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setRevokeCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable edit = () -> cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThatThrownBy(edit)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Revoke certificate attributes");
        }

        @Test
        void deletesStoredConnectorAttributes_whenEditRemovesTheRaProfile() throws Exception {
            // given
            UUID connectorOfTheLostAuthority = setUpDefaultRaProfileOnConnector();
            removeAuthorityOfDefaultRaProfile();
            CmpProfileEditRequestDto request = createEditRequest();

            // when
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(buildIssueAttributesInfo(connectorOfTheLostAuthority))).isEmpty();
        }

        @Test
        void rejectsCreate_whenItSendsIssueAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = estRouteSeeder.seedRaProfileWithoutAuthority("raProfileOfNewProfile");
            CmpProfileRequestDto request = createRequestForNewProfile();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setIssueCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable create = () -> cmpProfileService.createCmpProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "Issue certificate attributes need an RA Profile whose authority has a connector");
        }

        @Test
        void rejectsCreate_whenItSendsRevokeAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = estRouteSeeder.seedRaProfileWithoutAuthority("raProfileOfNewProfile");
            CmpProfileRequestDto request = createRequestForNewProfile();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setRevokeCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable create = () -> cmpProfileService.createCmpProfile(request);

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(
                            "Revoke certificate attributes need an RA Profile whose authority has a connector");
        }

        @Test
        void deletesStoredConnectorAttributes_whenEditKeepsTheRaProfile() throws Exception {
            // given
            UUID connectorOfTheLostAuthority = setUpDefaultRaProfileOnConnector();
            removeAuthorityOfDefaultRaProfile();
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(cmpProfile.getRaProfile().getUuid().toString());

            // when
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(buildIssueAttributesInfo(connectorOfTheLostAuthority))).isEmpty();
        }

        @Test
        void deletesStoredConnectorAttributes_whenDefaultRaProfileIsSwitched() throws Exception {
            // given
            UUID connectorOfTheLostAuthority = setUpDefaultRaProfileOnConnector();
            removeAuthorityOfDefaultRaProfile();
            RaProfile replacement = estRouteSeeder.seedRaProfileWithoutAuthority("replacementRaProfile");

            // when
            cmpProfileService.updateRaProfile(cmpProfile.getSecuredUuid(), replacement.getUuid().toString());

            // then
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(buildIssueAttributesInfo(connectorOfTheLostAuthority))).isEmpty();
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private RaProfile setUpDefaultRaProfileWithoutAuthority() {
            RaProfile raProfile = estRouteSeeder.seedRaProfileWithoutAuthority("raProfileWithoutAuthority");
            cmpProfile.setRaProfile(raProfile);
            cmpProfileRepository.save(cmpProfile);
            return raProfile;
        }

        private void removeAuthorityOfDefaultRaProfile() {
            RaProfile raProfile = cmpProfile.getRaProfile();
            raProfile.setAuthorityInstanceReference(null);
            raProfileRepository.save(raProfile);
        }
    }

    // ── DefaultRaProfileWithConnector ────────────────────────────────────────

    @Nested
    class DefaultRaProfileWithConnector {

        private WireMockServer connectorServer;

        @BeforeEach
        void startConnector() {
            connectorServer = LoopbackWireMock.start();
        }

        @AfterEach
        void stopConnector() {
            connectorServer.stop();
        }

        @Test
        void returnsStoredIssueAttributes() throws Exception {
            // given
            setUpDefaultRaProfileOnConnector();

            // when
            CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());

            // then
            assertThat(dto.getIssueCertificateAttributes())
                    .extracting(ResponseAttribute::getName)
                    .containsExactly(STORED_ISSUE_ATTRIBUTE);
        }

        @Test
        void returnsWrittenIssueAttributes_whenEditSendsThem() throws Exception {
            // given
            RaProfile raProfileOnConnector = estRouteSeeder.seedRaProfile(connectorServer, "raProfileOnLiveConnector");
            var attributeUuid = UUID.randomUUID();
            AuthorityV2ConnectorStubs
                    .on(connectorServer)
                    .stubIssueAttributes(
                            aDataAttribute().withUuid(attributeUuid).withName(STORED_ISSUE_ATTRIBUTE).build())
                    .stubRevokeAttributes();
            var writtenByTheEdit = "written by the edit";
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnConnector.getUuid().toString());
            request
                    .setIssueCertificateAttributes(List
                            .of(aDataAttributeValue()
                                    .withUuid(attributeUuid)
                                    .withName(STORED_ISSUE_ATTRIBUTE)
                                    .withStringContent(writtenByTheEdit)
                                    .build()));
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // when
            CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());

            // then
            assertThat(dto.getIssueCertificateAttributes())
                    .singleElement()
                    .extracting(CmpProfileServiceITest::readSingleContent)
                    .isEqualTo(writtenByTheEdit);
        }

        @Test
        void returnsWrittenRevokeAttributes_whenEditSendsThem() throws Exception {
            // given
            RaProfile raProfileOnConnector = estRouteSeeder.seedRaProfile(connectorServer, "raProfileOnLiveConnector");
            var attributeUuid = UUID.randomUUID();
            AuthorityV2ConnectorStubs
                    .on(connectorServer)
                    .stubIssueAttributes()
                    .stubRevokeAttributes(
                            aDataAttribute().withUuid(attributeUuid).withName(STORED_ISSUE_ATTRIBUTE).build());
            var writtenByTheEdit = "written by the edit";
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnConnector.getUuid().toString());
            request
                    .setRevokeCertificateAttributes(List
                            .of(aDataAttributeValue()
                                    .withUuid(attributeUuid)
                                    .withName(STORED_ISSUE_ATTRIBUTE)
                                    .withStringContent(writtenByTheEdit)
                                    .build()));
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // when
            CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());

            // then
            assertThat(dto.getRevokeCertificateAttributes())
                    .singleElement()
                    .extracting(CmpProfileServiceITest::readSingleContent)
                    .isEqualTo(writtenByTheEdit);
        }

        @Test
        void deletesStoredConnectorAttributes_whenEditMovesToAnotherConnector() throws Exception {
            // given
            UUID previousConnector = setUpDefaultRaProfileOnConnector();
            RaProfile raProfileOnAnotherConnector = estRouteSeeder
                    .seedRaProfile(connectorServer, "raProfileOnAnotherConnector");
            AuthorityV2ConnectorStubs.on(connectorServer).stubIssueAttributes().stubRevokeAttributes();
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnAnotherConnector.getUuid().toString());

            // when
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine.getObjectDataAttributesContent(buildIssueAttributesInfo(previousConnector)))
                    .isEmpty();
        }

        @Test
        void deletesStoredRevokeAttributes_whenEditMovesToAnRaProfileWithoutAuthority() throws Exception {
            // given
            UUID previousConnector = setUpDefaultRaProfileOnConnector();
            storeRevokeAttribute(previousConnector);
            RaProfile raProfileWithoutAuthority = estRouteSeeder
                    .seedRaProfileWithoutAuthority("raProfileWithoutAuthority");
            CmpProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());

            // when
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine.getObjectDataAttributesContent(buildRevokeAttributesInfo(previousConnector)))
                    .isEmpty();
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private void storeRevokeAttribute(UUID connectorUuid) throws Exception {
            var attributeUuid = UUID.randomUUID();
            attributeEngine
                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_REVOKE, List
                            .of(aDataAttribute().withUuid(attributeUuid).withName("storedRevokeAttribute").build()));
            attributeEngine
                    .updateObjectDataAttributesContent(buildRevokeAttributesInfo(connectorUuid),
                            List
                                    .of(aDataAttributeValue()
                                            .withUuid(attributeUuid)
                                            .withName("storedRevokeAttribute")
                                            .withStringContent("stored")
                                            .build()));
        }

        private ObjectAttributeContentInfo buildRevokeAttributesInfo(UUID connectorUuid) {
            return ObjectAttributeContentInfo
                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                    .connector(connectorUuid)
                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                    .build();
        }
    }

    // ── CertificateAssociationAttributes ─────────────────────────────────────

    @Nested
    class CertificateAssociationAttributes {

        @Test
        void hidesAttribute_whenCallerIsNotItsMember() throws Exception {
            // given
            saveAssociationWithDomainAttribute();
            restrictObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS);

            // when
            CmpProfileDetailDto dto = cmpProfileService.getCmpProfile(cmpProfile.getSecuredUuid());

            // then
            assertThat(dto.getCertificateAssociations().getCustomAttributes()).isEmpty();
        }

        @Test
        void keepsHiddenAttribute_whenCallerWhoIsNotItsMemberEdits() throws Exception {
            // given
            UUID associationUuid = saveAssociationWithDomainAttribute();
            restrictObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS);
            CmpProfileEditRequestDto request = createEditRequest();

            // when
            cmpProfileService.editCmpProfile(cmpProfile.getSecuredUuid(), request);

            // then
            assertThat(protocolCertificateAssociationsRepository
                    .findById(associationUuid)
                    .orElseThrow()
                    .getCustomAttributes())
                    .extracting(RequestAttribute::getName)
                    .containsExactly(domainAttrRequestAttribute.getName());
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private UUID saveAssociationWithDomainAttribute() {
            ProtocolCertificateAssociations associations = new ProtocolCertificateAssociations();
            associations.setCustomAttributes(List.of(domainAttrRequestAttribute));
            protocolCertificateAssociationsRepository.save(associations);
            cmpProfile.setCertificateAssociations(associations);
            cmpProfile.setCertificateAssociationsUuid(associations.getUuid());
            cmpProfileRepository.save(cmpProfile);
            return associations.getUuid();
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private UUID setUpDefaultRaProfileOnConnector() throws Exception {
        RaProfile raProfile = estRouteSeeder.seedRaProfile("raProfileOnConnector");
        UUID connectorUuid = raProfileRepository
                .findWithAuthorityByUuid(raProfile.getUuid())
                .orElseThrow()
                .getAuthorityInstanceReference()
                .getConnectorUuid();
        var attributeUuid = UUID.randomUUID();
        attributeEngine
                .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                        List.of(aDataAttribute().withUuid(attributeUuid).withName(STORED_ISSUE_ATTRIBUTE).build()));
        attributeEngine
                .updateObjectDataAttributesContent(buildIssueAttributesInfo(connectorUuid),
                        List
                                .of(aDataAttributeValue()
                                        .withUuid(attributeUuid)
                                        .withName(STORED_ISSUE_ATTRIBUTE)
                                        .withStringContent("stored")
                                        .build()));
        cmpProfile.setRaProfile(raProfile);
        cmpProfileRepository.save(cmpProfile);
        return connectorUuid;
    }

    private ObjectAttributeContentInfo buildIssueAttributesInfo(UUID connectorUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                .connector(connectorUuid)
                .operation(AttributeOperation.CERTIFICATE_ISSUE)
                .build();
    }

    private static CmpProfileEditRequestDto createEditRequest() {
        CmpProfileEditRequestDto request = new CmpProfileEditRequestDto();
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("secret");
        return request;
    }

    private static CmpProfileRequestDto createRequestForNewProfile() {
        CmpProfileRequestDto request = new CmpProfileRequestDto();
        request.setName("profileWithDefaultRaProfile");
        request.setVariant(CmpProfileVariant.V2);
        request.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        request.setSharedSecret("secret");
        return request;
    }

    private static Object readSingleContent(ResponseAttribute attribute) {
        return ((ResponseAttributeV3) attribute).getContent().getFirst().getData();
    }
}
