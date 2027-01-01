package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeProfileEditRequestDto;
import com.otilm.api.model.client.acme.AcmeProfileRequestDto;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.AcmeIdentifierAuthorizationMode;
import com.otilm.api.model.core.acme.AcmeIdentifierMatchType;
import com.otilm.api.model.core.acme.AcmeIdentifierType;
import com.otilm.api.model.core.acme.AcmePreauthorizedIdentifierDto;
import com.otilm.api.model.core.acme.AcmeProfileDto;
import com.otilm.api.model.core.acme.AcmeProfileListDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.protocol.ProtocolCertificateAssociationsRequestDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.AcmeProfileInternalService;
import com.otilm.core.service.acme.eab.AcmeEabKeys;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.mocks.AuthorityV2ConnectorStubs;
import com.otilm.core.util.seeders.EstRouteSeeder;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.AuditorAware;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

class AcmeProfileServiceITest extends BaseSpringBootTest {

    private static final String STORED_ISSUE_ATTRIBUTE = "storedIssueAttribute";

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private AcmeProfileExternalService acmeProfileService;

    @Autowired
    private AcmeProfileInternalService acmeProfileInternalService;

    @Autowired
    private AcmeProfileRepository acmeProfileRepository;

    @MockitoSpyBean
    private AcmeProfileRepository acmeProfileRepositorySpy;

    @Autowired
    private ProtocolCertificateAssociationsRepository protocolCertificateAssociationsRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private EstRouteSeeder estRouteSeeder;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    ConnectorRepository connectorRepository;
    @Autowired
    private AcmeAccountRepository acmeAccountRepository;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private AuditorAware<String> auditorAware;

    private AcmeProfile acmeProfile;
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

        acmeProfile = new AcmeProfile();
        acmeProfile.setWebsite("sample website");
        acmeProfile.setTermsOfServiceUrl("sample terms");
        acmeProfile.setValidity(30);
        acmeProfile.setRetryInterval(30);
        acmeProfile.setDescription("sample description");
        acmeProfile.setName("sameName");
        acmeProfile.setDnsResolverPort("53");
        acmeProfile.setDnsResolverIp("localhost");
        acmeProfile.setTermsOfServiceChangeUrl("change url");
        acmeProfile.setEnabled(false);
        ProtocolCertificateAssociations protocolCertificateAssociations = new ProtocolCertificateAssociations();
        protocolCertificateAssociations.setOwnerUuid(UUID.randomUUID());
        protocolCertificateAssociations.setGroupUuids(List.of(UUID.randomUUID()));
        protocolCertificateAssociations.setCustomAttributes(List.of(domainAttrRequestAttribute));
        protocolCertificateAssociationsRepository.save(protocolCertificateAssociations);
        acmeProfile.setCertificateAssociations(protocolCertificateAssociations);
        acmeProfile.setCertificateAssociationsUuid(protocolCertificateAssociations.getUuid());
        acmeProfileRepository.save(acmeProfile);
    }

    @Test
    void testListAcmeProfiles() {
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
        List<AcmeProfileListDto> acmeProfiles = acmeProfileService.listAcmeProfile(SecurityFilter.create());
        Assertions.assertNotNull(acmeProfiles);
        Assertions.assertFalse(acmeProfiles.isEmpty());
        Assertions.assertEquals(1, acmeProfiles.size());
        Assertions.assertEquals(acmeProfile.getUuid().toString(), acmeProfiles.get(0).getUuid());
    }

    @Test
    void testGetAcmeProfileByUuid() throws NotFoundException {
        acmeProfile.setEnabled(true);
        AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(acmeProfile.getUuid().toString(), dto.getUuid());
        Assertions.assertNotNull(dto.getCertificateAssociations());
        Assertions
                .assertEquals(acmeProfile.getCertificateAssociations().getOwnerUuid(),
                        dto.getCertificateAssociations().getOwnerUuid());
        Assertions
                .assertEquals(acmeProfile.getCertificateAssociations().getGroupUuids(),
                        dto.getCertificateAssociations().getGroupUuids());
        Assertions
                .assertEquals(acmeProfile.getCertificateAssociations().getCustomAttributes().size(),
                        dto.getCertificateAssociations().getCustomAttributes().size());
    }

    @Test
    void testGetAcmeProfileByUuid_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> acmeProfileService
                        .getAcmeProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testAddAcmeProfile() throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {

        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("Test");
        request.setDescription("sample");
        request.setDnsResolverIp("localhost");
        request.setDnsResolverPort("53");

        AcmeProfileDto dto = acmeProfileService.createAcmeProfile(request);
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
        dto = acmeProfileService.createAcmeProfile(request);
        AcmeProfile acmeProfileNew = acmeProfileRepository.findByUuid(UUID.fromString(dto.getUuid())).orElse(null);
        Assertions.assertNotNull(acmeProfileNew);
        Assertions.assertNotNull(acmeProfileNew.getCertificateAssociations());

    }

    @Test
    void createsProfileWithDocumentedDefaults_whenRequestOmitsRetryIntervalAndValidity() throws Exception {
        // given
        var documentedRetryInterval = 30;
        var documentedOrderValidity = 36000;
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("Defaults");
        request.setDnsResolverIp("localhost");
        request.setDnsResolverPort("53");

        // when
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(request);

        // then
        assertThat(created.getRetryInterval()).isEqualTo(documentedRetryInterval);
        assertThat(created.getValidity()).isEqualTo(documentedOrderValidity);
    }

    @Test
    void testAddAcmeProfile_validationFail() {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        Assertions.assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(request));
    }

    @Test
    void testAddAcmeProfile_alreadyExist() {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("sameName");

        Assertions.assertThrows(AlreadyExistException.class, () -> acmeProfileService.createAcmeProfile(request));
    }

    @Test
    void testEditAcmeProfile() throws ConnectorException, AttributeException, NotFoundException {

        acmeProfile.setEnabled(false);
        setUpOldConnector();
        acmeProfileRepository.save(acmeProfile);

        AcmeProfileEditRequestDto request = new AcmeProfileEditRequestDto();
        request.setDescription("sample");
        request.setDnsResolverIp("sample");
        request.setDnsResolverPort("32");

        AcmeProfileDto dto = acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getDescription(), dto.getDescription());
        Assertions.assertEquals(request.getDnsResolverIp(), dto.getDnsResolverIp());
        Assertions.assertNull(dto.getCertificateAssociations());

        ProtocolCertificateAssociationsRequestDto protocolCertificateAssociationsDto = new ProtocolCertificateAssociationsRequestDto();
        protocolCertificateAssociationsDto.setOwnerUuid(UUID.randomUUID());
        request.setCertificateAssociations(protocolCertificateAssociationsDto);
        dto = acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertNotNull(dto.getCertificateAssociations());
    }

    @Test
    void storesTheRenewalInfoSettings_whenTheProfileIsCreated() throws Exception {
        // given
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("renewalInfoProfile");
        create.setRenewalInfoEnabled(true);
        int retryAfter = 900;
        create.setRenewalInfoRetryAfter(retryAfter);

        // when
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(create);

        // then
        assertThat(created.getRenewalInfoEnabled()).isTrue();
        assertThat(created.getRenewalInfoRetryAfter()).isEqualTo(retryAfter);
    }

    @Test
    void usesTheRenewalInfoDefaults_whenTheCreateOmitsThem() throws Exception {
        // given
        AcmeProfileRequestDto withoutRenewalInfo = new AcmeProfileRequestDto();
        withoutRenewalInfo.setName("renewalInfoDefaults");

        // when
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(withoutRenewalInfo);

        // then
        assertThat(created.getRenewalInfoEnabled()).isFalse();
        assertThat(created.getRenewalInfoRetryAfter()).isEqualTo(21600);
    }

    @Test
    void keepsTheRenewalInfoSettings_whenTheEditOmitsThem() throws Exception {
        // given
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("renewalInfoKept");
        create.setRenewalInfoEnabled(true);
        int retryAfter = 900;
        create.setRenewalInfoRetryAfter(retryAfter);
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(create);
        AcmeProfileEditRequestDto omitted = new AcmeProfileEditRequestDto();

        // when
        AcmeProfileDto edited = acmeProfileService.editAcmeProfile(SecuredUUID.fromString(created.getUuid()), omitted);

        // then
        assertThat(edited.getRenewalInfoEnabled()).isTrue();
        assertThat(edited.getRenewalInfoRetryAfter()).isEqualTo(retryAfter);
    }

    @Test
    void requiresContact_whenTheEditAsksForIt() throws Exception {
        // given
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("contactRequired");
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(create);
        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setRequireContact(true);

        // when
        AcmeProfileDto edited = acmeProfileService.editAcmeProfile(SecuredUUID.fromString(created.getUuid()), edit);

        // then
        assertThat(edited.getRequireContact()).isTrue();
    }

    @Test
    void disablesNewOrdersOnTermsChange_whenTheEditAsksForIt() throws Exception {
        // given
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("newOrdersDisabledOnTermsChange");
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(create);
        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setTermsOfServiceChangeDisable(true);

        // when
        AcmeProfileDto edited = acmeProfileService.editAcmeProfile(SecuredUUID.fromString(created.getUuid()), edit);

        // then
        assertThat(edited.getTermsOfServiceChangeDisable()).isTrue();
    }

    @Test
    void changesTheRenewalInfoSettings_whenTheEditGivesThem() throws Exception {
        // given
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("renewalInfoChanged");
        create.setRenewalInfoEnabled(true);
        AcmeProfileDto created = acmeProfileService.createAcmeProfile(create);
        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setRenewalInfoEnabled(false);
        int newRetryAfter = 3600;
        edit.setRenewalInfoRetryAfter(newRetryAfter);

        // when
        AcmeProfileDto edited = acmeProfileService.editAcmeProfile(SecuredUUID.fromString(created.getUuid()), edit);

        // then
        assertThat(edited.getRenewalInfoEnabled()).isFalse();
        assertThat(edited.getRenewalInfoRetryAfter()).isEqualTo(newRetryAfter);
    }

    @Test
    void requiringTermsAgreementNeedsATermsUrlOnCreateAndEdit() throws Exception {
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("termsWithoutUrl");
        create.setRequireTermsOfService(true);
        Assertions.assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(create));

        create.setTermsOfServiceUrl("https://acme.example/terms");
        Assertions.assertNotNull(acmeProfileService.createAcmeProfile(create));

        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setRequireTermsOfService(true);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), edit));
    }

    @Test
    void aProfileWithNoEabSecretsDoesNotRequireExternalAccountBinding() throws Exception {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("openRegistration");

        AcmeProfileDto dto = acmeProfileService.createAcmeProfile(request);

        Assertions.assertEquals(List.of(), dto.getEabSecretUuids());
        Assertions
                .assertFalse(acmeProfileRepository
                        .findByUuid(UUID.fromString(dto.getUuid()))
                        .orElseThrow()
                        .isExternalAccountRequired());
    }

    @Test
    void anEabSecretThatDoesNotExistIsRejectedOnCreateAndEdit() {
        UUID missing = UUID.randomUUID();
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("unknownEabSecret");
        create.setEabSecretUuids(List.of(missing));

        ValidationException onCreate = Assertions
                .assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(create));
        Assertions.assertTrue(onCreate.getMessage().contains(missing.toString()));

        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setEabSecretUuids(List.of(missing));
        Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), edit));
    }

    @Test
    void anEditOmittingTheNewOrderSwitchKeepsTheStoredValue() throws Exception {
        // Left null, every later ACME request on the profile fails unboxing it.
        acmeProfile.setDisableNewOrders(true);
        acmeProfileRepository.save(acmeProfile);
        AcmeProfileEditRequestDto request = new AcmeProfileEditRequestDto();
        request.setDescription("edited");

        acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

        Assertions
                .assertEquals(true,
                        acmeProfileRepository.findByUuid(acmeProfile.getUuid()).orElseThrow().isDisableNewOrders());
    }

    @Test
    void anEditOmittingTheEabSecretsKeepsThemAndAnEmptyListClearsThem() throws Exception {
        // Omission must not switch the requirement off while the operator is editing something else.
        UUID secretUuid = UUID.randomUUID();
        acmeProfile.setEabSecretUuids(List.of(secretUuid));
        acmeProfileRepository.save(acmeProfile);

        AcmeProfileEditRequestDto unrelated = new AcmeProfileEditRequestDto();
        unrelated.setDescription("edited");
        acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), unrelated);
        Assertions
                .assertEquals(List.of(secretUuid),
                        acmeProfileRepository.findByUuid(acmeProfile.getUuid()).orElseThrow().getEabSecretUuids());

        AcmeProfileEditRequestDto cleared = new AcmeProfileEditRequestDto();
        cleared.setEabSecretUuids(List.of());
        acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), cleared);
        AcmeProfile stored = acmeProfileRepository.findByUuid(acmeProfile.getUuid()).orElseThrow();
        Assertions.assertEquals(List.of(), stored.getEabSecretUuids());
        Assertions.assertFalse(stored.isExternalAccountRequired());
    }

    @Test
    void aGeneratedEabKeyIsFreshAndLongEnoughForHs256() {
        String first = acmeProfileService.generateEabKey().getKey();
        String second = acmeProfileService.generateEabKey().getKey();

        Assertions.assertNotEquals(first, second);
        Assertions.assertTrue(AcmeEabKeys.decode(first).length >= 32);
    }

    @Test
    void anEntryThatCouldNeverMatchIsRefusedOnCreateAndOnEdit() throws Exception {
        // Otherwise it sits in the policy looking like cover, and counts toward the preauthorizedOnly guard while
        // pre-authorizing nothing.
        AcmePreauthorizedIdentifierDto wildcardValue = entry("*.apps.example.com");
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("unusablePolicy");
        create.setPreauthorizedIdentifiers(List.of(wildcardValue));

        ValidationException onCreate = Assertions
                .assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(create));
        Assertions.assertTrue(onCreate.getMessage().contains("*.apps.example.com"), "the entry is named back");

        AcmeProfileEditRequestDto edit = new AcmeProfileEditRequestDto();
        edit.setPreauthorizedIdentifiers(List.of(wildcardValue));
        SecuredUUID acmeProfileUuid = acmeProfile.getSecuredUuid();

        Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfileUuid, edit));
        Assertions
                .assertTrue(acmeProfileRepository
                        .findByUuid(acmeProfile.getUuid())
                        .orElseThrow()
                        .preauthorizedIdentifierList()
                        .isEmpty(), "a refused edit stores nothing");
    }

    @Test
    void aPolicyOfOnlyUnusableEntriesCannotSatisfyPreauthorizedOnly() throws Exception {
        // The guard counts entries; without the usability check a list of these would pass it and then refuse
        // every order the profile could receive.
        AcmeProfileRequestDto create = new AcmeProfileRequestDto();
        create.setName("unusableOnlyPolicy");
        create.setIdentifierAuthorizationMode(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY);
        create.setPreauthorizedIdentifiers(List.of(entry("*.apps.example.com")));

        Assertions.assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(create));
    }

    @Test
    void preauthorizedOnlyWithAnEmptyPolicyIsRefusedOnCreate() {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("emptyOnlyPolicy");
        request.setIdentifierAuthorizationMode(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY);

        ValidationException e = Assertions
                .assertThrows(ValidationException.class, () -> acmeProfileService.createAcmeProfile(request));
        Assertions.assertTrue(e.getMessage().contains("disable new orders"), "the message points at the alternative");
    }

    @Test
    void preauthorizedOnlyWithEntriesIsAcceptedOnCreate() throws Exception {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("backedOnlyPolicy");
        request.setIdentifierAuthorizationMode(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY);
        request.setPreauthorizedIdentifiers(List.of(entry("apps.example.com")));

        AcmeProfileDto dto = acmeProfileService.createAcmeProfile(request);

        Assertions
                .assertEquals(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY, dto.getIdentifierAuthorizationMode());
        Assertions.assertEquals(1, dto.getPreauthorizedIdentifiers().size());
    }

    @Test
    void aModeOnlyEditCannotStrandAProfileWithoutEntries() throws Exception {
        // The mode arrives without the entries, so the check has to run against the merged profile rather than the
        // request.
        AcmeProfileEditRequestDto modeOnly = new AcmeProfileEditRequestDto();
        modeOnly.setIdentifierAuthorizationMode(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY);
        SecuredUUID acmeProfileUuid = acmeProfile.getSecuredUuid();

        Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfileUuid, modeOnly));
    }

    @Test
    void emptyingThePolicyOfAPreauthorizedOnlyProfileIsRefused() throws Exception {
        acmeProfile.setPreauthorizedIdentifiers(List.of(entry("apps.example.com")));
        acmeProfile.setIdentifierAuthorizationMode(AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY);
        acmeProfileRepository.save(acmeProfile);

        AcmeProfileEditRequestDto clearing = new AcmeProfileEditRequestDto();
        clearing.setPreauthorizedIdentifiers(List.of());
        SecuredUUID acmeProfileUuid = acmeProfile.getSecuredUuid();

        Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfileUuid, clearing));
    }

    @Test
    void anEditOmittingThePolicyKeepsItAndAnEmptyListClearsIt() throws Exception {
        acmeProfile.setPreauthorizedIdentifiers(List.of(entry("apps.example.com")));
        acmeProfileRepository.save(acmeProfile);

        AcmeProfileEditRequestDto unrelated = new AcmeProfileEditRequestDto();
        unrelated.setDescription("edited");
        acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), unrelated);
        Assertions
                .assertEquals(1,
                        acmeProfileRepository
                                .findByUuid(acmeProfile.getUuid())
                                .orElseThrow()
                                .preauthorizedIdentifierList()
                                .size());

        AcmeProfileEditRequestDto cleared = new AcmeProfileEditRequestDto();
        cleared.setPreauthorizedIdentifiers(List.of());
        acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), cleared);
        Assertions
                .assertTrue(acmeProfileRepository
                        .findByUuid(acmeProfile.getUuid())
                        .orElseThrow()
                        .preauthorizedIdentifierList()
                        .isEmpty());
    }

    private static AcmePreauthorizedIdentifierDto entry(String value) {
        AcmePreauthorizedIdentifierDto entry = new AcmePreauthorizedIdentifierDto();
        entry.setType(AcmeIdentifierType.DNS);
        entry.setValue(value);
        entry.setMatchType(AcmeIdentifierMatchType.SUBDOMAIN);
        return entry;
    }

    private void setUpOldConnector() {
        Connector connector = new Connector();
        connector.setVersion(ConnectorVersion.V1);
        connectorRepository.save(connector);
        AuthorityInstanceReference authorityInstanceReference = new AuthorityInstanceReference();
        authorityInstanceReference.setConnectorUuid(connector.getUuid());
        authorityInstanceReferenceRepository.save(authorityInstanceReference);
        RaProfile raProfile = new RaProfile();
        raProfile.setAuthorityInstanceReference(authorityInstanceReference);
        raProfileRepository.save(raProfile);
        acmeProfile.setRaProfile(raProfile);
    }

    @Test
    void testEditAcmeProfile_validationFail() {
        AcmeProfileEditRequestDto request = new AcmeProfileEditRequestDto();
        Assertions
                .assertThrows(NotFoundException.class, () -> acmeProfileService
                        .editAcmeProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), request));
    }

    @Test
    void testRemoveAcmeProfile() throws NotFoundException {
        UUID certificateAssociationsUuid = acmeProfile.getCertificateAssociationsUuid();
        acmeProfileService.deleteAcmeProfile(acmeProfile.getSecuredUuid());
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()));
        Assertions
                .assertTrue(protocolCertificateAssociationsRepository
                        .findByUuid(SecuredUUID.fromUUID(certificateAssociationsUuid))
                        .isEmpty());
    }

    @Test
    void testRemoveAcmeProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> acmeProfileService
                        .getAcmeProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testEnableAcmeProfile() throws NotFoundException {
        acmeProfileService.enableAcmeProfile(acmeProfile.getSecuredUuid());
        Assertions.assertEquals(true, acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()).isEnabled());
    }

    @Test
    void testEnableAcmeProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> acmeProfileService
                        .enableAcmeProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testDisableAcmeProfile() throws NotFoundException {
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
        acmeProfileService.disableAcmeProfile(acmeProfile.getSecuredUuid());
        Assertions.assertEquals(false, acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()).isEnabled());
    }

    @Test
    void testDisableAcmeProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> acmeProfileService
                        .disableAcmeProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testBulkRemove() {
        acmeProfileService.bulkDeleteAcmeProfile(List.of(acmeProfile.getSecuredUuid()));
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()));
    }

    @Test
    void testBulkEnable() throws NotFoundException {
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
        acmeProfileService.bulkEnableAcmeProfile(List.of(acmeProfile.getSecuredUuid()));
        Assertions.assertEquals(true, acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()).isEnabled());
    }

    @Test
    void testBulkDisable() throws NotFoundException {
        acmeProfileService.bulkDisableAcmeProfile(List.of(acmeProfile.getSecuredUuid()));
        Assertions.assertEquals(false, acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid()).isEnabled());
    }

    @Test
    void testGetObjectsForResource() {
        List<NameAndUuidDto> dtos = acmeProfileInternalService.listResourceObjects(SecurityFilter.create(), null, null);
        Assertions.assertEquals(1, dtos.size());
    }

    @Test
    void testGetResourceObject() throws NotFoundException {
        NameAndUuidDto nameAndUuidDto = acmeProfileInternalService.getResourceObjectInternal(acmeProfile.getUuid());
        Assertions.assertNotNull(nameAndUuidDto);
        Assertions.assertEquals(acmeProfile.getName(), nameAndUuidDto.getName());
        Assertions.assertEquals(acmeProfile.getUuid().toString(), nameAndUuidDto.getUuid());

        nameAndUuidDto = acmeProfileInternalService.getResourceObjectExternal(acmeProfile.getSecuredUuid());
        Assertions.assertNotNull(nameAndUuidDto);
        Assertions.assertEquals(acmeProfile.getName(), nameAndUuidDto.getName());
        Assertions.assertEquals(acmeProfile.getUuid().toString(), nameAndUuidDto.getUuid());
    }

    @Test
    void testBulkForceRemove() {
        // Prepare
        AcmeProfile acmeProfile2 = new AcmeProfile();
        acmeProfile2.setName("acmeProfile2");
        acmeProfileRepository.save(acmeProfile2);

        RaProfile raProfile = new RaProfile();
        raProfile.setName("raProfile");
        raProfile.setAcmeProfile(acmeProfile2);
        raProfileRepository.save(raProfile);

        // Act
        List<BulkActionMessageDto> messages = acmeProfileService
                .bulkForceRemoveACMEProfiles(List.of(acmeProfile2.getSecuredUuid()));

        // Verify
        Assertions.assertTrue(messages.isEmpty());
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> acmeProfileService.getAcmeProfile(acmeProfile2.getSecuredUuid()));
        RaProfile updatedRaProfile = raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
        Assertions.assertNull(updatedRaProfile.getAcmeProfile());
    }

    @Test
    void recordsTheCallerAsAuthor_whenForceDeleteDeactivatesAcmeOnAnRaProfile() {
        // given
        RaProfile raProfile = new RaProfile();
        raProfile.setName("lastEditedByAnother");
        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);
        jdbcTemplate
                .update("UPDATE ra_profile SET i_author = 'anotherAdministrator' WHERE uuid = ?", raProfile.getUuid());
        String caller = auditorAware.getCurrentAuditor().orElseThrow();

        // when
        List<BulkActionMessageDto> failures = acmeProfileService
                .bulkForceRemoveACMEProfiles(List.of(acmeProfile.getSecuredUuid()));

        // then
        assertThat(failures).isEmpty();
        assertThat(jdbcTemplate
                .queryForObject("SELECT i_author FROM ra_profile WHERE uuid = ?", String.class, raProfile.getUuid()))
                .isEqualTo(caller);
    }

    @Test
    void testEditAcmeProfile_cannotSetRaProfileToNull_whenAccountsWithDefaultRaProfileExist() {
        // Prepare an ACME account with a default RA profile.
        setUpOldConnector();
        acmeProfileRepository.save(acmeProfile);

        AcmeAccount acmeAccount = new AcmeAccount();
        acmeAccount.setAccountId("test-account-id");
        acmeAccount.setPublicKey("test-public-key");
        acmeAccount.setDefaultRaProfile(true);
        acmeAccount.setEnabled(true);
        acmeAccount.setStatus(AccountStatus.VALID);
        acmeAccount.setTermsOfServiceAgreed(true);
        acmeAccount.setAcmeProfileUuid(acmeProfile.getUuid().toString());
        acmeAccount.setRaProfileUuid(acmeProfile.getRaProfile().getUuid().toString());
        acmeAccountRepository.save(acmeAccount);

        // Act
        AcmeProfileEditRequestDto request = new AcmeProfileEditRequestDto();
        request.setRaProfileUuid(null);
        SecuredUUID acmeProfileUuid = acmeProfile.getSecuredUuid();
        ValidationException exception = Assertions
                .assertThrows(ValidationException.class,
                        () -> acmeProfileService.editAcmeProfile(acmeProfileUuid, request));

        // Verify the error message
        Assertions.assertTrue(exception.getMessage().contains("Cannot remove the RA Profile"));
        Assertions.assertTrue(exception.getMessage().contains("because there are existing ACME accounts"));
    }

    @Test
    void testBulkDeleteAcmeProfile_nonExistentUuid_returnsErrorMessage() {
        SecuredUUID nonExistent = SecuredUUID.fromUUID(UUID.fromString("00000000-0000-0000-0000-000000000001"));

        List<BulkActionMessageDto> messages = acmeProfileService.bulkDeleteAcmeProfile(List.of(nonExistent));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals("00000000-0000-0000-0000-000000000001", messages.getFirst().getUuid());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkForceRemoveACMEProfiles_nonExistentUuid_returnsErrorMessage() {
        SecuredUUID nonExistent = SecuredUUID.fromUUID(UUID.fromString("00000000-0000-0000-0000-000000000001"));

        List<BulkActionMessageDto> messages = acmeProfileService.bulkForceRemoveACMEProfiles(List.of(nonExistent));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals("00000000-0000-0000-0000-000000000001", messages.getFirst().getUuid());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkDeleteAcmeProfile_withAssociatedRaProfile_returnsErrorWithEntityName() {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("linkedRaProfile");
        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);

        List<BulkActionMessageDto> messages = acmeProfileService
                .bulkDeleteAcmeProfile(List.of(acmeProfile.getSecuredUuid()));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals(acmeProfile.getUuid().toString(), messages.getFirst().getUuid());
        Assertions.assertEquals(acmeProfile.getName(), messages.getFirst().getName());
        Assertions.assertNotNull(messages.getFirst().getMessage());
    }

    @Test
    void testBulkForceRemoveACMEProfiles_deleteFailure_returnsErrorWithEntityName() {
        doThrow(new RuntimeException("DB delete error")).when(acmeProfileRepositorySpy).delete(any());

        List<BulkActionMessageDto> messages = acmeProfileService
                .bulkForceRemoveACMEProfiles(List.of(acmeProfile.getSecuredUuid()));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals(acmeProfile.getUuid().toString(), messages.getFirst().getUuid());
        Assertions.assertEquals(acmeProfile.getName(), messages.getFirst().getName());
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
            AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());

            // then
            assertThat(dto.getRaProfile().getUuid()).isEqualTo(raProfileWithoutAuthority.getUuid().toString());
            assertThat(dto.getRaProfile().getAuthorityInstanceUuid()).isNull();
            assertThat(dto.getIssueCertificateAttributes()).isNullOrEmpty();
        }

        @Test
        void removesDefaultRaProfile_whenEditOmitsIt() throws Exception {
            // given
            setUpDefaultRaProfileWithoutAuthority();
            AcmeProfileEditRequestDto request = createEditRequest();

            // when
            AcmeProfileDto dto = acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThat(dto.getRaProfile()).isNull();
        }

        @Test
        void keepsDefaultRaProfile_whenEditNamesIt() throws Exception {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());

            // when
            AcmeProfileDto dto = acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThat(dto.getRaProfile().getUuid()).isEqualTo(raProfileWithoutAuthority.getUuid().toString());
        }

        @Test
        void rejectsEdit_whenItSendsIssueAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setIssueCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable edit = () -> acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThatThrownBy(edit)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("authority has a connector");
        }

        @Test
        void rejectsEdit_whenItSendsRevokeAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = setUpDefaultRaProfileWithoutAuthority();
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setRevokeCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable edit = () -> acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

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
            AcmeProfileEditRequestDto request = createEditRequest();

            // when
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(buildIssueAttributesInfo(connectorOfTheLostAuthority))).isEmpty();
        }

        @Test
        void rejectsCreate_whenItSendsIssueAttributes() {
            // given
            RaProfile raProfileWithoutAuthority = estRouteSeeder.seedRaProfileWithoutAuthority("raProfileOfNewProfile");
            AcmeProfileRequestDto request = createRequestForNewProfile();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setIssueCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable create = () -> acmeProfileService.createAcmeProfile(request);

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
            AcmeProfileRequestDto request = createRequestForNewProfile();
            request.setRaProfileUuid(raProfileWithoutAuthority.getUuid().toString());
            request.setRevokeCertificateAttributes(List.of(domainAttrRequestAttribute));

            // when
            ThrowingCallable create = () -> acmeProfileService.createAcmeProfile(request);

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
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(acmeProfile.getRaProfile().getUuid().toString());

            // when
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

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
            acmeProfileService.updateRaProfile(acmeProfile.getSecuredUuid(), replacement.getUuid().toString());

            // then
            assertThat(attributeEngine
                    .getObjectDataAttributesContent(buildIssueAttributesInfo(connectorOfTheLostAuthority))).isEmpty();
        }

        // ── Helpers ──────────────────────────────────────────────────────────

        private RaProfile setUpDefaultRaProfileWithoutAuthority() {
            RaProfile raProfile = estRouteSeeder.seedRaProfileWithoutAuthority("raProfileWithoutAuthority");
            acmeProfile.setRaProfile(raProfile);
            acmeProfileRepository.save(acmeProfile);
            return raProfile;
        }

        private void removeAuthorityOfDefaultRaProfile() {
            RaProfile raProfile = acmeProfile.getRaProfile();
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
            AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());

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
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnConnector.getUuid().toString());
            request
                    .setIssueCertificateAttributes(List
                            .of(aDataAttributeValue()
                                    .withUuid(attributeUuid)
                                    .withName(STORED_ISSUE_ATTRIBUTE)
                                    .withStringContent(writtenByTheEdit)
                                    .build()));
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // when
            AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());

            // then
            assertThat(dto.getIssueCertificateAttributes())
                    .singleElement()
                    .extracting(AcmeProfileServiceITest::readSingleContent)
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
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnConnector.getUuid().toString());
            request
                    .setRevokeCertificateAttributes(List
                            .of(aDataAttributeValue()
                                    .withUuid(attributeUuid)
                                    .withName(STORED_ISSUE_ATTRIBUTE)
                                    .withStringContent(writtenByTheEdit)
                                    .build()));
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // when
            AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());

            // then
            assertThat(dto.getRevokeCertificateAttributes())
                    .singleElement()
                    .extracting(AcmeProfileServiceITest::readSingleContent)
                    .isEqualTo(writtenByTheEdit);
        }

        @Test
        void deletesStoredConnectorAttributes_whenEditMovesToAnotherConnector() throws Exception {
            // given
            UUID previousConnector = setUpDefaultRaProfileOnConnector();
            RaProfile raProfileOnAnotherConnector = estRouteSeeder
                    .seedRaProfile(connectorServer, "raProfileOnAnotherConnector");
            AuthorityV2ConnectorStubs.on(connectorServer).stubIssueAttributes().stubRevokeAttributes();
            AcmeProfileEditRequestDto request = createEditRequest();
            request.setRaProfileUuid(raProfileOnAnotherConnector.getUuid().toString());

            // when
            acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThat(attributeEngine.getObjectDataAttributesContent(buildIssueAttributesInfo(previousConnector)))
                    .isEmpty();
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
            AcmeProfileDto dto = acmeProfileService.getAcmeProfile(acmeProfile.getSecuredUuid());

            // then
            assertThat(dto.getCertificateAssociations().getCustomAttributes()).isEmpty();
        }

        @Test
        void keepsHiddenAttribute_whenCallerWhoIsNotItsMemberEdits() throws Exception {
            // given
            UUID associationUuid = saveAssociationWithDomainAttribute();
            restrictObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS);
            AcmeProfileEditRequestDto request = createEditRequest();

            // when
            AcmeProfileDto dto = acmeProfileService.editAcmeProfile(acmeProfile.getSecuredUuid(), request);

            // then
            assertThat(dto.getCertificateAssociations().getCustomAttributes()).isEmpty();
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
            acmeProfile.setCertificateAssociations(associations);
            acmeProfile.setCertificateAssociationsUuid(associations.getUuid());
            acmeProfileRepository.save(acmeProfile);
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
        acmeProfile.setRaProfile(raProfile);
        acmeProfileRepository.save(acmeProfile);
        return connectorUuid;
    }

    private ObjectAttributeContentInfo buildIssueAttributesInfo(UUID connectorUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                .connector(connectorUuid)
                .operation(AttributeOperation.CERTIFICATE_ISSUE)
                .build();
    }

    private static AcmeProfileEditRequestDto createEditRequest() {
        AcmeProfileEditRequestDto request = new AcmeProfileEditRequestDto();
        request.setDnsResolverIp("localhost");
        request.setDnsResolverPort("53");
        return request;
    }

    private static AcmeProfileRequestDto createRequestForNewProfile() {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName("profileWithDefaultRaProfile");
        request.setDnsResolverIp("localhost");
        request.setDnsResolverPort("53");
        return request;
    }

    private static Object readSingleContent(ResponseAttribute attribute) {
        return ((ResponseAttributeV3) attribute).getContent().getFirst().getData();
    }
}
