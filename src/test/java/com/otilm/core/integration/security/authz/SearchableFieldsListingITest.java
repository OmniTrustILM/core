package com.otilm.core.integration.security.authz;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.client.certificate.CertificateSearchRequestDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.enums.PlatformEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.logging.enums.AuthMethod;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.FilterFieldType;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.GroupAssociation;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.GroupAssociationRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.dao.repository.LocationRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authn.PlatformAuthenticationToken;
import com.otilm.core.security.authn.PlatformUserDetails;
import com.otilm.core.security.authn.client.AuthenticationInfo;
import com.otilm.core.security.authz.SecuredResource;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.opa.dto.OpaObjectAccessResult;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.CryptographicKeyExternalService;
import com.otilm.core.service.ResourceExternalService;
import com.otilm.core.service.SecretExternalService;
import com.otilm.core.service.VaultProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.WireMockPorts;
import com.otilm.core.util.seeders.AcmeAccountSeeder;
import com.otilm.core.util.seeders.EstRouteSeeder;
import com.otilm.core.util.seeders.SecretSeeder;
import com.otilm.core.util.seeders.TokenProfileSeeder;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The searchable-field catalogue of an owned resource is served to whoever the resource is listed for, which is more
 * than the holders of a list grant: owners and group members list the objects they may see.
 */
@AutoConfigureMockMvc
class SearchableFieldsListingITest extends BaseSpringBootTest {

    private static final String USER_UUID = "3f0e2f43-9a3c-4c5e-8a43-0f1d2b7a6c11";

    private static final String OWNER_USERNAME = "owner";

    private static final String GROUP_NAME = "stored group";

    private static final String RA_PROFILE_NAME = "stored RA profile";

    private static final String LOCATION_NAME = "stored location";

    private static final String RULE_FIELD_PATH = "$[?(@.filterFieldSource == 'property')].searchFieldData[?(@.fieldIdentifier == 'RA_PROFILE_NAME')]";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CertificateUploadService uploadService;

    @Autowired
    private CvcCertificateRepository cvcCertificateRepository;

    @Autowired
    private CertificateExternalService certificateService;

    @Autowired
    private CryptographicKeyExternalService cryptographicKeyService;

    @Autowired
    private SecretExternalService secretService;

    @Autowired
    private ResourceExternalService resourceService;

    @Autowired
    private OwnerAssociationRepository ownerAssociationRepository;

    @Autowired
    private GroupRepository groupRepository;

    @Autowired
    private GroupAssociationRepository groupAssociationRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    @Autowired
    private LocationRepository locationRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CertificateContentRepository certificateContentRepository;

    @Autowired
    private SecretSeeder secretSeeder;

    @Autowired
    private EstRouteSeeder estRouteSeeder;

    @Autowired
    private TokenProfileSeeder tokenProfileSeeder;

    @Autowired
    private AcmeAccountSeeder acmeAccountSeeder;

    @Autowired
    private VaultProfileExternalService vaultProfileService;

    private WireMockServer authServiceMock;

    @BeforeEach
    void startAuthService() {
        authServiceMock = new WireMockServer(WireMockPorts.AUTH_SERVICE);
        authServiceMock.start();
        WireMock.configureFor("localhost", authServiceMock.port());
        authServiceMock
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/auth/users"))
                        .willReturn(WireMock.okJson("{\"data\": [{\"username\": \"%s\"}]}".formatted(OWNER_USERNAME))));
    }

    @AfterEach
    void stopAuthService() {
        authServiceMock.stop();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void returnsFields_whenTheUserWithoutAListGrantOwnsAnObject(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        injectProfile(false, "[]");
        saveOwner(resource, UUID.fromString(USER_UUID));

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertThat(fields).isNotEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void returnsFields_whenTheUserWithoutAListGrantIsMemberOfAGroupAnObjectIsAssignedTo(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        Group group = saveGroup();
        saveGroupAssociation(resource, group);
        injectProfile(false, """
                [{
                    "name": "groups",
                    "allowAllActions": false,
                    "actions": [],
                    "objects": [{"uuid": "%s", "name": "members", "allow": ["members"], "deny": []}]
                }]
                """.formatted(group.getUuid()));

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertThat(fields).isNotEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void deniesFields_whenTheUserHasNoListGrantAndNoObjectOwnedOrSharedThroughAGroup(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        saveOwner(resource, UUID.randomUUID());
        saveGroupAssociation(resource, saveGroup());
        injectProfile(false, "[]");

        // when
        ThrowingCallable listSearchableFields = () -> searchableFields(resource);

        // then
        assertThatThrownBy(listSearchableFields).isInstanceOf(AccessDeniedException.class);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void returnsFields_whenTheResourceLevelListCheckDeniesButTheProfileAllowsAllResources(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        injectProfile(true, "[]");

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertThat(fields).isNotEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void returnsFieldsWithoutStoredValueLists_whenTheProfileGrantsOnlyCreateOnTheResource(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        injectProfile(false, """
                [{"name": "%s", "allowAllActions": false, "actions": ["create"], "objects": []}]
                """.formatted(resource.getCode()));
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void returnsFieldsWithoutStoredValueLists_whenTheProfileGrantsListOnlyOnAnObject(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        injectProfile(false, """
                [{
                    "name": "%s",
                    "allowAllActions": false,
                    "actions": [],
                    "objects": [{"uuid": "%s", "name": "listed", "allow": ["list"], "deny": []}]
                }]
                """.formatted(resource.getCode(), UUID.randomUUID()));
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void withholdsStoredValueLists_whenTheUserListsOnlyAsAnOwner(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        injectProfile(false, "[]");
        saveOwner(resource, UUID.fromString(USER_UUID));
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void withholdsStoredValueLists_whenTheUserListsOnlyAsAGroupMember(Resource resource) {
        // given
        denyResourceAccess(resource, ResourceAction.LIST);
        Group group = saveGroup();
        saveGroupAssociation(resource, group);
        injectProfile(false, """
                [{
                    "name": "groups",
                    "allowAllActions": false,
                    "actions": [],
                    "objects": [{"uuid": "%s", "name": "members", "allow": ["members"], "deny": []}]
                }]
                """.formatted(group.getUuid()));
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void withholdsStoredValueLists_whenTheListVotePassesButTheObjectFilterAllowsOnlySomeObjects(Resource resource) {
        // given
        injectProfile(false, "[]");
        restrictObjectAccess(resource, ResourceAction.LIST);
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY"})
    void withholdsStoredValueLists_whenTheObjectFilterDeniesOneObject(Resource resource) {
        // given
        injectProfile(false, "[]");
        forbidObjectAccess(resource, ResourceAction.LIST, List.of(UUID.randomUUID()));
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @ParameterizedTest
    @CsvSource({"CERTIFICATE, RA_PROFILE", "CRYPTOGRAPHIC_KEY, TOKEN"})
    void withholdsStoredValueLists_whenTheListingParentIsRestricted(Resource resource, Resource parent) {
        // given
        injectProfile(false, "[]");
        restrictObjectAccess(parent, ResourceAction.MEMBERS);
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertStoredValuesWithheld(fields, resource);
    }

    @Test
    void offersRuleFieldStoredValuesAsInput_whenTheUserMayListOnlySomeCertificates() throws Exception {
        // given
        seedOwnedCertificate();
        restrictObjectAccess(Resource.CERTIFICATE, ResourceAction.LIST);

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        SearchFieldDataDto keySize = field(fields, FilterField.KEY_SIZE);
        assertThat(keySize.getValue()).isNull();
        assertThat(keySize.getType()).isEqualTo(FilterFieldType.NUMBER);
    }

    @Test
    void listsRuleFieldStoredValues_whenTheUserMayListEveryCertificate() throws Exception {
        // given
        seedOwnedCertificate();

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(valuesOf(field(fields, FilterField.KEY_SIZE))).containsExactly(2048);
    }

    @Test
    void listsOnlyCatalogueRaProfilesUnderPermittedAuthorities_whenTheUserMayListSomeAuthorities() throws Exception {
        // given
        restrictRaProfilesToOnePermittedAuthority();

        // when
        List<SearchFieldDataByGroupDto> catalogue = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(catalogue, FilterField.RA_PROFILE_NAME))).containsExactly(RA_PROFILE_NAME);
    }

    @Test
    void listsOnlyRuleFieldRaProfilesUnderPermittedAuthorities_whenTheUserMayListSomeAuthorities() throws Exception {
        // given
        restrictRaProfilesToOnePermittedAuthority();

        // when
        List<SearchFieldDataByGroupDto> ruleFields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(valuesOf(field(ruleFields, FilterField.RA_PROFILE_NAME)))
                .extracting(value -> ((NameAndUuidDto) value).getName())
                .containsExactly(RA_PROFILE_NAME);
    }

    @Test
    void listsOnlyRaProfileObjectsUnderPermittedAuthorities_whenTheUserMayListSomeAuthorities() throws Exception {
        // given
        UUID permittedAuthority = estRouteSeeder.seedRaProfile(RA_PROFILE_NAME).getAuthorityInstanceReferenceUuid();
        estRouteSeeder.seedRaProfile("hidden RA profile");
        restrictObjectAccess(Resource.AUTHORITY, ResourceAction.LIST, List.of(permittedAuthority));

        // when
        MvcResult result = mockMvc.perform(get("/v1/auth/resources/raProfiles/objects")).andReturn();

        // then
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        List<String> names = JsonPath.read(result.getResponse().getContentAsString(), "$[*].name");
        assertThat(names).containsExactly(RA_PROFILE_NAME);
    }

    @ParameterizedTest
    @CsvSource({"CERTIFICATE, LIST", "RA_PROFILE, MEMBERS"})
    void offersRuleFieldStoredValuesAsInput_whenTheListingVoteDenies(Resource deniedResource,
            ResourceAction deniedAction) throws Exception {
        // given
        seedOwnedCertificate();
        denyResourceAccess(deniedResource, deniedAction);

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        SearchFieldDataDto keySize = field(fields, FilterField.KEY_SIZE);
        assertThat(keySize.getValue()).isNull();
        assertThat(keySize.getType()).isEqualTo(FilterFieldType.NUMBER);
    }

    @Test
    void offersRaProfileAsText_whenTheUserMayNotListAuthorities() {
        // given
        estRouteSeeder.seedRaProfile(RA_PROFILE_NAME);
        denyResourceAccess(Resource.AUTHORITY, ResourceAction.LIST);
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertOfferedAsText(field(fields, FilterField.RA_PROFILE_NAME));
    }

    @Test
    void listsNoRuleFieldRaProfiles_whenTheUserMayNotListAuthorities() throws Exception {
        // given
        estRouteSeeder.seedRaProfile(RA_PROFILE_NAME);
        denyResourceAccess(Resource.AUTHORITY, ResourceAction.LIST);

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(valuesOf(field(fields, FilterField.RA_PROFILE_NAME))).isEmpty();
    }

    @Test
    void deniesRaProfileObjects_whenTheUserMayNotListAuthorities() throws Exception {
        // given
        estRouteSeeder.seedRaProfile(RA_PROFILE_NAME);
        denyResourceAccess(Resource.AUTHORITY, ResourceAction.LIST);

        // when
        MvcResult result = mockMvc.perform(get("/v1/auth/resources/raProfiles/objects")).andReturn();

        // then
        assertThat(result.getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void listsOwnedCertificateObjects_whenTheUserMayNotListMembersOfItsRaProfile() throws Exception {
        // given
        UUID owned = seedOwnedCertificate();
        CertificateContent content = certificateContentRepository
                .save(aCertificateContent().withContent("content-" + UUID.randomUUID()).build());
        certificateRepository
                .save(aCertificate()
                        .withSerialNumber("43")
                        .withState(CertificateState.ISSUED)
                        .withValidationStatus(CertificateValidationStatus.VALID)
                        .withCertificateContentId(content.getId())
                        .build());
        denyResourceAccess(Resource.RA_PROFILE, ResourceAction.MEMBERS);
        denyObjectAccess(Resource.RA_PROFILE, ResourceAction.MEMBERS);
        denyObjectAccess(Resource.GROUP, ResourceAction.MEMBERS);
        injectProfile(OWNER_USERNAME, false, "[]");

        // when
        List<NameAndUuidDto> objects = resourceService
                .getResourceObjects(SecuredResource.fromResource(Resource.CERTIFICATE), SecurityFilter.create(),
                        List.of(), null);

        // then
        assertThat(objects).extracting(NameAndUuidDto::getUuid).containsExactly(owned.toString());
    }

    @ParameterizedTest
    @CsvSource({"TOKEN_PROFILE, TOKEN", "VAULT_PROFILE, VAULT", "ACME_ACCOUNT, ACME_PROFILE"})
    void listsOnlyObjectsUnderPermittedParents_whenTheUserMayListSomeParents(Resource resource, Resource parent)
            throws Exception {
        // given
        ListedChild permitted = seedListedChild(resource, "permitted");
        seedListedChild(resource, "hidden");
        restrictObjectAccess(parent, ResourceAction.LIST, List.of(permitted.parentUuid()));

        // when
        MvcResult result = mockMvc
                .perform(get("/v1/auth/resources/{resource}/objects", resource.getCode()))
                .andReturn();

        // then
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        List<String> uuids = JsonPath.read(result.getResponse().getContentAsString(), "$[*].uuid");
        assertThat(uuids).containsExactly(permitted.uuid().toString());
    }

    @Test
    void listsOnlyPermittedVaultsInTheVaultProfileCatalogue_whenTheUserMayListSomeVaults() {
        // given
        VaultProfile permitted = secretSeeder.seedVaultProfile("permitted");
        secretSeeder.seedVaultProfile("hidden");
        restrictObjectAccess(Resource.VAULT, ResourceAction.LIST, List.of(permitted.getVaultInstanceUuid()));

        // when
        List<SearchFieldDataByGroupDto> fields = vaultProfileService.getSearchableFieldInformation();

        // then
        assertThat(valuesOf(field(fields, FilterField.VAULT_PROFILE_VAULT_INSTANCE)))
                .containsExactly("vault-permitted");
    }

    @Test
    void keepsFixedSecretStateValues_whenTheUserListsSecretsOnlyAsAnOwner() {
        // given
        denyResourceAccess(Resource.SECRET, ResourceAction.LIST);
        injectProfile(false, "[]");
        saveOwner(Resource.SECRET, UUID.fromString(USER_UUID));

        // when
        List<SearchFieldDataByGroupDto> fields = secretService.getSearchableFieldInformation();

        // then
        assertThat(field(fields, FilterField.SECRET_STATE).getType()).isEqualTo(FilterFieldType.LIST);
        assertThat(valuesOf(field(fields, FilterField.SECRET_STATE))).isNotEmpty();
    }

    @Test
    void keepsFixedSecretStateValues_whenTheUserListsSecretsOnlyAsAGroupMember() {
        // given
        denyResourceAccess(Resource.SECRET, ResourceAction.LIST);
        Group group = saveGroup();
        saveGroupAssociation(Resource.SECRET, group);
        injectProfile(false, """
                [{
                    "name": "groups",
                    "allowAllActions": false,
                    "actions": [],
                    "objects": [{"uuid": "%s", "name": "members", "allow": ["members"], "deny": []}]
                }]
                """.formatted(group.getUuid()));

        // when
        List<SearchFieldDataByGroupDto> fields = secretService.getSearchableFieldInformation();

        // then
        assertThat(field(fields, FilterField.SECRET_STATE).getType()).isEqualTo(FilterFieldType.LIST);
        assertThat(valuesOf(field(fields, FilterField.SECRET_STATE))).isNotEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void returnsStoredValueLists_whenTheResourceLevelListCheckAllows(Resource resource) {
        // given — the resource-level list check allows by default, and the profile carries no grant
        injectProfile(false, "[]");
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertThat(field(fields, groupField(resource)).getType()).isEqualTo(FilterFieldType.LIST);
        assertThat(valuesOf(field(fields, groupField(resource)))).contains(GROUP_NAME);
        assertThat(valuesOf(field(fields, ownerField(resource)))).contains(OWNER_USERNAME);
        if (resource == Resource.CERTIFICATE) {
            assertThat(valuesOf(field(fields, FilterField.RA_PROFILE_NAME))).contains(RA_PROFILE_NAME);
            assertThat(valuesOf(field(fields, FilterField.CERT_LOCATION_NAME))).contains(LOCATION_NAME);
        }
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"CERTIFICATE", "CRYPTOGRAPHIC_KEY", "SECRET"})
    void offersGroupAndOwnerAsText_whenTheUserMayListNeitherGroupsNorUsers(Resource resource) {
        // given
        injectProfile(false, """
                [{"name": "%s", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """.formatted(resource.getCode()));
        denyResourceAccess(Resource.GROUP, ResourceAction.LIST);
        denyObjectAccess(Resource.GROUP, ResourceAction.LIST);
        denyResourceAccess(Resource.USER, ResourceAction.LIST);
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = searchableFields(resource);

        // then
        assertOfferedAsText(field(fields, groupField(resource)));
        assertOfferedAsText(field(fields, ownerField(resource)));
    }

    @Test
    void offersRaProfileAsText_whenTheUserMayListCertificatesButNoRaProfile() {
        // given
        denyResourceAccess(Resource.RA_PROFILE, ResourceAction.LIST);
        denyObjectAccess(Resource.RA_PROFILE, ResourceAction.LIST);
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);
        seedStoredValues();

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertOfferedAsText(field(fields, FilterField.RA_PROFILE_NAME));
        assertThat(valuesOf(field(fields, FilterField.CERT_LOCATION_NAME))).containsExactly(LOCATION_NAME);
    }

    @Test
    void listsOnlyPermittedRaProfiles_whenTheUserMayListSomeOfThem() {
        // given
        RaProfile permitted = saveRaProfile();
        estRouteSeeder.seedRaProfileWithoutAuthority("hidden RA profile");
        restrictObjectAccess(Resource.RA_PROFILE, ResourceAction.LIST, List.of(permitted.getUuid()));
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        SearchFieldDataDto raProfileField = field(fields, FilterField.RA_PROFILE_NAME);
        assertThat(raProfileField.getType()).isEqualTo(FilterFieldType.LIST);
        assertThat(valuesOf(raProfileField)).containsExactly(RA_PROFILE_NAME);
    }

    @Test
    void listsOnlyPermittedOwners_whenTheUserMayListSomeUsers() {
        // given
        String permittedUuid = UUID.randomUUID().toString();
        authServiceMock.stubFor(WireMock.get(WireMock.urlPathEqualTo("/auth/users")).willReturn(WireMock.okJson("""
                {"data": [{"uuid": "%s", "username": "%s"}, {"uuid": "%s", "username": "hidden"}]}
                """.formatted(permittedUuid, OWNER_USERNAME, UUID.randomUUID()))));
        restrictObjectAccess(Resource.USER, ResourceAction.LIST, List.of(UUID.fromString(permittedUuid)));
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(fields, FilterField.OWNER))).containsExactly(OWNER_USERNAME);
    }

    @Test
    void listsAllButTheDeniedOwner_whenTheUserMayListUsersExceptOne() {
        // given
        UUID deniedUuid = UUID.randomUUID();
        authServiceMock.stubFor(WireMock.get(WireMock.urlPathEqualTo("/auth/users")).willReturn(WireMock.okJson("""
                {"data": [{"uuid": "%s", "username": "%s"}, {"uuid": "%s", "username": "denied"}]}
                """.formatted(UUID.randomUUID(), OWNER_USERNAME, deniedUuid))));
        forbidObjectAccess(Resource.USER, ResourceAction.LIST, List.of(deniedUuid));
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(fields, FilterField.OWNER))).containsExactly(OWNER_USERNAME);
    }

    @Test
    void offersTheCertificateTypeAndTheCvcFields_whenListingTheCertificateFields() {
        // given
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(fields, FilterField.CERTIFICATE_TYPE))).containsExactly("X.509", "CVC");
        assertThat(valuesOf(field(fields, FilterField.CVC_ROLE)))
                .containsExactly("cvca", "dv-domestic", "dv-foreign", "terminal");
        assertThat(field(fields, FilterField.HOLDER_REFERENCE).getType()).isEqualTo(FilterFieldType.STRING);
        assertThat(field(fields, FilterField.AUTHORITY_REFERENCE).getType()).isEqualTo(FilterFieldType.STRING);
        assertThat(valuesOf(field(fields, FilterField.CVC_ACCESS_RIGHT)))
                .contains("Read DG4 (iris)", "Write DG22", "Generate electronic signature");
        assertThat(field(fields, FilterField.CVC_TERMINAL_TYPE).getPlatformEnum())
                .isEqualTo(PlatformEnum.CVC_TERMINAL_TYPE);
    }

    @Test
    void offersTheCvcFieldsExceptTheAccessRight_whenListingTheRuleFieldsOfCertificates() throws Exception {
        // given
        injectProfile(true, "[]");

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(extractIdentifiers(fields))
                .contains(FilterField.HOLDER_REFERENCE.name(), FilterField.AUTHORITY_REFERENCE.name(),
                        FilterField.CVC_ROLE.name(), FilterField.CVC_TERMINAL_TYPE.name())
                .doesNotContain(FilterField.CVC_ACCESS_RIGHT.name());
    }

    @Test
    void offersTheFixedRolesAndTheTerminalTypeEnum_whenListingTheRuleFieldsOfCertificates() throws Exception {
        // given
        injectProfile(true, "[]");

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(valuesOf(field(fields, FilterField.CVC_ROLE)))
                .containsExactly("cvca", "dv-domestic", "dv-foreign", "terminal");
        assertThat(field(fields, FilterField.CVC_TERMINAL_TYPE).getPlatformEnum())
                .isEqualTo(PlatformEnum.CVC_TERMINAL_TYPE);
    }

    @Test
    void offersTheStoredTerminalTypeWithNoName_whenTheUserMayListEveryCertificate() throws Exception {
        // given
        var unnamedTerminalType = "0.4.0.127.0.7.3.1.2.9";
        storeDocumentVerifierOfTerminalType(unnamedTerminalType);
        injectProfile(true, "[]");

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(fields, FilterField.CVC_TERMINAL_TYPE)))
                .containsExactly("0.4.0.127.0.7.3.1.2.1", "0.4.0.127.0.7.3.1.2.2", "0.4.0.127.0.7.3.1.2.3",
                        unnamedTerminalType);
    }

    @Test
    void offersOnlyTheNamedTerminalTypes_whenTheUserMayListOnlyAnObjectAndACvcStatesAnUnnamedOne() throws Exception {
        // given
        var unnamedTerminalTypeOfAHiddenCvc = "0.4.0.127.0.7.3.1.2.9";
        storeDocumentVerifierOfTerminalType(unnamedTerminalTypeOfAHiddenCvc);
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.LIST);
        injectProfile(false, """
                [{
                    "name": "certificates",
                    "allowAllActions": false,
                    "actions": [],
                    "objects": [{"uuid": "%s", "name": "listed", "allow": ["list"], "deny": []}]
                }]
                """.formatted(UUID.randomUUID()));

        // when
        List<SearchFieldDataByGroupDto> fields = certificateService.getSearchableFieldInformationByGroup();

        // then
        assertThat(valuesOf(field(fields, FilterField.CVC_TERMINAL_TYPE)))
                .containsExactly("0.4.0.127.0.7.3.1.2.1", "0.4.0.127.0.7.3.1.2.2", "0.4.0.127.0.7.3.1.2.3");
        assertThat(field(fields, FilterField.CVC_TERMINAL_TYPE).getPlatformEnum())
                .isEqualTo(PlatformEnum.CVC_TERMINAL_TYPE);
    }

    @Test
    void listsNoRuleFieldRaProfiles_whenTheUserHasNoRaProfileAccess() throws Exception {
        // given
        saveRaProfile();
        denyResourceAccess(Resource.RA_PROFILE, ResourceAction.LIST);

        // when
        MvcResult result = mockMvc.perform(get("/v1/resources/certificates/filters/rules")).andReturn();

        // then
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        String body = result.getResponse().getContentAsString();
        List<String> types = JsonPath.read(body, RULE_FIELD_PATH + ".type");
        List<List<Object>> values = JsonPath.read(body, RULE_FIELD_PATH + ".value");
        assertThat(types).containsExactly("list");
        assertThat(values).singleElement().asInstanceOf(InstanceOfAssertFactories.LIST).isEmpty();
    }

    @Test
    void listsOnlyPermittedRuleFieldRaProfiles_whenTheUserMayListSomeOfThem() throws Exception {
        // given
        RaProfile permitted = saveRaProfile();
        estRouteSeeder.seedRaProfileWithoutAuthority("hidden RA profile");
        restrictObjectAccess(Resource.RA_PROFILE, ResourceAction.LIST, List.of(permitted.getUuid()));

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService
                .listResourceRuleFilterFields(Resource.CERTIFICATE, false);

        // then
        assertThat(valuesOf(field(fields, FilterField.RA_PROFILE_NAME)))
                .extracting(value -> ((NameAndUuidDto) value).getName())
                .containsExactly(RA_PROFILE_NAME);
    }

    @ParameterizedTest
    @CsvSource(textBlock = """
            RA_PROFILE_NAME,   stored RA profile, 1
            RA_PROFILE_NAME,   another profile,   0
            KEY_SIZE,          2048,              1
            KEY_SIZE,          4096,              0
            GROUP_NAME,        stored group,      1
            GROUP_NAME,        another group,     0
            OWNER,             owner,             1
            OWNER,             someone else,      0
            SECRET_GROUP_NAME, stored group,      1
            SECRET_GROUP_NAME, another group,     0
            SECRET_OWNER,      owner,             1
            SECRET_OWNER,      someone else,      0
            """)
    void matchesTypedValues_whenAnOwnerFiltersByAWithheldField(FilterField field, String typedValue,
            int expectedCount) {
        // given
        Resource resource = field.getRootResource();
        denyResourceAccess(resource, ResourceAction.LIST);
        if (field.getFieldResource() != null) {
            denyResourceAccess(field.getFieldResource(), ResourceAction.LIST);
            denyObjectAccess(field.getFieldResource(), ResourceAction.LIST);
        }
        injectProfile(false, "[]");
        UUID ownedObjectUuid = resource == Resource.CERTIFICATE ? seedOwnedCertificate() : seedOwnedSecret();
        SearchFieldDataDto offered = field(searchableFields(resource), field);
        assertThat(offered.getValue()).isNull();
        assertThat(offered.getType()).isEqualTo(withheldType(field));
        allowListingOnlyOf(resource, ownedObjectUuid);

        // when
        int matching = objectsMatching(resource, field, typedValue);

        // then
        assertThat(matching).isEqualTo(expectedCount);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static void assertOfferedAsText(SearchFieldDataDto field) {
        assertThat(field.getValue()).as(field.getFieldIdentifier()).isNull();
        assertThat(field.getType()).as(field.getFieldIdentifier()).isEqualTo(FilterFieldType.STRING);
    }

    private UUID seedOwnedCertificate() {
        CertificateContent content = certificateContentRepository
                .save(aCertificateContent().withContent("content-" + UUID.randomUUID()).build());
        Certificate certificate = aCertificate()
                .withSerialNumber("42")
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withCertificateContentId(content.getId())
                .withRaProfile(saveRaProfile())
                .build();
        certificate.setKeySize(2048);
        UUID certificateUuid = certificateRepository.save(certificate).getUuid();
        associateWithStoredGroupAndOwner(Resource.CERTIFICATE, certificateUuid);
        return certificateUuid;
    }

    private UUID seedOwnedSecret() {
        UUID secretUuid = secretSeeder.seedBasicAuthSecret("owned secret", "username", "password").getUuid();
        associateWithStoredGroupAndOwner(Resource.SECRET, secretUuid);
        return secretUuid;
    }

    private void associateWithStoredGroupAndOwner(Resource resource, UUID objectUuid) {
        Group group = new Group();
        group.setName(GROUP_NAME);
        saveGroupAssociation(resource, objectUuid, groupRepository.save(group));
        saveOwner(resource, objectUuid, UUID.fromString(USER_UUID));
    }

    // The listing itself is authorized by the method policy and scoped by the object filter to what the owner holds.
    private void allowListingOnlyOf(Resource resource, UUID objectUuid) {
        mockSuccessfulCheckResourceAccess();
        OpaObjectAccessResult ownedOnly = new OpaObjectAccessResult();
        ownedOnly.setActionAllowedForGroupOfObjects(false);
        ownedOnly.setAllowedObjects(List.of(objectUuid.toString()));
        ownedOnly.setForbiddenObjects(List.of());
        when(opaClient
                .checkObjectAccess(Mockito.any(),
                        Mockito
                                .argThat(req -> req != null && req.getProperties() != null
                                        && resource.getCode().equals(req.getProperties().get("name"))
                                        && ResourceAction.LIST.getCode().equals(req.getProperties().get("action"))),
                        Mockito.any(), Mockito.any()))
                .thenReturn(ownedOnly);
    }

    private int objectsMatching(Resource resource, FilterField field, String typedValue) {
        List<SearchFilterRequestDto> filters = List
                .of(new SearchFilterRequestDto(FilterFieldSource.PROPERTY, field.name(), FilterConditionOperator.EQUALS,
                        typedValue));
        if (resource == Resource.CERTIFICATE) {
            CertificateSearchRequestDto request = new CertificateSearchRequestDto();
            request.setFilters(filters);
            return certificateService.listCertificates(SecurityFilter.create(), request).getCertificates().size();
        }
        SearchRequestDto request = new SearchRequestDto();
        request.setFilters(filters);
        return secretService.listSecrets(request, SecurityFilter.create()).getItems().size();
    }

    private static FilterFieldType withheldType(FilterField field) {
        return field == FilterField.KEY_SIZE || field == FilterField.ALT_KEY_SIZE
                ? FilterFieldType.NUMBER
                : FilterFieldType.STRING;
    }

    private static void assertStoredValuesWithheld(List<SearchFieldDataByGroupDto> fields, Resource resource) {
        for (FilterField withheld : withheldFields(resource)) {
            SearchFieldDataDto field = field(fields, withheld);
            assertThat(field.getValue()).as(withheld.name()).isNull();
            assertThat(field.getType()).as(withheld.name()).isEqualTo(withheldType(withheld));
            assertThat(field.isMultiValue()).as(withheld.name()).isFalse();
            assertThat(field.getConditions()).as(withheld.name()).contains(FilterConditionOperator.EQUALS);
        }
        assertThat(valuesOf(field(fields, stateField(resource))))
                .as("a fixed enumeration keeps its values")
                .isNotEmpty();
    }

    private void storeDocumentVerifierOfTerminalType(String terminalType) throws Exception {
        uploadService.upload(Base64.getEncoder().encodeToString(CvcFixtures.read("dv.cvc-der")), List.of(), true);
        CvcCertificateEntity dv = cvcCertificateRepository.findByHolderReference("SEILMDV00001").getFirst();
        dv.setTerminalType(terminalType);
        cvcCertificateRepository.save(dv);
    }

    private void seedStoredValues() {
        Group group = new Group();
        group.setName(GROUP_NAME);
        groupRepository.save(group);
        saveRaProfile();
        Location location = new Location();
        location.setName(LOCATION_NAME);
        locationRepository.save(location);
    }

    private RaProfile saveRaProfile() {
        RaProfile raProfile = new RaProfile();
        raProfile.setName(RA_PROFILE_NAME);
        return raProfileRepository.save(raProfile);
    }

    private ListedChild seedListedChild(Resource resource, String name) {
        return switch (resource) {
            case TOKEN_PROFILE -> {
                TokenProfile tokenProfile = tokenProfileSeeder.seedTokenProfile(name);
                yield new ListedChild(tokenProfile.getUuid(), tokenProfile.getTokenInstanceReferenceUuid());
            }
            case VAULT_PROFILE -> {
                VaultProfile vaultProfile = secretSeeder.seedVaultProfile(name);
                yield new ListedChild(vaultProfile.getUuid(), vaultProfile.getVaultInstanceUuid());
            }
            case ACME_ACCOUNT -> {
                AcmeAccount acmeAccount = acmeAccountSeeder
                        .seedAcmeAccount(name, estRouteSeeder.seedRaProfileWithoutAuthority(name));
                yield new ListedChild(acmeAccount.getUuid(), acmeAccount.getAcmeProfileUuid());
            }
            default -> throw new IllegalArgumentException("No listing parent seeded for " + resource);
        };
    }

    private record ListedChild(UUID uuid, UUID parentUuid) {
    }

    private static List<FilterField> withheldFields(Resource resource) {
        return switch (resource) {
            case CERTIFICATE -> List
                    .of(FilterField.SIGNATURE_ALGORITHM, FilterField.ALT_SIGNATURE_ALGORITHM,
                            FilterField.PUBLIC_KEY_ALGORITHM, FilterField.ALT_PUBLIC_KEY_ALGORITHM,
                            FilterField.KEY_SIZE, FilterField.ALT_KEY_SIZE);
            case CRYPTOGRAPHIC_KEY -> List.of(FilterField.CKI_PARAMETER_SET);
            default -> throw new IllegalArgumentException(resource.name());
        };
    }

    private static FilterField groupField(Resource resource) {
        return switch (resource) {
            case CERTIFICATE -> FilterField.GROUP_NAME;
            case CRYPTOGRAPHIC_KEY -> FilterField.CK_GROUP;
            case SECRET -> FilterField.SECRET_GROUP_NAME;
            default -> throw new IllegalArgumentException(resource.name());
        };
    }

    private static FilterField ownerField(Resource resource) {
        return switch (resource) {
            case CERTIFICATE -> FilterField.OWNER;
            case CRYPTOGRAPHIC_KEY -> FilterField.CK_OWNER;
            case SECRET -> FilterField.SECRET_OWNER;
            default -> throw new IllegalArgumentException(resource.name());
        };
    }

    private static FilterField stateField(Resource resource) {
        return switch (resource) {
            case CERTIFICATE -> FilterField.CERTIFICATE_STATE;
            case CRYPTOGRAPHIC_KEY -> FilterField.CKI_STATE;
            case SECRET -> FilterField.SECRET_STATE;
            default -> throw new IllegalArgumentException(resource.name());
        };
    }

    private static SearchFieldDataDto field(List<SearchFieldDataByGroupDto> groups, FilterField filterField) {
        return groups
                .stream()
                .filter(group -> group.getFilterFieldSource() == FilterFieldSource.PROPERTY)
                .flatMap(group -> group.getSearchFieldData().stream())
                .filter(field -> field.getFieldIdentifier().equals(filterField.name()))
                .findFirst()
                .orElseThrow(() -> new AssertionError(filterField.name() + " missing from the catalogue"));
    }

    private static List<String> extractIdentifiers(List<SearchFieldDataByGroupDto> groups) {
        return groups
                .stream()
                .flatMap(group -> group.getSearchFieldData().stream())
                .map(SearchFieldDataDto::getFieldIdentifier)
                .toList();
    }

    private static List<Object> valuesOf(SearchFieldDataDto field) {
        return field.getValue() instanceof List<?> values ? List.copyOf(values) : List.of();
    }

    private List<SearchFieldDataByGroupDto> searchableFields(Resource resource) {
        return switch (resource) {
            case CERTIFICATE -> certificateService.getSearchableFieldInformationByGroup();
            case CRYPTOGRAPHIC_KEY -> cryptographicKeyService.getSearchableFieldInformation();
            case SECRET -> secretService.getSearchableFieldInformation();
            default -> throw new IllegalArgumentException(resource.name());
        };
    }

    private void saveOwner(Resource resource, UUID ownerUuid) {
        saveOwner(resource, UUID.randomUUID(), ownerUuid);
    }

    private void saveOwner(Resource resource, UUID objectUuid, UUID ownerUuid) {
        OwnerAssociation association = new OwnerAssociation();
        association.setResource(resource);
        association.setObjectUuid(objectUuid);
        association.setOwnerUuid(ownerUuid);
        association.setOwnerUsername(OWNER_USERNAME);
        ownerAssociationRepository.save(association);
    }

    private Group saveGroup() {
        Group group = new Group();
        group.setName("group-" + UUID.randomUUID());
        return groupRepository.save(group);
    }

    private void saveGroupAssociation(Resource resource, Group group) {
        saveGroupAssociation(resource, UUID.randomUUID(), group);
    }

    private void saveGroupAssociation(Resource resource, UUID objectUuid, Group group) {
        GroupAssociation association = new GroupAssociation();
        association.setResource(resource);
        association.setObjectUuid(objectUuid);
        association.setGroupUuid(group.getUuid());
        groupAssociationRepository.save(association);
    }

    private static void injectProfile(boolean allowAllResources, String resourcesJson) {
        injectProfile("lister", allowAllResources, resourcesJson);
    }

    private static void injectProfile(String username, boolean allowAllResources, String resourcesJson) {
        String userProfileData = """
                {
                    "user": {"uuid": "%s", "username": "%s", "groups": [], "enabled": true, "systemUser": false},
                    "roles": [],
                    "permissions": {"allowAllResources": %s, "resources": %s}
                }
                """.formatted(USER_UUID, username, allowAllResources, resourcesJson);
        AuthenticationInfo info = new AuthenticationInfo(AuthMethod.USER_PROXY, USER_UUID, username, List.of(),
                userProfileData);
        SecurityContextHolder
                .getContext()
                .setAuthentication(new PlatformAuthenticationToken(new PlatformUserDetails(info)));
    }

    private void restrictRaProfilesToOnePermittedAuthority() throws Exception {
        UUID permittedAuthority = estRouteSeeder.seedRaProfile(RA_PROFILE_NAME).getAuthorityInstanceReferenceUuid();
        estRouteSeeder.seedRaProfile("hidden RA profile");
        restrictObjectAccess(Resource.AUTHORITY, ResourceAction.LIST, List.of(permittedAuthority));
        injectProfile(false, """
                [{"name": "certificates", "allowAllActions": false, "actions": ["list"], "objects": []}]
                """);
    }
}
