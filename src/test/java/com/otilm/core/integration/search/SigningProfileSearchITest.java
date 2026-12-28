package com.otilm.core.integration.search;

import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.signing.profile.SigningProfileListDto;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.TextAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.TimeQualityConfiguration;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.repository.signing.SigningProfileRepository;
import com.otilm.core.dao.repository.signing.TimeQualityConfigurationRepository;
import com.otilm.core.dao.repository.signing.TspProfileRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.SigningProfileExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aCustomAttributeFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEqualsFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyNotEqualsFilter;
import static org.assertj.core.api.Assertions.assertThat;

class SigningProfileSearchITest extends BaseSpringBootTest {

    private static final String CUSTOM_ATTR_NAME = "profile-tag";
    private static final String CUSTOM_ATTR_VALUE = "alpha-tag-value";

    @Autowired
    private SigningProfileExternalService signingProfileService;

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private SigningProfileRepository signingProfileRepository;

    @Autowired
    private TspProfileRepository tspProfileRepository;

    @Autowired
    private TimeQualityConfigurationRepository timeQualityConfigurationRepository;

    // Three profiles with distinct characteristics for filtering
    private SigningProfile profileA; // DELEGATED / RAW_SIGNING, enabled, linked to tspAlpha + tqcFast
    private SigningProfile profileB; // MANAGED / DOCUMENT_SIGNING, disabled, no associations
    private SigningProfile profileC; // DELEGATED / TIMESTAMPING, enabled, linked to tqcSlow

    private TspProfile tspAlpha;
    private TimeQualityConfiguration tqcFast;
    private TimeQualityConfiguration tqcSlow;

    @BeforeEach
    void seedSearchProfiles() throws Exception {
        tspAlpha = new TspProfile();
        tspAlpha.setName("alpha-tsp");
        tspAlpha.setEnabled(true);
        tspAlpha = tspProfileRepository.save(tspAlpha);

        tqcFast = new TimeQualityConfiguration();
        tqcFast.setName("fast-tqc");
        tqcFast.setAccuracy(Duration.ofMillis(50));
        tqcFast.setNtpServers(List.of("pool.ntp.org"));
        tqcFast.setNtpCheckInterval(Duration.ofSeconds(30));
        tqcFast.setNtpSamplesPerServer(4);
        tqcFast.setNtpCheckTimeout(Duration.ofSeconds(3));
        tqcFast.setNtpServersMinReachable(2);
        tqcFast.setMaxClockDrift(Duration.ofMillis(100));
        tqcFast.setLeapSecondGuard(true);
        tqcFast = timeQualityConfigurationRepository.save(tqcFast);

        tqcSlow = new TimeQualityConfiguration();
        tqcSlow.setName("slow-tqc");
        tqcSlow.setAccuracy(Duration.ofSeconds(5));
        tqcSlow.setNtpServers(List.of("time.google.com"));
        tqcSlow.setNtpCheckInterval(Duration.ofSeconds(300));
        tqcSlow.setNtpSamplesPerServer(2);
        tqcSlow.setNtpCheckTimeout(Duration.ofSeconds(10));
        tqcSlow.setNtpServersMinReachable(1);
        tqcSlow.setMaxClockDrift(Duration.ofSeconds(2));
        tqcSlow.setLeapSecondGuard(false);
        tqcSlow = timeQualityConfigurationRepository.save(tqcSlow);

        profileA = new SigningProfile();
        profileA.setName("profile-alpha");
        profileA.setEnabled(true);
        profileA.setSigningScheme(SigningScheme.DELEGATED);
        profileA.setWorkflowType(SigningWorkflowType.RAW_SIGNING);
        profileA.setLatestVersion(1);
        profileA.setTspProfile(tspAlpha);
        profileA.setTimeQualityConfiguration(tqcFast);
        profileA = signingProfileRepository.save(profileA);

        profileB = new SigningProfile();
        profileB.setName("profile-beta");
        profileB.setEnabled(false);
        profileB.setSigningScheme(SigningScheme.MANAGED);
        profileB.setWorkflowType(SigningWorkflowType.DOCUMENT_SIGNING);
        profileB.setLatestVersion(1);
        profileB = signingProfileRepository.save(profileB);

        profileC = new SigningProfile();
        profileC.setName("profile-gamma");
        profileC.setEnabled(true);
        profileC.setSigningScheme(SigningScheme.DELEGATED);
        profileC.setWorkflowType(SigningWorkflowType.TIMESTAMPING);
        profileC.setLatestVersion(1);
        profileC.setTimeQualityConfiguration(tqcSlow);
        profileC = signingProfileRepository.save(profileC);

        // Attach a custom TEXT attribute to profileA only.
        CustomAttributeV3 customAttr = new CustomAttributeV3();
        customAttr.setUuid(UUID.randomUUID().toString());
        customAttr.setName(CUSTOM_ATTR_NAME);
        customAttr.setType(AttributeType.CUSTOM);
        customAttr.setContentType(AttributeContentType.TEXT);
        CustomAttributeProperties props = new CustomAttributeProperties();
        props.setLabel("Profile Tag");
        customAttr.setProperties(props);
        attributeEngine.updateCustomAttributeDefinition(customAttr, List.of(Resource.SIGNING_PROFILE));

        RequestAttributeV3 requestAttr = new RequestAttributeV3();
        requestAttr.setUuid(UUID.fromString(customAttr.getUuid()));
        requestAttr.setName(CUSTOM_ATTR_NAME);
        requestAttr.setContent(List.of(new TextAttributeContentV3("ref-1", CUSTOM_ATTR_VALUE)));
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.SIGNING_PROFILE, profileA.getUuid(),
                        List.of(requestAttr));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // getSearchableFieldInformation
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void searchableFields_containsExpectedPropertyFields() {
        List<SearchFieldDataByGroupDto> groups = signingProfileService.getSearchableFieldInformation();

        Assertions.assertFalse(groups.isEmpty());
        List<String> identifiers = groups
                .stream()
                .flatMap(g -> g.getSearchFieldData().stream())
                .map(SearchFieldDataDto::getFieldIdentifier)
                .toList();

        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_NAME.name()));
        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_ENABLED.name()));
        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_SIGNING_SCHEME.name()));
        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_WORKFLOW_TYPE.name()));
        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_TSP_PROFILE.name()));
        Assertions.assertTrue(identifiers.contains(FilterField.SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION.name()));
    }

    @Test
    void searchableFields_tspProfileDropdownContainsExistingNames() {
        List<SearchFieldDataByGroupDto> groups = signingProfileService.getSearchableFieldInformation();

        SearchFieldDataDto tspField = groups
                .stream()
                .flatMap(g -> g.getSearchFieldData().stream())
                .filter(f -> f.getFieldIdentifier().equals(FilterField.SIGNING_PROFILE_TSP_PROFILE.name()))
                .findFirst()
                .orElseThrow();

        Assertions.assertNotNull(tspField.getValue());
        Assertions.assertTrue(((List<?>) tspField.getValue()).contains("alpha-tsp"));
    }

    @Test
    void searchableFields_tqcDropdownContainsExistingNames() {
        List<SearchFieldDataByGroupDto> groups = signingProfileService.getSearchableFieldInformation();

        SearchFieldDataDto tqcField = groups
                .stream()
                .flatMap(g -> g.getSearchFieldData().stream())
                .filter(f -> f
                        .getFieldIdentifier()
                        .equals(FilterField.SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION.name()))
                .findFirst()
                .orElseThrow();

        Assertions.assertNotNull(tqcField.getValue());
        List<?> values = (List<?>) tqcField.getValue();
        Assertions.assertTrue(values.contains("fast-tqc"));
        Assertions.assertTrue(values.contains("slow-tqc"));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by name
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByName_equals_returnsSingleMatch() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_NAME, "profile-beta"));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-beta", results.getFirst().getName());
    }

    @Test
    void filterByName_contains_returnsAllMatches() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyFilter(FilterField.SIGNING_PROFILE_NAME, FilterConditionOperator.CONTAINS, "profile-"));

        Assertions.assertEquals(3, results.size());
    }

    @Test
    void filterByName_notContains_excludesMatch() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyFilter(FilterField.SIGNING_PROFILE_NAME, FilterConditionOperator.NOT_CONTAINS, "beta"));

        Assertions.assertEquals(2, results.size());
        Assertions.assertTrue(results.stream().noneMatch(p -> p.getName().equals("profile-beta")));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by enabled
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByEnabled_true_returnsEnabledOnly() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_ENABLED, true));

        Assertions.assertEquals(2, results.size());
        Assertions.assertTrue(results.stream().allMatch(SigningProfileListDto::isEnabled));
    }

    @Test
    void filterByEnabled_false_returnsDisabledOnly() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_ENABLED, false));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-beta", results.getFirst().getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by signingScheme
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterBySigningScheme_delegated_returnsDelegatedProfiles() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_SIGNING_SCHEME, SigningScheme.DELEGATED.getCode()));

        Assertions.assertEquals(2, results.size());
        List<String> names = results.stream().map(SigningProfileListDto::getName).toList();
        Assertions.assertTrue(names.contains("profile-alpha"));
        Assertions.assertTrue(names.contains("profile-gamma"));
    }

    @Test
    void filterBySigningScheme_managed_returnsManagedProfile() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_SIGNING_SCHEME, SigningScheme.MANAGED.getCode()));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-beta", results.getFirst().getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by workflowType
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByWorkflowType_rawSigning_returnsSingleProfile() {
        List<SigningProfileListDto> results = listWithFilters(aPropertyEqualsFilter(
                FilterField.SIGNING_PROFILE_WORKFLOW_TYPE, SigningWorkflowType.RAW_SIGNING.getCode()));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-alpha", results.getFirst().getName());
    }

    @Test
    void excludesTheWorkflowType_whenFilteredByNotEquals() {
        // given — one profile of each workflow type, profileB being the document-signing one
        var excludedType = SigningWorkflowType.DOCUMENT_SIGNING;

        // when
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyNotEqualsFilter(FilterField.SIGNING_PROFILE_WORKFLOW_TYPE, excludedType.getCode()));

        // then
        assertThat(results)
                .extracting(SigningProfileListDto::getName)
                .containsExactlyInAnyOrder(profileA.getName(), profileC.getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by tspProfile (join)
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByTspProfile_equals_returnsAssociatedProfile() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_TSP_PROFILE, "alpha-tsp"));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-alpha", results.getFirst().getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by timeQualityConfiguration (join)
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByTimeQualityConfiguration_fastTqc_returnsSingleProfile() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION, "fast-tqc"));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-alpha", results.getFirst().getName());
    }

    @Test
    void filterByTimeQualityConfiguration_slowTqc_returnsSingleProfile() {
        List<SigningProfileListDto> results = listWithFilters(
                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION, "slow-tqc"));

        Assertions.assertEquals(1, results.size());
        Assertions.assertEquals("profile-gamma", results.getFirst().getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Combined filters
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterBySchemeAndEnabled_returnsIntersection() {
        // DELEGATED + enabled → profile-alpha and profile-gamma
        SearchRequestDto request = new SearchRequestDto();
        request
                .setFilters(List
                        .of(aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_SIGNING_SCHEME,
                                SigningScheme.DELEGATED.getCode()),
                                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_ENABLED, true)));
        PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                .listSigningProfiles(request, SecurityFilter.create());

        Assertions.assertEquals(2, response.getTotalItems());
        Assertions.assertTrue(response.getItems().stream().allMatch(SigningProfileListDto::isEnabled));
    }

    @Test
    void filterByTspProfileAndEnabled_returnsSingleResult() {
        // tsp=alpha-tsp AND enabled=true → only profile-alpha
        SearchRequestDto request = new SearchRequestDto();
        request
                .setFilters(List
                        .of(aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_TSP_PROFILE, "alpha-tsp"),
                                aPropertyEqualsFilter(FilterField.SIGNING_PROFILE_ENABLED, true)));
        PaginationResponseDto<SigningProfileListDto> response = signingProfileService
                .listSigningProfiles(request, SecurityFilter.create());

        Assertions.assertEquals(1, response.getTotalItems());
        Assertions.assertEquals("profile-alpha", response.getItems().getFirst().getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Filter by custom attribute
    // ──────────────────────────────────────────────────────────────────────────

    @Test
    void filterByCustomAttribute_exactMatch_returnsOnlyTaggedProfile() {
        List<SigningProfileListDto> results = listWithFilters(aCustomAttributeFilter(CUSTOM_ATTR_NAME,
                AttributeContentType.TEXT, FilterConditionOperator.EQUALS, CUSTOM_ATTR_VALUE));

        Assertions
                .assertEquals(1, results.size(), "Expected exactly the profile tagged with the custom attribute value");
        Assertions.assertEquals("profile-alpha", results.getFirst().getName());
    }

    @Test
    void filterByCustomAttribute_notEquals_excludesTaggedProfile() {
        List<SigningProfileListDto> results = listWithFilters(aCustomAttributeFilter(CUSTOM_ATTR_NAME,
                AttributeContentType.TEXT, FilterConditionOperator.NOT_EQUALS, CUSTOM_ATTR_VALUE));

        Assertions
                .assertTrue(results.stream().noneMatch(p -> p.getName().equals("profile-alpha")),
                        "Profile with the custom attribute value must be excluded by NOT_EQUALS");
    }

    @Test
    void getSearchableFieldInformation_includesCustomAttributeGroup() {
        List<SearchFieldDataByGroupDto> groups = signingProfileService.getSearchableFieldInformation();

        boolean hasCustomGroup = groups.stream().anyMatch(g -> g.getFilterFieldSource() == FilterFieldSource.CUSTOM);

        Assertions
                .assertTrue(hasCustomGroup,
                        "getSearchableFieldInformation must expose a CUSTOM attribute group so the UI can offer attribute-based filters");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Helper
    // ──────────────────────────────────────────────────────────────────────────

    private List<SigningProfileListDto> listWithFilters(SearchFilterRequestDto... filters) {
        SearchRequestDto request = new SearchRequestDto();
        request.setFilters(List.of(filters));
        return signingProfileService.listSigningProfiles(request, SecurityFilter.create()).getItems();
    }
}
