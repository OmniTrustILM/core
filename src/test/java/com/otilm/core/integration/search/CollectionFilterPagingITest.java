package com.otilm.core.integration.search;

import com.otilm.api.model.client.certificate.CertificateResponseDto;
import com.otilm.api.model.client.certificate.CertificateSearchRequestDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchSortRequestDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SortDirection;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateLocation;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.GroupAssociation;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateLocationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.GroupAssociationRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.dao.repository.LocationRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEmptyFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEqualsFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyFilter;
import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyNotEqualsFilter;
import static org.assertj.core.api.Assertions.assertThat;

class CollectionFilterPagingITest extends BaseSpringBootTest {

    @Autowired
    private CertificateServiceImpl service;
    @Autowired
    private CertificateRepository certificates;
    @Autowired
    private CertificateContentRepository contents;
    @Autowired
    private GroupRepository groups;
    @Autowired
    private GroupAssociationRepository memberships;
    @Autowired
    private LocationRepository locations;
    @Autowired
    private CertificateLocationRepository placements;
    @Autowired
    private OwnerAssociationRepository owners;

    @ParameterizedTest
    @CsvSource({"false,alpha", "false,bravo", "true,alpha", "true,bravo"})
    void fillsBothPages_whenTwoGroupsMatchWithinOrAcrossPages(boolean restricted, String inBoth) {
        // given
        Group a = persistGroup("A");
        Group b = persistGroup("B");
        var expectedNames = List.of("alpha", "bravo", "charlie", "delta");
        for (String name : expectedNames) {
            Certificate certificate = persistCertificate(name);
            assign(certificate, a, Resource.CERTIFICATE);
            if (name.equals(inBoth)) {
                assign(certificate, b, Resource.CERTIFICATE);
            }
        }
        Group outside = persistGroup("C");
        assign(persistCertificate("outside"), outside, Resource.CERTIFICATE);
        var matches = new ArrayList<>(List.of(a.getName(), b.getName()));
        if (restricted) {
            restrictObjectAccess(Resource.CERTIFICATE, ResourceAction.LIST, List.of());
            restrictObjectAccess(Resource.GROUP, ResourceAction.MEMBERS, List.of(a.getUuid(), b.getUuid()));
            matches.add(outside.getName());
        }
        var filter = aPropertyEqualsFilter(FilterField.GROUP_NAME, matches);

        // when
        CertificateResponseDto first = page(1, filter);
        CertificateResponseDto second = page(2, filter);
        CertificateResponseDto overflow = page(3, filter);

        // then
        assertThat(first.getTotalItems()).isEqualTo((long) expectedNames.size());
        assertThat(first.getTotalPages()).isEqualTo(2);
        assertThat(first.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactlyElementsOf(expectedNames.subList(0, 2));
        assertThat(second.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactlyElementsOf(expectedNames.subList(2, 4));
        assertThat(overflow.getCertificates()).isEmpty();
    }

    @Test
    void matchesBothGroups_whenEachHasItsOwnFilter() {
        // given
        Group a = persistGroup("A");
        Group b = persistGroup("B");
        Certificate both = persistCertificate("both");
        assign(both, a, Resource.CERTIFICATE);
        assign(both, b, Resource.CERTIFICATE);
        assign(persistCertificate("only-a"), a, Resource.CERTIFICATE);
        assign(persistCertificate("only-b"), b, Resource.CERTIFICATE);

        // when
        CertificateResponseDto result = page(1, aPropertyEqualsFilter(FilterField.GROUP_NAME, a.getName()),
                aPropertyEqualsFilter(FilterField.GROUP_NAME, b.getName()));

        // then
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getUuid)
                .containsExactly(both.getUuid().toString());
        assertThat(result.getTotalItems()).isOne();
    }

    @ParameterizedTest
    @CsvSource({
            "COUNT_GREATER_THAN,0",
            "COUNT_EQUAL,2",
            "COUNT_NOT_EQUAL,0",
            "COUNT_LESS_THAN,3",
            "NOT_EQUALS,absent",
            "NOT_EMPTY,"})
    void listsEachCertificateOnce_whenTheGroupConditionMatchesMultipleRows(FilterConditionOperator condition,
            String value) {
        // given
        Certificate both = persistCertificate("both");
        assign(both, persistGroup("A"), Resource.CERTIFICATE);
        assign(both, persistGroup("B"), Resource.CERTIFICATE);
        var filter = aPropertyFilter(FilterField.GROUP_NAME, condition, value);

        // when
        List<String> uuids = service
                .listResourceObjects(SecurityFilter.create(), List.of(filter), null)
                .stream()
                .map(object -> object.getUuid())
                .toList();

        // then
        assertThat(uuids).containsExactly(both.getUuid().toString());
    }

    @ParameterizedTest
    @CsvSource({"COUNT_EQUAL,0", "EMPTY,", "NOT_EQUALS,A"})
    void ignoresUnrelatedGroups_whenAnotherResourceSharesTheUuid(FilterConditionOperator condition, String value) {
        // given
        Certificate ungrouped = persistCertificate("ungrouped");
        assign(ungrouped, persistGroup("A"), Resource.SECRET);

        // when
        CertificateResponseDto result = page(1, aPropertyFilter(FilterField.GROUP_NAME, condition, value));

        // then
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactly(ungrouped.getCommonName());
    }

    @Test
    void excludesTheWholeCertificate_whenOneOfItsLocationsIsExcluded() {
        // given
        String excludedLocation = "excluded";
        String includedCertificate = "included";
        String withoutLocation = "nowhere";
        Certificate both = persistCertificate("both");
        locate(both, excludedLocation);
        locate(both, "other");
        locate(persistCertificate(includedCertificate), "third");
        persistCertificate(withoutLocation);

        // when
        CertificateResponseDto result = page(1,
                aPropertyNotEqualsFilter(FilterField.CERT_LOCATION_NAME, excludedLocation));

        // then
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactly(includedCertificate, withoutLocation);
    }

    @Test
    void excludesNamedLocationsFromEmpty_whenAnotherLocationHasNoName() {
        // given
        String withUnnamedLocation = "unnamed";
        String withoutLocation = "nowhere";
        Certificate both = persistCertificate("both");
        locate(both, "named");
        locate(both, null);
        locate(persistCertificate(withUnnamedLocation), null);
        persistCertificate(withoutLocation);

        // when
        CertificateResponseDto result = page(1, aPropertyEmptyFilter(FilterField.CERT_LOCATION_NAME));

        // then
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactly(withoutLocation, withUnnamedLocation);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void keepsOneRowPerCertificate_whenTheOwnerIsStoredTwice(boolean restricted) {
        // given
        String matchingOwner = AuthHelper.getUserIdentification().getName();
        String duplicateMatch = "alpha";
        String conflictingOwners = "bravo";
        Certificate first = persistCertificate(duplicateMatch);
        own(first, Resource.CERTIFICATE, matchingOwner);
        own(first, Resource.CERTIFICATE, matchingOwner);
        Certificate second = persistCertificate(conflictingOwners);
        var smallerAssociation = new UUID(0, 1);
        var largerAssociation = new UUID(0, 2);
        String displayedOwner = "other";
        var displayedOwnerUuid = new UUID(0, 20);
        own(second, Resource.CERTIFICATE, largerAssociation, matchingOwner, new UUID(0, 10));
        own(second, Resource.CERTIFICATE, smallerAssociation, displayedOwner, displayedOwnerUuid);
        persistCertificate("unowned");
        if (restricted) {
            restrictObjectAccess(Resource.CERTIFICATE, ResourceAction.LIST, List.of());
            restrictObjectAccess(Resource.GROUP, ResourceAction.MEMBERS, List.of());
        }
        SearchFilterRequestDto[] filters = restricted
                ? new SearchFilterRequestDto[0]
                : new SearchFilterRequestDto[]{aPropertyEqualsFilter(FilterField.OWNER, matchingOwner)};

        // when
        CertificateResponseDto result = page(1, filters);

        // then
        assertThat(result.getTotalItems()).isEqualTo(2L);
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getCommonName)
                .containsExactly(duplicateMatch, conflictingOwners);
        assertThat(result.getCertificates())
                .extracting(CertificateDto::getOwner)
                .containsExactly(matchingOwner, displayedOwner);
        assertThat(result.getCertificates().getLast().getOwnerUuid()).isEqualTo(displayedOwnerUuid.toString());
    }

    @Test
    void omitsAnUnrelatedOwner_whenAnotherResourceSharesTheUuid() {
        // given
        own(persistCertificate("unowned"), Resource.SECRET, AuthHelper.getUserIdentification().getName());

        // when
        CertificateResponseDto result = page(1, aPropertyEmptyFilter(FilterField.OWNER));

        // then
        assertThat(result.getCertificates()).singleElement().extracting(CertificateDto::getOwner).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private CertificateResponseDto page(int number, SearchFilterRequestDto... filters) {
        var request = new CertificateSearchRequestDto();
        request.setPageNumber(number);
        request.setItemsPerPage(2);
        request.setSort(new SearchSortRequestDto(FilterFieldSource.PROPERTY, "COMMON_NAME", SortDirection.ASC));
        request.setFilters(List.of(filters));
        return service.listCertificates(SecurityFilter.create(), request);
    }

    private Certificate persistCertificate(String name) {
        var content = aCertificateContent().withContent("content-" + name).build();
        return certificates
                .save(aCertificate()
                        .withCommonName(name)
                        .withSubjectDn("CN=" + name)
                        .withIssuerDn("CN=issuer")
                        .withSerialNumber(UUID.randomUUID().toString().replace("-", ""))
                        .withState(CertificateState.ISSUED)
                        .withValidationStatus(CertificateValidationStatus.VALID)
                        .withCertificateContentId(contents.save(content).getId())
                        .build());
    }

    private Group persistGroup(String name) {
        var group = new Group();
        group.setName(name);
        return groups.save(group);
    }

    private void assign(Certificate certificate, Group group, Resource resource) {
        var link = new GroupAssociation();
        link.setResource(resource);
        link.setGroupUuid(group.getUuid());
        link.setObjectUuid(certificate.getUuid());
        memberships.save(link);
    }

    private void locate(Certificate certificate, String name) {
        var location = new Location();
        location.setName(name);
        var link = new CertificateLocation();
        link.setCertificate(certificate);
        link.setLocation(locations.save(location));
        placements.save(link);
    }

    private void own(Certificate certificate, Resource resource, String username) {
        own(certificate, resource, UUID.randomUUID(), username, UUID.randomUUID());
    }

    private void own(Certificate certificate, Resource resource, UUID associationUuid, String username,
            UUID ownerUuid) {
        var owner = new OwnerAssociation();
        owner.setUuid(associationUuid);
        owner.setResource(resource);
        owner.setObjectUuid(certificate.getUuid());
        owner.setOwnerUsername(username);
        owner.setOwnerUuid(ownerUuid);
        owners.save(owner);
    }
}
