package com.otilm.core.integration.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchColumnRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.certificate.SearchSortRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cbom.CbomContributedAssetDto;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceDto;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetDetailDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetEvidenceDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetSourceDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SortDirection;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.ingest.CbomRevisionEvidenceReader;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CbomExternalService;
import com.otilm.core.service.CryptographicAssetExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEqualsFilter;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The assets one CBOM record contributed, read through the CBOM gate and the asset gate: what the page carries, which
 * document and which version it is scoped to, what the caller's asset scope hides, and that it orders and projects
 * columns as the inventory listing does.
 */
class CbomContributedAssetsITest extends BaseSpringBootTest {

    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-09-29T10:00:00Z");

    private static final CbomSyncPolicy POLICY = CbomSyncPolicy.DEFAULTS;

    private static final String TIER = "tier";

    private static final String TIER_COLUMN = TIER + "|" + AttributeContentType.STRING.name();

    @Autowired
    private CbomExternalService cbomService;

    @Autowired
    private CbomAssetIngestService ingestService;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private CryptoAssetRepository assetRepository;

    @Autowired
    private CryptographicAssetExternalService cryptographicAssetService;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private CbomRevisionEvidenceReader revisionEvidenceReader;

    @Test
    void listsTheAssetsADocumentContributedWithTheRefsTheyWereFoldedFrom() throws NotFoundException {
        seedAnotherDocumentsContribution();
        Cbom cbom = cbom("urn:uuid:contributions", 1);
        ingest(cbom, threeComponentsTwoAssets());

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid());

        assertThat(page.getTotalItems()).isEqualTo(2);
        assertThat(page.getItems()).extracting(CbomContributedAssetDto::getName).containsExactly("aes-256", "rsa-2048");
        assertThat(page.getItems().get(0).getBomRefs()).containsExactly("a1", "a2");
        assertThat(page.getItems().get(1).getBomRefs()).containsExactly("b");
        assertThat(page.getItems().get(0).getSourceCbomCount()).isEqualTo(1);
        assertThat(page.getItems().get(0).getUuid()).isEqualTo(assetNamed("aes-256"));
    }

    @Test
    void aCbomThatContributedNothingListsAnEmptyPage() throws NotFoundException {
        seedAnotherDocumentsContribution();
        Cbom cbom = cbom("urn:uuid:nothing", 1);

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid());

        assertThat(page.getItems()).isEmpty();
        assertThat(page.getTotalItems()).isZero();
        assertThat(page.getPageNumber()).isEqualTo(1);
    }

    @Test
    void aDocumentThatRepeatsABomRefIsRefusedAndListsNothing() throws NotFoundException {
        seedAnotherDocumentsContribution();
        Cbom cbom = cbom("urn:uuid:repeated", 1);
        JsonNode repeated = CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "dup"),
                        CbomIngestTestFixtures.algorithmWithRef("RSA-2048", "dup"));

        assertThat(ingestService.ingest(cbom.getUuid(), repeated, NOW, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid());
        assertThat(page.getTotalItems()).isZero();
        assertThat(page.getItems()).isEmpty();
    }

    /** A ref with no encoding links nothing; the asset is still listed, with an empty list rather than none. */
    @Test
    void aRefTheDocumentCannotEncodeLinksNothingButTheAssetIsListed() throws NotFoundException {
        Cbom cbom = cbom("urn:uuid:unencodable", 1);
        ingest(cbom, CbomIngestTestFixtures
                .read("{\"components\":[{\"type\":\"cryptographic-asset\",\"bom-ref\":\"\\ud800\",\"name\":\"AES-256\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}}]}"));

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid());

        assertThat(page.getItems()).singleElement().satisfies(row -> assertThat(row.getBomRefs()).isEmpty());
    }

    /** The uuid names one version: the superseded one lists nothing, the current one its own refs. */
    @Test
    void theListingIsScopedToTheVersionTheUuidNames() throws NotFoundException {
        Cbom first = cbom("urn:uuid:app", 1);
        ingest(first, CbomIngestTestFixtures.documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "v1-aes")));
        Cbom second = cbom("urn:uuid:app", 2);
        ingest(second,
                CbomIngestTestFixtures
                        .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "v2-aes"),
                                CbomIngestTestFixtures.algorithmWithRef("RSA-2048", "v2-rsa")));

        assertThat(list(first.getUuid()).getTotalItems())
                .describedAs("the superseded version sources nothing")
                .isZero();
        PaginationResponseDto<CbomContributedAssetDto> current = list(second.getUuid());
        assertThat(current.getItems())
                .extracting(CbomContributedAssetDto::getBomRefs)
                .containsExactly(List.of("v2-aes"), List.of("v2-rsa"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void anInterruptedRevisionKeepsTheLastPositiveListenerEvidence(String specVersion) throws NotFoundException {
        String serial = "urn:uuid:260c0157-3347-4e34-a57a-b101c07255f2";
        String primary = "filesystem:///fixture/primary.pem";
        String mirror = "filesystem:///fixture/mirror.pem";
        String firstListener = "tcp://127.0.0.1:50050";
        String secondListener = "tcp://127.0.0.1:50051";

        Cbom baseline = cbom(serial, 1, specVersion);
        ingest(baseline,
                CbomIngestTestFixtures.algorithmSeenAt("AES-256", primary, mirror, firstListener, secondListener));
        UUID incumbent = assetNamed("aes-256");
        assertThat(assetDetail(incumbent).getOccurrenceCount()).isEqualTo(4);

        Cbom rotated = cbom(serial, 2, specVersion);
        ObjectNode rotation = (ObjectNode) CbomIngestTestFixtures
                .algorithmSeenAt("AES-256", primary, mirror, firstListener);
        rotation
                .withArray("components")
                .add(CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", secondListener).path("components").get(0));
        ingest(rotated, rotation);
        UUID replacement = assetNamed("rsa-2048");
        assertThat(assetDetail(incumbent).getOccurrenceCount()).isEqualTo(3);
        assertThat(assetDetail(replacement).getOccurrenceCount()).isEqualTo(1);

        Cbom interrupted = cbom(serial, 3, specVersion);
        ObjectNode partial = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", primary, mirror);
        partial
                .putObject("metadata")
                .putArray("properties")
                .addObject()
                .put("name", "cbom-lens:scan:coverage:v1")
                .put("value", """
                        {"sources":[{"kind":"network","scope":"loopback","outcome":"failed","reasons":["cancelled"],
                        "selection":"unknown","id":"source-1","unit":"tcp_endpoints","truncated":false}],
                        "omittedSources":0,"truncated":false}
                        """);
        ingest(interrupted, partial);
        List<CbomRevisionEvidenceDto> beforeReplay = assetDetail(incumbent).getRevisionEvidence();
        ingest(interrupted, partial);

        CryptographicAssetDetailDto current = assetDetail(incumbent);
        assertThat(current.getRevisionEvidence()).containsExactlyElementsOf(beforeReplay);
        assertThat(current.getOccurrenceCount()).isEqualTo(2);
        assertThat(sourceLocations(current, interrupted)).containsExactlyInAnyOrder(primary, mirror);
        assertThat(revisionLocations(current, rotated, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(firstListener);
        assertThat(assetDetail(replacement).getOccurrenceCount()).isZero();
        assertThat(revisionLocations(assetDetail(replacement), rotated, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(secondListener);
        assertThat(ingestService.ingest(rotated.getUuid(), rotation, NOW, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        assertThat(assetDetail(incumbent).getRevisionEvidence()).containsExactlyElementsOf(beforeReplay);

        Cbom unrelated = cbom("urn:uuid:unrelated", 1, specVersion);
        ingest(unrelated, CbomIngestTestFixtures.algorithmSeenAt("AES-256", secondListener));

        Cbom covered = cbom(serial, 4, specVersion);
        ObjectNode successful = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", primary, mirror);
        successful.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"complete"}]}
                """);
        ingest(covered, successful);

        assertThat(revisionLocations(assetDetail(incumbent), rotated, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(firstListener);
        assertThat(sourceLocations(assetDetail(incumbent), unrelated)).containsExactly(secondListener);
        assertThat(assetRepository.findById(replacement)).isEmpty();
        assertConfirmedRemoval(rotated, covered, replacement, secondListener);

        forbidObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(rotated.getUuid()));
        assertThat(revisionEvidenceReader.forCbom(covered.getUuid()).items())
                .noneMatch(row -> rotated.getUuid().equals(row.observedCbomUuid()));
        assertThat(assetDetail(incumbent).getRevisionEvidence())
                .noneMatch(row -> rotated.getUuid().equals(row.observedCbomUuid()));

        forbidObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(covered.getUuid()));
        assertThat(assetDetail(incumbent).getRevisionEvidence())
                .noneMatch(row -> covered.getUuid().equals(row.assessedCbomUuid()));
    }

    private void assertConfirmedRemoval(Cbom observed, Cbom assessed, UUID asset, String location) {
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items()).anySatisfy(row -> {
            assertThat(row.assetUuid()).isEqualTo(asset);
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.CONFIRMED_REMOVED);
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.observedVersion()).isEqualTo(observed.getVersion());
            assertThat(row.assessedCbomUuid()).isEqualTo(assessed.getUuid());
            assertThat(row.evidence().getLocation()).isEqualTo(location);
        });
    }

    @Test
    void anAssetWithoutALocationStaysUnverifiedWhenTheAssessingRevisionIsDeleted() throws NotFoundException {
        String serial = "urn:uuid:no-location";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmDocument("RSA-2048"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));

        assertThat(assetDetail(asset).getOccurrenceCount()).isZero();
        assertThat(revisionLocations(assetDetail(asset), observed, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly("");

        cbomService.deleteCbom(assessed.getUuid());
        assertThat(assetDetail(asset).getRevisionEvidence()).singleElement().satisfies(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.assessedCbomUuid()).isNull();
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });

        cbomService.deleteCbom(observed.getUuid());
        assertThat(assetRepository.findById(asset)).isEmpty();
    }

    @Test
    void deletingTheOnlyRemovalConfirmationLeavesTheOriginalSightingUnverified() throws NotFoundException {
        String serial = "urn:uuid:deleted-confirmation";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID asset = assetNamed("rsa-2048");

        Cbom assessed = cbom(serial, 2);
        ObjectNode successful = (ObjectNode) CbomIngestTestFixtures.algorithmDocument("AES-256");
        successful.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"%s","outcome":"complete"}]}
                """.formatted(location));
        ingest(assessed, successful);
        assertConfirmedRemoval(observed, assessed, asset, location);
        assertThat(assetRepository.findById(asset)).isEmpty();

        cbomService.deleteCbom(assessed.getUuid());

        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items()).singleElement().satisfies(row -> {
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
            assertThat(row.assetUuid()).isEqualTo(asset);
            assertThat(row.assessedCbomUuid()).isNull();
            assertThat(row.assessedVersion()).isNull();
        });
        assertThat(assetRepository.findById(asset)).isEmpty();
    }

    @Test
    void aPositiveAtOnePositionDoesNotVerifyAnotherPositionInTheSameFile() throws NotFoundException {
        String serial = "urn:uuid:file-positions";
        String file = "filesystem:///fixture/keys.pem";
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", file, file);
        ((ObjectNode) baseline.at("/components/0/evidence/occurrences/0")).put("line", 1);
        ((ObjectNode) baseline.at("/components/0/evidence/occurrences/1")).put("line", 30);
        ingest(observed, baseline);

        Cbom assessed = cbom(serial, 2);
        ObjectNode followup = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", file);
        ((ObjectNode) followup.at("/components/0/evidence/occurrences/0")).put("line", 1);
        ingest(assessed, followup);

        assertThat(assetDetail(assetNamed("aes-256")).getRevisionEvidence()).anySatisfy(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.evidence().getLine()).isEqualTo(30);
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });
    }

    private CryptographicAssetDetailDto assetDetail(UUID assetUuid) throws NotFoundException {
        return cryptographicAssetService.getCryptographicAsset(SecuredUUID.fromUUID(assetUuid));
    }

    private static List<String> revisionLocations(CryptographicAssetDetailDto asset, Cbom origin,
            CbomRevisionEvidenceStatus status) {
        return asset
                .getRevisionEvidence()
                .stream()
                .filter(row -> origin.getUuid().equals(row.observedCbomUuid())
                        && origin.getVersion() == row.observedVersion() && status == row.status())
                .map(row -> row.evidence().getLocation())
                .toList();
    }

    private static List<String> sourceLocations(CryptographicAssetDetailDto asset, Cbom cbom) {
        return asset
                .getSources()
                .stream()
                .filter(source -> cbom.getUuid().equals(source.getCbomUuid())
                        && cbom.getVersion() == source.getVersion())
                .map(CryptographicAssetSourceDto::getEvidence)
                .flatMap(List::stream)
                .map(CryptographicAssetEvidenceDto::getLocation)
                .toList();
    }

    /** An asset two documents share carries each document's own refs, never the union. */
    @Test
    void anotherDocumentsContributionsAreNotListed() throws NotFoundException {
        Cbom x = cbom("urn:uuid:x", 1);
        Cbom y = cbom("urn:uuid:y", 1);
        ingest(x,
                CbomIngestTestFixtures
                        .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "x-aes"),
                                CbomIngestTestFixtures.algorithmWithRef("RSA-2048", "x-rsa")));
        ingest(y, CbomIngestTestFixtures.documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "y-aes")));

        PaginationResponseDto<CbomContributedAssetDto> ofX = list(x.getUuid());
        PaginationResponseDto<CbomContributedAssetDto> ofY = list(y.getUuid());

        assertThat(ofX.getItems())
                .extracting(CbomContributedAssetDto::getBomRefs)
                .containsExactly(List.of("x-aes"), List.of("x-rsa"));
        assertThat(ofY.getItems()).singleElement().satisfies(row -> {
            assertThat(row.getName()).isEqualTo("aes-256");
            assertThat(row.getBomRefs()).containsExactly("y-aes");
            assertThat(row.getSourceCbomCount()).describedAs("the row is the inventory row").isEqualTo(2);
        });
    }

    /** The caller's asset scope applies exactly as on the inventory listing: a forbidden asset is left out. */
    @Test
    void anAssetTheCallerMayNotListIsLeftOut() throws NotFoundException {
        Cbom cbom = cbom("urn:uuid:scoped", 1);
        ingest(cbom, threeComponentsTwoAssets());
        forbidObjectAccess(Resource.CRYPTO_ASSET, ResourceAction.LIST, List.of(assetNamed("aes-256")));

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid());

        assertThat(page.getTotalItems()).isEqualTo(1);
        assertThat(page.getItems()).singleElement().satisfies(row -> assertThat(row.getName()).isEqualTo("rsa-2048"));
    }

    @Test
    void theInventoryFiltersApply() throws NotFoundException {
        Cbom cbom = cbom("urn:uuid:filtered", 1);
        ingest(cbom, threeComponentsTwoAssets());
        SearchRequestDto request = new SearchRequestDto();
        request.setFilters(List.of(aPropertyEqualsFilter(FilterField.CBOM_ASSET_NAME, "rsa-2048")));

        PaginationResponseDto<CbomContributedAssetDto> page = cbomService
                .listCbomAssets(SecuredUUID.fromUUID(cbom.getUuid()), request, SecurityFilter.create());

        assertThat(page.getTotalItems()).isEqualTo(1);
        assertThat(page.getItems()).singleElement().satisfies(row -> assertThat(row.getBomRefs()).containsExactly("b"));
    }

    @Test
    void anUnknownCbomIsNotFound() {
        UUID unknown = UUID.randomUUID();

        assertThatThrownBy(() -> list(unknown)).isInstanceOf(NotFoundException.class);
    }

    /**
     * A supplied sort reorders the listing as it does the inventory's, each row keeping its own refs. The other
     * document's asset would lead the descending order, so a sort that dropped the scope would show.
     */
    @Test
    void aSuppliedSortReordersTheListingAndEachRowKeepsItsRefs() throws NotFoundException {
        seedAnotherDocumentsContribution();
        Cbom cbom = cbom("urn:uuid:sorted", 1);
        ingest(cbom, threeComponentsTwoAssets());

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid(),
                sortedBy(FilterField.CBOM_ASSET_NAME, SortDirection.DESC));

        assertThat(page.getTotalItems()).isEqualTo(2);
        assertThat(page.getItems()).extracting(CbomContributedAssetDto::getName).containsExactly("rsa-2048", "aes-256");
        assertThat(page.getItems())
                .extracting(CbomContributedAssetDto::getBomRefs)
                .containsExactly(List.of("b"), List.of("a1", "a2"));
    }

    @Test
    void aSortOnAFieldTheInventoryCannotOrderByIsRefusedAsThere() {
        UUID cbomUuid = cbom("urn:uuid:unsortable", 1).getUuid();
        SearchRequestDto request = sortedBy(FilterField.CBOM_ASSET_OID, SortDirection.ASC);

        assertThatThrownBy(() -> list(cbomUuid, request))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("cannot be used to order this listing");
    }

    /**
     * Naming a property column asks for nothing extra: the row comes back whole, refs included, with no values member.
     */
    @Test
    void aRequestedPropertyColumnServesTheWholeRow() throws NotFoundException {
        Cbom cbom = cbom("urn:uuid:property-column", 1);
        ingest(cbom, threeComponentsTwoAssets());
        SearchRequestDto request = new SearchRequestDto();
        request
                .setColumns(List
                        .of(new SearchColumnRequestDto(FilterFieldSource.PROPERTY,
                                FilterField.CBOM_ASSET_PQC_VERDICT.name())));

        CbomContributedAssetDto row = rowFor(list(cbom.getUuid(), request), assetNamed("aes-256"));

        assertThat(row.getName()).isEqualTo("aes-256");
        assertThat(row.getBomRefs()).containsExactly("a1", "a2");
        assertThat(row.getAttributeValues()).isNull();
    }

    /**
     * An attribute-sourced column lands on the row with the values the inventory listing projects onto the same asset.
     * No connector registers metadata against cryptographic assets today, so the value is stored here directly: what is
     * pinned is that both listings run the one projection.
     */
    @Test
    void aRequestedAttributeColumnCarriesWhatTheInventoryRowCarries() throws Exception {
        Cbom cbom = cbom("urn:uuid:attribute-column", 1);
        ingest(cbom, threeComponentsTwoAssets());
        UUID aes = assetNamed("aes-256");
        storeMetadata(aes, "gold");
        SearchRequestDto request = new SearchRequestDto();
        request.setColumns(List.of(new SearchColumnRequestDto(FilterFieldSource.META, TIER_COLUMN)));
        SearchRequestDto inventoryRequest = new SearchRequestDto();
        inventoryRequest.setColumns(request.getColumns());

        PaginationResponseDto<CbomContributedAssetDto> page = list(cbom.getUuid(), request);
        CryptographicAssetDto inventoryRow = cryptographicAssetService
                .listCryptographicAssets(SecurityFilter.create(), inventoryRequest)
                .getItems()
                .stream()
                .filter(item -> aes.equals(item.getUuid()))
                .findFirst()
                .orElseThrow();

        assertThat(tierOf(rowFor(page, aes))).containsExactly("gold").isEqualTo(tierOf(inventoryRow));
        assertThat(rowFor(page, aes).getBomRefs()).containsExactly("a1", "a2");
        assertThat(rowFor(page, assetNamed("rsa-2048")).getAttributeValues())
                .describedAs("an asset holding no value for the column carries no values member")
                .isNull();
    }

    private PaginationResponseDto<CbomContributedAssetDto> list(UUID cbomUuid) throws NotFoundException {
        return list(cbomUuid, new SearchRequestDto());
    }

    private PaginationResponseDto<CbomContributedAssetDto> list(UUID cbomUuid, SearchRequestDto request)
            throws NotFoundException {
        return cbomService.listCbomAssets(SecuredUUID.fromUUID(cbomUuid), request, SecurityFilter.create());
    }

    private static SearchRequestDto sortedBy(FilterField field, SortDirection direction) {
        SearchRequestDto request = new SearchRequestDto();
        request.setSort(new SearchSortRequestDto(FilterFieldSource.PROPERTY, field.name(), direction));
        return request;
    }

    private static CbomContributedAssetDto rowFor(PaginationResponseDto<CbomContributedAssetDto> page, UUID asset) {
        return page
                .getItems()
                .stream()
                .filter(row -> asset.equals(row.getUuid()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("asset " + asset + " is not on the page"));
    }

    private static List<Object> tierOf(CryptographicAssetDto row) {
        assertThat(row.getAttributeValues()).describedAs("projected values on " + row.getUuid()).isNotNull();
        return row
                .getAttributeValues()
                .get(FilterFieldSource.META)
                .get(TIER_COLUMN)
                .stream()
                .map(content -> (Object) content.getData())
                .toList();
    }

    /** A persisted connector, because a metadata definition's connector reference carries a foreign key to it. */
    private void storeMetadata(UUID assetUuid, String tier) throws AttributeException {
        Connector connector = new Connector();
        connector.setName("cbom-contributed-assets-connector");
        connector.setUrl("http://localhost:0/cbom-contributed-assets");
        connector.setVersion(ConnectorVersion.V2);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.saveAndFlush(connector);
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel("Tier");
        properties.setVisible(true);
        properties.setGlobal(false);
        MetadataAttributeV3 meta = new MetadataAttributeV3();
        meta.setUuid(UUID.randomUUID().toString());
        meta.setName(TIER);
        meta.setType(AttributeType.META);
        meta.setContentType(AttributeContentType.STRING);
        meta.setProperties(properties);
        meta.setContent(List.of(new StringAttributeContentV3(tier)));
        attributeEngine
                .updateMetadataAttribute(meta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CRYPTO_ASSET, assetUuid)
                                .connector(connector.getUuid())
                                .build());
    }

    private void ingest(Cbom cbom, JsonNode document) {
        assertThat(ingestService.ingest(cbom.getUuid(), document, NOW, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
    }

    /**
     * Puts another document's asset in the inventory first, so a listing that lost its scope to the record the uuid
     * names would serve that asset too; an empty inventory lists nothing whatever the scope.
     */
    private void seedAnotherDocumentsContribution() throws NotFoundException {
        Cbom other = cbom("urn:uuid:other", 1);
        ingest(other,
                CbomIngestTestFixtures.documentOf(CbomIngestTestFixtures.algorithmWithRef("SHA-256", "other-sha")));
        assertThat(list(other.getUuid()).getTotalItems())
                .describedAs("the other document's contribution is in the inventory")
                .isEqualTo(1);
    }

    private static JsonNode threeComponentsTwoAssets() {
        return CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "a1"),
                        CbomIngestTestFixtures.algorithmWithRef("RSA-2048", "b"),
                        CbomIngestTestFixtures.algorithmWithRef("AES-256", "a2"));
    }

    private Cbom cbom(String serialNumber, int version) {
        return cbom(serialNumber, version, "1.7");
    }

    private Cbom cbom(String serialNumber, int version, String specVersion) {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(version);
        cbom.setSpecVersion(specVersion);
        return cbomRepository.save(cbom);
    }

    private UUID assetNamed(String name) {
        return assetRepository
                .findAll()
                .stream()
                .filter(asset -> name.equals(asset.getName()))
                .map(CryptoAsset::getUuid)
                .findFirst()
                .orElseThrow(() -> new AssertionError("no asset named " + name));
    }
}
