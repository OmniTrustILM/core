package com.otilm.core.integration.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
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
import com.otilm.api.model.core.cbom.CbomAssetSyncState;
import com.otilm.api.model.core.cbom.CbomContributedAssetDto;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceDto;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetDetailDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetEvidenceDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetSourceDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SortDirection;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.cbom.asset.OccurrenceEvidenceCapper;
import com.otilm.core.cbom.asset.identity.IdentityRuleset;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.ingest.CbomRevisionEvidenceReader;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.entity.cbom.CryptoAssetReference;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetReferenceRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetSourceRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.cbom.CertificateFactFields;
import com.otilm.core.model.cbom.CryptoAssetIdentityGuard;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CbomExternalService;
import com.otilm.core.service.CryptographicAssetExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.SearchFilterRequestDtoBuilder.aPropertyEqualsFilter;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;

/**
 * The assets one CBOM record contributed, read through the CBOM gate and the asset gate: what the page carries, which
 * document and which version it is scoped to, what the caller's asset scope hides, and that it orders and projects
 * columns as the inventory listing does.
 */
class CbomContributedAssetsITest extends BaseSpringBootTest {

    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-09-29T10:00:00Z");

    private static final CbomSyncPolicy POLICY = CbomSyncPolicy.DEFAULTS;

    private static final String CERTIFICATE_SUBJECT = "CN=third-party-upload.test";

    private static final String[] CERTIFICATE_LOCATIONS = {
            "/fixture/source/backup/leaf.crt",
            "/fixture/source/tls/leaf.crt"};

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
    private CryptoAssetSourceRepository assetSourceRepository;

    @Autowired
    private CryptoAssetReferenceRepository assetReferenceRepository;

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

    @ParameterizedTest
    @CsvSource({"1.6,1.7", "1.7,1.6"})
    void sharesCertificateIdentity_whenCycloneDxFormatsDiffer(String firstFormat, String secondFormat)
            throws Exception {
        // given
        JsonNode firstDocument = loadCertificateSpecimen(firstFormat);
        JsonNode secondDocument = loadCertificateSpecimen(secondFormat);
        Cbom first = createCbom(firstDocument);
        Cbom second = createCbom(secondDocument);
        ingest(first, firstDocument);
        UUID certificate = findCertificateContribution(first).getUuid();

        // when
        ingest(second, secondDocument);
        ingest(first, firstDocument);
        ingest(second, secondDocument);
        CryptographicAssetDetailDto detail = assetDetail(certificate);

        // then
        assertThat(findCertificateContribution(first).getUuid()).isEqualTo(certificate);
        assertThat(findCertificateContribution(second).getUuid()).isEqualTo(certificate);
        assertThat(assetRepository.findAll())
                .filteredOn(asset -> asset.getAssetType() == CryptographicAssetType.CERTIFICATE)
                .extracting(CryptoAsset::getUuid)
                .containsExactly(certificate);
        assertThat(detail.getSourceCbomCount()).isEqualTo(2);
        assertThat(detail.getOccurrenceCount()).isEqualTo(4);
        for (Cbom source : List.of(first, second)) {
            assertThat(sourceLocations(detail, source)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
            assertCertificateReferences(certificate, source);
        }
    }

    @ParameterizedTest(name = "placeholder report first: {0}")
    @ValueSource(booleans = {true, false})
    void sharesCertificateIdentity_whenOneReportUsesAnUnknownSerial(boolean placeholderFirst) throws Exception {
        // given
        ObjectNode placeholderDocument = loadCertificateSpecimen("1.7");
        placeholderDocument.put("serialNumber", "urn:uuid:b9f86282-7f10-49c7-a707-c7888e3f67c4");
        String placeholderSerial = "unknown";
        ObjectNode placeholderFields = (ObjectNode) findCertificateComponent(placeholderDocument)
                .at("/cryptoProperties/certificateProperties");
        placeholderFields.remove("fingerprint");
        placeholderFields.put("serialNumber", placeholderSerial);
        JsonNode standardDocument = loadCertificateSpecimen("1.7");
        Cbom placeholder = createCbom(placeholderDocument);
        Cbom standard = createCbom(standardDocument);

        // when
        if (placeholderFirst) {
            ingest(placeholder, placeholderDocument);
            ingest(standard, standardDocument);
        } else {
            ingest(standard, standardDocument);
            ingest(placeholder, placeholderDocument);
        }
        UUID certificate = findCertificateContribution(standard).getUuid();
        UUID placeholderCertificate = findCertificateContribution(placeholder).getUuid();
        CryptographicAssetDetailDto detail = assetDetail(certificate);

        // then
        assertThat(placeholderCertificate).isEqualTo(certificate);
        assertThat(detail.getSourceCbomCount()).isEqualTo(2);
        assertThat(sourceLocations(detail, placeholder)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertThat(sourceLocations(detail, standard)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        Map<String, Object> retained = assetSourceRepository
                .findByAssetUuidAndCbomUuid(certificate, placeholder.getUuid())
                .orElseThrow()
                .getOriginalCryptoProperties();
        assertThat(retained.get("certificateProperties"))
                .asInstanceOf(MAP)
                .containsEntry("serialNumber", placeholderSerial);
    }

    @Test
    void refutesDistinctSubject_whenAnEscapedNulCertificateHasTheSameDigest() throws Exception {
        // given
        String escapedSubject = "CN=left\\00right";
        String literalPercentIssuer = "CN=authority%00east";
        ObjectNode firstDocument = loadCertificateSpecimen("1.7");
        ObjectNode firstFields = (ObjectNode) findCertificateComponent(firstDocument)
                .at("/cryptoProperties/certificateProperties");
        firstFields.put("subjectName", escapedSubject).put("issuerName", literalPercentIssuer);
        ObjectNode equivalentDocument = loadCertificateSpecimen("1.6");
        ObjectNode equivalentFields = (ObjectNode) findCertificateComponent(equivalentDocument)
                .at("/cryptoProperties/certificateProperties");
        equivalentFields.put("subjectName", "cn=LEFT\\00RIGHT").put("issuerName", literalPercentIssuer);
        ObjectNode conflictingDocument = firstDocument.deepCopy();
        conflictingDocument.put("serialNumber", "urn:uuid:a1595a8e-68e9-4bf1-9af7-3cdfb6cb769a");
        ((ObjectNode) findCertificateComponent(conflictingDocument).at("/cryptoProperties/certificateProperties"))
                .put("subjectName", "CN=left%00right");
        Cbom first = createCbom(firstDocument);
        Cbom equivalent = createCbom(equivalentDocument);
        Cbom conflicting = createCbom(conflictingDocument);

        // when
        ingest(first, firstDocument);
        ingest(equivalent, equivalentDocument);
        ingest(conflicting, conflictingDocument);
        UUID certificate = findCertificateContribution(first).getUuid();
        UUID alternative = findCertificateContribution(conflicting).getUuid();

        // then
        assertThat(findCertificateContribution(equivalent).getUuid()).isEqualTo(certificate);
        assertThat(alternative).isNotEqualTo(certificate);
        assertThat(assetDetail(certificate).getSourceCbomCount()).isEqualTo(2);
        assertThat(assetRepository.findById(alternative).orElseThrow().getIdentityGuard())
                .isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
        for (Cbom report : List.of(first, equivalent, conflicting)) {
            assertThat(cbomRepository.findById(report.getUuid()).orElseThrow().getAssetSyncState())
                    .isEqualTo(CbomAssetSyncState.SYNCED);
        }
        Map<String, Object> retained = assetSourceRepository
                .findByAssetUuidAndCbomUuid(certificate, first.getUuid())
                .orElseThrow()
                .getOriginalCryptoProperties();
        assertThat(retained.get("certificateProperties"))
                .asInstanceOf(MAP)
                .containsEntry("subjectName", escapedSubject)
                .containsEntry("issuerName", literalPercentIssuer);
    }

    @Test
    void hidesCertificateSource_whenTheCallerCannotListItsCbom() throws Exception {
        // given
        JsonNode visibleDocument = loadCertificateSpecimen("1.6");
        JsonNode hiddenDocument = loadCertificateSpecimen("1.7");
        Cbom visible = createCbom(visibleDocument);
        Cbom hidden = createCbom(hiddenDocument);
        ingest(visible, visibleDocument);
        ingest(hidden, hiddenDocument);
        UUID certificate = findCertificateContribution(visible).getUuid();
        assertThat(findCertificateContribution(hidden).getUuid()).isEqualTo(certificate);
        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(visible.getUuid()));

        // when
        CryptographicAssetDetailDto restricted = assetDetail(certificate);

        // then
        assertThat(restricted.getSources())
                .extracting(CryptographicAssetSourceDto::getCbomUuid)
                .containsExactly(visible.getUuid());
        assertThat(sourceLocations(restricted, visible)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
    }

    @ParameterizedTest(name = "conflicting report format {0}, original ingested first: {1}")
    @CsvSource({"1.6,true", "1.6,false", "1.7,true", "1.7,false"})
    void assignsDifferentInventoryUuids_whenSeparateReportsContradictTheSameDigest(String conflictingFormat,
            boolean originalFirst) throws Exception {
        // given
        ObjectNode originalDocument = loadCertificateSpecimen("1.6");
        ObjectNode conflictingDocument = loadCertificateSpecimen(conflictingFormat);
        conflictingDocument.put("serialNumber", "urn:uuid:b9f86282-7f10-49c7-a707-c7888e3f67c2");
        String conflictingSubject = "CN=other-certificate.test";
        ObjectNode conflictingProperties = (ObjectNode) findCertificateComponent(conflictingDocument)
                .at("/cryptoProperties/certificateProperties");
        conflictingProperties.put("subjectName", conflictingSubject);
        Cbom original = createCbom(originalDocument);
        Cbom conflicting = createCbom(conflictingDocument);

        // when
        if (originalFirst) {
            ingest(original, originalDocument);
            ingest(conflicting, conflictingDocument);
        } else {
            ingest(conflicting, conflictingDocument);
            ingest(original, originalDocument);
        }
        ingest(original, originalDocument);
        ingest(conflicting, conflictingDocument);
        UUID originalCertificate = findCertificateContribution(original).getUuid();
        UUID conflictingCertificate = findCertificateContribution(conflicting).getUuid();

        // then
        assertThat(conflictingCertificate).isNotEqualTo(originalCertificate);
        assertThat(assetDetail(originalCertificate).getSourceCbomCount()).isEqualTo(1);
        assertThat(assetDetail(conflictingCertificate).getSourceCbomCount()).isEqualTo(1);
        assertThat(sourceLocations(assetDetail(originalCertificate), original))
                .containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertThat(sourceLocations(assetDetail(conflictingCertificate), conflicting))
                .containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertCertificateReferences(originalCertificate, original);
        assertCertificateReferences(conflictingCertificate, conflicting);
    }

    @Test
    void refutesCertificateDigest_whenOnlyTheNonElectedSourceStatesTheConflictingSubject() throws Exception {
        // given
        ObjectNode leanDocument = loadCertificateSpecimen("1.6");
        ObjectNode leanProperties = (ObjectNode) findCertificateComponent(leanDocument)
                .at("/cryptoProperties/certificateProperties");
        leanProperties.removeAll().put("subjectName", CERTIFICATE_SUBJECT);
        ObjectNode richDocument = loadCertificateSpecimen("1.7");
        ((ObjectNode) findCertificateComponent(richDocument).at("/cryptoProperties/certificateProperties"))
                .remove("subjectName");
        ObjectNode conflictingDocument = leanDocument.deepCopy();
        conflictingDocument.put("serialNumber", "urn:uuid:b9f86282-7f10-49c7-a707-c7888e3f67c3");
        String conflictingSubject = "CN=other-certificate.test";
        ((ObjectNode) findCertificateComponent(conflictingDocument).at("/cryptoProperties/certificateProperties"))
                .put("subjectName", conflictingSubject);
        Cbom lean = createCbom(leanDocument);
        Cbom rich = createCbom(richDocument);
        Cbom conflicting = createCbom(conflictingDocument);
        ingest(lean, leanDocument);
        ingest(rich, richDocument);
        UUID certificate = findCertificateContribution(lean).getUuid();
        UUID electedSource = assetSourceRepository
                .findByAssetUuidAndCbomUuid(certificate, rich.getUuid())
                .orElseThrow()
                .getUuid();
        assertThat(assetRepository.findById(certificate).orElseThrow().getPropertiesSourceUuid())
                .isEqualTo(electedSource);

        // when
        ingest(conflicting, conflictingDocument);
        UUID conflictingCertificate = findCertificateContribution(conflicting).getUuid();

        // then
        assertThat(conflictingCertificate).isNotEqualTo(certificate);
        assertThat(findCertificateContribution(rich).getUuid()).isEqualTo(certificate);
        assertThat(assetDetail(certificate).getSourceCbomCount()).isEqualTo(2);
    }

    @Test
    void preservesCertificateFacts_whenTheElectedComponentOmitsAnIdentifyingField() throws Exception {
        // given
        ObjectNode compoundDocument = loadCertificateSpecimen("1.7");
        ObjectNode electedComponent = findCertificateComponent(compoundDocument);
        addSparseCertificateComponent(compoundDocument, electedComponent);
        ((ObjectNode) electedComponent.at("/cryptoProperties/certificateProperties")).remove("subjectName");
        Cbom compound = createCbom(compoundDocument);

        // when
        ingest(compound, compoundDocument);
        UUID certificate = findCertificateContribution(compound).getUuid();
        Map<String, Object> retained = assetSourceRepository
                .findByAssetUuidAndCbomUuid(certificate, compound.getUuid())
                .orElseThrow()
                .getOriginalCryptoProperties();
        List<CertificateFactFields> facts = assetSourceRepository.findCertificateFactsByAssetUuid(certificate);

        // then
        assertThat(retained.get("certificateProperties")).asInstanceOf(MAP).doesNotContainKey("subjectName");
        assertThat(facts)
                .extracting(CertificateFactFields::subjectName, CertificateFactFields::normalized)
                .containsExactly(tuple("2.5.4.3=third-party-upload.test", true));
    }

    @ParameterizedTest(name = "compound report first: {0}")
    @ValueSource(booleans = {true, false})
    void refutesCertificateDigest_whenAnotherReportContradictsACoalescedCertificateFact(boolean compoundFirst)
            throws Exception {
        // given
        ObjectNode compoundDocument = loadCertificateSpecimen("1.7");
        ObjectNode electedComponent = findCertificateComponent(compoundDocument);
        addSparseCertificateComponent(compoundDocument, electedComponent);
        ((ObjectNode) electedComponent.at("/cryptoProperties/certificateProperties")).remove("subjectName");
        ObjectNode conflictingDocument = loadCertificateSpecimen("1.6");
        String conflictingSubject = "CN=other-certificate.test";
        ((ObjectNode) findCertificateComponent(conflictingDocument).at("/cryptoProperties/certificateProperties"))
                .put("subjectName", conflictingSubject);
        Cbom compound = createCbom(compoundDocument);
        Cbom conflicting = createCbom(conflictingDocument);

        // when
        if (compoundFirst) {
            ingest(compound, compoundDocument);
            ingest(conflicting, conflictingDocument);
        } else {
            ingest(conflicting, conflictingDocument);
            ingest(compound, compoundDocument);
        }
        UUID conflictingCertificate = findCertificateContribution(conflicting).getUuid();
        List<CbomContributedAssetDto> contributions = list(compound.getUuid()).getItems();

        // then
        assertThat(contributions)
                .filteredOn(row -> row.getType() == CryptographicAssetType.CERTIFICATE)
                .singleElement()
                .satisfies(row -> {
                    assertThat(row.getUuid()).isNotEqualTo(conflictingCertificate);
                    assertThat(row.getBomRefs()).contains("sparse-certificate");
                });
        assertThat(assetDetail(conflictingCertificate).getSourceCbomCount()).isEqualTo(1);
    }

    @Test
    void coalescesCertificateSources_whenRefutationFallsBackToAnEarlierBatchIdentity() throws Exception {
        // given
        ObjectNode incumbentDocument = loadCertificateSpecimen("1.7");
        ObjectNode incomingDocument = loadCertificateSpecimen("1.6");
        ObjectNode digestComponent = findCertificateComponent(incomingDocument);
        String conflictingSubject = "CN=other-certificate.test";
        ((ObjectNode) digestComponent.at("/cryptoProperties/certificateProperties"))
                .put("subjectName", conflictingSubject);
        String digestRef = digestComponent.path("bom-ref").asText();
        String dnRef = "earlier-dn-certificate";
        ObjectNode dnComponent = digestComponent.deepCopy().put("bom-ref", dnRef);
        dnComponent.putArray("properties");
        ((ArrayNode) dnComponent.at("/evidence/occurrences")).remove(1);
        ((ArrayNode) digestComponent.at("/evidence/occurrences")).remove(0);
        incomingDocument.withArray("components").insert(0, dnComponent);
        Cbom incumbent = createCbom(incumbentDocument);
        Cbom incoming = createCbom(incomingDocument);
        ingest(incumbent, incumbentDocument);
        UUID incumbentCertificate = findCertificateContribution(incumbent).getUuid();
        CbomSyncPolicy singleAssetBatches = CbomIngestTestFixtures.policy(1);

        // when
        CbomAssetIngestService.IngestOutcome ingested = ingestService
                .ingest(incoming.getUuid(), incomingDocument, NOW, singleAssetBatches);
        UUID afterIngest = findCertificateContribution(incoming).getUuid();
        CbomAssetIngestService.IngestOutcome replayed = ingestService
                .ingest(incoming.getUuid(), incomingDocument, NOW, singleAssetBatches);
        List<CbomContributedAssetDto> contributions = list(incoming.getUuid()).getItems();
        CryptographicAssetDetailDto detail = assetDetail(afterIngest);

        // then
        assertThat(ingested).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        assertThat(replayed).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        assertThat(afterIngest).isNotEqualTo(incumbentCertificate);
        assertThat(contributions)
                .filteredOn(row -> row.getType() == CryptographicAssetType.CERTIFICATE)
                .singleElement()
                .satisfies(row -> {
                    assertThat(row.getUuid()).isEqualTo(afterIngest);
                    assertThat(row.getBomRefs()).containsExactly(dnRef, digestRef);
                });
        assertThat(assetRepository.findAll())
                .filteredOn(asset -> asset.getAssetType() == CryptographicAssetType.CERTIFICATE)
                .extracting(CryptoAsset::getUuid)
                .containsExactlyInAnyOrder(incumbentCertificate, afterIngest);
        assertThat(detail.getOccurrenceCount()).isEqualTo(2);
        assertThat(sourceLocations(detail, incoming)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertCertificateReferences(afterIngest, incoming);
    }

    @Test
    void replacesPartialCertificateAssignment_whenTheConflictingSourceIsRemoved() throws Exception {
        // given
        ObjectNode incumbentDocument = loadCertificateSpecimen("1.7");
        ObjectNode retryDocument = loadCertificateSpecimen("1.6");
        ObjectNode certificateWithoutRef = findCertificateComponent(retryDocument);
        certificateWithoutRef.remove("bom-ref");
        ((ObjectNode) certificateWithoutRef.at("/cryptoProperties/certificateProperties"))
                .put("subjectName", "CN=other-certificate.test");
        Cbom incumbent = createCbom(incumbentDocument);
        Cbom retry = createCbom(retryDocument);
        ingest(incumbent, incumbentDocument);
        ingest(retry, retryDocument);
        UUID fallback = findCertificateContribution(retry).getUuid();
        assertThat(fallback).isNotEqualTo(findCertificateContribution(incumbent).getUuid());
        // A failure after the source commit leaves these rows attached without a successful sync stamp.
        Cbom partial = cbomRepository.findById(retry.getUuid()).orElseThrow();
        partial.setAssetSyncState(CbomAssetSyncState.FAILED);
        partial.setAssetsSyncedAt(null);
        cbomRepository.saveAndFlush(partial);
        cbomService.deleteCbom(incumbent.getUuid());

        // when
        ingest(retry, retryDocument);
        List<CbomContributedAssetDto> contributions = list(retry.getUuid()).getItems();

        // then
        assertThat(contributions)
                .filteredOn(row -> row.getType() == CryptographicAssetType.CERTIFICATE)
                .singleElement()
                .satisfies(row -> {
                    assertThat(row.getUuid()).isNotEqualTo(fallback);
                    assertThat(row.getBomRefs()).isEmpty();
                });
        assertThat(assetSourceRepository.findByAssetUuidAndCbomUuid(fallback, retry.getUuid())).isEmpty();
        assertThat(assetRepository.findById(fallback)).isEmpty();
    }

    @Test
    void removesPartialDigestSource_whenTheRetriedDocumentRefutesEveryFingerprintClaim() throws Exception {
        // given
        ObjectNode firstBatch = loadCertificateSpecimen("1.7");
        ObjectNode completeDocument = firstBatch.deepCopy();
        ObjectNode original = findCertificateComponent(completeDocument);
        String originalRef = original.path("bom-ref").asText();
        String conflictingRef = "conflicting-certificate";
        ObjectNode conflicting = original.deepCopy().put("bom-ref", conflictingRef);
        ObjectNode certificate = (ObjectNode) conflicting.at("/cryptoProperties/certificateProperties");
        certificate.remove("fingerprint");
        certificate.put("subjectName", "CN=other-certificate.test").put("serialNumber", "263");
        completeDocument.withArray("components").add(conflicting);
        Cbom retry = createCbom(firstBatch);
        // Only the standard-fingerprint certificate's source was committed before the upgrade.
        ingest(retry, firstBatch);
        UUID obsoleteDigestAsset = findCertificateContribution(retry).getUuid();
        CryptoAsset previousAsset = assetRepository.findById(obsoleteDigestAsset).orElseThrow();
        previousAsset.setRulesetVersion(3);
        assetRepository.saveAndFlush(previousAsset);
        Cbom partial = cbomRepository.findById(retry.getUuid()).orElseThrow();
        partial.setAssetSyncState(CbomAssetSyncState.FAILED);
        partial.setAssetsSyncedAt(null);
        cbomRepository.saveAndFlush(partial);

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingestService
                .ingest(retry.getUuid(), completeDocument, NOW, POLICY);
        List<CbomContributedAssetDto> contributions = list(retry.getUuid())
                .getItems()
                .stream()
                .filter(row -> row.getType() == CryptographicAssetType.CERTIFICATE)
                .toList();

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        assertThat(cbomRepository.findById(retry.getUuid()).orElseThrow().getAssetSyncState())
                .isEqualTo(CbomAssetSyncState.SYNCED);
        assertThat(contributions)
                .extracting(CbomContributedAssetDto::getBomRefs)
                .containsExactlyInAnyOrder(List.of(originalRef), List.of(conflictingRef));
        for (CbomContributedAssetDto contribution : contributions) {
            UUID fallback = contribution.getUuid();
            assertThat(assetRepository.findById(fallback).orElseThrow().getIdentityGuard())
                    .isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
            assertThat(sourceLocations(assetDetail(fallback), retry)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
            assertCertificateReferences(fallback, retry);
        }
        assertThat(assetSourceRepository.findByAssetUuidAndCbomUuid(obsoleteDigestAsset, retry.getUuid())).isEmpty();
        assertThat(assetRepository.findById(obsoleteDigestAsset)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void repairsSplitIdentity_whenAHigherRevisionSuppliesTheFingerprint(boolean legacyFirst) throws Exception {
        // given
        ObjectNode olderDocument = loadCertificateSpecimen("1.6");
        ObjectNode withoutFingerprint = olderDocument.deepCopy();
        ArrayNode properties = (ArrayNode) findCertificateComponent(withoutFingerprint).get("properties");
        for (int index = 0; index < properties.size(); index++) {
            if ("cdx:crypto:fingerprint".equals(properties.get(index).path("name").asText())) {
                properties.remove(index);
                break;
            }
        }
        JsonNode standardDocument = loadCertificateSpecimen("1.7");
        Cbom original = createCbom(withoutFingerprint);
        Cbom standard = createCbom(standardDocument);

        if (legacyFirst) {
            ingest(original, withoutFingerprint);
            ingest(standard, standardDocument);
        } else {
            ingest(standard, standardDocument);
            ingest(original, withoutFingerprint);
        }
        UUID legacy = findCertificateContribution(original).getUuid();
        UUID canonical = findCertificateContribution(standard).getUuid();
        assertThat(legacy).isNotEqualTo(canonical);
        CryptoAsset oldAsset = assetRepository.findById(legacy).orElseThrow();
        oldAsset.setRulesetVersion(3);
        assetRepository.saveAndFlush(oldAsset);

        // when
        ingest(original, olderDocument);
        UUID originalAfterReplay = findCertificateContribution(original).getUuid();
        List<String> locationsAfterReplay = sourceLocations(assetDetail(legacy), original);
        ObjectNode newerDocument = olderDocument.deepCopy().put("version", original.getVersion() + 1);
        Cbom newer = createCbom(newerDocument);
        ingest(newer, newerDocument);
        CbomAssetIngestService.IngestOutcome oldRevisionReplay = ingestService
                .ingest(original.getUuid(), olderDocument, NOW, POLICY);
        ingest(newer, newerDocument);
        CryptographicAssetDetailDto current = assetDetail(canonical);
        CryptographicAssetDetailDto retained = assetDetail(legacy);

        // then
        assertThat(originalAfterReplay).isEqualTo(legacy);
        assertThat(locationsAfterReplay).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertThat(oldRevisionReplay).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        assertThat(list(original.getUuid()).getItems()).isEmpty();
        assertThat(findCertificateContribution(standard).getUuid()).isEqualTo(canonical);
        assertThat(findCertificateContribution(newer).getUuid()).isEqualTo(canonical);
        assertThat(assetRepository.findById(canonical).orElseThrow().getRulesetVersion())
                .isEqualTo(IdentityRuleset.VERSION);
        assertThat(current.getSourceCbomCount()).isEqualTo(2);
        assertThat(sourceLocations(current, newer)).containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
        assertThat(retained.getSourceCbomCount()).isZero();
        assertThat(retained.getOccurrenceCount()).isZero();
        assertThat(revisionLocations(retained, original, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactlyInAnyOrder(CERTIFICATE_LOCATIONS);
    }

    @Test
    void assignsDifferentInventoryUuids_whenCertificatesShareASubjectButHaveDifferentFingerprints() throws Exception {
        // given
        JsonNode document = loadCertificateSpecimen("1.6");
        Cbom first = createCbom(document);
        Cbom second = cbom("urn:uuid:b9f86282-7f10-49c7-a707-c7888e3f67c1", 1, "1.6");
        // SHA-256 over DER from the independently issued same-subject certificate.
        String distinctCertificateDigest = "f7cbe4aef2ffd1a2be86cfd05407bdd4a216de895aea3e6d726dea401434ef64";
        JsonNode sameSubject = CbomIngestTestFixtures.documentOf("""
                {"type":"cryptographic-asset","name":"third-party-upload.test",
                 "cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"%s"}},
                 "properties":[{"name":"cdx:crypto:fingerprint",
                 "value":"%s"}]}
                """.formatted(CERTIFICATE_SUBJECT, distinctCertificateDigest));
        assertThat(
                findCertificateComponent(document).at("/cryptoProperties/certificateProperties/subjectName").asText())
                .isEqualTo(CERTIFICATE_SUBJECT);

        // when
        ingest(first, document);
        ingest(second, sameSubject);
        UUID firstCertificate = findCertificateContribution(first).getUuid();
        UUID secondCertificate = findCertificateContribution(second).getUuid();

        // then
        assertThat(secondCertificate).isNotEqualTo(firstCertificate);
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
    void keepsLastPositiveListenersUnverified_whenRevisionIsInterrupted(String specVersion) throws Exception {
        // given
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

        // when
        ingest(interrupted, partial);
        CbomAssetIngestService.IngestOutcome supersededReplay = ingestService
                .ingest(rotated.getUuid(), rotation, NOW, POLICY);

        // then
        CryptographicAssetDetailDto current = assetDetail(incumbent);
        assertThat(supersededReplay).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        assertThat(current.getRevisionEvidence()).containsExactlyElementsOf(beforeReplay);
        assertThat(current.getOccurrenceCount()).isEqualTo(2);
        assertThat(sourceLocations(current, interrupted)).containsExactlyInAnyOrder(primary, mirror);
        assertThat(revisionLocations(current, rotated, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(firstListener);
        assertThat(assetDetail(replacement).getOccurrenceCount()).isZero();
        assertThat(revisionLocations(assetDetail(replacement), rotated, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(secondListener);
    }

    @Test
    void confirmsOnlyTheCoveredRemoval_whenAnotherLocationAndSourcePersist() throws Exception {
        // given
        String serial = "urn:uuid:covered-location";
        String firstListener = "tcp://127.0.0.1:50050";
        String secondListener = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ObjectNode observations = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", firstListener);
        observations
                .withArray("components")
                .add(CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", secondListener).path("components").get(0));
        ingest(observed, observations);
        UUID removed = assetNamed("rsa-2048");
        UUID kept = assetNamed("aes-256");
        Cbom unrelated = cbom("urn:uuid:unrelated", 1);
        ingest(unrelated, CbomIngestTestFixtures.algorithmSeenAt("AES-256", secondListener));
        Cbom covered = cbom(serial, 2);
        ObjectNode successful = withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("SHA-256"),
                secondListener);

        // when
        ingest(covered, successful);

        // then
        assertThat(revisionLocations(assetDetail(kept), observed, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly(firstListener);
        assertThat(sourceLocations(assetDetail(kept), unrelated)).containsExactly(secondListener);
        assertThat(assetRepository.findById(removed)).isEmpty();
        assertConfirmedRemoval(observed, covered, removed, secondListener);
    }

    @Test
    void confirmsTheCoveredRemoval_whenARevisionAwaitingIdentityRepairSyncsForTheFirstTime() {
        // given
        String serial = "urn:uuid:first-sync-repair";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID removed = assetNamed("rsa-2048");
        Cbom awaitingRepair = cbom(serial, 2);
        awaitingRepair.setAssetIdentityRepairPending(true);
        cbomRepository.save(awaitingRepair);

        // when
        ingest(awaitingRepair, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("SHA-256"), location));

        // then
        assertConfirmedRemoval(observed, awaitingRepair, removed, location);
    }

    @Test
    void hidesRevisionEvidence_whenObservingRevisionIsForbidden() throws Exception {
        // given
        Cbom observed = cbom("urn:uuid:hidden-observation", 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", "tcp://127.0.0.1:50051"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom("urn:uuid:hidden-observation", 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items()).hasSize(1);
        assertThat(assetDetail(asset).getRevisionEvidence()).hasSize(1);

        // when
        forbidObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(observed.getUuid()));

        // then
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items()).isEmpty();
        assertThat(assetDetail(asset).getRevisionEvidence()).isEmpty();
    }

    @Test
    void hidesRevisionEvidence_whenAssessingRevisionIsForbidden() throws Exception {
        // given
        Cbom observed = cbom("urn:uuid:hidden-assessment", 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", "tcp://127.0.0.1:50051"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom("urn:uuid:hidden-assessment", 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(assetDetail(asset).getRevisionEvidence()).hasSize(1);

        // when
        forbidObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(assessed.getUuid()));

        // then
        assertThat(assetDetail(asset).getRevisionEvidence()).isEmpty();
    }

    @Test
    void hidesAssetRevisionEvidence_whenObservingRevisionCannotBeListed() throws Exception {
        // given
        String serial = "urn:uuid:unlisted-observation";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", "tcp://127.0.0.1:50051"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(assetDetail(asset).getRevisionEvidence()).hasSize(1);
        forbidObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(observed.getUuid()));

        // when
        CryptographicAssetDetailDto detail = assetDetail(asset);

        // then
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items()).hasSize(1);
        assertThat(detail.getRevisionEvidence()).isEmpty();
        assertThat(detail.isRevisionEvidenceTruncated()).isFalse();
    }

    @Test
    void exposesOnlyVisibleLiveAssets_whenCbomEvidenceHasRestrictedAssetScope() {
        // given
        String serial = "urn:uuid:asset-scoped-revision-evidence";
        String removedLocation = "filesystem:///fixture/removed.pem";
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmDocument("RSA-2048", "AES-256");
        baseline
                .withArray("components")
                .add(CbomIngestTestFixtures.algorithmSeenAt("SHA-256", removedLocation).path("components").get(0));
        ingest(observed, baseline);
        UUID allowed = assetNamed("rsa-2048");
        UUID denied = assetNamed("aes-256");
        UUID collected = assetNamed("sha-256");
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("SHA-512"), removedLocation));
        assertThat(assetRepository.findById(collected)).isEmpty();
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items())
                .extracting(CbomRevisionEvidenceDto::assetUuid)
                .containsExactlyInAnyOrder(allowed, denied, collected);
        forbidObjectAccess(Resource.CRYPTO_ASSET, ResourceAction.LIST, List.of(denied));

        // when
        CbomRevisionEvidenceReader.EvidencePage retained = revisionEvidenceReader.forCbom(assessed.getUuid());

        // then
        assertThat(retained.items()).extracting(CbomRevisionEvidenceDto::assetUuid).containsExactly(allowed);
        assertThat(retained.truncated()).isFalse();
    }

    @Test
    void appliesAssetScopeBeforeLimiting_whenHiddenEvidenceFillsAnUnrestrictedPage() {
        // given
        String serial = "urn:uuid:asset-scope-before-limit";
        Cbom visibleObservation = cbom(serial, 1);
        ingest(visibleObservation, CbomIngestTestFixtures.algorithmDocument("RSA-2048"));
        UUID allowed = assetNamed("rsa-2048");
        for (int version = 2; version <= 3; version++) {
            ingest(cbom(serial, version),
                    algorithmWithLocations("AES-256", version, OccurrenceEvidenceCapper.MAX_OCCURRENCES));
        }
        UUID denied = assetNamed("aes-256");
        Cbom assessed = cbom(serial, 4);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("SHA-256"));
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).truncated()).isTrue();
        forbidObjectAccess(Resource.CRYPTO_ASSET, ResourceAction.LIST, List.of(denied));

        // when
        CbomRevisionEvidenceReader.EvidencePage retained = revisionEvidenceReader.forCbom(assessed.getUuid());

        // then
        assertThat(retained.items()).extracting(CbomRevisionEvidenceDto::assetUuid).containsExactly(allowed);
        assertThat(retained.truncated()).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"0,false,false", "1,false,true", "1,true,false"})
    void limitsEachDetailToOneHundredRows_whenAccessibleEvidenceReachesTheBoundary(int additionalCount,
            boolean hideAdditional, boolean truncated) throws Exception {
        // given
        String serial = "urn:uuid:bounded-revision-evidence";
        int baseCount = OccurrenceEvidenceCapper.MAX_OCCURRENCES;
        ingest(cbom(serial, 1), algorithmWithLocations("AES-256", 1, baseCount));
        ingest(cbom(serial, 2), algorithmWithLocations("AES-256", 2, baseCount));
        UUID asset = assetNamed("aes-256");
        if (additionalCount > 0) {
            Cbom additional = cbom(serial, 3);
            ingest(additional, algorithmWithLocations("AES-256", 3, additionalCount));
            if (hideAdditional) {
                forbidObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(additional.getUuid()));
            }
        }
        Cbom assessed = cbom(serial, 4);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("SHA-256"));

        // when
        CbomRevisionEvidenceReader.EvidencePage retained = revisionEvidenceReader.forCbom(assessed.getUuid());
        CryptographicAssetDetailDto detail = assetDetail(asset);

        // then
        assertThat(retained.items()).hasSize(100);
        assertThat(retained.truncated()).isEqualTo(truncated);
        assertThat(detail.getRevisionEvidence()).hasSize(100);
        assertThat(detail.isRevisionEvidenceTruncated()).isEqualTo(truncated);
    }

    @Test
    void hidesRevisionEvidence_whenAssetListActionIsDenied() {
        // given
        String serial = "urn:uuid:asset-list-denied";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmDocument("RSA-2048"));
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(revisionEvidenceReader.forCbom(assessed.getUuid()).items()).hasSize(1);
        denyResourceAccess(Resource.CRYPTO_ASSET, ResourceAction.LIST);

        // when
        CbomRevisionEvidenceReader.EvidencePage retained = revisionEvidenceReader.forCbom(assessed.getUuid());

        // then
        assertThat(retained.items()).isEmpty();
        assertThat(retained.truncated()).isFalse();
    }

    @Test
    void keepsSightingUnverified_whenAssessmentIsDeleted() throws Exception {
        // given
        String serial = "urn:uuid:no-location";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmDocument("RSA-2048"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(assetDetail(asset).getOccurrenceCount()).isZero();
        assertThat(revisionLocations(assetDetail(asset), observed, CbomRevisionEvidenceStatus.UNVERIFIED))
                .containsExactly("");

        // when
        cbomService.deleteCbom(assessed.getUuid());

        // then
        assertThat(assetDetail(asset).getRevisionEvidence()).singleElement().satisfies(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.assessedCbomUuid()).isNull();
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });
    }

    @Test
    void collectsOrphan_whenItsObservingRevisionIsDeleted() throws Exception {
        // given
        Cbom observed = cbom("urn:uuid:deleted-observation", 1);
        ingest(observed, CbomIngestTestFixtures.algorithmDocument("RSA-2048"));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom("urn:uuid:deleted-observation", 2);
        ingest(assessed, CbomIngestTestFixtures.algorithmDocument("AES-256"));
        assertThat(assetRepository.orphansAmong(List.of(asset))).hasSize(1);
        assertThat(assetRepository.orphansWithoutUnverifiedEvidenceAmong(List.of(asset))).isEmpty();

        // when
        cbomService.deleteCbom(observed.getUuid());

        // then
        assertThat(assetRepository.findById(asset)).isEmpty();
    }

    @Test
    void returnsSightingToUnverified_whenOnlyConfirmationIsDeleted() throws Exception {
        // given
        String serial = "urn:uuid:deleted-confirmation";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom(serial, 2);
        ingest(assessed, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location));
        assertConfirmedRemoval(observed, assessed, asset, location);
        assertThat(assetRepository.findById(asset)).isEmpty();

        // when
        cbomService.deleteCbom(assessed.getUuid());

        // then
        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items()).singleElement().satisfies(row -> {
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
            assertThat(row.assetUuid()).isEqualTo(asset);
            assertThat(row.assessedCbomUuid()).isNull();
            assertThat(row.assessedVersion()).isNull();
        });
        assertThat(assetRepository.findById(asset)).isEmpty();
    }

    @Test
    void confirmsRemovalAgain_whenTheAssetStaysAbsentAfterItsOldConfirmationWasDeleted() throws Exception {
        // given
        String serial = "urn:uuid:confirm-removal-again";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID original = assetNamed("rsa-2048");
        Cbom firstAssessment = cbom(serial, 2);
        ingest(firstAssessment, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location));
        assertThat(assetRepository.findById(original)).isEmpty();
        cbomService.deleteCbom(firstAssessment.getUuid());
        Cbom next = cbom(serial, 3);
        ObjectNode covered = withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location);

        // when
        ingest(next, covered);

        // then
        assertConfirmedRemoval(observed, next, original, location);
        assertThat(assetRepository.findById(original)).isEmpty();
    }

    @Test
    void marksSightingHistorical_whenTheSameIdentityReturnsAfterCollection() throws Exception {
        // given
        String serial = "urn:uuid:reappearing-identity";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID original = assetNamed("rsa-2048");
        Cbom firstAssessment = cbom(serial, 2);
        ingest(firstAssessment, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location));
        assertThat(assetRepository.findById(original)).isEmpty();
        cbomService.deleteCbom(firstAssessment.getUuid());
        Cbom next = cbom(serial, 3);
        ObjectNode covered = withCompleteCoverage(CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location),
                location);

        // when
        ingest(next, covered);

        // then
        UUID replacement = assetNamed("rsa-2048");
        assertThat(replacement).isNotEqualTo(original);
        assertThat(sourceLocations(assetDetail(replacement), next)).containsExactly(location);
        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items()).singleElement().satisfies(row -> {
            assertThat(row.assetUuid()).isEqualTo(original);
            assertThat(row.assessedCbomUuid()).isEqualTo(next.getUuid());
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.HISTORICAL);
        });
    }

    @Test
    void keepsSightingUnverified_whenItsCollectedAssetWasKeyedUnderAnOlderRuleset() throws Exception {
        // given
        String serial = "urn:uuid:reassess-older-ruleset";
        String location = "tcp://127.0.0.1:50051";
        Cbom observed = cbom(serial, 1);
        ingest(observed, CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location));
        UUID original = assetNamed("rsa-2048");
        CryptoAsset asset = assetRepository.findById(original).orElseThrow();
        asset.setRulesetVersion(IdentityRuleset.VERSION - 1);
        assetRepository.saveAndFlush(asset);
        Cbom firstAssessment = cbom(serial, 2);
        ingest(firstAssessment, withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location));
        assertThat(assetRepository.findById(original)).isEmpty();
        cbomService.deleteCbom(firstAssessment.getUuid());
        Cbom next = cbom(serial, 3);
        ObjectNode covered = withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location);

        // when
        ingest(next, covered);

        // then
        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items()).singleElement().satisfies(row -> {
            assertThat(row.assetUuid()).isEqualTo(original);
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });
    }

    @Test
    void keepsOmittedPositionUnverified_whenAnotherPositionInTheFileIsObserved() throws Exception {
        // given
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

        // when
        ingest(assessed, followup);

        // then
        assertThat(assetDetail(assetNamed("aes-256")).getRevisionEvidence()).anySatisfy(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.evidence().getLine()).isEqualTo(30);
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });
    }

    @Test
    void matchesNumericSpellings_whenCompleteCoverageReportsTheSamePosition() {
        // given
        String serial = "urn:uuid:numeric-file-positions";
        String file = "filesystem:///fixture/keys.pem";
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", file, file, file);
        ArrayNode baselineOccurrences = (ArrayNode) baseline.at("/components/0/evidence/occurrences");
        ((ObjectNode) baselineOccurrences.get(0)).put("line", 21.0).put("offset", 2048.0);
        ((ObjectNode) baselineOccurrences.get(1)).put("line", 22.0).put("offset", 2048.0);
        ((ObjectNode) baselineOccurrences.get(2)).put("line", 21.0).put("offset", 2049.0);
        ingest(observed, baseline);
        Cbom assessed = cbom(serial, 2);
        ObjectNode followup = withCompleteCoverage(CbomIngestTestFixtures.algorithmSeenAt("AES-256", file, file), file);
        ArrayNode followupOccurrences = (ArrayNode) followup.at("/components/0/evidence/occurrences");
        ((ObjectNode) followupOccurrences.get(0)).put("line", 21).put("offset", 2048);
        ((ObjectNode) followupOccurrences.get(1)).put("line", "unknown").put("offset", "unknown");

        // when
        ingest(assessed, followup);

        // then
        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items())
                .extracting(row -> row.evidence().getLine(), row -> row.evidence().getOffset(),
                        CbomRevisionEvidenceDto::status)
                .containsExactlyInAnyOrder(tuple(21, 2048, CbomRevisionEvidenceStatus.HISTORICAL),
                        tuple(22, 2048, CbomRevisionEvidenceStatus.CONFIRMED_REMOVED),
                        tuple(21, 2049, CbomRevisionEvidenceStatus.CONFIRMED_REMOVED));
    }

    @Test
    void keepsUnlocatedSighting_whenCompleteCoverageConfirmsTheLocatedRemoval() throws Exception {
        // given
        String serial = "urn:uuid:mixed-evidence";
        String location = "filesystem:///fixture/keys.pem";
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("RSA-2048", location, "");
        ((ObjectNode) baseline.at("/components/0/evidence/occurrences/1")).put("line", 21);
        ingest(observed, baseline);
        UUID asset = assetNamed("rsa-2048");
        Cbom assessed = cbom(serial, 2);
        ObjectNode followup = withCompleteCoverage(CbomIngestTestFixtures.algorithmDocument("AES-256"), location);

        // when
        ingest(assessed, followup);

        // then
        assertConfirmedRemoval(observed, assessed, asset, location);
        CryptographicAssetDetailDto detail = assetDetail(asset);
        assertThat(detail.getOccurrenceCount()).isZero();
        assertThat(detail.getRevisionEvidence())
                .filteredOn(row -> row.status() == CbomRevisionEvidenceStatus.UNVERIFIED)
                .singleElement()
                .satisfies(row -> {
                    assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
                    assertThat(row.evidence().getLocation()).isEmpty();
                    assertThat(row.evidence().getLine()).isEqualTo(21);
                });
    }

    @Test
    void keepsOmittedPositionUnverified_whenCurrentEvidenceIsCappedDespiteCompleteCoverage() throws Exception {
        // given
        String serial = "urn:uuid:capped-current-evidence";
        String location = "filesystem:///fixture/keys.pem";
        int omittedLine = OccurrenceEvidenceCapper.MAX_OCCURRENCES + 1;
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", location);
        ((ObjectNode) baseline.at("/components/0/evidence/occurrences/0")).put("line", omittedLine);
        ingest(observed, baseline);
        UUID asset = assetNamed("aes-256");
        Cbom assessed = cbom(serial, 2);
        String[] locations = Collections.nCopies(omittedLine, location).toArray(String[]::new);
        ObjectNode followup = withCompleteCoverage(CbomIngestTestFixtures.algorithmSeenAt("AES-256", locations),
                location);
        for (int line = 1; line <= omittedLine; line++) {
            ((ObjectNode) followup.at("/components/0/evidence/occurrences/" + (line - 1))).put("line", line);
        }

        // when
        ingest(assessed, followup);

        // then
        CryptographicAssetDetailDto detail = assetDetail(asset);
        assertThat(detail.getOccurrenceCount()).isEqualTo(omittedLine);
        assertThat(detail.getSources())
                .singleElement()
                .satisfies(
                        source -> assertThat(source.getEvidence()).hasSize(OccurrenceEvidenceCapper.MAX_OCCURRENCES));
        assertThat(detail.getRevisionEvidence()).singleElement().satisfies(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.evidence().getLine()).isEqualTo(omittedLine);
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
        });
    }

    @Test
    void keepsUnknownRemainderUnverified_whenEveryKnownOccurrenceIsConfirmedRemoved() throws Exception {
        // given
        String serial = "urn:uuid:capped-observed-evidence";
        String known = "filesystem:///fixture/keys.pem";
        String seenAgain = "filesystem:///fixture/other.pem";
        Cbom observed = cbom(serial, 1);
        String[] locations = Collections
                .nCopies(OccurrenceEvidenceCapper.MAX_OCCURRENCES, known)
                .toArray(String[]::new);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", locations);
        ArrayNode occurrences = (ArrayNode) baseline.at("/components/0/evidence/occurrences");
        for (int index = 0; index < locations.length; index++) {
            ((ObjectNode) occurrences.get(index)).put("line", index + 1);
        }
        occurrences.addObject().put("location", "filesystem:///fixture/not-retained.pem");
        ingest(observed, baseline);
        UUID asset = assetNamed("aes-256");
        assertThat(assetDetail(asset).getOccurrenceCount()).isEqualTo(locations.length + 1);
        Cbom reobserved = cbom(serial, 2);
        ingest(reobserved, CbomIngestTestFixtures.algorithmSeenAt("AES-256", seenAgain));
        assertThat(revisionLocations(assetDetail(asset), observed, CbomRevisionEvidenceStatus.UNVERIFIED)).contains("");
        Cbom assessed = cbom(serial, 3);
        ObjectNode followup = (ObjectNode) CbomIngestTestFixtures.algorithmDocument("RSA-2048");
        followup.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"%s","outcome":"complete"},{"location":"%s","outcome":"complete"}]}
                """.formatted(known, seenAgain));

        // when
        ingest(assessed, followup);

        // then
        CryptographicAssetDetailDto detail = assetDetail(asset);
        assertThat(detail.getOccurrenceCount()).isZero();
        assertThat(revisionLocations(detail, observed, CbomRevisionEvidenceStatus.CONFIRMED_REMOVED))
                .hasSize(OccurrenceEvidenceCapper.MAX_OCCURRENCES)
                .containsOnly(known);
        assertThat(revisionLocations(detail, reobserved, CbomRevisionEvidenceStatus.CONFIRMED_REMOVED))
                .containsExactly(seenAgain);
        assertThat(revisionLocations(detail, observed, CbomRevisionEvidenceStatus.UNVERIFIED)).containsExactly("");
    }

    @Test
    void retainsOneUnknownMarker_whenTheEntireEvidenceArrayWasCapped() throws Exception {
        // given
        String serial = "urn:uuid:empty-capped-evidence";
        Cbom observed = cbom(serial, 1);
        ObjectNode baseline = (ObjectNode) CbomIngestTestFixtures
                .algorithmSeenAt("AES-256", "filesystem:///fixture/keys.pem");
        ((ObjectNode) baseline.at("/components/0/evidence/occurrences/0"))
                .put("symbol", "x".repeat(OccurrenceEvidenceCapper.MAX_EVIDENCE_BYTES));
        ingest(observed, baseline);
        UUID asset = assetNamed("aes-256");
        CryptographicAssetDetailDto beforeSupersession = assetDetail(asset);
        assertThat(beforeSupersession.getOccurrenceCount()).isEqualTo(1);
        assertThat(beforeSupersession.getSources())
                .singleElement()
                .satisfies(source -> assertThat(source.getEvidence()).isNullOrEmpty());
        Cbom assessed = cbom(serial, 2);

        // when
        ingest(assessed, CbomIngestTestFixtures.algorithmSeenAt("AES-256", "filesystem:///fixture/other.pem"));

        // then
        assertThat(assetDetail(asset).getRevisionEvidence()).singleElement().satisfies(row -> {
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
            assertThat(row.evidence().getLocation()).isEmpty();
        });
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

    // Helpers ---------------------------------------------------------------------

    private static JsonNode algorithmWithLocations(String name, int version, int count) {
        String[] locations = new String[count];
        for (int index = 0; index < locations.length; index++) {
            locations[index] = "filesystem:///fixture/%d-%d.pem".formatted(version, index);
        }
        return CbomIngestTestFixtures.algorithmSeenAt(name, locations);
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

    private static ObjectNode withCompleteCoverage(JsonNode document, String location) {
        ObjectNode covered = (ObjectNode) document;
        covered.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"%s","outcome":"complete"}]}
                """.formatted(location));
        return covered;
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

    private CbomContributedAssetDto findCertificateContribution(Cbom cbom) throws NotFoundException {
        return list(cbom.getUuid())
                .getItems()
                .stream()
                .filter(row -> row.getType() == CryptographicAssetType.CERTIFICATE)
                .findFirst()
                .orElseThrow();
    }

    private void assertCertificateReferences(UUID certificate, Cbom cbom) throws NotFoundException {
        UUID sourceUuid = assetSourceRepository
                .findByAssetUuidAndCbomUuid(certificate, cbom.getUuid())
                .orElseThrow()
                .getUuid();
        List<CbomContributedAssetDto> contributions = list(cbom.getUuid()).getItems();
        List<CryptoAssetReference> references = assetReferenceRepository
                .findAll()
                .stream()
                .filter(row -> sourceUuid.equals(row.getSourceUuid()))
                .toList();
        assertThat(references)
                .extracting(CryptoAssetReference::getKind)
                .containsExactlyInAnyOrder(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY,
                        CryptoAssetReferenceKind.SIGNATURE_ALGORITHM);
        for (CryptoAssetReference reference : references) {
            assertThat(reference.getTargetAssetUuid()).isNotNull();
            assertThat(contributions).anySatisfy(row -> {
                assertThat(row.getUuid()).isEqualTo(reference.getTargetAssetUuid());
                assertThat(row.getBomRefs()).contains(reference.getRef());
            });
        }
    }

    private static ObjectNode loadCertificateSpecimen(String format) throws IOException {
        String resource = "/cbom/certificate-identity/cdxgen-" + format + ".cdx.json";
        try (InputStream input = Objects
                .requireNonNull(CbomContributedAssetsITest.class.getResourceAsStream(resource), resource)) {
            return (ObjectNode) CbomIngestTestFixtures.read(new String(input.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    private static ObjectNode findCertificateComponent(JsonNode document) {
        for (JsonNode component : document.path("components")) {
            if ("certificate".equals(component.at("/cryptoProperties/assetType").asText())) {
                return (ObjectNode) component;
            }
        }
        throw new AssertionError("certificate missing from fixture");
    }

    private static void addSparseCertificateComponent(ObjectNode document, ObjectNode elected) {
        ObjectNode sparse = elected.deepCopy().put("bom-ref", "sparse-certificate");
        ObjectNode certificate = (ObjectNode) sparse.at("/cryptoProperties/certificateProperties");
        certificate.retain("issuerName", "serialNumber", "subjectName", "fingerprint");
        sparse.remove("evidence");
        document.withArray("components").add(sparse);
    }

    private Cbom createCbom(JsonNode document) {
        return cbom(document.path("serialNumber").asText(), document.path("version").asInt(),
                document.path("specVersion").asText());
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
