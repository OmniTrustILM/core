package com.otilm.core.integration.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.google.gson.Gson;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.CbomRepositoryException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cbom.CbomAssetSyncState;
import com.otilm.api.model.core.cbom.CbomDetailDto;
import com.otilm.api.model.core.cbom.CbomDto;
import com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus;
import com.otilm.api.model.core.cbom.CbomScanCoverageOccurrenceLinkDto;
import com.otilm.api.model.core.cbom.CbomUploadRequestDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetDetailDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetEvidenceDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetSourceDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.cryptoasset.PqcVerdict;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldType;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.UtilsSettingsDto;
import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.cbom.asset.AssetRowKeys;
import com.otilm.core.cbom.asset.CryptoAssetIdentityFields;
import com.otilm.core.cbom.asset.identity.CbomAssetExtractor.ExtractedAsset;
import com.otilm.core.cbom.asset.identity.IdentityDigests;
import com.otilm.core.cbom.ingest.CbomAssetDetachService;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.ingest.CbomRevisionEvidenceReader;
import com.otilm.core.cbom.pqc.PqcVerdictSweeper;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.ScheduledJob;
import com.otilm.core.dao.entity.ScheduledJobHistory;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.entity.cbom.CryptoAssetReference;
import com.otilm.core.dao.entity.cbom.CryptoAssetSource;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.ScheduledJobHistoryRepository;
import com.otilm.core.dao.repository.ScheduledJobsRepository;
import com.otilm.core.dao.repository.cbom.CbomSyncSkipRepository;
import com.otilm.core.dao.repository.cbom.CbomTombstoneRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetAliasRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetReferenceRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetSourceRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.cbom.AssetSyncTransition;
import com.otilm.core.model.cbom.BomEntryDto;
import com.otilm.core.model.cbom.BomVersionDto;
import com.otilm.core.model.cbom.CryptoAssetCountDto;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import com.otilm.core.model.cbom.CryptoAssetsDto;
import com.otilm.core.model.cbom.CryptoStatsDto;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CbomExternalService;
import com.otilm.core.service.CbomInternalService;
import com.otilm.core.service.CryptographicAssetExternalService;
import com.otilm.core.service.writer.cbom.CbomAssetSyncStateWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.tasks.CbomSyncTask;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SentEvents;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Limit;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.util.AopTestUtils;

import static com.otilm.core.util.builders.CryptoAssetAliasBuilder.aCryptoAssetAlias;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CbomServiceITest extends BaseSpringBootTest {

    private static final String CONTENT_TYPE = "application/vnd.cyclonedx+json";

    /** Two components the extractor keys as distinct algorithm assets. */
    private static final String TWO_ALGORITHM_COMPONENTS = """
            [{"type":"cryptographic-asset","name":"AES-256",
              "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{}}},
             {"type":"cryptographic-asset","name":"RSA-2048",
              "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{}}}]
            """;

    private static final String BOM_ENTRY_JSON = """
            {
              "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
              "version": 42,
              "cryptoStats": {
                "cryptoAssets": {
                  "algorithms": {
                    "total": 5
                  },
                  "certificates": {
                    "total": 3
                  },
                  "protocols": {
                    "total": 2
                  },
                  "relatedCryptoMaterials": {
                    "total": 4
                  },
                  "total": 14
                }
              }
            }
                """;

    @Autowired
    private CbomExternalService cbomService;

    @Autowired
    private CbomInternalService cbomInternalService;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private CbomSyncSkipRepository skipRepository;

    @Autowired
    private CbomTombstoneRepository tombstoneRepository;

    @Autowired
    private CryptoAssetRepository cryptoAssetRepository;

    @Autowired
    private CryptoAssetSourceRepository cryptoAssetSourceRepository;

    @Autowired
    private CryptoAssetReferenceRepository cryptoAssetReferenceRepository;

    @Autowired
    private CryptoAssetAliasRepository cryptoAssetAliasRepository;

    @Autowired
    private CryptographicAssetExternalService cryptographicAssetService;

    @Autowired
    private CbomAssetSyncStateWriter syncStateWriter;

    @Autowired
    private CbomAssetIngestService assetIngestService;

    @Autowired
    private CbomRevisionEvidenceReader revisionEvidenceReader;

    @Autowired
    private JmsTemplate jmsTemplate;

    @Autowired
    private ScheduledJobHistoryRepository scheduledJobHistoryRepository;

    @Autowired
    private ScheduledJobsRepository scheduledJobsRepository;

    @MockitoBean
    private AttributeEngine attributeEngine;

    @Autowired
    private CryptoAssetWriter cryptoAssetWriter;

    @Autowired
    private CryptoAssetSourceWriter cryptoAssetSourceWriter;

    @MockitoSpyBean
    private CbomRepository cbomRepositorySpy;

    @MockitoSpyBean
    private CbomAssetDetachService detachServiceSpy;

    @MockitoSpyBean
    private CbomTombstoneRepository tombstoneRepositorySpy;

    @MockitoSpyBean
    private CbomAssetSyncStateWriter syncStateWriterSpy;

    private WireMockServer mockServer;

    @Autowired
    private SettingsCache settingsCache;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private PqcVerdictSweeper verdictSweeper;

    private PlatformSettingsDto originalSettings;

    @BeforeEach
    void setUp() {
        originalSettings = SettingsCache.getSettings(SettingsSection.PLATFORM);

        // crypto_asset_source_to_cbom_key is RESTRICT, so a CBOM with sources cannot be deleted until they are gone.
        cryptoAssetSourceRepository.deleteAll();
        cryptoAssetRepository.deleteAll();
        cbomRepository.deleteAll();
        tombstoneRepository.deleteAll();
        scheduledJobHistoryRepository.deleteAll();
        scheduledJobsRepository.deleteAll();

        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        PlatformSettingsDto platformSettings = new PlatformSettingsDto();
        platformSettings.setUtils(new UtilsSettingsDto());
        platformSettings.getUtils().setCbomRepositoryUrl(LoopbackWireMock.url(mockServer));
        settingsCache.cacheSettings(SettingsSection.PLATFORM, platformSettings);
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
        settingsCache.cacheSettings(SettingsSection.PLATFORM, originalSettings);
        reset(cbomRepositorySpy);
    }

    @Test
    void testListCboms() {
        // Given
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("testing");
        cbom.setTimestamp(OffsetDateTime.now());
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbomRepository.save(cbom);

        // When
        SecurityFilter filter = new SecurityFilter();
        SearchRequestDto search = new SearchRequestDto();
        PaginationResponseDto<CbomDto> response = cbomService.listCboms(filter, search);

        // Then
        assertNotNull(response);
        assertEquals(1, response.getItems().size());
        assertEquals("testing", response.getItems().get(0).getSerialNumber());
    }

    @Test
    void listServesTheAssetSyncStateFields() {
        // Given
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:sync-state-list");
        cbom.setTimestamp(OffsetDateTime.now());
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom = cbomRepository.save(cbom);

        // Truncated to microseconds: the DB column stores microsecond precision, so a nanosecond-precision
        // `now()` would round on the way back out and break the round-trip equality below.
        OffsetDateTime syncedAt = OffsetDateTime.now().minusMinutes(5).truncatedTo(ChronoUnit.MICROS);

        SecurityFilter filter = new SecurityFilter();
        SearchRequestDto search = new SearchRequestDto();

        // When / Then - freshly-seeded row reads as PENDING with no synced timestamp
        PaginationResponseDto<CbomDto> beforeSync = cbomService.listCboms(filter, search);
        assertEquals(CbomAssetSyncState.PENDING, beforeSync.getItems().getFirst().getAssetSyncState());
        assertNull(beforeSync.getItems().getFirst().getAssetSyncedAt());

        // When
        syncStateWriter.markSynced(cbom.getUuid(), syncedAt, Set.of());

        // Then
        PaginationResponseDto<CbomDto> afterSync = cbomService.listCboms(filter, search);
        assertEquals(CbomAssetSyncState.SYNCED, afterSync.getItems().getFirst().getAssetSyncState());
        assertEquals(syncedAt.toInstant(), afterSync.getItems().getFirst().getAssetSyncedAt().toInstant());
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void servesExactRevisionCoverage_whenIngestWasReplayed(String specVersion) throws Exception {
        // given
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        int version = 1;
        OffsetDateTime seenAt = OffsetDateTime.parse("2026-12-14T19:29:36Z");
        Cbom cbom = new Cbom();
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(version);
        cbom.setSpecVersion(specVersion);
        cbom.setTimestamp(seenAt);
        UUID uuid = cbomRepository.save(cbom).getUuid();

        ObjectNode document = (ObjectNode) CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "aes-ref"));
        document
                .put("bomFormat", "CycloneDX")
                .put("specVersion", specVersion)
                .put("serialNumber", serialNumber)
                .put("version", version);
        var metadata = document.putObject("metadata");
        metadata.put("timestamp", seenAt.toString());
        metadata.putObject("tools").putArray("components").addObject().put("name", "CBOM-Lens");
        var properties = metadata.putArray("properties");
        properties.addObject().put("name", "cbom-lens:source:id").put("value", "worker.test");
        properties.addObject().put("name", "cbom-lens:scan:coverage:v1").put("value", """
                {"sources":[{"id":"source-1","kind":"filesystem","scope":"filesystem_root","outcome":"partial",
                "reasons":["read_error"]}]}
                """);
        ((ObjectNode) document.path("components").get(0))
                .putObject("evidence")
                .putArray("occurrences")
                .addObject()
                .put("location", "filesystem:///scanned/readable.jceks")
                .put("additionalContext", """
                        {"origin":{"kind":"keystore","scope":"/scanned","source":"worker.test"}}
                        """);
        String responseBody = objectMapper.writeValueAsString(document);
        for (int attempt = 0; attempt < 2; attempt++) {
            assertThat(assetIngestService.ingest(uuid, document, seenAt, CbomSyncPolicy.DEFAULTS))
                    .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        }
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(uuid)).hasSize(1);
        assertThat(objectMapper.writeValueAsString(document)).isEqualTo(responseBody);

        Cbom laterRevision = new Cbom();
        laterRevision.setSerialNumber(serialNumber);
        laterRevision.setVersion(2);
        laterRevision.setSpecVersion(specVersion);
        laterRevision.setTimestamp(seenAt.plusHours(1));
        cbomRepository.save(laterRevision);
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + serialNumber))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(responseBody)));

        // when
        CbomDetailDto result = cbomService.getCbomDetail(SecuredUUID.fromString(uuid.toString()));

        // then
        assertThat(result.getUuid()).isEqualTo(uuid);
        assertThat(result.getSerialNumber()).isEqualTo(serialNumber);
        assertThat(result.getVersion()).isEqualTo(version);
        assertThat(result.getAssetSyncState()).isEqualTo(CbomAssetSyncState.SYNCED);
        assertThat(result.getScanCoverageGroups()).hasSize(1);
        assertThat(result.getScanCoverage().getFirst().reasons()).containsExactly("read_error");
        assertThat(result.getScanCoverageOccurrenceLinks())
                .containsExactly(new CbomScanCoverageOccurrenceLinkDto("aes-ref", 0, 0, 0));
        JsonNode content = objectMapper.valueToTree(result.getContent());
        assertThat(content).isEqualTo(document);
        mockServer
                .verify(WireMock
                        .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/" + serialNumber))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version))));
    }

    @Test
    void detailServesTheAssetSyncStateFields() throws Exception {
        // Given
        SecuredUUID uuid = SecuredUUID.fromString("807d4ff9-8bcf-4dd4-9239-3a8f2a177710");
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        int version = 1;

        Cbom cbom = new Cbom();
        cbom.setUuid(uuid.getValue());
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(version);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(cbom);

        String responseBody = """
                {
                "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                "version": 1,
                "metadata": {},
                "components": []
                }
                """;

        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/.*"))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(responseBody)));

        // Truncated to microseconds: the DB column stores microsecond precision, so a nanosecond-precision
        // `now()` would round on the way back out and break the round-trip equality below.
        OffsetDateTime syncedAt = OffsetDateTime.now().minusMinutes(5).truncatedTo(ChronoUnit.MICROS);

        // When / Then - freshly-seeded row reads as PENDING with no synced timestamp
        CbomDetailDto beforeSync = cbomService.getCbomDetail(uuid);
        assertEquals(CbomAssetSyncState.PENDING, beforeSync.getAssetSyncState());
        assertNull(beforeSync.getAssetSyncedAt());

        // When
        syncStateWriter.markSynced(uuid.getValue(), syncedAt, Set.of());

        // Then
        CbomDetailDto afterSync = cbomService.getCbomDetail(uuid);
        assertEquals(CbomAssetSyncState.SYNCED, afterSync.getAssetSyncState());
        assertEquals(syncedAt.toInstant(), afterSync.getAssetSyncedAt().toInstant());
    }

    @Test
    void testGetCbomDetail_NotFoundInCbomRepository() {
        // Given
        SecuredUUID uuid = SecuredUUID.fromString("807d4ff9-8bcf-4dd4-9239-3a8f2a177710");
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        int version = 1;

        // Create and save Cbom entity
        Cbom cbom = new Cbom();
        cbom.setUuid(uuid.getValue());
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(version);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(cbom);

        // Mock WireMock to return 404 for the requested BOM
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + serialNumber))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(404)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("{\"status\": 404, \"title\": \"Not Found\"}")));

        // When/Then
        assertThrows(NotFoundException.class, () -> cbomService.getCbomDetail(uuid));
    }

    @Test
    void testGetCbomDetail_CbomRepositoryError() {
        // Given
        SecuredUUID uuid = SecuredUUID.fromString("807d4ff9-8bcf-4dd4-9239-3a8f2a177710");
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        int version = 1;

        // Create and save Cbom entity
        Cbom cbom = new Cbom();
        cbom.setUuid(uuid.getValue());
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(version);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(cbom);

        // Mock WireMock to return 500 error for the CBOM repository endpoint
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/.*"))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(500)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                            "type": "about:blank",
                                            "title": "Internal Server Error",
                                            "status": 500,
                                            "detail": "Server error occurred"
                                        }
                                        """)));

        // When/Then - Use assertThrows with Throwable cast
        Exception exception = assertThrows(Exception.class, () -> cbomService.getCbomDetail(uuid));
        assertTrue(exception instanceof CbomRepositoryException,
                "Expected CbomRepositoryException but got: " + exception.getClass().getName());
        CbomRepositoryException cbomException = (CbomRepositoryException) exception;
        assertNotNull(cbomException.getProblemDetail());
        assertEquals(500, cbomException.getProblemDetail().getStatus());
    }

    @Test
    void testCreateCbom_Success() throws Exception {
        // Given
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        int version = 1;

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("version", version);
        content.put("specVersion", "1.6");

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        // Mock WireMock to return successful response
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                                        "version": 1,
                                        "cryptoStats": {
                                        "cryptoAssets": {
                                        "algorithms": {
                                        "total": 5
                                        },
                                        "certificates": {
                                        "total": 3
                                        },
                                        "protocols": {
                                        "total": 2
                                        },
                                        "relatedCryptoMaterials": {
                                        "total": 4
                                        },
                                        "total": 14
                                        }
                                        }
                                        }
                                        """)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
        assertEquals(serialNumber, result.getSerialNumber());
        assertEquals(version, result.getVersion());
        assertEquals("1.6", result.getSpecVersion());
        assertEquals(5, result.getAlgorithms());
        assertEquals(3, result.getCertificates());
        assertEquals(2, result.getProtocols());
        assertEquals(4, result.getCryptoMaterial());
        assertEquals(14, result.getTotalAssets());

        // Verify entity was saved to database
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(1, savedCboms.size());
        assertEquals(serialNumber, savedCboms.getFirst().getSerialNumber());
        assertNull(savedCboms.getFirst().getSource());

        // Assert
        mockServer.verify(WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
    }

    @Test
    void testGetCbomVersions() throws NotFoundException {
        // Given
        String serialNumber = "urn:uuid:test-123";

        Cbom cbom1 = new Cbom();
        cbom1.setSerialNumber(serialNumber);
        cbom1.setVersion(1);
        cbom1.setSpecVersion("1.6");
        cbom1.setTimestamp(OffsetDateTime.now());
        cbom1 = cbomRepository.save(cbom1);

        Cbom cbom2 = new Cbom();
        cbom2.setSerialNumber(serialNumber);
        cbom2.setVersion(2);
        cbom2.setTimestamp(OffsetDateTime.now());
        cbom2.setSpecVersion("1.6");
        cbom2 = cbomRepository.save(cbom2);

        Cbom cbom3 = new Cbom();
        cbom3.setSerialNumber(serialNumber);
        cbom3.setVersion(3);
        cbom3.setTimestamp(OffsetDateTime.now());
        cbom3.setSpecVersion("1.6");
        cbom3 = cbomRepository.save(cbom3);

        List<UUID> uuids = List.of(cbom1, cbom2, cbom3).stream().map(Cbom::getUuid).toList();

        for (UUID uuid : uuids) {
            // When
            List<CbomDto> versions = cbomService.getCbomVersions(SecuredUUID.fromUUID(uuid));

            // Then
            assertNotNull(versions);
            assertEquals(3, versions.size());
            assertEquals(serialNumber, versions.get(0).getSerialNumber());
            assertEquals(serialNumber, versions.get(1).getSerialNumber());
            assertEquals(serialNumber, versions.get(2).getSerialNumber());
        }
    }

    @Test
    void testGetCbomVersions_EmptyList() throws NotFoundException {
        // Given
        SecuredUUID uuid = SecuredUUID.fromString("100a1949-cdf9-49bb-a580-d34aa2f39225");

        // When
        List<CbomDto> versions = cbomService.getCbomVersions(uuid);

        // Then
        assertNotNull(versions);
        assertEquals(0, versions.size());
    }

    @Test
    void testGetCbomVersions_SingleVersion() throws NotFoundException {
        // Given
        String serialNumber = "urn:uuid:single-version";

        Cbom cbom = new Cbom();
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        cbom = cbomRepository.save(cbom);

        // When
        List<CbomDto> versions = cbomService.getCbomVersions(cbom.getSecuredUuid());

        // Then
        assertNotNull(versions);
        assertEquals(1, versions.size());
        assertEquals(serialNumber, versions.getFirst().getSerialNumber());
        assertEquals(1, versions.getFirst().getVersion());
    }

    @Test
    void testGetCbomVersions_MultipleSerialNumbers() throws NotFoundException {
        // Given
        String serialNumber1 = "urn:uuid:test-456";
        String serialNumber2 = "urn:uuid:test-789";

        Cbom cbom1 = new Cbom();
        cbom1.setSerialNumber(serialNumber1);
        cbom1.setVersion(1);
        cbom1.setSpecVersion("1.6");
        cbom1.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(cbom1);

        Cbom cbom2 = new Cbom();
        cbom2.setSerialNumber(serialNumber2);
        cbom2.setVersion(1);
        cbom2.setSpecVersion("1.6");
        cbom2.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(cbom2);

        // When
        List<CbomDto> versions = cbomService.getCbomVersions(cbom1.getSecuredUuid());

        // Then
        assertNotNull(versions);
        assertEquals(1, versions.size());
        assertEquals(serialNumber1, versions.get(0).getSerialNumber());
    }

    @Test
    void testUploadCbom_MissingContent() {
        // Given - null content
        CbomUploadRequestDto request = new CbomUploadRequestDto();

        // When / Then
        assertThrows(ValidationException.class, () -> cbomService.createCbom(request));
    }

    @Test
    void uploadRefusesANonIntegerVersionWithoutContactingTheRepository() throws JsonProcessingException {
        CbomUploadRequestDto request = objectMapper.readValue("""
                {"content": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 10.2}}
                """, CbomUploadRequestDto.class);

        ValidationException refusal = assertThrows(ValidationException.class, () -> cbomService.createCbom(request));

        assertEquals("Invalid CBOM version. Version must be an integer from 1 to 2147483647. Example: 1",
                refusal.getErrors().getFirst().getErrorDescription());
        mockServer.verify(0, WireMock.postRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom")));
        assertEquals(0, cbomRepository.count());
    }

    @Test
    void testUploadCbom_MissingSerialNumber() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        // Missing serialNumber
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        assertNotNull(result);
        assertEquals("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", result.getSerialNumber());
    }

    @Test
    void testUploadCbom_MissingVersion() throws AlreadyExistException, CbomRepositoryException {
        // Given
        String serialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        // Missing version

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
        assertEquals(42, result.getVersion());
    }

    @Test
    void testUploadCbom_MissingSpecVersion() {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        // Missing specVersion
        content.put("version", 1);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        // When / Then
        assertThrows(ValidationException.class, () -> cbomService.createCbom(request));
    }

    @Test
    void testUploadCbom_MissingMetadata() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);
        // Missing metadata

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
    }

    @Test
    void testUploadCbom_MetadataNotObject() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);
        content.put("metadata", "not an object"); // String instead of Map

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
    }

    @Test
    void testUploadCbom_MissingTimestamp() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);

        Map<String, Object> metadata = new HashMap<>();
        // Missing timestamp
        content.put("metadata", metadata);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
    }

    @Test
    void testUploadCbom_InvalidTimestampFormat() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("timestamp", "not-a-valid-timestamp");
        content.put("metadata", metadata);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
    }

    @Test
    void testUploadCbom_TimestampNotAString() throws AlreadyExistException, CbomRepositoryException {
        // Given
        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", "urn:uuid:test-123");
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", 1);

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("timestamp", 42);
        content.put("metadata", metadata);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(BOM_ENTRY_JSON)));

        // When
        CbomDto result = cbomService.createCbom(request);

        // Then
        assertNotNull(result);
    }

    @Test
    void testCreateCbom_AlreadyExists_409Response()
            throws AlreadyExistException, CbomRepositoryException, JsonProcessingException {
        // Given
        String serialNumber = "urn:uuid:test-123";
        Integer version = 1;

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.6");
        content.put("version", version);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockConflictResponse();

        BomVersionDto versionDto = new BomVersionDto();
        versionDto.setTimestamp(OffsetDateTime.now().toString());
        versionDto.setVersion(String.valueOf(version));
        BomEntryDto e = entry(serialNumber, String.valueOf(version), OffsetDateTime.now());
        versionDto.setCryptoStats(e.getCryptoStats());
        // Mock WireMock to return versions list
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlMatching("/api/v1/bom/.*/versions"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(objectMapper.writeValueAsString(List.of(versionDto)))));

        // When / Then
        cbomService.createCbom(request);

        // Verify entity was saved to database
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(1, savedCboms.size());

        mockServer.verify(WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
    }

    @Test
    void testCreateCbom_RepositoryServerError_500() {
        // Given
        String serialNumber = "urn:uuid:server-error";
        Integer version = 1;

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.5");
        content.put("version", version);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        // Mock WireMock to return 500 Server Error
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(500)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                        "type": "about:blank",
                                        "title": "Internal Server Error",
                                        "status": 500,
                                        "detail": "Server error occurred"
                                        }
                                        """)));

        // When / Then
        assertThrows(CbomRepositoryException.class, () -> cbomService.createCbom(request));

        // Verify entity was NOT saved to database
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(0, savedCboms.size());

        mockServer.verify(WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
    }

    @Test
    void testCreateCbom_BadRequest_400() {
        // Given
        String serialNumber = "urn:uuid:bad-request";
        Integer version = 1;

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("specVersion", "1.5");
        content.put("version", version);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        // Mock WireMock to return 400 Bad Request
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(400)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                        "type": "about:blank",
                                        "title": "Bad Request",
                                        "status": 400,
                                        "detail": "Unsupported spec version 1.5"
                                        }
                                        """)));

        // When / Then
        assertThrows(CbomRepositoryException.class, () -> cbomService.createCbom(request));

        mockServer.verify(WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
    }

    @Test
    void testCreateCbom_MultipleCreations() throws Exception {
        // Given
        CbomUploadRequestDto request1 = new CbomUploadRequestDto();

        request1
                .setContent(new LinkedHashMap<>(
                        Map.of("serialNumber", "urn:uuid:first", "version", 1, "specVersion", "1.6")));

        CbomUploadRequestDto request2 = new CbomUploadRequestDto();
        request2
                .setContent(new LinkedHashMap<>(
                        Map.of("serialNumber", "urn:uuid:second", "version", 1, "specVersion", "1.6")));

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .inScenario("multipleCreations")
                        .whenScenarioStateIs(com.github.tomakehurst.wiremock.stubbing.Scenario.STARTED)
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(bomEntryJson()))
                        .willSetStateTo("second"));

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .inScenario("multipleCreations")
                        .whenScenarioStateIs("second")
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody(bomEntryJson())));

        // When
        CbomDto result1 = cbomService.createCbom(request1);
        CbomDto result2 = cbomService.createCbom(request2);

        // Then
        assertNotNull(result1);
        assertNotNull(result2);

        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(2, savedCboms.size());

        mockServer.verify(2, WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
    }

    @Test
    void testDeleteCbom_Success() throws NotFoundException {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:delete-test");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        cbom = cbomRepository.save(cbom);
        UUID uuid = cbom.getUuid();

        // Verify it exists
        assertEquals(1, cbomRepository.findAll().size());

        // When
        cbomService.deleteCbom(uuid);

        // Then
        assertEquals(0, cbomRepository.findAll().size());
        assertFalse(cbomRepository.findById(uuid).isPresent());
    }

    @Test
    void testDeleteCbom_NotFound() {
        UUID nonExistentUuid = UUID.randomUUID();
        assertThrows(NotFoundException.class, () -> cbomService.deleteCbom(nonExistentUuid));
    }

    @Test
    void testBulkDeleteCbom_Success() {
        // Given
        Cbom cbom1 = new Cbom();
        cbom1.setSerialNumber("urn:uuid:bulk-delete-1");
        cbom1.setVersion(1);
        cbom1.setSpecVersion("1.6");
        cbom1.setTimestamp(OffsetDateTime.now());
        cbom1 = cbomRepository.save(cbom1);

        Cbom cbom2 = new Cbom();
        cbom2.setSerialNumber("urn:uuid:bulk-delete-2");
        cbom2.setVersion(1);
        cbom2.setSpecVersion("1.6");
        cbom2.setTimestamp(OffsetDateTime.now());
        cbom2 = cbomRepository.save(cbom2);

        Cbom cbom3 = new Cbom();
        cbom3.setSerialNumber("urn:uuid:bulk-delete-3");
        cbom3.setVersion(1);
        cbom3.setSpecVersion("1.6");
        cbom3.setTimestamp(OffsetDateTime.now());
        cbom3 = cbomRepository.save(cbom3);

        List<UUID> uuids = List.of(cbom1.getUuid(), cbom2.getUuid(), cbom3.getUuid());

        // Verify they exist
        assertEquals(3, cbomRepository.findAll().size());

        // When
        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(uuids);

        // Then
        assertEquals(0, messages.size());
        assertEquals(0, cbomRepository.findAll().size());
    }

    @Test
    void testBulkDeleteCbom_PartialSuccess() {
        // Given
        Cbom cbom1 = new Cbom();
        cbom1.setSerialNumber("urn:uuid:bulk-partial-1");
        cbom1.setVersion(1);
        cbom1.setSpecVersion("1.6");
        cbom1.setTimestamp(OffsetDateTime.now());
        cbom1 = cbomRepository.save(cbom1);

        UUID nonExistentUuid = UUID.randomUUID();
        List<UUID> uuids = List.of(cbom1.getUuid(), nonExistentUuid);

        // Verify initial state
        assertEquals(1, cbomRepository.findAll().size());

        // When
        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(uuids);

        // Then
        assertEquals(1, messages.size());
        assertEquals(nonExistentUuid.toString(), messages.getFirst().getUuid());
        assertTrue(messages.getFirst().getMessage().contains("not found"));
        assertEquals(0, cbomRepository.findAll().size());
    }

    @Test
    void testBulkDeleteCbom_AllNotFound() {
        // Given
        UUID nonExistent1 = UUID.randomUUID();
        UUID nonExistent2 = UUID.randomUUID();
        List<UUID> uuids = List.of(nonExistent1, nonExistent2);

        // When
        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(uuids);

        // Then
        assertEquals(2, messages.size());
        assertTrue(messages.stream().allMatch(m -> m.getMessage().contains("not found")));
    }

    @Test
    void testBulkDeleteCbom_NullEmptyList() {
        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(null);
        assertEquals(0, messages.size());

        List<UUID> uuids = List.of();
        messages = cbomService.bulkDeleteCbom(uuids);
        assertEquals(0, messages.size());
    }

    /** The identifiers surrounding the null element are still deleted. */
    @Test
    void testBulkDeleteCbom_NullElement() {
        // Given
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:bulk-delete-null-element");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        final UUID savedUuid = cbomRepository.save(cbom).getUuid();

        List<UUID> uuids = new ArrayList<>();
        uuids.add(null);
        uuids.add(savedUuid);

        // When
        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(uuids);

        // Then
        assertEquals(1, messages.size());
        assertEquals("", messages.getFirst().getUuid());
        assertEquals("Missing CBOM identifier", messages.getFirst().getMessage());
        assertTrue(cbomRepository.findById(savedUuid).isEmpty());
    }

    @Test
    void testBulkDeleteCbom_OnlyNullElements() {
        List<UUID> uuids = new ArrayList<>();
        uuids.add(null);
        uuids.add(null);

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(uuids);

        assertEquals(2, messages.size());
        assertTrue(messages.stream().allMatch(m -> "Missing CBOM identifier".equals(m.getMessage())));
    }

    @Test
    void testGetSearchableFieldInformationByGroup() {
        // given
        List<SearchFieldDataByGroupDto> attributeFields = new ArrayList<>();
        when(attributeEngine.getResourceSearchableFields(Resource.CBOM, false)).thenReturn(attributeFields);

        // when
        List<SearchFieldDataByGroupDto> result = cbomService.getSearchableFieldInformationByGroup();

        // then
        assertNotNull(result);
        assertFalse(result.isEmpty());

        // Verify attributeEngine was called
        verify(attributeEngine).getResourceSearchableFields(Resource.CBOM, false);

        // Get the last group (which should be the property group we added)
        SearchFieldDataByGroupDto propertyGroup = result.get(result.size() - 1);

        assertNotNull(propertyGroup);
        assertEquals(13, propertyGroup.getSearchFieldData().size());

        // Verify all expected fields are present
        List<String> fieldNames = propertyGroup
                .getSearchFieldData()
                .stream()
                .map(SearchFieldDataDto::getFieldIdentifier)
                .toList();

        assertTrue(fieldNames.contains(FilterField.CBOM_SERIAL_NUMBER.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_VERSION.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_TIMESTAMP.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_SOURCE.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_ALGORITHMS_COUNT.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_CERTIFICATES_COUNT.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_PROTOCOLS_COUNT.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_CRYPTO_MATERIAL_COUNT.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_TOTAL_ASSETS_COUNT.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_ASSET_SYNC_STATE.name()));
        assertTrue(fieldNames.contains(FilterField.CBOM_ASSETS_SYNCED_AT.name()));
        // Filterable and, since CbomDto carries the reason, a column the picker may offer.
        assertTrue(fieldNames.contains(FilterField.CBOM_ASSET_SYNC_ERROR.name()));
        assertTrue(SearchHelper.isDisplayable(FilterField.CBOM_ASSET_SYNC_ERROR),
                "the listing returns the reason, so the field is a column candidate");
        assertTrue(SearchHelper.isOrderableOnListing(FilterField.CBOM_ASSET_SYNC_ERROR),
                "a column the listing serves can also be ordered on");
        SearchFieldDataDto contributed = propertyGroup
                .getSearchFieldData()
                .stream()
                .filter(field -> field.getFieldIdentifier().equals(FilterField.CBOM_HAS_CONTRIBUTED_ASSETS.name()))
                .findFirst()
                .orElseThrow();
        assertEquals("Has Contributed Assets", contributed.getFieldLabel());
        assertEquals(FilterFieldType.BOOLEAN, contributed.getType());
        assertEquals(List.of(FilterConditionOperator.EQUALS, FilterConditionOperator.NOT_EQUALS),
                contributed.getConditions());
        assertEquals(false, contributed.getDisplayable());
        assertEquals(false, contributed.getSortable());
    }

    /**
     * The reason asset ingest last failed or refused a document is written for an operator, so the listing and the
     * detail serve it; a record with nothing to report carries none.
     */
    @Test
    void theListingCarriesTheAssetSyncReasonAndOmitsItWhenThereIsNone() throws Exception {
        Cbom refused = failedIngest("urn:uuid:refused", 1);
        refused.setAssetSyncError("The document repeats a bom-ref 3 times; CycloneDX requires it to be unique");
        cbomRepository.save(refused);
        failedIngest("urn:uuid:transient", 0);

        PaginationResponseDto<CbomDto> listing = cbomService.listCboms(new SecurityFilter(), new SearchRequestDto());

        Map<String, String> reasonBySerial = new HashMap<>();
        listing.getItems().forEach(item -> reasonBySerial.put(item.getSerialNumber(), item.getAssetSyncError()));
        assertEquals("The document repeats a bom-ref 3 times; CycloneDX requires it to be unique",
                reasonBySerial.get("urn:uuid:refused"));
        assertTrue(reasonBySerial.containsKey("urn:uuid:transient"));
        assertNull(reasonBySerial.get("urn:uuid:transient"));

        stubBomRead(1);
        CbomDetailDto detail = cbomService.getCbomDetail(SecuredUUID.fromString(refused.getUuid().toString()));
        assertEquals("The document repeats a bom-ref 3 times; CycloneDX requires it to be unique",
                detail.getAssetSyncError());
    }

    /** The detail reads the document itself from the CBOM Repository; its content is not what the caller asserts on. */
    private void stubBomRead(int version) {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/.*"))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                         "metadata": {}, "components": []}
                                        """)));
    }

    /**
     * A refusal the document earned is deterministic -- the same bytes produce the same verdict -- so the backlog gives
     * up on it once it has been reached {@link CbomAssetIngestService#MAX_CONTENT_REFUSALS} times. Before the count
     * existed, such a document was re-read over HTTP, re-extracted and re-refused every run for ever, taking one of
     * {@code cbomSyncMaxIngestDocuments} slots each time.
     */
    @Test
    void theRetryListStopsOfferingADocumentThatKeepsEarningItsRefusal() {
        Cbom exhausted = failedIngest("urn:uuid:refused", CbomAssetIngestService.MAX_CONTENT_REFUSALS);
        Cbom oneLeft = failedIngest("urn:uuid:nearly", CbomAssetIngestService.MAX_CONTENT_REFUSALS - 1);
        Cbom transientFailure = failedIngest("urn:uuid:transient", 0);

        List<UUID> offered = cbomRepository
                .findAssetIngestRetries(List.of(CbomAssetSyncState.FAILED), OffsetDateTime.now().plusDays(1),
                        CbomAssetIngestService.MAX_CONTENT_REFUSALS, Limit.of(10))
                .stream()
                .map(Cbom::getUuid)
                .toList();

        // A transient failure is still retried for ever; only the refusals the document earned are bounded.
        assertEquals(2, offered.size());
        assertTrue(offered.contains(oneLeft.getUuid()));
        assertTrue(offered.contains(transientFailure.getUuid()));
        assertFalse(offered.contains(exhausted.getUuid()));
    }

    private Cbom failedIngest(String serialNumber, int contentRefusals) {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setAssetSyncState(CbomAssetSyncState.FAILED);
        cbom.setAssetSyncAttemptedAt(OffsetDateTime.now().minusHours(1));
        cbom.setAssetSyncContentRefusals(contentRefusals);
        return cbomRepository.save(cbom);
    }

    @Test
    void sync_shouldSyncAllEntries_whenNoLastSyncExists() throws Exception {
        // Given
        OffsetDateTime now = OffsetDateTime.now();
        BomEntryDto entry1 = entry("serial-1", "1", now.minusHours(3));
        BomEntryDto entry2 = entry("serial-2", "2", now.minusHours(2));
        BomEntryDto entry3 = entry("serial-3", "3", now.minusHours(1));

        mockSearchResponse(List.of(entry1, entry2, entry3));

        OffsetDateTime timestamp = OffsetDateTime.parse("2024-01-15T10:30:00Z");
        mockEntrySpecVersionSource(entry1, "1.6", "name-1", timestamp);
        mockEntrySpecVersionSource(entry2, "1.7", "name-2", timestamp);
        mockEntrySpecVersionSource(entry3, "1.7", "name-3", timestamp);

        // When
        cbomInternalService.sync();

        // Then
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(3, savedCboms.size());

        List<String> serialNumbers = savedCboms.stream().map(Cbom::getSerialNumber).sorted().toList();

        assertTrue(serialNumbers.containsAll(List.of("serial-1", "serial-2", "serial-3")));

        List<OffsetDateTime> timestamps = savedCboms.stream().map(Cbom::getTimestamp).toList();

        assertTrue(timestamps.stream().allMatch(timestamp::equals));
    }

    @Test
    void sync_shouldSyncAllEntries_whenNoLastSyncIsNull() throws Exception {
        // Given

        ScheduledJob scheduledJob = new ScheduledJob();
        scheduledJob.setJobName(CbomSyncTask.NAME);
        scheduledJob.setJobClassName(CbomSyncTask.class.getName());
        scheduledJob.setEnabled(true);

        OffsetDateTime now = OffsetDateTime.now();
        BomEntryDto entry1 = entry("serial-1", "1", now.minusHours(3));
        BomEntryDto entry2 = entry("serial-2", "2", now.minusHours(2));
        BomEntryDto entry3 = entry("serial-3", "3", now.minusHours(1));

        mockSearchResponse(List.of(entry1, entry2, entry3));

        mockEntrySpecVersionSource(entry1, "1.6", "name-1", null);
        mockEntrySpecVersionSource(entry2, "1.7", "name-2", null);
        mockEntrySpecVersionSource(entry3, "1.7", "name-3", null);

        // When
        cbomInternalService.sync();

        // Then
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(3, savedCboms.size());

        List<String> serialNumbers = savedCboms.stream().map(Cbom::getSerialNumber).sorted().toList();

        assertTrue(serialNumbers.containsAll(List.of("serial-1", "serial-2", "serial-3")));

        long nullTimestamps = savedCboms.stream().map(Cbom::getTimestamp).count();
        assertEquals(3, nullTimestamps);
    }

    @Test
    void syncAuthorized_shouldSyncAllEntries_whenNoLastSyncExists() throws Exception {
        // Given
        OffsetDateTime now = OffsetDateTime.now();
        BomEntryDto entry1 = entry("serial-1", "1", now.minusHours(3));
        BomEntryDto entry2 = entry("serial-2", "2", now.minusHours(2));
        BomEntryDto entry3 = entry("serial-3", "3", now.minusHours(1));

        mockSearchResponse(List.of(entry1, entry2, entry3));

        mockEntrySpecVersionSource(entry1, "1.6", "name-1");
        mockEntrySpecVersionSource(entry2, "1.7", "name-2");
        mockEntrySpecVersionSource(entry3, "1.7", "name-3");

        // When
        cbomService.syncAuthorized();

        // Then
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(3, savedCboms.size());

        List<String> serialNumbers = savedCboms.stream().map(Cbom::getSerialNumber).sorted().toList();

        assertTrue(serialNumbers.containsAll(List.of("serial-1", "serial-2", "serial-3")));

        // Resync again
        cbomService.syncAuthorized();

        // Then should be still 3 entries (no duplicates)
        savedCboms = cbomRepository.findAll();
        assertEquals(3, savedCboms.size());
    }

    @Test
    void sync_shouldUseTimestampFromLastSuccess() throws Exception {
        // Given: A successful job from 1 hour ago
        Date oneHourAgo = new Date(System.currentTimeMillis() - 3600 * 1000);
        ScheduledJob scheduledJob = new ScheduledJob();
        scheduledJob.setJobName(CbomSyncTask.NAME);
        scheduledJob.setJobClassName(CbomSyncTask.class.getName());
        scheduledJob.setEnabled(true);
        scheduledJob = scheduledJobsRepository.save(scheduledJob);

        ScheduledJobHistory history = new ScheduledJobHistory();
        history.setScheduledJobUuid(scheduledJob.getUuid());
        history.setJobExecution(oneHourAgo);
        history.setJobEndTime(oneHourAgo);
        history.setSchedulerExecutionStatus(SchedulerJobExecutionStatus.SUCCESS);
        scheduledJobHistoryRepository.save(history);

        long safetyOverlapSeconds = 60L;
        long baseTimestamp = oneHourAgo.getTime() / 1000;
        long expectedAfter = Math.max(0L, baseTimestamp - safetyOverlapSeconds);

        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .withQueryParam("after", WireMock.equalTo(String.valueOf(expectedAfter)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[]")));

        // When
        cbomInternalService.sync();

        // Then: WireMock verification ensures the 'after' param matched the DB timestamp
        mockServer
                .verify(WireMock
                        .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .withQueryParam("after", WireMock.equalTo(String.valueOf(expectedAfter))));
    }

    @Test
    void sync_ThrowsCbomRepositoryExceptionOn500Error() {
        // Given: cbom-repository does not work
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(500)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                        "type": "about:blank",
                                        "title": "Internal Server Error",
                                        "status": 500,
                                        "detail": "Server error occurred"
                                        }
                                        """)));

        // Then sync should throw an exception
        assertThrows(CbomRepositoryException.class, () -> {
            cbomInternalService.sync();
        });

        mockServer
                .verify(WireMock
                        .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .withQueryParam("after", WireMock.equalTo("0")));
    }

    @Test
    void sync_NumberFormatExceptionIgnored() throws Exception {
        // Given
        OffsetDateTime now = OffsetDateTime.now();
        BomEntryDto entry1 = entry("serial-1", "1", now.minusHours(3));
        entry1.setVersion("bogus");
        List<BomEntryDto> response = List.of(entry1);

        mockSearchResponse(response);

        // When
        String result = cbomInternalService.sync();

        // Then no boms were stored
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(0, savedCboms.size());
        // ... and no get detail REST API has been called
        mockServer.verify(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/serial-1")));
        // an entry without a usable identity cannot be retried, so nothing is recorded for it
        assertEquals(0, skipRepository.count());
        assertTrue(result.contains("1 invalid entries"));
    }

    @Test
    void sync_NotFoundExceptionIgnored() throws Exception {
        // Given
        OffsetDateTime now = OffsetDateTime.now();
        BomEntryDto entry1 = entry("serial-1", "1", now.minusHours(3));
        BomEntryDto entry2 = entry("serial-2", "2", now.minusHours(3));
        mockSearchResponse(List.of(entry1, entry2));

        // ... serial-1 exists and serial-2 gets not found
        mockEntrySpecVersionSource(entry1, "1.6", "name-1");
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/serial-2"))
                        .withQueryParam("version", WireMock.equalTo("2"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(404)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                            "type": "about:blank",
                                            "title": "Not Found",
                                            "status": 404,
                                            "detail": "Requested CBOM not found"
                                        }
                                        """)));

        // When
        cbomInternalService.sync();

        // Then no boms were stored
        List<Cbom> savedCboms = cbomRepository.findAll();
        assertEquals(1, savedCboms.size());
        List<String> serialNumbers = savedCboms.stream().map(Cbom::getSerialNumber).sorted().toList();

        assertTrue(serialNumbers.containsAll(List.of("serial-1")));
        // the 404 entry is not lost: it is recorded for the bounded retry
        assertEquals(1, skipRepository.count());
        assertEquals("serial-2", skipRepository.findAll().getFirst().getSerialNumber());
        assertEquals("document not found in the repository (HTTP 404)",
                skipRepository.findAll().getFirst().getReason());
    }

    @Test
    void testGetResourceObject() throws NotFoundException {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("testing");
        cbom.setTimestamp(OffsetDateTime.now());
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbomRepository.save(cbom);

        NameAndUuidDto nameAndUuidDto = cbomInternalService.getResourceObjectInternal(cbom.getUuid());
        Assertions.assertEquals(cbom.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(cbom.getSerialNumber(), nameAndUuidDto.getName());

        nameAndUuidDto = cbomInternalService.getResourceObjectExternal(cbom.getSecuredUuid());
        Assertions.assertEquals(cbom.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(cbom.getSerialNumber(), nameAndUuidDto.getName());

    }

    @Test
    void testCreateCbom_AlreadyExists_VersionNotFoundInList() throws JsonProcessingException {
        // Given
        String serialNumber = "urn:uuid:test-version-missing";
        Integer version = 5;

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("bomFormat", "CycloneDX");
        content.put("specVersion", "1.6");
        content.put("version", version);

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        mockConflictResponse();

        // Mock versions endpoint to return list WITHOUT the version we're looking for
        BomVersionDto versionDto1 = new BomVersionDto();
        versionDto1.setTimestamp(OffsetDateTime.now().toString());
        versionDto1.setVersion("1");
        versionDto1.setCryptoStats(new CryptoStatsDto());

        BomVersionDto versionDto2 = new BomVersionDto();
        versionDto2.setTimestamp(OffsetDateTime.now().toString());
        versionDto2.setVersion("3");
        versionDto2.setCryptoStats(new CryptoStatsDto());

        // Version 5 is NOT in this list - should trigger the exception
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlMatching("/api/v1/bom/.*/versions"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(objectMapper.writeValueAsString(List.of(versionDto1, versionDto2)))));

        // When / Then
        CbomRepositoryException exception = assertThrows(CbomRepositoryException.class,
                () -> cbomService.createCbom(request));

        assertNotNull(exception.getProblemDetail());
        assertEquals(500, exception.getProblemDetail().getStatus());
        assertEquals(
                "CBOM serialNumber and version is reported as existing but was not found in the repository. Please try to upload it again to synchronize state.",
                exception.getProblemDetail().getDetail());

        mockServer.verify(WireMock.postRequestedFor(WireMock.urlEqualTo("/api/v1/bom")));
        mockServer.verify(WireMock.getRequestedFor(WireMock.urlMatching("/api/v1/bom/.*/versions")));
    }

    @Test
    void testCreateCbom_AlreadyExistsInLocalDb() throws Exception {
        // Given - entry already committed to local DB
        String serialNumber = "urn:uuid:already-local";
        int version = 1;

        Cbom existing = new Cbom();
        existing.setSerialNumber(serialNumber);
        existing.setVersion(version);
        existing.setSpecVersion("1.6");
        existing.setTimestamp(OffsetDateTime.now());
        cbomRepository.save(existing);

        LinkedHashMap<String, Object> content = new LinkedHashMap<>();
        content.put("serialNumber", serialNumber);
        content.put("version", version);
        content.put("specVersion", "1.6");

        CbomUploadRequestDto request = new CbomUploadRequestDto();
        request.setContent(content);

        // Repository accepts the upload (201) with the same serialNumber/version
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(201)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "serialNumber": "urn:uuid:already-local",
                                          "version": 1,
                                          "cryptoStats": {
                                            "cryptoAssets": {
                                              "algorithms": { "total": 1 },
                                              "certificates": { "total": 1 },
                                              "protocols": { "total": 1 },
                                              "relatedCryptoMaterials": { "total": 1 },
                                              "total": 4
                                            }
                                          }
                                        }
                                        """)));

        // When / Then - local DB pre-check fires (line 252)
        assertThrows(AlreadyExistException.class, () -> cbomService.createCbom(request));
        assertEquals(1, cbomRepository.findAll().size());
    }

    @Test
    void sync_shouldCountDuplicate_whenRaceConditionInCreateCbomEntry() throws Exception {
        // Race condition: validateSyncedCbomEntry (first check) sees no entry,
        // but createCbomEntry (second check, new transaction) finds it already exists.
        String serialNumber = "serial-race";
        int version = 1;

        BomEntryDto entry = entry(serialNumber, String.valueOf(version), OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        doReturn(false) // validateSyncedCbomEntry: passes
                .doReturn(true) // createCbomEntry: already exists
                .when(cbomRepositorySpy)
                .existsBySerialNumberAndVersion(serialNumber, version);

        // When
        String result = cbomInternalService.sync();

        // Then: counted as duplicate, nothing stored
        assertTrue(result.contains("skipped duplicates 1"));
        assertTrue(result.contains("stored 0 new entries"));
    }

    /**
     * The repository goes on offering a document an operator deleted here -- deletion in Core is not deletion there --
     * so without the tombstone every run would store it again, and the next ingest would rebuild the inventory behind
     * it.
     */
    @Test
    void sync_doesNotStoreAgainWhatAnOperatorDeleted() throws Exception {
        String serialNumber = "serial-tombstoned";
        Cbom deleted = new Cbom();
        deleted.setSerialNumber(serialNumber);
        deleted.setVersion(1);
        deleted.setSpecVersion("1.6");
        cbomService.deleteCbom(cbomRepository.save(deleted).getUuid());

        BomEntryDto entry = entry(serialNumber, "1", OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        String result = cbomInternalService.sync();

        assertTrue(result.contains("stored 0 new entries"));
        assertTrue(result.contains("1 entries an operator had deleted were not stored again"));
        assertTrue(cbomRepository.findAll().isEmpty());
    }

    /**
     * A skip recorded for an identity an operator has since deleted is resolved by the feed pass itself. It cannot be
     * left to the retry pass: the feed pass puts the identity in the run's attempted set before it tests the tombstone,
     * and the retry pass returns for anything already attempted -- so its own tombstone branch is never reached. The
     * repository goes on offering a deleted document every run, so the skip would sit RETRYING for ever.
     */
    @Test
    void sync_resolvesTheSkipOfAnEntryAnOperatorHasSinceDeleted() throws Exception {
        String serialNumber = "serial-skip-then-deleted";
        BomEntryDto entry = entry(serialNumber, "1", OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/" + serialNumber))
                        .withQueryParam("version", WireMock.equalTo("1"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(404)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(
                                        """
                                                                                        {"type":"about:blank","title":"Not Found","status":404,\
                                                "detail":"Requested CBOM not found"}
                                                                                        """)));

        cbomInternalService.sync();
        assertEquals(1, skipRepository.count(), "the unreadable document is recorded for the bounded retry");

        Cbom deleted = new Cbom();
        deleted.setSerialNumber(serialNumber);
        deleted.setVersion(1);
        deleted.setSpecVersion("1.6");
        cbomService.deleteCbom(cbomRepository.save(deleted).getUuid());

        String result = cbomInternalService.sync();

        assertTrue(result.contains("1 entries an operator had deleted were not stored again"));
        assertEquals(0, skipRepository.count(), "nothing is owed for an entry an operator deleted");
    }

    /**
     * The tombstone pre-check happens before the document is read, and that read is an HTTP call. An operator deleting
     * the document while it is in flight would otherwise have it stored straight back under a uuid of its own -- the
     * delete cannot remove a row that did not exist when it ran, and nothing else notices. So the tombstone is tested
     * again inside the transaction that inserts.
     */
    @Test
    void sync_doesNotStoreADocumentDeletedWhileItsDocumentWasBeingRead() throws Exception {
        String serialNumber = "serial-deleted-mid-read";
        BomEntryDto entry = entry(serialNumber, "1", OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        // false for the pre-check ahead of the read, true for the test inside the insert transaction: the operator's
        // delete commits while the document is in flight.
        doReturn(false, true).when(tombstoneRepositorySpy).existsBySerialNumberAndVersion(serialNumber, 1);

        String result = cbomInternalService.sync();

        assertTrue(result.contains("stored 0 new entries"));
        assertTrue(result.contains("1 entries an operator had deleted were not stored again"));
        assertTrue(cbomRepository.findAll().isEmpty());
    }

    /**
     * The reach the hourly pass does not have. {@code cbomSyncOverlapSeconds} and the skip retry cover an entry the
     * feed offered and Core then failed on; neither covers one the feed only ever offered behind the watermark. The
     * repository is stubbed for {@code after=0} alone, so a run that asked for the hourly window would get no answer at
     * all.
     */
    @Test
    void reconcile_listsTheWholeListingRatherThanTheWatermarkWindow() throws Exception {
        recordASuccessfulHourlySync();

        BomEntryDto entry = entry("serial-behind-the-watermark", "1", OffsetDateTime.now().minusDays(30));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .withQueryParam("after", WireMock.equalTo("0"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(objectMapper.writeValueAsString(List.of(entry)))));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        String result = cbomInternalService.reconcile();

        assertTrue(result.startsWith("Reconciled against the whole listing."));
        assertTrue(result.contains("stored 1 new entries"));
        assertEquals(1, cbomRepository.findAll().size());
    }

    /**
     * What makes a full re-list safe to run at all: deletion in Core is not deletion in the repository, so the whole
     * listing still offers every document an operator removed.
     */
    @Test
    void reconcile_doesNotStoreAgainWhatAnOperatorDeleted() throws Exception {
        String serialNumber = "serial-tombstoned-reconcile";
        Cbom deleted = new Cbom();
        deleted.setSerialNumber(serialNumber);
        deleted.setVersion(1);
        deleted.setSpecVersion("1.6");
        cbomService.deleteCbom(cbomRepository.save(deleted).getUuid());

        BomEntryDto entry = entry(serialNumber, "1", OffsetDateTime.now().minusDays(30));
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        String result = cbomInternalService.reconcile();

        assertTrue(result.contains("stored 0 new entries"));
        assertTrue(result.contains("1 entries an operator had deleted were not stored again"));
        assertTrue(cbomRepository.findAll().isEmpty());
    }

    /** A successful hourly run an hour ago, which is what the watermark is read from. */
    private void recordASuccessfulHourlySync() {
        ScheduledJob scheduledJob = new ScheduledJob();
        scheduledJob.setJobName(CbomSyncTask.NAME);
        scheduledJob.setJobClassName(CbomSyncTask.class.getName());
        scheduledJob.setEnabled(true);
        scheduledJob = scheduledJobsRepository.save(scheduledJob);

        Date anHourAgo = new Date(System.currentTimeMillis() - 3600 * 1000);
        ScheduledJobHistory history = new ScheduledJobHistory();
        history.setScheduledJobUuid(scheduledJob.getUuid());
        history.setJobExecution(anHourAgo);
        history.setJobEndTime(anHourAgo);
        history.setSchedulerExecutionStatus(SchedulerJobExecutionStatus.SUCCESS);
        scheduledJobHistoryRepository.save(history);
    }

    @Test
    void sync_shouldHandleDataIntegrityViolation_asAlreadyExist() throws Exception {
        // Race condition fallback: both existence checks pass (false),
        // but save() fails with a unique constraint violation.
        String serialNumber = "serial-integrity";
        int version = 1;

        BomEntryDto entry = entry(serialNumber, String.valueOf(version), OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        doReturn(false).when(cbomRepositorySpy).existsBySerialNumberAndVersion(serialNumber, version);
        doThrow(constraintViolation("cbom_serial_version_unique")).when(cbomRepositorySpy).save(any(Cbom.class));

        // When
        String result = cbomInternalService.sync();

        // Then: DataIntegrityViolationException propagates out of the transaction and is counted as duplicate
        assertTrue(result.contains("skipped duplicates 1"));
        assertTrue(result.contains("stored 0 new entries"));
    }

    @Test
    void sync_shouldRecordASkipWhenTheDatabaseRefusesTheRowForAnotherConstraint() throws Exception {
        // Only the dedup key's unique constraint means "someone else stored it first". Any other invariant of the
        // `cbom` row -- a check constraint, a column the feed left null -- is this entry's own problem, and counting
        // it as a duplicate would drop the entry without a trace.
        String serialNumber = "serial-other-constraint";
        int version = 1;

        BomEntryDto entry = entry(serialNumber, String.valueOf(version), OffsetDateTime.now());
        mockSearchResponse(List.of(entry));
        mockEntrySpecVersionSource(entry, "1.6", "source");

        doReturn(false).when(cbomRepositorySpy).existsBySerialNumberAndVersion(serialNumber, version);
        doThrow(constraintViolation("ck_cbom_asset_sync_state")).when(cbomRepositorySpy).save(any(Cbom.class));

        String result = cbomInternalService.sync();

        assertTrue(result.contains("1 entries could not be stored and were recorded for retry"), result);
        assertTrue(result.contains("stored 0 new entries"), result);
        assertEquals(1, skipRepository.count());
        assertEquals("storing the CBOM row failed: the database refused it (see the Core log)",
                skipRepository.findAll().getFirst().getReason());
    }

    /** A refusal shaped the way the JPA stack delivers one: the constraint name lives in the Hibernate cause. */
    private static DataIntegrityViolationException constraintViolation(String constraintName) {
        return new DataIntegrityViolationException("duplicate key", new ConstraintViolationException("duplicate key",
                new SQLException("duplicate key value", "23505"), constraintName));
    }

    private String bomEntryJson() {
        return BOM_ENTRY_JSON.replace("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "urn:uuid:" + UUID.randomUUID());
    }

    private BomEntryDto entry(String serialNumber, String version, OffsetDateTime timestamp) {
        CryptoAssetCountDto count = new CryptoAssetCountDto();
        count.setTotal(1);

        CryptoAssetsDto cryptoAssets = new CryptoAssetsDto();
        cryptoAssets.setAlgorithms(count);
        cryptoAssets.setCertificates(count);
        cryptoAssets.setProtocols(count);
        cryptoAssets.setRelatedCryptoMaterials(count);
        cryptoAssets.setTotal(4);

        CryptoStatsDto cryptoStats = new CryptoStatsDto();
        cryptoStats.setCryptoAssets(cryptoAssets);

        BomEntryDto entry = new BomEntryDto();
        entry.setSerialNumber(serialNumber);
        entry.setVersion(version);
        entry.setCreatedAt(timestamp);
        entry.setCryptoStats(cryptoStats);

        return entry;
    }

    private void mockEntrySpecVersionSource(BomEntryDto entry, String specVersion, String source) {
        mockEntrySpecVersionSource(entry, specVersion, source, null);
    }

    private void mockEntrySpecVersionSource(BomEntryDto entry, String specVersion, String source,
            OffsetDateTime timestamp) {
        Map<String, Object> metadata = new HashMap<>();
        if (timestamp != null) {
            metadata.put("timestamp", timestamp.toString());
        }
        metadata.put("component", Map.of("name", source));

        Map<String, Object> response = Map.of("specVersion", specVersion, "metadata", metadata);

        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + entry.getSerialNumber()))
                        .withQueryParam("version", WireMock.equalTo(entry.getVersion()))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", CONTENT_TYPE)
                                .withBody(new Gson().toJson(response))));
    }

    private void mockSearchResponse(List<BomEntryDto> response) throws JsonProcessingException {
        String jsonBody = objectMapper.writeValueAsString(response);

        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .withQueryParam("after", WireMock.matching("\\d+"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(jsonBody)));
    }

    private void mockConflictResponse() {
        // Mock WireMock to return 409 Conflict
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/api/v1/bom"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(409)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody("""
                                        {
                                        "type": "about:blank",
                                        "title": "Conflict",
                                        "status": 409,
                                        "detail": "CBOM with this serial number and version already exists"
                                        }
                                        """)));
    }

    /**
     * A withdrawal that threw before committing anything withdrew nothing, so the row still says what it said.
     * Recording "a deletion withdrew this CBOM's cryptographic assets" for it would flip a genuinely SYNCED row to
     * FAILED under a sentence untrue of it, and cost a re-ingest of a document nothing is wrong with.
     *
     * <p>
     * The distinction is "withdrew nothing" and not "threw" -- see
     * {@link #aWithdrawalThatEmptiedPartOfTheInventoryBeforeFailingLeavesTheRowOwingARebuild}.
     */
    @Test
    void testBulkDeleteCbom_withdrawalFailure_leavesTheRowsStateAlone() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:withdrawal-failure");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setAssetSyncState(CbomAssetSyncState.SYNCED);
        final UUID savedUuid = cbomRepository.save(cbom).getUuid();

        doThrow(new RuntimeException("advisory lock error"))
                .when(detachServiceSpy)
                .withdrawWaiting(savedUuid, CbomSyncPolicy.DEFAULT_ASSET_BATCH_SIZE);

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(List.of(savedUuid));

        Assertions.assertEquals(1, messages.size());
        Cbom untouched = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.SYNCED, untouched.getAssetSyncState());
        Assertions.assertNull(untouched.getAssetSyncError());
    }

    /**
     * The backlog pass selects its work list with a plain read, so every node selects the same rows. The claim is what
     * stops the second one from spending the same HTTP document read. It is a compare-and-swap on what the work list
     * saw rather than a state allowlist, because an allowlist admitting IN_PROGRESS would let the loser through.
     */
    @Test
    void theIngestWorkListIsClaimedOncePerRow() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:claimed-once");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        final Cbom saved = cbomRepository.save(cbom);

        Assertions
                .assertEquals(1, syncStateWriter
                        .claimForIngest(saved.getUuid(), CbomAssetSyncState.PENDING, saved.getAssetSyncAttemptedAt()));
        Assertions
                .assertEquals(0, syncStateWriter
                        .claimForIngest(saved.getUuid(), CbomAssetSyncState.PENDING, saved.getAssetSyncAttemptedAt()),
                        "the second node reads the row as the work list left it and must not claim it");
        Assertions
                .assertEquals(CbomAssetSyncState.IN_PROGRESS,
                        cbomRepository.findById(saved.getUuid()).orElseThrow().getAssetSyncState());
    }

    @Test
    void testBulkDeleteCbom_deleteFailure_returnsErrorMessage() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:spy-test-1");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setTimestamp(OffsetDateTime.now());
        // SYNCED, because that is the state the record exists to overrule. A row still owing its first ingest has
        // nothing to withdraw, and is left where it is -- pinned by
        // aDeleteFailureLeavesARowThatOwesItsFirstIngestAlone.
        cbom.setAssetSyncState(CbomAssetSyncState.SYNCED);
        cbom = cbomRepository.save(cbom);
        final UUID savedUuid = cbom.getUuid();

        doThrow(new RuntimeException("DB delete error")).when(cbomRepositorySpy).delete(any(Cbom.class));

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(List.of(savedUuid));

        Assertions.assertEquals(1, messages.size());
        Assertions.assertEquals(savedUuid.toString(), messages.getFirst().getUuid());
        Assertions.assertNotNull(messages.getFirst().getMessage());
        // The withdrawal ran before the header delete, so the row must owe an ingest rather than claim one.
        Assertions
                .assertEquals(CbomAssetSyncState.FAILED,
                        cbomRepository.findById(savedUuid).orElseThrow().getAssetSyncState());
    }

    /**
     * The one delete failure the row is not marked failed for. The withdrawal releases the asset-sync lock at every
     * batch commit, so an ingest of the same document can re-attach sources before the header delete runs: the
     * inventory's RESTRICT foreign key then refuses, and the row is genuinely sourced again. Marking it FAILED would
     * force a re-ingest of a document nothing is wrong with, under a sentence -- the inventory was withdrawn -- that is
     * no longer true of it.
     */
    @Test
    void aDeleteTheInventoryRefusesLeavesTheRowSynced() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:re-attached-mid-delete");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setAssetSyncState(CbomAssetSyncState.SYNCED);
        final UUID savedUuid = cbomRepository.save(cbom).getUuid();

        doThrow(constraintViolation("crypto_asset_source_to_cbom_key")).when(cbomRepositorySpy).delete(any(Cbom.class));

        ValidationException refused = Assertions
                .assertThrows(ValidationException.class, () -> cbomService.deleteCbom(savedUuid));
        assertTrue(refused.getMessage().contains("still referenced by the cryptographic asset inventory"),
                "the operator is told what refused it, in text this platform shaped");

        Cbom untouched = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.SYNCED, untouched.getAssetSyncState());
        Assertions.assertNull(untouched.getAssetSyncError());
    }

    /**
     * The write that records "withdrawn but still here" runs against a database that has just failed, so it is the most
     * likely of all to fail too. Unguarded it would throw out of the loop: every uuid after the failing one goes
     * unattempted, the deletions already committed are reported nowhere, and the caller gets a bare 500 instead of the
     * per-entry list this method's contract is.
     */
    @Test
    void aBulkDeleteWhoseFailureRecordFailsStillAttemptsTheRestOfTheList() {
        final UUID first = savedCbom("urn:uuid:recovery-write-fails-1");
        final UUID second = savedCbom("urn:uuid:recovery-write-fails-2");

        doThrow(new RuntimeException("DB delete error")).when(cbomRepositorySpy).delete(any(Cbom.class));
        doThrow(new RuntimeException("the connection was lost"))
                .when(syncStateWriterSpy)
                .markWithdrawnButNotDeleted(any());

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(List.of(first, second));

        Assertions
                .assertEquals(2, messages.size(),
                        "the second entry is attempted even though the first's record failed");
        Assertions
                .assertEquals(List.of(first.toString(), second.toString()),
                        messages.stream().map(BulkActionMessageDto::getUuid).toList());
    }

    /**
     * A withdrawal that committed batches before failing did empty part of the inventory, so the row owes a rebuild.
     *
     * <p>
     * Every batch commits in its own transaction. Left reading {@code SYNCED}, such a row claims a contribution that is
     * partly deleted and sits on neither work list -- the backlog pass selects PENDING, the retry pass
     * IN_PROGRESS/FAILED -- so nothing ever rebuilds it.
     */
    @Test
    void aWithdrawalThatEmptiedPartOfTheInventoryBeforeFailingLeavesTheRowOwingARebuild() {
        final UUID savedUuid = savedCbom("urn:uuid:partial-withdrawal");

        doThrow(new CbomAssetDetachService.WithdrawalFailedException(
                new CbomAssetDetachService.Withdrawal(100, 4, 0, false), new RuntimeException("deadlock victim")))
                .when(detachServiceSpy)
                .withdrawWaiting(savedUuid, CbomSyncPolicy.DEFAULT_ASSET_BATCH_SIZE);

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(List.of(savedUuid));

        Assertions.assertEquals(1, messages.size());
        Cbom owing = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.FAILED, owing.getAssetSyncState());
        Assertions.assertNotNull(owing.getAssetSyncError());
    }

    /**
     * A CBOM that never ingested its assets has nothing to withdraw, so a failed deletion leaves it where it is.
     *
     * <p>
     * Flipping PENDING to FAILED would move the row off the fast pending list onto the retry list -- a
     * {@code cbomSyncIngestRetryAfterSeconds} window of delay -- under a sentence that is untrue of it: nothing was
     * withdrawn.
     */
    @Test
    void aDeleteFailureLeavesARowThatOwesItsFirstIngestAlone() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:never-ingested");
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        final UUID savedUuid = cbomRepository.save(cbom).getUuid();
        Assertions
                .assertEquals(CbomAssetSyncState.PENDING,
                        cbomRepository.findById(savedUuid).orElseThrow().getAssetSyncState());

        doThrow(new RuntimeException("DB delete error")).when(cbomRepositorySpy).delete(any(Cbom.class));

        cbomService.bulkDeleteCbom(List.of(savedUuid));

        Cbom untouched = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.PENDING, untouched.getAssetSyncState());
        Assertions.assertNull(untouched.getAssetSyncError());
    }

    /**
     * Recording a withdrawal's failure is not an ingest attempt, so it must not restart the retry clock.
     *
     * <p>
     * Every other write to this column stamps {@code asset_sync_attempted_at}, which is what the retry list reads to
     * tell a live claim from an abandoned one. Stamped here, the row this write just put on the backlog would be
     * excluded from it for a full retry window and then sorted behind every older candidate -- the row that most
     * urgently owes a rebuild made to wait the longest.
     */
    @Test
    void recordingAWithdrawnButUndeletedRowDoesNotRestartTheRetryClock() {
        final UUID savedUuid = savedCbom("urn:uuid:attempt-clock");
        Cbom stale = cbomRepository.findById(savedUuid).orElseThrow();
        stale.setAssetSyncAttemptedAt(OffsetDateTime.now().minusHours(6));
        cbomRepository.saveAndFlush(stale);
        // Read back rather than remembered: PostgreSQL stores microseconds, and the comparison is about whether this
        // write moved the clock, not about what the driver rounded.
        final OffsetDateTime attemptedAt = cbomRepository.findById(savedUuid).orElseThrow().getAssetSyncAttemptedAt();

        Assertions.assertEquals(1, syncStateWriter.markWithdrawnButNotDeleted(savedUuid));

        Cbom recorded = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.FAILED, recorded.getAssetSyncState());
        Assertions
                .assertEquals(attemptedAt.toInstant(), recorded.getAssetSyncAttemptedAt().toInstant(),
                        "the attempt clock belongs to ingest attempts, and this was not one");
    }

    /**
     * An ingest that finishes just after a deletion withdrew the inventory must not write the row back to SYNCED.
     *
     * <p>
     * Success is otherwise unconditional, and neither writer holds the asset-sync lock when it runs: a node between its
     * last asset batch and its {@code markSynced} would put the row back to SYNCED with the error cleared -- the exact
     * stranded state {@code markWithdrawnButNotDeleted} exists to prevent, and invisible to both work lists.
     */
    @Test
    void anIngestFinishingAfterADeletionWithdrewTheInventoryCannotClaimTheRowIsSynced() {
        final UUID savedUuid = savedCbom("urn:uuid:marksynced-race");
        Assertions.assertEquals(1, syncStateWriter.markWithdrawnButNotDeleted(savedUuid));

        Assertions
                .assertEquals(AssetSyncTransition.UNCHANGED,
                        syncStateWriter.markSynced(savedUuid, OffsetDateTime.now(), Set.of()),
                        "the ingest's claim is stale: the inventory it synced has since been withdrawn");

        Cbom stillOwing = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.FAILED, stillOwing.getAssetSyncState());
        Assertions.assertNotNull(stillOwing.getAssetSyncError());

        // And it is not a trap: the next backlog pass claims the row, which clears the error, and its ingest records
        // success normally.
        syncStateWriter.markInProgress(savedUuid);
        Assertions
                .assertEquals(AssetSyncTransition.FIRST_SYNC,
                        syncStateWriter.markSynced(savedUuid, OffsetDateTime.now(), Set.of()));
        Assertions
                .assertEquals(CbomAssetSyncState.SYNCED,
                        cbomRepository.findById(savedUuid).orElseThrow().getAssetSyncState());
    }

    /**
     * The bulk path against a real RESTRICT refusal: the translated sentence reaches the caller and the row stays.
     *
     * <p>
     * Every other bulk test throws a synthetic {@code RuntimeException}, which exercises only the generic arm of
     * {@code recordBulkDeleteFailure} and only the true direction of the carve-out that leaves the row SYNCED. Here the
     * foreign key itself refuses, through the real writer and the real driver exception.
     */
    @Test
    void aBulkDeleteTheInventoryRefusesIsTranslatedAndLeavesTheRowSynced() {
        final UUID savedUuid = savedCbom("urn:uuid:bulk-restrict-refusal");
        final UUID assetUuid = cryptoAssetWriter
                .upsertIdentity(AssetRowKeys.forFields(anAlgorithm()), anAlgorithm(), null);
        cryptoAssetSourceWriter
                .upsertSource(assetUuid, savedUuid, Map.of("primitive", "signature"), List.of(), OffsetDateTime.now());
        // The withdrawal is what the delete relies on to make the deletion possible. Suppressed, the source row
        // survives into the header delete, which is how a real refusal is reached without a second node.
        doReturn(new CbomAssetDetachService.Withdrawal(0, 0, 0, true))
                .when(detachServiceSpy)
                .withdrawWaiting(savedUuid, CbomSyncPolicy.DEFAULT_ASSET_BATCH_SIZE);

        List<BulkActionMessageDto> messages = cbomService.bulkDeleteCbom(List.of(savedUuid));

        Assertions.assertEquals(1, messages.size());
        assertTrue(messages.getFirst().getMessage().contains("still referenced by the cryptographic asset inventory"),
                "the operator is told what refused it, in text this platform shaped");
        assertFalse(messages.getFirst().getMessage().contains(savedUuid.toString()),
                "the driver's DETAIL line quotes the failing row and must not reach the caller");

        Cbom untouched = cbomRepository.findById(savedUuid).orElseThrow();
        Assertions.assertEquals(CbomAssetSyncState.SYNCED, untouched.getAssetSyncState());
        Assertions.assertNull(untouched.getAssetSyncError());
    }

    private static CryptoAssetIdentityFields anAlgorithm() {
        return new CryptoAssetIdentityFields(CryptographicAssetType.ALGORITHM, "RSA", null, "rsa", "signature", "2048",
                null, null, null, null);
    }

    private UUID savedCbom(String serialNumber) {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber(serialNumber);
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbom.setAssetSyncState(CbomAssetSyncState.SYNCED);
        return cbomRepository.save(cbom).getUuid();
    }

    // ---------------------------------------------------------------- cryptographic-asset ingest

    @ParameterizedTest
    @CsvSource({"1.6,1.7", "1.7,1.6"})
    void repairsSplitCertificates_whenReplayingOriginalRevisions(String firstFormat, String secondFormat)
            throws Exception {
        // given
        mockSearchResponse(List.of());
        Cbom first = seedGenerationThreeCertificate(firstFormat);
        Cbom second = seedGenerationThreeCertificate(secondFormat);
        CryptoAsset firstLegacyCertificate = findCertificateContribution(first);
        assertThat(firstLegacyCertificate.getUuid()).isNotEqualTo(findCertificateContribution(second).getUuid());
        // Restamping a shared asset leaves this document's old assignment in place.
        firstLegacyCertificate.setRulesetVersion(4);
        cryptoAssetRepository.save(firstLegacyCertificate);
        markAlreadyQueued(second);
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        CryptoAsset certificate = findCertificateContribution(first);
        assertThat(findCertificateContribution(second).getUuid()).isEqualTo(certificate.getUuid());
        assertThat(certificate.getSourceCount()).isEqualTo(2);
        assertThat(certificate.getPqcVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(certificate.getPqcEvaluatedRevision()).isEqualTo(certificate.getInputRevision());
        var assetUuid = SecuredUUID.fromUUID(certificate.getUuid());
        CryptographicAssetDetailDto detail = cryptographicAssetService.getCryptographicAsset(assetUuid);
        assertThat(detail.getOccurrenceCount()).isEqualTo(4);
        assertThat(detail.getSources())
                .extracting(CryptographicAssetSourceDto::getCbomUuid)
                .containsExactlyInAnyOrder(first.getUuid(), second.getUuid());
        for (Cbom source : List.of(first, second)) {
            assertRepairedCertificateSource(source, certificate.getUuid(), detail);
        }
        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(first.getUuid()));
        assertThat(cryptographicAssetService.getCryptographicAsset(assetUuid).getSources())
                .extracting(CryptographicAssetSourceDto::getCbomUuid)
                .containsExactly(first.getUuid());
    }

    @Test
    void repairsCertificateOnlyContribution_whenAnotherDocumentRestampsTheSharedAsset() throws Exception {
        // given
        byte[] fixture = new ClassPathResource("cbom/certificate-identity/cdxgen-1.6.cdx.json").getContentAsByteArray();
        ObjectNode exact = (ObjectNode) objectMapper.readTree(fixture);
        ObjectNode certificate = null;
        for (JsonNode component : exact.path("components")) {
            if ("certificate".equals(component.at("/cryptoProperties/assetType").asText())) {
                certificate = (ObjectNode) component;
                break;
            }
        }
        assertThat(certificate).isNotNull();
        exact.putArray("components").add(certificate);
        ObjectNode legacyExtraction = exact.deepCopy();
        ((ObjectNode) legacyExtraction.at("/components/0")).remove("properties");

        Cbom stale = savePendingHeader(exact.path("serialNumber").asText());
        assertThat(assetIngestService
                .ingest(stale.getUuid(), legacyExtraction, OffsetDateTime.now(), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        CryptoAsset shared = findCertificateContribution(stale);
        shared.setRulesetVersion(3);
        cryptoAssetRepository.save(shared);

        Cbom restamped = savePendingHeader("urn:uuid:63aed803-84b0-4b96-aaf6-7f6a8f3c3051");
        legacyExtraction.put("serialNumber", restamped.getSerialNumber());
        assertThat(assetIngestService
                .ingest(restamped.getUuid(), legacyExtraction, OffsetDateTime.now(), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        assertThat(findCertificateContribution(restamped).getUuid()).isEqualTo(shared.getUuid());
        assertThat(findCertificateContribution(stale).getRulesetVersion()).isEqualTo(4);

        mockSearchResponse(List.of());
        mockExactAssetDocument(stale.getSerialNumber(), objectMapper.writeValueAsBytes(exact));
        mockExactAssetDocument(restamped.getSerialNumber(), objectMapper.writeValueAsBytes(legacyExtraction));
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(stale.getUuid()))
                .singleElement()
                .isNotEqualTo(shared.getUuid());
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(restamped.getUuid()))
                .containsExactly(shared.getUuid());
        assertThat(cryptoAssetRepository.findById(shared.getUuid()))
                .hasValueSatisfying(row -> assertThat(row.getSourceCount()).isEqualTo(1));
    }

    @Test
    void repairsAlgorithmIdentity_whenReplayingOriginalRevision() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("");
        UUID legacy = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        List<UUID> current = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid());
        assertThat(current).singleElement().satisfies(uuid -> {
            assertThat(uuid).isNotEqualTo(legacy);
            CryptoAsset repaired = cryptoAssetRepository.findById(uuid).orElseThrow();
            assertThat(repaired.getParameterSet()).isEqualTo("512");
            assertThat(repaired.getIdentityKey()).isEqualTo(IdentityDigests.sha256Hex("ALG|ML-KEM|512||||"));
            assertThat(repaired.getPqcVerdict()).isEqualTo(PqcVerdict.READY);
            assertThat(repaired.getPqcRuleId()).isEqualTo("PQC-STANDARDIZED");
        });
        assertThat(cryptoAssetRepository.findById(legacy)).isEmpty();
    }

    @Test
    void preservesObsoleteIdentity_whenProtectedByOperatorAlias() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("");
        CryptoAsset obsolete = cryptoAssetRepository.findAll().getFirst();
        UUID absorbed = cryptoAssetWriter.upsertIdentity(AssetRowKeys.forFields(anAlgorithm()), anAlgorithm(), null);
        String absorbedKey = cryptoAssetRepository.findById(absorbed).orElseThrow().getIdentityKey();
        cryptoAssetAliasRepository
                .save(aCryptoAssetAlias()
                        .withAbsorbedKey(absorbedKey)
                        .withCanonicalKey(obsolete.getIdentityKey())
                        .build());
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()))
                .singleElement()
                .isNotEqualTo(obsolete.getUuid());
        assertThat(cryptoAssetRepository.findById(obsolete.getUuid()))
                .hasValueSatisfying(retained -> assertThat(retained.getSourceCount()).isZero());
        assertThat(cryptoAssetAliasRepository.findByAbsorbedKey(absorbedKey))
                .hasValueSatisfying(alias -> assertThat(alias.getCanonicalKey()).isEqualTo(obsolete.getIdentityKey()));
    }

    @Test
    void preservesPriorAssessment_whenRepairingAnAlreadySyncedRevision() throws Exception {
        // given
        Cbom observed = seedLegacyKemDocument("");
        String serial = observed.getSerialNumber();
        UUID obsolete = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(observed.getUuid()).getFirst();
        CryptoAssetSource original = cryptoAssetSourceRepository
                .findByAssetUuidAndCbomUuid(obsolete, observed.getUuid())
                .orElseThrow();

        Cbom assessment = savePendingHeader(serial, 2);
        Cbom current = savePendingHeader(serial, 3);
        cryptoAssetSourceWriter
                .upsertSource(obsolete, current.getUuid(), original.getOriginalCryptoProperties(),
                        original.getEvidence(), original.getOccurrenceCount(), original.getBomRefs(),
                        OffsetDateTime.now());
        assertThat(assetIngestService
                .ingest(assessment.getUuid(), CbomIngestTestFixtures.documentOf(), OffsetDateTime.now(),
                        CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        // Establish the completed legacy revision without changing the existing assessment.
        assertThat(syncStateWriter.markSynced(current.getUuid(), OffsetDateTime.now(), Set.of(obsolete)))
                .isEqualTo(AssetSyncTransition.FIRST_SYNC);
        var retained = revisionEvidenceReader.forCbom(observed.getUuid()).items();
        assertThat(retained).hasSize(2).allSatisfy(row -> {
            assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED);
            assertThat(row.observedCbomUuid()).isEqualTo(observed.getUuid());
            assertThat(row.assessedCbomUuid()).isEqualTo(assessment.getUuid());
        });

        ObjectNode exact = (ObjectNode) objectMapper.readTree(buildLegacyKemDocument(""));
        exact.put("version", current.getVersion());
        exact.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"filesystem:///kem-first","outcome":"complete"},
                           {"location":"filesystem:///kem-second","outcome":"complete"}]}
                """);
        mockExactAssetDocument(serial, current.getVersion(), objectMapper.writeValueAsBytes(exact));
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(current.getUuid()))
                .singleElement()
                .isNotEqualTo(obsolete);
        assertThat(cryptoAssetRepository.findById(obsolete))
                .hasValueSatisfying(row -> assertThat(row.getSourceCount()).isZero());
        assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items()).containsExactlyElementsOf(retained);
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(observed.getUuid())).isEmpty();
        verifyExactRevisionReads(current, 1);
        verifyExactRevisionReads(observed, 0);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void reconcilesPartialRepair_whenSkippedComponentCanBeIdentified(boolean identifiableSkip) throws Exception {
        // given
        String skipped = identifiableSkip
                ? ",{\"type\":\"cryptographic-asset\",\"name\":\"unroutable\",\"bom-ref\":\"skipped\"}"
                : ",{\"type\":\"cryptographic-asset\",\"name\":\"unroutable\"}";
        Cbom cbom = seedLegacyKemDocument(skipped);
        UUID legacy = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        if (identifiableSkip) {
            assertSingleRepairedKemContribution(cbom, legacy);
            return;
        }
        assertRejectedPartialRepair(cbom, legacy);

        // when
        for (int attempt = 1; attempt <= CbomAssetIngestService.MAX_CONTENT_REFUSALS; attempt++) {
            expireAssetIngestAttempt(cbom);
            cbomInternalService.sync();
            assertRejectedPartialRepair(cbom, legacy);
        }

        // then
        verifyExactRevisionReads(cbom, CbomAssetIngestService.MAX_CONTENT_REFUSALS);
    }

    @Test
    void preservesCoalescedSource_whenPartialRepairSkipsAComponentWithTheSameIdentity() throws Exception {
        // given
        ObjectNode exact = (ObjectNode) objectMapper.readTree(buildLegacyKemDocument("""
                ,{"type":"cryptographic-asset","name":"ML-KEM-512","bom-ref":"skipped",
                  "cryptoProperties":{"assetType":"unknown",
                    "algorithmProperties":{"primitive":"kem","parameterSetIdentifier":"800"}},
                  "evidence":{"occurrences":[{"location":"filesystem:///kem-third"}]}}
                """));
        ObjectNode legacyDocument = exact.deepCopy();
        ((ObjectNode) legacyDocument.at("/components/1/cryptoProperties")).put("assetType", "algorithm");
        Cbom cbom = savePendingHeader(exact.path("serialNumber").asText());
        assertThat(assetIngestService
                .ingest(cbom.getUuid(), legacyDocument, OffsetDateTime.now().minusDays(1), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        CryptoAsset shared = findAssetNamed("ml-kem-512");
        shared.setRulesetVersion(3);
        cryptoAssetRepository.save(shared);
        CryptoAssetSource original = cryptoAssetSourceRepository
                .findByAssetUuidAndCbomUuid(shared.getUuid(), cbom.getUuid())
                .orElseThrow();
        assertThat(original.getBomRefs()).containsExactly("legacy-kem", "skipped");
        assertThat(original.getOccurrenceCount()).isEqualTo(3);
        assertThat(original.getEvidence()).hasSize(3);
        mockSearchResponse(List.of());
        mockExactAssetDocument(cbom.getSerialNumber(), objectMapper.writeValueAsBytes(exact));
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.FAILED);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isTrue();
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()))
                .containsExactly(shared.getUuid());
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(shared.getUuid(), cbom.getUuid()))
                .hasValueSatisfying(retained -> {
                    assertThat(retained.getUuid()).isEqualTo(original.getUuid());
                    assertThat(retained.getEvidence()).isEqualTo(original.getEvidence());
                    assertThat(retained.getOccurrenceCount()).isEqualTo(original.getOccurrenceCount());
                    assertThat(retained.getBomRefs()).isEqualTo(original.getBomRefs());
                });
        assertThat(cryptoAssetRepository.findById(shared.getUuid()))
                .hasValueSatisfying(asset -> assertThat(asset.getSourceCount()).isEqualTo(1));
    }

    @Test
    void preservesLegacySource_whenPartialRepairLacksRetainedBomRefs() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("""
                ,{"type":"cryptographic-asset","name":"skip","bom-ref":"skip"}
                """);
        UUID legacy = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        CryptoAssetSource source = cryptoAssetSourceRepository
                .findByAssetUuidAndCbomUuid(legacy, cbom.getUuid())
                .orElseThrow();
        source.setBomRefs(List.of());
        cryptoAssetSourceRepository.save(source);
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertRejectedPartialRepair(cbom, legacy);
    }

    @Test
    void preservesLegacySource_whenPartialRepairHasCappedRetainedBomRefs() throws Exception {
        // given
        int retainedRefLimit = ExtractedAsset.MAX_BOM_REFS;
        StringBuilder extraComponents = new StringBuilder("""
                ,{"type":"cryptographic-asset","name":"skip","bom-ref":"skip"}
                """);
        for (int suffix = 1; suffix <= retainedRefLimit; suffix++) {
            extraComponents.append("""
                    ,{"type":"cryptographic-asset","name":"ML-KEM-512","bom-ref":"kem-copy-%d",
                      "cryptoProperties":{"assetType":"algorithm",
                        "algorithmProperties":{"primitive":"kem","parameterSetIdentifier":"800"}}}
                    """.formatted(suffix));
        }
        Cbom cbom = seedLegacyKemDocument(extraComponents.toString());
        UUID legacy = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(legacy, cbom.getUuid()))
                .hasValueSatisfying(source -> assertThat(source.getBomRefs()).hasSize(retainedRefLimit));
        applyIdentityRepairMigration();

        // when
        cbomInternalService.sync();

        // then
        assertRejectedPartialRepair(cbom, legacy);
    }

    @ParameterizedTest
    @CsvSource({"404,1,false", "503,1,false", "200,2,false", "200,1,true"})
    void preservesCurrentEvidence_whenTheExactRevisionIsUnavailable(int status, int responseVersion,
            boolean mismatchedSerial) throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("");
        UUID oldAsset = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        applyIdentityRepairMigration();
        String responseSerial = mismatchedSerial
                ? "urn:uuid:0bb6c536-add5-4db4-b0aa-39be95449d6e"
                : cbom.getSerialNumber();
        var unavailable = mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + cbom.getSerialNumber()))
                        .withQueryParam("version", WireMock.equalTo("1"))
                        .atPriority(1)
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(status)
                                .withHeader("Content-Type", CONTENT_TYPE)
                                .withBody("""
                                        {"serialNumber":"%s","version":%d,"specVersion":"1.6","components":[]}
                                        """.formatted(responseSerial, responseVersion))));

        // when
        cbomInternalService.sync();

        // then
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.FAILED);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isTrue();
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid())).containsExactly(oldAsset);
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(oldAsset, cbom.getUuid()))
                .hasValueSatisfying(source -> assertThat(source.getOccurrenceCount()).isEqualTo(2));

        // when
        mockServer.removeStubMapping(unavailable);
        expireAssetIngestAttempt(cbom);
        cbomInternalService.sync();

        // then
        assertSingleRepairedKemContribution(cbom, oldAsset);
        cbomInternalService.sync();
        verifyExactRevisionReads(cbom, 2);
    }

    @Test
    void retriesIdentityRepair_whenFinalizationRollsBack() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("");
        UUID oldAsset = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        applyIdentityRepairMigration();
        CbomAssetDetachService detachTarget = AopTestUtils.getUltimateTargetObject(detachServiceSpy);
        doAnswer(invocation -> {
            invocation.callRealMethod();
            assertThat(cryptoAssetRepository.findById(oldAsset)).isEmpty();
            throw new AssertionError("interrupted finalization transaction");
        })
                .doCallRealMethod()
                .when(detachTarget)
                .reconcileRekeyedSources(eq(cbom.getUuid()), any(), any(), eq(false), any(), anyInt());

        // when
        ThrowingCallable synchronize = cbomInternalService::sync;

        // then
        assertThatThrownBy(synchronize)
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("interrupted finalization transaction");
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.IN_PROGRESS);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isTrue();
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid())).hasSize(2).contains(oldAsset);
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(oldAsset, cbom.getUuid()))
                .hasValueSatisfying(source -> assertThat(source.getOccurrenceCount()).isEqualTo(2));
        assertThat(revisionEvidenceReader.forCbom(cbom.getUuid()).items()).isEmpty();

        // when
        expireAssetIngestAttempt(cbom);
        cbomInternalService.sync();

        // then
        assertSingleRepairedKemContribution(cbom, oldAsset);
        cbomInternalService.sync();
        verifyExactRevisionReads(cbom, 2);
    }

    @Test
    void finalizesOnce_whenIdentityReplaysRunConcurrently() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("");
        UUID oldAsset = cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()).getFirst();
        applyIdentityRepairMigration();
        CountDownLatch finalizing = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        doAnswer(invocation -> {
            finalizing.countDown();
            assertThat(resume.await(10, TimeUnit.SECONDS)).isTrue();
            return invocation.callRealMethod();
        }).doCallRealMethod().when(syncStateWriterSpy).markSynced(eq(cbom.getUuid()), any(), any());

        // when
        try (var worker = Executors.newSingleThreadExecutor()) {
            try {
                var backlog = worker.submit(cbomInternalService::sync);
                assertThat(finalizing.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(assetIngestService
                        .ingest(cbom.getUuid(), objectMapper.readTree(buildLegacyKemDocument("")), OffsetDateTime.now(),
                                CbomSyncPolicy.DEFAULTS))
                        .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
                resume.countDown();
                backlog.get(10, TimeUnit.SECONDS);
            } finally {
                resume.countDown();
            }
        }

        // then
        assertSingleRepairedKemContribution(cbom, oldAsset);
        verify(detachServiceSpy).reconcileRekeyedSources(eq(cbom.getUuid()), any(), any(), eq(false), any(), anyInt());
        cbomInternalService.sync();
        verifyExactRevisionReads(cbom, 1);
    }

    @Test
    void retriesNewerIngest_whenOlderIdentityRepairReattachesAfterWithdrawal() throws Exception {
        // given
        Cbom older = seedLegacyKemDocument("");
        Cbom newer = savePendingHeader(older.getSerialNumber(), 2);
        JsonNode newerDocument = CbomIngestTestFixtures.algorithmDocument("AES-256");
        applyIdentityRepairMigration();
        CountDownLatch withdrawn = new CountDownLatch(1);
        CountDownLatch resumeNewer = new CountDownLatch(1);
        pauseFinalization(newer.getUuid(), withdrawn, resumeNewer);

        // when
        try (var worker = Executors.newSingleThreadExecutor()) {
            try {
                var newerIngest = worker
                        .submit(() -> assetIngestService
                                .ingest(newer.getUuid(), newerDocument, OffsetDateTime.now(), CbomSyncPolicy.DEFAULTS));
                assertThat(withdrawn.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(cryptoAssetSourceRepository.existsByCbomUuid(older.getUuid())).isFalse();

                cbomInternalService.sync();

                assertThat(cbomRepository.findAssetSyncState(older.getUuid())).contains(CbomAssetSyncState.SYNCED);
                assertThat(cryptoAssetSourceRepository.existsByCbomUuid(older.getUuid())).isTrue();
                resumeNewer.countDown();
                assertThat(newerIngest.get(10, TimeUnit.SECONDS))
                        .isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
            } finally {
                resumeNewer.countDown();
            }
        }

        // then
        assertThat(cbomRepository.hasCompletedAssetSync(newer.getUuid())).isFalse();

        // when
        expireAssetIngestAttempt(newer);
        mockDocumentWithAssets(entry(newer.getSerialNumber(), "2", OffsetDateTime.now()), """
                [{"type":"cryptographic-asset","name":"AES-256",
                  "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{}}}]
                """);
        cbomInternalService.sync();

        // then
        assertThat(cbomRepository.findAssetSyncState(newer.getUuid())).contains(CbomAssetSyncState.SYNCED);
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(newer.getUuid())).hasSize(1);
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(older.getUuid())).isEmpty();
    }

    @Test
    void replaysDocumentOnce_whenReferenceBackfillOverlapsIdentityRepair() throws Exception {
        // given
        Cbom cbom = seedLegacyKemDocument("""
                ,{"type":"cryptographic-asset","bom-ref":"kem-key","name":"opaque public key",
                  "cryptoProperties":{"assetType":"related-crypto-material",
                    "relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"legacy-kem"}}},
                 {"type":"cryptographic-asset","bom-ref":"signature","name":"ML-DSA-65",
                  "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                 {"type":"cryptographic-asset","bom-ref":"certificate","name":"overlap certificate",
                  "cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=overlap",
                    "issuerName":"CN=overlap","serialNumber":"1","subjectPublicKeyRef":"kem-key",
                    "signatureAlgorithmRef":"signature"}}},
                 {"type":"cryptographic-asset","bom-ref":"protocol","name":"overlap protocol",
                  "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"ssh","version":"2",
                    "relatedCryptographicAssets":[{"type":"algorithm","ref":"legacy-kem"}]}}}
                """);
        for (CryptoAsset asset : cryptoAssetRepository.findAll()) {
            asset.setRulesetVersion(3);
            cryptoAssetRepository.save(asset);
        }
        UUID oldKem = findAssetNamed("ml-kem-512").getUuid();

        applyReferenceBackfillMigration();
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.PENDING);
        applyIdentityRepairMigration();
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isTrue();
        assertThat(verdictSweeper.sweep().written()).isGreaterThanOrEqualTo(3);

        // when
        cbomInternalService.sync();
        PqcVerdictSweeper.SweepOutcome sweep = verdictSweeper.sweep();

        // then
        assertThat(sweep.ran()).isTrue();
        assertThat(sweep.aborted()).isFalse();

        CryptoAsset kem = findAssetNamed("ml-kem-512");
        CryptoAsset key = findAssetNamed("opaque public key");
        CryptoAsset certificate = findAssetNamed("overlap certificate");
        CryptoAsset protocol = findAssetNamed("overlap protocol");
        assertThat(kem.getUuid()).isNotEqualTo(oldKem);
        assertThat(kem.getParameterSet()).isEqualTo("512");
        assertThat(cryptoAssetRepository.findById(oldKem)).isEmpty();
        assertThat(List.of(kem, key, certificate, protocol))
                .extracting(CryptoAsset::getPqcVerdict)
                .containsOnly(PqcVerdict.READY);
        assertThat(key.getPqcReferencedAssetUuid()).isEqualTo(kem.getUuid());
        assertThat(protocol.getPqcReferencedAssetUuid()).isEqualTo(kem.getUuid());
        UUID signatureId = findAssetNamed("ml-dsa-65").getUuid();
        List<CryptoAssetReference> references = cryptoAssetReferenceRepository.findAll();
        assertThat(references)
                .extracting(CryptoAssetReference::getSourceUuid, CryptoAssetReference::getKind,
                        CryptoAssetReference::getTargetAssetUuid)
                .containsExactlyInAnyOrder(
                        tuple(findSourceUuid(key, cbom), CryptoAssetReferenceKind.KEY_ALGORITHM, kem.getUuid()),
                        tuple(findSourceUuid(protocol, cbom), CryptoAssetReferenceKind.PROTOCOL_ALGORITHM,
                                kem.getUuid()),
                        tuple(findSourceUuid(certificate, cbom), CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY,
                                key.getUuid()),
                        tuple(findSourceUuid(certificate, cbom), CryptoAssetReferenceKind.SIGNATURE_ALGORITHM,
                                signatureId));

        List<CryptoAsset> repaired = cryptoAssetRepository.findAll();
        assertThat(repaired).hasSize(5).extracting(CryptoAsset::getSourceCount).containsOnly(1);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isFalse();

        // when
        cbomInternalService.sync();
        PqcVerdictSweeper.SweepOutcome repeatedSweep = verdictSweeper.sweep();

        // then
        assertThat(repeatedSweep.read()).isZero();

        assertThat(cryptoAssetRepository.findAll())
                .extracting(CryptoAsset::getUuid, CryptoAsset::getInputRevision)
                .containsExactlyInAnyOrderElementsOf(
                        repaired.stream().map(asset -> tuple(asset.getUuid(), asset.getInputRevision())).toList());
        assertThat(cryptoAssetReferenceRepository.findAll())
                .extracting(CryptoAssetReference::getUuid)
                .containsExactlyInAnyOrderElementsOf(references.stream().map(CryptoAssetReference::getUuid).toList());
        verifyExactRevisionReads(cbom, 1);
    }

    @Test
    void doesNotReadSupersededRevision_whenItsSuccessorOwesIdentityRepair() throws Exception {
        // given
        mockSearchResponse(List.of());
        Cbom older = savePendingHeader("serial-rekey-current");
        Cbom newer = savePendingHeader(older.getSerialNumber(), 2);
        newer.setAssetsSyncedAt(OffsetDateTime.now().minusDays(1));
        newer.setAssetIdentityRepairPending(true);
        cbomRepository.save(newer);
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + newer.getSerialNumber()))
                        .withQueryParam("version", WireMock.equalTo("2"))
                        .willReturn(WireMock.aResponse().withStatus(404)));

        // when
        cbomInternalService.sync();

        // then
        assertThat(cbomRepository.findAssetSyncState(older.getUuid())).contains(CbomAssetSyncState.SYNCED);
        assertThat(cbomRepository.hasCompletedAssetSync(older.getUuid())).isFalse();
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(newer.getUuid())).isTrue();
        mockServer
                .verify(0,
                        WireMock
                                .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/" + older.getSerialNumber()))
                                .withQueryParam("version", WireMock.equalTo("1")));
    }

    /**
     * A document the feed offers is ingested in the same run that stores its header, from the document already read.
     */
    @Test
    void theAssetsOfAStoredCbomAreIngestedAndTheRowReadsSynced() throws Exception {
        BomEntryDto entry = entry("serial-ingest", "1", OffsetDateTime.now().minusHours(1));
        mockSearchResponse(List.of(entry));
        mockDocumentWithAssets(entry, TWO_ALGORITHM_COMPONENTS);

        cbomInternalService.sync();

        Cbom stored = cbomRepository.findAll().getFirst();
        assertEquals(CbomAssetSyncState.SYNCED, stored.getAssetSyncState());
        assertNull(stored.getAssetSyncError());
        assertNotNull(stored.getAssetsSyncedAt());
        assertNotNull(stored.getAssetSyncAttemptedAt());
        assertEquals(2, cryptoAssetRepository.count());
        assertEquals(2, cryptoAssetSourceRepository.count());
    }

    /**
     * Resumability, and the reason the ingest needs a work list of its own: the feed skips every entry whose header row
     * already exists, so a CBOM whose assets were never ingested -- a crashed run, or a document uploaded through
     * Core's own API -- is invisible to it. Without the pending pass these assets would never be ingested at all.
     */
    @Test
    void aCbomWhoseAssetsWereNeverIngestedIsPickedUpByALaterRun() throws Exception {
        Cbom header = savePendingHeader("serial-pending");
        assertEquals(CbomAssetSyncState.PENDING, header.getAssetSyncState());

        mockSearchResponse(List.of());
        mockDocumentWithAssets(entry("serial-pending", "1", OffsetDateTime.now()), TWO_ALGORITHM_COMPONENTS);

        cbomInternalService.sync();

        Cbom resumed = cbomRepository.findById(header.getUuid()).orElseThrow();
        assertEquals(CbomAssetSyncState.SYNCED, resumed.getAssetSyncState());
        assertEquals(2, cryptoAssetRepository.count());
    }

    /**
     * Epic AC9: redoing a unit converges on the same rows. The state is reset the way a crashed run leaves it, so the
     * second ingest walks the same document through the same upserts rather than being skipped as already synced.
     */
    @Test
    void redoingAnIngestOfTheSameDocumentCreatesNoNewRows() throws Exception {
        BomEntryDto entry = entry("serial-idempotent", "1", OffsetDateTime.now().minusHours(1));
        mockSearchResponse(List.of(entry));
        mockDocumentWithAssets(entry, TWO_ALGORITHM_COMPONENTS);
        cbomInternalService.sync();
        long assetsAfterFirstRun = cryptoAssetRepository.count();
        long sourcesAfterFirstRun = cryptoAssetSourceRepository.count();

        Cbom stored = cbomRepository.findAll().getFirst();
        syncStateWriter.markFailed(stored.getUuid(), "interrupted");
        // The retry list holds a failed row back until cbomSyncIngestRetryAfterSeconds has passed, so the attempt is
        // aged deliberately: this test is about redoing the unit, not about when a run offers to.
        Cbom failed = cbomRepository.findById(stored.getUuid()).orElseThrow();
        failed.setAssetSyncAttemptedAt(OffsetDateTime.now().minusHours(2));
        cbomRepository.save(failed);

        cbomInternalService.sync();

        assertEquals(assetsAfterFirstRun, cryptoAssetRepository.count());
        assertEquals(sourcesAfterFirstRun, cryptoAssetSourceRepository.count());
        assertEquals(CbomAssetSyncState.SYNCED,
                cbomRepository.findById(stored.getUuid()).orElseThrow().getAssetSyncState());
    }

    /**
     * A document the repository will not hand over must leave a mark on the row. An untouched row keeps the state and
     * the attempt timestamp the work list selects on, so it would be offered again at the same position on every run,
     * spending one of the run's budget slots for ever and telling the operator nothing.
     */
    @Test
    void aPendingCbomWhoseDocumentCannotBeReadRecordsTheFailureRatherThanStayingPending() throws Exception {
        Cbom header = savePendingHeader("serial-unreadable");

        mockSearchResponse(List.of());
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/serial-unreadable"))
                        .willReturn(WireMock.aResponse().withStatus(500)));

        cbomInternalService.sync();

        Cbom afterRun = cbomRepository.findById(header.getUuid()).orElseThrow();
        assertEquals(CbomAssetSyncState.FAILED, afterRun.getAssetSyncState());
        assertNotNull(afterRun.getAssetSyncError());
        assertNotNull(afterRun.getAssetSyncAttemptedAt());
        // Recorded, and therefore out of the pending list the next run reads.
        assertTrue(cbomRepository.findPendingAssetIngests(CbomAssetSyncState.PENDING, Limit.of(10)).isEmpty());
    }

    /**
     * A repository that answers nothing at all is not a verdict on the documents. Charging it to them would rewrite the
     * whole pending backlog as FAILED -- at the run's budget an hour, each row carrying a sentence about the repository
     * -- and the header pass's own guard cannot see this one: it returns at once when the feed deferred nothing, which
     * is the ordinary state of the run that works a backlog down.
     */
    @Test
    void anUnreachableRepositoryLeavesThePendingBacklogAloneRatherThanFailingEveryDocument() throws Exception {
        Cbom first = savePendingHeader("serial-outage-1");
        Cbom second = savePendingHeader("serial-outage-2");

        mockSearchResponse(List.of());
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/api/v1/bom/serial-outage-.*"))
                        .willReturn(WireMock.aResponse().withStatus(503)));

        cbomInternalService.sync();

        assertEquals(CbomAssetSyncState.PENDING,
                cbomRepository.findById(first.getUuid()).orElseThrow().getAssetSyncState());
        assertEquals(CbomAssetSyncState.PENDING,
                cbomRepository.findById(second.getUuid()).orElseThrow().getAssetSyncState());
        assertNull(cbomRepository.findById(first.getUuid()).orElseThrow().getAssetSyncError());
    }

    /** One unreadable document among no successes is still charged to it: one document must never hold the pass. */
    @Test
    void aSingleUnreadableDocumentIsChargedToItRatherThanReadAsAnOutage() throws Exception {
        Cbom only = savePendingHeader("serial-lone-503");

        mockSearchResponse(List.of());
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/serial-lone-503"))
                        .willReturn(WireMock.aResponse().withStatus(503)));

        cbomInternalService.sync();

        Cbom afterRun = cbomRepository.findById(only.getUuid()).orElseThrow();
        assertEquals(CbomAssetSyncState.FAILED, afterRun.getAssetSyncState());
        assertNotNull(afterRun.getAssetSyncError());
    }

    /**
     * The work list is selected, then a document is read over HTTP, and only then is a failure written -- so another
     * node can finish the same CBOM inside that window. A failure written over it would flip a genuinely synced row to
     * FAILED with an error that is not about it.
     */
    @Test
    void aFailureDoesNotOverwriteACbomAnotherRunHasAlreadySynced() {
        Cbom cbom = savePendingHeader("serial-raced");
        syncStateWriter.markSynced(cbom.getUuid(), OffsetDateTime.now(), Set.of());

        int written = syncStateWriter.markFailed(cbom.getUuid(), "a stale claim's verdict");

        assertEquals(0, written);
        Cbom afterRace = cbomRepository.findById(cbom.getUuid()).orElseThrow();
        assertEquals(CbomAssetSyncState.SYNCED, afterRace.getAssetSyncState());
        assertNull(afterRace.getAssetSyncError());
    }

    /**
     * A revision a later one has already ingested costs no document read at all. The check has to come before the read
     * because the read is the expense: it spends one of the run's ingest-budget slots and one of the
     * {@code ingestReads} that {@code settleUnreadable} weighs its outage verdict on, and a repository carrying many
     * historical revisions is exactly the population this backlog pass exists for. It also settles a superseded
     * revision whose old document has since been removed upstream, which the read would report as a 404 retried for
     * ever.
     */
    @Test
    void aSupersededRevisionIsSettledByTheBacklogPassWithoutADocumentRead() throws Exception {
        Cbom older = savePendingHeader("serial-superseded");
        Cbom newer = new Cbom();
        newer.setSerialNumber("serial-superseded");
        newer.setVersion(2);
        newer.setSpecVersion("1.6");
        newer = cbomRepository.save(newer);
        syncStateWriter.markSynced(newer.getUuid(), OffsetDateTime.now(), Set.of());

        mockSearchResponse(List.of());

        cbomInternalService.sync();

        mockServer.verify(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/serial-superseded")));
        Cbom afterRun = cbomRepository.findById(older.getUuid()).orElseThrow();
        assertEquals(CbomAssetSyncState.SYNCED, afterRun.getAssetSyncState());
        assertNull(afterRun.getAssetsSyncedAt(),
                "it owes no ingest, but it never performed one either -- and the dashboard reads this column");
    }

    @Test
    void keepsEarlierEvidenceUnverified_whenConcurrentWithdrawalBeatsFinalization() throws Exception {
        // given
        String serial = "urn:uuid:concurrent-revision-finalization";
        String listener = "tcp://127.0.0.1:50051";
        Cbom observed = savePendingHeader(serial);
        Cbom older = savePendingHeader(serial, 2);
        Cbom newer = savePendingHeader(serial, 3);
        OffsetDateTime seenAt = OffsetDateTime.now();
        assertThat(assetIngestService
                .ingest(observed.getUuid(), CbomIngestTestFixtures.algorithmSeenAt("AES-256", listener), seenAt,
                        CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        ObjectNode olderDocument = (ObjectNode) CbomIngestTestFixtures.algorithmSeenAt("AES-256", listener);
        olderDocument.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"complete"}]}
                """);
        CountDownLatch olderFinalizing = new CountDownLatch(1);
        CountDownLatch resumeOlder = new CountDownLatch(1);
        CountDownLatch newerFinalizing = new CountDownLatch(1);
        CountDownLatch resumeNewer = new CountDownLatch(1);
        pauseFinalization(older.getUuid(), olderFinalizing, resumeOlder);
        pauseFinalization(newer.getUuid(), newerFinalizing, resumeNewer);

        try (var workers = Executors.newFixedThreadPool(2)) {
            try {
                // when
                var olderRun = workers
                        .submit(() -> assetIngestService
                                .ingest(older.getUuid(), olderDocument, seenAt, CbomSyncPolicy.DEFAULTS));
                assertThat(olderFinalizing.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(cryptoAssetSourceRepository.existsByCbomUuid(older.getUuid())).isTrue();
                var newerRun = workers
                        .submit(() -> assetIngestService
                                .ingest(newer.getUuid(), CbomIngestTestFixtures.documentOf(), seenAt,
                                        CbomSyncPolicy.DEFAULTS));
                assertThat(newerFinalizing.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(cryptoAssetSourceRepository.existsByCbomUuid(older.getUuid())).isFalse();
                resumeOlder.countDown();
                CbomAssetIngestService.IngestOutcome olderOutcome = olderRun.get(10, TimeUnit.SECONDS);

                // then
                assertThat(olderOutcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
                Cbom stillOwing = cbomRepository.findById(older.getUuid()).orElseThrow();
                assertThat(stillOwing.getAssetSyncState()).isEqualTo(CbomAssetSyncState.IN_PROGRESS);
                assertThat(stillOwing.getAssetsSyncedAt()).isNull();
                assertThat(revisionEvidenceReader.forCbom(observed.getUuid()).items())
                        .singleElement()
                        .satisfies(row -> assertThat(row.status()).isEqualTo(CbomRevisionEvidenceStatus.UNVERIFIED));
                assertThat(SentEvents.of(ResourceEvent.CBOM_SYNCED, jmsTemplate))
                        .extracting(EventMessage::getObjectUuid)
                        .containsExactly(observed.getUuid());

                resumeNewer.countDown();
                assertThat(newerRun.get(10, TimeUnit.SECONDS)).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
                assertThat(cbomRepository.findById(newer.getUuid()).orElseThrow().getAssetSyncState())
                        .isEqualTo(CbomAssetSyncState.SYNCED);
                assertThat(SentEvents.of(ResourceEvent.CBOM_SYNCED, jmsTemplate))
                        .extracting(EventMessage::getObjectUuid)
                        .containsExactly(observed.getUuid(), newer.getUuid());
            } finally {
                resumeOlder.countDown();
                resumeNewer.countDown();
            }
        }
    }

    private void pauseFinalization(UUID cbom, CountDownLatch reached, CountDownLatch resume) {
        doAnswer(invocation -> {
            reached.countDown();
            assertThat(resume.await(10, TimeUnit.SECONDS)).isTrue();
            return invocation.callRealMethod();
        }).when(syncStateWriterSpy).markSynced(eq(cbom), any(), any());
    }

    private Cbom savePendingHeader(String serialNumber) {
        return savePendingHeader(serialNumber, 1);
    }

    private Cbom savePendingHeader(String serialNumber, int version) {
        Cbom header = new Cbom();
        header.setSerialNumber(serialNumber);
        header.setVersion(version);
        header.setSpecVersion("1.6");
        return cbomRepository.save(header);
    }

    /** The stub a document read answers with, carrying components the extractor can turn into assets. */
    private void mockDocumentWithAssets(BomEntryDto entry, String componentsJson) {
        String body = "{\"specVersion\":\"1.6\",\"metadata\":{\"component\":{\"name\":\"ingest-test\"}},"
                + "\"components\":" + componentsJson + "}";
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + entry.getSerialNumber()))
                        .withQueryParam("version", WireMock.equalTo(entry.getVersion()))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", CONTENT_TYPE)
                                .withBody(body)));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void assertRepairedCertificateSource(Cbom source, UUID certificateUuid, CryptographicAssetDetailDto detail)
            throws Exception {
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(source.getUuid())).isFalse();
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(certificateUuid, source.getUuid()))
                .hasValueSatisfying(contribution -> assertCertificateReferences(source, contribution.getUuid()));
        assertThat(detail.getSources())
                .filteredOn(stored -> stored.getCbomUuid().equals(source.getUuid()))
                .singleElement()
                .satisfies(stored -> {
                    assertThat(stored.getSerialNumber()).isEqualTo(source.getSerialNumber());
                    assertThat(stored.getVersion()).isEqualTo(1);
                    assertThat(stored.getOccurrenceCount()).isEqualTo(2);
                    assertThat(stored.getEvidence())
                            .extracting(CryptographicAssetEvidenceDto::getLocation)
                            .satisfiesExactly(location -> assertThat(location).endsWith("/backup/leaf.crt"),
                                    location -> assertThat(location).endsWith("/tls/leaf.crt"));
                });
        assertThat(revisionEvidenceReader.forCbom(source.getUuid()).items()).isEmpty();
        assertThat(cbomService.getCbomVersions(source.getSecuredUuid())).singleElement().satisfies(version -> {
            assertThat(version.getSerialNumber()).isEqualTo(source.getSerialNumber());
            assertThat(version.getVersion()).isEqualTo(1);
        });
        mockServer
                .verify(1,
                        WireMock
                                .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/" + source.getSerialNumber()))
                                .withQueryParam("version", WireMock.equalTo("1")));
        CbomDetailDto exact = cbomService.getCbomDetail(source.getSecuredUuid());
        assertThat(objectMapper.<JsonNode>valueToTree(exact.getContent()))
                .isEqualTo(objectMapper.readTree(loadCertificateBytes(source.getSpecVersion())));
    }

    private void assertCertificateReferences(Cbom source, UUID assetSourceUuid) {
        List<CryptoAssetReference> references = cryptoAssetReferenceRepository
                .findAll()
                .stream()
                .filter(reference -> assetSourceUuid.equals(reference.getSourceUuid()))
                .toList();
        assertThat(references)
                .extracting(CryptoAssetReference::getKind)
                .containsExactlyInAnyOrder(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY,
                        CryptoAssetReferenceKind.SIGNATURE_ALGORITHM);
        for (CryptoAssetReference reference : references) {
            assertThat(reference.getTargetAssetUuid()).isNotNull();
            assertThat(cryptoAssetSourceRepository
                    .findByAssetUuidAndCbomUuid(reference.getTargetAssetUuid(), source.getUuid()))
                    .hasValueSatisfying(target -> assertThat(target.getBomRefs()).contains(reference.getRef()));
        }
    }

    private Cbom seedGenerationThreeCertificate(String format) throws Exception {
        byte[] original = loadCertificateBytes(format);
        JsonNode legacyExtraction = objectMapper.readTree(original);
        Cbom cbom = savePendingHeader(legacyExtraction.path("serialNumber").asText(),
                legacyExtraction.path("version").asInt());
        cbom.setSpecVersion(format);
        cbomRepository.save(cbom);
        // Generation 3 ignored the namespaced property, which was the 1.6 document's only digest.
        if ("1.6".equals(format)) {
            for (JsonNode component : legacyExtraction.path("components")) {
                if ("certificate".equals(component.at("/cryptoProperties/assetType").asText())) {
                    ((ObjectNode) component).remove("properties");
                }
            }
        }
        assertThat(assetIngestService
                .ingest(cbom.getUuid(), legacyExtraction, OffsetDateTime.now(), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        CryptoAsset legacyCertificate = findCertificateContribution(cbom);
        legacyCertificate.setRulesetVersion(3);
        cryptoAssetRepository.save(legacyCertificate);
        mockExactAssetDocument(cbom.getSerialNumber(), original);
        return cbom;
    }

    private static byte[] loadCertificateBytes(String format) throws IOException {
        return new ClassPathResource("cbom/certificate-identity/cdxgen-" + format + ".cdx.json")
                .getContentAsByteArray();
    }

    private CryptoAsset findCertificateContribution(Cbom cbom) {
        List<CryptoAsset> certificates = cryptoAssetRepository
                .findAllById(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()))
                .stream()
                .filter(row -> row.getAssetType() == CryptographicAssetType.CERTIFICATE)
                .toList();
        assertThat(certificates).singleElement();
        return certificates.getFirst();
    }

    private void assertRejectedPartialRepair(Cbom cbom, UUID legacy) {
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid())).containsExactly(legacy);
        assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(legacy, cbom.getUuid()))
                .hasValueSatisfying(source -> assertThat(source.getOccurrenceCount()).isEqualTo(2));
        assertThat(cryptoAssetRepository.findById(legacy))
                .hasValueSatisfying(asset -> assertThat(asset.getSourceCount()).isEqualTo(1));
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.FAILED);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isTrue();
    }

    private void assertSingleRepairedKemContribution(Cbom cbom, UUID oldAsset) {
        assertThat(cbomRepository.findAssetSyncState(cbom.getUuid())).contains(CbomAssetSyncState.SYNCED);
        assertThat(cbomRepository.hasPendingAssetIdentityRepair(cbom.getUuid())).isFalse();
        assertThat(cryptoAssetRepository.findById(oldAsset)).isEmpty();
        assertThat(cryptoAssetSourceRepository.findAssetUuidsByCbomUuid(cbom.getUuid()))
                .singleElement()
                .satisfies(uuid -> {
                    assertThat(cryptoAssetRepository.findById(uuid)).hasValueSatisfying(asset -> {
                        assertThat(asset.getParameterSet()).isEqualTo("512");
                        assertThat(asset.getSourceCount()).isEqualTo(1);
                    });
                    assertThat(cryptoAssetSourceRepository.findByAssetUuidAndCbomUuid(uuid, cbom.getUuid()))
                            .hasValueSatisfying(source -> assertThat(source.getOccurrenceCount()).isEqualTo(2));
                });
        assertThat(revisionEvidenceReader.forCbom(cbom.getUuid()).items()).isEmpty();
    }

    private void expireAssetIngestAttempt(Cbom cbom) {
        Cbom stored = cbomRepository.findById(cbom.getUuid()).orElseThrow();
        stored.setAssetSyncAttemptedAt(OffsetDateTime.now().minusHours(2));
        cbomRepository.save(stored);
    }

    private void verifyExactRevisionReads(Cbom cbom, int requests) {
        mockServer
                .verify(requests,
                        WireMock
                                .getRequestedFor(WireMock.urlPathEqualTo("/api/v1/bom/" + cbom.getSerialNumber()))
                                .withQueryParam("version", WireMock.equalTo(Integer.toString(cbom.getVersion()))));
    }

    private CryptoAsset findAssetNamed(String name) {
        return cryptoAssetRepository
                .findAll()
                .stream()
                .filter(asset -> name.equals(asset.getName()))
                .findFirst()
                .orElseThrow();
    }

    private UUID findSourceUuid(CryptoAsset asset, Cbom cbom) {
        return cryptoAssetSourceRepository
                .findByAssetUuidAndCbomUuid(asset.getUuid(), cbom.getUuid())
                .orElseThrow()
                .getUuid();
    }

    private void applyReferenceBackfillMigration() throws Exception {
        String migration = new ClassPathResource(
                "db/migration/V202612161240__crypto_asset_pqc_algorithm_references.sql")
                .getContentAsString(StandardCharsets.UTF_8);
        try (var connection = dataSource.getConnection(); var sql = connection.createStatement()) {
            connection.setAutoCommit(false);
            try {
                // Remove reference kinds that the pre-upgrade schema could not yet store.
                sql.execute("""
                        DELETE FROM crypto_asset_reference
                        WHERE kind IN ('KEY_ALGORITHM', 'PROTOCOL_ALGORITHM', 'IKEV2_KEY_EXCHANGE');
                        ALTER TABLE crypto_asset_reference DROP CONSTRAINT ck_crypto_asset_reference_kind,
                        ADD CONSTRAINT ck_crypto_asset_reference_kind CHECK (kind IN
                          ('SUBJECT_PUBLIC_KEY', 'SIGNATURE_ALGORITHM', 'CIPHER_SUITE_ALGORITHM'));
                        """);
                sql.execute(migration);
                connection.commit();
            } finally {
                connection.rollback();
            }
        }
    }

    private Cbom seedLegacyKemDocument(String extraComponents) throws Exception {
        byte[] original = buildLegacyKemDocument(extraComponents);
        JsonNode document = objectMapper.readTree(original);
        String serial = document.path("serialNumber").asText();
        Cbom cbom = savePendingHeader(serial);
        assertThat(assetIngestService.ingest(cbom.getUuid(), document, OffsetDateTime.now(), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        CryptoAsset legacy = cryptoAssetRepository
                .findByIdentityKey(IdentityDigests.sha256Hex("ALG|ML-KEM|512||||"))
                .orElseThrow();
        legacy.setParameterSet("800");
        legacy.setIdentityKey(IdentityDigests.sha256Hex("ALG|ML-KEM|800||||"));
        legacy.setRulesetVersion(3);
        legacy.setPqcVerdict(PqcVerdict.UNKNOWN);
        cryptoAssetRepository.save(legacy);
        mockSearchResponse(List.of());
        mockExactAssetDocument(serial, original);
        return cbom;
    }

    private static byte[] buildLegacyKemDocument(String extraComponents) {
        return """
                {
                  "bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:53618c53-74fd-45ce-8587-43ce20dbcd01",
                  "version":1,"components":[
                    {"type":"cryptographic-asset","name":"ML-KEM-512","bom-ref":"legacy-kem",
                     "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem","parameterSetIdentifier":"800"}},
                     "evidence":{"occurrences":[{"location":"filesystem:///kem-first"},{"location":"filesystem:///kem-second"}]}}
                    %s
                  ]
                }
                """
                .formatted(extraComponents)
                .getBytes(StandardCharsets.UTF_8);
    }

    private void markAlreadyQueued(Cbom cbom) {
        Cbom stored = cbomRepository.findById(cbom.getUuid()).orElseThrow();
        stored.setAssetSyncState(CbomAssetSyncState.PENDING);
        cbomRepository.save(stored);
    }

    private void applyIdentityRepairMigration() throws Exception {
        String migration = new ClassPathResource("db/migration/V202612161300__cbom_asset_identity_repair.sql")
                .getContentAsString(StandardCharsets.UTF_8);
        try (var connection = dataSource.getConnection(); var sql = connection.createStatement()) {
            connection.setAutoCommit(false);
            try {
                // The integration schema comes from Hibernate. Recreate the pre-upgrade column layout before replay.
                sql.execute("ALTER TABLE cbom DROP COLUMN asset_identity_repair_pending");
                sql.execute(migration);
                connection.commit();
            } finally {
                connection.rollback();
            }
        }
    }

    private void mockExactAssetDocument(String serial, byte[] document) {
        mockExactAssetDocument(serial, 1, document);
    }

    private void mockExactAssetDocument(String serial, int version, byte[] document) {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/api/v1/bom/" + serial))
                        .withQueryParam("version", WireMock.equalTo(Integer.toString(version)))
                        .willReturn(WireMock.aResponse().withHeader("Content-Type", CONTENT_TYPE).withBody(document)));
    }
}
