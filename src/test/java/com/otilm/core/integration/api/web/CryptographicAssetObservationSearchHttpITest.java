package com.otilm.core.integration.api.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.UtilsSettingsDto;
import com.otilm.core.cbom.asset.AssetRowKeys;
import com.otilm.core.cbom.asset.CryptoAssetIdentityFields;
import com.otilm.core.cbom.asset.identity.OccurrenceSearchProjection.Observation;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomAssetIngestService.IngestOutcome;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class CryptographicAssetObservationSearchHttpITest extends BaseSpringBootTest {

    private static final String INVENTORY = "/v1/cryptoAssets";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CryptoAssetWriter assetWriter;

    @Autowired
    private CryptoAssetSourceWriter sourceWriter;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private CbomAssetIngestService ingestService;

    @Autowired
    private SettingsCache settingsCache;

    private UUID assetUuid;

    private Cbom visible;

    private Cbom hidden;

    @BeforeEach
    void seedSources() {
        CryptoAssetIdentityFields identity = new CryptoAssetIdentityFields(CryptographicAssetType.ALGORITHM, "ECDSA",
                "1.2.840.10045.4.3.2", "ecdsa", "signature", "P-256", "secp256r1", null, null, null);
        assetUuid = assetWriter.upsertIdentity(AssetRowKeys.forFields(identity), identity, null);
        visible = cbom("allowed", 7);
        hidden = cbom("denied", 11);
        observe(visible, "payments", OffsetDateTime.now().minusHours(1),
                observation("scanner-one.test", "frontdoor", 443), observation("scanner-one.test", "dashboard", 9443));
        observe(hidden, "internal-payroll", OffsetDateTime.now(), observation("scanner-two.test", "backoffice", 8443));
    }

    @Test
    void searchesFieldsAndRequiresTheSameOccurrenceWithoutDuplicatingTheAsset() throws Exception {
        expectMatch(eq("APPLICATION", "\"payments\""));
        expectMatch(eq("PRODUCER_HOST", "\"scanner-one.test\""));
        expectMatch(eq("SERVICE", "\"frontdoor\""));
        expectMatch(eq("PORT", "443"));
        expectMatch(eq("SERVICE", "\"frontdoor\""), eq("PORT", "443"));

        expectNoMatch(eq("SERVICE", "\"frontdoor\""), eq("PORT", "9443"));
        expectNoMatch(eq("SERVICE", "\"frontdoor\""), eq("PORT", "8443"));
        expectNoMatch(eq("APPLICATION", "\"payments\""), eq("PORT", "8443"));
        expectNoMatch(eq("PRODUCER_HOST", "\"endpoint.test\""));
        expectNoMatch(eq("PRODUCER_HOST", "\"ecdsa\""));
        expectNoMatch(eq("SERVICE", "\"unrelated\""));
        search(eq("PORT", "443.5")).andExpect(status().isUnprocessableContent());
        search(eq("PORT", "65536")).andExpect(status().isUnprocessableContent());
    }

    @Test
    void limitsMatchesCatalogueValuesAndProvenanceToAllowedSources() throws Exception {
        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(visible.getUuid()));

        search(eq("SERVICE", "\"frontdoor\""), eq("PORT", "443"))
                .andExpectAll(status().isOk(),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(visible.getUuid().toString()),
                        jsonPath("$.items[0].matchingSource.version").value(7),
                        jsonPath("$.items[0].matchingSource.observation.port").value(443),
                        jsonPath("$.items[0].matchingSource.observation.componentRef").value("certificate-component"));
        expectNoMatch(eq("SERVICE", "\"backoffice\""));
        expectNoMatch(eq("APPLICATION", "\"internal-payroll\""));
        expectNoMatch(eq("PRODUCER_HOST", "\"scanner-two.test\""));
        expectNoMatch(eq("PORT", "8443"));

        String catalogue = catalogue();
        assertThat(catalogue)
                .contains("payments", "frontdoor", "scanner-one.test")
                .doesNotContain("backoffice", "internal-payroll", "scanner-two.test");
        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sources.length()").value(1),
                        jsonPath("$.sources[0].cbomUuid").value(visible.getUuid().toString()),
                        jsonPath("$.sources[0].version").value(7),
                        jsonPath("$.sources[0].application").value("payments"),
                        jsonPath("$.sources[0].observations[?(@.port == 443)].service").value("frontdoor"),
                        jsonPath("$.sources[0].observations[?(@.port == 443)].componentRef")
                                .value("certificate-component"),
                        jsonPath("$.sources[0].observations[?(@.port == 443)].location")
                                .value("https://endpoint.test:443"));

        denyObjectAccess(Resource.CBOM, ResourceAction.LIST);
        expectNoMatch(eq("SERVICE", "\"frontdoor\""));
        String emptyCatalogue = catalogue();
        assertThat(emptyCatalogue).contains("CBOM_ASSET_SERVICE").doesNotContain("frontdoor");
        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sources").isEmpty());
    }

    @Test
    void listOnlyCallerCannotUseNewObservationFiltersOrSeeSuggestions() throws Exception {
        denyObjectAccess(Resource.CBOM, ResourceAction.DETAIL);
        denyResourceAccess(Resource.CBOM, ResourceAction.DETAIL);

        expectNoMatch(eq("APPLICATION", "\"payments\""));
        expectNoMatch(eq("PRODUCER_HOST", "\"scanner-one.test\""));
        expectNoMatch(eq("SERVICE", "\"frontdoor\""));
        expectNoMatch(eq("PORT", "443"));
        searchPage("/v1/cboms/" + visible.getUuid() + "/assets", 1, eq("SERVICE", "\"frontdoor\""))
                .andExpect(status().isForbidden());

        assertThat(catalogue())
                .contains("CBOM_ASSET_APPLICATION", "CBOM_ASSET_PRODUCER_HOST", "CBOM_ASSET_SERVICE", "CBOM_ASSET_PORT")
                .doesNotContain("payments", "scanner-one.test", "frontdoor", "internal-payroll");
        search(eq("SOURCE_CBOM", "\"urn:uuid:allowed\""))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].matchingSource").doesNotExist());
        mockMvc.perform(get("/v1/cboms/" + visible.getUuid())).andExpect(status().isForbidden());
        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sourceCbomCount").value(2),
                        jsonPath("$.sources[0].serialNumber").value(visible.getSerialNumber()),
                        jsonPath("$.sources[0].occurrenceCount").value(2), jsonPath("$.sources[0].payload").isMap(),
                        jsonPath("$.sources[*].application").isEmpty(),
                        jsonPath("$.sources[*].observations").isEmpty());
    }

    @Test
    void intersectsListAndDetailGrantsOnTheSameSupportingRevision() throws Exception {
        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(visible.getUuid()));
        restrictObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(hidden.getUuid()));

        expectNoMatch(eq("APPLICATION", "[\"payments\",\"internal-payroll\"]"));
        assertThat(catalogue()).doesNotContain("payments", "frontdoor", "internal-payroll", "backoffice");
        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sources.length()").value(1),
                        jsonPath("$.sources[0].cbomUuid").value(visible.getUuid().toString()),
                        jsonPath("$.sources[0].application").doesNotExist(),
                        jsonPath("$.sources[0].observations").doesNotExist());

        restrictObjectAccess(Resource.CBOM, ResourceAction.DETAIL, List.of(visible.getUuid(), hidden.getUuid()));
        String response = search(eq("APPLICATION", "[\"payments\",\"internal-payroll\"]"), eq("PORT", "[443,8443]"))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(visible.getUuid().toString()),
                        jsonPath("$.items[0].matchingSource.version").value(7),
                        jsonPath("$.items[0].matchingSource.observation.port").value(443))
                .andReturn()
                .getResponse()
                .getContentAsString();
        verifyExactRevisionLookup(JsonPath.read(response, "$.items[0].matchingSource.cbomUuid"));
        assertThat(catalogue()).contains("payments", "frontdoor").doesNotContain("internal-payroll", "backoffice");
    }

    @Test
    void showsAuthorizedObservationsAndApplicationOnlySourcesInAssetDetail() throws Exception {
        Cbom applicationOnly = cbom("application-only", 13);
        observe(applicationOnly, "catalogue", OffsetDateTime.now());
        restrictObjectAccess(Resource.CBOM, ResourceAction.DETAIL,
                List.of(visible.getUuid(), applicationOnly.getUuid()));

        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sources.length()").value(3),
                        jsonPath("$.sources[?(@.version == 7)].application").value("payments"),
                        jsonPath("$.sources[?(@.version == 7)].observations[?(@.port == 443)].service")
                                .value("frontdoor"),
                        jsonPath("$.sources[?(@.version == 11)].application").isEmpty(),
                        jsonPath("$.sources[?(@.version == 11)].observations").isEmpty(),
                        jsonPath("$.sources[?(@.version == 13)].application").value("catalogue"),
                        jsonPath("$.sources[?(@.version == 13)].observations").isEmpty());
    }

    @Test
    void validatesObservationValuesAndOperators() throws Exception {
        expectMatch(eq("PORT", "[443,9443]"));
        search(eq("PORT", "null")).andExpect(status().isUnprocessableContent());
        search(eq("PORT", "[]")).andExpect(status().isUnprocessableContent());
        search(eq("PORT", "0")).andExpect(status().isUnprocessableContent());
        search(eq("APPLICATION", "42")).andExpect(status().isUnprocessableContent());
        search(eq("APPLICATION", "\" \"")).andExpect(status().isUnprocessableContent());
        search(eq("APPLICATION", "\"\\u0000\"")).andExpect(status().isUnprocessableContent());
        search(eq("SERVICE", "\"frontdoor\"").replace("EQUALS", "NOT_EQUALS"))
                .andExpect(status().isUnprocessableContent());
    }

    @Test
    void scopesExactRevisionListingsAndSuggestionsToBothResourceScopes() throws Exception {
        String contributed = "/v1/cboms/" + visible.getUuid() + "/assets";
        searchPage(contributed, 1, eq("SERVICE", "\"backoffice\""))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(0));
        searchPage(contributed, 1, eq("SERVICE", "\"frontdoor\""))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(visible.getUuid().toString()));

        restrictObjectAccess(Resource.CRYPTO_ASSET, ResourceAction.LIST, List.of());
        expectNoMatch(eq("SERVICE", "\"frontdoor\""));
        String catalogue = catalogue();
        assertThat(catalogue).contains("CBOM_ASSET_SERVICE").doesNotContain("frontdoor", "payments");
    }

    @Test
    void pagesSharedClaimsByAssetAndServesTheSameTotalForAnEmptyPage() throws Exception {
        CryptoAssetIdentityFields identity = new CryptoAssetIdentityFields(CryptographicAssetType.ALGORITHM, "SHA-256",
                "2.16.840.1.101.3.4.2.1", "sha2", "hash", null, null, null, null, null);
        UUID secondAsset = assetWriter.upsertIdentity(AssetRowKeys.forFields(identity), identity, null);
        Observation another = observation("scanner-one.test", "frontdoor", 443);
        sourceWriter
                .upsertSource(secondAsset, visible.getUuid(), Map.of(), List.of(), 1, List.of("certificate-component"),
                        "payments", List.of(another), OffsetDateTime.now());

        String filter = eq("PRODUCER_HOST", "\"SCANNER-ONE.TEST\"");
        searchPage(INVENTORY, 1, filter)
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(2),
                        jsonPath("$.items[0].uuid").value(assetUuid.toString()));
        searchPage(INVENTORY, 2, filter)
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(2),
                        jsonPath("$.items[0].uuid").value(secondAsset.toString()));
        searchPage(INVENTORY, 3, filter)
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(2), jsonPath("$.items").isEmpty());
    }

    @Test
    void showsTheSupportingObservationBeyondTheDetailSample() throws Exception {
        List<Observation> observations = IntStream
                .range(0, 60)
                .mapToObj(index -> new Observation(null, "certificate-component", index,
                        "tls://endpoint.test:" + (41000 + index), null, "isolated-tls", 41000 + index))
                .toList();
        sourceWriter
                .upsertSource(assetUuid, visible.getUuid(), Map.of(), List.of(), observations.size(),
                        List.of("certificate-component"), "payments", observations,
                        OffsetDateTime.now().plusMinutes(1));

        mockMvc
                .perform(get(INVENTORY + "/" + assetUuid))
                .andExpectAll(status().isOk(), jsonPath("$.sources[0].observations.length()").value(50));
        search(eq("PORT", "41059"))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(visible.getUuid().toString()),
                        jsonPath("$.items[0].matchingSource.observation.occurrenceIndex").value(59),
                        jsonPath("$.items[0].matchingSource.observation.location").value("tls://endpoint.test:41059"));
    }

    @Test
    void incompleteLensReplayPreservesHistoryWithoutMakingItSearchableAsCurrent() throws Exception {
        Cbom initial = cbom("lens-revision", 1);
        JsonNode observed = lensObservation(initial, "original-lens-app", "original-producer.test", "original-tls");
        OffsetDateTime seen = OffsetDateTime.now().minusMinutes(5);
        assertThat(ingestService.ingest(initial.getUuid(), observed, seen, CbomSyncPolicy.DEFAULTS))
                .isEqualTo(IngestOutcome.INGESTED);

        String response = search(eq("APPLICATION", "\"original-lens-app\""),
                eq("PRODUCER_HOST", "\"original-producer.test\""), eq("SERVICE", "\"original-tls\""),
                eq("PORT", "45321"))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(initial.getUuid().toString()),
                        jsonPath("$.items[0].matchingSource.version").value(1))
                .andReturn()
                .getResponse()
                .getContentAsString();
        String observedAsset = JsonPath.read(response, "$.items[0].uuid");
        assertThat(catalogue()).contains("original-lens-app", "original-producer.test", "original-tls");

        Cbom interrupted = cbom("lens-revision", 2);
        JsonNode incomplete = CbomIngestTestFixtures
                .read("""
                        {
                            "bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"%s","version":2,
                            "metadata":{"tools":{"components":[{"type":"application","name":"CBOM-Lens"}]},
                                "properties":[{"name":"cbom-lens:scan:coverage:v1",
                                    "value":"{\\"sources\\":[{\\"kind\\":\\"network\\",\\"scope\\":\\"loopback\\",\\"outcome\\":\\"failed\\"}]}"}]},
                            "components":[%s]
                        }
                        """
                        .formatted(interrupted.getSerialNumber(), CbomIngestTestFixtures.algorithm("AES-256")));
        assertThat(
                ingestService.ingest(interrupted.getUuid(), incomplete, seen.plusMinutes(1), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(IngestOutcome.INGESTED);
        assertNoOriginalObservationMatch();
        assertThat(catalogue()).doesNotContain("original-lens-app", "original-producer.test", "original-tls");
        mockMvc
                .perform(get(INVENTORY + "/" + observedAsset))
                .andExpectAll(status().isOk(), jsonPath("$.sourceCbomCount").value(0), jsonPath("$.sources").isEmpty(),
                        jsonPath("$.revisionEvidence.length()").value(1),
                        jsonPath("$.revisionEvidence[0].status").value("unverified"),
                        jsonPath("$.revisionEvidence[0].observedCbomUuid").value(initial.getUuid().toString()),
                        jsonPath("$.revisionEvidence[0].observedVersion").value(1),
                        jsonPath("$.revisionEvidence[0].assessedCbomUuid").value(interrupted.getUuid().toString()),
                        jsonPath("$.revisionEvidence[0].evidence.location").value("tcp://127.0.0.1:45321"));

        assertThat(ingestService.ingest(initial.getUuid(), observed, seen.plusMinutes(2), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(IngestOutcome.SUPERSEDED);
        assertNoOriginalObservationMatch();

        Cbom resumed = cbom("lens-revision", 3);
        JsonNode confirmed = lensObservation(resumed, "resumed-lens-app", "resumed-producer.test", "resumed-tls");
        assertThat(ingestService.ingest(resumed.getUuid(), confirmed, seen.plusMinutes(3), CbomSyncPolicy.DEFAULTS))
                .isEqualTo(IngestOutcome.INGESTED);
        String resumedService = eq("SERVICE", "\"resumed-tls\"");
        search(resumedService, eq("PORT", "45321"))
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].uuid").value(observedAsset),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(resumed.getUuid().toString()),
                        jsonPath("$.items[0].matchingSource.version").value(3),
                        jsonPath("$.items[0].matchingSource.observation.location").value("tcp://127.0.0.1:45321"));
        expectNoMatch(eq("SERVICE", "\"original-tls\""));
        searchPage("/v1/cboms/" + initial.getUuid() + "/assets", 1, resumedService)
                .andExpectAll(status().isOk(), jsonPath("$.items").isEmpty());
        searchPage("/v1/cboms/" + resumed.getUuid() + "/assets", 1, resumedService)
                .andExpectAll(status().isOk(),
                        jsonPath("$.items[0].matchingSource.cbomUuid").value(resumed.getUuid().toString()));

        mockMvc
                .perform(get(INVENTORY + "/" + observedAsset))
                .andExpectAll(status().isOk(), jsonPath("$.revisionEvidence[0].status").value("historical"),
                        jsonPath("$.revisionEvidence[0].observedCbomUuid").value(initial.getUuid().toString()),
                        jsonPath("$.revisionEvidence[0].assessedCbomUuid").value(resumed.getUuid().toString()));

        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(initial.getUuid()));
        expectNoMatch(resumedService);
        assertThat(catalogue()).doesNotContain("resumed-lens-app", "resumed-producer.test", "resumed-tls");
        restrictObjectAccess(Resource.CBOM, ResourceAction.LIST, List.of(resumed.getUuid()));
        mockMvc
                .perform(get(INVENTORY + "/" + observedAsset))
                .andExpectAll(status().isOk(), jsonPath("$.sources[0].cbomUuid").value(resumed.getUuid().toString()),
                        jsonPath("$.revisionEvidence").isEmpty());
    }

    private void assertNoOriginalObservationMatch() throws Exception {
        expectNoMatch(eq("APPLICATION", "\"original-lens-app\""));
        expectNoMatch(eq("PRODUCER_HOST", "\"original-producer.test\""));
        expectNoMatch(eq("SERVICE", "\"original-tls\""));
        expectNoMatch(eq("PORT", "45321"));
    }

    private void verifyExactRevisionLookup(String previewCbomUuid) throws Exception {
        WireMockServer repository = LoopbackWireMock.start();
        PlatformSettingsDto original = SettingsCache.getSettings(SettingsSection.PLATFORM);
        PlatformSettingsDto settings = new PlatformSettingsDto();
        settings.setUtils(new UtilsSettingsDto());
        settings.getUtils().setCbomRepositoryUrl(LoopbackWireMock.url(repository));
        settingsCache.cacheSettings(SettingsSection.PLATFORM, settings);
        try {
            repository
                    .stubFor(WireMock
                            .get(WireMock.urlPathEqualTo("/api/v1/bom/" + visible.getSerialNumber()))
                            .withQueryParam("version", WireMock.equalTo("7"))
                            .willReturn(WireMock.okJson("""
                                    {"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:allowed",
                                    "version":7,"metadata":{},"components":[]}
                                    """)));
            mockMvc
                    .perform(get("/v1/cboms/" + previewCbomUuid))
                    .andExpectAll(status().isOk(), jsonPath("$.uuid").value(visible.getUuid().toString()),
                            jsonPath("$.version").value(7), jsonPath("$.content.version").value(7));
        } finally {
            repository.stop();
            settingsCache.cacheSettings(SettingsSection.PLATFORM, original);
        }
    }

    private String catalogue() throws Exception {
        return mockMvc
                .perform(get(INVENTORY + "/search"))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
    }

    private static JsonNode lensObservation(Cbom cbom, String application, String producer, String service) {
        return CbomIngestTestFixtures
                .read("""
                        {
                            "bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"%s","version":%d,
                            "metadata":{"component":{"type":"application","name":"%s"},
                                "tools":{"components":[{"type":"application","name":"CBOM-Lens"}]},
                                "properties":[{"name":"cbom-lens:source:id","value":"%s"}]},
                            "services":[{"bom-ref":"listener","name":"%s","endpoints":["tcp://127.0.0.1:45321"]}],
                            "components":[{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA-2048",
                                "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{}},
                                "evidence":{"occurrences":[{"location":"tcp://127.0.0.1:45321",
                                    "additionalContext":"{\\"serviceRef\\":\\"listener\\",\\"origin\\":{\\"kind\\":\\"network\\",\\"source\\":\\"%s\\"}}"}]}}]
                        }
                        """
                        .formatted(cbom.getSerialNumber(), cbom.getVersion(), application, producer, service,
                                producer));
    }

    private void expectMatch(String... filters) throws Exception {
        search(filters)
                .andExpectAll(status().isOk(), jsonPath("$.totalItems").value(1),
                        jsonPath("$.items[0].uuid").value(assetUuid.toString()));
    }

    private void expectNoMatch(String... filters) throws Exception {
        search(filters).andExpectAll(status().isOk(), jsonPath("$.totalItems").value(0), jsonPath("$.items").isEmpty());
    }

    private ResultActions search(String... filters) throws Exception {
        return searchPage(INVENTORY, 1, filters);
    }

    private ResultActions searchPage(String endpoint, int page, String... filters) throws Exception {
        String body = """
                {"pageNumber":%d,"itemsPerPage":1,"filters":[%s]}
                """.formatted(page, String.join(",", filters));
        return mockMvc.perform(post(endpoint).contentType("application/json").content(body));
    }

    private static String eq(String field, String jsonValue) {
        return """
                {"fieldSource":"property","fieldIdentifier":"CBOM_ASSET_%s","condition":"EQUALS","value":%s}
                """.formatted(field, jsonValue);
    }

    private Cbom cbom(String serial, int version) {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:" + serial);
        cbom.setVersion(version);
        cbom.setSpecVersion("1.7");
        return cbomRepository.save(cbom);
    }

    private void observe(Cbom cbom, String application, OffsetDateTime seenAt, Observation... observations) {
        sourceWriter
                .upsertSource(assetUuid, cbom.getUuid(), Map.of(), List.of(), observations.length,
                        List.of("certificate-component"), application, List.of(observations), seenAt);
    }

    private static Observation observation(String host, String service, int port) {
        return new Observation(null, "certificate-component", 0, "https://endpoint.test:" + port, host, service, port);
    }
}
