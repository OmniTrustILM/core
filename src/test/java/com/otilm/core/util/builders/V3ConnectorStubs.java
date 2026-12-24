package com.otilm.core.util.builders;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.stubbing.Scenario;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.mocks.AuthorityV2ConnectorStubs;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlMatching;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;

/**
 * WireMock stub helpers for the v3 authority provider wire contract. Each static method registers stubs for a specific
 * v3 connector endpoint using paths from the {@code CertificateApiClient} v3 constants.
 */
public final class V3ConnectorStubs {

    // ---- endpoint paths (from CertificateApiClient v3 constants) ----

    private static final String REGISTER_PATH = "/v3/authorityProvider/certificates/register";
    private static final String REGISTER_ATTRIBUTES_PATH = REGISTER_PATH + "/attributes";
    public static final String REGISTER_STATUS = "/v3/authorityProvider/certificates/register/status";
    private static final String ISSUE_PATH = "/v3/authorityProvider/certificates/issue";
    private static final String ISSUE_STATUS_PATH = ISSUE_PATH + "/status";

    /** The path that a renewal or a rekey is sent to, for a test that counts them. */
    public static final String RENEW_PATH = "/v3/authorityProvider/certificates/renew";
    private static final String RENEW_ATTRIBUTES_PATH = RENEW_PATH + "/attributes";

    // State names for the stateful register-status scenario.
    private static final String STATUS_SCENARIO_IN_PROGRESS = Scenario.STARTED;
    private static final String STATUS_SCENARIO_COMPLETED = "COMPLETED";

    private V3ConnectorStubs() {
    }

    // ---- Register -------------------------------------------------------

    /**
     * Stubs a synchronous register response (HTTP 200).
     *
     * @param metaJson JSON array of MetadataAttribute objects; pass {@code null} or {@code "[]"} for a meta-free
     * response
     */
    public static void stubRegisterSync(WireMockServer wm, String metaJson) {
        String safeMetaJson = (metaJson == null || metaJson.isBlank()) ? "[]" : metaJson;
        stubRegisterAttributesEmpty(wm);
        wm
                .stubFor(post(urlEqualTo(REGISTER_PATH))
                        .willReturn(
                                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody("""
                                        {"certificateData": null, "meta": %s}
                                        """.formatted(safeMetaJson))));
    }

    /**
     * Stubs an asynchronous register response (HTTP 202).
     *
     * @param trackingMeta JSON array of MetadataAttribute tracking objects; pass {@code null} or {@code "[]"} for empty
     * meta
     */
    public static void stubRegisterAsync(WireMockServer wm, String trackingMeta) {
        String safeMeta = (trackingMeta == null || trackingMeta.isBlank()) ? "[]" : trackingMeta;
        stubRegisterAttributesEmpty(wm);
        wm
                .stubFor(post(urlEqualTo(REGISTER_PATH))
                        .willReturn(
                                aResponse().withStatus(202).withHeader("Content-Type", "application/json").withBody("""
                                        {"certificateData": null, "meta": %s}
                                        """.formatted(safeMeta))));
    }

    /**
     * Stubs the connector's register-operation attribute-list endpoint to return an empty schema, so the unconditional
     * {@code mergeAndValidateRegisterAttributes} on the register-capable path succeeds without real register-attribute
     * data. Every register-capable stub needs this — a real register-capable connector exposes
     * {@code /register/attributes} alongside {@code /register}.
     */
    private static void stubRegisterAttributesEmpty(WireMockServer wm) {
        wm.stubFor(post(urlEqualTo(REGISTER_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));
        wm.stubFor(get(urlEqualTo(REGISTER_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));
    }

    // ---- Register status (stateful scenario) ----------------------------

    /**
     * Registers a two-state stateful stub for the register-status endpoint: first call returns IN_PROGRESS and
     * transitions to COMPLETED, subsequent calls return COMPLETED.
     *
     * @param scenarioName unique name for this scenario; use a per-test name to avoid cross-test state
     */
    public static void stubRegisterStatus(WireMockServer wm, String scenarioName) {
        wm
                .stubFor(post(urlEqualTo(REGISTER_STATUS))
                        .inScenario(scenarioName)
                        .whenScenarioStateIs(STATUS_SCENARIO_IN_PROGRESS)
                        .willReturn(
                                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody("""
                                        {"status": "inProgress", "certificateData": null, "meta": []}
                                        """))
                        .willSetStateTo(STATUS_SCENARIO_COMPLETED));

        wm
                .stubFor(post(urlEqualTo(REGISTER_STATUS))
                        .inScenario(scenarioName)
                        .whenScenarioStateIs(STATUS_SCENARIO_COMPLETED)
                        .willReturn(
                                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody("""
                                        {"status": "completed", "certificateData": null, "meta": []}
                                        """)));
    }

    /**
     * Registers a stateless stub for the register-status endpoint that always returns IN_PROGRESS, for
     * timeout/max-attempts scenarios where the connector never completes.
     */
    public static void stubRegisterStatusAlwaysInProgress(WireMockServer wm) {
        wm
                .stubFor(post(urlEqualTo(REGISTER_STATUS))
                        .willReturn(
                                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody("""
                                        {"status": "inProgress", "certificateData": null, "meta": []}
                                        """)));
    }

    // ---- v3 issue (register-bound issuance) ------------------------------

    /**
     * Stubs a synchronous v3 issue response (HTTP 200) returning the given base64 certificate data and empty meta.
     *
     * @param certData base64-encoded certificate DER bytes to include in the response
     */
    public static void stubV3IssueSync(WireMockServer wm, String certData) {
        stubV3IssueSync(wm, certData, 0);
    }

    /**
     * As {@link #stubV3IssueSync(WireMockServer, String)}, answering only after the delay, as a slow authority does.
     *
     * @param delayMillis how long the authority takes to answer
     */
    public static void stubV3IssueSync(WireMockServer wm, String certData, int delayMillis) {
        wm
                .stubFor(post(urlEqualTo(ISSUE_PATH))
                        .willReturn(aResponse()
                                .withStatus(200)
                                .withFixedDelay(delayMillis)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {"certificateData": "%s", "meta": []}
                                        """.formatted(certData))));
    }

    /**
     * Stubs an asynchronous v3 issue response (HTTP 202) with empty meta.
     */
    public static void stubV3IssueAsync(WireMockServer wm) {
        wm
                .stubFor(post(urlEqualTo(ISSUE_PATH))
                        .willReturn(
                                aResponse().withStatus(202).withHeader("Content-Type", "application/json").withBody("""
                                        {"certificateData": null, "meta": []}
                                        """)));
    }

    /**
     * Answers the renewal that {@code AuthorityProviderV3Adapter.renew} sends, for a renew or a rekey action, as
     * accepted (HTTP 202) with empty meta: the authority issues the certificate later, and its issue status tells when,
     * as {@link #stubIssueStatusCompleted} answers it.
     */
    public static void stubV3RenewAsync(WireMockServer wm) {
        wm
                .stubFor(post(urlEqualTo(RENEW_PATH))
                        .willReturn(
                                aResponse().withStatus(202).withHeader("Content-Type", "application/json").withBody("""
                                        {"certificateData": null, "meta": []}
                                        """)));
    }

    /**
     * Answers what {@code ExtendedAttributeServiceImpl.mergeAndValidateRenewAttributes} asks the authority for before
     * Core stores a renewal or a rekey: a renew schema of one required string attribute, so that a request without its
     * value is refused as invalid. It takes precedence over the empty schemas of {@link #stubAttributesAndValidate}.
     */
    public static void stubRenewSchemaRequiringAnAttribute(WireMockServer wm) {
        stubSchemaRequiringAnAttribute(wm, RENEW_ATTRIBUTES_PATH);
    }

    /** Makes only the issue operation require an attribute. */
    public static void stubIssueSchemaRequiringAnAttribute(WireMockServer wm) {
        stubSchemaRequiringAnAttribute(wm, ISSUE_PATH + "/attributes");
    }

    private static void stubSchemaRequiringAnAttribute(WireMockServer wm, String path) {
        wm.stubFor(post(urlEqualTo(path)).atPriority(1).willReturn(WireMock.okJson("""
                [ {
                  "uuid": "6c0e0b7a-3a1d-4f55-9d0e-2b8f1c4a5e01",
                  "name": "validityOverride",
                  "type": "data",
                  "version": 3,
                  "contentType": "string",
                  "properties": { "label": "Validity Override", "visible": true,
                                  "required": true, "readOnly": false,
                                  "list": false, "multiSelect": false }
                } ]
                """)));
    }

    /**
     * Stubs the issue-status endpoint to report the issue as completed with the given certificate.
     *
     * @param certData base64-encoded certificate DER bytes to include in the response
     */
    public static void stubIssueStatusCompleted(WireMockServer wm, String certData) {
        wm
                .stubFor(post(urlEqualTo(ISSUE_STATUS_PATH))
                        .willReturn(
                                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody("""
                                        {"status": "completed", "certificateData": "%s", "meta": []}
                                        """.formatted(certData))));
    }

    // ---- Attribute list + validate (required by mergeAndValidateAttributes) ----

    /**
     * Stubs the v3 attribute-list and validate endpoints (certificate, authority, and RA-profile attributes) to return
     * empty lists / {@code true}, so {@code mergeAndValidateAttributes} succeeds without real attribute data.
     */
    public static void stubAttributesAndValidate(WireMockServer wm) {
        // v3 certificate attribute list endpoints
        wm
                .stubFor(post(urlMatching("/v3/authorityProvider/certificates/.*/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        wm
                .stubFor(get(urlMatching("/v3/authorityProvider/certificates/.*/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        // v3 authority attributes
        wm.stubFor(get(urlMatching("/v3/authorityProvider/attributes")).willReturn(WireMock.okJson("[]")));
        wm.stubFor(post(urlMatching("/v3/authorityProvider/attributes/validate")).willReturn(WireMock.okJson("true")));
        // v3 RA profile attributes
        wm.stubFor(get(urlMatching("/v3/authorityProvider/raProfile/attributes")).willReturn(WireMock.okJson("[]")));
        wm
                .stubFor(post(urlMatching("/v3/authorityProvider/raProfile/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
    }

    // ---- RA Profile attributes and CA chain ----

    /**
     * Answers the RA Profile attribute list that {@code RaProfileServiceImpl.mergeAndValidateAttributes} asks for when
     * an RA Profile is created or edited: the authority defines the given attributes.
     */
    public static void stubRaProfileAttributes(WireMockServer wm, BaseAttribute... definitions) {
        wm
                .stubFor(WireMock
                        .any(urlPathMatching("/v3/authorityProvider(/authorities)?/raProfile/attributes"))
                        .willReturn(WireMock.okJson(AttributeDefinitionUtils.serialize(List.of(definitions)))));
    }

    /**
     * Answers the CA chain request that {@code AuthorityProviderV3Adapter.getCaCertificates} sends with the given
     * certificates, given as Base64 DER, when its RA Profile attributes select the CA.
     */
    public static void stubCaChain(WireMockServer wm, String caAttributeName, String selectedCa,
            String... certificateData) {
        wm
                .stubFor(post(urlPathMatching("/v3/authorityProvider/authorities/caCertificates"))
                        .withRequestBody(AuthorityV2ConnectorStubs.selectingCa(caAttributeName, selectedCa))
                        .willReturn(AuthorityV2ConnectorStubs.caChain(certificateData)));
    }
}
