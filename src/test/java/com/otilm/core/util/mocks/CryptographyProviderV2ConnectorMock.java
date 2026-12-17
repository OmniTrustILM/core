package com.otilm.core.util.mocks;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.extension.Parameters;
import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.http.Request;
import com.github.tomakehurst.wiremock.stubbing.Scenario;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.connector.v2.attribute.AttributeDefinitionsDto;
import com.otilm.api.model.client.cryptography.key.KeyRequestType;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.cryptography.v2.key.ExportableKeyTypeV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ImportableKeyTypeV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyPairDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.operations.SignatureAlgorithmAttribute;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;

/** WireMock connector for the stateless cryptography-provider v2 token and operations APIs. */
public class CryptographyProviderV2ConnectorMock extends BaseConnectorMock {

    private static final String OPERATIONS = "/v2/cryptographyProvider/operations/";
    private static final String EXPORTABLE_KEY_TYPES = "/v2/cryptographyProvider/keys/export/keyTypes";
    private static final String EXPORT_KEY = "/v2/cryptographyProvider/keys/export";
    private static final String EXPORT_KEY_ATTRIBUTES = "/v2/cryptographyProvider/keys/export/attributes";
    private static final String IMPORTABLE_KEY_TYPES = "/v2/cryptographyProvider/keys/import/keyTypes";
    private static final String IMPORT_KEY_ATTRIBUTES = "/v2/cryptographyProvider/keys/import/attributes";
    private static final String IMPORT_KEY = "/v2/cryptographyProvider/keys/import";
    private static final String IMPORT_KEY_STATUS = "/v2/cryptographyProvider/keys/import/status";
    private static final String IMPORT_KEY_CANCEL = "/v2/cryptographyProvider/keys/import/cancel";
    private static final String IMPORT_KEY_RESULT = "/v2/cryptographyProvider/keys/import/result";
    private static final String IMPORT_STATUS_SCENARIO = "import status";
    private static final String IMPORT_SCENARIO = "imports";
    private static final String DESTROY_KEY = "/v2/cryptographyProvider/keys/destroy";
    private static final String LIST_KEYS = "/v2/cryptographyProvider/keys/list";
    private static final String RESOLVE_KEYS = "/v2/cryptographyProvider/keys/resolve";
    private static final String ATTRIBUTE_REGISTRY = "/v2/attributes";

    private static final String CREATE_KEY = "/v2/cryptographyProvider/keys";
    private static final String CREATE_KEY_ATTRIBUTES = "/v2/cryptographyProvider/keys/create/attributes";

    private final RealSignerTransformer realSignerTransformer;
    private final ExportingKeyTransformer exportingKeyTransformer;

    CryptographyProviderV2ConnectorMock() {
        this(new RealSignerTransformer(), new ExportingKeyTransformer());
    }

    private CryptographyProviderV2ConnectorMock(RealSignerTransformer realSignerTransformer,
            ExportingKeyTransformer exportingKeyTransformer) {
        super(realSignerTransformer, exportingKeyTransformer);
        this.realSignerTransformer = realSignerTransformer;
        this.exportingKeyTransformer = exportingKeyTransformer;
        stubInfoWithCryptographyFeatures();
    }

    /**
     * Stubs {@code GET /v2/info}, which Core reads on connect, edit and reconnect, so the cryptography interface
     * advertises the given features beside {@code stateless}.
     */
    public CryptographyProviderV2ConnectorMock stubInfoAdvertising(FeatureFlag... extraFeatures) {
        stubInfoWithCryptographyFeatures(extraFeatures);
        return this;
    }

    /**
     * The JSON bodies Core posted to {@code /v2/cryptographyProvider/operations/<operation>}, so a test can assert
     * which keys went on the wire and which were left out.
     */
    public List<JsonNode> operationRequestBodies(String operation) throws JsonProcessingException {
        List<JsonNode> bodies = new ArrayList<>();
        for (Request request : server.findAll(postRequestedFor(WireMock.urlPathEqualTo(OPERATIONS + operation)))) {
            bodies.add(ObjectMapperFactory.wire().readTree(request.getBodyAsString()));
        }
        return bodies;
    }

    public CryptographyProviderV2ConnectorMock stubOperationAttributes(String operation, String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + operation + "/attributes"))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    /** Publishes a sign schema of one signature-algorithm attribute offering the given algorithm. */
    public CryptographyProviderV2ConnectorMock stubSignatureAlgorithmAttribute(SignatureAlgorithm offered)
            throws JsonProcessingException {
        List<?> schema = List.of(SignatureAlgorithmAttribute.definition(List.of(offered)));
        return stubOperationAttributes("sign", ObjectMapperFactory.wire().writeValueAsString(schema));
    }

    public void onOperationAttributesRequest(String operation, Runnable observation) {
        Objects.requireNonNull(operation, "operation must not be null");
        Objects.requireNonNull(observation, "observation must not be null");
        String path = OPERATIONS + operation + "/attributes";
        server.addMockServiceRequestListener((request, response) -> {
            if (request.getUrl().equals(path)) {
                observation.run();
            }
        });
    }

    public void verifyOperationAttributesRequests(String operation, int count) {
        Objects.requireNonNull(operation, "operation must not be null");
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(OPERATIONS + operation + "/attributes")));
    }

    public CryptographyProviderV2ConnectorMock stubOperation(String operation, String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + operation))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    /**
     * Answers {@code sign} with a real signature of every item under its own identifier, in reverse request order.
     */
    public CryptographyProviderV2ConnectorMock stubRealSigningInReverseOrder(PrivateKey privateKey,
            SignatureAlgorithm signatureAlgorithm) {
        return stubRealSigning(privateKey, signatureAlgorithm, RealSignerTransformer.REVERSED_ORDER);
    }

    /**
     * Answers {@code sign} with a real signature of every item under its own identifier, in request order, as a v2 key
     * signs a certificate request through {@code CryptographicOperationInternalService.generateCsr}.
     */
    public CryptographyProviderV2ConnectorMock stubRealSigning(PrivateKey privateKey,
            SignatureAlgorithm signatureAlgorithm) {
        return stubRealSigning(privateKey, signatureAlgorithm, Map.of());
    }

    /** Answers {@code sign} with a real signature of every item in request order, without identifiers. */
    public CryptographyProviderV2ConnectorMock stubRealSigningWithoutIdentifiers(PrivateKey privateKey,
            SignatureAlgorithm signatureAlgorithm) {
        return stubRealSigning(privateKey, signatureAlgorithm, RealSignerTransformer.WITHOUT_IDENTIFIERS);
    }

    private CryptographyProviderV2ConnectorMock stubRealSigning(PrivateKey privateKey,
            SignatureAlgorithm signatureAlgorithm, String answerShape) {
        return stubRealSigning(privateKey, signatureAlgorithm, Map.of(answerShape, true));
    }

    private CryptographyProviderV2ConnectorMock stubRealSigning(PrivateKey privateKey,
            SignatureAlgorithm signatureAlgorithm, Map<String, Object> answerShape) {
        UUID keyReference = UUID.randomUUID();
        realSignerTransformer.registerKey(keyReference, privateKey, signatureAlgorithm.getCode());
        Map<String, Object> parameters = new HashMap<>(answerShape);
        parameters.put(RealSignerTransformer.KEY_REFERENCE, keyReference.toString());
        Parameters signerParameters = Parameters.from(parameters);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + "sign"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withTransformers(RealSignerTransformer.NAME)
                                .withTransformerParameters(signerParameters)));
        return this;
    }

    /**
     * Answers {@code sign} with a problem+json refusal carrying {@code errorCode}, {@code detail} and {@code causes}.
     */
    public CryptographyProviderV2ConnectorMock stubSignRefusal(ErrorCode errorCode, String detail,
            List<ProblemCauseDto> causes) throws JsonProcessingException {
        ProblemDetailExtended problem = ProblemDetailExtended.withCauses(errorCode, detail, null, null, causes);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + "sign"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(problem.getStatus())
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(ObjectMapperFactory.wire().writeValueAsString(problem))));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubOperationAccepted(String operation, String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + operation))
                        .willReturn(WireMock.jsonResponse(responseJson, 202)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubOperationError(String operation) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(OPERATIONS + operation))
                        .willReturn(WireMock.serverError()));
        return this;
    }

    public void verifyOperationRequestContaining(String operation, String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo(OPERATIONS + operation))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public void verifyOperationRequestsContaining(String operation, int count, String expectedRequestJson) {
        server
                .verify(count, postRequestedFor(WireMock.urlPathEqualTo(OPERATIONS + operation))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public void verifyNoOperationRequest(String operation) {
        verifyOperationRequests(operation, 0);
    }

    public void verifyOperationRequests(String operation, int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(OPERATIONS + operation)));
    }

    public CryptographyProviderV2ConnectorMock stubTokenAttributes(String responseJson) {
        server
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/attributes"))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubTokenStatus(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/status"))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubTokenStatusWithAttributes(String responseJson,
            String expectedRequestJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/status"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubTokenStatusContainingAttribute(String responseJson,
            String attributeName, String attributeValue) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/status"))
                        .withRequestBody(
                                WireMock.matchingJsonPath("$.tokenAttributes[0].name", WireMock.equalTo(attributeName)))
                        .withRequestBody(WireMock
                                .matchingJsonPath("$.tokenAttributes[0].content[0].data",
                                        WireMock.equalTo(attributeValue)))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubTokenProfileAttributes(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/tokenProfile/attributes"))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubKeyRequestTypes(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/keyRequestTypes"))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubExportableKeyTypes(KeyRequestType type, KeyAlgorithm... algorithms)
            throws JsonProcessingException {
        ExportableKeyTypeV2Dto declaration = new ExportableKeyTypeV2Dto();
        declaration.setKeyRequestType(type);
        declaration.setAlgorithms(Set.of(algorithms));
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES))
                        .willReturn(
                                WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(List.of(declaration)))));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportableKeyTypes(KeyRequestType type, KeyAlgorithm... algorithms)
            throws JsonProcessingException {
        return stubImportableKeyTypes(Map.of(type, Set.of(algorithms)));
    }

    /** The algorithms the connector imports, one declaration per key type. */
    public CryptographyProviderV2ConnectorMock stubImportableKeyTypes(Map<KeyRequestType, Set<KeyAlgorithm>> importable)
            throws JsonProcessingException {
        List<ImportableKeyTypeV2Dto> declarations = new ArrayList<>();
        for (Map.Entry<KeyRequestType, Set<KeyAlgorithm>> type : importable.entrySet()) {
            ImportableKeyTypeV2Dto declaration = new ImportableKeyTypeV2Dto();
            declaration.setKeyRequestType(type.getKey());
            declaration.setAlgorithms(type.getValue());
            declarations.add(declaration);
        }
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORTABLE_KEY_TYPES))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(declarations))));
        return this;
    }

    public void verifyImportableKeyTypesRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(IMPORTABLE_KEY_TYPES)));
    }

    public CryptographyProviderV2ConnectorMock stubCreateKeyAttributes(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(CREATE_KEY_ATTRIBUTES))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubCreateKeyAttributesFailing(String text) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(CREATE_KEY_ATTRIBUTES))
                        .willReturn(WireMock.aResponse().withStatus(500).withBody(text)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportKeyAttributes(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY_ATTRIBUTES))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    public void verifyImportKeyAttributesRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_ATTRIBUTES)));
    }

    public void verifyImportKeyAttributesRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_ATTRIBUTES))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public CryptographyProviderV2ConnectorMock stubExportKeyAttributes(String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORT_KEY_ATTRIBUTES))
                        .willReturn(WireMock.okJson(responseJson)));
        return this;
    }

    /**
     * Answers an export with the private key protected under the passphrase the export carries, describing the key's
     * own public key, as {@code CryptographicKeyExportExternalService.exportKey} receives a real export.
     */
    public CryptographyProviderV2ConnectorMock stubExportOf(KeyPair keyPair, KeyAlgorithm algorithm) {
        return stubExportOf(keyPair.getPrivate(), keyPair.getPublic(), algorithm);
    }

    /**
     * Answers an export with the protected private key under the passphrase the export carries, describing another
     * public key, as a connector that exports another key than the one it describes.
     */
    public CryptographyProviderV2ConnectorMock stubExportOf(PrivateKey protectedKey, PublicKey describedKey,
            KeyAlgorithm algorithm) {
        exportingKeyTransformer
                .register(new ExportingKeyTransformer.ExportedKey(protectedKey, algorithm, describedKey));
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORT_KEY))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withTransformers(ExportingKeyTransformer.NAME)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubExportKey(String responseJson) {
        return stubExportKeyAfter(responseJson, 0);
    }

    /** The export answer, given only after the delay, so a test can act while the call is in flight. */
    public CryptographyProviderV2ConnectorMock stubExportKeyAfter(String responseJson, int delayMillis) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORT_KEY))
                        .willReturn(WireMock.okJson(responseJson).withFixedDelay(delayMillis)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubExportKeyProblem(ErrorCode errorCode, String detail)
            throws JsonProcessingException {
        ProblemDetailExtended problem = ProblemDetailExtended.fromErrorCode(errorCode, detail, null, null);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORT_KEY))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(problem.getStatus())
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(ObjectMapperFactory.wire().writeValueAsString(problem))));
        return this;
    }

    /** A refusal as a connector without problem documents answers it: a 422 whose body lists its own messages. */
    public CryptographyProviderV2ConnectorMock stubExportKeyLegacyRefusal(String message) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORT_KEY))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"" + message + "\"]")));
        return this;
    }

    public void verifyExportKeyRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo(EXPORT_KEY))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public void verifyExportKeyRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(EXPORT_KEY)));
    }

    public int exportKeyRequestsReceived() {
        return server.findAll(postRequestedFor(WireMock.urlPathEqualTo(EXPORT_KEY))).size();
    }

    /** @return the passphrase that each export received carried, in the order received */
    public List<String> exportPassphrasesReceived() throws JsonProcessingException {
        List<String> passphrases = new ArrayList<>();
        for (Request request : server.findAll(postRequestedFor(WireMock.urlPathEqualTo(EXPORT_KEY)))) {
            passphrases.add(ObjectMapperFactory.wire().readTree(request.getBodyAsString()).path("passphrase").asText());
        }
        return passphrases;
    }

    /**
     * A problem document naming neither a title nor a detail, as RFC 9457 allows, on a status without a reason phrase,
     * so it carries no text at all.
     */
    public CryptographyProviderV2ConnectorMock stubExportableKeyTypesProblemWithoutText() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(499)
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(
                                        "{\"status\":499,\"errorCode\":\"KEY_TYPE_NOT_EXPORTABLE\",\"retryable\":false}")));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubNoExportableKeyTypes() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES)).willReturn(WireMock.okJson("[]")));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubExportableKeyTypesUnreachable() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubExportableKeyTypesFailing() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES)).willReturn(WireMock.serverError()));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportableKeyTypesFailing() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(IMPORTABLE_KEY_TYPES)).willReturn(WireMock.serverError()));
        return this;
    }

    public void verifyExportableKeyTypesRequestContaining(String expectedRequestJson) {
        verifyExportableKeyTypesRequestsContaining(1, expectedRequestJson);
    }

    public void verifyExportableKeyTypesRequestsContaining(int count, String expectedRequestJson) {
        server
                .verify(count, postRequestedFor(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public void verifyExportableKeyTypesRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(EXPORTABLE_KEY_TYPES)));
    }

    public void verifyScopedKeyRequestTypesRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/keyRequestTypes"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public CryptographyProviderV2ConnectorMock stubTokenOperations() {
        return stubTokenAttributes("[]").stubTokenStatus("{\"status\":\"Connected\"}").stubTokenProfileAttributes("[]");
    }

    public void verifyTokenAttributesRequest() {
        server.verify(WireMock.getRequestedFor(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/attributes")));
    }

    public void verifyTokenProfileAttributesRequest() {
        server
                .verify(postRequestedFor(
                        WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/tokenProfile/attributes")));
    }

    public void verifyScopedTokenProfileAttributesRequest(String expectedRequestJson) {
        server
                .verify(postRequestedFor(
                        WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/tokenProfile/attributes"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson)));
    }

    public void verifyScopedTokenProfileAttributesRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(
                        WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/tokenProfile/attributes"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    public void verifyScopedTokenStatusRequest(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/status"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson)));
    }

    public void verifyScopedTokenStatusRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo("/v2/cryptographyProvider/tokens/status"))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    /** The connector's answer to an import: 200 with the imported key, or 202 with the tracking handle. */
    public CryptographyProviderV2ConnectorMock stubImportKey(int status, Object answer) throws JsonProcessingException {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY))
                        .willReturn(
                                WireMock.jsonResponse(ObjectMapperFactory.wire().writeValueAsString(answer), status)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportKeyProblem(ErrorCode errorCode, String detail)
            throws JsonProcessingException {
        return stubImportKeyProblemAfter(errorCode, detail, 0);
    }

    /**
     * The connector's refusal of an import, given only after the delay, so a test can act while the call is in flight.
     */
    public CryptographyProviderV2ConnectorMock stubImportKeyProblemAfter(ErrorCode errorCode, String detail,
            int delayMillis) throws JsonProcessingException {
        ProblemDetailExtended problem = ProblemDetailExtended.fromErrorCode(errorCode, detail, null, null);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY))
                        .willReturn(importAnswer(problem).withFixedDelay(delayMillis)));
        return this;
    }

    /**
     * Successive answers to imports, one per import in the order they are made; the last repeats. A problem document is
     * answered as the connector's refusal, anything else with 200 as the key it imported.
     */
    public CryptographyProviderV2ConnectorMock stubImportKeys(Object... answers) throws JsonProcessingException {
        for (int index = 0; index < answers.length; index++) {
            String state = index == 0 ? Scenario.STARTED : "import " + index;
            var stub = WireMock
                    .post(WireMock.urlPathEqualTo(IMPORT_KEY))
                    .inScenario(IMPORT_SCENARIO)
                    .whenScenarioStateIs(state)
                    .willReturn(importAnswer(answers[index]));
            server.stubFor(index < answers.length - 1 ? stub.willSetStateTo("import " + (index + 1)) : stub);
        }
        return this;
    }

    private static ResponseDefinitionBuilder importAnswer(Object answer) throws JsonProcessingException {
        String body = ObjectMapperFactory.wire().writeValueAsString(answer);
        if (answer instanceof ProblemDetailExtended problem) {
            return WireMock
                    .aResponse()
                    .withStatus(problem.getStatus())
                    .withHeader("Content-Type", "application/problem+json")
                    .withBody(body);
        }
        return WireMock.okJson(body);
    }

    /** An import the connector never answers: the connection is reset. */
    public CryptographyProviderV2ConnectorMock stubImportKeyUnanswered() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    /** Successive status answers; the last repeats. */
    public CryptographyProviderV2ConnectorMock stubImportKeyStatuses(Object... answers) throws JsonProcessingException {
        server.resetScenarios();
        for (int index = 0; index < answers.length; index++) {
            String state = index == 0 ? Scenario.STARTED : "answer " + index;
            var stub = WireMock
                    .post(WireMock.urlPathEqualTo(IMPORT_KEY_STATUS))
                    .inScenario(IMPORT_STATUS_SCENARIO)
                    .whenScenarioStateIs(state)
                    .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(answers[index])));
            server.stubFor(index < answers.length - 1 ? stub.willSetStateTo("answer " + (index + 1)) : stub);
        }
        return this;
    }

    /** How the import stands, answered only after the delay, so a test can act while the call is in flight. */
    public CryptographyProviderV2ConnectorMock stubImportKeyStatusAfter(Object answer, int delayMillis)
            throws JsonProcessingException {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY_STATUS))
                        .willReturn(WireMock
                                .okJson(ObjectMapperFactory.wire().writeValueAsString(answer))
                                .withFixedDelay(delayMillis)));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportKeyResult(Object answer) throws JsonProcessingException {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY_RESULT))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(answer))));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubImportKeyResultNotTracked() throws JsonProcessingException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.OPERATION_NOT_TRACKED, "never accepted", null, null);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY_RESULT))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(problem.getStatus())
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(ObjectMapperFactory.wire().writeValueAsString(problem))));
        return this;
    }

    /** A connector that cannot say how an import stands: the connection is reset. */
    public CryptographyProviderV2ConnectorMock stubImportKeyResultUnreachable() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(IMPORT_KEY_RESULT))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    /** Answers every key listing with the page, whatever it asks for. */
    public CryptographyProviderV2ConnectorMock stubKeyListing(ListKeysResponseV2Dto page)
            throws JsonProcessingException {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(LIST_KEYS))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(page))));
        return this;
    }

    public void verifyKeyListingRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(LIST_KEYS)));
    }

    public void verifyKeyListingRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo(LIST_KEYS))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    /**
     * The connector's attribute registry publishes the definitions. Onboarding reads it for a definition Core lacks.
     */
    public CryptographyProviderV2ConnectorMock stubAttributeRegistry(BaseAttribute... definitions)
            throws JsonProcessingException {
        AttributeDefinitionsDto published = new AttributeDefinitionsDto();
        published.setDefinitions(List.of(definitions));
        server
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo(ATTRIBUTE_REGISTRY))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(published))));
        return this;
    }

    /** Answers every key resolution with the answer, whatever it asks for. */
    public CryptographyProviderV2ConnectorMock stubKeyResolution(ResolveKeysResponseV2Dto answer)
            throws JsonProcessingException {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(RESOLVE_KEYS))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(answer))));
        return this;
    }

    /** The connector's attribute registry cannot be reached. Onboarding reads it for a definition Core lacks. */
    public CryptographyProviderV2ConnectorMock failAttributeRegistry() {
        server
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo(ATTRIBUTE_REGISTRY))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    public void verifyAttributeRegistryRequests(int count) {
        server.verify(count, WireMock.getRequestedFor(WireMock.urlPathEqualTo(ATTRIBUTE_REGISTRY)));
    }

    /** Answers every key resolution with the JSON as written, for an answer such as an explicit null that DTOs omit. */
    public CryptographyProviderV2ConnectorMock stubKeyResolution(JsonNode answer) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(RESOLVE_KEYS))
                        .willReturn(WireMock.okJson(answer.toString())));
        return this;
    }

    /** A connector that cannot answer a key resolution: the connection is reset. */
    public CryptographyProviderV2ConnectorMock failKeyResolution() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(RESOLVE_KEYS))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    /** Runs the observation on each key resolution request, before the provider answers it. */
    public void onKeyResolutionRequest(Runnable observation) {
        Objects.requireNonNull(observation, "observation must not be null");
        server.addMockServiceRequestListener((request, response) -> {
            if (request.getUrl().equals(RESOLVE_KEYS)) {
                observation.run();
            }
        });
    }

    public void verifyKeyResolutionRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(RESOLVE_KEYS)));
    }

    public void verifyKeyResolutionRequestContaining(String expectedRequestJson) {
        server
                .verify(postRequestedFor(WireMock.urlPathEqualTo(RESOLVE_KEYS))
                        .withRequestBody(WireMock.equalToJson(expectedRequestJson, true, true)));
    }

    /**
     * Answers the create-key attributes with none and a key pair creation with the pair's public key, as
     * {@code CryptographicKeyExternalService.createKey} creates a v2 key pair.
     */
    public CryptographyProviderV2ConnectorMock stubCreateKeyPair(PublicKey publicKey, KeyAlgorithm algorithm,
            int length) throws JsonProcessingException {
        PublicKeyDataV2Dto publicData = new PublicKeyDataV2Dto();
        publicData.setAlgorithm(algorithm);
        publicData.setPublicKeySpki(publicKey.getEncoded());
        PublicKeyDataResponseV2Dto publicKeyData = new PublicKeyDataResponseV2Dto();
        publicKeyData.setKeyData(publicData);
        publicKeyData.setKeyMeta(List.of(providerHandle("public-handle-" + UUID.randomUUID())));
        PrivateKeyDataV2Dto privateData = new PrivateKeyDataV2Dto();
        privateData.setAlgorithm(algorithm);
        privateData.setLength(algorithm == KeyAlgorithm.RSA ? length : null);
        PrivateKeyDataResponseV2Dto privateKeyData = new PrivateKeyDataResponseV2Dto();
        privateKeyData.setKeyData(privateData);
        privateKeyData.setKeyMeta(List.of(providerHandle("private-handle-" + UUID.randomUUID())));
        KeyPairDataResponseV2Dto created = new KeyPairDataResponseV2Dto();
        created.setPublicKeyData(publicKeyData);
        created.setPrivateKeyData(privateKeyData);
        created.setKeyPairMeta(List.of(providerHandle("pair-handle-" + UUID.randomUUID())));
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(CREATE_KEY_ATTRIBUTES)).willReturn(WireMock.okJson("[]")));
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(CREATE_KEY))
                        .willReturn(WireMock.okJson(ObjectMapperFactory.wire().writeValueAsString(created))));
        return this;
    }

    public void verifyCreateKeyRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(CREATE_KEY)));
    }

    private static MetadataAttributeV3 providerHandle(String opaqueHandle) {
        MetadataAttributeV3 handle = new MetadataAttributeV3();
        handle.setUuid(UUID.randomUUID().toString());
        handle.setName("provider-handle");
        handle.setType(AttributeType.META);
        handle.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel("Provider handle");
        handle.setProperties(properties);
        handle.setContent(List.of(new StringAttributeContentV3(opaqueHandle)));
        return handle;
    }

    public CryptographyProviderV2ConnectorMock stubDestroyKey() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(DESTROY_KEY)).willReturn(WireMock.okJson("{}")));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubDestroyKeyProblem(ErrorCode errorCode)
            throws JsonProcessingException {
        ProblemDetailExtended problem = ProblemDetailExtended.fromErrorCode(errorCode, "refused", null, null);
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(DESTROY_KEY))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(problem.getStatus())
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(ObjectMapperFactory.wire().writeValueAsString(problem))));
        return this;
    }

    public CryptographyProviderV2ConnectorMock stubDestroyKeyFailing() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(DESTROY_KEY)).willReturn(WireMock.serverError()));
        return this;
    }

    /** A destroy of the item under the named handle fails; this stub wins over those added before it. */
    public CryptographyProviderV2ConnectorMock stubDestroyKeyFailing(String handleName) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(DESTROY_KEY))
                        .withRequestBody(WireMock.matchingJsonPath("$.keyMeta[0].name", WireMock.equalTo(handleName)))
                        .willReturn(WireMock.serverError()));
        return this;
    }

    /**
     * A destroy of the item under the named handle answers only after the delay, so a test can act while the call is in
     * flight; this stub wins over those added before it.
     */
    public CryptographyProviderV2ConnectorMock stubDestroyKeyAfter(String handleName, int delayMillis) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(DESTROY_KEY))
                        .withRequestBody(WireMock.matchingJsonPath("$.keyMeta[0].name", WireMock.equalTo(handleName)))
                        .willReturn(WireMock.okJson("{}").withFixedDelay(delayMillis)));
        return this;
    }

    public List<JsonNode> destroyKeyRequestBodies() throws JsonProcessingException {
        List<JsonNode> bodies = new ArrayList<>();
        for (Request request : server.findAll(postRequestedFor(WireMock.urlPathEqualTo(DESTROY_KEY)))) {
            bodies.add(ObjectMapperFactory.wire().readTree(request.getBodyAsString()));
        }
        return bodies;
    }

    public void verifyDestroyKeyRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(DESTROY_KEY)));
    }

    public CryptographyProviderV2ConnectorMock stubCancelImportKey() {
        server.stubFor(WireMock.post(WireMock.urlPathEqualTo(IMPORT_KEY_CANCEL)).willReturn(WireMock.noContent()));
        return this;
    }

    public List<String> importKeyRequestBodies() {
        return server
                .findAll(postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY)))
                .stream()
                .map(Request::getBodyAsString)
                .toList();
    }

    public void verifyImportKeyRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY)));
    }

    public int importKeyStatusRequestsReceived() {
        return server.findAll(postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_STATUS))).size();
    }

    public void verifyImportKeyResultRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_RESULT)));
    }

    public int importKeyResultRequestsReceived() {
        return server.findAll(postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_RESULT))).size();
    }

    public void verifyCancelImportKeyRequests(int count) {
        server.verify(count, postRequestedFor(WireMock.urlPathEqualTo(IMPORT_KEY_CANCEL)));
    }

    private void stubInfoWithCryptographyFeatures(FeatureFlag... extraFeatures) {
        List<FeatureFlag> features = new ArrayList<>(List.of(FeatureFlag.STATELESS));
        features.addAll(List.of(extraFeatures));
        stubV2InfoDetails(List
                .of(interfaceInfo(ConnectorInterface.INFO, List.of()),
                        interfaceInfo(ConnectorInterface.HEALTH, List.of()),
                        interfaceInfo(ConnectorInterface.METRICS, List.of()),
                        interfaceInfo(ConnectorInterface.CRYPTOGRAPHY, features)));
    }
}
