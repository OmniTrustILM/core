package com.otilm.core.util.mocks;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.http.Fault;
import com.otilm.api.clients.signing.v2.ContentSigningPaths;
import com.otilm.api.clients.signing.v2.SignatureFormattingPaths;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.common.signature.DocumentTransferMode;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.contentsigning.common.SignedDocumentResponseDto;
import com.otilm.api.model.connector.signatures.contentsigning.common.TimestampImprintResponseDto;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingAttributesDto;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingOperation;
import com.otilm.api.model.connector.signatures.formatting.v2.SigningProfileAttributeErrorDto;
import com.otilm.api.model.connector.signatures.formatting.v2.ValidateSigningProfileResponseDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.util.SignatureFamilyFixtures;
import com.otilm.core.util.builders.SignatureFamilyDeclarationDtoBuilder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.util.unit.DataSize;

import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;

/**
 * Mock of a content-signing formatting connector, backing {@code CONTENT_SIGNING} workflow profiles. It serves
 * {@link ConnectorInterface#SIGNATURE_FORMATTING} v2 with the {@link FeatureFlag#CONTENT_SIGNING} feature and declares
 * the four AdES families up to {@code SIGNED}.
 */
public class ContentSigningFormattingMock extends BaseConnectorMock {

    private static final byte[] FOREIGN_DOCUMENT = "a different document".getBytes(StandardCharsets.UTF_8);
    private static final List<String> ADES_FAMILIES = List
            .of(SignatureFamilyFixtures.PADES, SignatureFamilyFixtures.XADES, SignatureFamilyFixtures.CADES,
                    SignatureFamilyFixtures.JADES);

    ContentSigningFormattingMock() {
        super(new ComputeDtbsEchoTransformer(), new ComputeDtbsEchoTransformer(FOREIGN_DOCUMENT));
        stubV2InfoDetails(List
                .of(interfaceInfo(ConnectorInterface.INFO, List.of()),
                        interfaceInfo(ConnectorInterface.HEALTH, List.of()),
                        interfaceInfo(ConnectorInterface.METRICS, List.of()),
                        interfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, List.of(FeatureFlag.CONTENT_SIGNING))));
        stubAdesFamiliesUpTo(SignatureLevel.SIGNED);
        stubValidateProfileAnswering(Set.of(DocumentTransferMode.INLINE));
    }

    /** Stubs the declaration route with the four AdES families up to {@code highestLevel}. */
    public ContentSigningFormattingMock stubAdesFamiliesUpTo(SignatureLevel highestLevel) {
        List<SignatureFamilyDeclarationDto> families = ADES_FAMILIES
                .stream()
                .map(family -> SignatureFamilyDeclarationDtoBuilder
                        .aFamilyDeclaration(family)
                        .withHighestLevel(highestLevel)
                        .build())
                .toList();
        return stubDeclaration(new SignatureFormattingDeclarationDto(new ArrayList<>(families)));
    }

    /** Stubs the declaration route Core reads when it connects or reconnects the connector. */
    public ContentSigningFormattingMock stubDeclaration(SignatureFormattingDeclarationDto declaration) {
        server
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching(".*" + SignatureFormattingPaths.DECLARATION))
                        .willReturn(WireMock.okJson(serialize(declaration, "content-signing declaration"))));
        return this;
    }

    /**
     * Answers {@code validateProfile}, which Signing Profile save calls, with no errors and {@code transferModes}. The
     * constructor stubs {@code INLINE}, which every family the mock declares accepts.
     */
    public ContentSigningFormattingMock stubValidateProfileAnswering(Set<DocumentTransferMode> transferModes) {
        return stubValidateProfile(new ValidateSigningProfileResponseDto(List.of(), transferModes));
    }

    /** Answers {@code validateProfile}, which Signing Profile save calls, with one error for {@code attributeName}. */
    public ContentSigningFormattingMock stubValidateProfileReporting(String attributeName, String reason) {
        return stubValidateProfileReporting(new SigningProfileAttributeErrorDto(attributeName, reason));
    }

    /** Answers {@code validateProfile}, which Signing Profile save calls, with {@code errors}. */
    public ContentSigningFormattingMock stubValidateProfileReporting(SigningProfileAttributeErrorDto... errors) {
        return stubValidateProfile(
                new ValidateSigningProfileResponseDto(List.of(errors), Set.of(DocumentTransferMode.INLINE)));
    }

    /** Drops the connection on {@code validateProfile}, as an unreachable connector does to Signing Profile save. */
    public ContentSigningFormattingMock stubValidateProfileUnreachable() {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(".*" + SignatureFormattingPaths.VALIDATE_PROFILE))
                        .willReturn(WireMock.aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));
        return this;
    }

    private ContentSigningFormattingMock stubValidateProfile(ValidateSigningProfileResponseDto response) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(".*" + SignatureFormattingPaths.VALIDATE_PROFILE))
                        .willReturn(WireMock.okJson(serialize(response, "profile validation result"))));
        return this;
    }

    public ContentSigningFormattingMock stubBaselineAndTimestampOperations() {
        stubComputeDtbs(ComputeDtbsEchoTransformer.NAME);
        stubOperation(SignatureFormattingOperation.EMBED_SIGNATURE_VALUE, signedDocumentJson("signed-document"));
        stubOperation(SignatureFormattingOperation.COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT,
                timestampImprintJson(new byte[32]));
        stubOperation(SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP,
                signedDocumentJson("timestamped-document"));
        return this;
    }

    /**
     * Answers {@code embedSignatureValue}, where the engine reads the signed document's media type, with
     * {@code mediaType}.
     */
    public ContentSigningFormattingMock stubEmbedSignatureValueNaming(String mediaType) {
        stubOperation(SignatureFormattingOperation.EMBED_SIGNATURE_VALUE,
                signedDocumentJson("signed-document", mediaType));
        return this;
    }

    public ContentSigningFormattingMock stubComputeDtbsEchoingForeignDigest() {
        stubComputeDtbs(ComputeDtbsEchoTransformer.FOREIGN_NAME);
        return this;
    }

    /**
     * Answers {@code computeDtbs}, which document signing calls, with a problem+json refusal carrying
     * {@code errorCode}, a code that needs no causes.
     */
    public ContentSigningFormattingMock stubComputeDtbsRefusal(ErrorCode errorCode) {
        return stubComputeDtbsRefusal(errorCode, List.of());
    }

    /**
     * Answers {@code computeDtbs}, which document signing calls, with a problem+json refusal carrying {@code errorCode}
     * and {@code causes}.
     */
    public ContentSigningFormattingMock stubComputeDtbsRefusal(ErrorCode errorCode, List<ProblemCauseDto> causes) {
        ProblemDetailExtended problem = ProblemDetailExtended
                .withCauses(errorCode, "refused by the mock", null, null, causes);
        server
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(".*"
                                        + ContentSigningPaths.operation(SignatureFormattingOperation.COMPUTE_DTBS)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(problem.getStatus())
                                .withHeader("Content-Type", "application/problem+json")
                                .withBody(serialize(ObjectMapperFactory.wire(), problem, "problem document"))));
        return this;
    }

    /**
     * Answers {@code computeDtbs} with a formattingContext larger than {@code readLimit}, as from a large document.
     */
    public ContentSigningFormattingMock stubComputeDtbsExceeding(DataSize readLimit) {
        String oversizedFormattingContext = "A".repeat(Math.toIntExact(readLimit.toBytes()));
        stubOperation(SignatureFormattingOperation.COMPUTE_DTBS,
                "{\"formattingContext\":\"" + oversizedFormattingContext + "\"}");
        return this;
    }

    /**
     * Answers {@code computeDtbs} for {@code document} alone with a digest of another document. A batch test thus
     * breaks one document's binding while the others bind.
     */
    public ContentSigningFormattingMock stubComputeDtbsEchoingForeignDigestFor(byte[] document) {
        server
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(".*"
                                        + ContentSigningPaths.operation(SignatureFormattingOperation.COMPUTE_DTBS)))
                        .atPriority(1)
                        .withRequestBody(WireMock
                                .matchingJsonPath("$.document.document",
                                        WireMock.equalTo(Base64.getEncoder().encodeToString(document))))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withTransformers(ComputeDtbsEchoTransformer.FOREIGN_NAME)));
        return this;
    }

    private void stubComputeDtbs(String transformerName) {
        server
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(".*"
                                        + ContentSigningPaths.operation(SignatureFormattingOperation.COMPUTE_DTBS)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withTransformers(transformerName)));
    }

    private void stubOperation(SignatureFormattingOperation operation, String responseJson) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(".*" + ContentSigningPaths.operation(operation)))
                        .willReturn(WireMock.okJson(responseJson)));
    }

    private static String signedDocumentJson(String content) {
        return signedDocumentJson(content, "application/pdf");
    }

    private static String signedDocumentJson(String content, String mediaType) {
        SignedDocumentResponseDto response = new SignedDocumentResponseDto();
        response.setSignedDocument(content.getBytes(StandardCharsets.UTF_8));
        response.setMediaType(mediaType);
        return serialize(response, "signed document");
    }

    private static String timestampImprintJson(byte[] imprint) {
        TimestampImprintResponseDto response = new TimestampImprintResponseDto();
        response.setImprint(imprint);
        response.setDigestAlgorithm(DigestAlgorithm.SHA_256);
        return serialize(response, "timestamp imprint");
    }

    private static String serialize(Object response, String what) {
        return serialize(OBJECT_MAPPER, response, what);
    }

    private static String serialize(ObjectMapper objectMapper, Object response, String what) {
        try {
            return objectMapper.writeValueAsString(response);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize " + what + " for WireMock stub", e);
        }
    }

    public ContentSigningFormattingMock stubFormattingAttributes() {
        server
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching(".*/v1/signatureProvider/formatting/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        return this;
    }

    public ContentSigningFormattingMock stubFormattingAttributeDefinition(UUID attrUuid, String attrName) {
        return stubFormattingAttributeDefinition(attrUuid, attrName, false);
    }

    public ContentSigningFormattingMock stubFormattingAttributeDefinition(UUID attrUuid, String attrName,
            boolean required) {
        try {
            server
                    .stubFor(WireMock
                            .get(WireMock.urlPathMatching(".*/v1/signatureProvider/formatting/attributes"))
                            .willReturn(WireMock
                                    .okJson(OBJECT_MAPPER
                                            .writeValueAsString(
                                                    List.of(attributeDefinition(attrUuid, attrName, required))))));
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize attribute definition for WireMock stub", e);
        }
        return this;
    }

    /**
     * Lists no attributes on every operation, as profile save, formatting discovery and profile resolution fetch them.
     */
    public ContentSigningFormattingMock stubPerOperationFormattingAttributes() {
        try {
            String body = profileListing(List.of());
            for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
                server
                        .stubFor(WireMock
                                .get(WireMock
                                        .urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation)))
                                .willReturn(WireMock.okJson(body)));
            }
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize the formatting attribute listing for WireMock stub", e);
        }
        return this;
    }

    /**
     * Lists no attributes on every operation for {@code family} and refuses every other family, as a connector that
     * serves only that family does.
     */
    public ContentSigningFormattingMock stubPerOperationFormattingAttributesServingOnly(String family) {
        ProblemDetailExtended unservedFamily = ProblemDetailExtended
                .fromErrorCode(ErrorCode.PARAMETER_UNSUPPORTED, "family not served by the mock", null, null);
        try {
            String body = profileListing(List.of());
            for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
                String listingPath = ".*" + SignatureFormattingPaths.attributesPath(operation);
                server
                        .stubFor(WireMock
                                .get(WireMock.urlPathMatching(listingPath))
                                .atPriority(1)
                                .withQueryParam(SignatureFormattingPaths.FAMILY_PARAMETER, WireMock.equalTo(family))
                                .willReturn(WireMock.okJson(body)));
                server
                        .stubFor(WireMock
                                .get(WireMock.urlPathMatching(listingPath))
                                .atPriority(2)
                                .willReturn(WireMock
                                        .aResponse()
                                        .withStatus(unservedFamily.getStatus())
                                        .withHeader("Content-Type", "application/problem+json")
                                        .withBody(serialize(ObjectMapperFactory.wire(), unservedFamily,
                                                "problem document"))));
            }
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize the formatting attribute listing for WireMock stub", e);
        }
        return this;
    }

    /**
     * Lists one optional signing profile attribute on every operation, as profile save, formatting discovery and
     * profile resolution fetch them.
     */
    public ContentSigningFormattingMock stubPerOperationFormattingAttributeDefinition(UUID attrUuid, String attrName) {
        return stubPerOperationFormattingAttributeDefinition(attrUuid, attrName, false);
    }

    /**
     * Lists one signing profile attribute on every operation, which the per-operation aggregation merges into one
     * definition.
     */
    public ContentSigningFormattingMock stubPerOperationFormattingAttributeDefinition(UUID attrUuid, String attrName,
            boolean required) {
        try {
            String body = profileListing(List.of(attributeDefinition(attrUuid, attrName, required)));
            for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
                server
                        .stubFor(WireMock
                                .get(WireMock
                                        .urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation)))
                                .willReturn(WireMock.okJson(body)));
            }
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize attribute definition for WireMock stub", e);
        }
        return this;
    }

    /**
     * Lists one encrypted, read-only STRING signing profile attribute whose fixed value is {@code fixedValue} on every
     * operation, as profile save fetches them.
     */
    public ContentSigningFormattingMock stubEncryptedReadOnlySigningProfileAttributeDefinition(UUID attrUuid,
            String attrName, String fixedValue) {
        DataAttributeV3 definition = aDataAttribute().withUuid(attrUuid).withName(attrName).build();
        definition.setContent(List.of(new StringAttributeContentV3(fixedValue)));
        definition.getProperties().setReadOnly(true);
        definition.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        try {
            String body = profileListing(List.of(definition));
            for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
                server
                        .stubFor(WireMock
                                .get(WireMock
                                        .urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation)))
                                .willReturn(WireMock.okJson(body)));
            }
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize attribute definition for WireMock stub", e);
        }
        return this;
    }

    /**
     * Declares one attribute on a single operation, so a caller can tell which operations an aggregate actually fetched
     * from the names it returns.
     */
    public ContentSigningFormattingMock stubFormattingAttributeDefinitionFor(SignatureFormattingOperation operation,
            UUID attrUuid, String attrName) {
        try {
            server
                    .stubFor(WireMock
                            .get(WireMock.urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation)))
                            .willReturn(WireMock
                                    .okJson(profileListing(List.of(attributeDefinition(attrUuid, attrName, false))))));
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize attribute definition for WireMock stub", e);
        }
        return this;
    }

    /**
     * Declares one signing request attribute on computeDtbs and nothing on the other operations. It serves the profile
     * form's attribute discovery.
     */
    public ContentSigningFormattingMock stubComputeDtbsSigningRequestAttributeDefinition(UUID attrUuid,
            String attrName) {
        return stubComputeDtbsSigningRequestAttributeDefinitions(
                List.of(attributeDefinition(attrUuid, attrName, false)));
    }

    /**
     * Declares the given signing request attributes on computeDtbs and nothing on the other operations. Profile save
     * and profile resolution fetch this listing.
     */
    public ContentSigningFormattingMock stubComputeDtbsSigningRequestAttributeDefinitions(
            List<BaseAttribute> signingRequestAttributes) {
        try {
            String computeDtbsListing = requestListing(signingRequestAttributes);
            String emptyListing = profileListing(List.of());
            for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
                String body = operation == SignatureFormattingOperation.COMPUTE_DTBS
                        ? computeDtbsListing
                        : emptyListing;
                server
                        .stubFor(WireMock
                                .get(WireMock
                                        .urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation)))
                                .willReturn(WireMock.okJson(body)));
            }
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize attribute definition for WireMock stub", e);
        }
        return this;
    }

    /** The number of requests Core made for attribute definitions, across every content-signing operation. */
    public int attributeDefinitionListings() {
        int listings = 0;
        for (SignatureFormattingOperation operation : SignatureFormattingOperation.values()) {
            listings += server
                    .findAll(WireMock
                            .getRequestedFor(WireMock
                                    .urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation))))
                    .size();
        }
        return listings;
    }

    /**
     * The {@code family} query parameter of each attribute listing for {@code operation}, in call order. An empty entry
     * marks a listing that omitted it.
     */
    public List<String> familiesRequestedBy(SignatureFormattingOperation operation) {
        return server
                .findAll(WireMock
                        .getRequestedFor(
                                WireMock.urlPathMatching(".*" + SignatureFormattingPaths.attributesPath(operation))))
                .stream()
                .map(request -> request.queryParameter(SignatureFormattingPaths.FAMILY_PARAMETER))
                .map(family -> family.isPresent() ? family.firstValue() : "")
                .toList();
    }

    /**
     * The {@code signatureAlgorithm} each request to {@code operation} carried, in call order. An empty entry marks a
     * request that named none.
     */
    public List<String> signatureAlgorithmsReceivedBy(SignatureFormattingOperation operation) {
        return bodiesReceivedBy(operation)
                .stream()
                .map(body -> body.path("signatureAlgorithm"))
                .map(algorithm -> algorithm.isTextual() ? algorithm.asText() : "")
                .toList();
    }

    /** The {@code signingRequestAttributes} each computeDtbs request carried, in call order. */
    public List<JsonNode> signingRequestAttributesReceivedByComputeDtbs() {
        return bodiesReceivedBy(SignatureFormattingOperation.COMPUTE_DTBS)
                .stream()
                .map(body -> body.path("signingRequestAttributes"))
                .toList();
    }

    /** The {@code document} transfer each computeDtbs request carried, in call order. */
    public List<JsonNode> documentTransfersReceivedByComputeDtbs() {
        return bodiesReceivedBy(SignatureFormattingOperation.COMPUTE_DTBS)
                .stream()
                .map(body -> body.path("document"))
                .toList();
    }

    /** The {@code formattingAttributes} each request to {@code operation} carried, in call order. */
    public List<JsonNode> formattingAttributesReceivedBy(SignatureFormattingOperation operation) {
        return bodiesReceivedBy(operation).stream().map(body -> body.path("formattingAttributes")).toList();
    }

    private List<JsonNode> bodiesReceivedBy(SignatureFormattingOperation operation) {
        return bodiesPostedTo(ContentSigningPaths.operation(operation));
    }

    /** The bodies of the {@code validateProfile} requests Core sent, in call order. */
    public List<JsonNode> validateProfileRequests() {
        return bodiesPostedTo(SignatureFormattingPaths.VALIDATE_PROFILE);
    }

    private List<JsonNode> bodiesPostedTo(String path) {
        return server
                .findAll(WireMock.postRequestedFor(WireMock.urlPathMatching(".*" + path)))
                .stream()
                .map(request -> parse(request.getBodyAsString()))
                .toList();
    }

    private static JsonNode parse(String body) {
        try {
            return OBJECT_MAPPER.readTree(body);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Recorded request body is not JSON", e);
        }
    }

    private static String profileListing(List<BaseAttribute> signingProfileAttributes) throws JsonProcessingException {
        return OBJECT_MAPPER
                .writeValueAsString(new SignatureFormattingAttributesDto(signingProfileAttributes, List.of()));
    }

    private static String requestListing(List<BaseAttribute> signingRequestAttributes) throws JsonProcessingException {
        return OBJECT_MAPPER
                .writeValueAsString(new SignatureFormattingAttributesDto(List.of(), signingRequestAttributes));
    }

    /** A string signing request attribute in {@code group}, or ungrouped when {@code group} is {@code null}. */
    public static DataAttributeV3 signingRequestAttributeDefinition(UUID attrUuid, String attrName, String group) {
        DataAttributeV3 definition = attributeDefinition(attrUuid, attrName, false);
        definition.getProperties().setGroup(group);
        return definition;
    }

    private static DataAttributeV3 attributeDefinition(UUID attrUuid, String attrName, boolean required) {
        DataAttributeV3 def = aDataAttribute().withUuid(attrUuid).withName(attrName).build();
        def.getProperties().setRequired(required);
        return def;
    }
}
