package com.otilm.core.signing.engine.error;

import com.otilm.api.exception.ConnectorClientException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.core.signing.engine.error.ConnectorRefusalClassifier.Classification;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpStatus;
import org.springframework.util.unit.DataSize;

import static com.otilm.core.util.ConnectorFailureFixtures.oversizedResponse;
import static com.otilm.core.util.ConnectorFailureFixtures.problemRefusal;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Named.named;

class ConnectorRefusalClassifierTest {

    private static final Classification UNCLASSIFIED = new Classification(SigningEngineFailure.SIGNER_FAULT,
            "Internal signing error");
    private static final DataSize READ_LIMIT = DataSize.ofMegabytes(16);

    // ── Classify ──────────────────────────────────────────────────────────────

    @Nested
    class Classify {

        @Test
        void returnsMalformedInput_whenTheDocumentCannotBeParsed() {
            // given
            var malformedDocument = problemRefusal(ErrorCode.DOCUMENT_MALFORMED);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(malformedDocument, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(buildRefusalWithItsTitle(SigningEngineFailure.MALFORMED_INPUT,
                            ErrorCode.DOCUMENT_MALFORMED));
        }

        @ParameterizedTest
        @EnumSource(value = ErrorCode.class,
                names = {"SIGNATURE_PLACEMENT_REJECTED", "DOCUMENT_SIGNING_FORBIDDEN", "SIGNATURE_NOT_FOUND"})
        void returnsInvalidInput_whenTheDocumentBreaksARule(ErrorCode documentRule) {
            // given
            var brokenRule = problemRefusal(documentRule);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(brokenRule, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(buildRefusalWithItsTitle(SigningEngineFailure.INVALID_INPUT, documentRule));
        }

        @Test
        void returnsMisconfigured_whenTheConnectorDoesNotSupportAParameter() {
            // given
            var unsupportedParameter = problemRefusal(ErrorCode.PARAMETER_UNSUPPORTED);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(unsupportedParameter, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(buildRefusalWithItsTitle(SigningEngineFailure.MISCONFIGURED,
                            ErrorCode.PARAMETER_UNSUPPORTED));
        }

        @Test
        void returnsMisconfigured_whenTheSignatureCannotHoldItsTimestampAtTheProfilesPlacement() {
            // given
            var placementRefusal = problemRefusal(ErrorCode.SIGNATURE_TIMESTAMP_PLACEMENT_REJECTED);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(placementRefusal, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(buildRefusalWithItsTitle(SigningEngineFailure.MISCONFIGURED,
                            ErrorCode.SIGNATURE_TIMESTAMP_PLACEMENT_REJECTED));
        }

        @Test
        void returnsInvalidInput_whenTheConnectorRejectsTheAttributes() {
            // given
            var rejectedAttributes = problemRefusal(ErrorCode.ATTRIBUTES_REJECTED);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(rejectedAttributes, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(buildRefusalWithItsTitle(SigningEngineFailure.INVALID_INPUT,
                            ErrorCode.ATTRIBUTES_REJECTED));
        }

        @Test
        void forwardsTheConnectorsCauses_whenTheConnectorRejectsTheAttributes() {
            // given
            var missingPlacement = new ProblemCauseDto("visibleSignature", "no placement mode is set");
            missingPlacement.setRule("required");
            missingPlacement.setFillableBy("visible_signature_placement");
            var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");
            var rejectedAttributes = problemRefusal(ErrorCode.ATTRIBUTES_REJECTED,
                    List.of(missingPlacement, blankText));

            // when
            Classification classification = ConnectorRefusalClassifier.classify(rejectedAttributes, UNCLASSIFIED);

            // then
            assertThat(classification.causes()).containsExactly(missingPlacement, blankText);
        }

        @Test
        void givesACauseTheErrorCodesTitle_whenTheConnectorGaveItNoReason() {
            // given
            var noReason = new ProblemCauseDto("google.protobuf.StringValue", null);
            var rejectedAttributes = problemRefusal(ErrorCode.ATTRIBUTES_REJECTED, List.of(noReason));

            // when
            Classification classification = ConnectorRefusalClassifier.classify(rejectedAttributes, UNCLASSIFIED);

            // then
            assertThat(classification.causes())
                    .containsExactly(new ProblemCauseDto(noReason.getName(), ErrorCode.ATTRIBUTES_REJECTED.getTitle()));
        }

        @Test
        void forwardsNoCauses_whenTheConnectorFailedOnItsOwnSide() {
            // given
            var connectorSideFailure = problemRefusal(ErrorCode.VALIDATION_FAILED,
                    List.of(new ProblemCauseDto("/csr", "must be provided")));

            // when
            Classification classification = ConnectorRefusalClassifier.classify(connectorSideFailure, UNCLASSIFIED);

            // then
            assertThat(classification.causes()).isEmpty();
        }

        @ParameterizedTest
        @MethodSource("refusalsWithoutACode")
        void returnsMisconfigured_whenA422CarriesNoCode(Exception refusalWithoutACode) {
            // given — a refusal without an errorCode

            // when
            Classification classification = ConnectorRefusalClassifier.classify(refusalWithoutACode, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(new Classification(SigningEngineFailure.MISCONFIGURED,
                            "Signing configuration is not supported."));
        }

        @ParameterizedTest
        @EnumSource(value = ErrorCode.class, names = {"VALIDATION_FAILED", "CONTEXT_MISMATCH"})
        void returnsConnectorFault_whenCoreSentABodyTheContractForbids(ErrorCode contractBreach) {
            // given
            var refusedBody = problemRefusal(contractBreach);

            // when
            Classification classification = ConnectorRefusalClassifier.classify(refusedBody, UNCLASSIFIED);

            // then
            assertThat(classification)
                    .isEqualTo(new Classification(SigningEngineFailure.CONNECTOR_FAULT, UNCLASSIFIED.clientMessage()));
        }

        @ParameterizedTest
        @MethodSource("failuresWithoutAClassifyingCode")
        void returnsTheUnclassifiedFailure_whenNothingSaysWhoseMistakeItWas(Exception failure) {
            // given — a failure outside the code table

            // when
            Classification classification = ConnectorRefusalClassifier.classify(failure, UNCLASSIFIED);

            // then
            assertThat(classification).isEqualTo(UNCLASSIFIED);
        }

        @Test
        void returnsTheUnclassifiedFailure_whenAResponseExceedsTheReadLimit() {
            // given
            var oversizedResponse = oversizedResponse();

            // when
            Classification classification = ConnectorRefusalClassifier.classify(oversizedResponse, UNCLASSIFIED);

            // then
            assertThat(classification).isEqualTo(UNCLASSIFIED);
        }

        @Test
        void summarisesByCount_whenTheCallerCanFixTheRefusal() {
            // given
            var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");
            var rejectedAttributes = problemRefusal(ErrorCode.ATTRIBUTES_REJECTED, List.of(blankText));

            // when
            String summary = ConnectorRefusalClassifier.classify(rejectedAttributes, UNCLASSIFIED).summary();

            // then
            assertThat(summary).isEqualTo("The connector refuses 1 attribute.");
        }

        @Test
        void keepsTheCodesTitle_whenAMisconfigurationNamesAnAttribute() {
            // given
            var unsupportedLevel = new ProblemCauseDto("signatureLevel", "PAdES-B-LTA is not supported");
            var unsupportedParameter = problemRefusal(ErrorCode.PARAMETER_UNSUPPORTED, List.of(unsupportedLevel));

            // when
            String summary = ConnectorRefusalClassifier.classify(unsupportedParameter, UNCLASSIFIED).summary();

            // then
            assertThat(summary).isEqualTo(ErrorCode.PARAMETER_UNSUPPORTED.getTitle());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Classification buildRefusalWithItsTitle(SigningEngineFailure failure, ErrorCode errorCode) {
            return new Classification(failure, errorCode.getTitle(),
                    List.of(new ProblemCauseDto(null, errorCode.getTitle())));
        }

        private static Stream<Named<Exception>> refusalsWithoutACode() {
            return Stream
                    .of(named("legacy 422 body", new ValidationException("Signature attribute is not supported")),
                            named("problem document without a code",
                                    problemRefusal(null, HttpStatus.UNPROCESSABLE_CONTENT.value())),
                            named("empty problem document",
                                    new ConnectorClientException(
                                            "Connector returned 422 with an empty application/problem+json body",
                                            HttpStatus.UNPROCESSABLE_CONTENT)));
        }

        private static Stream<Named<Exception>> failuresWithoutAClassifyingCode() {
            return Stream
                    .of(named("upstream error", problemRefusal(ErrorCode.UPSTREAM_ERROR)),
                            named("status outside HttpStatus without a code", problemRefusal(null, 499)),
                            named("400 without a body",
                                    new ConnectorClientException("Bad request", HttpStatus.BAD_REQUEST)),
                            named("body-less 2xx", new IllegalStateException("No response received from connector")));
        }
    }

    // ── ForwardedCauses ──────────────────────────────────────────────────────

    @Nested
    class ForwardedCauses {

        @Test
        void dropsANullCause_whenTheConnectorListsOneBesideAValidCause() {
            // given
            var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");
            var causesWithANull = new ArrayList<ProblemCauseDto>();
            causesWithANull.add(null);
            causesWithANull.add(blankText);
            var problem = ProblemDetailExtended.fromErrorCode(ErrorCode.ATTRIBUTES_REJECTED, null, null, null);
            problem.setCauses(causesWithANull);

            // when
            List<ProblemCauseDto> causes = ConnectorRefusalClassifier.forwardedCauses(problem);

            // then
            assertThat(causes).containsExactly(blankText);
        }

        @Test
        void forwardsACauseWithoutAName_whenTheConnectorGivesABlankName() {
            // given
            var blankName = new ProblemCauseDto(" ", "signatureText is blank");
            var problem = ProblemDetailExtended.fromErrorCode(ErrorCode.ATTRIBUTES_REJECTED, null, null, null);
            problem.setCauses(List.of(blankName));

            // when
            List<ProblemCauseDto> causes = ConnectorRefusalClassifier.forwardedCauses(problem);

            // then
            assertThat(causes).containsExactly(new ProblemCauseDto(null, blankName.getReason()));
        }

        @Test
        void givesACauseCoresFallbackReason_whenTheProblemCarriesNoCode() {
            // given
            var problem = new ProblemDetailExtended();
            problem.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
            problem.setTitle("connector's own title");
            problem.setCauses(List.of(new ProblemCauseDto("signatureText", " ")));

            // when
            List<ProblemCauseDto> causes = ConnectorRefusalClassifier.forwardedCauses(problem);

            // then
            assertThat(causes).containsExactly(new ProblemCauseDto("signatureText", "The connector gave no reason."));
        }

        @Test
        void forwardsOneNamelessCauseWithTheCodesTitle_whenTheConnectorNamesNoCause() {
            // given
            var withoutCauses = problemRefusal(ErrorCode.PARAMETER_UNSUPPORTED,
                    HttpStatus.UNPROCESSABLE_CONTENT.value());

            // when
            List<ProblemCauseDto> causes = ConnectorRefusalClassifier.forwardedCauses(withoutCauses.getProblemDetail());

            // then
            assertThat(causes).containsExactly(new ProblemCauseDto(null, ErrorCode.PARAMETER_UNSUPPORTED.getTitle()));
        }

        @Test
        void forwardsOneNamelessCoreCause_whenTheConnectorRefusesCoresOwnRequest() {
            // given
            var refusedRequest = problemRefusal(ErrorCode.VALIDATION_FAILED,
                    List.of(new ProblemCauseDto("/formattingAttributes/0/content", "must be provided")));

            // when
            List<ProblemCauseDto> causes = ConnectorRefusalClassifier
                    .forwardedCauses(refusedRequest.getProblemDetail());

            // then
            assertThat(causes)
                    .containsExactly(new ProblemCauseDto(null, "The connector refused the request Core built for it."));
        }
    }

    // ── SummaryOf ────────────────────────────────────────────────────────────

    @Nested
    class SummaryOf {

        @Test
        void countsEachRefusedAttributeOnce_whenOneBreaksTwoRules() {
            // given
            var noText = new ProblemCauseDto("visibleSignature", "neither text nor image is set");
            var noPlacement = new ProblemCauseDto("visibleSignature", "no placement mode is set");
            var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");

            // when
            String summary = ConnectorRefusalClassifier.summaryOf(List.of(noText, noPlacement, blankText), "unused");

            // then
            assertThat(summary).isEqualTo("The connector refuses 2 attributes.");
        }

        @Test
        void keepsTheFallback_whenNoCauseNamesAnAttribute() {
            // given
            var nameless = new ProblemCauseDto(null, ErrorCode.PARAMETER_UNSUPPORTED.getTitle());

            // when
            String summary = ConnectorRefusalClassifier
                    .summaryOf(List.of(nameless), ErrorCode.PARAMETER_UNSUPPORTED.getTitle());

            // then
            assertThat(summary).isEqualTo(ErrorCode.PARAMETER_UNSUPPORTED.getTitle());
        }
    }

    // ── ClassifyDocumentCall ──────────────────────────────────────────────────

    @Nested
    class ClassifyDocumentCall {

        @Test
        void returnsInvalidInputNamingTheLimit_whenTheResponseExceedsTheReadLimit() {
            // given
            var oversizedResponse = oversizedResponse();

            // when
            Classification classification = ConnectorRefusalClassifier
                    .classifyDocumentCall(oversizedResponse, READ_LIMIT, UNCLASSIFIED);

            // then
            assertThat(classification.failure()).isEqualTo(SigningEngineFailure.INVALID_INPUT);
            assertThat(classification.clientMessage()).contains("16MB");
        }

        @Test
        void classifiesARefusalByItsCode_whenTheResponseFitsTheReadLimit() {
            // given
            var malformedDocument = problemRefusal(ErrorCode.DOCUMENT_MALFORMED);

            // when
            Classification classification = ConnectorRefusalClassifier
                    .classifyDocumentCall(malformedDocument, READ_LIMIT, UNCLASSIFIED);

            // then
            assertThat(classification.failure()).isEqualTo(SigningEngineFailure.MALFORMED_INPUT);
        }
    }
}
