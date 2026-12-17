package com.otilm.core.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.core.api.ExceptionHandlingAdvice;
import com.otilm.core.exception.DanglingReferenceException;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.util.ApplicationMessageConverters;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

import static com.otilm.core.util.ConnectorFailureFixtures.CONNECTOR_DETAIL;
import static com.otilm.core.util.ConnectorFailureFixtures.problemRefusal;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class ProblemDtoExceptionHandlingAdviceTest {

    private static final String MARKED_PATH = "/v1/signingProfiles/marked";
    private static final String VALIDATED_PATH = "/v1/signingProfiles/validated";
    private static final String VALIDATED_SET_PATH = "/v1/signingProfiles/validated-set";
    private static final String NO_BLANK_ENTRIES = "entries must not contain blank names";
    private static final String UNMARKED_PATH = "/v1/signingProfiles/unmarked";
    private static final String REFUSED = "The request was refused.";

    private final FailingSigningProfileController controller = new FailingSigningProfileController();
    private MockMvc mockMvc;

    @BeforeEach
    void buildMockMvc() {
        ExceptionHandlingAdvice globalAdvice = new ExceptionHandlingAdvice();
        mockMvc = MockMvcBuilders
                .standaloneSetup(controller)
                .setMessageConverters(ApplicationMessageConverters.get())
                .setControllerAdvice(globalAdvice, new ProblemDtoExceptionHandlingAdvice(globalAdvice))
                .build();
    }

    @Test
    void answersAProblemDocument_whenAMarkedMethodIsRefused() throws Exception {
        // given
        controller.failWith(new ValidationException("Signing Profile is disabled"));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(MediaType.parseMediaType(response.getContentType())).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
        assertThat(read(response, "$.detail")).isEqualTo("The Signing Profile has 1 problem.");
    }

    @Test
    void reportsEachValidationErrorAsANamelessCause_whenTheErrorsCarryNoCause() throws Exception {
        // given
        var disabled = "Signing Profile is disabled";
        var inactive = "ILM Native API is not active";
        controller
                .failWith(new ValidationException(
                        List.of(ValidationError.create(disabled), ValidationError.create(inactive))));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(read(response, "$.detail")).isEqualTo("The Signing Profile has 2 problems.");
        assertThat(extractCauses(response)).containsExactly(Map.of("reason", disabled), Map.of("reason", inactive));
    }

    @Test
    void reportsTheErrorsCause_whenAValidationErrorCarriesOne() throws Exception {
        // given
        var missingFont = new ProblemCauseDto("visibleSignature", "no font is set");
        missingFont.setRule("required");
        missingFont.setFillableBy("visible_signature_font");
        controller.failWith(new ValidationException(new ValidationErrorWithProblemCause(missingFont)));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(extractCauses(response))
                .containsExactly(Map
                        .of("name", missingFont.getName(), "reason", missingFont.getReason(), "rule",
                                missingFont.getRule(), "fillableBy", missingFont.getFillableBy()));
    }

    @Test
    void givesTheCauseCoresReason_whenAValidationErrorHasNoDescription() throws Exception {
        // given
        controller.failWith(new ValidationException(List.of(ValidationError.create(null))));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(extractCauses(response)).containsExactly(Map.of("reason", REFUSED));
    }

    @Test
    void namesTheFieldPath_whenTheBodyBreaksAFieldRule() throws Exception {
        // given
        var causeWithoutReason = "{\"name\": \"font\"}";

        // when
        MockHttpServletResponse response = mockMvc
                .perform(post(VALIDATED_PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .accept(MediaType.APPLICATION_JSON)
                        .content(causeWithoutReason))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(extractCauses(response)).containsExactly(Map.of("name", "reason", "reason", "reason is required"));
    }

    @Test
    void namesTheSet_whenAnElementOfASetBreaksAFieldRule() throws Exception {
        // given
        var blankEntry = "{\"entries\": [\" \"]}";

        // when
        MockHttpServletResponse response = mockMvc
                .perform(post(VALIDATED_SET_PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .accept(MediaType.APPLICATION_JSON)
                        .content(blankEntry))
                .andReturn()
                .getResponse();

        // then
        assertThat(extractCauses(response)).containsExactly(Map.of("name", "entries", "reason", NO_BLANK_ENTRIES));
    }

    @Test
    void reportsANamelessCause_whenAReferencedObjectNoLongerExists() throws Exception {
        // given
        var dangling = "Timestamp source profile no longer exists";
        controller.failWith(new DanglingReferenceException(dangling));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(extractCauses(response)).containsExactly(Map.of("reason", dangling));
    }

    @Test
    void forwardsTheConnectorsCauses_whenTheConnectorRefusesWith422() throws Exception {
        // given
        var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");
        controller.failWith(problemRefusal(ErrorCode.ATTRIBUTES_REJECTED, List.of(blankText)));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(read(response, "$.detail")).isEqualTo("The connector refuses 1 attribute.");
        assertThat(extractCauses(response))
                .containsExactly(Map.of("name", blankText.getName(), "reason", blankText.getReason()));
        assertThat(response.getContentAsString()).doesNotContain(CONNECTOR_DETAIL);
    }

    @Test
    void reportsTheCodesTitleAsTheCause_whenTheConnectorRefusesWithoutCauses() throws Exception {
        // given
        var withoutCauses = ErrorCode.PARAMETER_UNSUPPORTED;
        controller.failWith(problemRefusal(withoutCauses, HttpStatus.UNPROCESSABLE_CONTENT.value()));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(read(response, "$.detail")).isEqualTo("The connector refused the request.");
        assertThat(extractCauses(response)).containsExactly(Map.of("reason", withoutCauses.getTitle()));
    }

    @Test
    void reportsOneNamelessCause_whenTheConnectorRefusesCoresOwnRequest() throws Exception {
        // given
        var internalField = new ProblemCauseDto("/formattingAttributes/0/content", "must be provided");
        controller.failWith(problemRefusal(ErrorCode.VALIDATION_FAILED, List.of(internalField)));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(extractCauses(response))
                .containsExactly(Map.of("reason", "The connector refused the request Core built for it."));
    }

    @Test
    void answersAsTheGlobalAdvice_whenTheConnectorFailsWithAnotherStatus() throws Exception {
        // given
        controller.failWith(problemRefusal(ErrorCode.ATTRIBUTES_REJECTED, HttpStatus.INTERNAL_SERVER_ERROR.value()));

        // when
        MockHttpServletResponse response = postTo(MARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_GATEWAY.value());
        assertThat(read(response, "$.message")).contains(CONNECTOR_DETAIL);
    }

    @Test
    void answersAListOfStrings_whenAnUnmarkedMethodIsRefused() throws Exception {
        // given
        var disabled = "Signing Profile is disabled";
        controller.failWith(new ValidationException(disabled));

        // when
        MockHttpServletResponse response = postTo(UNMARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(JsonPath.<List<String>>read(response.getContentAsString(), "$")).containsExactly(disabled);
    }

    @Test
    void answersAsTheGlobalAdvice_whenAnUnmarkedMethodMeetsAConnectorRefusal() throws Exception {
        // given
        var blankText = new ProblemCauseDto("signatureText", "signatureText is blank");
        controller.failWith(problemRefusal(ErrorCode.ATTRIBUTES_REJECTED, List.of(blankText)));

        // when
        MockHttpServletResponse response = postTo(UNMARKED_PATH);

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(MediaType.parseMediaType(response.getContentType())).isEqualTo(MediaType.APPLICATION_JSON);
        assertThat(read(response, "$.message")).contains(CONNECTOR_DETAIL);
        assertThat(response.getContentAsString()).doesNotContain("causes");
    }

    @ParameterizedTest
    @MethodSource("endpointsAnsweringAProblemDocument")
    void carriesTheMark_whenTheEndpointAnswersAProblemDocument(Method endpoint) {
        // given — the controller method behind an endpoint documented to answer a problem document

        // when
        boolean marked = endpoint.isAnnotationPresent(AnswersProblemDto.class);

        // then
        assertThat(marked).isTrue();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private MockHttpServletResponse postTo(String path) throws Exception {
        return mockMvc.perform(post(path).accept(MediaType.APPLICATION_JSON)).andReturn().getResponse();
    }

    private static String read(MockHttpServletResponse response, String path) throws Exception {
        return JsonPath.read(response.getContentAsString(), path);
    }

    private static List<Map<String, Object>> extractCauses(MockHttpServletResponse response) throws Exception {
        return JsonPath.read(response.getContentAsString(), "$.causes");
    }

    private static Stream<Method> endpointsAnsweringAProblemDocument() {
        return Stream
                .of(NativeSigningControllerImpl.class.getMethods(), SigningProfileControllerImpl.class.getMethods())
                .flatMap(Stream::of)
                .filter(method -> method.getDeclaringClass() != Object.class)
                .filter(method -> List
                        .of("signDocument", "signRaw", "createSigningProfile", "updateSigningProfile")
                        .contains(method.getName()));
    }

    record Entries(Set<@NotBlank(message = NO_BLANK_ENTRIES) String> entries) {
    }

    /**
     * Signing Profile endpoints served by this test's standalone MockMvc. A subclass keeps the profile controller's
     * advice scope, and its mappings produce JSON as the contract's do.
     */
    static class FailingSigningProfileController extends SigningProfileControllerImpl {

        private Exception failure;

        FailingSigningProfileController() {
            super(null);
        }

        void failWith(Exception failure) {
            this.failure = failure;
        }

        @AnswersProblemDto
        @PostMapping(path = "/marked", produces = MediaType.APPLICATION_JSON_VALUE)
        public void failMarked() throws Exception {
            throw failure;
        }

        @AnswersProblemDto
        @PostMapping(path = "/validated", consumes = MediaType.APPLICATION_JSON_VALUE,
                produces = MediaType.APPLICATION_JSON_VALUE)
        public void validate(@Valid @RequestBody ProblemCauseDto cause) {
            // Bean validation refuses the body before this runs.
        }

        @AnswersProblemDto
        @PostMapping(path = "/validated-set", consumes = MediaType.APPLICATION_JSON_VALUE,
                produces = MediaType.APPLICATION_JSON_VALUE)
        public void validateSet(@Valid @RequestBody Entries entries) {
            // Bean validation refuses the body before this runs.
        }

        @PostMapping(path = "/unmarked", produces = MediaType.APPLICATION_JSON_VALUE)
        public void failUnmarked() throws Exception {
            throw failure;
        }
    }
}
