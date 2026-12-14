package com.otilm.core.api.web;

import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.error.ProblemDto;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/** Builds the 422 that answers a {@link AnswersProblemDto} method. */
final class ProblemDtoResponses {

    static final String REFUSED = "The request was refused.";

    private static final String ITEM_MESSAGE = "Item '%s': %s";

    private ProblemDtoResponses() {
    }

    /** A refusal of the whole request whose reason is also its only cause. */
    static ResponseEntity<ProblemDto> refusal(String reason) {
        return refusal(reason, List.of());
    }

    /** A refusal of the whole request. */
    static ResponseEntity<ProblemDto> refusal(String reason, List<ProblemCauseDto> causes) {
        return refusal(reason, null, causes);
    }

    /**
     * A refusal whose detail names the failing item, if any. A problem lists at least one cause, so a refusal without
     * causes reports its reason as a nameless cause.
     */
    static ResponseEntity<ProblemDto> refusal(String reason, String itemIdentifier, List<ProblemCauseDto> causes) {
        ProblemDto problem = new ProblemDto();
        problem.setDetail(namingTheItem(itemIdentifier, reason));
        problem.setItemIdentifier(itemIdentifier);
        problem.setCauses(causes.isEmpty() ? List.of(new ProblemCauseDto(null, reason)) : causes);
        return ResponseEntity.unprocessableContent().contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
    }

    /** The item's identifier is the caller's own. Naming it tells the caller which item of its batch failed. */
    static String namingTheItem(String itemIdentifier, String message) {
        return itemIdentifier == null ? message : ITEM_MESSAGE.formatted(itemIdentifier, message);
    }
}
