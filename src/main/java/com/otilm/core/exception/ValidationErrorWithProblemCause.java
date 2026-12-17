package com.otilm.core.exception;

import com.otilm.api.exception.ValidationError;
import com.otilm.api.model.common.error.ProblemCauseDto;

/**
 * A validation error carrying the cause a {@link com.otilm.api.model.common.error.ProblemDto} reports for it, such as a
 * refused attribute.
 */
public class ValidationErrorWithProblemCause extends ValidationError {

    private final ProblemCauseDto cause;

    /**
     * An error whose cause carries a bare reason. Its description, which an endpoint answering a list of strings
     * reports, puts the cause's name before that reason.
     */
    public ValidationErrorWithProblemCause(ProblemCauseDto cause) {
        this(describe(cause), cause);
    }

    private ValidationErrorWithProblemCause(String description, ProblemCauseDto cause) {
        super("{}", description);
        this.cause = cause;
    }

    /**
     * An error about {@code name}, an attribute or a field path, whose message already says what is refused, so the
     * cause's reason is that message.
     */
    public static ValidationErrorWithProblemCause naming(String name, String template, Object... arguments) {
        String description = ValidationError.create(template, arguments).getErrorDescription();
        return new ValidationErrorWithProblemCause(description, new ProblemCauseDto(name, description));
    }

    public ProblemCauseDto cause() {
        return cause;
    }

    private static String describe(ProblemCauseDto cause) {
        return cause.getName() == null ? cause.getReason() : cause.getName() + ": " + cause.getReason();
    }
}
