package com.otilm.core.exception;

import com.otilm.api.exception.ValidationError;
import com.otilm.api.model.common.error.ProblemCauseDto;

/**
 * A validation error carrying the cause a {@link com.otilm.api.model.common.error.ProblemDto} reports for it, such as a
 * refused attribute.
 */
public class ValidationErrorWithProblemCause extends ValidationError {

    private final ProblemCauseDto cause;

    /** The description joins the cause's name and reason for the log. */
    public ValidationErrorWithProblemCause(ProblemCauseDto cause) {
        this(describe(cause), cause);
    }

    private ValidationErrorWithProblemCause(String description, ProblemCauseDto cause) {
        super("{}", description);
        this.cause = cause;
    }

    /**
     * An error about the attribute {@code name}, whose cause's reason is the whole description. An endpoint answering a
     * list of strings reports that same text.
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
