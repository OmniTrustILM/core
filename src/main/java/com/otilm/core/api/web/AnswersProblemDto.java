package com.otilm.core.api.web;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a controller method whose 422 body is a {@link com.otilm.api.model.common.error.ProblemDto}, sent as
 * {@code application/problem+json}. {@link ProblemDtoExceptionHandlingAdvice} reads the mark only on the controllers it
 * lists, while other methods keep the global advice's 422 body.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface AnswersProblemDto {
}
