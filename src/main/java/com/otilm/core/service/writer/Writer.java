package com.otilm.core.service.writer;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Marks a bean whose methods each write one atomic unit, joining the caller's transaction or opening one unless the
 * method's own {@code @Transactional} says otherwise. Its orchestrator makes every external call before or after the
 * unit, so a writer depends only on stores, repositories and pure helpers.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Component
@Transactional
public @interface Writer {
}
