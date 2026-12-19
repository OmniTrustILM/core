package com.otilm.core.aop;

import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.service.store.Store;
import com.otilm.core.service.writer.Writer;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanBuilder;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Scope;
import java.lang.reflect.Method;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.aop.aspectj.annotation.AspectJProxyFactory;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The aspect records every traced method parameter's value into a span attribute, so a parameter carrying a secret must
 * be masked. This locks in that a {@link Sensitive} parameter is recorded as {@code ***} while an ordinary parameter
 * keeps its value.
 */
class TracingAspectTest {

    // Invoked only reflectively as the traced-method fixture (the aspect reads its parameter names and
    // annotations); the body uses both parameters so static analysis does not flag them as unused.
    @SuppressWarnings("unused")
    private String sampleMethod(@Sensitive String secret, String visible) {
        return visible + secret;
    }

    @Test
    void sensitiveParameterIsMaskedInSpanAttributes() throws Throwable {
        Span span = mock(Span.class);
        SpanBuilder builder = mock(SpanBuilder.class);
        when(builder.setSpanKind(Mockito.any())).thenReturn(builder);
        when(builder.startSpan()).thenReturn(span);
        when(span.makeCurrent()).thenReturn(mock(Scope.class));
        Tracer tracer = mock(Tracer.class);
        when(tracer.spanBuilder(anyString())).thenReturn(builder);
        OpenTelemetry openTelemetry = mock(OpenTelemetry.class);
        when(openTelemetry.getTracer("application")).thenReturn(tracer);

        Method method = getClass().getDeclaredMethod("sampleMethod", String.class, String.class);
        MethodSignature signature = mock(MethodSignature.class);
        when(signature.getMethod()).thenReturn(method);
        when(signature.getParameterNames()).thenReturn(new String[]{"secret", "visible"});
        ProceedingJoinPoint joinPoint = mock(ProceedingJoinPoint.class);
        when(joinPoint.getSignature()).thenReturn(signature);
        when(joinPoint.getArgs()).thenReturn(new Object[]{"topSecret", "visibleValue"});
        when(joinPoint.proceed()).thenReturn("result");

        Object result = new TracingAspect(openTelemetry).traceMethod(joinPoint);

        assertEquals("result", result);
        verify(span).setAttribute("function.param.secret", "***");
        verify(span).setAttribute("function.param.visible", "visibleValue");
    }

    @Test
    void masksTheSensitiveArgument_whenAWriterMethodIsTraced() {
        // given
        Span span = mockSpan();
        Tracer tracer = tracerStartingSpan(span);
        AWriter writer = proxiedThroughTheAspect(new AWriter(), tracer);
        String writtenSecret = "topSecret";

        // when
        writer.write(writtenSecret, "visibleValue");

        // then
        verify(tracer).spanBuilder("AWriter.write");
        verify(span).setAttribute("function.param.secret", "***");
        verify(span).setAttribute("function.param.visible", "visibleValue");
    }

    @Test
    void tracesTheMethod_whenItsClassIsAStore() {
        // given
        Span span = mockSpan();
        Tracer tracer = tracerStartingSpan(span);
        AStore store = proxiedThroughTheAspect(new AStore(), tracer);

        // when
        store.step();

        // then
        verify(tracer).spanBuilder("AStore.step");
        verify(span).end();
    }

    @Test
    void recordsNoExceptionEvent_whenAMethodWithASensitiveArgumentThrows() {
        // given
        Span span = mockSpan();
        AWriter writer = proxiedThroughTheAspect(new AWriter(), tracerStartingSpan(span));
        String quotedSecret = "topSecret";

        // when
        ThrowingCallable failingWrite = () -> writer.failQuoting(quotedSecret);

        // then
        assertThatThrownBy(failingWrite).isInstanceOf(IllegalStateException.class).hasMessageContaining(quotedSecret);
        verify(span).setStatus(StatusCode.ERROR, IllegalStateException.class.getName());
        verify(span, never()).recordException(any());
    }

    @Test
    void recordsTheException_whenAMethodWithoutSensitiveArgumentsThrows() {
        // given
        Span span = mockSpan();
        AStore store = proxiedThroughTheAspect(new AStore(), tracerStartingSpan(span));

        // when
        ThrowingCallable failingStep = store::fail;

        // then
        assertThatThrownBy(failingStep).isInstanceOf(IllegalStateException.class);
        verify(span).recordException(any(IllegalStateException.class));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Span mockSpan() {
        Span span = mock(Span.class);
        Scope scope = mock(Scope.class);
        when(span.makeCurrent()).thenReturn(scope);
        return span;
    }

    private static Tracer tracerStartingSpan(Span span) {
        SpanBuilder builder = mock(SpanBuilder.class);
        when(builder.setSpanKind(Mockito.any())).thenReturn(builder);
        when(builder.startSpan()).thenReturn(span);
        Tracer tracer = mock(Tracer.class);
        when(tracer.spanBuilder(anyString())).thenReturn(builder);
        return tracer;
    }

    private static <T> T proxiedThroughTheAspect(T target, Tracer tracer) {
        OpenTelemetry openTelemetry = mock(OpenTelemetry.class);
        when(openTelemetry.getTracer("application")).thenReturn(tracer);
        AspectJProxyFactory proxyFactory = new AspectJProxyFactory(target);
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAspect(new TracingAspect(openTelemetry));
        return proxyFactory.getProxy();
    }

    // Inner classes, so component scanning in the Spring tests passes over them.
    @Writer
    class AWriter {

        public String write(@Sensitive String secret, String visible) {
            return visible + secret;
        }

        public void failQuoting(@Sensitive String secret) {
            throw new IllegalStateException("Failing row contains " + secret);
        }
    }

    @Store
    class AStore {

        public void step() {
            // the test observes only the span around this call
        }

        public void fail() {
            throw new IllegalStateException("Step failed");
        }
    }
}
