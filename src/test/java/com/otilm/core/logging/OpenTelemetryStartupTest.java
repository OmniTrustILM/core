package com.otilm.core.logging;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.instrumentation.spring.autoconfigure.OpenTelemetryAutoConfiguration;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;

class OpenTelemetryStartupTest {

    @Test
    void startsSdk_whenDeclarativeConfigurationIsEnabled() {
        try (var context = new AnnotationConfigApplicationContext()) {
            // given
            var declarativeConfig = TestPropertyValues
                    .of("otel.file_format=1.2", "otel.disabled=false", "otel.sdk.disabled=true");
            declarativeConfig.applyTo(context);
            context.register(OpenTelemetryAutoConfiguration.class);

            // when
            context.refresh();
            OpenTelemetry telemetry = context.getBean(OpenTelemetry.class);

            // then
            assertThat(telemetry).isInstanceOf(OpenTelemetrySdk.class);
        }
    }
}
