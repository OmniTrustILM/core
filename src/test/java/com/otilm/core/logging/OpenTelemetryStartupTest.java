package com.otilm.core.logging;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.instrumentation.spring.autoconfigure.OpenTelemetryAutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class OpenTelemetryStartupTest {

    @Test
    void startsSdk_whenDeclarativeConfigurationIsEnabled() {
        // given
        var runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OpenTelemetryAutoConfiguration.class))
                .withPropertyValues("otel.file_format=1.2", "otel.disabled=false");

        // when
        runner.run(context -> {
            // then
            assertThat(context).hasNotFailed().hasSingleBean(OpenTelemetry.class);
        });
    }
}
