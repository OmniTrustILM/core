package com.otilm.core.util;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

class NotificationFrequencyTest {

    private static final OffsetDateTime NOW = OffsetDateTime.of(2026, 12, 2, 10, 0, 5, 0, ZoneOffset.UTC);

    @ParameterizedTest(name = "{0} after the last send with frequency {1} -> due {2}")
    @MethodSource("elapsedTimesAroundTheFrequency")
    void returnsWhetherDue_whenElapsedTimeIsNearTheFrequency(Duration elapsed, Duration frequency, boolean due) {
        // given
        var lastSentAt = NOW.minus(elapsed);

        // when
        boolean result = NotificationFrequency.isDue(lastSentAt, NOW, frequency);

        // then
        assertThat(result).isEqualTo(due);
    }

    @Test
    void returnsDue_whenProfileHasNoFrequency() {
        // given
        Duration noFrequency = null;

        // when
        boolean result = NotificationFrequency.isDue(NOW, NOW, noFrequency);

        // then
        assertThat(result).isTrue();
    }

    @Test
    void returnsDue_whenNothingWasSentYet() {
        // given
        OffsetDateTime neverSent = null;

        // when
        boolean result = NotificationFrequency.isDue(neverSent, NOW, Duration.ofHours(1));

        // then
        assertThat(result).isTrue();
    }

    @Test
    void returnsBoundTheToleranceAfterNow_whenComputingQueryBound() {
        // given — the tolerance of the frequency rule

        // when
        OffsetDateTime dueBefore = NotificationFrequency.dueBefore(NOW);

        // then
        assertThat(dueBefore).isEqualTo(NOW.plus(NotificationFrequency.DUE_TOLERANCE));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> elapsedTimesAroundTheFrequency() {
        return Stream
                .of(arguments(Duration.ofMinutes(59).plusSeconds(58), Duration.ofHours(1), true),
                        arguments(Duration.ofHours(1), Duration.ofHours(1), true),
                        arguments(Duration.ofMinutes(45), Duration.ofHours(1), true),
                        arguments(Duration.ofMinutes(44), Duration.ofHours(1), false),
                        arguments(Duration.ofHours(23).plusMinutes(59), Duration.ofDays(1), true),
                        arguments(Duration.ofHours(23).plusMinutes(45), Duration.ofDays(1), true),
                        arguments(Duration.ofHours(23).plusMinutes(44), Duration.ofDays(1), false));
    }
}
