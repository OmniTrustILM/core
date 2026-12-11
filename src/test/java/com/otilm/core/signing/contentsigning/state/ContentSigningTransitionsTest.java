package com.otilm.core.signing.contentsigning.state;

import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.core.signing.engine.state.TransitionGuard;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class ContentSigningTransitionsTest {

    @ParameterizedTest
    @CsvSource({
            "DTBS_COMPUTED, SIGNATURE_ACQUIRED",
            "SIGNATURE_ACQUIRED, SIGNED",
            "SIGNED, SIG_TIMESTAMP_ACQUIRED",
            "SIG_TIMESTAMP_ACQUIRED, TIMESTAMPED"})
    void permitsTheTransition_whenItClimbsOneRung(ContentSigningCursor from, ContentSigningCursor to) {
        // given
        TransitionGuard<ContentSigningCursor> guard = ContentSigningTransitions.guard();

        // when
        boolean permitted = guard.canTransition(from, to);

        // then
        assertThat(permitted).isTrue();
    }

    @Test
    void refusesEveryTransition_whenStartingFromTimestamped() {
        // given
        TransitionGuard<ContentSigningCursor> guard = ContentSigningTransitions.guard();

        // when
        List<ContentSigningCursor> reachableFromTimestamped = Arrays
                .stream(ContentSigningCursor.values())
                .filter(to -> guard.canTransition(ContentSigningCursor.TIMESTAMPED, to))
                .toList();

        // then: TIMESTAMPED is the top of the ladder
        assertThat(reachableFromTimestamped).isEmpty();
    }

    @Test
    void guardRefusesASkippedRung() {
        // given
        TransitionGuard<ContentSigningCursor> guard = ContentSigningTransitions.guard();

        // when / then: skipping the signature acquisition would sign nothing
        assertThat(guard.canTransition(ContentSigningCursor.DTBS_COMPUTED, ContentSigningCursor.SIGNED)).isFalse();
        assertThat(guard.canTransition(ContentSigningCursor.SIGNED, ContentSigningCursor.TIMESTAMPED)).isFalse();
    }

    @Test
    void guardRefusesGoingBackwards() {
        // given
        TransitionGuard<ContentSigningCursor> guard = ContentSigningTransitions.guard();

        // when / then
        assertThat(guard.canTransition(ContentSigningCursor.SIGNED, ContentSigningCursor.DTBS_COMPUTED)).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"SIGNED, SIGNED", "TIMESTAMPED, TIMESTAMPED"})
    void returnsTheExitCursor_whenGivenASupportedLevel(SignatureLevel level, ContentSigningCursor expected) {
        // given — the content-signing ladder

        // when
        ContentSigningCursor exitCursor = ContentSigningTransitions.exitCursorFor(level);

        // then
        assertThat(exitCursor).isEqualTo(expected);
    }
}
