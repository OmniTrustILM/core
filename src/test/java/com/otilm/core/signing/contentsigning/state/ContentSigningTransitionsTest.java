package com.otilm.core.signing.contentsigning.state;

import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.core.signing.engine.state.TransitionGuard;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ContentSigningTransitionsTest {

    @Test
    void guardPermitsEveryEdgeOfTheLadderInOrder() {
        // given
        TransitionGuard<ContentSigningCursor> guard = ContentSigningTransitions.guard();

        // when / then
        assertThat(guard.canTransition(ContentSigningCursor.DTBS_COMPUTED, ContentSigningCursor.SIGNATURE_ACQUIRED))
                .isTrue();
        assertThat(guard.canTransition(ContentSigningCursor.SIGNATURE_ACQUIRED, ContentSigningCursor.SIGNED)).isTrue();
        assertThat(guard.canTransition(ContentSigningCursor.SIGNED, ContentSigningCursor.SIG_TIMESTAMP_ACQUIRED))
                .isTrue();
        assertThat(guard.canTransition(ContentSigningCursor.SIG_TIMESTAMP_ACQUIRED, ContentSigningCursor.TIMESTAMPED))
                .isTrue();
    }

    @Test
    void refusesEveryTransition_fromTimestamped() {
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

    @Test
    void exitCursorNamesTheCursorThatCompletesEachLevel() {
        // when / then
        assertThat(ContentSigningTransitions.exitCursorFor(SignatureLevel.SIGNED))
                .isEqualTo(ContentSigningCursor.SIGNED);
        assertThat(ContentSigningTransitions.exitCursorFor(SignatureLevel.TIMESTAMPED))
                .isEqualTo(ContentSigningCursor.TIMESTAMPED);
    }
}
