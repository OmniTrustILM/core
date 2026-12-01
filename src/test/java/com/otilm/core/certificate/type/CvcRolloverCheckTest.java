package com.otilm.core.certificate.type;

import com.otilm.api.exception.ValidationException;
import com.otilm.core.util.CvcMutatedFixtures;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

/** What the certificates that an authority returns for a CVCA rollover must hold before they are stored. */
class CvcRolloverCheckTest {

    private static final String OLD_CVCA = "rollover-old-cvca.cvc-der";
    private static final String NEW_CVCA = "rollover-new-cvca.cvc-der";
    private static final String LINK = "rollover-link.cvc-der";

    @Test
    void acceptsTheRollover_whenTheLinkAndTheNewCvcaFollowTheCurrentOne() {
        // when
        Throwable thrown = catchThrowable(() -> CvcRolloverCheck.require(read(OLD_CVCA), read(NEW_CVCA), read(LINK)));

        // then
        assertThat(thrown).isNull();
    }

    @Test
    void refusesTheRollover_whenTheLinkIsNotSignedWithTheKeyOfTheCurrentCvca() {
        // given
        byte[] damagedLink = CvcMutatedFixtures.certificateWithDamagedSignature(LINK);

        // when
        ThrowingCallable checking = () -> CvcRolloverCheck.require(read(OLD_CVCA), read(NEW_CVCA), damagedLink);

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("link certificate");
    }

    @Test
    void refusesTheRollover_whenTheNewCvcaHasTheKeyOfTheCurrentOne() {
        // when
        ThrowingCallable checking = () -> CvcRolloverCheck.require(read(OLD_CVCA), read(OLD_CVCA), read(LINK));

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("does not change");
    }

    @Test
    void refusesTheRollover_whenTheLinkAndTheNewCvcaCarryOtherKeys() {
        // when
        ThrowingCallable checking = () -> CvcRolloverCheck.require(read(OLD_CVCA), read("cvca.cvc-der"), read(LINK));

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("other keys");
    }

    @Test
    void refusesTheRollover_whenTheNewCvcaIsNotSignedWithItsOwnKey() {
        // given
        byte[] damagedNewCvca = CvcMutatedFixtures.certificateWithDamagedSignature(NEW_CVCA);

        // when
        ThrowingCallable checking = () -> CvcRolloverCheck.require(read(OLD_CVCA), damagedNewCvca, read(LINK));

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("its own key");
    }

    @Test
    void refusesTheRollover_whenACertificateIsNotOfACvca() {
        // when
        ThrowingCallable checking = () -> CvcRolloverCheck.require(read(OLD_CVCA), read("dv.cvc-der"), read(LINK));

        // then
        assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("of a CVCA");
    }
}
