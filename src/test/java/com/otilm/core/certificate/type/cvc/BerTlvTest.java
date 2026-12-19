package com.otilm.core.certificate.type.cvc;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BerTlvTest {

    @Test
    void readsTheValue_whenTheLengthIsInTheShortForm() {
        // given
        byte[] content = {0x42, 0x02, 0x41, 0x42};

        // when
        BerTlv object = BerTlv.readSingle(content);

        // then
        assertThat(object.value()).containsExactly(0x41, 0x42);
    }

    @Test
    void readsTheValue_whenTheLengthNeedsOneLengthOctet() {
        // given
        byte[] content = new byte[3 + 128];
        content[0] = 0x42;
        content[1] = (byte) 0x81;
        content[2] = (byte) 0x80;

        // when
        BerTlv object = BerTlv.readSingle(content);

        // then
        assertThat(object.value()).hasSize(128);
    }

    @Test
    void refusesTheLength_whenItCouldBeInTheShortForm() {
        // given
        byte[] content = {0x42, (byte) 0x81, 0x01, 0x41};

        // when
        ThrowingCallable reading = () -> BerTlv.readSingle(content);

        // then
        assertThatThrownBy(reading).isInstanceOf(CvcFormatException.class).hasMessageContaining("shortest");
    }

    @Test
    void refusesTheLength_whenTwoLengthOctetsHoldWhatOneWould() {
        // given
        byte[] content = new byte[4 + 200];
        content[0] = 0x42;
        content[1] = (byte) 0x82;
        content[3] = (byte) 200;

        // when
        ThrowingCallable reading = () -> BerTlv.readSingle(content);

        // then
        assertThatThrownBy(reading).isInstanceOf(CvcFormatException.class).hasMessageContaining("shortest");
    }

    @Test
    void refusesTheLength_whenItNeedsThreeLengthOctets() {
        // given
        byte[] content = {0x42, (byte) 0x83, 0x01, 0x00, 0x00};

        // when
        ThrowingCallable reading = () -> BerTlv.readSingle(content);

        // then
        assertThatThrownBy(reading).isInstanceOf(CvcFormatException.class).hasMessageContaining("malformed");
    }
}
