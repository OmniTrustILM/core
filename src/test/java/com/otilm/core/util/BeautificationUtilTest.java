package com.otilm.core.util;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class BeautificationUtilTest {

    @Test
    void keepsTheNounSingular_whenTheCountIsOne() {
        // given
        var one = 1;

        // when
        String counted = BeautificationUtil.counted(one, "attribute");

        // then
        assertThat(counted).isEqualTo("1 attribute");
    }

    @Test
    void pluralisesTheNoun_whenTheCountIsNotOne() {
        // given
        var two = 2;

        // when
        String counted = BeautificationUtil.counted(two, "request attribute");

        // then
        assertThat(counted).isEqualTo("2 request attributes");
    }
}
