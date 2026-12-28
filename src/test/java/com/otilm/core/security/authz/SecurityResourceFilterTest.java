package com.otilm.core.security.authz;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityResourceFilterTest {

    private static final UUID LISTED = UUID.randomUUID();
    private static final UUID UNLISTED = UUID.randomUUID();

    @Test
    void allowsOnlyListedObjects_whenOnlySpecificObjectsAreAllowed() {
        // given
        SecurityResourceFilter filter = new SecurityResourceFilter(List.of(LISTED.toString()), List.of(), true);

        // then
        assertThat(filter.allowsObject(LISTED)).isTrue();
        assertThat(filter.allowsObject(UNLISTED)).isFalse();
    }

    @Test
    void allowsAllButForbiddenObjects_whenObjectsAreForbidden() {
        // given
        SecurityResourceFilter filter = new SecurityResourceFilter(List.of(), List.of(LISTED.toString()), false);

        // then
        assertThat(filter.allowsObject(LISTED)).isFalse();
        assertThat(filter.allowsObject(UNLISTED)).isTrue();
    }
}
