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

        // when
        boolean listedAllowed = filter.allowsObject(LISTED);
        boolean unlistedAllowed = filter.allowsObject(UNLISTED);

        // then
        assertThat(listedAllowed).isTrue();
        assertThat(unlistedAllowed).isFalse();
    }

    @Test
    void allowsAllButForbiddenObjects_whenObjectsAreForbidden() {
        // given
        SecurityResourceFilter filter = new SecurityResourceFilter(List.of(), List.of(LISTED.toString()), false);

        // when
        boolean listedAllowed = filter.allowsObject(LISTED);
        boolean unlistedAllowed = filter.allowsObject(UNLISTED);

        // then
        assertThat(listedAllowed).isFalse();
        assertThat(unlistedAllowed).isTrue();
    }
}
