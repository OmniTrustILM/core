package com.otilm.core.attribute.engine;

import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.store.AttributeContentScope;
import com.otilm.core.service.store.AttributeWriteSet;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AttributeContentPreparerTest {

    private static final UUID DEFINITION = UUID.randomUUID();

    private final AttributeContentPreparer preparer = new AttributeContentPreparer(null, null, null);

    @Test
    void clearsTheScope_whenTheRequestHasNoDataAttributes() throws Exception {
        // given
        AttributeContentScope replaced = new AttributeContentScope.OfType(AttributeType.DATA);

        // when
        AttributeWriteSet writeSet = preparer.prepareData(UUID.randomUUID(), null, replaced);

        // then
        assertThat(writeSet).isEqualTo(new AttributeWriteSet(replaced, List.of()));
    }

    @Test
    void replacesNothing_whenTheCallerMayChangeNoCustomAttribute() {
        // given
        SecurityResourceFilter nothingAllowed = new SecurityResourceFilter(List.of(), List.of(), true);

        // when
        AttributeContentScope scope = AttributeContentPreparer.changeableCustomContent(nothingAllowed);

        // then
        assertThat(scope).isEqualTo(new AttributeContentScope.Nothing());
    }

    @Test
    void replacesNothing_whenAReadHasMarkedTheEmptyAllowList() {
        // given
        SecurityResourceFilter nothingAllowed = new SecurityResourceFilter(List.of(), List.of(), true);
        nothingAllowed.getAllowedObjects().add(null);

        // when
        AttributeContentScope scope = AttributeContentPreparer.changeableCustomContent(nothingAllowed);

        // then
        assertThat(scope).isEqualTo(new AttributeContentScope.Nothing());
    }

    @Test
    void replacesTheAllowedDefinitions_whenTheCallerMayChangeOnlyThose() {
        // given
        SecurityResourceFilter oneAllowed = new SecurityResourceFilter(List.of(DEFINITION.toString()), List.of(), true);

        // when
        AttributeContentScope scope = AttributeContentPreparer.changeableCustomContent(oneAllowed);

        // then
        assertThat(scope)
                .isEqualTo(new AttributeContentScope.OfDefinitionsAcrossAllVersions(AttributeType.CUSTOM,
                        List.of(DEFINITION)));
    }
}
