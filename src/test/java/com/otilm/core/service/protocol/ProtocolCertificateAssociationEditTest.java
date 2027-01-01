package com.otilm.core.service.protocol;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.core.protocol.ProtocolCertificateAssociationsRequestDto;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import java.util.List;
import java.util.UUID;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;

class ProtocolCertificateAssociationEditTest {

    private static final UnaryOperator<List<RequestAttribute>> NONE_HIDDEN = stored -> List.of();

    @Test
    void returnsNull_whenNothingIsRequestedAndNothingIsHidden() {
        // given
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setOwnerUuid(UUID.randomUUID());

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit.apply(stored, null, NONE_HIDDEN);

        // then
        assertThat(edited).isNull();
    }

    @Test
    void replacesStoredAssociationsWithTheRequestedOnes() {
        // given
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setOwnerUuid(UUID.randomUUID());
        stored.setCustomAttributes(List.of(createAttribute("replaced")));
        var requestedOwner = UUID.randomUUID();
        RequestAttribute requestedAttribute = createAttribute("requested");
        ProtocolCertificateAssociationsRequestDto requested = new ProtocolCertificateAssociationsRequestDto();
        requested.setOwnerUuid(requestedOwner);
        requested.setCustomAttributes(List.of(requestedAttribute));

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit
                .apply(stored, requested, NONE_HIDDEN);

        // then
        assertThat(edited).isSameAs(stored);
        assertThat(edited.getOwnerUuid()).isEqualTo(requestedOwner);
        assertThat(edited.getCustomAttributes()).containsExactly(requestedAttribute);
    }

    @Test
    void keepsHiddenAttributesNextToTheRequestedOnes() {
        // given
        RequestAttribute hiddenFromTheCaller = createAttribute("hidden");
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setCustomAttributes(List.of(hiddenFromTheCaller));
        RequestAttribute requestedAttribute = createAttribute("requested");
        ProtocolCertificateAssociationsRequestDto requested = new ProtocolCertificateAssociationsRequestDto();
        requested.setCustomAttributes(List.of(requestedAttribute));

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit
                .apply(stored, requested, storedAttributes -> storedAttributes);

        // then
        assertThat(edited.getCustomAttributes()).containsExactly(requestedAttribute, hiddenFromTheCaller);
    }

    @Test
    void storesHiddenAttributeOnce_whenTheRequestCarriesItToo() {
        // given
        UUID attributeUuid = UUID.randomUUID();
        RequestAttribute hiddenFromTheCaller = aCustomAttribute()
                .withUuid(attributeUuid)
                .withName("hidden")
                .withStringContent("stored")
                .build();
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setCustomAttributes(List.of(hiddenFromTheCaller));
        RequestAttribute staleCopy = aCustomAttribute()
                .withUuid(attributeUuid)
                .withName("hidden")
                .withStringContent("sent")
                .build();
        ProtocolCertificateAssociationsRequestDto requested = new ProtocolCertificateAssociationsRequestDto();
        requested.setCustomAttributes(List.of(staleCopy));

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit
                .apply(stored, requested, storedAttributes -> storedAttributes);

        // then
        assertThat(edited.getCustomAttributes()).containsExactly(hiddenFromTheCaller);
    }

    @Test
    void keepsRequestedAttribute_whenItOnlySharesTheUuidOfAHiddenOne() {
        // given
        UUID sharedUuid = UUID.randomUUID();
        RequestAttribute hiddenFromTheCaller = aCustomAttribute().withUuid(sharedUuid).withName("hidden").build();
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setCustomAttributes(List.of(hiddenFromTheCaller));
        RequestAttribute requestedTwin = aCustomAttribute().withUuid(sharedUuid).withName("twin").build();
        ProtocolCertificateAssociationsRequestDto requested = new ProtocolCertificateAssociationsRequestDto();
        requested.setCustomAttributes(List.of(requestedTwin));

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit
                .apply(stored, requested, storedAttributes -> List.of(hiddenFromTheCaller));

        // then
        assertThat(edited.getCustomAttributes()).containsExactly(requestedTwin, hiddenFromTheCaller);
    }

    @Test
    void keepsHiddenAttributes_whenNothingIsRequested() {
        // given
        RequestAttribute hiddenFromTheCaller = createAttribute("hidden");
        ProtocolCertificateAssociations stored = new ProtocolCertificateAssociations();
        stored.setOwnerUuid(UUID.randomUUID());
        stored.setCustomAttributes(List.of(hiddenFromTheCaller));

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit
                .apply(stored, null, storedAttributes -> storedAttributes);

        // then
        assertThat(edited.getOwnerUuid()).isNull();
        assertThat(edited.getCustomAttributes()).containsExactly(hiddenFromTheCaller);
    }

    @Test
    void createsAssociations_whenProfileHadNone() {
        // given
        var requestedOwner = UUID.randomUUID();
        ProtocolCertificateAssociationsRequestDto requested = new ProtocolCertificateAssociationsRequestDto();
        requested.setOwnerUuid(requestedOwner);

        // when
        ProtocolCertificateAssociations edited = ProtocolCertificateAssociationEdit.apply(null, requested, NONE_HIDDEN);

        // then
        assertThat(edited.getOwnerUuid()).isEqualTo(requestedOwner);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static RequestAttribute createAttribute(String name) {
        return aCustomAttribute().withUuid(UUID.randomUUID()).withName(name).build();
    }
}
