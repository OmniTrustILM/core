package com.otilm.core.signing.formatting;

import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorInterfaceInfo;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignatureFormattingInterfacesTest {

    @Test
    void servesContentSigning_whenSignatureFormattingV2AdvertisesTheFeature() {
        // given
        ConnectorInterfaceInfo info = createInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v2",
                FeatureFlag.CONTENT_SIGNING);

        // when
        boolean serves = SignatureFormattingInterfaces.servesContentSigning(info);

        // then
        assertThat(serves).isTrue();
    }

    @Test
    void refusesContentSigning_whenSignatureFormattingIsV1() {
        // given
        ConnectorInterfaceInfo info = createInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v1",
                FeatureFlag.CONTENT_SIGNING);

        // when
        boolean serves = SignatureFormattingInterfaces.servesContentSigning(info);

        // then
        assertThat(serves).isFalse();
    }

    @Test
    void refusesContentSigning_whenTheFeatureIsAbsent() {
        // given
        ConnectorInterfaceInfo info = createInterfaceInfo(ConnectorInterface.SIGNATURE_FORMATTING, "v2");

        // when
        boolean serves = SignatureFormattingInterfaces.servesContentSigning(info);

        // then
        assertThat(serves).isFalse();
    }

    @Test
    void refusesContentSigning_whenTheInterfaceHasNoCode() {
        // given
        ConnectorInterfaceInfo info = createInterfaceInfo(null, "v2", FeatureFlag.CONTENT_SIGNING);

        // when
        boolean serves = SignatureFormattingInterfaces.servesContentSigning(info);

        // then
        assertThat(serves).isFalse();
    }

    @Test
    void servesTimestamping_whenSignatureFormattingV1AdvertisesTheFeature() {
        // given
        ConnectorInterfaceEntity entity = createFormattingInterface("v1", FeatureFlag.TIMESTAMPING);

        // when
        boolean serves = SignatureFormattingInterfaces.serves(entity, FeatureFlag.TIMESTAMPING);

        // then
        assertThat(serves).isTrue();
    }

    @Test
    void refusesTimestamping_whenSignatureFormattingIsV2() {
        // given
        ConnectorInterfaceEntity entity = createFormattingInterface("v2", FeatureFlag.TIMESTAMPING);

        // when
        boolean serves = SignatureFormattingInterfaces.serves(entity, FeatureFlag.TIMESTAMPING);

        // then
        assertThat(serves).isFalse();
    }

    @Test
    void servesContentSigning_whenAStoredSignatureFormattingV2InterfaceAdvertisesTheFeature() {
        // given
        ConnectorInterfaceEntity entity = createFormattingInterface("v2", FeatureFlag.CONTENT_SIGNING);

        // when
        boolean serves = SignatureFormattingInterfaces.serves(entity, FeatureFlag.CONTENT_SIGNING);

        // then
        assertThat(serves).isTrue();
    }

    @Test
    void throwsIllegalArgument_whenTheFlagNamesNoSigningWorkflow() {
        // given
        ConnectorInterfaceEntity entity = createFormattingInterface("v2", FeatureFlag.STATELESS);

        // when
        ThrowingCallable serves = () -> SignatureFormattingInterfaces.serves(entity, FeatureFlag.STATELESS);

        // then
        assertThatThrownBy(serves).isInstanceOf(IllegalArgumentException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ConnectorInterfaceInfo createInterfaceInfo(ConnectorInterface code, String version,
            FeatureFlag... features) {
        return new ConnectorInterfaceInfo(code, version, List.of(features));
    }

    private static ConnectorInterfaceEntity createFormattingInterface(String version, FeatureFlag... features) {
        ConnectorInterfaceEntity entity = new ConnectorInterfaceEntity();
        entity.setInterfaceCode(ConnectorInterface.SIGNATURE_FORMATTING);
        entity.setVersion(version);
        entity.setFeatures(List.of(features));
        return entity;
    }
}
