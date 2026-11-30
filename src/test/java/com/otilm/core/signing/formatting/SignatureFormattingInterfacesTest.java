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
        ConnectorInterfaceInfo info = info(ConnectorInterface.SIGNATURE_FORMATTING, "v2", FeatureFlag.CONTENT_SIGNING);

        // when / then
        assertThat(SignatureFormattingInterfaces.servesContentSigning(info)).isTrue();
    }

    @Test
    void refusesContentSigning_whenSignatureFormattingIsV1() {
        // given
        ConnectorInterfaceInfo info = info(ConnectorInterface.SIGNATURE_FORMATTING, "v1", FeatureFlag.CONTENT_SIGNING);

        // when / then
        assertThat(SignatureFormattingInterfaces.servesContentSigning(info)).isFalse();
    }

    @Test
    void refusesContentSigning_whenTheFeatureIsAbsent() {
        // given
        ConnectorInterfaceInfo info = info(ConnectorInterface.SIGNATURE_FORMATTING, "v2");

        // when / then
        assertThat(SignatureFormattingInterfaces.servesContentSigning(info)).isFalse();
    }

    @Test
    void refusesContentSigning_whenTheInterfaceHasNoCode() {
        // given
        ConnectorInterfaceInfo info = info(null, "v2", FeatureFlag.CONTENT_SIGNING);

        // when / then
        assertThat(SignatureFormattingInterfaces.servesContentSigning(info)).isFalse();
    }

    @Test
    void servesTimestamping_whenSignatureFormattingV1AdvertisesTheFeature() {
        // given
        ConnectorInterfaceEntity entity = entity("v1", FeatureFlag.TIMESTAMPING);

        // when / then
        assertThat(SignatureFormattingInterfaces.serves(entity, FeatureFlag.TIMESTAMPING)).isTrue();
    }

    @Test
    void refusesTimestamping_whenSignatureFormattingIsV2() {
        // given
        ConnectorInterfaceEntity entity = entity("v2", FeatureFlag.TIMESTAMPING);

        // when / then
        assertThat(SignatureFormattingInterfaces.serves(entity, FeatureFlag.TIMESTAMPING)).isFalse();
    }

    @Test
    void servesContentSigning_whenAStoredSignatureFormattingV2InterfaceAdvertisesTheFeature() {
        // given
        ConnectorInterfaceEntity entity = entity("v2", FeatureFlag.CONTENT_SIGNING);

        // when / then
        assertThat(SignatureFormattingInterfaces.serves(entity, FeatureFlag.CONTENT_SIGNING)).isTrue();
    }

    @Test
    void throwsIllegalArgument_whenTheFlagNamesNoSigningWorkflow() {
        // given
        ConnectorInterfaceEntity entity = entity("v2", FeatureFlag.STATELESS);

        // when
        ThrowingCallable serves = () -> SignatureFormattingInterfaces.serves(entity, FeatureFlag.STATELESS);

        // then
        assertThatThrownBy(serves).isInstanceOf(IllegalArgumentException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ConnectorInterfaceInfo info(ConnectorInterface code, String version, FeatureFlag... features) {
        return new ConnectorInterfaceInfo(code, version, List.of(features));
    }

    private static ConnectorInterfaceEntity entity(String version, FeatureFlag... features) {
        ConnectorInterfaceEntity entity = new ConnectorInterfaceEntity();
        entity.setInterfaceCode(ConnectorInterface.SIGNATURE_FORMATTING);
        entity.setVersion(version);
        entity.setFeatures(List.of(features));
        return entity;
    }
}
