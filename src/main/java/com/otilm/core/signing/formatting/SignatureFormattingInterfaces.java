package com.otilm.core.signing.formatting;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorInterfaceInfo;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Matches a connector's {@code signatureFormatting} interface to a signing workflow. Each workflow has its own feature
 * flag and interface version.
 */
public final class SignatureFormattingInterfaces {

    private static final String CONTENT_SIGNING_VERSION = "v2";
    private static final String TIMESTAMPING_VERSION = "v1";
    private static final Set<FeatureFlag> SIGNING_WORKFLOWS = EnumSet
            .of(FeatureFlag.CONTENT_SIGNING, FeatureFlag.TIMESTAMPING);

    private SignatureFormattingInterfaces() {
    }

    public static boolean servesContentSigning(ConnectorInterfaceInfo info) {
        return serves(info.getCode(), info.getVersion(), info.getFeatures(), FeatureFlag.CONTENT_SIGNING);
    }

    public static boolean serves(ConnectorInterfaceEntity entity, FeatureFlag workflow) {
        return serves(entity.getInterfaceCode(), entity.getVersion(), entity.getFeatures(), workflow);
    }

    private static boolean serves(ConnectorInterface code, String version, List<FeatureFlag> features,
            FeatureFlag workflow) {
        return code == ConnectorInterface.SIGNATURE_FORMATTING && interfaceVersionOf(workflow).equals(version)
                && features != null && features.contains(workflow);
    }

    /**
     * Refuses a {@code signatureFormatting} entry that advertises a signing workflow on another interface version. Core
     * would store the flag and then refuse every profile on that connector.
     */
    public static void requireWorkflowsOnTheirVersion(ConnectorInterfaceInfo info) {
        if (info.getCode() != ConnectorInterface.SIGNATURE_FORMATTING || info.getFeatures() == null) {
            return;
        }
        info
                .getFeatures()
                .stream()
                .filter(SIGNING_WORKFLOWS::contains)
                .filter(workflow -> !interfaceVersionOf(workflow).equals(info.getVersion()))
                .findFirst()
                .ifPresent(workflow -> {
                    throw new ValidationException(
                            "Connector advertises the '%s' feature on signatureFormatting %s; that workflow requires signatureFormatting %s"
                                    .formatted(workflow.getCode(), info.getVersion(), interfaceVersionOf(workflow)));
                });
    }

    /**
     * Refuses a connector when none of its interfaces serves the workflow. The message names both the feature and the
     * interface version, since either one can fail the match.
     */
    public static void requireServes(Collection<ConnectorInterfaceEntity> interfaces, String connectorName,
            FeatureFlag workflow) {
        if (interfaces.stream().noneMatch(formatting -> serves(formatting, workflow))) {
            throw new ValidationException(
                    "Signature Formatting Provider '%s' does not serve the %s workflow, which requires the '%s' feature on signatureFormatting %s"
                            .formatted(connectorName, workflow.getLabel(), workflow.getCode(),
                                    interfaceVersionOf(workflow)));
        }
    }

    private static String interfaceVersionOf(FeatureFlag workflow) {
        return switch (workflow) {
            case CONTENT_SIGNING -> CONTENT_SIGNING_VERSION;
            case TIMESTAMPING -> TIMESTAMPING_VERSION;
            default -> throw new IllegalArgumentException("Expected a signing workflow feature flag, got " + workflow);
        };
    }
}
