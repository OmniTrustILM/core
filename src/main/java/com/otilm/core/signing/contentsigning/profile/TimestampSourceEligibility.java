package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningType;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.signing.record.SigningRecordFloor;
import com.otilm.core.signing.tsa.EffectiveTimestampPolicy;
import java.util.Optional;

/**
 * The rules a content-signing profile's timestamp source must meet to issue its timestamps. Core checks them when a
 * content-signing profile names a timestamp signing profile source, and again when that source is updated.
 */
public final class TimestampSourceEligibility {

    private TimestampSourceEligibility() {
    }

    /**
     * Checks the configuration only.
     *
     * @param version the profile's latest version
     * @return why the profile, as configured, cannot issue the timestamps, or empty when it can
     */
    public static Optional<String> violation(SigningProfileVersion version) {
        if (version.getWorkflowType() != SigningWorkflowType.TIMESTAMPING) {
            return Optional
                    .of("its workflow is %s, and only a TIMESTAMPING profile issues timestamps"
                            .formatted(version.getWorkflowType()));
        }
        if (version.getSigningScheme() != SigningScheme.MANAGED) {
            return Optional.of("it is not ILM-managed");
        }
        if (version.getManagedSigningType() != ManagedSigningType.STATIC_KEY) {
            return Optional
                    .of("its managed signing type is %s, and only %s resolves for issuance"
                            .formatted(version.getManagedSigningType(), ManagedSigningType.STATIC_KEY));
        }
        Optional<String> floorViolation = SigningRecordFloor
                .violation(version.isRecordingEnabled(), version.getPersistenceMode());
        if (floorViolation.isPresent()) {
            return Optional.of("it does not meet the signing-record floor: " + floorViolation.get());
        }
        if (EffectiveTimestampPolicy.usable(version.getDefaultPolicyId()).isEmpty()) {
            return Optional.of("it has no default policy ID, and content signing's timestamp requests name no policy");
        }
        return Optional.empty();
    }
}
