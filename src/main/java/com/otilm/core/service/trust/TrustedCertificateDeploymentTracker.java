package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificateApplyState;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.provisioning.ProvisioningApplyResponseDTO;
import com.otilm.core.provisioning.ProvisioningApplyStatusDTO;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.time.OffsetDateTime;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * The last platform deployment of the trusted certificates, kept with the sync record: recorded when Core's apply
 * starts one, then refreshed from the platform's apply status by each comparison and by the list's refresh of rows that
 * are mid-change. The platform's error text goes to the log, never to the sync record or the API.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TrustedCertificateDeploymentTracker {

    private final PlatformTrustManager platformTrustManager;
    private final TrustedCertificateWriter writer;

    public void started(ProvisioningApplyResponseDTO deployment, OffsetDateTime startedAt) {
        writer.recordApplyStarted(deployment.deploymentId(), startedAt);
    }

    /**
     * Reads the platform's apply status and records it. A platform that reports none, such as one without the apply
     * endpoint, or that cannot be read leaves the record as it is: neither is an error of the deployment. The first
     * time a deployment is seen failed, the warning names it and carries the platform's error text.
     */
    @OutsideTransaction
    public void refresh() {
        Optional<ProvisioningApplyStatusDTO> status;
        try {
            status = platformTrustManager.applyStatus();
        } catch (ProvisioningException e) {
            log.debug("Could not read the platform deployment of the trusted certificates", e);
            return;
        }
        status.ifPresent(this::record);
    }

    private void record(ProvisioningApplyStatusDTO status) {
        boolean newlyFailed = writer
                .recordLastApply(status.deploymentId(), stateOf(status.state()), status.startedAt(),
                        status.finishedAt());
        if (newlyFailed) {
            log
                    .warn("Platform deployment {} of the trusted certificates failed: {}", status.deploymentId(),
                            status.error());
        }
    }

    /** Provisioning's deployment states: deployed, failed, or still on its way through the others. */
    static TrustedCertificateApplyState stateOf(String platformState) {
        if ("Deployed".equals(platformState)) {
            return TrustedCertificateApplyState.SUCCEEDED;
        }
        if ("DeploymentFailed".equals(platformState) || "SystemError".equals(platformState)) {
            return TrustedCertificateApplyState.FAILED;
        }
        return TrustedCertificateApplyState.IN_PROGRESS;
    }
}
