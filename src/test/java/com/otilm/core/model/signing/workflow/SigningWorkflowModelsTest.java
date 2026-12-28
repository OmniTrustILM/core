package com.otilm.core.model.signing.workflow;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SigningWorkflowModelsTest {

    @Test
    void exposesItsTypeAndSettings_whenWorkflowIsDelegatedTimestamping() {
        // given
        var defaultPolicyId = "1.2.3";
        var allowedPolicyIds = List.of(defaultPolicyId, "1.2.4");
        var allowedDigestAlgorithms = List.of(DigestAlgorithm.SHA_256);

        // when
        DelegatedTimestampingWorkflow wf = new DelegatedTimestampingWorkflow(defaultPolicyId, allowedPolicyIds,
                allowedDigestAlgorithms, Boolean.TRUE);

        // then
        assertThat(wf.workflowType()).isEqualTo(SigningWorkflowType.TIMESTAMPING);
        assertThat(wf.defaultPolicyId()).isEqualTo(defaultPolicyId);
        assertThat(wf.allowedPolicyIds()).isEqualTo(allowedPolicyIds);
        assertThat(wf.allowedDigestAlgorithms()).isEqualTo(allowedDigestAlgorithms);
        assertThat(wf.validateTokenSignature()).isTrue();
        assertThat(wf).isInstanceOf(TimestampingWorkflow.class).isInstanceOf(SigningWorkflow.class);
    }

    @Test
    void reportsContentSigningTypeWithItsConnector_whenWorkflowIsManaged() {
        // given
        UUID connectorUuid = UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        List<RequestAttribute> attrs = List.of();

        // when
        ManagedContentSigningWorkflow wf = new ManagedContentSigningWorkflow(SigningWorkflowType.DOCUMENT_SIGNING,
                connectorUuid, attrs, null, null, null, CertificatePurposeRequirements.NONE, Set.of());

        // then
        assertThat(wf.workflowType()).isEqualTo(SigningWorkflowType.DOCUMENT_SIGNING);
        assertThat(wf.signatureFormattingConnectorUuid()).isEqualTo(connectorUuid);
        assertThat(wf.signatureFormattingConnectorAttributes()).isNotNull();
        assertThat(wf).isInstanceOf(ContentSigningWorkflow.class).isInstanceOf(SigningWorkflow.class);
    }

    @Test
    void reportsContentSigningType_whenWorkflowIsDelegated() {
        // given
        var workflowType = SigningWorkflowType.DOCUMENT_SIGNING;

        // when
        DelegatedContentSigningWorkflow wf = new DelegatedContentSigningWorkflow(workflowType);

        // then
        assertThat(wf.workflowType()).isEqualTo(workflowType);
        assertThat(wf).isInstanceOf(ContentSigningWorkflow.class).isInstanceOf(SigningWorkflow.class);
    }

    @Test
    void reportsRawSigningType_whenWorkflowIsManagedRaw() {
        // given
        var purpose = CertificatePurposeRequirements.NONE;

        // when
        ManagedRawSigningWorkflow wf = new ManagedRawSigningWorkflow(purpose);

        // then
        assertThat(wf.workflowType()).isEqualTo(SigningWorkflowType.RAW_SIGNING);
        assertThat(wf).isInstanceOf(RawSigningWorkflow.class).isInstanceOf(SigningWorkflow.class);
    }

    @Test
    void defaultsToNoPurpose_whenRawWorkflowIsGivenNull() {
        // given — no certificate purpose supplied

        // when
        ManagedRawSigningWorkflow wf = new ManagedRawSigningWorkflow(null);

        // then
        assertThat(wf.certificatePurpose()).isEqualTo(CertificatePurposeRequirements.NONE);
    }

    @Test
    void reportsRawSigningType_whenWorkflowIsDelegatedRaw() {
        // given — a workflow without settings

        // when
        DelegatedRawSigningWorkflow wf = new DelegatedRawSigningWorkflow();

        // then
        assertThat(wf.workflowType()).isEqualTo(SigningWorkflowType.RAW_SIGNING);
        assertThat(wf).isInstanceOf(RawSigningWorkflow.class).isInstanceOf(SigningWorkflow.class);
    }
}
