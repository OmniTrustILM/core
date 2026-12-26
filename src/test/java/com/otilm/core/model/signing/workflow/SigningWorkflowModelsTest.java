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
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

class SigningWorkflowModelsTest {

    @Test
    void delegatedTimestampingWorkflow_reportsTimestampingType_andExposesFields() {
        DelegatedTimestampingWorkflow wf = new DelegatedTimestampingWorkflow("1.2.3", List.of("1.2.3", "1.2.4"),
                List.of(DigestAlgorithm.SHA_256), Boolean.TRUE);

        assertEquals(SigningWorkflowType.TIMESTAMPING, wf.workflowType());
        assertEquals("1.2.3", wf.defaultPolicyId());
        assertEquals(List.of("1.2.3", "1.2.4"), wf.allowedPolicyIds());
        assertEquals(List.of(DigestAlgorithm.SHA_256), wf.allowedDigestAlgorithms());
        assertEquals(Boolean.TRUE, wf.validateTokenSignature());
        assertInstanceOf(TimestampingWorkflow.class, wf);
        assertInstanceOf(SigningWorkflow.class, wf);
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
    void delegatedContentSigningWorkflow_reportsContentSigningType() {
        DelegatedContentSigningWorkflow wf = new DelegatedContentSigningWorkflow(SigningWorkflowType.DOCUMENT_SIGNING);

        assertEquals(SigningWorkflowType.DOCUMENT_SIGNING, wf.workflowType());
        assertInstanceOf(ContentSigningWorkflow.class, wf);
        assertInstanceOf(SigningWorkflow.class, wf);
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
    void delegatedRawSigningWorkflow_reportsRawSigningType() {
        DelegatedRawSigningWorkflow wf = new DelegatedRawSigningWorkflow();

        assertEquals(SigningWorkflowType.RAW_SIGNING, wf.workflowType());
        assertInstanceOf(RawSigningWorkflow.class, wf);
        assertInstanceOf(SigningWorkflow.class, wf);
    }
}
