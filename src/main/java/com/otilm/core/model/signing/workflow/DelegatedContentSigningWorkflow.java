package com.otilm.core.model.signing.workflow;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;

/**
 * Content-signing workflow for delegated signing.
 *
 * @param workflowType Content-signing type of the profile.
 */
public record DelegatedContentSigningWorkflow(SigningWorkflowType workflowType) implements ContentSigningWorkflow {
}
