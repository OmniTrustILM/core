package com.otilm.core.signing.nativesigning;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Every operation signs only with keys ILM manages.
 */
public enum NativeOperation {

    SIGN_RAW(SigningWorkflowType.RAW_SIGNING),
    SIGN_DOCUMENT(SigningWorkflowType.DOCUMENT_SIGNING, SigningWorkflowType.CODE_SIGNING,
            SigningWorkflowType.CUSTOM_SIGNING);

    private final Set<SigningWorkflowType> servedWorkflows;

    NativeOperation(SigningWorkflowType first, SigningWorkflowType... rest) {
        this.servedWorkflows = Collections.unmodifiableSet(EnumSet.of(first, rest));
    }

    public Set<SigningWorkflowType> servedWorkflows() {
        return servedWorkflows;
    }
}
