package com.otilm.core.model.signing.workflow;

/**
 * Sealed interface for the workflow model that document, code and custom signing share.
 */
public sealed interface ContentSigningWorkflow extends SigningWorkflow
        permits ManagedContentSigningWorkflow, DelegatedContentSigningWorkflow {
}
