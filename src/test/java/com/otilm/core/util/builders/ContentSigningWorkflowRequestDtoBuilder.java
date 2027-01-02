package com.otilm.core.util.builders;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.signing.profile.workflow.CodeSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.CustomSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.DocumentSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.signing.profile.workflow.timestamp.InternalTimestampSourceRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.timestamp.TimestampSourceRequestDto;
import com.otilm.api.model.common.signature.SignatureLevel;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public class ContentSigningWorkflowRequestDtoBuilder {

    private SigningWorkflowType workflowType = SigningWorkflowType.DOCUMENT_SIGNING;
    private UUID signatureFormattingConnectorUuid = null;
    private List<RequestAttribute> signatureFormattingConnectorAttributes = new ArrayList<>();
    private String family = null;
    private SignatureLevel level = null;
    private TimestampSourceRequestDto timestampSource = null;
    private Boolean requireNonRepudiation;
    private Set<String> requiredExtendedKeyUsageOids = new LinkedHashSet<>();
    private Set<String> allowedSigningRequestAttributes = new LinkedHashSet<>();

    public static ContentSigningWorkflowRequestDtoBuilder aContentSigningWorkflow() {
        return new ContentSigningWorkflowRequestDtoBuilder();
    }

    public ContentSigningWorkflowRequestDtoBuilder withWorkflowType(SigningWorkflowType workflowType) {
        this.workflowType = workflowType;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withSignatureFormattingConnector(UUID uuid) {
        this.signatureFormattingConnectorUuid = uuid;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withSignatureFormattingConnectorAttributes(
            List<RequestAttribute> attrs) {
        this.signatureFormattingConnectorAttributes = attrs;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withFamily(String family) {
        this.family = family;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withLevel(SignatureLevel level) {
        this.level = level;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withInternalTimestampSource(UUID uuid) {
        this.timestampSource = new InternalTimestampSourceRequestDto(uuid);
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withRequireNonRepudiation(boolean requireNonRepudiation) {
        this.requireNonRepudiation = requireNonRepudiation;
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withRequiredExtendedKeyUsageOids(String... oids) {
        this.requiredExtendedKeyUsageOids = new LinkedHashSet<>(List.of(oids));
        return this;
    }

    public ContentSigningWorkflowRequestDtoBuilder withAllowedSigningRequestAttributes(String... names) {
        this.allowedSigningRequestAttributes = new LinkedHashSet<>(List.of(names));
        return this;
    }

    public ContentSigningWorkflowRequestDto build() {
        ContentSigningWorkflowRequestDto dto = emptyRequestOf(workflowType);
        dto.setSignatureFormattingConnectorUuid(signatureFormattingConnectorUuid);
        dto.setSignatureFormattingConnectorAttributes(signatureFormattingConnectorAttributes);
        dto.setFamily(family);
        dto.setLevel(level);
        dto.setTimestampSource(timestampSource);
        dto.setRequireNonRepudiation(requireNonRepudiation);
        dto.setRequiredExtendedKeyUsageOids(requiredExtendedKeyUsageOids);
        dto.setAllowedSigningRequestAttributes(allowedSigningRequestAttributes);
        return dto;
    }

    static ContentSigningWorkflowRequestDto emptyRequestOf(SigningWorkflowType workflowType) {
        return switch (workflowType) {
            case DOCUMENT_SIGNING -> new DocumentSigningWorkflowRequestDto();
            case CODE_SIGNING -> new CodeSigningWorkflowRequestDto();
            case CUSTOM_SIGNING -> new CustomSigningWorkflowRequestDto();
            case RAW_SIGNING, TIMESTAMPING ->
                throw new IllegalArgumentException(workflowType + " is not a content-signing type");
        };
    }
}
