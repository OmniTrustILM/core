package com.otilm.core.messaging.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.model.auth.ResourceAction;
import java.util.UUID;
import lombok.Data;
import lombok.ToString;

@Data
public class ActionMessage {
    private Resource resource;

    private ResourceAction resourceAction;

    private UUID resourceUuid;

    private UUID userUuid;

    /**
     * Can carry a secret, as a secret action's {@link SecretActionData} does.
     */
    @ToString.Exclude
    private Object data;

    private Resource approvalProfileResource;

    private UUID approvalProfileResourceUuid;

    /** The submission requires an approval even if the RA policy is removed before consumption. */
    @JsonInclude(JsonInclude.Include.NON_DEFAULT)
    private boolean manualApprovalRequired;

    private UUID approvalUuid;

    private ApprovalStatusEnum approvalStatus;

}
