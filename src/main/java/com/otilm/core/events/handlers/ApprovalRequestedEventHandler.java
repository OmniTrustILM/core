package com.otilm.core.events.handlers;

import com.otilm.api.model.client.approvalprofile.ApprovalStepDto;
import com.otilm.api.model.common.events.data.ApprovalEventData;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfile;
import com.otilm.core.dao.entity.ApprovalStep;
import com.otilm.core.dao.repository.ApprovalRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.events.EventContext;
import com.otilm.core.events.EventHandler;
import com.otilm.core.events.data.EventDataBuilder;
import com.otilm.core.events.transaction.UpdateCertificateHistoryEvent;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.messaging.model.NotificationRecipient;
import com.otilm.core.util.AuthHelper;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Transactional
@Component(ResourceEvent.Codes.APPROVAL_REQUESTED)
public class ApprovalRequestedEventHandler extends EventHandler<Approval> {

    @Autowired
    protected ApprovalRequestedEventHandler(ApprovalRepository repository, TriggerEvaluator<Approval> ruleEvaluator) {
        super(repository, ruleEvaluator);
    }

    @Override
    protected Object getEventData(Approval approval, Object eventMessageData) {
        ApprovalProfile approvalProfile = approval.getApprovalProfileVersion().getApprovalProfile();
        ApprovalStepDto approvalStepDto = objectMapper.convertValue(eventMessageData, ApprovalStepDto.class);

        return EventDataBuilder
                .getApprovalRequestedEventData(approval, approvalProfile, approvalStepDto,
                        authHelper.getUserUsername(approval.getCreatorUuid().toString()));
    }

    @Override
    protected void sendFollowUpEventsNotifications(EventContext<Approval> eventContext) {
        Approval approval = eventContext.getResourceObjects().getFirst();
        ApprovalEventData eventData = (ApprovalEventData) eventContext.getResourceObjectsEventData().getFirst();

        List<NotificationRecipient> recipients = List
                .of(new NotificationRecipient(eventData.getRecipientType(), eventData.getRecipientUuid()));
        NotificationMessage notificationMessage = new NotificationMessage(eventContext.getEvent(), Resource.APPROVAL,
                approval.getUuid(), null, recipients, eventData, eventContext.getEventTimestamp());
        applicationEventPublisher.publishEvent(notificationMessage);

        // produce only for certificates for now until refactoring and uniting of event history for all resources
        if (approval.getResource() == Resource.CERTIFICATE) {
            ApprovalStepDto approvalStepDto = objectMapper.convertValue(eventContext.getData(), ApprovalStepDto.class);
            ApprovalStep firstApprovalStep = approval
                    .getApprovalProfileVersion()
                    .getApprovalSteps()
                    .stream()
                    .min(Comparator.comparing(ApprovalStep::getOrder))
                    .orElse(null);
            // add history record only for approval request for first step
            if (firstApprovalStep != null && firstApprovalStep.getUuid().equals(approvalStepDto.getUuid())) {
                applicationEventPublisher
                        .publishEvent(new UpdateCertificateHistoryEvent(approval.getObjectUuid(),
                                CertificateEvent.APPROVAL_REQUEST, CertificateEventStatus.SUCCESS,
                                "Approval requested for action %s with approval profile %s"
                                        .formatted(approval.getAction().getCode(),
                                                approval.getApprovalProfileVersion().getApprovalProfile().getName()),
                                null));
            }
        }
    }

    /**
     * Falls back to the acting user. Callers that already know the requester should use
     * {@link #constructEventMessage(UUID, ApprovalStepDto, UUID)} — the first step is produced on the actions-listener
     * thread, which has no SecurityContext.
     */
    public static EventMessage constructEventMessage(UUID approvalUuid, ApprovalStepDto approvalStepDto) {
        return constructEventMessage(approvalUuid, approvalStepDto, AuthHelper.getActingUserUuidOrNull());
    }

    /**
     * Carries the requester so the certificate history row published by {@link #sendFollowUpEventsNotifications} names
     * them; that row is written on a JMS listener thread with no SecurityContext of its own.
     */
    public static EventMessage constructEventMessage(UUID approvalUuid, ApprovalStepDto approvalStepDto,
            UUID requesterUuid) {
        return new EventMessage(ResourceEvent.APPROVAL_REQUESTED, Resource.APPROVAL, approvalUuid, null, null,
                approvalStepDto, requesterUuid, null);
    }
}
