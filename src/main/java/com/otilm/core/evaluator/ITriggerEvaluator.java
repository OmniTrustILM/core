package com.otilm.core.evaluator;

import com.otilm.api.exception.RuleException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.ComplianceInternalRule;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.dao.entity.workflows.EventHistory;
import com.otilm.core.dao.entity.workflows.Rule;
import com.otilm.core.dao.entity.workflows.Trigger;
import com.otilm.core.dao.entity.workflows.TriggerAssociation;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public interface ITriggerEvaluator<T> {

    /**
     * Evaluates a Trigger on an Object without custom attributes pending on it.
     *
     * @see #evaluateTrigger(Trigger, TriggerAssociation, Object, UUID, Object, EventHistory, List, OffsetDateTime)
     */
    default TriggerHistory evaluateTrigger(Trigger trigger, TriggerAssociation triggerAssociation, T object,
            UUID referenceObjectUuid, Object data, EventHistory eventHistory, OffsetDateTime eventTimestamp)
            throws RuleException {
        return evaluateTrigger(trigger, triggerAssociation, object, referenceObjectUuid, data, eventHistory, null,
                eventTimestamp);
    }

    /**
     * Evaluates the Rules of a Trigger on an Object. When they are satisfied, an action trigger performs its Actions
     * and marks the Trigger History's {@code actionsPerformed} when none of them failed; an ignore trigger performs
     * none and marks {@code actionsPerformed} to tell the caller to stop processing the object.
     *
     * @param trigger Trigger to evaluate
     * @param triggerAssociation association through which the Trigger applies to the event
     * @param object Object to evaluate the Trigger on
     * @param referenceObjectUuid UUID of the object the Trigger History refers to, if any
     * @param data Data associated with event associated with trigger
     * @param eventHistory Event History the Trigger History belongs to
     * @param pendingCustomAttributes custom attributes not yet stored on the Object, if any
     * @param eventTimestamp Timestamp of the event that triggers the evaluation; a notification the Trigger sends
     * carries it, so a notification profile's frequency counts from the event
     * @return Trigger History of the evaluation
     */
    TriggerHistory evaluateTrigger(Trigger trigger, TriggerAssociation triggerAssociation, T object,
            UUID referenceObjectUuid, Object data, EventHistory eventHistory,
            List<RequestAttribute> pendingCustomAttributes, OffsetDateTime eventTimestamp) throws RuleException;

    /**
     * Method to evaluate a list of Rules on an Object
     *
     * @param triggerHistory Trigger History to fill rules evaluation results records for
     * @param rules List of the Rules
     * @param object Object to evaluate Rules on
     * @return True if all the rules are satisfied, false otherwise
     */
    default boolean evaluateRules(TriggerHistory triggerHistory, Set<Rule> rules, T object) throws RuleException {
        return evaluateRules(triggerHistory, rules, object, null);
    }

    boolean evaluateRules(TriggerHistory triggerHistory, Set<Rule> rules, T object,
            List<RequestAttribute> pendingCustomAttributes) throws RuleException;

    /**
     * Method to evaluate an Internal Rule on an Object
     *
     * @param internalRule Internal Rule to be evaluated
     * @param object Object to evaluate Internal Rule on
     * @return True if the Internal Rule is satisfied, false otherwise
     */
    boolean evaluateInternalRule(ComplianceInternalRule internalRule, T object) throws RuleException;

    /**
     * Method to evaluate a Condition item on an Object
     *
     * @param conditionItem Condition item to be evaluated
     * @param object Object to evaluate conditionItem on
     * @return True if the condition item is satisfied, false otherwise
     */
    default boolean evaluateConditionItem(ConditionItem conditionItem, T object, Resource resource)
            throws RuleException {
        return evaluateConditionItem(conditionItem, object, resource, null);
    }

    boolean evaluateConditionItem(ConditionItem conditionItem, T object, Resource resource,
            List<RequestAttribute> pendingCustomAttributes) throws RuleException;

    /**
     * Method to perform Actions and Action Groups in a Trigger on an Object
     *
     * @param trigger Trigger
     * @param triggerHistory Trigger History to fill action results records for
     * @param object Object to perform Actions in Trigger on
     * @param data Data associated with event associated with trigger
     * @param eventTimestamp Timestamp of the event that triggers the Actions, carried by a notification they send
     */
    void performActions(Trigger trigger, TriggerHistory triggerHistory, T object, Object data,
            OffsetDateTime eventTimestamp) throws RuleException;

}
