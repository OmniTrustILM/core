package com.otilm.core.evaluator;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.RuleException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.metadata.MetadataResponseDto;
import com.otilm.api.model.client.metadata.ResponseMetadata;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.common.events.data.CertificateEventData;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.FilterFieldType;
import com.otilm.api.model.core.workflows.ExecutionType;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.ComplianceInternalRule;
import com.otilm.core.dao.entity.UniquelyIdentifiedObject;
import com.otilm.core.dao.entity.workflows.Action;
import com.otilm.core.dao.entity.workflows.Condition;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.dao.entity.workflows.EventHistory;
import com.otilm.core.dao.entity.workflows.Execution;
import com.otilm.core.dao.entity.workflows.ExecutionItem;
import com.otilm.core.dao.entity.workflows.Rule;
import com.otilm.core.dao.entity.workflows.Trigger;
import com.otilm.core.dao.entity.workflows.TriggerAssociation;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import com.otilm.core.dao.entity.workflows.TriggerHistoryRecord;
import com.otilm.core.enums.FilterField;
import com.otilm.core.enums.ResourceToClass;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.TriggerInternalService;
import com.otilm.core.service.renewal.auto.AutoRenewalAfterCommit;
import com.otilm.core.service.renewal.auto.TriggerContext;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.FilterPredicatesBuilder;
import jakarta.persistence.metamodel.Attribute;
import java.lang.reflect.InvocationTargetException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.Period;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiPredicate;
import java.util.stream.Stream;
import javax.xml.datatype.DatatypeFactory;
import javax.xml.datatype.Duration;
import org.apache.commons.beanutils.PropertyUtils;
import org.hibernate.Hibernate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@Transactional
public class TriggerEvaluator<T extends UniquelyIdentifiedObject> implements ITriggerEvaluator<T> {

    protected static final Logger logger = LoggerFactory.getLogger(TriggerEvaluator.class);
    private static final String DATETIME_FORMAT = "yyyy-MM-dd'T'HH:mm:ss.SSSXXX";

    protected AttributeEngine attributeEngine;
    private TriggerInternalService triggerService;
    private ApplicationEventPublisher applicationEventPublisher;
    private AutoRenewalAfterCommit autoRenewal;

    @Autowired
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = applicationEventPublisher;
    }

    @Autowired
    public void setAutoRenewal(AutoRenewalAfterCommit autoRenewal) {
        this.autoRenewal = autoRenewal;
    }

    @Autowired
    public void setTriggerService(TriggerInternalService triggerService) {
        this.triggerService = triggerService;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Override
    public TriggerHistory evaluateTrigger(Trigger trigger, TriggerAssociation triggerAssociation, T object,
            UUID referenceObjectUuid, Object data, EventHistory eventHistory,
            List<RequestAttribute> pendingCustomAttributes, OffsetDateTime eventTimestamp) throws RuleException {
        TriggerHistory triggerHistory = triggerService
                .createTriggerHistory(trigger.getUuid(), triggerAssociation, object.getUuid(), referenceObjectUuid,
                        eventHistory, trigger.getResource());
        if (evaluateRules(triggerHistory, trigger.getRules(), object, pendingCustomAttributes)) {
            triggerHistory.setConditionsMatched(true);
            if (trigger.isIgnoreTrigger()) {
                if (data instanceof CertificateEventData) {
                    triggerHistory.setMessage(data.toString());
                }
                triggerHistory.setActionsPerformed(true);
            } else {
                performActions(trigger, triggerHistory, object, data, eventTimestamp);
                triggerHistory.setActionsPerformed(triggerHistory.getRecords().isEmpty());
            }
        } else {
            triggerHistory.setConditionsMatched(false);
            triggerHistory.setActionsPerformed(false);
        }

        return triggerHistory;
    }

    @Override
    public boolean evaluateRules(TriggerHistory triggerHistory, Set<Rule> rules, T object,
            List<RequestAttribute> pendingCustomAttributes) throws RuleException {
        // if trigger has no rules, return true as it is trigger that should perform actions on all objects
        if (rules.isEmpty()) {
            return true;
        }

        // Filter out pending custom attributes that are not allowed for the user
        if (pendingCustomAttributes != null) {
            pendingCustomAttributes = attributeEngine.applySecurityFilterForRequestAttributes(pendingCustomAttributes);
        }

        // Rule evaluated is check if any rule has been evaluated, no rules will be evaluated if all rules in the list
        // have incompatible resource
        boolean ruleEvaluated = false;
        for (Rule rule : rules) {
            logger.debug("Evaluating rule '{}'.", rule.getName());
            // Check if resource in the rule corresponds to the class of evaluator

            Class resourceClass = ResourceToClass.getClassByResource(rule.getResource());
            if (resourceClass == null) {
                throw new RuleException("Unknown class for resource " + rule.getResource().getLabel());
            }

            if (!resourceClass.isInstance(object)) {
                logger.debug("Rule '{}' has been skipped due to incompatible resource.", rule.getName());
                continue;
            }
            ruleEvaluated = true;
            for (Condition condition : rule.getConditions()) {
                for (ConditionItem conditionItem : condition.getItems()) {
                    if (!getConditionEvaluationResult(conditionItem, object, triggerHistory, rule,
                            pendingCustomAttributes)) {
                        return false;
                    }
                }
            }
        }

        if (ruleEvaluated) {
            logger.debug("All rules in the list have been satisfied for the object.");
        } else {
            logger.debug("No rules from the list have been evaluated, rules are not satisfied for the object.");
        }
        return ruleEvaluated;
    }

    @Override
    public boolean evaluateInternalRule(ComplianceInternalRule internalRule, T object) throws RuleException {
        // if rule has no conditions, return true as it is rule that should be satisfied for all objects
        if (internalRule.getConditionItems().isEmpty()) {
            return true;
        }

        for (ConditionItem conditionItem : internalRule.getConditionItems()) {
            if (!evaluateConditionItem(conditionItem, object, internalRule.getResource())) {
                return false;
            }
        }

        return true;
    }

    @Override
    public boolean evaluateConditionItem(ConditionItem conditionItem, T object, Resource resource,
            List<RequestAttribute> pendingCustomAttributes) throws RuleException {
        FilterFieldSource fieldSource = conditionItem.getFieldSource();
        String fieldIdentifier = conditionItem.getFieldIdentifier();
        FilterConditionOperator operator = conditionItem.getOperator();
        Object conditionValue = conditionItem.getValue();

        // First, check where from to get object value based on Field Source
        if (fieldSource == FilterFieldSource.PROPERTY) {
            return evaluatePropertyConditionItem(object, resource, fieldIdentifier, operator, conditionValue);
        }

        // Check for UUID in the object, if there is no UUID, it means that the object is not yet in database and
        // therefore won't have any attributes linked to it
        UUID objectUuid;
        try {
            objectUuid = (UUID) PropertyUtils.getProperty(object, "uuid");
        } catch (IllegalAccessException | InvocationTargetException | NoSuchMethodException e) {
            throw new RuleException("Cannot get UUID from resource " + resource + ".");
        }

        // Custom Attribute conditions can be evaluated against request-provided pending content even when the object
        // has no UUID yet (e.g. CERTIFICATE_UPLOADED ignore-triggers, evaluated before the certificate is persisted).
        if (fieldSource == FilterFieldSource.CUSTOM && (objectUuid != null || pendingCustomAttributes != null)) {
            return evaluateCustomAttributeConditionItem(resource, objectUuid, fieldIdentifier, conditionValue, operator,
                    pendingCustomAttributes);
        }

        if (objectUuid != null && fieldSource == FilterFieldSource.META) {
            return evaluateMetaAttributeConditionItem(resource, fieldIdentifier, objectUuid, conditionValue, operator);
        }

        // Field source is not Property and object is not database, therefore attributes can not be evaluated and
        // condition is not satisfied
        return false;
    }

    protected boolean evaluatePropertyConditionItem(T object, Resource resource, String fieldIdentifier,
            FilterConditionOperator operator, Object conditionValue) throws RuleException {
        Object objectValue;
        FilterField filterField;
        try {
            filterField = Enum.valueOf(FilterField.class, fieldIdentifier);
        } catch (IllegalArgumentException e) {
            throw new RuleException("Field identifier '" + fieldIdentifier + "' is not supported.");
        }
        if (filterField.getExpectedValue() != null) {
            // Such a field asks whether the object holds one stored constant. Only the evaluator of its resource knows
            // where to look; compared here, every value read would differ from the condition's true or false.
            throw new RuleException("Condition on field '%s' cannot be evaluated on resource %s."
                    .formatted(filterField.getLabel(), resource.getLabel()));
        }

        List<Attribute> nestedJoinAttributes = null;
        List<Attribute> nonNestedJoinAttributes = null;

        boolean isNested = filterField.getJoinAttributes() != null && !filterField.getJoinAttributes().isEmpty();
        if (isNested) {
            List<Attribute> joinAttributes = new ArrayList<>(filterField.getJoinAttributes());
            // Find index which separates path to object holding property to check against and path to the property in
            // that object
            int lastCollectionAttributeIndex = FilterPredicatesBuilder
                    .getLastCollectionIndex(joinAttributes, joinAttributes.size());
            // If the object is already nested, the path to the property in that object is needed
            nestedJoinAttributes = new ArrayList<>(
                    joinAttributes.subList(lastCollectionAttributeIndex, joinAttributes.size()));
            // Otherwise the path to the nested object is needed
            nonNestedJoinAttributes = new ArrayList<>(joinAttributes.subList(0, lastCollectionAttributeIndex));
        }

        try {
            boolean anyCollection = nonNestedJoinAttributes != null && !nonNestedJoinAttributes.isEmpty()
                    && nonNestedJoinAttributes.getLast().isCollection();
            Attribute fieldAttribute = isNested && anyCollection ? null : filterField.getFieldAttribute();
            objectValue = getPropertyValue(object, nonNestedJoinAttributes, fieldAttribute, filterField);
        } catch (IllegalAccessException | InvocationTargetException | NoSuchMethodException e) {
            throw new RuleException("Cannot get property " + fieldIdentifier + " from resource " + resource + ".");
        } catch (RuntimeException e) {
            // An absent link resolves to an absent value; anything else unchecked during resolution must not leave
            // the class -- see the boundary catch below.
            throw new RuleException("Cannot resolve property " + fieldIdentifier + " on resource " + resource
                    + "; the object does not hold the association the condition reads through.");
        }
        if (objectValue == null && filterField.isNativeArrayField()) {
            // The search reads a missing array, such as the purposes of a certificate without a trust row, as empty
            objectValue = List.of();
        }

        FilterFieldType fieldType = filterField.getType().getFieldType();

        // Apply comparing function on value in object and value in condition, based on operator and field type, return
        // whether the condition is satisfied
        try {
            requireListOperand(fieldType, operator, conditionValue);
            if (!(objectValue instanceof Collection<?> objectValues)) {
                BiPredicate<Object, Object> comparison = comparisonFor(fieldType, operator, filterField.getLabel());
                if (objectValue == null) {
                    return evaluateAbsentValue(operator);
                }
                if (filterField == FilterField.APPROVAL_STATUS) {
                    // ApprovalStatusEnum lacks @JsonValue, so rule filters store its constant names.
                    objectValue = ((Enum<?>) objectValue).name();
                } else if (filterField.getEnumClass() != null && !(objectValue instanceof String)) {
                    // a text column already holds the code; any other value that is not an enum must still fail
                    if (!(objectValue instanceof IPlatformEnum platformEnum)) {
                        throw new RuleException("Condition on field '%s' cannot be evaluated: the property holds a "
                                .formatted(filterField.getLabel())
                                + "value that is not one of the identifiers of the field.");
                    }
                    objectValue = platformEnum.getCode();
                }
                return comparison.test(objectValue, conditionValue);
            }

            if (listSpecificOperatorsFunctionMap.get(operator) != null) {
                return listSpecificOperatorsFunctionMap.get(operator).test(objectValues, conditionValue);
            }

            if (filterField.isNativeArrayField()) {
                return evaluateNativeArray(operator, conditionValue, objectValues, filterField);
            }

            return evaluateItemsInCollection(operator, conditionValue, objectValues, nestedJoinAttributes, filterField,
                    fieldType);
        } catch (RuleException e) {
            throw e;
        } catch (Exception e) {
            // The operator itself failed on the condition's value: a date that does not parse, a number that is not
            // one. The operator can act on the value named here; the Java detail belongs in the log, not the reason.
            logger
                    .debug("Condition on field {} with operator {} failed on value '{}'", fieldIdentifier, operator,
                            conditionValue, e);
            throw new RuleException(
                    "Condition on field '%s' is not set properly: value '%s' cannot be used with operator '%s'"
                            .formatted(filterField.getLabel(), conditionValue, operator.getLabel()));
        }
    }

    /**
     * Answers EQUALS and NOT_EQUALS on a field that is either true or false of the object, given the single boolean the
     * listing filter accepts for the field, as a boolean or as text.
     */
    protected static boolean evaluateBooleanField(String fieldLabel, boolean fieldValue,
            FilterConditionOperator operator, Object conditionValue) throws RuleException {
        if (operator != FilterConditionOperator.EQUALS && operator != FilterConditionOperator.NOT_EQUALS) {
            throw new RuleException(fieldLabel + " supports only the EQUALS and NOT_EQUALS operators.");
        }
        String text = conditionValue == null ? null : conditionValue.toString();
        if (conditionValue instanceof Collection<?>
                || !("true".equalsIgnoreCase(text) || "false".equalsIgnoreCase(text))) {
            throw new RuleException(fieldLabel + " accepts a single boolean value, true or false.");
        }
        boolean matches = fieldValue == Boolean.parseBoolean(text);
        return operator == FilterConditionOperator.EQUALS ? matches : !matches;
    }

    // An absent value or an empty collection is decided without the comparator, so its operand check runs first.
    private static void requireListOperand(FilterFieldType fieldType, FilterConditionOperator operator,
            Object conditionValue) {
        boolean listEquality = operator == FilterConditionOperator.EQUALS
                || operator == FilterConditionOperator.NOT_EQUALS;
        if (fieldType == FilterFieldType.LIST && listEquality && conditionValue == null) {
            throw new IllegalArgumentException("A list condition needs a value to compare with.");
        }
    }

    private boolean evaluateItemsInCollection(FilterConditionOperator operator, Object conditionValue,
            Collection<?> objectValues, List<Attribute> nestedJoinAttributes, FilterField filterField,
            FilterFieldType fieldType)
            throws InvocationTargetException, IllegalAccessException, NoSuchMethodException, RuleException {
        // For EQUALS, if no true evaluation during loop, result stays false, for NOT_EQUALS, if there is no false
        // evaluation during loop, result stays true
        boolean result = (operator == FilterConditionOperator.NOT_EQUALS);
        BiPredicate<Object, Object> comparison = comparisonFor(fieldType, operator, filterField.getLabel());
        for (Object item : objectValues) {
            if (nestedJoinAttributes != null) {
                item = getPropertyValue(item, nestedJoinAttributes, filterField.getFieldAttribute(), filterField);
            }

            if (filterField.getEnumClass() != null && item instanceof IPlatformEnum platformEnum) {
                item = platformEnum.getCode();
            }

            boolean eval = item == null ? evaluateAbsentValue(operator) : comparison.test(item, conditionValue);

            // For EQUALS: succeed if any true
            // For NOT_EQUALS: fail if any false
            if ((operator == FilterConditionOperator.EQUALS && eval)
                    || (operator == FilterConditionOperator.NOT_EQUALS && !eval)) {
                result = (operator == FilterConditionOperator.EQUALS);
                break;
            }
        }

        return result;
    }

    /**
     * Compares a native array the way the listing filter does, enum items by their code. EQUALS holds when the array
     * has any of the condition's values and NOT_EQUALS when it has none. CONTAINS and NOT_CONTAINS ask the same of an
     * enum array, whose condition values the listing resolves to members, and look for a substring in any other array.
     */
    private static boolean evaluateNativeArray(FilterConditionOperator operator, Object conditionValue,
            Collection<?> objectValues, FilterField filterField) throws RuleException {
        List<String> items = objectValues
                .stream()
                .filter(Objects::nonNull)
                .map(item -> item instanceof IPlatformEnum platformEnum ? platformEnum.getCode() : item.toString())
                .toList();
        List<String> wanted = (conditionValue instanceof Collection<?> values
                ? values.stream()
                : Stream.of(conditionValue)).filter(Objects::nonNull).map(Object::toString).toList();
        BiPredicate<String, String> matches = filterField.getEnumClass() != null ? String::equals : String::contains;
        return switch (operator) {
            case EQUALS -> wanted.stream().anyMatch(items::contains);
            case NOT_EQUALS -> wanted.stream().noneMatch(items::contains);
            case CONTAINS ->
                items.stream().anyMatch(item -> wanted.stream().anyMatch(value -> matches.test(item, value)));
            case NOT_CONTAINS ->
                items.stream().noneMatch(item -> wanted.stream().anyMatch(value -> matches.test(item, value)));
            default -> throw new RuleException(
                    "Condition on field '%s' is not set properly: operator '%s' cannot be applied to it"
                            .formatted(filterField.getLabel(), operator.getLabel()));
        };
    }

    private static BiPredicate<Object, Object> comparisonFor(FilterFieldType fieldType,
            FilterConditionOperator operator, String fieldLabel) throws RuleException {
        BiPredicate<Object, Object> comparison = fieldTypeToOperatorActionMap.get(fieldType).get(operator);
        if (comparison == null) {
            throw new RuleException("Condition on field '%s' is not set properly: operator '%s' cannot be applied to it"
                    .formatted(fieldLabel, operator.getLabel()));
        }
        return comparison;
    }

    /**
     * The answer a condition gives for a value the object does not have.
     *
     * <p>
     * <b>Null semantics:</b> an absent value is empty and equals nothing, so {@code EMPTY} and {@code NOT_EQUALS} are
     * met and every other operator is not; a comparison has nothing to compare.
     *
     * <p>
     * <b>Error boundary:</b> a null must never reach an operator lambda, which would fail inside it and be reported as
     * a misconfigured condition.
     */
    private static boolean evaluateAbsentValue(FilterConditionOperator operator) {
        return operator == FilterConditionOperator.EMPTY || operator == FilterConditionOperator.NOT_EQUALS;
    }

    private boolean evaluateMetaAttributeConditionItem(Resource resource, String fieldIdentifier, UUID objectUuid,
            Object conditionValue, FilterConditionOperator operator) throws RuleException {
        // If the Field Source is Meta Attribute, we expect Field Identifier to be formatted as follows
        // 'name|contentType', since there can be multiple Meta Attributes with the same name, the Content Type must be
        // specified
        String[] parts = parseNameAndContentType(fieldIdentifier);
        AttributeContentType fieldAttributeContentType = parseAttributeContentType(parts[1]);
        String fieldIdentifierName = parts[0];
        // From all Metadata of the object, find those with matching Name and Content Type and evaluate condition on
        // these, return true for the first satisfying entry, otherwise continue with next.
        // Note: negated operators are evaluated per entry (true if any entry satisfies them), which diverges from
        // FilterPredicatesBuilder's NOT EXISTS semantics when the same meta attribute is contributed by multiple
        // connectors.
        List<MetadataResponseDto> metadata = attributeEngine
                .getMappedMetadataContent(ObjectAttributeContentInfo.builder(resource, objectUuid).build());
        for (List<ResponseMetadata> responseMetadata : metadata.stream().map(MetadataResponseDto::getItems).toList()) {
            for (ResponseMetadata responseAttributeDto : responseMetadata) {
                if (Objects.equals(responseAttributeDto.getName(), fieldIdentifierName)
                        && fieldAttributeContentType == responseAttributeDto.getContentType()
                        && evaluateConditionOnAttribute(responseAttributeDto.getContent(),
                                responseAttributeDto.getContentType(), conditionValue, operator)) {
                    return true;
                }
            }
        }
        // If no entry has been evaluated as satisfying, the condition is not satisfied as a whole
        return false;
    }

    private boolean evaluateCustomAttributeConditionItem(Resource resource, UUID objectUuid, String fieldIdentifier,
            Object conditionValue, FilterConditionOperator operator, List<RequestAttribute> pendingCustomAttributes)
            throws RuleException {
        // If source is Custom Attribute, Field Identifier is either formatted as 'name|contentType', or only as `name`
        // since the content type is not needed
        String attributeName = fieldIdentifier.contains("|")
                ? parseNameAndContentType(fieldIdentifier)[0]
                : fieldIdentifier;
        List<? extends AttributeContent> attributeContent = null;
        AttributeContentType attributeContentType = null;
        // Pending (request-supplied) content takes precedence for this specific attribute name — it may not exist in
        // the DB yet (e.g. a certificate upload request, evaluated before its attributes are persisted). If this
        // attribute isn't in the pending list, fall through to the DB, which may hold a value written by an earlier
        // trigger's action in this same evaluation pass (e.g. a SET_FIELD execution).
        RequestAttribute requestAttribute = pendingCustomAttributes == null
                ? null
                : pendingCustomAttributes
                        .stream()
                        .filter(ra -> Objects.equals(ra.getName(), attributeName))
                        .findFirst()
                        .orElse(null);
        if (requestAttribute != null) {
            attributeContentType = requestAttribute.getContentType();
            attributeContent = requestAttribute.getContent();
        } else if (objectUuid != null) {
            List<ResponseAttribute> responseAttributes = attributeEngine
                    .getObjectCustomAttributesContent(resource, objectUuid);
            ResponseAttributeV3 attributeToCompare = (ResponseAttributeV3) responseAttributes
                    .stream()
                    .filter(rad -> Objects.equals(rad.getName(), attributeName))
                    .findFirst()
                    .orElse(null);
            if (attributeToCompare != null) {
                attributeContentType = attributeToCompare.getContentType();
                attributeContent = attributeToCompare.getContent();
            }
        }
        // Evaluate condition on each attribute content of the attribute, if at least one condition is evaluated as
        // satisfied at least once, the condition is satisfied for the object
        return evaluateConditionOnAttribute(attributeContent, attributeContentType, conditionValue, operator);
    }

    @Override
    public void performActions(Trigger trigger, TriggerHistory triggerHistory, T object, Object data,
            OffsetDateTime eventTimestamp) throws RuleException {
        Class resourceClass = ResourceToClass.getClassByResource(trigger.getResource());
        if (resourceClass == null) {
            throw new RuleException("Unknown class for resource " + trigger.getResource().getLabel());
        }

        if (!resourceClass.isInstance(object)) {
            logger.debug("Trigger '{}' cannot be executed due to incompatible resource.", trigger.getName());
            return;
        }

        ResourceEvent event = null;
        if (triggerHistory.getTriggerAssociationUuid() != null) {
            event = triggerHistory.getTriggerAssociation().getEvent();
        }

        if (trigger.getActions() != null) {
            for (Action action : trigger.getActions()) {
                for (Execution execution : action.getExecutions()) {
                    try {
                        if (execution.getType() == ExecutionType.SET_FIELD) {
                            performSetFieldExecution(trigger.getResource(), execution, object);
                        } else if (execution.getType() == ExecutionType.RENEW_CERTIFICATE) {
                            performRenewCertificateExecution(trigger, triggerHistory, execution, object);
                        } else {
                            performSendNotificationAction(trigger.getResource(), event, execution, object, data,
                                    triggerHistory, eventTimestamp);
                        }
                        logger
                                .debug("Execution '{}' of action '{}' has been performed.", action.getName(),
                                        execution.getName());
                    } catch (Exception e) {
                        logger
                                .debug("Execution '{}' of action '{}' has not been performed. Reason: {}",
                                        action.getName(), execution.getName(), e.getMessage());
                        TriggerHistoryRecord triggerHistoryRecord = triggerService
                                .createTriggerHistoryRecord(triggerHistory.getUuid(), null, execution.getUuid(),
                                        e.getMessage());
                        triggerHistory.getRecords().add(triggerHistoryRecord);
                    }
                }
                logger.debug("Action '{}' has been performed.", action.getName());
            }
        }
    }

    private void performRenewCertificateExecution(Trigger trigger, TriggerHistory triggerHistory, Execution execution,
            T object) throws RuleException {
        if (!(object instanceof Certificate certificate)) {
            throw new RuleException("Only a certificate can be renewed, not " + trigger.getResource().getLabel());
        }
        UUID ownerUuid = triggerHistory.getTriggerAssociationUuid() == null
                ? null
                : triggerHistory.getTriggerAssociation().getTriggeredBy();
        autoRenewal
                .perform(certificate, new TriggerContext(trigger.getUuid(), ownerUuid, triggerHistory.getUuid(),
                        execution.getUuid()));
    }

    private List<BaseAttributeContentV3<?>> resolveSourceAttributeContent(Resource resource,
            ExecutionItem executionItem, T object) throws RuleException {
        UUID objectUuid;
        try {
            objectUuid = (UUID) PropertyUtils.getProperty(object, "uuid");
        } catch (IllegalAccessException | InvocationTargetException | NoSuchMethodException e) {
            throw new RuleException("Cannot get uuid from resource " + resource + ".");
        }

        final String sourceName;
        String[] sourceParts = parseNameAndContentType(executionItem.getSourceFieldIdentifier());
        sourceName = sourceParts[0];
        final AttributeContentType sourceContentType = parseAttributeContentType(sourceParts[1]);
        FilterFieldSource sourceFieldSource = executionItem.getSourceFieldSource();

        List<BaseAttributeContentV3<?>> content = switch (sourceFieldSource) {
            case META -> {
                List<MetadataResponseDto> metadata = attributeEngine
                        .getMappedMetadataContent(ObjectAttributeContentInfo.builder(resource, objectUuid).build());
                yield metadata
                        .stream()
                        .flatMap(m -> m.getItems().stream())
                        .filter(rm -> Objects.equals(rm.getName(), sourceName)
                                && sourceContentType == rm.getContentType())
                        .findFirst()
                        .map(rm -> rm
                                .getContent()
                                .stream()
                                .<BaseAttributeContentV3<?>>map(
                                        c -> AttributeVersionHelper.convertAttributeContentToV3(c, rm.getContentType()))
                                .toList())
                        .orElse(null);
            }
            case DATA -> {
                List<ResponseAttribute> dataAttrs = attributeEngine
                        .getObjectDataAttributesContentUnversioned(resource, objectUuid);
                yield dataAttrs
                        .stream()
                        .filter(ra -> Objects.equals(ra.getName(), sourceName)
                                && sourceContentType == ra.getContentType())
                        .findFirst()
                        .map(ra -> ra
                                .<List<AttributeContent>>getContent()
                                .stream()
                                .<BaseAttributeContentV3<?>>map(
                                        c -> AttributeVersionHelper.convertAttributeContentToV3(c, ra.getContentType()))
                                .toList())
                        .orElse(null);
            }
            case CUSTOM -> {
                List<ResponseAttribute> customAttrs = attributeEngine
                        .getObjectCustomAttributesContent(resource, objectUuid);
                yield customAttrs
                        .stream()
                        .filter(ra -> Objects.equals(ra.getName(), sourceName)
                                && sourceContentType == ra.getContentType())
                        .findFirst()
                        .map(ra -> ((ResponseAttributeV3) ra).getContent())
                        .orElse(null);
            }
            default -> throw new RuleException("Unsupported sourceFieldSource: " + sourceFieldSource);
        };

        if (content == null) {
            throw new RuleException(
                    "Source attribute '" + sourceName + "' of type " + sourceFieldSource + " not found on object.");
        }
        return content;
    }

    protected void performSetFieldExecution(Resource resource, Execution execution, T object)
            throws RuleException, NotFoundException, AttributeException, CertificateOperationException {
        for (ExecutionItem executionItem : execution.getItems()) {
            String fieldIdentifier = executionItem.getFieldIdentifier();
            FilterFieldSource fieldSource = executionItem.getFieldSource();

            if (executionItem.getSourceFieldSource() != null) {
                List<BaseAttributeContentV3<?>> resolvedContent = resolveSourceAttributeContent(resource, executionItem,
                        object);
                performSetFieldAttributeExecution(resource, fieldIdentifier, resolvedContent, object);
            } else {
                Object actionData = executionItem.getData();
                if (fieldSource == FilterFieldSource.PROPERTY) {
                    performSetFieldPropertyExecution(fieldIdentifier, actionData, object);
                } else if (fieldSource == FilterFieldSource.CUSTOM) {
                    performSetFieldAttributeExecution(resource, fieldIdentifier, actionData, object);
                }
            }
        }
    }

    protected void performSetFieldPropertyExecution(String fieldIdentifier, Object actionData, T object)
            throws RuleException, CertificateOperationException, NotFoundException, AttributeException {
        FilterField propertyEnum = Enum.valueOf(FilterField.class, fieldIdentifier);
        if (!propertyEnum.isSettable()) {
            throw new RuleException("Setting property '" + fieldIdentifier + "' is not supported.");
        }
        try {
            PropertyUtils.setProperty(object, propertyEnum.getFieldAttribute().getName(), actionData);
        } catch (Exception e) {
            throw new RuleException(e.getMessage());
        }
    }

    protected void performSetFieldAttributeExecution(Resource resource, String fieldIdentifier, Object actionData,
            T object) throws RuleException, NotFoundException, AttributeException {
        performSetFieldAttributeExecution(resource, fieldIdentifier,
                AttributeDefinitionUtils.convertContentItemsFromObject(actionData), object);
    }

    protected void performSetFieldAttributeExecution(Resource resource, String fieldIdentifier,
            List<BaseAttributeContentV3<?>> attributeContents, T object)
            throws RuleException, NotFoundException, AttributeException {
        UUID objectUuid;
        try {
            objectUuid = (UUID) PropertyUtils.getProperty(object, "uuid");
        } catch (IllegalAccessException | InvocationTargetException | NoSuchMethodException e) {
            throw new RuleException("Cannot get uuid from resource " + resource + ".");
        }
        if (objectUuid == null) {
            throw new RuleException("Cannot set custom attributes for an object not in database.");
        }
        SecurityResourceFilter securityFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        attributeEngine
                .updateObjectCustomAttributeContent(resource, objectUuid, null,
                        parseNameAndContentType(fieldIdentifier)[0], attributeContents, securityFilter);
    }

    /**
     * Published through the event bus, not to the producer: the listener is {@code AFTER_COMMIT}, so the message leaves
     * only if this transaction commits, and the {@code TriggerHistory} it carries is visible by then. Where each
     * trigger has its own transaction, each notification is released as that trigger commits.
     */
    protected void performSendNotificationAction(Resource resource, ResourceEvent event, Execution execution, T object,
            Object data, TriggerHistory triggerHistory, OffsetDateTime eventTimestamp) {
        List<UUID> notificationProfileUuids = new ArrayList<>();
        for (ExecutionItem executionItem : execution.getItems()) {
            notificationProfileUuids.add(executionItem.getNotificationProfileUuid());
        }

        triggerService
                .createPendingTriggerHistoryNotifications(triggerHistory.getUuid(), execution.getUuid(),
                        notificationProfileUuids);
        NotificationMessage message = new NotificationMessage(event, resource, object.getUuid(),
                notificationProfileUuids, null, data, triggerHistory.getUuid(), execution.getUuid(), eventTimestamp);
        applicationEventPublisher.publishEvent(message);
    }

    /**
     * The value a condition reads, or null when the object does not hold the association the path leads through.
     *
     * @throws RuleException when the field names no property of its own: a free-text field searches several columns at
     * once and only a query can answer it, so there is nothing here to read
     */
    private Object getPropertyValue(Object object, List<Attribute> joinAttributes, Attribute fieldAttribute,
            FilterField filterField)
            throws InvocationTargetException, IllegalAccessException, NoSuchMethodException, RuleException {
        String pathToProperty = FilterPredicatesBuilder.buildPathToProperty(joinAttributes, fieldAttribute);
        if (pathToProperty.isEmpty()) {
            throw new RuleException("Condition on field '%s' is not set properly: the field names no single property, "
                    .formatted(filterField.getLabel()) + "so it cannot be evaluated on one object");
        }
        Object entity = Hibernate.unproxy(object);
        if (isDeclaredOnSubtypeThatObjectIsNot(entity, joinAttributes, fieldAttribute)) {
            return null;
        }
        Object current = entity;
        for (String link : pathToProperty.split("\\.")) {
            if (current == null) {
                return null;
            }
            current = PropertyUtils.getProperty(current, link);
        }
        return current;
    }

    /**
     * A property only a subtype has, such as a CVC's holder reference on an X.509 certificate, is absent on an object
     * of another subtype, as a column that is null on the other subtypes is absent in the listing, and it does not fail
     * the condition.
     */
    private static boolean isDeclaredOnSubtypeThatObjectIsNot(Object object, List<Attribute> joinAttributes,
            Attribute fieldAttribute) {
        return fieldAttribute != null && (joinAttributes == null || joinAttributes.isEmpty())
                && !fieldAttribute.getDeclaringType().getJavaType().isInstance(object);
    }

    private boolean getConditionEvaluationResult(ConditionItem conditionItem, T object, TriggerHistory triggerHistory,
            Rule rule, List<RequestAttribute> pendingCustomAttributes) {
        try {
            if (!evaluateConditionItem(conditionItem, object, rule.getResource(), pendingCustomAttributes)) {
                String message = String
                        .format("Condition item '%s %s %s %s' is false.", conditionItem.getFieldSource().getLabel(),
                                conditionItem.getFieldIdentifier(), conditionItem.getOperator().getLabel(),
                                conditionItem.getValue() != null ? conditionItem.getValue().toString() : "");
                logger.debug("Rule {} is not satisfied. Reason: {}", rule.getName(), message);
                TriggerHistoryRecord triggerHistoryRecord = triggerService
                        .createTriggerHistoryRecord(triggerHistory.getUuid(), conditionItem.getCondition().getUuid(),
                                null, message);
                triggerHistory.getRecords().add(triggerHistoryRecord);
                return false;
            }
        } catch (RuleException e) {
            TriggerHistoryRecord triggerHistoryRecord = triggerService
                    .createTriggerHistoryRecord(triggerHistory.getUuid(), conditionItem.getCondition().getUuid(), null,
                            e.getMessage());
            triggerHistory.getRecords().add(triggerHistoryRecord);
            return false;
        } catch (RuntimeException e) {
            // Broad on purpose: this class is @Transactional, so anything unchecked leaving it marks the caller's
            // transaction rollback-only, past any catch of theirs. Unevaluable counts as unsatisfied, which imports.
            logger
                    .error("Condition item '{}' of rule {} could not be evaluated: {}",
                            conditionItem.getFieldIdentifier(), rule.getName(), e.getMessage(), e);
            TriggerHistoryRecord triggerHistoryRecord = triggerService
                    .createTriggerHistoryRecord(triggerHistory.getUuid(), conditionItem.getCondition().getUuid(), null,
                            "Condition could not be evaluated: " + e.getClass().getSimpleName());
            triggerHistory.getRecords().add(triggerHistoryRecord);
            return false;
        }
        return true;
    }

    protected static String[] parseNameAndContentType(String fieldIdentifier) throws RuleException {
        String[] parts = fieldIdentifier.split("\\|", 2);
        if (parts.length < 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
            throw new RuleException(
                    "Field identifier is not in correct format 'name|contentType', got: " + fieldIdentifier);
        }
        return parts;
    }

    private static AttributeContentType parseAttributeContentType(String contentType) throws RuleException {
        try {
            return AttributeContentType.valueOf(contentType);
        } catch (IllegalArgumentException e) {
            throw new RuleException(
                    "Cannot parse content type %s from field identifier: %s".formatted(contentType, e.getMessage()));
        }
    }

    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> commonOperatorFunctionMap;
    private static final Map<FilterFieldType, Map<FilterConditionOperator, BiPredicate<Object, Object>>> fieldTypeToOperatorActionMap;
    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> stringOperatorFunctionMap;
    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> numberOperatorFunctionMap;
    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> listOperatorFunctionMap;
    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> dateOperatorFunctionMap;
    private static final Map<FilterConditionOperator, BiPredicate<Object, Object>> datetimeOperatorFunctionMap;

    private static final Map<FilterConditionOperator, BiPredicate<Collection<?>, Object>> listSpecificOperatorsFunctionMap = Map
            .of(FilterConditionOperator.EMPTY, (list, value) -> list.isEmpty(), FilterConditionOperator.NOT_EMPTY,
                    (list, value) -> !list.isEmpty(), FilterConditionOperator.COUNT_EQUAL,
                    (list, value) -> list.size() == (int) value, FilterConditionOperator.COUNT_NOT_EQUAL,
                    (list, value) -> list.size() != (int) value, FilterConditionOperator.COUNT_GREATER_THAN,
                    (list, value) -> list.size() > (int) value, FilterConditionOperator.COUNT_LESS_THAN,
                    (list, value) -> list.size() < (int) value);

    static {
        commonOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        commonOperatorFunctionMap.put(FilterConditionOperator.EQUALS, Object::equals);
        commonOperatorFunctionMap.put(FilterConditionOperator.NOT_EQUALS, (o, c) -> !o.equals(c));
        commonOperatorFunctionMap.put(FilterConditionOperator.EMPTY, (o, c) -> o == null);
        commonOperatorFunctionMap.put(FilterConditionOperator.NOT_EMPTY, (o, c) -> o != null);

        fieldTypeToOperatorActionMap = new EnumMap<>(FilterFieldType.class);

        stringOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        stringOperatorFunctionMap.putAll(commonOperatorFunctionMap);
        stringOperatorFunctionMap.put(FilterConditionOperator.CONTAINS, (o, c) -> o.toString().contains(c.toString()));
        stringOperatorFunctionMap
                .put(FilterConditionOperator.NOT_CONTAINS, (o, c) -> !o.toString().contains(c.toString()));
        stringOperatorFunctionMap
                .put(FilterConditionOperator.STARTS_WITH, (o, c) -> o.toString().startsWith(c.toString()));
        stringOperatorFunctionMap.put(FilterConditionOperator.ENDS_WITH, (o, c) -> o.toString().endsWith(c.toString()));
        stringOperatorFunctionMap.put(FilterConditionOperator.MATCHES, (o, c) -> o.toString().matches(c.toString()));
        stringOperatorFunctionMap
                .put(FilterConditionOperator.NOT_MATCHES, (o, c) -> !o.toString().matches(c.toString()));

        fieldTypeToOperatorActionMap.put(FilterFieldType.STRING, stringOperatorFunctionMap);

        numberOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        numberOperatorFunctionMap.putAll(commonOperatorFunctionMap);
        numberOperatorFunctionMap.put(FilterConditionOperator.EQUALS, (o, c) -> compareNumbers((Number) o, c) == 0);
        numberOperatorFunctionMap.put(FilterConditionOperator.NOT_EQUALS, (o, c) -> compareNumbers((Number) o, c) != 0);
        numberOperatorFunctionMap.put(FilterConditionOperator.GREATER, (o, c) -> compareNumbers((Number) o, c) > 0);
        numberOperatorFunctionMap
                .put(FilterConditionOperator.GREATER_OR_EQUAL,
                        (o, c) -> compareNumbers((Number) o, c) > 0 || compareNumbers((Number) o, c) == 0);
        numberOperatorFunctionMap.put(FilterConditionOperator.LESSER, (o, c) -> compareNumbers((Number) o, c) < 0);
        numberOperatorFunctionMap
                .put(FilterConditionOperator.LESSER_OR_EQUAL,
                        (o, c) -> compareNumbers((Number) o, c) < 0 || compareNumbers((Number) o, c) == 0);
        fieldTypeToOperatorActionMap.put(FilterFieldType.NUMBER, numberOperatorFunctionMap);

        dateOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        dateOperatorFunctionMap.putAll(commonOperatorFunctionMap);
        dateOperatorFunctionMap
                .put(FilterConditionOperator.GREATER, (o, c) -> getLocalDate(o).isAfter(LocalDate.parse(c.toString())));
        dateOperatorFunctionMap
                .put(FilterConditionOperator.GREATER_OR_EQUAL,
                        (o, c) -> !(getLocalDate(o).isBefore(LocalDate.parse(c.toString()))));
        dateOperatorFunctionMap
                .put(FilterConditionOperator.LESSER, (o, c) -> getLocalDate(o).isBefore(LocalDate.parse(c.toString())));
        dateOperatorFunctionMap
                .put(FilterConditionOperator.LESSER_OR_EQUAL,
                        (o, c) -> !(getLocalDate(o).isAfter(LocalDate.parse(c.toString()))));
        dateOperatorFunctionMap
                .put(FilterConditionOperator.IN_PAST, (o, c) -> (getLocalDate(o)).isBefore(LocalDate.now())
                        && (getLocalDate(o)).isAfter(getLocalDateNowMinusDuration(c.toString())));
        dateOperatorFunctionMap
                .put(FilterConditionOperator.IN_NEXT, (o, c) -> (getLocalDate(o)).isAfter(LocalDate.now())
                        && (getLocalDate(o)).isBefore(getLocalDateNowPlusDuration(c.toString())));

        fieldTypeToOperatorActionMap.put(FilterFieldType.DATE, dateOperatorFunctionMap);

        datetimeOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        datetimeOperatorFunctionMap.putAll(commonOperatorFunctionMap);
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.GREATER, (o, c) -> getLocalDateTime(o)
                        .isAfter(LocalDateTime.parse(c.toString(), DateTimeFormatter.ofPattern(DATETIME_FORMAT))));
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.GREATER_OR_EQUAL, (o, c) -> !(getLocalDateTime(o)
                        .isBefore(LocalDateTime.parse(c.toString(), DateTimeFormatter.ofPattern(DATETIME_FORMAT)))));
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.LESSER, (o, c) -> getLocalDateTime(o)
                        .isBefore(LocalDateTime.parse(c.toString(), DateTimeFormatter.ofPattern(DATETIME_FORMAT))));
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.LESSER_OR_EQUAL, (o, c) -> !(getLocalDateTime(o)
                        .isAfter(LocalDateTime.parse(c.toString(), DateTimeFormatter.ofPattern(DATETIME_FORMAT)))));
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.IN_PAST,
                        (o, c) -> (getLocalDateTime(o)).isBefore(LocalDateTime.now(ZoneId.systemDefault()))
                                && (getLocalDateTime(o)).isAfter(getLocalDateTimeNowMinusDuration(c.toString())));
        datetimeOperatorFunctionMap
                .put(FilterConditionOperator.IN_NEXT,
                        (o, c) -> (getLocalDateTime(o)).isAfter(LocalDateTime.now(ZoneId.systemDefault()))
                                && (getLocalDateTime(o)).isBefore(getLocalDateTimeNowPlusDuration(c.toString())));

        fieldTypeToOperatorActionMap.put(FilterFieldType.DATETIME, datetimeOperatorFunctionMap);

        listOperatorFunctionMap = new EnumMap<>(FilterConditionOperator.class);
        listOperatorFunctionMap.putAll(commonOperatorFunctionMap);
        listOperatorFunctionMap.put(FilterConditionOperator.EQUALS, TriggerEvaluator::isListedValue);
        listOperatorFunctionMap.put(FilterConditionOperator.NOT_EQUALS, (o, c) -> !isListedValue(o, c));
        fieldTypeToOperatorActionMap.put(FilterFieldType.LIST, listOperatorFunctionMap);

        fieldTypeToOperatorActionMap.put(FilterFieldType.BOOLEAN, commonOperatorFunctionMap);

    }

    // A list field whose stored values the caller may not see is offered as one typed value, so a condition saved
    // from it holds a scalar, as text or as a number. An integral one is parsed as the listing filter parses it, in
    // plain integer notation, but at any magnitude, so a value outside the field's range matches nothing.
    private static boolean isListedValue(Object objectValue, Object conditionValue) {
        if (conditionValue instanceof Collection<?> values) {
            return values.contains(objectValue);
        }
        if (conditionValue == null) {
            throw new IllegalArgumentException("A list condition needs a value to compare with.");
        }
        String typedValue = conditionValue.toString();
        return switch (objectValue) {
            case Integer integer -> isSameIntegral(integer, typedValue);
            case Long longValue -> isSameIntegral(longValue, typedValue);
            default -> typedValue.equals(objectValue.toString());
        };
    }

    private static boolean isSameIntegral(long objectValue, String typedValue) {
        return BigInteger.valueOf(objectValue).equals(new BigInteger(typedValue));
    }

    // Entity date attributes arrive as java.util.Date from the legacy columns and as OffsetDateTime or Instant from
    // the timestamptz ones; all normalize over the same instant, so the operators need not care which they got.
    private static LocalDate getLocalDate(Object o) {
        return toSystemZoned(o).toLocalDate();
    }

    private static LocalDateTime getLocalDateTime(Object o) {
        return toSystemZoned(o).toLocalDateTime();
    }

    private static ZonedDateTime toSystemZoned(Object o) {
        if (o instanceof OffsetDateTime offsetDateTime) {
            return offsetDateTime.atZoneSameInstant(ZoneId.systemDefault());
        }
        if (o instanceof Instant instant) {
            return instant.atZone(ZoneId.systemDefault());
        }
        return ((Date) o).toInstant().atZone(ZoneId.systemDefault());
    }

    private static LocalDateTime getLocalDateTimeNowMinusDuration(String duration) {
        Duration durationParsed = getDurationParsed(duration);
        return LocalDateTime
                .now()
                .minus(Period.of(durationParsed.getYears(), durationParsed.getMonths(), durationParsed.getDays()))
                .minusHours(durationParsed.getHours())
                .minusMinutes(durationParsed.getMinutes())
                .minusSeconds(durationParsed.getSeconds());
    }

    private static LocalDate getLocalDateNowMinusDuration(String duration) {
        Duration durationParsed = getDurationParsed(duration);
        return LocalDate
                .now()
                .minus(Period.of(durationParsed.getYears(), durationParsed.getMonths(), durationParsed.getDays()));
    }

    private static LocalDateTime getLocalDateTimeNowPlusDuration(String duration) {
        Duration durationParsed = getDurationParsed(duration);
        return LocalDateTime
                .now()
                .plus(Period.of(durationParsed.getYears(), durationParsed.getMonths(), durationParsed.getDays()))
                .plusHours(durationParsed.getHours())
                .plusMinutes(durationParsed.getMinutes())
                .plusSeconds(durationParsed.getSeconds());
    }

    private static LocalDate getLocalDateNowPlusDuration(String duration) {
        Duration durationParsed = getDurationParsed(duration);
        return LocalDate
                .now()
                .plus(Period.of(durationParsed.getYears(), durationParsed.getMonths(), durationParsed.getDays()));
    }

    private static Duration getDurationParsed(String duration) {
        Duration durationParsed;
        try {
            durationParsed = DatatypeFactory.newInstance().newDuration(duration);
        } catch (Exception e) {
            throw new ValidationException("Cannot parse " + duration + "to Duration: " + e.getMessage());
        }
        return durationParsed;
    }

    private static int compareNumbers(Number objectNumber, Object conditionNumber) {
        if (!(conditionNumber instanceof String) && !(conditionNumber instanceof Number)) {
            throw new ValidationException("Invalid type for conditionNumber. Expected String or Number, but got: "
                    + (conditionNumber == null ? "null" : conditionNumber.getClass().getSimpleName()));
        }
        // Decimal, not float: a float holds integers exactly only up to 2^24, and a long total outgrows that.
        return new BigDecimal(objectNumber.toString()).compareTo(new BigDecimal(conditionNumber.toString().trim()));
    }

    private boolean evaluateConditionOnAttribute(List<? extends AttributeContent> content,
            AttributeContentType contentType, Object conditionValue, FilterConditionOperator operator)
            throws RuleException {
        boolean missingContent = content == null || content.isEmpty();
        if (operator == FilterConditionOperator.EMPTY) {
            return missingContent;
        }
        if (operator == FilterConditionOperator.NOT_EMPTY) {
            return !missingContent;
        }

        // For negated operators, evaluate the positive counterpart across all items and negate the result:
        // "none of the items satisfies EQUALS/CONTAINS/MATCHES" — mirrors FilterPredicatesBuilder's NOT EXISTS
        // semantics.
        FilterConditionOperator effectiveOperator = switch (operator) {
            case NOT_EQUALS -> FilterConditionOperator.EQUALS;
            case NOT_CONTAINS -> FilterConditionOperator.CONTAINS;
            case NOT_MATCHES -> FilterConditionOperator.MATCHES;
            default -> operator;
        };
        boolean isNegated = effectiveOperator != operator;

        // Multi-value conditions carry "any of the selected values" (IN) semantics, which only equality supports:
        // expanding CONTAINS/MATCHES/numeric/date comparisons to any-of would diverge from the query side
        // (FilterPredicatesBuilder does not support multi-value for non-equality operators on custom attributes).
        if (conditionValue instanceof List && effectiveOperator != FilterConditionOperator.EQUALS) {
            throw new RuleException(
                    "Multi-value condition is supported only for operators EQUALS and NOT_EQUALS, got %s."
                            .formatted(operator));
        }

        // For negated operators, attributes without content also match the operator, mirroring
        // FilterPredicatesBuilder's NOT EXISTS semantics.
        if (isNegated && missingContent) {
            return true;
        }
        // For non-negated operators, attributes without content do not match the operator.
        if (missingContent) {
            return false;
        }

        // A multi-select list attribute condition arrives as a JSON array of selected values; normalize a scalar
        // value to a one-element list so EQUALS means "equals any of" (IN semantics), mirroring
        // FilterPredicatesBuilder.prepareAttributeFilterValues. Collections.singletonList permits a null value.
        List<?> conditionValueList = conditionValue instanceof List
                ? (List<?>) conditionValue
                : Collections.singletonList(conditionValue);

        // If the attribute is a list, iterate through each item and short-circuit on the first definitive result.
        // If the attribute is not a list, there is only one item in the content list, so only one check will be done.
        BiPredicate<Object, Object> conditionEvaluator = fieldTypeToOperatorActionMap
                .get(contentTypeToFieldType(contentType))
                .get(effectiveOperator);
        for (AttributeContent attributeContent : content) {
            Object attributeValue = contentType.isFilterByData()
                    ? attributeContent.getData()
                    : attributeContent.getReference();
            try {
                for (Object conditionValueItem : conditionValueList) {
                    if (conditionEvaluator.test(attributeValue, conditionValueItem)) {
                        // Positive match found: for non-negated ops return true, for negated ops return false (a match
                        // disqualifies NOT_EQUALS/NOT_CONTAINS/NOT_MATCHES)
                        return !isNegated;
                    }
                }
            } catch (Exception e) {
                throw new RuleException("Cannot evaluate operator %s with condition value '%s' (contentType: %s): %s"
                        .formatted(operator, conditionValue, contentType, e.getMessage()));
            }
        }
        // No positive match found: for non-negated ops return false, for negated ops return true
        return isNegated;
    }

    private FilterFieldType contentTypeToFieldType(AttributeContentType contentType) {
        switch (contentType) {
            case STRING, TEXT, CODEBLOCK, SECRET, FILE, CREDENTIAL, OBJECT, RESOURCE -> {
                return FilterFieldType.STRING;
            }
            case INTEGER, FLOAT -> {
                return FilterFieldType.NUMBER;
            }
            case BOOLEAN -> {
                return FilterFieldType.BOOLEAN;
            }
            case DATE -> {
                return FilterFieldType.DATE;
            }
            case TIME, DATETIME -> {
                return FilterFieldType.DATETIME;
            }
        }
        return null;
    }

}
