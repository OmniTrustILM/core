package com.otilm.core.aop;

import com.otilm.api.model.common.Named;
import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.Loggable;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.logging.enums.OperationResult;
import com.otilm.api.model.core.logging.records.LogRecord;
import com.otilm.api.model.core.logging.records.ResourceObjectIdentity;
import com.otilm.api.model.core.logging.records.ResourceRecord;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.core.logging.AuditLogEnhancer;
import com.otilm.core.logging.LogRedaction;
import com.otilm.core.logging.LogResource;
import com.otilm.core.logging.LoggingHelper;
import com.otilm.core.messaging.jms.producers.AuditLogsProducer;
import com.otilm.core.messaging.model.AuditLogMessage;
import com.otilm.core.service.AuditLogInternalService;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BeautificationUtil;
import java.io.Serializable;
import java.lang.reflect.Parameter;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;

@Slf4j
@Aspect
@Component
public class AuditLogAspect {

    @Value("${logging.schema-version}")
    private String schemaVersion;

    private AuditLogsProducer auditLogsProducer;

    private AuditLogEnhancer auditLogEnhancer;

    private AuditResultOverride auditResultOverride;

    private AuditOperationDataOverride auditOperationDataOverride;

    private AuditOperationOverride auditOperationOverride;

    private AuditAffiliationOverride auditAffiliationOverride;

    private AuditLogInternalService auditLogInternalService;

    @Autowired
    public void setAuditLogEnhancer(AuditLogEnhancer auditLogEnhancer) {
        this.auditLogEnhancer = auditLogEnhancer;
    }

    @Autowired
    public void setAuditAffiliationOverride(AuditAffiliationOverride auditAffiliationOverride) {
        this.auditAffiliationOverride = auditAffiliationOverride;
    }

    @Autowired
    public void setAuditResultOverride(AuditResultOverride auditResultOverride) {
        this.auditResultOverride = auditResultOverride;
    }

    @Autowired
    public void setAuditOperationDataOverride(AuditOperationDataOverride auditOperationDataOverride) {
        this.auditOperationDataOverride = auditOperationDataOverride;
    }

    @Autowired
    public void setAuditOperationOverride(AuditOperationOverride auditOperationOverride) {
        this.auditOperationOverride = auditOperationOverride;
    }

    @Autowired
    public void setAuditLogsProducer(AuditLogsProducer auditLogsProducer) {
        this.auditLogsProducer = auditLogsProducer;
    }

    @Autowired
    public void setAuditLogInternalService(AuditLogInternalService auditLogInternalService) {
        this.auditLogInternalService = auditLogInternalService;
    }

    @Around("@annotation(com.otilm.core.aop.AuditLogged)")
    public Object log(ProceedingJoinPoint joinPoint) throws Throwable {
        LoggingSettingsDto loggingSettingsDto = SettingsCache.getSettings(SettingsSection.LOGGING);
        if (loggingSettingsDto == null || (loggingSettingsDto.getAuditLogs().getOutput() == AuditLogOutput.NONE)) {
            return joinPoint.proceed();
        }

        AuditLogOutput output = loggingSettingsDto.getAuditLogs().getOutput();

        MethodSignature signature = (MethodSignature) joinPoint.getSignature();
        AuditLogged annotation = signature.getMethod().getAnnotation(AuditLogged.class);

        LogRecord.LogRecordBuilder logBuilder = LogRecord
                .builder()
                .version(schemaVersion) // hardcoded for now
                .audited(true)
                .module(annotation.module())
                .actor(LoggingHelper.getActorInfo())
                .source(LoggingHelper.getSourceInfo());

        Object result = null;

        LogData logData = constructLogData(annotation, logBuilder, signature.getMethod().getParameters(),
                joinPoint.getArgs(), loggingSettingsDto.getAuditLogs().isVerbose());
        Resource resource = logData.resource();

        if (LoggingHelper.isLogFilteredBasedOnModuleAndResource(true, annotation.module(), resource)) {
            return joinPoint.proceed();
        }

        List<ResourceObjectIdentity> deletedObjectsIdentities = new ArrayList<>();
        List<ResourceObjectIdentity> deletedAffiliatedObjectsIdentities = new ArrayList<>();

        boolean isDeleteOperation = logData.operation() == Operation.DELETE
                || logData.operation() == Operation.FORCE_DELETE;
        if (isDeleteOperation) {
            if (logData.resourceUuids() != null) {
                deletedObjectsIdentities = auditLogEnhancer.enrichObjectUuids(logData.resourceUuids(), resource);
            }
            if (logData.affiliatedResource() != Resource.NONE && logData.affiliatedResourceUuids() != null) {
                deletedAffiliatedObjectsIdentities = auditLogEnhancer
                        .enrichObjectUuids(logData.affiliatedResourceUuids(), logData.affiliatedResource());
            }
        }

        Exception failure = null;
        try {
            result = joinPoint.proceed();
            OperationResult override = resolveResultOverride();
            logBuilder.operationResult(override != null ? override : OperationResult.SUCCESS);
            return result;
        } catch (Exception e) {
            failure = e;
            String message = e.getMessage();
            if (e instanceof AccessDeniedException) {
                message = appendDeniedPermission(message);
            }

            logBuilder.operationResult(OperationResult.FAILURE);
            logBuilder.message(message);
            throw e;
        } finally {
            addDataFromResponse(logBuilder, result);
            setResourceRecords(logData, isDeleteOperation, deletedObjectsIdentities, annotation, logBuilder,
                    deletedAffiliatedObjectsIdentities);
            // Affiliation declared on parameters or the annotation wins; the override only fills the gap for
            // methods that discover their affiliated object inside the body.
            AuditAffiliationOverride.Affiliation affiliation = resolveAffiliationOverride();
            if (affiliation != null && logData.affiliatedResource() == Resource.NONE) {
                logBuilder
                        .affiliatedResource(constructResourceRecord(true, affiliation.resource(),
                                List.of(affiliation.objectUuid()), null));
            }
            applyOperationOverride(annotation, logBuilder);
            logBuilder.timestamp(OffsetDateTime.now());
            publish(annotation, logBuilder.build(), output, failure);
        }
    }

    /**
     * Queues the record, or writes it at once, with the object names the queue's listener would fill in, when the
     * annotation asks for it. A record that cannot be queued or written fails a call that succeeded; a call that failed
     * keeps its own error, with the audit failure attached.
     */
    private void publish(AuditLogged annotation, LogRecord logRecord, AuditLogOutput output, Exception failure) {
        try {
            if (annotation.synchronous()) {
                auditLogInternalService.log(auditLogEnhancer.withObjectIdentities(logRecord), output);
            } else {
                auditLogsProducer.produceMessage(new AuditLogMessage(logRecord, output));
            }
        } catch (RuntimeException auditFailure) {
            if (failure == null) {
                throw auditFailure;
            }
            failure.addSuppressed(auditFailure);
        }
    }

    /**
     * Appends the recorded denied permission to the audit message, or returns the original message when no permission
     * was recorded.
     */
    private static String appendDeniedPermission(String message) {
        String resourceName = AuthHelper.getDeniedPermissionResource();
        String resourceActionName = AuthHelper.getDeniedPermissionResourceAction();
        if (resourceName == null || resourceActionName == null) {
            return message;
        }
        return "%s. Required '%s' action permission for resource '%s'"
                .formatted(message, BeautificationUtil.camelToHumanForm(resourceActionName),
                        Resource.findByCode(resourceName).getLabel());
    }

    /**
     * Reads the request-scoped {@link AuditResultOverride}. Audited methods invoked outside an HTTP request (e.g. in
     * tests) have no request-scoped instance to resolve, in which case there is no override and the operation result
     * defaults to SUCCESS.
     */
    private OperationResult resolveResultOverride() {
        if (RequestContextHolder.getRequestAttributes() == null) {
            return null;
        }
        return auditResultOverride.consume();
    }

    /** Same request-scope caveat as {@link #resolveResultOverride()}. */
    private AuditAffiliationOverride.Affiliation resolveAffiliationOverride() {
        if (RequestContextHolder.getRequestAttributes() == null) {
            return null;
        }
        return auditAffiliationOverride.consume();
    }

    /**
     * Fills in the operation a body discovered, for a method annotated with {@link Operation#UNKNOWN} only. A frame
     * with a concrete operation leaves the override alone, so a nested audited call cannot take the value from the
     * frame that is waiting for it.
     */
    private void applyOperationOverride(AuditLogged annotation, LogRecord.LogRecordBuilder logBuilder) {
        if (annotation.operation() != Operation.UNKNOWN || RequestContextHolder.getRequestAttributes() == null) {
            return;
        }
        Operation discovered = auditOperationOverride.consume();
        if (discovered != null) {
            logBuilder.operation(discovered);
        }
    }

    private void setResourceRecords(LogData logData, boolean isDeleteOperation,
            List<ResourceObjectIdentity> deletedObjectsIdentities, AuditLogged annotation,
            LogRecord.LogRecordBuilder logBuilder, List<ResourceObjectIdentity> deletedAffiliatedObjectsIdentities) {
        ResourceRecord resourceRecord;
        if (isDeleteOperation) {
            resourceRecord = new ResourceRecord(logData.resource(), deletedObjectsIdentities);
        } else {
            resourceRecord = constructResourceRecord(false, logData.resource(), logData.resourceUuids(),
                    annotation.name().isEmpty() ? logData.resourceName() : annotation.name());
        }
        logBuilder.resource(resourceRecord);
        if (logData.affiliatedResource() != Resource.NONE) {
            ResourceRecord affiliatedResourceRecord;
            if (isDeleteOperation) {
                affiliatedResourceRecord = new ResourceRecord(logData.affiliatedResource(),
                        deletedAffiliatedObjectsIdentities);
            } else {
                affiliatedResourceRecord = constructResourceRecord(true, logData.affiliatedResource(),
                        logData.affiliatedResourceUuids(), logData.affiliatedResourceName());
            }
            logBuilder.affiliatedResource(affiliatedResourceRecord);
        }
    }

    private LogData constructLogData(AuditLogged annotation, LogRecord.LogRecordBuilder logBuilder,
            Parameter[] parameters, Object[] parameterValues, boolean verbose) {

        Map<String, Object> data = new LinkedHashMap<>();
        Resource resource = null;
        String resourceName = null;
        List<UUID> resourceUuids = null;
        Resource affiliatedResource = null;
        String affiliatedResourceName = null;
        List<UUID> affiliatedResourceUuids = null;

        if (parameters != null && parameterValues != null) {
            for (int i = 0; i < parameters.length; i++) {
                String parameterName = parameters[i].getName();
                Object parameterValue = parameterValues[i];

                LogResource logResource = parameters[i].getAnnotation(LogResource.class);
                List<UUID> paramResourceUuids = getResourceUuidsFromParameter(logResource, parameterName,
                        parameterValue);
                String paramResourceName = getResourceNameFromParameter(logResource, parameterValue);
                Resource paramResource = getResourceFromParameter(logResource, parameterValue);

                boolean isAffiliated = logResource != null && logResource.affiliated();
                if (isAffiliated) {
                    if (paramResourceUuids != null) {
                        affiliatedResourceUuids = paramResourceUuids;
                    }
                    if (paramResourceName != null) {
                        affiliatedResourceName = paramResourceName;
                    }
                    if (paramResource != null) {
                        affiliatedResource = paramResource;
                    }
                } else {
                    if (paramResourceUuids != null) {
                        resourceUuids = paramResourceUuids;
                    }
                    if (paramResourceName != null) {
                        resourceName = paramResourceName;
                    }
                    if (paramResource != null) {
                        resource = paramResource;
                    }
                }

                if ((paramResourceUuids == null || paramResourceName == null)
                        && parameterValues[i] instanceof Loggable loggable) {
                    if (paramResourceUuids == null && !loggable.toLogResourceObjectsUuids().isEmpty()) {
                        resourceUuids = loggable.toLogResourceObjectsUuids();
                    }
                    if (paramResourceName == null && !loggable.toLogResourceObjectsNames().isEmpty()) {
                        resourceName = loggable.toLogResourceObjectsNames().getFirst();
                    }
                }

                if (verbose && !parameters[i].isAnnotationPresent(Sensitive.class)) {
                    if (parameterValue instanceof Optional<?> optional) {
                        parameterValue = optional.orElse(null);
                    }
                    data.put(parameterName, LogRedaction.data(parameterValue));
                }
            }
        }

        if (resource == null) {
            resource = annotation.resource();
        }
        if (affiliatedResource == null) {
            affiliatedResource = annotation.affiliatedResource();
        }

        Operation operation = annotation.operation();
        logBuilder.operation(operation);
        if (!data.isEmpty()) {
            logBuilder.additionalData(data);
        }

        return new LogData(resource, resourceName, resourceUuids, affiliatedResource, affiliatedResourceName,
                affiliatedResourceUuids, operation);
    }

    private Resource getResourceFromParameter(LogResource logResource, Object parameterValue) {
        return logResource != null && logResource.resource() && parameterValue instanceof Resource resourceInstance
                ? resourceInstance
                : null;
    }

    private List<UUID> getResourceUuidsFromParameter(LogResource logResource, String parameterName,
            Object parameterValue) {
        if (parameterValue == null) {
            return null;
        }
        if (logResource != null) {
            if (logResource.uuid()) {
                if (parameterValue instanceof Optional<?> optional) {
                    if (optional.isEmpty()) {
                        return null;
                    }
                    parameterValue = optional.get();
                }

                // A null element carries no identity to audit -- and this read happens before the advised method
                // runs, so dereferencing it would turn the caller's malformed element into a 500 the endpoint
                // never gets to answer for. Jackson produces one from an empty JSON string (core#2293).
                return parameterValue instanceof List<?> listValues
                        ? new ArrayList<>(listValues
                                .stream()
                                .filter(Objects::nonNull)
                                .map(v -> UUID.fromString(v.toString()))
                                .toList())
                        : (parameterValue instanceof Optional<?> optional && optional.isPresent()
                                ? new ArrayList<>(List.of(UUID.fromString(optional.get().toString())))
                                : new ArrayList<>(List.of(UUID.fromString(parameterValue.toString()))));
            }
            return null;
        }
        if (parameterName.equalsIgnoreCase("uuid")) {
            if (parameterValue instanceof String paramString) {
                return new ArrayList<>(List.of(UUID.fromString(paramString)));
            }
            if (parameterValue instanceof UUID paramUuid) {
                return new ArrayList<>(List.of(paramUuid));
            }
        }

        return null;
    }

    private String getResourceNameFromParameter(LogResource logResource, Object parameterValue) {
        if (logResource != null) {
            if (logResource.name()) {
                return parameterValue instanceof IPlatformEnum platformEnum
                        ? platformEnum.getCode()
                        : parameterValue.toString();
            }
            return null;
        }
        if (parameterValue instanceof Named named) {
            return named.getName();
        }
        return null;
    }

    private ResourceRecord constructResourceRecord(boolean affiliated, Resource resource, List<UUID> resourceUuids,
            String resourceName) {
        List<ResourceObjectIdentity> objects = null;

        // If there are more UUIDs, for now it is assumed that names are not available (neither from MDC), and we will
        // only add them without name
        if (resourceUuids != null && resourceUuids.size() > 1) {
            objects = new ArrayList<>(
                    resourceUuids.stream().map(uuid -> new ResourceObjectIdentity(null, uuid)).toList());
        } else if (resourceUuids == null || resourceUuids.size() == 1) { // For empty list, objects are null
            // Otherwise there is only one resource object
            ResourceObjectIdentity objectIdentityFromMDC = getObjectIdentityFromMDC(resourceUuids, resourceName,
                    affiliated, resource);
            if (objectIdentityFromMDC != null) {
                objects = new ArrayList<>(List.of(objectIdentityFromMDC));
            }
        }

        return new ResourceRecord(resource, objects);
    }

    private ResourceObjectIdentity getObjectIdentityFromMDC(List<UUID> resourceUuids, String resourceName,
            boolean affiliated, Resource resource) {
        UUID loggedResourceUuid = resourceUuids == null ? null : resourceUuids.getFirst();
        String loggedResourceName = resourceName;
        // If one at least of these is missing, try to enhance it from MDC
        if (loggedResourceName == null || loggedResourceUuid == null) {
            ResourceRecord storedResource = LoggingHelper.getLogResourceInfo(affiliated);
            if (objectIdentityAvailable(resource, storedResource)) {
                ResourceObjectIdentity objectIdentity = storedResource.objects().getFirst();
                // If UUID is missing and the name is same, add the stored UUID (or if both are missing)
                if (loggedResourceUuid == null
                        && (Objects.equals(objectIdentity.name(), resourceName) || resourceName == null)) {
                    loggedResourceUuid = objectIdentity.uuid();
                }
                // If name is missing and the UUID is same, add the stored name (or if both are missing)
                if (loggedResourceName == null
                        && (objectIdentity.uuid().equals(loggedResourceUuid) || loggedResourceUuid == null)) {
                    loggedResourceName = objectIdentity.name();
                }
            }

        }
        // If both stay null, return null
        return getResourceObjectIdentity(loggedResourceName, loggedResourceUuid);
    }

    private static ResourceObjectIdentity getResourceObjectIdentity(String loggedResourceName,
            UUID loggedResourceUuid) {
        return loggedResourceName == null && loggedResourceUuid == null
                ? null
                : new ResourceObjectIdentity(loggedResourceName, loggedResourceUuid);
    }

    private static boolean objectIdentityAvailable(Resource resource, ResourceRecord storedResource) {
        return storedResource != null && Objects.equals(storedResource.type(), resource)
                && storedResource.objects() != null && !storedResource.objects().isEmpty();
    }

    private void addDataFromResponse(LogRecord.LogRecordBuilder builder, Object response) {
        Serializable responseOperationData = null;
        if (response != null) {
            if (response instanceof ResponseEntity<?> responseEntity) {
                response = responseEntity.getBody();
            }

            if (response instanceof Loggable loggable) {
                responseOperationData = loggable.toLogData();
            }
        }
        if (responseOperationData == null && RequestContextHolder.getRequestAttributes() != null) {
            responseOperationData = auditOperationDataOverride.consume();
        }
        builder.operationData(responseOperationData);
    }

    private record LogData(Resource resource, String resourceName, List<UUID> resourceUuids,
            Resource affiliatedResource, String affiliatedResourceName, List<UUID> affiliatedResourceUuids,
            Operation operation) {
    }

}
