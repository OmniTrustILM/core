package com.otilm.core.api.web;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.core.web.ConnectorController;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.connector.ConnectDto;
import com.otilm.api.model.client.connector.ConnectRequestDto;
import com.otilm.api.model.client.connector.ConnectorRequestDto;
import com.otilm.api.model.client.connector.ConnectorUpdateRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.HealthDto;
import com.otilm.api.model.common.UuidDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorDto;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.core.aop.AuditLogged;
import com.otilm.core.logging.LogResource;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.ConnectorExternalService;
import com.otilm.core.util.converter.FunctionGroupCodeConverter;
import com.otilm.core.util.converter.OptionalEnumConverter;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@RestController("connectorControllerV1")
public class ConnectorControllerImpl implements ConnectorController {

    private static final String FUNCTION_GROUP_PARAM = "functionGroup";
    private static final String STATUS_PARAM = "status";

    private ConnectorExternalService connectorService;

    @Autowired
    public void setConnectorService(ConnectorExternalService connectorService) {
        this.connectorService = connectorService;
    }

    @InitBinder
    public void initBinder(final WebDataBinder webdataBinder) {
        webdataBinder.registerCustomEditor(FunctionGroupCode.class, new FunctionGroupCodeConverter());
    }

    // All three list filters have the type Optional.class, so each editor is limited to its filter by parameter name.
    @InitBinder(FUNCTION_GROUP_PARAM)
    public void initFunctionGroupFilterBinder(final WebDataBinder webdataBinder) {
        webdataBinder.registerCustomEditor(Optional.class, new OptionalEnumConverter<>(FunctionGroupCode::findByCode));
    }

    @InitBinder(STATUS_PARAM)
    public void initStatusFilterBinder(final WebDataBinder webdataBinder) {
        webdataBinder.registerCustomEditor(Optional.class, new OptionalEnumConverter<>(ConnectorStatus::findByCode));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.LIST)
    public List<ConnectorDto> listConnectors(
            @RequestParam(name = FUNCTION_GROUP_PARAM) Optional<FunctionGroupCode> functionGroup,
            @RequestParam Optional<String> kind, @RequestParam(name = STATUS_PARAM) Optional<ConnectorStatus> status)
            throws NotFoundException {
        return connectorService.listConnectors(SecurityFilter.create(), functionGroup, kind, status);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.APPROVE)
    public void bulkApprove(@LogResource(uuid = true) List<String> uuids)
            throws NotFoundException, ValidationException {
        connectorService.approve(SecuredUUID.fromList(uuids));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.RECONNECT)
    public void bulkReconnect(@LogResource(uuid = true) List<String> uuids)
            throws ValidationException, NotFoundException, ConnectorException {
        connectorService.reconnect(SecuredUUID.fromList(uuids));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.DETAIL)
    public ConnectorDto getConnector(@LogResource(uuid = true) @PathVariable String uuid)
            throws NotFoundException, ConnectorException {
        return connectorService.getConnector(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.CREATE)
    public ResponseEntity<?> createConnector(@RequestBody ConnectorRequestDto request)
            throws AlreadyExistException, ConnectorException, AttributeException, NotFoundException {
        ConnectorDto connectorDto = connectorService.createConnector(request);

        URI location = ServletUriComponentsBuilder
                .fromCurrentRequest()
                .path("/{uuid}")
                .buildAndExpand(connectorDto.getUuid())
                .toUri();
        UuidDto dto = new UuidDto();
        dto.setUuid(connectorDto.getUuid());
        return ResponseEntity.created(location).body(dto);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.UPDATE)
    public ConnectorDto editConnector(@LogResource(uuid = true) @PathVariable String uuid,
            @RequestBody ConnectorUpdateRequestDto request)
            throws ConnectorException, AttributeException, NotFoundException {
        return connectorService.editConnector(SecuredUUID.fromString(uuid), request);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.DELETE)
    public void deleteConnector(@LogResource(uuid = true) @PathVariable String uuid) throws NotFoundException {
        connectorService.deleteConnector(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.CONNECT)
    public List<ConnectDto> connect(@RequestBody ConnectRequestDto request)
            throws ValidationException, ConnectorException {
        return connectorService.connect(request);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.RECONNECT)
    public List<ConnectDto> reconnect(@LogResource(uuid = true) @PathVariable String uuid)
            throws ValidationException, NotFoundException, ConnectorException {
        return connectorService.reconnect(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.APPROVE)
    public void approve(@LogResource(uuid = true) @PathVariable String uuid)
            throws NotFoundException, ValidationException {
        connectorService.approve(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.CHECK_HEALTH)
    public HealthDto checkHealth(@LogResource(uuid = true) @PathVariable String uuid)
            throws NotFoundException, ValidationException, ConnectorException {
        return connectorService.checkHealth(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.ATTRIBUTE, affiliatedResource = Resource.CONNECTOR,
            operation = Operation.LIST_ATTRIBUTES)
    public List<BaseAttribute> getAttributes(@LogResource(uuid = true, affiliated = true) @PathVariable String uuid,
            @PathVariable FunctionGroupCode functionGroup, @LogResource(name = true) @PathVariable String kind)
            throws NotFoundException, ConnectorException {
        return connectorService.getAttributes(SecuredUUID.fromString(uuid), functionGroup, kind);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.ATTRIBUTE, affiliatedResource = Resource.CONNECTOR,
            operation = Operation.VALIDATE_ATTRIBUTES)
    public void validateAttributes(@LogResource(uuid = true, affiliated = true) @PathVariable String uuid,
            @PathVariable String functionGroup, @LogResource(name = true) @PathVariable String kind,
            @RequestBody List<RequestAttribute> attributes) throws NotFoundException, ConnectorException {
        connectorService
                .validateAttributes(SecuredUUID.fromString(uuid), FunctionGroupCode.findByCode(functionGroup),
                        attributes, kind);
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.ATTRIBUTE, affiliatedResource = Resource.CONNECTOR,
            operation = Operation.LIST_ATTRIBUTES)
    public Map<FunctionGroupCode, Map<String, List<BaseAttribute>>> getAttributesAll(
            @LogResource(uuid = true, affiliated = true) String uuid) throws NotFoundException, ConnectorException {
        return connectorService.getAllAttributesOfConnector(SecuredUUID.fromString(uuid));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.DELETE)
    public List<BulkActionMessageDto> bulkDeleteConnector(@LogResource(uuid = true) List<String> uuids)
            throws NotFoundException, ValidationException, ConnectorException {
        return connectorService.bulkDeleteConnector(SecuredUUID.fromList(uuids));
    }

    @Override
    @AuditLogged(module = Module.CORE, resource = Resource.CONNECTOR, operation = Operation.FORCE_DELETE)
    public List<BulkActionMessageDto> forceDeleteConnector(@LogResource(uuid = true) List<String> uuids)
            throws NotFoundException, ValidationException {
        return connectorService.forceDeleteConnector(SecuredUUID.fromList(uuids));
    }
}
