package com.otilm.core.service.handler;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorInfo;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorInterfaceInfo;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.HealthInfo;
import com.otilm.api.model.client.connector.v2.InfoResponse;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.core.connector.v2.ConnectInfo;
import com.otilm.api.model.core.connector.v2.ConnectInfoV2;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorContentSigningDeclaration;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.repository.ConnectorContentSigningDeclarationRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.service.writer.KeyTransferCapabilityWriter;
import com.otilm.core.signing.contentsigning.declaration.SignatureLevelNames;
import com.otilm.core.signing.formatting.SignatureFormattingInterfaces;
import com.otilm.core.util.NullUtil;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component(ConnectorVersion.Codes.V2)
public class ConnectorV2Adapter implements ConnectorAdapter {

    private static final Logger logger = LoggerFactory.getLogger(ConnectorV2Adapter.class);

    private ConnectorApiFactory connectorApiFactory;
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    private KeyTransferCapabilityWriter keyTransferCapabilityWriter;
    private ConnectorContentSigningDeclarationRepository contentSigningDeclarationRepository;

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Autowired
    public void setKeyTransferCapabilityWriter(KeyTransferCapabilityWriter keyTransferCapabilityWriter) {
        this.keyTransferCapabilityWriter = keyTransferCapabilityWriter;
    }

    @Autowired
    public void setContentSigningDeclarationRepository(
            ConnectorContentSigningDeclarationRepository contentSigningDeclarationRepository) {
        this.contentSigningDeclarationRepository = contentSigningDeclarationRepository;
    }

    @Autowired
    public void setConnectorInterfaceRepository(ConnectorInterfaceRepository connectorInterfaceRepository) {
        this.connectorInterfaceRepository = connectorInterfaceRepository;
    }

    @Override
    public ConnectorVersion getVersion() {
        return ConnectorVersion.V2;
    }

    @Override
    public ConnectorInfo getInfo(ApiClientConnectorInfo connectorInfo) throws ConnectorException {
        return connectorApiFactory.getInfoApiClientV2(connectorInfo).getConnectorInfo(connectorInfo).getConnector();
    }

    @Override
    public HealthInfo checkHealth(ApiClientConnectorInfo connectorInfo) throws ConnectorException {
        return connectorApiFactory.getHealthApiClientV2(connectorInfo).checkHealth(connectorInfo);
    }

    @Override
    public ConnectInfoV2 checkConnection(ApiClientConnectorInfo connectorInfo) throws ConnectorException {
        InfoResponse infoResponse = connectorApiFactory
                .getInfoApiClientV2(connectorInfo)
                .getConnectorInfo(connectorInfo);

        ConnectInfoV2 connectInfo = new ConnectInfoV2();
        connectInfo.setConnectorUuid(NullUtil.parseUuidOrNull(connectorInfo.getUuid()));
        connectInfo.setConnector(infoResponse.getConnector());
        connectInfo.setInterfaces(infoResponse.getInterfaces());
        if (servesContentSigning(connectInfo)) {
            connectInfo
                    .setSignatureFormattingDeclaration(
                            SignatureLevelNames.withEveryLevelNamed(declarationOf(connectorInfo)));
        }
        return connectInfo;
    }

    /** The connector has already answered its info. A 404 or 500 here therefore marks a faulty connector. */
    private SignatureFormattingDeclarationDto declarationOf(ApiClientConnectorInfo connectorInfo)
            throws ConnectorException {
        try {
            return connectorApiFactory
                    .getSignatureFormattingApiClientV2(connectorInfo)
                    .getFormattingDeclaration(connectorInfo);
        } catch (ConnectorEntityNotFoundException | ConnectorServerException e) {
            throw new ConnectorException("Unable to read the content-signing declaration: " + e.getMessage(), e,
                    connectorInfo);
        }
    }

    /**
     * Requires the info, health and metrics interfaces and at least one functional interface. Refuses an interface
     * entry that has no code, a signing workflow advertised on the wrong signatureFormatting version, and a
     * content-signing formatting connector without a declaration.
     */
    @Override
    public void validateConnection(ConnectInfo connectInfoV2) {
        ConnectInfoV2 connectInfo = (ConnectInfoV2) connectInfoV2;

        // Validate that mandatory interfaces are present in list of interfaces provided by the Connector and also at
        // least one other functional provider
        EnumSet<ConnectorInterface> mandatoryInterfaces = EnumSet
                .copyOf(List.of(ConnectorInterface.INFO, ConnectorInterface.HEALTH, ConnectorInterface.METRICS));
        Set<ConnectorInterface> implementedInterfaces = connectInfo
                .getInterfaces()
                .stream()
                .map(ConnectorInterfaceInfo::getCode)
                .collect(Collectors.toSet());

        // A malformed /v2/info can carry an interface entry with no code; reject it before dereferencing categories.
        if (implementedInterfaces.contains(null)) {
            throw new ValidationException("Connector returned an interface entry with no code.");
        }

        if (!implementedInterfaces.containsAll(mandatoryInterfaces)) {
            mandatoryInterfaces.removeAll(implementedInterfaces);
            throw new ValidationException("Connector is missing mandatory interfaces: "
                    + String.join(", ", mandatoryInterfaces.stream().map(ConnectorInterface::getLabel).toList()));
        }

        boolean hasFunctionalInterface = implementedInterfaces
                .stream()
                .anyMatch(i -> i.getCategory() == ConnectorInterface.InterfaceCategory.FUNCTIONAL);
        if (!hasFunctionalInterface) {
            throw new ValidationException(
                    "Connector is missing any functional interface. At least one functional interface must be implemented in addition to mandatory interfaces.");
        }

        connectInfo.getInterfaces().forEach(SignatureFormattingInterfaces::requireWorkflowsOnTheirVersion);

        if (servesContentSigning(connectInfo) && connectInfo.getSignatureFormattingDeclaration() == null) {
            throw new ValidationException(
                    "A content-signing formatting connector must send its content-signing declaration.");
        }
    }

    @Override
    public void updateConnectorFunctions(Connector connector, ConnectInfo connectInfo)
            throws ConnectorException, NotFoundException {
        ConnectInfoV2 connectInfoV2 = (ConnectInfoV2) connectInfo;

        // Get existing interfaces from DB
        Set<ConnectorInterfaceEntity> existingInterfaces = connector.getInterfaces();

        // Build a map of existing interfaces by code+version for quick lookup
        Map<String, ConnectorInterfaceEntity> existingMap = existingInterfaces
                .stream()
                .collect(Collectors.toMap(e -> e.getInterfaceCode().getCode() + ":" + e.getVersion(), e -> e));

        // Track which interfaces are in the new info
        Set<String> newInterfaceKeys = new HashSet<>();

        // Process interfaces from ConnectInfoV2
        for (ConnectorInterfaceInfo interfaceInfo : connectInfoV2.getInterfaces()) {
            String key = interfaceInfo.getCode().getCode() + ":" + interfaceInfo.getVersion();
            newInterfaceKeys.add(key);

            ConnectorInterfaceEntity existing = existingMap.get(key);
            if (existing != null) {
                // Interface with same code and version exists - update features if changed
                if (!Objects.equals(existing.getFeatures(), interfaceInfo.getFeatures())) {
                    existing.setFeatures(interfaceInfo.getFeatures());
                    connectorInterfaceRepository.save(existing);
                }
                // Skip if nothing changed
            } else {
                // Create new interface entity
                ConnectorInterfaceEntity newInterface = new ConnectorInterfaceEntity();
                newInterface.setConnectorUuid(connector.getUuid());
                newInterface.setInterfaceCode(interfaceInfo.getCode());
                newInterface.setVersion(interfaceInfo.getVersion());
                newInterface.setFeatures(interfaceInfo.getFeatures());
                connectorInterfaceRepository.save(newInterface);
                connector.getInterfaces().add(newInterface);
            }
        }

        // Collect interfaces to remove first, then remove them
        List<ConnectorInterfaceEntity> toRemove = existingInterfaces
                .stream()
                .filter(existing -> !newInterfaceKeys
                        .contains(existing.getInterfaceCode().getCode() + ":" + existing.getVersion()))
                .toList();

        if (!toRemove.isEmpty()) {
            // Remove interfaces that are no longer present in ConnectInfoV2
            for (ConnectorInterfaceEntity interfaceToRemove : toRemove) {
                connectorInterfaceRepository.delete(interfaceToRemove);
                connector.getInterfaces().remove(interfaceToRemove);
            }
            logger.debug("Removed {} interfaces", toRemove.size());
        }

        // A re-registered connector may import or export something else now, whether or not its declared features
        // changed.
        keyTransferCapabilityWriter.forgetForConnector(connector.getUuid());
        syncContentSigningDeclaration(connector, connectInfoV2);
    }

    private void syncContentSigningDeclaration(Connector connector, ConnectInfoV2 connectInfo) {
        if (servesContentSigning(connectInfo)) {
            SignatureFormattingDeclarationDto declaration = Objects
                    .requireNonNull(connectInfo.getSignatureFormattingDeclaration(),
                            "validateConnection refuses a content-signing formatting connector without a declaration");
            contentSigningDeclarationRepository
                    .save(new ConnectorContentSigningDeclaration(connector.getUuid(), declaration));
        } else {
            contentSigningDeclarationRepository.deleteById(connector.getUuid());
        }
    }

    private static boolean servesContentSigning(ConnectInfoV2 connectInfo) {
        return connectInfo.getInterfaces().stream().anyMatch(SignatureFormattingInterfaces::servesContentSigning);
    }
}
