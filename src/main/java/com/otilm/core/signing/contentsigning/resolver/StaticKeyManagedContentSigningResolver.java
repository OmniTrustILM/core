package com.otilm.core.signing.contentsigning.resolver;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.resolved.ResolvedManagedContentSigningProfile;
import com.otilm.core.model.signing.resolved.ResolvedManagedScheme;
import com.otilm.core.model.signing.workflow.ManagedContentSigningWorkflow;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.signing.contentsigning.TimestampSourceResolver;
import com.otilm.core.signing.contentsigning.declaration.ContentSigningDeclarations;
import com.otilm.core.signing.contentsigning.formatting.ContentSigningFormattingDefinitions;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.signing.engine.resolver.ManagedSchemeResolver;
import com.otilm.core.signing.engine.resolver.SigningProfileResolver;
import com.otilm.core.signing.formatting.FormattingAttributeDefinitions;
import com.otilm.core.signing.formatting.FormattingAttributesCheck;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Resolves a {@link SigningProfileModel} with a {@link ManagedContentSigningWorkflow} into the transient
 * {@link ResolvedManagedContentSigningProfile}.
 */
@Component
public class StaticKeyManagedContentSigningResolver implements SigningProfileResolver {

    private final ManagedSchemeResolver schemeResolver;
    private final ConnectorInternalService connectorService;
    private final TimestampSourceResolver timestampSourceResolver;
    private final FormattingAttributeDefinitions formattingAttributeDefinitions;
    private final ContentSigningDeclarations declarations;

    public StaticKeyManagedContentSigningResolver(ManagedSchemeResolver schemeResolver,
            ConnectorInternalService connectorService, TimestampSourceResolver timestampSourceResolver,
            FormattingAttributeDefinitions formattingAttributeDefinitions, ContentSigningDeclarations declarations) {
        this.schemeResolver = schemeResolver;
        this.connectorService = connectorService;
        this.timestampSourceResolver = timestampSourceResolver;
        this.formattingAttributeDefinitions = formattingAttributeDefinitions;
        this.declarations = declarations;
    }

    @Override
    public boolean supports(SigningProfileModel<?, ?> profile) {
        return profile.workflow() instanceof ManagedContentSigningWorkflow;
    }

    /**
     * Checks the saved profile values against the cached formatter listing. The engine checks signing request
     * attributes against the same listing.
     */
    @Override
    public ResolvedManagedContentSigningProfile resolve(SigningProfileModel<?, ?> model) throws SigningEngineException {
        ManagedContentSigningWorkflow workflow = (ManagedContentSigningWorkflow) model.workflow();
        ResolvedManagedScheme resolvedScheme = schemeResolver.resolve(model.name(), model.signingScheme());
        ApiClientConnectorInfo connector = resolveFormattingConnector(workflow.signatureFormattingConnectorUuid());
        SignatureFamilyDeclarationDto familyDeclaration = requireDeclaredFamily(workflow);
        ContentSigningFormattingDefinitions formattingDefinitions = formattingAttributeDefinitions
                .forContentSigning(connector, workflow);
        FormattingAttributesCheck
                .requireValid(model.name(), formattingDefinitions.all(),
                        workflow.signatureFormattingConnectorAttributes());
        String timestampSourceProfileName = workflow.level() == SignatureLevel.SIGNED
                ? null
                : timestampSourceResolver.profileNameFor(workflow.timestampSourceProfileUuid());

        return new ResolvedManagedContentSigningProfile(model.uuid(), model.name(), model.description(),
                model.version(), model.enabled(), model.enabledProtocols(),
                workflow.signatureFormattingConnectorAttributes(), formattingDefinitions,
                workflow.allowedSigningRequestAttributes(), familyDeclaration, workflow.level(),
                timestampSourceProfileName, workflow.certificatePurpose(), connector, resolvedScheme);
    }

    private ApiClientConnectorInfo resolveFormattingConnector(UUID connectorUuid) throws SigningEngineException {
        try {
            return connectorService.getConnectorForApiClient(connectorUuid);
        } catch (NotFoundException e) {
            throw new SigningEngineException(SigningEngineFailure.MISCONFIGURED,
                    "Signature formatting connector not found: " + connectorUuid, e,
                    "Internal error: signing configuration is invalid");
        }
    }

    /** A reconnect may have dropped the family from the connector's declaration since the profile was saved. */
    private SignatureFamilyDeclarationDto requireDeclaredFamily(ManagedContentSigningWorkflow workflow)
            throws SigningEngineException {
        UUID connectorUuid = workflow.signatureFormattingConnectorUuid();
        return declarations
                .family(connectorUuid, workflow.family())
                .orElseThrow(() -> new SigningEngineException(SigningEngineFailure.MISCONFIGURED,
                        "Signature formatting connector %s does not declare the %s family"
                                .formatted(connectorUuid, workflow.family()),
                        "Internal error: signing configuration is invalid"));
    }

}
