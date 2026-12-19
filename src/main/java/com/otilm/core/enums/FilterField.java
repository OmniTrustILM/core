package com.otilm.core.enums;

import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.discovery.v2.DiscoveredItemPayloadDto;
import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cbom.CbomAssetSyncState;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.CvcTerminalType;
import com.otilm.api.model.core.certificate.RenewalWindowSource;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.connector.AuthType;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.cryptoasset.PqcVerdict;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.logging.enums.ActorType;
import com.otilm.api.model.core.logging.enums.AuthMethod;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.logging.enums.OperationResult;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.cbom.asset.ServedAssetType;
import com.otilm.core.dao.entity.Approval_;
import com.otilm.core.dao.entity.AuditLog_;
import com.otilm.core.dao.entity.Audited_;
import com.otilm.core.dao.entity.Cbom_;
import com.otilm.core.dao.entity.CertificateLocation_;
import com.otilm.core.dao.entity.CertificateProtocolAssociation_;
import com.otilm.core.dao.entity.CertificateRelation_;
import com.otilm.core.dao.entity.CertificateRenewalInfo_;
import com.otilm.core.dao.entity.CertificateRequestEntity_;
import com.otilm.core.dao.entity.Certificate_;
import com.otilm.core.dao.entity.Comment_;
import com.otilm.core.dao.entity.Connector2FunctionGroup_;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity_;
import com.otilm.core.dao.entity.Connector_;
import com.otilm.core.dao.entity.CryptographicKeyItem_;
import com.otilm.core.dao.entity.CryptographicKey_;
import com.otilm.core.dao.entity.CvcCertificateEntity_;
import com.otilm.core.dao.entity.Discovery_;
import com.otilm.core.dao.entity.EntityInstanceReference_;
import com.otilm.core.dao.entity.FunctionGroup_;
import com.otilm.core.dao.entity.Group_;
import com.otilm.core.dao.entity.Location_;
import com.otilm.core.dao.entity.OwnerAssociation_;
import com.otilm.core.dao.entity.RaProfile_;
import com.otilm.core.dao.entity.ResourceObjectAssociation_;
import com.otilm.core.dao.entity.ScheduledJob_;
import com.otilm.core.dao.entity.Secret2SyncVaultProfile_;
import com.otilm.core.dao.entity.Secret_;
import com.otilm.core.dao.entity.TokenInstanceReference_;
import com.otilm.core.dao.entity.TokenProfile_;
import com.otilm.core.dao.entity.TrustedCertificate_;
import com.otilm.core.dao.entity.VaultInstance_;
import com.otilm.core.dao.entity.VaultProfile_;
import com.otilm.core.dao.entity.X509CertificateEntity_;
import com.otilm.core.dao.entity.X509CertificateRequestEntity_;
import com.otilm.core.dao.entity.acme.AcmeAccount_;
import com.otilm.core.dao.entity.acme.AcmeProfile_;
import com.otilm.core.dao.entity.cbom.CryptoAssetSearchOccurrence_;
import com.otilm.core.dao.entity.cbom.CryptoAssetSource_;
import com.otilm.core.dao.entity.cbom.CryptoAsset_;
import com.otilm.core.dao.entity.cmp.CmpProfile_;
import com.otilm.core.dao.entity.est.EstProfile_;
import com.otilm.core.dao.entity.oid.CustomOidEntry_;
import com.otilm.core.dao.entity.oid.RdnAttributeTypeCustomOidEntry_;
import com.otilm.core.dao.entity.scep.ScepProfile_;
import com.otilm.core.dao.entity.signing.SigningProfile_;
import com.otilm.core.dao.entity.signing.SigningRecord_;
import com.otilm.core.dao.entity.signing.TimeQualityConfiguration_;
import com.otilm.core.dao.entity.signing.TspProfile_;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.cbom.CryptoAssetIdentityGuard;
import jakarta.persistence.Entity;
import jakarta.persistence.metamodel.Attribute;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import lombok.Getter;
import org.hibernate.Hibernate;

@Getter
public enum FilterField {

    // Certificate
    COMMON_NAME(Resource.CERTIFICATE, null, null, Certificate_.commonName, "Common Name", SearchFieldTypeEnum.STRING),
    SERIAL_NUMBER(Resource.CERTIFICATE, null, null, Certificate_.serialNumber, Constants.SERIAL_NUMBER,
            SearchFieldTypeEnum.STRING),
    RA_PROFILE_NAME(Resource.CERTIFICATE, Resource.RA_PROFILE, List.of(Certificate_.raProfile), RaProfile_.name,
            "RA Profile", SearchFieldTypeEnum.LIST, null, null, true, null),
    CERTIFICATE_TYPE(Resource.CERTIFICATE, null, null, Certificate_.certificateType, "Type", SearchFieldTypeEnum.LIST,
            CertificateType.class),
    CERTIFICATE_STATE(Resource.CERTIFICATE, null, null, Certificate_.state, Constants.STATE, SearchFieldTypeEnum.LIST,
            CertificateState.class),
    CERTIFICATE_VALIDATION_STATUS(Resource.CERTIFICATE, null, null, Certificate_.validationStatus, "Validation status",
            SearchFieldTypeEnum.LIST, CertificateValidationStatus.class),
    COMPLIANCE_STATUS(Resource.CERTIFICATE, null, null, Certificate_.complianceStatus, "Compliance Status",
            SearchFieldTypeEnum.LIST, ComplianceStatus.class),
    GROUP_NAME(Resource.CERTIFICATE, Resource.GROUP, List.of(Certificate_.groups), Group_.name, "Groups",
            SearchFieldTypeEnum.LIST, null, null, true, null),
    CERT_LOCATION_NAME(Resource.CERTIFICATE, Resource.LOCATION,
            List.of(Certificate_.locations, CertificateLocation_.location), Location_.name, "Locations",
            SearchFieldTypeEnum.LIST),
    OWNER(Resource.CERTIFICATE, Resource.USER, List.of(Certificate_.owner), OwnerAssociation_.ownerUsername, "Owner",
            SearchFieldTypeEnum.LIST, null, null, true, null),
    ISSUER_COMMON_NAME(Resource.CERTIFICATE, null, null, Certificate_.issuerCommonName, "Issuer Common Name",
            SearchFieldTypeEnum.STRING),
    SIGNATURE_ALGORITHM(Resource.CERTIFICATE, null, null, Certificate_.signatureAlgorithm, "Signature Algorithm",
            SearchFieldTypeEnum.LIST),
    ALT_SIGNATURE_ALGORITHM(Resource.CERTIFICATE, null, null, X509CertificateEntity_.altSignatureAlgorithm,
            "Alternative Signature Algorithm", SearchFieldTypeEnum.LIST),
    FINGERPRINT(Resource.CERTIFICATE, null, null, Certificate_.fingerprint, "Fingerprint", SearchFieldTypeEnum.STRING),
    NOT_AFTER(Resource.CERTIFICATE, null, null, Certificate_.notAfter, "Expires At", SearchFieldTypeEnum.DATETIME),
    NOT_BEFORE(Resource.CERTIFICATE, null, null, Certificate_.notBefore, "Valid From", SearchFieldTypeEnum.DATETIME),
    PUBLIC_KEY_ALGORITHM(Resource.CERTIFICATE, null, null, Certificate_.publicKeyAlgorithm, "Public Key Algorithm",
            SearchFieldTypeEnum.LIST),
    ALT_PUBLIC_KEY_ALGORITHM(Resource.CERTIFICATE, null, null, X509CertificateEntity_.altPublicKeyAlgorithm,
            "Alternative Public Key Algorithm", SearchFieldTypeEnum.LIST),
    KEY_SIZE(Resource.CERTIFICATE, null, null, Certificate_.keySize, "Key Size", SearchFieldTypeEnum.LIST),
    ALT_KEY_SIZE(Resource.CERTIFICATE, null, null, X509CertificateEntity_.altKeySize, "Alternative Key Size",
            SearchFieldTypeEnum.LIST),
    KEY_USAGE(Resource.CERTIFICATE, null, null, X509CertificateEntity_.keyUsage, Constants.KEY_USAGE,
            SearchFieldTypeEnum.LIST, CertificateKeyUsage.class),
    HOLDER_REFERENCE(Resource.CERTIFICATE, null, null, CvcCertificateEntity_.holderReference, "Holder Reference",
            SearchFieldTypeEnum.STRING),
    AUTHORITY_REFERENCE(Resource.CERTIFICATE, null, null, CvcCertificateEntity_.authorityReference,
            "Authority Reference", SearchFieldTypeEnum.STRING),
    CVC_ROLE(Resource.CERTIFICATE, null, null, CvcCertificateEntity_.role, "CVC Role", SearchFieldTypeEnum.LIST),
    CVC_ACCESS_RIGHT(Resource.CERTIFICATE, null, null, CvcCertificateEntity_.accessRights, "CVC Access Right",
            SearchFieldTypeEnum.LIST),
    CVC_TERMINAL_TYPE(Resource.CERTIFICATE, null, null, CvcCertificateEntity_.terminalType, "CVC Terminal Type",
            SearchFieldTypeEnum.LIST, CvcTerminalType.class),
    SUBJECT_TYPE(Resource.CERTIFICATE, null, null, Certificate_.subjectType, "Subject Type", SearchFieldTypeEnum.LIST,
            CertificateSubjectType.class),
    SUBJECT_ALTERNATIVE_NAMES(Resource.CERTIFICATE, null, null, X509CertificateEntity_.subjectAlternativeNames,
            "Subject Alternative Name", SearchFieldTypeEnum.STRING),
    SUBJECTDN(Resource.CERTIFICATE, null, null, X509CertificateEntity_.subjectDn, Constants.SUBJECT_DN,
            SearchFieldTypeEnum.STRING),
    ISSUERDN(Resource.CERTIFICATE, null, null, X509CertificateEntity_.issuerDn, "Issuer DN",
            SearchFieldTypeEnum.STRING),
    ISSUER_SERIAL_NUMBER(Resource.CERTIFICATE, null, null, X509CertificateEntity_.issuerSerialNumber,
            "Issuer Serial Number", SearchFieldTypeEnum.STRING),
    OCSP_VALIDATION(Resource.CERTIFICATE, null, null, Certificate_.certificateValidationResult, "OCSP Validation",
            SearchFieldTypeEnum.LIST, CertificateValidationStatus.class, null, false,
            new String[]{"ocsp_verification", Constants.VALIDATION_CHECK_STATUS}),
    CRL_VALIDATION(Resource.CERTIFICATE, null, null, Certificate_.certificateValidationResult, "CRL Validation",
            SearchFieldTypeEnum.LIST, CertificateValidationStatus.class, null, false,
            new String[]{"crl_verification", Constants.VALIDATION_CHECK_STATUS}),
    SIGNATURE_VALIDATION(Resource.CERTIFICATE, null, null, Certificate_.certificateValidationResult,
            "Signature Validation", SearchFieldTypeEnum.LIST, CertificateValidationStatus.class, null, false,
            new String[]{"signature", Constants.VALIDATION_CHECK_STATUS}),
    PRIVATE_KEY(Resource.CERTIFICATE, Resource.CRYPTOGRAPHIC_KEY, List.of(Certificate_.key, CryptographicKey_.items),
            CryptographicKeyItem_.type, "Has private key", SearchFieldTypeEnum.BOOLEAN, null, KeyType.PRIVATE_KEY,
            false, null),
    TRUSTED_CA(Resource.CERTIFICATE, null, null, X509CertificateEntity_.trustedCa, "Trusted CA",
            SearchFieldTypeEnum.BOOLEAN),
    /** The purposes the certificate's trust row holds; a certificate without a trust row holds none. */
    TRUSTED_FOR(Resource.CERTIFICATE, null, List.of(Certificate_.trust), TrustedCertificate_.purposes, "Trusted for",
            SearchFieldTypeEnum.NATIVE_ARRAY, TrustedCertificatePurpose.class),
    CERTIFICATE_PROTOCOL(Resource.CERTIFICATE, null, List.of(Certificate_.protocolAssociation),
            CertificateProtocolAssociation_.protocol, "Certificate Protocol", SearchFieldTypeEnum.LIST,
            CertificateProtocol.class),
    HYBRID_CERTIFICATE(Resource.CERTIFICATE, null, null, X509CertificateEntity_.hybridCertificate, "Hybrid Certificate",
            SearchFieldTypeEnum.BOOLEAN),
    ARCHIVED(Resource.CERTIFICATE, null, null, Certificate_.archived, "Archived", SearchFieldTypeEnum.BOOLEAN),
    SUCCEEDING_CERTIFICATES(Resource.CERTIFICATE, null, List.of(Certificate_.successorRelations),
            CertificateRelation_.relationType, "Succeeding Certificates", SearchFieldTypeEnum.LIST,
            CertificateRelationType.class),
    PRECEDING_CERTIFICATES(Resource.CERTIFICATE, null, List.of(Certificate_.predecessorRelations),
            CertificateRelation_.relationType, "Preceding Certificates", SearchFieldTypeEnum.LIST,
            CertificateRelationType.class),
    ACME_PROFILE(Resource.CERTIFICATE, Resource.ACME_PROFILE,
            List.of(Certificate_.protocolAssociation, CertificateProtocolAssociation_.acmeProfile), AcmeProfile_.name,
            "ACME Profile", SearchFieldTypeEnum.LIST),
    SCEP_PROFILE(Resource.CERTIFICATE, Resource.SCEP_PROFILE,
            List.of(Certificate_.protocolAssociation, CertificateProtocolAssociation_.scepProfile), ScepProfile_.name,
            "SCEP Profile", SearchFieldTypeEnum.LIST),
    CMP_PROFILE(Resource.CERTIFICATE, Resource.CMP_PROFILE,
            List.of(Certificate_.protocolAssociation, CertificateProtocolAssociation_.cmpProfile), CmpProfile_.name,
            "CMP Profile", SearchFieldTypeEnum.LIST),
    EST_PROFILE(Resource.CERTIFICATE, Resource.EST_PROFILE,
            List.of(Certificate_.protocolAssociation, CertificateProtocolAssociation_.estProfile), EstProfile_.name,
            "EST Profile", SearchFieldTypeEnum.LIST),
    ACME_ACCOUNT(Resource.CERTIFICATE, Resource.ACME_ACCOUNT,
            List.of(Certificate_.protocolAssociation, CertificateProtocolAssociation_.acmeAccount),
            AcmeAccount_.accountId, "ACME Account", SearchFieldTypeEnum.LIST),
    RENEWAL_WINDOW_START(Resource.CERTIFICATE, null, List.of(Certificate_.renewalInfo),
            CertificateRenewalInfo_.windowStart, "Renewal Window Start", SearchFieldTypeEnum.DATETIME),
    RENEWAL_WINDOW_END(Resource.CERTIFICATE, null, List.of(Certificate_.renewalInfo), CertificateRenewalInfo_.windowEnd,
            "Renewal Window End", SearchFieldTypeEnum.DATETIME),
    RENEWAL_WINDOW_SOURCE(Resource.CERTIFICATE, null, List.of(Certificate_.renewalInfo), CertificateRenewalInfo_.source,
            "Renewal Window Source", SearchFieldTypeEnum.LIST, RenewalWindowSource.class),

    // Certificate Request
    CERT_REQUEST_COMMON_NAME(Resource.CERTIFICATE_REQUEST, null, null, CertificateRequestEntity_.commonName,
            "Common Name", SearchFieldTypeEnum.STRING),
    CERT_REQUEST_CERTIFICATE_TYPE(Resource.CERTIFICATE_REQUEST, null, null, CertificateRequestEntity_.certificateType,
            "Certificate Type", SearchFieldTypeEnum.LIST, CertificateType.class),
    CERT_REQUEST_FORMAT(Resource.CERTIFICATE_REQUEST, null, null, CertificateRequestEntity_.certificateRequestFormat,
            "Format", SearchFieldTypeEnum.LIST, CertificateRequestFormat.class),
    CERT_REQUEST_SUBJECT_DN(Resource.CERTIFICATE_REQUEST, null, null, X509CertificateRequestEntity_.subjectDn,
            Constants.SUBJECT_DN, SearchFieldTypeEnum.STRING),
    CERT_REQUEST_PUBLIC_KEY_ALGORITHM(Resource.CERTIFICATE_REQUEST, null, null,
            CertificateRequestEntity_.publicKeyAlgorithm, "Public Key Algorithm", SearchFieldTypeEnum.LIST),
    CERT_REQUEST_ALT_PUBLIC_KEY_ALGORITHM(Resource.CERTIFICATE_REQUEST, null, null,
            X509CertificateRequestEntity_.altPublicKeyAlgorithm, "Alternative Public Key Algorithm",
            SearchFieldTypeEnum.LIST),
    CERT_REQUEST_SIGNATURE_ALGORITHM(Resource.CERTIFICATE_REQUEST, null, null,
            CertificateRequestEntity_.signatureAlgorithm, "Signature Algorithm", SearchFieldTypeEnum.LIST),
    CERT_REQUEST_ALT_SIGNATURE_ALGORITHM(Resource.CERTIFICATE_REQUEST, null, null,
            X509CertificateRequestEntity_.altSignatureAlgorithm, "Alternative Signature Algorithm",
            SearchFieldTypeEnum.LIST),
    CERT_REQUEST_COMPLIANCE_STATUS(Resource.CERTIFICATE_REQUEST, null, null, CertificateRequestEntity_.complianceStatus,
            "Compliance Status", SearchFieldTypeEnum.LIST, ComplianceStatus.class),
    CERT_REQUEST_KEY_USAGE(Resource.CERTIFICATE_REQUEST, null, null, X509CertificateRequestEntity_.keyUsage,
            Constants.KEY_USAGE, SearchFieldTypeEnum.LIST, CertificateKeyUsage.class),
    CERT_REQUEST_SUBJECT_ALTERNATIVE_NAMES(Resource.CERTIFICATE_REQUEST, null, null,
            X509CertificateRequestEntity_.subjectAlternativeNames, "Subject Alternative Name",
            SearchFieldTypeEnum.STRING),

    // Cryptographic Key
    CKI_NAME(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.name, "Name", SearchFieldTypeEnum.STRING),
    CKI_TYPE(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.type, "Key type", SearchFieldTypeEnum.LIST,
            KeyType.class, null, false, null),
    CKI_FORMAT(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.format, "Key format",
            SearchFieldTypeEnum.LIST, KeyFormat.class, null, false, null),
    CKI_STATE(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.state, Constants.STATE,
            SearchFieldTypeEnum.LIST, KeyState.class, null, false, null),
    CKI_CRYPTOGRAPHIC_ALGORITHM(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.keyAlgorithm,
            "Cryptographic algorithm", SearchFieldTypeEnum.LIST, KeyAlgorithm.class, null, false, null),
    CKI_USAGE(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.usage, Constants.KEY_USAGE,
            SearchFieldTypeEnum.LIST, KeyUsage.class, null, false, null),
    CKI_LENGTH(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.length, "Key Size",
            SearchFieldTypeEnum.NUMBER),
    CKI_PARAMETER_SET(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.parameterSet, "Parameter Set",
            SearchFieldTypeEnum.LIST),
    CKI_ENABLED(Resource.CRYPTOGRAPHIC_KEY, null, null, CryptographicKeyItem_.enabled, Constants.ENABLED,
            SearchFieldTypeEnum.BOOLEAN),
    // The key's created, not the item's, because that is the value the listing renders as creationTime.
    CKI_CREATED(Resource.CRYPTOGRAPHIC_KEY, null, List.of(CryptographicKeyItem_.key), Audited_.created,
            Constants.CREATED_AT, SearchFieldTypeEnum.DATETIME),
    CK_TOKEN_PROFILE(Resource.CRYPTOGRAPHIC_KEY, Resource.TOKEN_PROFILE,
            List.of(CryptographicKeyItem_.key, CryptographicKey_.tokenProfile), TokenProfile_.name, "Token profile",
            SearchFieldTypeEnum.LIST),
    CK_TOKEN_INSTANCE(Resource.CRYPTOGRAPHIC_KEY, Resource.TOKEN,
            List.of(CryptographicKeyItem_.key, CryptographicKey_.tokenInstanceReference), TokenInstanceReference_.name,
            "Token instance", SearchFieldTypeEnum.LIST),
    CK_GROUP(Resource.CRYPTOGRAPHIC_KEY, Resource.GROUP, List.of(CryptographicKeyItem_.key, CryptographicKey_.groups),
            Group_.name, "Groups", SearchFieldTypeEnum.LIST, null, null, true, null),
    CK_OWNER(Resource.CRYPTOGRAPHIC_KEY, Resource.USER, List.of(CryptographicKeyItem_.key, CryptographicKey_.owner),
            OwnerAssociation_.ownerUsername, "Owner", SearchFieldTypeEnum.LIST, null, null, true, null),

    // Discovery
    DISCOVERY_NAME(Resource.DISCOVERY, null, null, Discovery_.name, "Name", SearchFieldTypeEnum.STRING),
    DISCOVERY_START_TIME(Resource.DISCOVERY, null, null, Discovery_.startTime, "Start time",
            SearchFieldTypeEnum.DATETIME),
    DISCOVERY_END_TIME(Resource.DISCOVERY, null, null, Discovery_.endTime, "End time", SearchFieldTypeEnum.DATETIME),
    DISCOVERY_STATUS(Resource.DISCOVERY, null, null, Discovery_.status, Constants.STATUS, SearchFieldTypeEnum.LIST,
            DiscoveryStatus.class, null, false, null),
    DISCOVERY_TOTAL_CERT_DISCOVERED(Resource.DISCOVERY, null, null, Discovery_.totalCertificatesDiscovered,
            "Total certificate discovered", SearchFieldTypeEnum.NUMBER),
    DISCOVERY_TOTAL_ITEMS_DISCOVERED(Resource.DISCOVERY, null, null, Discovery_.totalItemsDiscovered,
            "Total items discovered", SearchFieldTypeEnum.NUMBER),
    DISCOVERY_RESOURCES(Resource.DISCOVERY, null, null, Discovery_.resources, "Resources",
            SearchFieldTypeEnum.NATIVE_ARRAY, Resource.class, DiscoveredItemPayloadDto.DISCOVERABLE),
    DISCOVERY_CONNECTOR_NAME(Resource.DISCOVERY, null, null, Discovery_.connectorName, "Discovery provider",
            SearchFieldTypeEnum.LIST),
    DISCOVERY_KIND(Resource.DISCOVERY, null, null, Discovery_.kind, "Kind", SearchFieldTypeEnum.STRING),

    // Entity
    ENTITY_NAME(Resource.ENTITY, null, null, EntityInstanceReference_.name, "Name", SearchFieldTypeEnum.STRING),
    ENTITY_CONNECTOR_NAME(Resource.ENTITY, null, null, EntityInstanceReference_.connectorName, "Entity provider",
            SearchFieldTypeEnum.LIST),
    ENTITY_KIND(Resource.ENTITY, null, null, EntityInstanceReference_.kind, "Kind", SearchFieldTypeEnum.LIST),

    // Location
    LOCATION_NAME(Resource.LOCATION, null, null, Location_.name, "Name", SearchFieldTypeEnum.STRING),
    LOCATION_ENTITY_INSTANCE(Resource.LOCATION, null, null, Location_.entityInstanceName, "Entity instance",
            SearchFieldTypeEnum.LIST),
    LOCATION_ENABLED(Resource.LOCATION, null, null, Location_.enabled, Constants.ENABLED, SearchFieldTypeEnum.BOOLEAN),
    LOCATION_SUPPORT_MULTIPLE_ENTRIES(Resource.LOCATION, null, null, Location_.supportMultipleEntries,
            "Support multiple entries", SearchFieldTypeEnum.BOOLEAN),
    LOCATION_SUPPORT_KEY_MANAGEMENT(Resource.LOCATION, null, null, Location_.supportKeyManagement,
            "Support key management", SearchFieldTypeEnum.BOOLEAN),

    // Connector
    CONNECTOR_NAME(Resource.CONNECTOR, null, null, Connector_.name, "Name", SearchFieldTypeEnum.STRING),
    CONNECTOR_VERSION(Resource.CONNECTOR, null, null, Connector_.version, "Version", SearchFieldTypeEnum.LIST,
            ConnectorVersion.class),
    CONNECTOR_URL(Resource.CONNECTOR, null, null, Connector_.url, "URL", SearchFieldTypeEnum.STRING),
    CONNECTOR_AUTH_TYPE(Resource.CONNECTOR, null, null, Connector_.authType, "Auth type", SearchFieldTypeEnum.LIST,
            AuthType.class),
    CONNECTOR_STATUS(Resource.CONNECTOR, null, null, Connector_.status, Constants.STATUS, SearchFieldTypeEnum.LIST,
            ConnectorStatus.class),
    CONNECTOR_INTERFACE(Resource.CONNECTOR, null, List.of(Connector_.interfaces),
            ConnectorInterfaceEntity_.interfaceCode, "Interface", SearchFieldTypeEnum.LIST, ConnectorInterface.class),
    CONNECTOR_FEATURES(Resource.CONNECTOR, null, List.of(Connector_.interfaces), ConnectorInterfaceEntity_.features,
            "Features", SearchFieldTypeEnum.NATIVE_ARRAY, FeatureFlag.class, null, false, null),
    CONNECTOR_FUNCTION_GROUP(Resource.CONNECTOR, null,
            List.of(Connector_.functionGroups, Connector2FunctionGroup_.functionGroup), FunctionGroup_.code,
            "Function group", SearchFieldTypeEnum.LIST, FunctionGroupCode.class),

    // Audit Logs
    AUDIT_LOG_TIMESTAMP(Resource.AUDIT_LOG, null, null, AuditLog_.timestamp, "Timestamp", SearchFieldTypeEnum.DATETIME),
    AUDIT_LOG_MODULE(Resource.AUDIT_LOG, null, null, AuditLog_.module, "Module", SearchFieldTypeEnum.LIST,
            Module.class),
    AUDIT_LOG_ACTOR_TYPE(Resource.AUDIT_LOG, null, null, AuditLog_.actorType, "Actor type", SearchFieldTypeEnum.LIST,
            ActorType.class),
    AUDIT_LOG_ACTOR_NAME(Resource.AUDIT_LOG, null, null, AuditLog_.actorName, "Actor name", SearchFieldTypeEnum.STRING),
    AUDIT_LOG_ACTOR_DELEGATE_IDENTIFIER(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "Delegate",
            SearchFieldTypeEnum.STRING, new String[]{"actor", "delegate", "identifier"}),
    AUDIT_LOG_ACTOR_AUTH_METHOD(Resource.AUDIT_LOG, null, null, AuditLog_.actorAuthMethod, "Actor Auth method",
            SearchFieldTypeEnum.LIST, AuthMethod.class),
    // ANY scopes grants and is never recorded; NONE is recorded for module-level operations, so the resource field
    // keeps it, while an absent affiliated resource is stored as no value rather than NONE
    AUDIT_LOG_RESOURCE(Resource.AUDIT_LOG, null, null, AuditLog_.resource, "Resource", SearchFieldTypeEnum.LIST,
            Resource.class, resourcesExcept(Resource.ANY)),
    AUDIT_LOG_AFFILIATED_RESOURCE(Resource.AUDIT_LOG, null, null, AuditLog_.affiliatedResource, "Affiliated resource",
            SearchFieldTypeEnum.LIST, Resource.class, resourcesExcept(Resource.NONE, Resource.ANY)),
    AUDIT_LOG_OPERATION(Resource.AUDIT_LOG, null, null, AuditLog_.operation, "Operation", SearchFieldTypeEnum.LIST,
            Operation.class),
    AUDIT_LOG_OPERATION_RESULT(Resource.AUDIT_LOG, null, null, AuditLog_.operationResult, "Operation result",
            SearchFieldTypeEnum.LIST, OperationResult.class),
    AUDIT_LOG_SOURCE_IP_ADDRESS(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "IP Address",
            SearchFieldTypeEnum.STRING, new String[]{"source", "ipAddress"}),
    AUDIT_LOG_SOURCE_PATH(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "API path", SearchFieldTypeEnum.STRING,
            new String[]{"source", "path"}),
    AUDIT_LOG_MESSAGE(Resource.AUDIT_LOG, null, null, AuditLog_.message, "Message", SearchFieldTypeEnum.STRING),
    AUDIT_LOG_RESOURCE_UUID(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "Resource UUID",
            SearchFieldTypeEnum.STRING, new String[]{"resource", Constants.RESOURCE_OBJECTS_ARRAY, "uuid"}),
    AUDIT_LOG_RESOURCE_NAME(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "Resource Name",
            SearchFieldTypeEnum.STRING, new String[]{"resource", Constants.RESOURCE_OBJECTS_ARRAY, "name"}),
    AUDIT_LOG_AFFILIATED_RESOURCE_UUID(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "Affiliated Resource UUID",
            SearchFieldTypeEnum.STRING, new String[]{"affiliatedResource", Constants.RESOURCE_OBJECTS_ARRAY, "uuid"}),
    AUDIT_LOG_AFFILIATED_RESOURCE_NAME(Resource.AUDIT_LOG, null, null, AuditLog_.logRecord, "Affiliated Resource Name",
            SearchFieldTypeEnum.STRING, new String[]{"affiliatedResource", Constants.RESOURCE_OBJECTS_ARRAY, "name"}),

    // Scheduled Job
    SCHEDULED_JOB_NAME(Resource.SCHEDULED_JOB, null, null, ScheduledJob_.jobName, "Job Name",
            SearchFieldTypeEnum.STRING),
    SCHEDULED_JOB_ONE_TIME(Resource.SCHEDULED_JOB, null, null, ScheduledJob_.oneTime, "One Time",
            SearchFieldTypeEnum.BOOLEAN),
    SCHEDULED_JOB_SYSTEM(Resource.SCHEDULED_JOB, null, null, ScheduledJob_.system, "System",
            SearchFieldTypeEnum.BOOLEAN),
    SCHEDULED_JOB_CLASS_NAME(Resource.SCHEDULED_JOB, null, null, ScheduledJob_.jobClassName, "Class Name",
            SearchFieldTypeEnum.LIST),

    // Approval
    // An approval is always for a concrete resource; the wildcards scope grants only
    APPROVAL_RESOURCE(Resource.APPROVAL, null, null, Approval_.resource, "Resource", SearchFieldTypeEnum.LIST,
            Resource.class, resourcesExcept(Resource.NONE, Resource.ANY)),
    APPROVAL_ACTION(Resource.APPROVAL, null, null, Approval_.action, "Action", SearchFieldTypeEnum.LIST,
            ResourceAction.class),
    APPROVAL_STATUS(Resource.APPROVAL, null, null, Approval_.status, Constants.STATUS, SearchFieldTypeEnum.LIST,
            ApprovalStatusEnum.class),
    APPROVAL_CREATED_AT(Resource.APPROVAL, null, null, Approval_.createdAt, Constants.CREATED_AT,
            SearchFieldTypeEnum.DATETIME),
    APPROVAL_EXPIRY_AT(Resource.APPROVAL, null, null, Approval_.expiryAt, "Expiry At", SearchFieldTypeEnum.DATETIME),
    APPROVAL_CLOSED_AT(Resource.APPROVAL, null, null, Approval_.closedAt, "Closed At", SearchFieldTypeEnum.DATETIME),

    // Comment
    COMMENT_HOST_RESOURCE(Resource.COMMENT, null, null, ResourceObjectAssociation_.resource, "Host Resource",
            SearchFieldTypeEnum.LIST, Resource.class, Resource.getCommentableResources()),
    COMMENT_PARENT(Resource.COMMENT, null, null, Comment_.parentUuid, "Parent Comment", SearchFieldTypeEnum.PRESENCE),
    COMMENT_AUTHOR(Resource.COMMENT, Resource.USER, null, Comment_.authorUsername, "Author", SearchFieldTypeEnum.LIST),
    COMMENT_BODY(Resource.COMMENT, null, null, Comment_.body, "Body", SearchFieldTypeEnum.STRING),
    COMMENT_CREATED_AT(Resource.COMMENT, null, null, Comment_.createdAt, Constants.CREATED_AT,
            SearchFieldTypeEnum.DATETIME),
    COMMENT_RESOLVED_AT(Resource.COMMENT, null, null, Comment_.resolvedAt, "Resolved At", SearchFieldTypeEnum.DATETIME),

    // OID Entry
    OID_ENTRY_OID(Resource.OID, null, null, CustomOidEntry_.oid, "OID", SearchFieldTypeEnum.STRING),
    OID_ENTRY_DISPLAY_NAME(Resource.OID, null, null, CustomOidEntry_.displayName, "Display Name",
            SearchFieldTypeEnum.STRING),
    OID_ENTRY_CATEGORY(Resource.OID, null, null, CustomOidEntry_.category, "Category", SearchFieldTypeEnum.LIST,
            OidCategory.class),
    OID_ENTRY_CODE(Resource.OID, null, null, RdnAttributeTypeCustomOidEntry_.code, "Code", SearchFieldTypeEnum.STRING),
    OID_ENTRY_ALT_CODES(Resource.OID, null, null, RdnAttributeTypeCustomOidEntry_.altCodes, "Alt Codes",
            SearchFieldTypeEnum.NATIVE_ARRAY),

    // Vault Instance
    VAULT_INSTANCE_NAME(Resource.VAULT, null, null, VaultInstance_.name, "Name", SearchFieldTypeEnum.STRING),
    VAULT_INSTANCE_CONNECTOR_NAME(Resource.VAULT, Resource.CONNECTOR, List.of(VaultInstance_.connector),
            Connector_.name, "Connector Name", SearchFieldTypeEnum.LIST),

    // Vault Profile
    VAULT_PROFILE_NAME(Resource.VAULT_PROFILE, null, null, VaultProfile_.name, "Name", SearchFieldTypeEnum.STRING),
    VAULT_PROFILE_VAULT_INSTANCE(Resource.VAULT_PROFILE, Resource.VAULT, List.of(VaultProfile_.vaultInstance),
            VaultInstance_.name, "Vault Instance", SearchFieldTypeEnum.LIST),

    // Secret
    SECRET_NAME(Resource.SECRET, null, null, Secret_.name, "Name", SearchFieldTypeEnum.STRING),
    SECRET_TYPE(Resource.SECRET, null, null, Secret_.type, "Type", SearchFieldTypeEnum.LIST, SecretType.class),
    SECRET_STATE(Resource.SECRET, null, null, Secret_.state, Constants.STATE, SearchFieldTypeEnum.LIST,
            SecretState.class),
    SECRET_ENABLED(Resource.SECRET, null, null, Secret_.enabled, Constants.ENABLED, SearchFieldTypeEnum.BOOLEAN),
    SECRET_GROUP_NAME(Resource.SECRET, Resource.GROUP, List.of(Secret_.groups), Group_.name, "Groups",
            SearchFieldTypeEnum.LIST, null, null, true, null),
    SECRET_OWNER(Resource.SECRET, Resource.USER, List.of(Secret_.owner), OwnerAssociation_.ownerUsername, "Owner",
            SearchFieldTypeEnum.LIST, null, null, true, null),
    SECRET_COMPLIANCE_STATUS(Resource.SECRET, null, null, Secret_.complianceStatus, "Compliance Status",
            SearchFieldTypeEnum.LIST, ComplianceStatus.class),
    SECRET_SOURCE_VAULT_PROFILE(Resource.SECRET, Resource.VAULT_PROFILE, List.of(Secret_.sourceVaultProfile),
            VaultProfile_.name, "Source Vault Profile", SearchFieldTypeEnum.LIST),
    SECRET_SYNC_VAULT_PROFILE(Resource.SECRET, Resource.VAULT_PROFILE,
            List.of(Secret_.syncVaultProfiles, Secret2SyncVaultProfile_.vaultProfile), VaultProfile_.name,
            "Sync Vault Profile", SearchFieldTypeEnum.LIST),

    // CBOM
    CBOM_SERIAL_NUMBER(Resource.CBOM, null, null, Cbom_.serialNumber, Constants.SERIAL_NUMBER,
            SearchFieldTypeEnum.STRING),
    CBOM_VERSION(Resource.CBOM, null, null, Cbom_.version, "Version", SearchFieldTypeEnum.NUMBER),
    CBOM_TIMESTAMP(Resource.CBOM, null, null, Cbom_.timestamp, "Timestamp", SearchFieldTypeEnum.DATETIME),
    CBOM_SOURCE(Resource.CBOM, null, null, Cbom_.source, "Source", SearchFieldTypeEnum.STRING),
    CBOM_ALGORITHMS_COUNT(Resource.CBOM, null, null, Cbom_.algorithmsCount, "Algorithms Count",
            SearchFieldTypeEnum.NUMBER),
    CBOM_CERTIFICATES_COUNT(Resource.CBOM, null, null, Cbom_.certificatesCount, "Certificates Count",
            SearchFieldTypeEnum.NUMBER),
    CBOM_PROTOCOLS_COUNT(Resource.CBOM, null, null, Cbom_.protocolsCount, "Protocols Count",
            SearchFieldTypeEnum.NUMBER),
    CBOM_CRYPTO_MATERIAL_COUNT(Resource.CBOM, null, null, Cbom_.cryptoMaterialCount, "Crypto Material Count",
            SearchFieldTypeEnum.NUMBER),
    CBOM_TOTAL_ASSETS_COUNT(Resource.CBOM, null, null, Cbom_.totalAssetsCount, "Total Assets Count",
            SearchFieldTypeEnum.NUMBER),
    CBOM_ASSET_SYNC_STATE(Resource.CBOM, null, null, Cbom_.assetSyncState, "Asset Sync State", SearchFieldTypeEnum.LIST,
            CbomAssetSyncState.class),
    CBOM_ASSETS_SYNCED_AT(Resource.CBOM, null, null, Cbom_.assetsSyncedAt, "Assets Synced At",
            SearchFieldTypeEnum.DATETIME),
    // The reason asset ingest last refused or failed this CBOM, worded for an operator; the listing and the detail
    // serve it, so it is a column as well as a filter.
    CBOM_ASSET_SYNC_ERROR(Resource.CBOM, null, null, Cbom_.assetSyncError, "Asset Sync Error",
            SearchFieldTypeEnum.STRING),
    CBOM_HAS_CONTRIBUTED_ASSETS(Resource.CBOM, null, null, null, "Has Contributed Assets", SearchFieldTypeEnum.BOOLEAN),

    // CBOM cryptographic asset inventory.
    //
    // No entry for identity_key, and there must never be one: given the key, its low-entropy preimage falls to a
    // dictionary attack, and IdentityKeyExposureFenceArchTest fails the build if one appears.
    CBOM_ASSET_TYPE(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.assetType, "Asset Type", SearchFieldTypeEnum.LIST,
            CryptographicAssetType.class, ServedAssetType.VALUES),
    CBOM_ASSET_NAME(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.name, "Name", SearchFieldTypeEnum.STRING),
    CBOM_ASSET_OID(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.oid, "OID", SearchFieldTypeEnum.STRING),
    CBOM_ASSET_ALGORITHM_FAMILY(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.algorithmFamily, "Algorithm Family",
            SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PRIMITIVE(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.primitive, "Primitive",
            SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PARAMETER_SET(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.parameterSet, "Parameter Set",
            SearchFieldTypeEnum.LIST),
    // A hybrid scheme's curve is stored as its members, so EQUALS asks whether the asset touches the curve rather
    // than whether its whole composite is that curve. NATIVE_ARRAY still reports FilterFieldType.LIST on the wire.
    CBOM_ASSET_CURVE(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.curve, "Elliptic Curve",
            SearchFieldTypeEnum.NATIVE_ARRAY),
    CBOM_ASSET_MODE(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.mode, "Mode", SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PADDING(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.padding, "Padding", SearchFieldTypeEnum.LIST),
    CBOM_ASSET_VARIANT(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.variant, "Variant", SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PQC_VERDICT(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.pqcVerdict, "PQC Readiness",
            SearchFieldTypeEnum.LIST, PqcVerdict.class),
    CBOM_ASSET_RULESET_VERSION(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.rulesetVersion,
            "Identity Rule Set Version", SearchFieldTypeEnum.NUMBER),
    CBOM_ASSET_SOURCE_COUNT(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.sourceCount, "Source CBOMs",
            SearchFieldTypeEnum.NUMBER),

    // Free text spans lower(name)/lower(oid) and the refuted-OID opt-in couples with the OID
    // predicates, so all three are built by dedicated branches in FilterPredicatesBuilder rather
    // than the generic attribute path. CBOM_ASSET_SOURCE_CBOM matches through an EXISTS subquery,
    // never a join: the uuid page query has no DISTINCT, and a row with several sources would
    // otherwise repeat inside one page.
    CBOM_ASSET_FREE_TEXT(Resource.CRYPTO_ASSET, null, null, null, "Text Search", SearchFieldTypeEnum.FREE_TEXT),
    CBOM_ASSET_OID_REFUTED(Resource.CRYPTO_ASSET, null, null, CryptoAsset_.identityGuard, "OID Refuted",
            SearchFieldTypeEnum.BOOLEAN, null, CryptoAssetIdentityGuard.REFUTED_OID, false, null),
    CBOM_ASSET_SOURCE_CBOM(Resource.CRYPTO_ASSET, Resource.CBOM, null, Cbom_.serialNumber, "Source CBOM",
            SearchFieldTypeEnum.LIST),

    CBOM_ASSET_APPLICATION(Resource.CRYPTO_ASSET, Resource.CBOM, null, CryptoAssetSource_.application, "Application",
            SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PRODUCER_HOST(Resource.CRYPTO_ASSET, Resource.CBOM, null, CryptoAssetSearchOccurrence_.producerHost,
            "Producer Host", SearchFieldTypeEnum.LIST),
    CBOM_ASSET_SERVICE(Resource.CRYPTO_ASSET, Resource.CBOM, null, CryptoAssetSearchOccurrence_.service,
            "Observed Service", SearchFieldTypeEnum.LIST),
    CBOM_ASSET_PORT(Resource.CRYPTO_ASSET, Resource.CBOM, null, CryptoAssetSearchOccurrence_.port, "Observed Port",
            SearchFieldTypeEnum.NUMBER),

    // Signing Profile
    SIGNING_PROFILE_NAME(Resource.SIGNING_PROFILE, null, null, SigningProfile_.name, "Name",
            SearchFieldTypeEnum.STRING),
    SIGNING_PROFILE_ENABLED(Resource.SIGNING_PROFILE, null, null, SigningProfile_.enabled, Constants.ENABLED,
            SearchFieldTypeEnum.BOOLEAN),
    SIGNING_PROFILE_SIGNING_SCHEME(Resource.SIGNING_PROFILE, null, null, SigningProfile_.signingScheme,
            "Signing Scheme", SearchFieldTypeEnum.LIST, SigningScheme.class),
    SIGNING_PROFILE_WORKFLOW_TYPE(Resource.SIGNING_PROFILE, null, null, SigningProfile_.workflowType, "Workflow Type",
            SearchFieldTypeEnum.LIST, SigningWorkflowType.class),
    SIGNING_PROFILE_TSP_PROFILE(Resource.SIGNING_PROFILE, Resource.TSP_PROFILE, List.of(SigningProfile_.tspProfile),
            TspProfile_.name, "TSP Profile", SearchFieldTypeEnum.LIST),
    SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION(Resource.SIGNING_PROFILE, Resource.TIME_QUALITY_CONFIGURATION,
            List.of(SigningProfile_.timeQualityConfiguration), TimeQualityConfiguration_.name,
            "Time Quality Configuration", SearchFieldTypeEnum.LIST),

    // Time Quality Configuration
    TIME_QUALITY_CONFIGURATION_NAME(Resource.TIME_QUALITY_CONFIGURATION, null, null, TimeQualityConfiguration_.name,
            "Name", SearchFieldTypeEnum.STRING),
    TIME_QUALITY_CONFIGURATION_LEAP_SECOND_GUARD(Resource.TIME_QUALITY_CONFIGURATION, null, null,
            TimeQualityConfiguration_.leapSecondGuard, "Leap Second Guard", SearchFieldTypeEnum.BOOLEAN),
    TIME_QUALITY_CONFIGURATION_NTP_SERVERS_MIN_REACHABLE(Resource.TIME_QUALITY_CONFIGURATION, null, null,
            TimeQualityConfiguration_.ntpServersMinReachable, "NTP Servers Min Reachable", SearchFieldTypeEnum.NUMBER),
    TIME_QUALITY_CONFIGURATION_NTP_SAMPLES_PER_SERVER(Resource.TIME_QUALITY_CONFIGURATION, null, null,
            TimeQualityConfiguration_.ntpSamplesPerServer, "NTP Samples Per Server", SearchFieldTypeEnum.NUMBER),
    TIME_QUALITY_CONFIGURATION_NTP_SERVERS(Resource.TIME_QUALITY_CONFIGURATION, null, null,
            TimeQualityConfiguration_.ntpServers, "NTP Servers", SearchFieldTypeEnum.NATIVE_ARRAY),

    // TSP Profile
    TSP_PROFILE_NAME(Resource.TSP_PROFILE, null, null, TspProfile_.name, "Name", SearchFieldTypeEnum.STRING),
    TSP_PROFILE_ENABLED(Resource.TSP_PROFILE, null, null, TspProfile_.enabled, Constants.ENABLED,
            SearchFieldTypeEnum.BOOLEAN),
    TSP_PROFILE_DEFAULT_SIGNING_PROFILE(Resource.TSP_PROFILE, Resource.SIGNING_PROFILE,
            List.of(TspProfile_.defaultSigningProfile), SigningProfile_.name, "Default Signing Profile",
            SearchFieldTypeEnum.LIST),

    // Signing Record
    SIGNING_RECORD_NAME(Resource.SIGNING_RECORD, null, null, SigningRecord_.name, "Name", SearchFieldTypeEnum.STRING),
    SIGNING_RECORD_SIGNING_PROFILE(Resource.SIGNING_RECORD, Resource.SIGNING_PROFILE,
            List.of(SigningRecord_.signingProfile), SigningProfile_.name, "Signing Profile", SearchFieldTypeEnum.LIST),
    SIGNING_RECORD_PROTOCOL(Resource.SIGNING_RECORD, null, null, SigningRecord_.protocol, "Protocol",
            SearchFieldTypeEnum.LIST, SigningProtocol.class),
    SIGNING_RECORD_SIGNING_PROFILE_VERSION(Resource.SIGNING_RECORD, null, null, SigningRecord_.signingProfileVersion,
            "Signing Profile Version", SearchFieldTypeEnum.NUMBER),
    SIGNING_RECORD_SIGNING_TIME(Resource.SIGNING_RECORD, null, null, SigningRecord_.signingTime, "Signing Time",
            SearchFieldTypeEnum.DATETIME),
    SIGNING_RECORD_SIGNED_DOCUMENT_RETRIEVED_AT(Resource.SIGNING_RECORD, null, null,
            SigningRecord_.signedDocumentRetrievedAt, "Signed Document Retrieved At", SearchFieldTypeEnum.DATETIME),
    SIGNING_RECORD_CREATED(Resource.SIGNING_RECORD, null, null, Audited_.created, Constants.CREATED_AT,
            SearchFieldTypeEnum.DATETIME),

    // Trusted Certificate. A trust row joins the inventory certificate it trusts.
    TRUSTED_CERTIFICATE_SUBJECT_DN(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            X509CertificateEntity_.subjectDn, Constants.SUBJECT_DN, SearchFieldTypeEnum.STRING),
    TRUSTED_CERTIFICATE_ISSUER_DN(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            X509CertificateEntity_.issuerDn, "Issuer DN", SearchFieldTypeEnum.STRING),
    TRUSTED_CERTIFICATE_SERIAL_NUMBER(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            Certificate_.serialNumber, Constants.SERIAL_NUMBER, SearchFieldTypeEnum.STRING),
    TRUSTED_CERTIFICATE_FINGERPRINT(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            Certificate_.fingerprint, "Fingerprint", SearchFieldTypeEnum.STRING),
    /** The row's purposes, from the column the database derives from its two purpose flags. */
    TRUSTED_CERTIFICATE_PURPOSE(Resource.TRUSTED_CERTIFICATE, null, null, TrustedCertificate_.purposes, "Purpose",
            SearchFieldTypeEnum.NATIVE_ARRAY, TrustedCertificatePurpose.class),
    TRUSTED_CERTIFICATE_PLATFORM_STATE(Resource.TRUSTED_CERTIFICATE, null, null, TrustedCertificate_.platformState,
            "Platform State", SearchFieldTypeEnum.LIST, TrustedCertificatePlatformState.class),
    TRUSTED_CERTIFICATE_ARCHIVED(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            Certificate_.archived, "Archived", SearchFieldTypeEnum.BOOLEAN),
    TRUSTED_CERTIFICATE_EXPIRES(Resource.TRUSTED_CERTIFICATE, null, List.of(TrustedCertificate_.certificate),
            Certificate_.notAfter, "Expires At", SearchFieldTypeEnum.DATETIME);

    private static final FilterField[] VALUES;

    static {
        VALUES = values();
    }

    private final Resource rootResource;
    private final Resource fieldResource;
    private final List<Attribute> joinAttributes;
    private final Attribute fieldAttribute;
    private final SearchFieldTypeEnum type;
    private final String label;
    private final String[] jsonPath;
    private final Class<? extends IPlatformEnum> enumClass;
    private final IPlatformEnum[] enumValues;
    private final boolean settable;
    private final Object expectedValue;

    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type) {
        this(rootResource, fieldResource, joinAttributes, fieldAttribute, label, type, null, null, false, null);
    }

    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type, String[] jsonPath) {
        this(rootResource, fieldResource, joinAttributes, fieldAttribute, label, type, null, null, false, jsonPath);
    }

    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type,
            final Class<? extends IPlatformEnum> enumClass) {
        this(rootResource, fieldResource, joinAttributes, fieldAttribute, label, type, enumClass, null, false, null);
    }

    /**
     * A list field that offers only some constants of its enum: the rest could never match anything, and a condition
     * built on one of them would save and then silently never fire.
     */
    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type,
            final Class<? extends IPlatformEnum> enumClass, final Collection<? extends IPlatformEnum> enumValues) {
        this(rootResource, fieldResource, joinAttributes, fieldAttribute, label, type, enumClass, null, false, null,
                enumValues.toArray(IPlatformEnum[]::new));
    }

    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type,
            final Class<? extends IPlatformEnum> enumClass, final Object expectedValue, final boolean settable,
            final String[] jsonPath) {
        this(rootResource, fieldResource, joinAttributes, fieldAttribute, label, type, enumClass, expectedValue,
                settable, jsonPath, null);
    }

    FilterField(final Resource rootResource, final Resource fieldResource, final List<Attribute> joinAttributes,
            final Attribute fieldAttribute, final String label, final SearchFieldTypeEnum type,
            final Class<? extends IPlatformEnum> enumClass, final Object expectedValue, final boolean settable,
            final String[] jsonPath, final IPlatformEnum[] enumValues) {
        this.rootResource = rootResource;
        this.fieldResource = fieldResource;
        this.joinAttributes = joinAttributes == null ? List.of() : joinAttributes;
        this.fieldAttribute = fieldAttribute;
        this.label = label;
        this.type = type;
        this.jsonPath = jsonPath;
        this.enumClass = enumClass;
        this.enumValues = enumValues;
        this.settable = settable;
        this.expectedValue = expectedValue;
    }

    public boolean isObservationSearch() {
        return switch (this) {
            case CBOM_ASSET_APPLICATION, CBOM_ASSET_PRODUCER_HOST, CBOM_ASSET_SERVICE, CBOM_ASSET_PORT -> true;
            default -> false;
        };
    }

    /**
     * Whether the field exists on the given subject. A field declared by a subtype of an entity hierarchy, such as the
     * key usage of an X.509 certificate, does not exist on a subject of a sibling subtype; every other field does.
     */
    public boolean appliesTo(Object subject) {
        Attribute<?, ?> rootAttribute = joinAttributes != null && !joinAttributes.isEmpty()
                ? joinAttributes.getFirst()
                : fieldAttribute;
        if (subject == null || rootAttribute == null || rootAttribute.getDeclaringType() == null) {
            return true;
        }
        Class<?> declaringClass = rootAttribute.getDeclaringType().getJavaType();
        Class<?> subjectClass = Hibernate.getClass(subject);
        return declaringClass.isAssignableFrom(subjectClass) || !sharesEntityHierarchy(declaringClass, subjectClass);
    }

    private static boolean sharesEntityHierarchy(Class<?> declaringClass, Class<?> subjectClass) {
        for (Class<?> type = declaringClass; type != null; type = type.getSuperclass()) {
            if (type.isAnnotationPresent(Entity.class) && type.isAssignableFrom(subjectClass)) {
                return true;
            }
        }
        return false;
    }

    /** The values a list field backed by an enum offers: the subset it declares, or every constant otherwise. */
    public IPlatformEnum[] getEnumValues() {
        return enumValues != null ? enumValues : enumClass.getEnumConstants();
    }

    /** Every resource but the given ones. */
    private static Set<Resource> resourcesExcept(Resource first, Resource... rest) {
        return EnumSet.complementOf(EnumSet.of(first, rest));
    }

    public boolean isNativeArrayField() {
        return this.type == SearchFieldTypeEnum.NATIVE_ARRAY;
    }

    public static List<FilterField> getEnumsForResource(Resource resource) {
        return Arrays.stream(VALUES).filter(filterField -> filterField.rootResource == resource).toList();
    }

    private static class Constants {
        private static final String RESOURCE_OBJECTS_ARRAY = "objects[*]";
        private static final String VALIDATION_CHECK_STATUS = "status";
        public static final String STATE = "State";
        public static final String KEY_USAGE = "Key Usage";
        public static final String ENABLED = "Enabled";
        public static final String STATUS = "Status";
        public static final String CREATED_AT = "Created At";
        public static final String SERIAL_NUMBER = "Serial Number";
        public static final String SUBJECT_DN = "Subject DN";
    }

}
