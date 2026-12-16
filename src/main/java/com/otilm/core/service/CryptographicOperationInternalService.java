package com.otilm.core.service;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.model.crypto.AttributesWithOwner;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.List;
import java.util.UUID;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.Extensions;

/**
 * Internal cryptographic operations intended for internal callers only (e.g. TSA, signing profiles, client operations).
 */
public interface CryptographicOperationInternalService {

    /**
     * Returns signature attribute definitions used for signing, from the provider that serves it.
     *
     * @param keyUuid UUID of the key
     * @return the definitions and the connector owning them, null for Core's registry (crypto v1)
     * @throws NotFoundException when the key, its private item or its token-profile scope cannot be found
     * @throws ConnectorException when a cryptography provider v2 cannot be reached or returns no schema
     */
    AttributesWithOwner listSignAttributeSchema(UUID keyUuid) throws NotFoundException, ConnectorException;

    /**
     * Checks the selected algorithm against the key's supported algorithms and returns its signing definitions. V2 uses
     * one connector response for both the support check and definition expansion. Other attribute validation remains
     * the caller's task; V1 retains its existing algorithm-support policy.
     *
     * @throws ValidationException when the selected algorithm is invalid or unsupported
     * @throws NotFoundException when the key, private item or token-profile scope cannot be found
     * @throws ConnectorException when the connector cannot be reached or returns an invalid signing schema
     */
    AttributesWithOwner validateAttributesAndGetSchema(UUID keyUuid, List<RequestAttribute> signatureAttributes)
            throws NotFoundException, ConnectorException;

    /**
     * Checks whether the selected signature algorithm is offered for the key. V2 consults the connector's original
     * signing schema; V1 retains its existing behavior because it has no key-specific connector schema to consult.
     *
     * @param signatureAttributes the algorithm-selection attributes, optionally accompanied by connector parameters
     * @param keyUuid the key whose private item identifies the provider and connector scope
     * @return whether the provider supports the selected algorithm
     * @throws NotFoundException when the key, private item or token-profile scope cannot be found
     * @throws ConnectorException when the v2 connector cannot be reached or returns an invalid signing schema
     */
    boolean areSignatureAttributesSupportedByKey(List<RequestAttribute> signatureAttributes, UUID keyUuid)
            throws NotFoundException, ConnectorException;

    /**
     * Same as {@link CryptographicOperationExternalService#signData} but does not record any key event history.
     * Intended for internal callers (e.g. TSA) that manage their own audit trail.
     *
     * @param tokenInstanceUuid UUID of the token instance
     * @param tokenProfileUUID UUID of the token profile
     * @param uuid UUID of the cryptographic key
     * @param keyItemUuid UUID of the Item inside the key Object
     * @param request DTO containing the data to sign a request {@link SignDataRequestDto}
     * @return Signed Data {@link SignDataResponseDto}
     * @throws NotFoundException when the token instance with the specified UUID is not found
     */
    SignDataResponseDto signDataWithoutEventHistory(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUUID,
            UUID uuid, UUID keyItemUuid, SignDataRequestDto request) throws ConnectorException, NotFoundException;

    /**
     * Same as the overload without an input mode, but with {@link SignatureInputMode#DATA_DIGEST} each item is a digest
     * the provider signs as is.
     *
     * @param inputMode what the submitted data is; {@code null} means {@link SignatureInputMode#DATA}
     * @throws ValidationException when the mode is a data digest and the key is served by a version 1 provider or by a
     * provider that does not advertise data digest signing
     * @throws NotFoundException when the token instance with the specified UUID is not found
     */
    SignDataResponseDto signDataWithoutEventHistory(SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUUID,
            UUID uuid, UUID keyItemUuid, @Sensitive SignDataRequestDto request, SignatureInputMode inputMode)
            throws ConnectorException, NotFoundException;

    /**
     * Generate the CSR with the key and token profile and CSR parameters
     *
     * @param keyUuid UUID of the cryptographic key
     * @param tokenProfileUuid UUID of the token profile
     * @param principal X500 Principal
     * @param extensions Extensions
     * @param signatureAttributes Signature attributes
     * @return Base64 encoded CSR string
     * @throws NotFoundException When the key or token profile is not found
     * @throws NoSuchAlgorithmException when the algorithm is invalid
     * @throws InvalidKeySpecException when the key is invalid
     * @throws IOException when there are issues with writing the key data as string
     */
    String generateCsr(UUID keyUuid, UUID tokenProfileUuid, X500Principal principal, Extensions extensions,
            List<RequestAttribute> signatureAttributes, UUID altKeyUUid, UUID altTokenProfileUuid,
            List<RequestAttribute> altSignatureAttributes) throws NotFoundException, NoSuchAlgorithmException,
            InvalidKeySpecException, IOException, AttributeException;

    /**
     * The public key and the algorithm a key signs a CVC request with, under the signature attributes.
     *
     * @throws ValidationException when the key cannot sign a CVC request: the attributes select anything but ECDSA with
     * SHA-224, SHA-256, SHA-384 or SHA-512, or RSA (PKCS#1 v1.5 or PSS) with SHA-256 or SHA-512, or the key does not
     * fit the algorithm
     */
    CvcSigningKey resolveCvcSigningKey(UUID keyUuid, UUID tokenProfileUuid, List<RequestAttribute> signatureAttributes)
            throws NotFoundException;

    /**
     * Signs the body of a CVC request with a key of a token profile, as {@link #generateCsr} signs a certificate
     * request.
     *
     * @return the signature in the plain form of a CVC: r and s side by side for ECDSA, as long as the modulus for RSA
     */
    byte[] signCvcRequestBody(UUID keyUuid, UUID tokenProfileUuid, List<RequestAttribute> signatureAttributes,
            byte[] body) throws NotFoundException;

    /**
     * The signature algorithm the signing attributes select for the key.
     *
     * @param privateKeyItem the signing key item
     * @param publicKeyItem the matching public key item, which carries the parameter set of a PQC key
     * @param signatureAttributes the attributes the caller intends to sign with
     * @throws NotFoundException when the key item's connector cannot be found
     * @throws ValidationException when the signing attributes select no algorithm the key and the platform can sign
     * with
     */
    SignatureAlgorithm resolveSignatureAlgorithm(CryptographicKeyItemOperationModel privateKeyItem,
            CryptographicKeyItemOperationModel publicKeyItem, List<RequestAttribute> signatureAttributes)
            throws NotFoundException;
}
