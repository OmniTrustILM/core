package com.otilm.core.signing.engine.signer;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignatureRequestData;
import com.otilm.api.model.client.cryptography.operations.SignatureResponseData;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.signing.engine.error.ConnectorRefusalClassifier;
import com.otilm.core.signing.engine.error.ConnectorRefusalClassifier.Classification;
import com.otilm.core.signing.engine.error.ItemSigningException;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * {@link Signer} implementation that delegates signing to {@link CryptographicOperationInternalService}. Created
 * per-request by {@link StaticManagedKeySignerCreator} with pre-resolved key routing information.
 */
public class CryptographicOperationServiceSigner implements Signer {

    private static final String CLIENT_MESSAGE = "Internal signing error";
    private static final Classification UNCLASSIFIED = new Classification(SigningEngineFailure.SIGNER_FAULT,
            CLIENT_MESSAGE);

    private final CryptographicOperationInternalService cryptographicOperationService;
    private final SecuredParentUUID tokenInstanceUuid;
    private final SecuredUUID tokenProfileUuid;
    private final UUID keyUuid;
    private final UUID privateKeyItemUuid;
    private final List<RequestAttribute> signatureAttributes;
    private final SignatureAlgorithm signatureAlgorithm;
    private final PublicKey signingKey;

    public CryptographicOperationServiceSigner(CryptographicOperationInternalService cryptographicOperationService,
            SecuredParentUUID tokenInstanceUuid, SecuredUUID tokenProfileUuid, UUID keyUuid, UUID privateKeyItemUuid,
            List<RequestAttribute> signatureAttributes, SignatureAlgorithm signatureAlgorithm, PublicKey signingKey) {
        this.cryptographicOperationService = cryptographicOperationService;
        this.tokenInstanceUuid = tokenInstanceUuid;
        this.tokenProfileUuid = tokenProfileUuid;
        this.keyUuid = keyUuid;
        this.privateKeyItemUuid = privateKeyItemUuid;
        this.signatureAttributes = signatureAttributes;
        this.signatureAlgorithm = signatureAlgorithm;
        this.signingKey = signingKey;
    }

    @Override
    public SignatureAlgorithm getSignatureAlgorithm() {
        return signatureAlgorithm;
    }

    @Override
    public List<byte[]> signAll(List<byte[]> items, SignatureInputMode inputMode) throws SigningEngineException {
        boolean dataDigest = switch (inputMode == null ? SignatureInputMode.DATA : inputMode) {
            case DATA -> false;
            case DATA_DIGEST -> true;
        };
        List<SignatureRequestData> requestItems = buildRequestItems(items);
        if (dataDigest) {
            checkDigests(items);
        }

        SignDataRequestDto request = new SignDataRequestDto();
        request.setSignatureAttributes(signatureAttributes);
        request.setData(requestItems);

        try {
            SignDataResponseDto response = dataDigest
                    ? cryptographicOperationService
                            .signDataWithoutEventHistory(tokenInstanceUuid, tokenProfileUuid, keyUuid,
                                    privateKeyItemUuid, request, inputMode)
                    : cryptographicOperationService
                            .signDataWithoutEventHistory(tokenInstanceUuid, tokenProfileUuid, keyUuid,
                                    privateKeyItemUuid, request);

            if (response == null || response.getSignatures() == null || response.getSignatures().isEmpty()) {
                throw signerFault("Signing operation returned no signatures");
            }
            List<byte[]> signatures = matchByIdentifier(response.getSignatures(), requestItems.size());
            if (dataDigest) {
                verifyAgainstDigests(items, signatures);
            }
            return signatures;

        } catch (ConnectorException | ValidationException e) {
            // The signing request carries the token's PIN, so the caller reads none of the provider's own text.
            Classification classification = ConnectorRefusalClassifier.classify(e, UNCLASSIFIED);
            throw new SigningEngineException(classification.failure(), "Signing failed: " + e.getMessage(), e,
                    classification.clientMessage());
        } catch (NotFoundException e) {
            throw new SigningEngineException(SigningEngineFailure.SIGNER_FAULT,
                    "Key or token not found during signing: " + e.getMessage(), e, CLIENT_MESSAGE);
        }
    }

    private static List<SignatureRequestData> buildRequestItems(List<byte[]> items) {
        if (items == null || items.isEmpty()) {
            throw new IllegalArgumentException("items must not be null or empty");
        }
        List<SignatureRequestData> requestItems = new ArrayList<>(items.size());
        for (int i = 0; i < items.size(); i++) {
            byte[] item = items.get(i);
            if (item == null || item.length == 0) {
                throw new IllegalArgumentException("item must not be null or empty");
            }
            SignatureRequestData requestData = new SignatureRequestData();
            requestData.setIdentifier(Integer.toString(i));
            requestData.setData(Base64.getEncoder().encodeToString(item));
            requestItems.add(requestData);
        }
        return requestItems;
    }

    // Refused here so a caller's mistake is INVALID_INPUT, not a provider fault.
    private void checkDigests(List<byte[]> digests) throws SigningEngineException {
        if (!PrehashedSigning.admits(signatureAlgorithm)) {
            throw new SigningEngineException(SigningEngineFailure.INVALID_INPUT,
                    "Signature algorithm %s cannot sign a data digest".formatted(signatureAlgorithm),
                    "The signing profile's signature algorithm cannot sign a digest.");
        }
        int digestSize = PrehashedSigning.digestAlgorithm(signatureAlgorithm).getDigestSizeBytes();
        for (int i = 0; i < digests.size(); i++) {
            if (digests.get(i).length != digestSize) {
                throw new SigningEngineException(SigningEngineFailure.INVALID_INPUT,
                        "Digest %d is %d bytes, expected %d for %s"
                                .formatted(i, digests.get(i).length, digestSize, signatureAlgorithm.getCode()),
                        "Each digest must be %d bytes for %s.".formatted(digestSize, signatureAlgorithm.getCode()));
            }
        }
    }

    // A provider that ignores the mode hashes the digest again and signs the wrong message.
    private void verifyAgainstDigests(List<byte[]> digests, List<byte[]> signatures) throws SigningEngineException {
        for (int i = 0; i < digests.size(); i++) {
            if (!PrehashedSignatureVerifier
                    .verifies(signatureAlgorithm, signingKey, digests.get(i), signatures.get(i))) {
                throw new ItemSigningException(SigningEngineFailure.SIGNER_FAULT, i,
                        "Signature %d does not verify against its digest under %s; the provider may have hashed it again"
                                .formatted(i, signatureAlgorithm.getCode()),
                        CLIENT_MESSAGE);
            }
        }
    }

    // Providers may answer out of order, so results are matched by the identifier sent with each item.
    private static List<byte[]> matchByIdentifier(List<SignatureResponseData> results, int expected)
            throws SigningEngineException {
        if (results.size() != expected) {
            throw signerFault(
                    "Signing operation returned " + results.size() + " signatures for " + expected + " items");
        }
        if (expected == 1) {
            // A lone item cannot be mismatched, so its identifier is not checked.
            return List.of(decodeSignature(results.getFirst(), 0));
        }
        byte[][] ordered = new byte[expected][];
        for (SignatureResponseData result : results) {
            int index = indexOf(result.getIdentifier(), expected);
            if (ordered[index] != null) {
                throw signerFault("Signing operation returned a repeated identifier: " + result.getIdentifier());
            }
            ordered[index] = decodeSignature(result, index);
        }
        return Arrays.asList(ordered);
    }

    private static int indexOf(String identifier, int expected) throws SigningEngineException {
        if (identifier == null) {
            throw signerFault("Signing operation returned a result without an identifier");
        }
        try {
            int index = Integer.parseInt(identifier);
            // parseInt also reads "+1", "01" and non-ASCII digits, none of which was sent.
            boolean sent = index >= 0 && index < expected && Integer.toString(index).equals(identifier);
            if (sent) {
                return index;
            }
        } catch (NumberFormatException ignored) {
            // A non-numeric identifier is unknown.
        }
        throw signerFault("Signing operation returned an unknown identifier: " + identifier);
    }

    // A v1 connector reports a failed item as a result without data and gives the reason in its details.
    private static byte[] decodeSignature(SignatureResponseData result, int index) throws SigningEngineException {
        String data = result.getData();
        if (data == null || data.isEmpty()) {
            throw new ItemSigningException(SigningEngineFailure.SIGNER_FAULT, index,
                    "Signing operation returned no signature for item " + index + ": " + result.getDetails(),
                    CLIENT_MESSAGE);
        }
        try {
            return Base64.getDecoder().decode(data);
        } catch (IllegalArgumentException e) {
            throw new ItemSigningException(SigningEngineFailure.SIGNER_FAULT, index,
                    "Signing operation returned a signature for item " + index + " that is not valid base64", e,
                    CLIENT_MESSAGE);
        }
    }

    private static SigningEngineException signerFault(String message) {
        return new SigningEngineException(SigningEngineFailure.SIGNER_FAULT, message, CLIENT_MESSAGE);
    }
}
