package com.otilm.core.certificate.type;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.core.certificate.CertificateFormat;
import com.otilm.api.model.core.certificate.CertificateFormatEncoding;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.attribute.CvcRequestAttributes;
import com.otilm.core.certificate.type.cvc.CvcAuthorization;
import com.otilm.core.certificate.type.cvc.CvcBody;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcFormatException;
import com.otilm.core.certificate.type.cvc.CvcPublicKey;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import com.otilm.core.certificate.type.cvc.CvcRequestBuilder;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.CvcCertificateRequestEntity;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.util.CertificateUtil;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

/**
 * The handler of card verifiable certificates (BSI TR-03110 Part 3), with their requests. A new request is built from a
 * stored key and signed through its token; a rekey request carries the signature of the current key, so the client
 * sends it.
 *
 * <p>
 * A CVC has no serial number, is not revoked, and has no certificate chain in the sense of a path built from issuer
 * names; a certificate names its issuer by the holder reference of the issuer. A CVC is validated, together with the
 * chain its issuers form, renewed for the same key and rekeyed for a new one, in both cases from a request that the
 * client sends. A CVC is never renewed automatically: the platform builds no rekey request, and the stored request
 * cannot be replayed, since the request for a successor carries the outer signature of the previous key.
 */
@Component
public class CvcCertificateTypeHandler implements CertificateTypeHandler {

    private static final int COUNTRY_LENGTH = 2;
    private static final int SEQUENCE_LENGTH = 5;
    private static final String ROLE_CVCA = "cvca";
    private static final String ROLE_TERMINAL = "terminal";
    private static final String EC_PUBLIC_KEY_ALGORITHM = "ECDSA";
    private static final String RSA_PUBLIC_KEY_ALGORITHM = "RSA";
    private static final String NOT_GENERATED = "The platform does not build a CVC rekey request: "
            + "it carries the signature of the current key, so the client sends it";

    private Clock clock = Clock.systemUTC();
    private CryptographicOperationInternalService cryptographicOperationService;

    @Autowired
    public void setCryptographicOperationService(
            @Lazy CryptographicOperationInternalService cryptographicOperationService) {
        this.cryptographicOperationService = cryptographicOperationService;
    }

    /** Replaces the clock the validity of the current certificate is read with, for tests. */
    void setClock(Clock clock) {
        this.clock = clock;
    }

    private CvcCertificateRepository cvcCertificateRepository;

    @Autowired
    public void setCvcCertificateRepository(CvcCertificateRepository cvcCertificateRepository) {
        this.cvcCertificateRepository = cvcCertificateRepository;
    }

    @Override
    public String typeCode() {
        return CertificateType.CVC.getCode();
    }

    @Override
    public Set<CertificateOperation> supportedOperations() {
        return EnumSet
                .of(CertificateOperation.VALIDATE, CertificateOperation.VALIDATE_CHAIN, CertificateOperation.RENEW,
                        CertificateOperation.REKEY, CertificateOperation.CHECK_COMPLIANCE);
    }

    /** A CVC is renewed from a request of its holder, which the platform cannot build, so never by itself. */
    @Override
    public Set<CertificateOperation> automaticRenewalOperations() {
        Set<CertificateOperation> operations = EnumSet.copyOf(supportedOperations());
        operations.remove(CertificateOperation.RENEW);
        return operations;
    }

    @Override
    public CertificateRequestFormat defaultRequestFormat() {
        return CertificateRequestFormat.CVC;
    }

    @Override
    public Optional<ParsedCertificate> parseCertificate(byte[] content) {
        CvcCodec.Kind kind = CvcCodec.kindOf(content);
        if (kind == CvcCodec.Kind.NONE || kind == CvcCodec.Kind.REQUEST) {
            return Optional.empty();
        }
        byte[] encoded = content.clone();
        try {
            CvcCertificate certificate = CvcCodec.parseCertificate(encoded);
            requireDomainParametersWhereAllowed(certificate);
            return Optional.of(new ParsedCertificate(typeCode(), encoded, propertiesOf(certificate)));
        } catch (CvcFormatException e) {
            throw new CertificateTypeHandlerException("The CVC is not valid: " + e.getMessage());
        }
    }

    @Override
    public Optional<ParsedRequest> parseRequest(byte[] content) {
        CvcCodec.Kind kind = CvcCodec.kindOf(content);
        if (kind == CvcCodec.Kind.NONE || kind == CvcCodec.Kind.CERTIFICATE) {
            return Optional.empty();
        }
        byte[] encoded = content.clone();
        try {
            return Optional.of(parsedRequestOf(CvcCodec.parseRequest(encoded), encoded));
        } catch (CvcFormatException e) {
            throw new CertificateTypeHandlerException("The CVC request is not valid: " + e.getMessage());
        }
    }

    @Override
    public ParsedRequest readRequest(String content, CertificateRequestFormat format)
            throws CertificateRequestException {
        if (format != CertificateRequestFormat.CVC) {
            throw new CertificateRequestException("A CVC request is read in the format "
                    + CertificateRequestFormat.CVC.getCode() + ", not in " + format.getCode());
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(content);
        } catch (IllegalArgumentException e) {
            throw new CertificateRequestException("The content is not a certificate request in Base64");
        }
        try {
            return parsedRequestOf(CvcCodec.parseRequest(decoded), decoded);
        } catch (CvcFormatException | CertificateTypeHandlerException e) {
            throw new CertificateRequestException(e.getMessage());
        }
    }

    @Override
    public String generateRequest(List<DataAttributeV3> definitions, List<RequestAttribute> requestAttributes,
            CertificateRequestFormat format, RequestSigning signing, List<ParsedCertificate> issuerChain)
            throws NotFoundException {
        if (format != CertificateRequestFormat.CVC) {
            throw new CertificateTypeHandlerException("A CVC request is built in the format "
                    + CertificateRequestFormat.CVC.getCode() + ", not in " + format.getCode());
        }
        requireNoAlternativeKey(signing);
        String holderReference = holderReferenceOf(requestAttributes);
        String authorityReference = authorityReferenceOf(issuerChain);
        try {
            CvcSigningKey signingKey = cryptographicOperationService
                    .resolveCvcSigningKey(signing.keyUuid(), signing.tokenProfileUuid(), signing.signatureAttributes());
            CvcPublicKey key = CvcRequestBuilder.keyOf(signingKey.publicKeyInfo(), signingKey.algorithm());
            byte[] body = CvcRequestBuilder.body(key, holderReference, authorityReference);
            byte[] signature = cryptographicOperationService
                    .signCvcRequestBody(signing.keyUuid(), signing.tokenProfileUuid(), signing.signatureAttributes(),
                            body);
            byte[] request = CvcRequestBuilder.request(body, signature);
            if (!CvcCrypto.verifyInner(CvcCodec.parseRequest(request))) {
                throw new CertificateTypeHandlerException(
                        "The signature of the CVC request does not verify with the public key of the request");
            }
            return Base64.getEncoder().encodeToString(request);
        } catch (CvcFormatException e) {
            throw new CertificateTypeHandlerException("The CVC request cannot be built: " + e.getMessage());
        }
    }

    private static void requireNoAlternativeKey(RequestSigning signing) {
        boolean hasAlternativeKey = signing.altKeyUuid() != null || signing.altTokenProfileUuid() != null
                || signing.altSignatureAttributes() != null && !signing.altSignatureAttributes().isEmpty();
        if (hasAlternativeKey) {
            throw new ValidationException("A CVC request is signed with one key and has no alternative key");
        }
    }

    private static String holderReferenceOf(List<RequestAttribute> requestAttributes) {
        List<String> holderReferences = new ArrayList<>();
        for (RequestAttribute attribute : requestAttributes == null ? List.<RequestAttribute>of() : requestAttributes) {
            boolean isHolderReference = CvcRequestAttributes.HOLDER_REFERENCE_UUID
                    .equals(String.valueOf(attribute.getUuid()))
                    || CvcRequestAttributes.HOLDER_REFERENCE_ATTRIBUTE_NAME.equals(attribute.getName());
            List<?> content = attribute.getContent();
            if (!isHolderReference || content == null) {
                continue;
            }
            for (Object item : content) {
                if (item instanceof BaseAttributeContentV3<?> value && value.getData() instanceof String data
                        && !data.isBlank()) {
                    holderReferences.add(data);
                }
            }
        }
        if (holderReferences.isEmpty()) {
            throw new CertificateTypeHandlerException("The holder reference of the CVC request is missing");
        }
        if (holderReferences.size() > 1) {
            throw new CertificateTypeHandlerException(
                    "The CVC request takes one holder reference, not " + holderReferences.size());
        }
        String holderReference = holderReferences.getFirst();
        if (!CvcRequestAttributes.isHolderReference(holderReference)) {
            throw new CertificateTypeHandlerException("The holder reference " + holderReference
                    + " is not a country code, a mnemonic of up to 9 printable ASCII characters and a 5 character sequence number");
        }
        return holderReference;
    }

    private String authorityReferenceOf(List<ParsedCertificate> issuerChain) {
        if (issuerChain == null || issuerChain.isEmpty()) {
            throw new CertificateTypeHandlerException(
                    "The authority gave no CA certificate, so the authority reference of the request is unknown");
        }
        try {
            return CvcCodec.parseCertificate(issuerChain.getFirst().encoded()).body().holderReference();
        } catch (CvcFormatException e) {
            throw new CertificateTypeHandlerException(
                    "The issuing certificate of the authority is not a CVC: " + e.getMessage());
        }
    }

    @Override
    public String generateRekeyRequest(ParsedCertificate current, RequestSigning signing) {
        throw new CertificateTypeHandlerException(NOT_GENERATED);
    }

    @Override
    public void requireSameKey(ParsedRequest request, ParsedCertificate current) {
        if (!keyOf(request).sameKeyAs(keyOf(current))) {
            throw new ValidationException("Public key of certificate and request does not match");
        }
        String requested = CvcCodec.parseRequest(request.encoded()).body().holderReference();
        String held = CvcCodec.parseCertificate(current.encoded()).body().holderReference();
        if (!sameHolder(requested, held)) {
            throw new ValidationException(
                    "The holder of the request, " + requested + ", is not the holder of the certificate, " + held);
        }
    }

    @Override
    public void checkRekeyRequest(ParsedRequest request, ParsedCertificate current) {
        if (keyOf(request).sameKeyAs(keyOf(current))) {
            throw new ValidationException("Public key of certificate and request are same");
        }
        String requested = CvcCodec.parseRequest(request.encoded()).body().holderReference();
        String held = CvcCodec.parseCertificate(current.encoded()).body().holderReference();
        if (!sameHolder(requested, held)) {
            throw new ValidationException(
                    "The holder of the request, " + requested + ", is not the holder of the certificate, " + held);
        }
    }

    @Override
    public boolean verifySignature(ParsedCertificate certificate, ParsedCertificate issuer) {
        try {
            CvcCertificate subject = CvcCodec.parseCertificate(certificate.encoded());
            CvcPublicKey signer = issuer == null
                    ? subject.body().publicKey()
                    : CvcCodec.parseCertificate(issuer.encoded()).body().publicKey();
            return CvcCrypto.verify(subject, signer);
        } catch (CvcFormatException e) {
            return false;
        }
    }

    @Override
    public boolean verifySignature(ParsedRequest request, ParsedCertificate current) {
        try {
            CvcRequest parsed = CvcCodec.parseRequest(request.encoded());
            if (!CvcCrypto.verifyInner(parsed)) {
                return false;
            }
            if (!parsed.isAuthenticated()) {
                // a request that replaces a certificate carries the outer signature made with its key
                return current == null;
            }
            // The outer signature is made with the key of an earlier certificate, which only the caller can supply;
            // without one it cannot be verified, and an unverified authentication is not accepted.
            if (current == null) {
                return false;
            }
            CvcBody previous = CvcCodec.parseCertificate(current.encoded()).body();
            return previous.holderReference().equals(parsed.outerAuthorityReference())
                    && CvcCrypto.verifyOuter(parsed, previous.publicKey());
        } catch (CvcFormatException e) {
            return false;
        }
    }

    @Override
    public void checkSuccessiveRequest(ParsedRequest request, ParsedCertificate current) {
        switch (current.properties().validity().statusAt(clock.instant())) {
            case EXPIRED -> throw new ValidationException(
                    "The certificate the request follows is expired, so a successor request cannot be authenticated "
                            + "with it");
            case NOT_YET_VALID -> throw new ValidationException(
                    "The certificate the request follows is not valid yet, so a successor request cannot be "
                            + "authenticated with it");
            default -> {
            }
        }
        if (!CvcCodec.parseRequest(request.encoded()).isAuthenticated()) {
            throw new ValidationException("A request for a successor of a certificate carries the outer signature "
                    + "made with the key of that certificate, this one carries none");
        }
        if (!verifySignature(request, current)) {
            throw new ValidationException("The signatures of the request do not match the certificate it follows");
        }
    }

    @Override
    public Optional<String> signatureAlgorithmOf(ParsedCertificate issuer) {
        try {
            return Optional
                    .of(CvcCrypto.signatureAlgorithmOf(CvcCodec.parseCertificate(issuer.encoded()).body().publicKey()));
        } catch (CvcFormatException e) {
            return Optional.empty();
        }
    }

    @Override
    public boolean isIssuedBy(ParsedCertificate certificate, ParsedCertificate issuer) {
        try {
            CvcCertificate subject = CvcCodec.parseCertificate(certificate.encoded());
            CvcBody signer = CvcCodec.parseCertificate(issuer.encoded()).body();
            return signer.holderReference().equals(subject.body().authorityReference())
                    && CvcCrypto.verify(subject, signer.publicKey())
                    && (!isSignedWithOwnKey(subject, signer) || "cvca".equals(signer.authorization().role()));
        } catch (CvcFormatException e) {
            return false;
        }
    }

    /** Only a CVCA issues itself; a Document Verifier or a terminal that signs itself has no issuer. */
    private static boolean isSignedWithOwnKey(CvcCertificate subject, CvcBody signer) {
        return subject.body().holderReference().equals(signer.holderReference())
                && subject.body().publicKey().sameKeyAs(signer.publicKey());
    }

    @Override
    public boolean reusesStoredRequest() {
        return false;
    }

    @Override
    public List<Certificate> issuerCandidates(Certificate certificate) {
        String authorityReference = CvcCertificateEntity.from(certificate).getAuthorityReference();
        if (authorityReference == null) {
            return List.of();
        }
        List<CvcCertificateEntity> candidates = cvcCertificateRepository.findByHolderReference(authorityReference);
        Instant now = clock.instant();
        Set<UUID> roots = candidates
                .stream()
                .filter(CvcCertificateTypeHandler::isSelfSignedCvca)
                .map(Certificate::getUuid)
                .collect(Collectors.toSet());
        return candidates
                .stream()
                .sorted(Comparator
                        .comparing((CvcCertificateEntity candidate) -> !roots.contains(candidate.getUuid()))
                        .thenComparing(candidate -> isNotEffectiveYet(candidate, now))
                        .thenComparing(Certificate::getNotAfter, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(Certificate::getUuid))
                .map(Certificate.class::cast)
                .toList();
    }

    private static boolean isNotEffectiveYet(CvcCertificateEntity candidate, Instant now) {
        return candidate.getNotBefore() != null && candidate.getNotBefore().toInstant().isAfter(now);
    }

    private static boolean isSelfSignedCvca(CvcCertificateEntity candidate) {
        if (candidate.getCertificateContent() == null) {
            return false;
        }
        try {
            CvcCertificate certificate = CvcCodec
                    .parseCertificate(Base64.getDecoder().decode(candidate.getCertificateContent().getContent()));
            return ROLE_CVCA.equals(certificate.body().authorization().role())
                    && certificate.body().holderReference().equals(certificate.body().authorityReference())
                    && CvcCrypto.verify(certificate, certificate.body().publicKey());
        } catch (IllegalArgumentException | CvcFormatException e) {
            return false;
        }
    }

    @Override
    public Optional<List<DataAttributeV3>> fixedRequestAttributes() {
        return Optional.of(CvcRequestAttributes.cvcRequestAttributes());
    }

    @Override
    public boolean needsIssuerChain() {
        return true;
    }

    @Override
    public void checkRequestForIssuer(ParsedRequest request, List<ParsedCertificate> issuerChain) {
        if (issuerChain.isEmpty()) {
            return;
        }
        CvcPublicKey requested = CvcCodec.parseRequest(request.encoded()).body().publicKey();
        CvcCertificate cvca = currentCvca(issuerChain);
        if (!CvcCrypto.usesSameDomain(requested, cvca.body().publicKey())) {
            throw new ValidationException("The public key of the request does not use the domain parameters of the "
                    + "issuing CVCA: every certificate of a chain uses the parameters of its CVCA");
        }
    }

    /**
     * The CVCA that issues now: the first CVCA certificate of the chain, since after a rollover the older ones follow
     * it, and a link certificate may use other parameters than the CVCA before it.
     */
    private static CvcCertificate currentCvca(List<ParsedCertificate> issuerChain) {
        return issuerChain
                .stream()
                .map(certificate -> CvcCodec.parseCertificate(certificate.encoded()))
                .filter(certificate -> ROLE_CVCA.equals(certificate.body().authorization().role()))
                .findFirst()
                .orElseGet(() -> CvcCodec.parseCertificate(issuerChain.getLast().encoded()));
    }

    @Override
    public Set<CertificateFormat> downloadFormats() {
        return EnumSet.of(CertificateFormat.RAW);
    }

    @Override
    public byte[] encode(List<ParsedCertificate> certificates, CertificateFormat format,
            CertificateFormatEncoding encoding) {
        if (format != CertificateFormat.RAW || encoding != CertificateFormatEncoding.DER) {
            throw new CertificateTypeHandlerException("A CVC is downloaded as raw DER only");
        }
        if (certificates.size() != 1) {
            throw new CertificateTypeHandlerException("A CVC download holds one certificate only");
        }
        return certificates.getFirst().encoded().clone();
    }

    @Override
    public boolean storesCertificates() {
        return true;
    }

    @Override
    public Certificate newCertificate() {
        return new CvcCertificateEntity();
    }

    @Override
    public Certificate stampRequested(Certificate certificate, ParsedRequest request) {
        CvcCertificateEntity entity = CvcCertificateEntity.from(certificate);
        CvcBody body = CvcCodec.parseRequest(request.encoded()).body();
        entity.setHolderReference(body.holderReference());
        // the holder reference is what names a CVC, as the common name names an X.509 certificate
        entity.setCommonName(body.holderReference());
        entity.setPublicKeyFingerprint(thumbprintOf(request.publicKey()));
        entity.setPublicKeyAlgorithm(publicKeyAlgorithmOf(body.publicKey()));
        entity.setKeySize(CvcCrypto.keySize(body.publicKey()));
        return entity;
    }

    @Override
    public CertificateRequestEntity newCertificateRequest(ParsedRequest request) {
        CvcRequest parsed = CvcCodec.parseRequest(request.encoded());
        CvcCertificateRequestEntity entity = new CvcCertificateRequestEntity();
        entity.setHolderReference(parsed.body().holderReference());
        entity.setCommonName(parsed.body().holderReference());
        entity.setAuthorityReference(parsed.body().authorityReference());
        entity.setAuthenticatedBy(parsed.outerAuthorityReference());
        entity.setPublicKeyAlgorithm(publicKeyAlgorithmOf(parsed.body().publicKey()));
        entity.setSignatureAlgorithm(CvcCrypto.signatureAlgorithmOf(parsed.body().publicKey()));
        entity.setCertificateRequestFormat(request.format());
        return entity;
    }

    @Override
    public Certificate stampIssued(Certificate certificate, ParsedCertificate issued) {
        CvcCertificateEntity entity = CvcCertificateEntity.from(certificate);
        CvcCertificate parsed = CvcCodec.parseCertificate(issued.encoded());
        CvcBody body = parsed.body();
        entity.setComplianceStatus(ComplianceStatus.NOT_CHECKED);
        entity.setValidationStatus(CertificateValidationStatus.NOT_CHECKED);
        entity.applyValidity(issued.properties().validity());
        entity.setPublicKeyFingerprint(thumbprintOf(issued.properties().publicKey()));
        entity.setPublicKeyAlgorithm(publicKeyAlgorithmOf(body.publicKey()));
        entity.setKeySize(CvcCrypto.keySize(body.publicKey()));
        entity.setHolderReference(body.holderReference());
        entity.setAuthorityReference(body.authorityReference());
        entity.setRole(body.authorization().role());
        entity.setTerminalType(body.authorization().terminalType());
        entity.setAccessRights(body.authorization().accessRights());
        // the holder reference is what names a CVC, as the common name names an X.509 certificate
        entity.setCommonName(body.holderReference());
        entity.setIssuerCommonName(body.authorityReference());
        entity.setSubjectType(subjectTypeOf(parsed));
        if (isSelfSigned(parsed)) {
            entity.setSignatureAlgorithm(CvcCrypto.signatureAlgorithmOf(body.publicKey()));
        }
        return entity;
    }

    @Override
    public boolean sameHolderAndIssuer(Certificate certificate, Certificate other) {
        CvcCertificateEntity cvc = CvcCertificateEntity.from(certificate);
        CvcCertificateEntity otherCvc = CvcCertificateEntity.from(other);
        return cvc.getHolderReference() != null && otherCvc.getHolderReference() != null
                && cvc.getAuthorityReference() != null && otherCvc.getAuthorityReference() != null
                && sameHolder(cvc.getHolderReference(), otherCvc.getHolderReference())
                && sameHolder(cvc.getAuthorityReference(), otherCvc.getAuthorityReference());
    }

    @Override
    public String contentToStore(ParsedCertificate certificate) {
        return Base64.getEncoder().encodeToString(certificate.encoded());
    }

    private static CertificateProperties propertiesOf(CvcCertificate certificate) {
        CvcBody body = certificate.body();
        Validity validity = new Validity(startOf(body.effectiveDate()), startOf(body.expirationDate()),
                ValidityPrecision.DATE);
        try {
            return new CertificateProperties(body.holderReference(), body.authorityReference(), body.holderReference(),
                    validity, publicKeyOf(body.publicKey()), CertificateUtil.getThumbprint(certificate.encoded()));
        } catch (NoSuchAlgorithmException e) {
            throw new CertificateTypeHandlerException(
                    "The fingerprint of the CVC cannot be computed: " + e.getMessage());
        }
    }

    private static ParsedRequest parsedRequestOf(CvcRequest request, byte[] content) {
        if (!request.body().publicKey().isRsa() && request.body().publicKey().parameters() == null) {
            throw new CertificateTypeHandlerException(
                    "A CVC request carries the domain parameters of its key, this one carries none");
        }
        return new ParsedRequest(CertificateType.CVC.getCode(), CertificateRequestFormat.CVC, content,
                request.body().holderReference(), publicKeyOf(request.body().publicKey()));
    }

    private static PublicKey publicKeyOf(CvcPublicKey key) {
        try {
            return CvcCrypto.publicKeyOf(key);
        } catch (CvcFormatException e) {
            throw new CertificateTypeHandlerException("The CVC has an unusable public key: " + e.getMessage());
        }
    }

    /**
     * A CVCA certificate that signs itself carries the domain parameters of its key, a link certificate may, and a DV
     * or terminal certificate never does: it uses those of its CVCA (TR-03110 Part 3, D.3.3). An RSA key has no domain
     * parameters, so only an elliptic curve key is held to this.
     */
    private static void requireDomainParametersWhereAllowed(CvcCertificate certificate) {
        CvcBody body = certificate.body();
        if (body.publicKey().isRsa()) {
            return;
        }
        boolean hasParameters = body.publicKey().parameters() != null;
        String role = body.authorization().role();
        if (!ROLE_CVCA.equals(role) && hasParameters) {
            throw new CertificateTypeHandlerException(
                    "A DV or terminal certificate carries no domain parameters: it uses those of its CVCA");
        }
        if (ROLE_CVCA.equals(role) && isSelfSigned(certificate) && !hasParameters) {
            throw new CertificateTypeHandlerException(
                    "A self-signed CVCA certificate carries the domain parameters of its key, this one carries none");
        }
    }

    private static CertificateSubjectType subjectTypeOf(CvcCertificate certificate) {
        CvcAuthorization authorization = certificate.body().authorization();
        if (ROLE_TERMINAL.equals(authorization.role())) {
            return CertificateSubjectType.END_ENTITY;
        }
        return ROLE_CVCA.equals(authorization.role()) && isSelfSigned(certificate)
                ? CertificateSubjectType.ROOT_CA
                : CertificateSubjectType.INTERMEDIATE_CA;
    }

    /**
     * A CVCA link certificate can have matching holder and authority references and still be signed by the previous
     * key, so the references alone do not tell a root: its own key must verify the signature as well.
     */
    private static boolean isSelfSigned(CvcCertificate certificate) {
        CvcBody body = certificate.body();
        return body.holderReference().equals(body.authorityReference())
                && CvcCrypto.verify(certificate, body.publicKey());
    }

    private static boolean sameHolder(String requested, String held) {
        return requested.length() == held.length()
                && requested.substring(0, COUNTRY_LENGTH).equals(held.substring(0, COUNTRY_LENGTH))
                && requested
                        .substring(COUNTRY_LENGTH, requested.length() - SEQUENCE_LENGTH)
                        .equals(held.substring(COUNTRY_LENGTH, held.length() - SEQUENCE_LENGTH));
    }

    private static CvcPublicKey keyOf(ParsedRequest request) {
        return CvcCodec.parseRequest(request.encoded()).body().publicKey();
    }

    private static CvcPublicKey keyOf(ParsedCertificate certificate) {
        return CvcCodec.parseCertificate(certificate.encoded()).body().publicKey();
    }

    private static String publicKeyAlgorithmOf(CvcPublicKey key) {
        return key.isRsa() ? RSA_PUBLIC_KEY_ALGORITHM : EC_PUBLIC_KEY_ALGORITHM;
    }

    private static Instant startOf(LocalDate date) {
        return date.atStartOfDay(ZoneOffset.UTC).toInstant();
    }

    private static String thumbprintOf(PublicKey publicKey) {
        try {
            return CertificateUtil
                    .getThumbprint(Base64
                            .getEncoder()
                            .encodeToString(publicKey.getEncoded())
                            .getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new CertificateTypeHandlerException("The fingerprint of the public key cannot be computed");
        }
    }
}
