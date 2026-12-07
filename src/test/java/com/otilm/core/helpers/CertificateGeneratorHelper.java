package com.otilm.core.helpers;

import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import javax.security.auth.x500.X500Principal;
import lombok.Getter;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.asn1.x509.qualified.ETSIQCObjectIdentifiers;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec;

public class CertificateGeneratorHelper {

    private static final Provider BOUNCY_CASTLE = new BouncyCastleProvider();

    private CertificateGeneratorHelper() {
    }

    public static String generateCsrBase64Der(PrivateKey privateKey, PublicKey publicKey, String subjectDN,
            String signatureAlgorithm) throws Exception {
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(new X500Principal(subjectDN),
                publicKey)
                .build(new JcaContentSignerBuilder(signatureAlgorithm)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(privateKey));
        byte[] der = csr.getEncoded();
        return Base64.getEncoder().encodeToString(der);
    }

    public static CertificateChainInfo generateCertificateWithIssuer(KeyAlgorithm algorithm, String issuerDn,
            String subjectDn, String ocspUrl) throws Exception {
        // Generate self-signed CA
        KeyPair caKeyPair = generateKeyPair(algorithm, null);
        X509Certificate caCert = generateCACertificate(caKeyPair, issuerDn);

        // Generate end-entity certificate
        KeyPair eeKeyPair = generateKeyPair(algorithm, null);
        X509Certificate eeCert = generateEndEntityCertificate(caKeyPair, caCert, eeKeyPair, subjectDn, ocspUrl);

        return new CertificateChainInfo(caKeyPair, caCert, eeKeyPair, eeCert);
    }

    public static KeyPair generateKeyPair(KeyAlgorithm algorithm, AlgorithmParameterSpec params)
            throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance(algorithm.getCode(), BOUNCY_CASTLE);
        keyGen.initialize(params == null ? getDefaultParameterSpec(algorithm) : params);
        return keyGen.generateKeyPair();
    }

    public static X509Certificate generateCACertificate(KeyPair caKeyPair, String subjectDn) throws Exception {
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 3650 * 86400000L); // 10 year
        return generateCACertificate(caKeyPair, subjectDn, start, end);
    }

    /** A self-signed CA certificate valid from {@code start} to {@code end}, which may lie in the past. */
    public static X509Certificate generateCACertificate(KeyPair caKeyPair, String subjectDn, Date start, Date end)
            throws Exception {
        if (caKeyPair == null) {
            caKeyPair = generateKeyPair(KeyAlgorithm.RSA, null);
        }

        X500Name issuer = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, issuer,
                caKeyPair.getPublic());

        // CA extensions
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());

        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public static X509Certificate generateCACertificateWithQcStatements(KeyPair caKeyPair, String subjectDn)
            throws Exception {
        if (caKeyPair == null) {
            caKeyPair = generateKeyPair(KeyAlgorithm.RSA, null);
        }

        X500Name issuer = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 3650 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, issuer,
                caKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));

        // qcCompliance=true, qcSscd=false, qcType=ESIGN, qcCcLegislation=CZ
        ASN1EncodableVector stmts = new ASN1EncodableVector();
        stmts.add(new QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance));
        ASN1EncodableVector typeVec = new ASN1EncodableVector();
        typeVec.add(ETSIQCObjectIdentifiers.id_etsi_qct_esign);
        stmts.add(new QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcType, new DERSequence(typeVec)));
        ASN1EncodableVector ccVec = new ASN1EncodableVector();
        ccVec.add(new DERPrintableString("CZ"));
        stmts.add(new QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCClegislation, new DERSequence(ccVec)));
        builder.addExtension(Extension.qCStatements, false, new DERSequence(stmts));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());

        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public static X509Certificate generateEndEntityCertificate(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair eeKeyPair, String subjectDn, String ocspUrl) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 365 * 86400000L); // 1 year

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, subject,
                eeKeyPair.getPublic());

        // Add OCSP AIA extension
        if (ocspUrl != null) {
            GeneralName ocspLocation = new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl);
            AccessDescription ocspAccess = new AccessDescription(AccessDescription.id_ad_ocsp, ocspLocation);
            AuthorityInformationAccess aia = new AuthorityInformationAccess(ocspAccess);

            builder.addExtension(Extension.authorityInfoAccess, false, aia);
        }

        // Standard extensions
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());

        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /**
     * Generates a delegated OCSP responder certificate signed by the given CA, valid for one year up to
     * {@code notAfter}, with {@code purpose} as its only extended key usage, digitalSignature as its key usage and the
     * id-pkix-ocsp-nocheck extension.
     */
    public static X509Certificate generateOcspResponderCertificate(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair responderKeyPair, KeyPurposeId purpose, Date notAfter) throws Exception {
        return generateOcspResponderCertificate(caKeyPair, caCert, responderKeyPair,
                new KeyUsage(KeyUsage.digitalSignature), purpose, true, notAfter);
    }

    /**
     * As above, with {@code keyUsage} as its key usage (no key usage extension when it is {@code null}) and the
     * id-pkix-ocsp-nocheck extension only when {@code noCheck} is set.
     */
    public static X509Certificate generateOcspResponderCertificate(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair responderKeyPair, KeyUsage keyUsage, KeyPurposeId purpose, boolean noCheck, Date notAfter)
            throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name("CN=Test-OCSP-Responder");
        BigInteger serial = BigInteger.valueOf(System.nanoTime());
        Date start = new Date(notAfter.getTime() - 365 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, notAfter, subject,
                responderKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        if (keyUsage != null) {
            builder.addExtension(Extension.keyUsage, true, keyUsage);
        }
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(purpose));
        if (noCheck) {
            builder.addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false, DERNull.INSTANCE);
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /**
     * Generates an end-entity timestamping certificate signed by the given CA, carrying a critical
     * {@code id-kp-timeStamping}-only EKU as required by RFC 3161 (and enforced by
     * {@code CertificateUtil.isCertificateDigitalSigningAcceptable}).
     */
    public static X509Certificate generateTimestampingCertificate(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair eeKeyPair, String subjectDn) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 365 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, subject,
                eeKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /**
     * Generates a qualified timestamping certificate signed by the given CA. Carries a critical id-kp-timeStamping EKU
     * (RFC 3161) and id-etsi-qcs-QcCompliance in qcStatements (ETSI EN 319 421 §6.2), making it eligible for qualified
     * electronic timestamps.
     */
    public static X509Certificate generateQualifiedTimestampingCertificate(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair eeKeyPair, String subjectDn) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 365 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, subject,
                eeKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));

        ASN1EncodableVector stmts = new ASN1EncodableVector();
        stmts.add(new QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance));
        builder.addExtension(Extension.qCStatements, false, new DERSequence(stmts));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public static AlgorithmParameterSpec getDefaultParameterSpec(KeyAlgorithm algorithm) {
        return switch (algorithm) {
            case RSA -> new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4);
            case ECDSA -> new ECGenParameterSpec("secp521r1");
            case FALCON -> FalconParameterSpec.falcon_1024;
            case MLDSA -> MLDSAParameterSpec.ml_dsa_87_with_sha512;
            case SLHDSA -> SLHDSAParameterSpec.slh_dsa_sha2_256s_with_sha512;
            case MLKEM -> MLKEMParameterSpec.ml_kem_1024;
            default -> throw new UnsupportedOperationException("Unsupported algorithm: " + algorithm);
        };
    }

    public static X509Certificate generateEndEntityCertificateWithCaIssuers(KeyPair caKeyPair, X509Certificate caCert,
            KeyPair eeKeyPair, String subjectDn, String caIssuersUrl) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 365 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, subject,
                eeKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));

        if (caIssuersUrl != null) {
            GeneralName location = new GeneralName(GeneralName.uniformResourceIdentifier, caIssuersUrl);
            AccessDescription caIssuersAccess = new AccessDescription(X509ObjectIdentifiers.id_ad_caIssuers, location);
            builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(caIssuersAccess));
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /**
     * Generates an end-entity certificate signed by the given CA whose authorityInfoAccess extension carries
     * {@code authorityInfoAccess} as its value byte for byte, so a test can give it a malformed value.
     */
    public static X509Certificate generateEndEntityCertificateWithAuthorityInfoAccess(KeyPair caKeyPair,
            X509Certificate caCert, KeyPair eeKeyPair, String subjectDn, byte[] authorityInfoAccess) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(System.currentTimeMillis() + 365 * 86400000L);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, serial, start, end, subject,
                eeKeyPair.getPublic());

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.authorityInfoAccess, false, authorityInfoAccess);

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public static OCSPResp generateOCSPResponse(X509Certificate issuerCert, PrivateKey issuerKey,
            X509Certificate certToCheck, CertificateStatus status) throws Exception {
        // Digest calculator for CertificateID
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().build();
        DigestCalculator digCalc = digCalcProv.get(CertificateID.HASH_SHA1);

        // Create CertificateID for the cert to check
        CertificateID certId = new CertificateID(digCalc, new JcaX509CertificateHolder(issuerCert),
                certToCheck.getSerialNumber());

        // Build OCSP response
        BasicOCSPRespBuilder respBuilder = new JcaBasicOCSPRespBuilder(issuerCert.getPublicKey(), digCalc);

        // Add response for the certificate
        respBuilder.addResponse(certId, status);

        // Sign the OCSP response
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(issuerKey);

        X509CertificateHolder[] chain = {new JcaX509CertificateHolder(issuerCert)};
        BasicOCSPResp basicResp = respBuilder.build(signer, chain, new Date());

        // Wrap in OCSPResp
        OCSPRespBuilder ocspRespBuilder = new OCSPRespBuilder();
        return ocspRespBuilder.build(OCSPRespBuilder.SUCCESSFUL, basicResp);
    }

    @Getter
    public static class CertificateChainInfo {
        private final KeyPair caCertificateKeyPair;
        private final X509Certificate caCertificate;

        private final KeyPair endEntityCertificateKeyPair;
        private final X509Certificate endEntityCertificate;

        public String getCaCertificateBase64Encoded() throws CertificateEncodingException {
            return Base64.getEncoder().encodeToString(caCertificate.getEncoded());
        }

        public String getEndEntityCertificateBase64Encoded() throws CertificateEncodingException {
            return Base64.getEncoder().encodeToString(endEntityCertificate.getEncoded());
        }

        public CertificateChainInfo(KeyPair caCertificateKeyPair, X509Certificate caCertificate,
                KeyPair endEntityCertificateKeyPair, X509Certificate endEntityCertificate) {
            this.caCertificateKeyPair = caCertificateKeyPair;
            this.caCertificate = caCertificate;
            this.endEntityCertificateKeyPair = endEntityCertificateKeyPair;
            this.endEntityCertificate = endEntityCertificate;
        }
    }
}
