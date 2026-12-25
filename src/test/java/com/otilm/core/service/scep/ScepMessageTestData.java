package com.otilm.core.service.scep;

import com.otilm.api.model.core.scep.MessageType;
import com.otilm.api.model.core.scep.PkiStatus;
import com.otilm.core.service.scep.message.ScepConstants;
import com.otilm.core.util.CertificateUtil;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;
import java.util.Hashtable;
import java.util.List;
import java.util.function.UnaryOperator;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EncryptedContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.PasswordRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.PasswordRecipientInfoGenerator;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.CollectionStore;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * SCEP wire messages for tests. The material is a P-256 signer certificate with its private key and a PKCS#10 request
 * for {@code CN=x11}, so a message can be produced whose enveloped content is decryptable with
 * {@link #CHALLENGE_PASSWORD} through the RFC 8894 password recipient — no token connector needed.
 */
public final class ScepMessageTestData {

    public static final String CHALLENGE_PASSWORD = "mysecretpassword";
    public static final String SUBJECT_DN = "CN=x11";

    private static final String CSR_B64 = "MIICUzCCATsCAQAwDjEMMAoGA1UEAwwDeDExMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx3yEn1ivUp4etk3kdNrRXNP5PeIpTYobGj4lQrW57rsj9hhOhY/SwaeCu6sYPVvYIXPWnlc4tTafjcen/8Ikc7pY2NuzD0HaIAOujblcMKT2KAKA/OU+RrI2o/swU9UmEQ2wYveNYCGobimt/foURrB9opeDCx3pFXkddYsXAziaWu3AQIF5gIf/b+r7hYRIXh8V/u01t6FCnpBWCtdmYVrJ5e8KZw0yqptNpgDK1plu+8AR5tviP/vgrpBquwzNsVREsnRZJxOM6rXq9rG5scoqO+gxdsm6+EqfRiGiBvcaIr+Zpv81ryfiABLdixvyhoZ//3o8rAU0O7Pjm7HTxwIDAQABoAAwDQYJKoZIhvcNAQELBQADggEBAKM6lsrzME64G90fm98Zdgxe6IMBmIWTzA03V0OWGTYjYjYZbfsddAQAO1h3EMKjPl5nFaXkTVGoq8G4ZHvdu2fX72dyNJaGG+mG89uoW9iFd2US+nU5aN8xSpPx1k89DhPat/q5kdOwIIGAXvIbLWSXGx9A25DxdqvouuhDT7NJZqGTsPivHuFXgP3Mb1HTr/qnshx+shTnJ+FnYncARl3KmflCyCPC4NBKcorWl8kVFRDw2Y7aeg3a1hV3EJJfElFSwlmmT2Y/VDuZcMalFnnAKq2NqXByBlK9s7s67sMKzsqaAGwlg3TT37v6QN6L2q0zUU6egAuA4Av2LR6nJkw=";
    private static final String SIGNER_CERT_B64 = "MIIB5TCCAYqgAwIBAgIUQWJcNhcZ8rdJ8d+Y0/zjDauIDvAwCgYIKoZIzj0EAwIwNzELMAkGA1UEBhMCSU4xEzARBgNVBAgMClRhbWlsIE5hZHUxEzARBgNVBAcMCkNvaW1iYXRvcmUwHhcNMjMwNDE5MTAxNjI0WhcNMjQwNDE4MTAxNjI0WjA3MQswCQYDVQQGEwJJTjETMBEGA1UECAwKVGFtaWwgTmFkdTETMBEGA1UEBwwKQ29pbWJhdG9yZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABI1ILz/GLiGtx9JIoFesLv6ssTrBr5W1c+FUuCKUGjvZpM8l5wAbC9TJaYwcA3B45iuTAzmTTOoPCwrr/ALGhoyjdDByMB0GA1UdDgQWBBT4VuTPGMKzKGqAYgAtq7eFR+nPpzAfBgNVHSMEGDAWgBT4VuTPGMKzKGqAYgAtq7eFR+nPpzAOBgNVHQ8BAf8EBAMCBaAwIAYDVR0lAQH/BBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMAoGCCqGSM49BAMCA0kAMEYCIQCUxvkZzxraytwbhhoCafIzHaj62EGVbxW5bUlvLTZPIwIhAJ6eFFyO8f9udwCHUt+4aMQGyBHCISbgvgvejMU6NSZU";
    private static final String SIGNER_KEY_B64 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgR7jrC6SUkUlWEouD/5yVwazngKD0mHjA4YsOhesg+fShRANCAASNSC8/xi4hrcfSSKBXrC7+rLE6wa+VtXPhVLgilBo72aTPJecAGwvUyWmMHANweOYrkwM5k0zqDwsK6/wCxoaM";
    public static final String TRANSACTION_ID = "361ba25258bfc72fe6cf8aa70f75e21facd8fc3d";
    private static final String SENDER_NONCE_B64 = "cVpmdzRXdDBPV25JNVA0Y1pMcHZvSzJuUG9fUlR2cXhZT0RBOUdGdlE2cw==";

    private ScepMessageTestData() {
    }

    /** A signed PKCSReq whose PKCS#10 request is enveloped to a password recipient. */
    public static byte[] passwordEnvelopedPkcsReq() throws Exception {
        return signedMessage(envelopedPkcs10Request(Base64.getDecoder().decode(CSR_B64)), MessageType.PKCS_REQ)
                .getEncoded();
    }

    /**
     * A message of the type carrying the PKCS#10 request given as DER, enveloped to {@link #CHALLENGE_PASSWORD}.
     */
    public static byte[] passwordEnvelopedMessageWithCsr(MessageType messageType, byte[] csr) throws Exception {
        return signedMessage(envelopedPkcs10Request(csr), messageType).getEncoded();
    }

    /**
     * The same message signed with the signature algorithm and the key for the signer certificate, and carrying the
     * certificates as given, whatever keys they hold.
     */
    public static byte[] passwordEnvelopedPkcsReqSignedWith(String signatureAlgorithm, PrivateKey signingKey,
            X509CertificateHolder signerCertificate, List<X509CertificateHolder> certificates) throws Exception {
        return signedMessage(envelopedPkcs10Request(generatedCsr(null)), MessageType.PKCS_REQ, TRANSACTION_ID,
                signatureAlgorithm, signingKey, signerCertificate, certificates).getEncoded();
    }

    /**
     * The same message with a freshly generated PKCS#10 request for {@link #SUBJECT_DN}, optionally carrying a
     * challengePassword attribute — {@code null} reproduces a renewal request, which omits it (RFC 8894 §3.3.1.2).
     */
    public static byte[] passwordEnvelopedPkcsReq(String csrChallengePassword) throws Exception {
        return passwordEnvelopedMessage(MessageType.PKCS_REQ, csrChallengePassword);
    }

    /**
     * A PKCSReq enveloped to a different password than the profile holds, so the platform cannot open it.
     */
    public static byte[] pkcsReqEnvelopedWith(String envelopePassword) throws Exception {
        return signedMessage(envelopedPkcs10Request(generatedCsr(null), envelopePassword), MessageType.PKCS_REQ)
                .getEncoded();
    }

    /** A PKCSReq enveloped to {@link #CHALLENGE_PASSWORD} with a key derived over the iteration count. */
    public static byte[] pkcsReqEnvelopedWithIterations(int iterationCount) throws Exception {
        PasswordRecipientInfoGenerator recipientGenerator = new JcePasswordRecipientInfoGenerator(
                CMSAlgorithm.AES128_CBC, CHALLENGE_PASSWORD.toCharArray())
                .setSaltAndIterationCount(new byte[16], iterationCount);
        return signedMessage(envelopedPkcs10Request(generatedCsr(null), recipientGenerator, CMSAlgorithm.AES256_CBC),
                MessageType.PKCS_REQ).getEncoded();
    }

    /** A PKCSReq enveloped to {@link #CHALLENGE_PASSWORD} with its content encrypted with the algorithm. */
    public static byte[] passwordEnvelopedPkcsReqEncryptedWith(ASN1ObjectIdentifier contentEncryptionAlgorithm)
            throws Exception {
        PasswordRecipientInfoGenerator recipientGenerator = new JcePasswordRecipientInfoGenerator(
                CMSAlgorithm.AES128_CBC, CHALLENGE_PASSWORD.toCharArray());
        return signedMessage(envelopedPkcs10Request(generatedCsr(null), recipientGenerator, contentEncryptionAlgorithm),
                MessageType.PKCS_REQ).getEncoded();
    }

    /**
     * A PKCSReq enveloped to {@link #CHALLENGE_PASSWORD} whose password recipient states the key derivation, or none
     * when it is null, in place of the one that its key was wrapped with, so the stated derivation never runs here.
     */
    public static byte[] pkcsReqStatingKeyDerivation(AlgorithmIdentifier keyDerivation) throws Exception {
        CMSProcessableByteArray envelope = restated(envelopedPkcs10Request(generatedCsr(null)),
                envelopedData -> withKeyDerivation(envelopedData, keyDerivation));
        return signedMessage(envelope, MessageType.PKCS_REQ).getEncoded();
    }

    /**
     * A PKCSReq enveloped to {@link #CHALLENGE_PASSWORD} whose content states the encryption algorithm in place of the
     * one that it was encrypted with.
     */
    public static byte[] passwordEnvelopedPkcsReqStatingContentEncryption(AlgorithmIdentifier contentEncryption)
            throws Exception {
        CMSProcessableByteArray envelope = restated(envelopedPkcs10Request(generatedCsr(null)),
                envelopedData -> withContentEncryption(envelopedData, contentEncryption));
        return signedMessage(envelope, MessageType.PKCS_REQ).getEncoded();
    }

    /**
     * A PKCSReq enveloped by key transport to the CA certificate whose content states the encryption algorithm in place
     * of the one that it was encrypted with.
     */
    public static byte[] keyTransportEnvelopedPkcsReqStatingContentEncryption(X509Certificate recipientCaCertificate,
            AlgorithmIdentifier contentEncryption) throws Exception {
        CMSProcessableByteArray envelope = restated(
                keyTransportEnvelopedRequest(generatedCsr(null), recipientCaCertificate),
                envelopedData -> withContentEncryption(envelopedData, contentEncryption));
        return signedMessage(envelope, MessageType.PKCS_REQ).getEncoded();
    }

    /** The same message declared as an arbitrary SCEP message type. */
    public static byte[] passwordEnvelopedMessage(MessageType messageType, String csrChallengePassword)
            throws Exception {
        return signedMessage(envelopedPkcs10Request(generatedCsr(csrChallengePassword)), messageType).getEncoded();
    }

    /**
     * A message whose PKCS#10 request for {@link #SUBJECT_DN} names a freshly generated RSA key but is signed with the
     * given key instead, so it does not prove possession of the key it asks a certificate for.
     */
    public static byte[] passwordEnvelopedMessageWithCsrSignedBy(MessageType messageType, PrivateKey csrSigningKey,
            String csrSignatureAlgorithm) throws Exception {
        byte[] csr = csrSignedBy(csrSigningKey, csrSignatureAlgorithm);
        return signedMessage(envelopedPkcs10Request(csr), messageType).getEncoded();
    }

    /**
     * A signed PKCSReq whose PKCS#10 request — for an arbitrary subject, with optional dNSName SANs and an optional
     * challengePassword — is enveloped via RSA key transport to the recipient CA certificate, the way a client talks to
     * an RSA-keyed CA. Opening it requires the CA private key (in tests: a stubbed connector decrypt returning the
     * content-encryption key).
     */
    public static byte[] keyTransportEnvelopedPkcsReq(X509Certificate recipientCaCertificate, String subjectDn,
            List<String> dnsSans, String csrChallengePassword) throws Exception {
        return keyTransportEnvelopedPkcsReq(recipientCaCertificate, subjectDn, dnsSans, csrChallengePassword,
                TRANSACTION_ID);
    }

    /** As above but with an explicit transaction id, so a second enrolment is not folded into a poll by the dedup. */
    public static byte[] keyTransportEnvelopedPkcsReq(X509Certificate recipientCaCertificate, String subjectDn,
            List<String> dnsSans, String csrChallengePassword, String transactionId) throws Exception {
        byte[] csrBytes = generatedCsr(subjectDn, dnsSans, csrChallengePassword);
        return signedMessage(keyTransportEnvelopedRequest(csrBytes, recipientCaCertificate), MessageType.PKCS_REQ,
                transactionId).getEncoded();
    }

    /**
     * As {@link #keyTransportEnvelopedPkcsReq(X509Certificate, String, List, String)}, declared as the given message
     * type, for a PKCS#10 request without SANs.
     */
    public static byte[] keyTransportEnvelopedMessage(MessageType messageType, X509Certificate recipientCaCertificate,
            String subjectDn, String csrChallengePassword) throws Exception {
        byte[] csrBytes = generatedCsr(subjectDn, null, csrChallengePassword);
        return signedMessage(keyTransportEnvelopedRequest(csrBytes, recipientCaCertificate), messageType).getEncoded();
    }

    /**
     * As above, but the PKCS#10 request names one freshly generated RSA key and is signed with another, so it does not
     * prove possession of the key it asks a certificate for.
     */
    public static byte[] keyTransportEnvelopedMessageWithForgedCsr(MessageType messageType,
            X509Certificate recipientCaCertificate, String subjectDn, String csrChallengePassword) throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        PublicKey requestedKey = keyPairGenerator.generateKeyPair().getPublic();
        PrivateKey anotherKey = keyPairGenerator.generateKeyPair().getPrivate();
        byte[] csrBytes = generatedCsr(subjectDn, null, csrChallengePassword, requestedKey, anotherKey);
        return signedMessage(keyTransportEnvelopedRequest(csrBytes, recipientCaCertificate), messageType).getEncoded();
    }

    public static byte[] renewalCsr(KeyPair requestKey, String challengePassword, String... dnsSans) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        return generatedCsr(SUBJECT_DN, List.of(dnsSans), challengePassword, requestKey.getPublic(),
                requestKey.getPrivate());
    }

    /** Signs a password-enveloped renewal CSR or CertPoll issuer-and-subject with the given client certificate. */
    public static byte[] passwordEnvelopedMessageSignedBy(MessageType messageType, byte[] request,
            X509Certificate signer, PrivateKey key) throws Exception {
        return passwordEnvelopedMessageSignedBy(messageType, request, signer, key, CHALLENGE_PASSWORD, TRANSACTION_ID);
    }

    public static byte[] passwordEnvelopedMessageSignedBy(MessageType messageType, byte[] request,
            X509Certificate signer, PrivateKey key, String envelopePassword, String transactionId) throws Exception {
        X509CertificateHolder signerHolder = new JcaX509CertificateHolder(signer);
        return signedMessage(envelopedPkcs10Request(request, envelopePassword), messageType, transactionId,
                signingAlgorithm(key), key, signerHolder, List.of(signerHolder)).getEncoded();
    }

    public static Collection<X509CertificateHolder> passwordEnvelopedReplyCertificates(byte[] reply,
            String envelopePassword) throws CMSException {
        CMSSignedData signed = new CMSSignedData(reply);
        CMSEnvelopedData envelope = new CMSEnvelopedData((byte[]) signed.getSignedContent().getContent());
        RecipientInformation recipient = envelope.getRecipientInfos().getRecipients().iterator().next();
        byte[] content = recipient
                .getContent(new JcePasswordEnvelopedRecipient(envelopePassword.toCharArray())
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME));
        return new CMSSignedData(content).getCertificates().getMatches(null);
    }

    public static byte[] certPollPayload(X509Certificate signer) throws Exception {
        return new DERSequence(new X500Name[]{
                X500Name.getInstance(signer.getIssuerX500Principal().getEncoded()),
                X500Name.getInstance(signer.getSubjectX500Principal().getEncoded())}).getEncoded();
    }

    /** Checks the status and request correlation in the reply's CMS signed attributes. */
    public static void assertCertRep(byte[] reply, String transactionId, PkiStatus status) throws CMSException {
        CMSSignedData signed = new CMSSignedData(reply);
        assertThat(signed.getSignerInfos().getSigners()).hasSize(1);
        AttributeTable attributes = signed.getSignerInfos().getSigners().iterator().next().getSignedAttributes();
        assertThat(readPrintableAttribute(attributes, ScepConstants.id_messageType))
                .isEqualTo(Integer.toString(MessageType.CERT_REP.getValue()));
        assertThat(readPrintableAttribute(attributes, ScepConstants.id_transactionId)).isEqualTo(transactionId);
        assertThat(readPrintableAttribute(attributes, ScepConstants.id_pkiStatus))
                .isEqualTo(Integer.toString(status.getValue()));
        Attribute recipientNonce = attributes.get(new ASN1ObjectIdentifier(ScepConstants.id_recipientNonce));
        assertThat(ASN1OctetString.getInstance(recipientNonce.getAttrValues().getObjectAt(0)).getOctets())
                .containsExactly(Base64.getDecoder().decode(SENDER_NONCE_B64));
        if (status != PkiStatus.SUCCESS) {
            assertThat((byte[]) signed.getSignedContent().getContent()).isEmpty();
        }
    }

    private static String readPrintableAttribute(AttributeTable attributes, String oid) {
        return ((ASN1String) attributes.get(new ASN1ObjectIdentifier(oid)).getAttrValues().getObjectAt(0)).getString();
    }

    /** Signs a renewal with the inventory certificate and encrypts the CSR to the SCEP CA. */
    public static byte[] keyTransportEnvelopedRenewal(X509Certificate recipient, byte[] request, X509Certificate signer,
            PrivateKey key) throws Exception {
        return keyTransportEnvelopedMessageSignedBy(MessageType.RENEWAL_REQ, recipient, request, signer, key);
    }

    /** Encrypts a payload to the SCEP CA and signs the wire message with the client certificate. */
    public static byte[] keyTransportEnvelopedMessageSignedBy(MessageType messageType, X509Certificate recipient,
            byte[] request, X509Certificate signer, PrivateKey key) throws Exception {
        X509CertificateHolder signerHolder = new JcaX509CertificateHolder(signer);
        return signedMessage(keyTransportEnvelopedRequest(request, recipient), messageType, TRANSACTION_ID,
                signingAlgorithm(key), key, signerHolder, List.of(signerHolder)).getEncoded();
    }

    private static CMSProcessableByteArray keyTransportEnvelopedRequest(byte[] csrBytes,
            X509Certificate recipientCaCertificate) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        CMSEnvelopedDataGenerator envelopedDataGenerator = new CMSEnvelopedDataGenerator();
        envelopedDataGenerator
                .addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(recipientCaCertificate)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME));

        OutputEncryptor encryptor = new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC)
                .setProvider("BC")
                .build();
        CMSEnvelopedData envelope = envelopedDataGenerator.generate(new CMSProcessableByteArray(csrBytes), encryptor);
        return new CMSProcessableByteArray(envelope.getEncoded());
    }

    private static byte[] generatedCsr(String subjectDn, List<String> dnsSans, String challengePassword)
            throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        return generatedCsr(subjectDn, dnsSans, challengePassword, keyPair.getPublic(), keyPair.getPrivate());
    }

    private static byte[] generatedCsr(String subjectDn, List<String> dnsSans, String challengePassword,
            PublicKey requestedKey, PrivateKey signingKey) throws Exception {
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(new X500Name(subjectDn),
                requestedKey);
        if (challengePassword != null) {
            builder
                    .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword,
                            new DERPrintableString(challengePassword));
        }
        if (dnsSans != null && !dnsSans.isEmpty()) {
            ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();
            extensionsGenerator
                    .addExtension(Extension.subjectAlternativeName, false,
                            new GeneralNames(dnsSans
                                    .stream()
                                    .map(dns -> new GeneralName(GeneralName.dNSName, dns))
                                    .toArray(GeneralName[]::new)));
            builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensionsGenerator.generate());
        }
        ContentSigner signer = new JcaContentSignerBuilder(signingAlgorithm(signingKey))
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(signingKey);
        return builder.build(signer).getEncoded();
    }

    private static String signingAlgorithm(PrivateKey key) {
        return "EC".equalsIgnoreCase(key.getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
    }

    /**
     * A PKCSReq whose EnvelopedData carries no recipientInfo at all, so nothing can be decrypted from it.
     */
    public static byte[] recipientlessPkcsReq() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        OutputEncryptor encryptor = new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC)
                .setProvider("BC")
                .build();
        CMSEnvelopedData envelope = new CMSEnvelopedDataGenerator()
                .generate(new CMSProcessableByteArray(generatedCsr(null)), encryptor);
        return signedMessage(new CMSProcessableByteArray(envelope.getEncoded()), MessageType.PKCS_REQ).getEncoded();
    }

    private static byte[] generatedCsr(String challengePassword) throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(
                new X500Name(SUBJECT_DN), keyPair.getPublic());
        if (challengePassword != null) {
            builder
                    .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword,
                            new DERPrintableString(challengePassword));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return builder.build(signer).getEncoded();
    }

    private static byte[] csrSignedBy(PrivateKey signingKey, String signatureAlgorithm) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair requestedKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(
                new X500Name(SUBJECT_DN), requestedKeyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(signingKey);
        return builder.build(signer).getEncoded();
    }

    /** The signer certificate the message above is signed with. */
    public static X509Certificate signerCertificate() throws Exception {
        return CertificateUtil.parseCertificate(SIGNER_CERT_B64);
    }

    private static CMSProcessableByteArray envelopedPkcs10Request(byte[] csrBytes) throws Exception {
        return envelopedPkcs10Request(csrBytes, CHALLENGE_PASSWORD);
    }

    private static CMSProcessableByteArray envelopedPkcs10Request(byte[] csrBytes, String envelopePassword)
            throws Exception {
        return envelopedPkcs10Request(csrBytes,
                new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES128_CBC, envelopePassword.toCharArray()),
                CMSAlgorithm.AES256_CBC);
    }

    private static CMSProcessableByteArray envelopedPkcs10Request(byte[] csrBytes,
            PasswordRecipientInfoGenerator recipientGenerator, ASN1ObjectIdentifier contentEncryptionAlgorithm)
            throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        CMSEnvelopedDataGenerator envelopedDataGenerator = new CMSEnvelopedDataGenerator();
        envelopedDataGenerator.addRecipientInfoGenerator(recipientGenerator);

        OutputEncryptor encryptor = new JceCMSContentEncryptorBuilder(contentEncryptionAlgorithm)
                .setProvider("BC")
                .build();
        CMSEnvelopedData envelope = envelopedDataGenerator.generate(new CMSProcessableByteArray(csrBytes), encryptor);
        return new CMSProcessableByteArray(envelope.getEncoded());
    }

    /** The envelope with the restatement applied to its EnvelopedData, encoded again as a CMS content. */
    private static CMSProcessableByteArray restated(CMSProcessableByteArray envelope,
            UnaryOperator<EnvelopedData> restatement) throws Exception {
        EnvelopedData envelopedData = EnvelopedData
                .getInstance(ContentInfo.getInstance(envelope.getContent()).getContent());
        byte[] restatedContent = new ContentInfo(CMSObjectIdentifiers.envelopedData, restatement.apply(envelopedData))
                .getEncoded(ASN1Encoding.DER);
        return new CMSProcessableByteArray(restatedContent);
    }

    private static EnvelopedData withKeyDerivation(EnvelopedData envelopedData, AlgorithmIdentifier keyDerivation) {
        PasswordRecipientInfo recipient = PasswordRecipientInfo
                .getInstance(RecipientInfo.getInstance(envelopedData.getRecipientInfos().getObjectAt(0)).getInfo());
        PasswordRecipientInfo restatedRecipient = keyDerivation == null
                ? new PasswordRecipientInfo(recipient.getKeyEncryptionAlgorithm(), recipient.getEncryptedKey())
                : new PasswordRecipientInfo(keyDerivation, recipient.getKeyEncryptionAlgorithm(),
                        recipient.getEncryptedKey());
        return new EnvelopedData(envelopedData.getOriginatorInfo(), new DERSet(new RecipientInfo(restatedRecipient)),
                envelopedData.getEncryptedContentInfo(), envelopedData.getUnprotectedAttrs());
    }

    private static EnvelopedData withContentEncryption(EnvelopedData envelopedData,
            AlgorithmIdentifier contentEncryption) {
        EncryptedContentInfo content = envelopedData.getEncryptedContentInfo();
        EncryptedContentInfo restatedContent = new EncryptedContentInfo(content.getContentType(), contentEncryption,
                content.getEncryptedContent());
        return new EnvelopedData(envelopedData.getOriginatorInfo(), envelopedData.getRecipientInfos(), restatedContent,
                envelopedData.getUnprotectedAttrs());
    }

    private static org.bouncycastle.cms.CMSSignedData signedMessage(CMSProcessableByteArray content,
            MessageType messageType) throws Exception {
        return signedMessage(content, messageType, TRANSACTION_ID);
    }

    private static org.bouncycastle.cms.CMSSignedData signedMessage(CMSProcessableByteArray content,
            MessageType messageType, String transactionId) throws Exception {
        X509CertificateHolder signerCertificate = new JcaX509CertificateHolder(signerCertificate());
        PrivateKey signerPrivateKey = KeyFactory
                .getInstance("EC")
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(SIGNER_KEY_B64)));
        return signedMessage(content, messageType, transactionId, "SHA256WithECDSA", signerPrivateKey,
                signerCertificate, List.of(signerCertificate));
    }

    private static org.bouncycastle.cms.CMSSignedData signedMessage(CMSProcessableByteArray content,
            MessageType messageType, String transactionId, String signatureAlgorithm, PrivateKey signingKey,
            X509CertificateHolder signerCertificate, List<X509CertificateHolder> certificates) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        ContentSigner contentSigner = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(signingKey);
        JcaDigestCalculatorProviderBuilder digestProviderBuilder = new JcaDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);
        JcaSignerInfoGeneratorBuilder signerInfoBuilder = new JcaSignerInfoGeneratorBuilder(
                digestProviderBuilder.build());
        signerInfoBuilder
                .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(
                        new AttributeTable(scepAttributes(messageType, transactionId))));

        CMSSignedDataGenerator signedDataGenerator = new CMSSignedDataGenerator();
        signedDataGenerator.addSignerInfoGenerator(signerInfoBuilder.build(contentSigner, signerCertificate));
        signedDataGenerator.addCertificates(new CollectionStore<>(certificates));

        return signedDataGenerator.generate(content, true);
    }

    private static Hashtable<ASN1ObjectIdentifier, Attribute> scepAttributes(MessageType messageType,
            String transactionId) {
        Hashtable<ASN1ObjectIdentifier, Attribute> attributes = new Hashtable<>();
        addAttribute(attributes, ScepConstants.id_messageType,
                new DERSet(new DERPrintableString(Integer.toString(messageType.getValue()))));
        addAttribute(attributes, ScepConstants.id_transactionId, new DERSet(new DERPrintableString(transactionId)));
        addAttribute(attributes, ScepConstants.id_senderNonce,
                new DERSet(new DEROctetString(Base64.getDecoder().decode(SENDER_NONCE_B64))));
        return attributes;
    }

    private static void addAttribute(Hashtable<ASN1ObjectIdentifier, Attribute> attributes, String oid, DERSet value) {
        Attribute attribute = new Attribute(new ASN1ObjectIdentifier(oid), value);
        attributes.put(attribute.getAttrType(), attribute);
    }
}
