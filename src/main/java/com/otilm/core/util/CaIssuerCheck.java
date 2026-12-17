package com.otilm.core.util;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.NameConstraintValidator;
import org.bouncycastle.asn1.x509.NameConstraintValidatorException;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.asn1.x509.PKIXNameConstraintValidator;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/**
 * Checks a CA certificate as the issuer of the certificate below it in a chain sent to a client, which may take the CA
 * as a trust anchor.
 */
public final class CaIssuerCheck {

    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    private CaIssuerCheck() {
    }

    /**
     * Why the issuer may not be sent as the issuer of the certificate, or null when it may: it must be valid now, be a
     * CA that may sign certificates, have signed the certificate with its key and, for a hybrid certificate, with its
     * alternative key, and have a path length that allows the CAs below it.
     *
     * @param casBelow the CAs between the issuer and the end certificate, without those a CA issued to itself
     */
    public static String refusalOf(X509Certificate certificate, X509Certificate issuer, int casBelow) {
        try {
            issuer.checkValidity();
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            return "Issuer is not valid now";
        }
        if (!CertificateUtil.isCertificateSigningCa(issuer)) {
            return "Issuer is not a CA certificate";
        }
        if (!signed(certificate, issuer)) {
            return "Issuer did not sign the certificate before it in the chain";
        }
        if (issuer.getBasicConstraints() < casBelow) {
            return "Issuer's path length does not allow the CAs below it";
        }
        return null;
    }

    /** The CAs below the issuer's own issuer: the path length does not count a CA that issued itself. */
    public static int casBelowNext(X509Certificate issuer, int casBelow) {
        return issuer.getSubjectX500Principal().equals(issuer.getIssuerX500Principal()) ? casBelow : casBelow + 1;
    }

    /**
     * Whether the issuer signed the certificate: {@link #signedWithKey} holds, its alternative key matches for a hybrid
     * certificate, and so do the key identifier, serial number and issuer name that the certificate's authority key
     * identifier names.
     */
    public static boolean signed(X509Certificate certificate, X509Certificate issuer) {
        return signedWithKey(certificate, issuer) && namedByAuthorityKeyIdentifier(certificate, issuer)
                && alternativeSignatureMatches(certificate, issuer);
    }

    /** Whether the issuer's name is the certificate's issuer name and its key verifies the certificate's signature. */
    public static boolean signedWithKey(X509Certificate certificate, X509Certificate issuer) {
        if (!certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
            return false;
        }
        try {
            certificate.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Whether a hybrid certificate's alternative signature verifies with the issuer's alternative key; true otherwise.
     */
    public static boolean alternativeSignatureMatches(X509Certificate certificate, X509Certificate issuer) {
        return certificate.getExtensionValue(Extension.altSignatureValue.getId()) == null
                || alternativeSignatureValid(certificate, issuer);
    }

    /**
     * Whether the issuer is the certificate the certificate's authority key identifier names by key identifier, serial
     * number and issuer name; true when it names none.
     */
    public static boolean namedByAuthorityKeyIdentifier(X509Certificate certificate, X509Certificate issuer) {
        byte[] extension = certificate.getExtensionValue(Extension.authorityKeyIdentifier.getId());
        if (extension == null) {
            return true;
        }
        try {
            AuthorityKeyIdentifier authorityKey = AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(extension).getOctets());
            BigInteger serialNumber = authorityKey.getAuthorityCertSerialNumber();
            if (serialNumber != null && !serialNumber.equals(issuer.getSerialNumber())
                    || !namesIssuersIssuer(authorityKey.getAuthorityCertIssuer(), issuer)) {
                return false;
            }
            byte[] keyIdentifier = authorityKey.getKeyIdentifier();
            byte[] issuerKey = issuer.getExtensionValue(Extension.subjectKeyIdentifier.getId());
            return keyIdentifier == null || issuerKey == null
                    || Arrays
                            .equals(keyIdentifier,
                                    SubjectKeyIdentifier
                                            .getInstance(ASN1OctetString.getInstance(issuerKey).getOctets())
                                            .getKeyIdentifier());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Whether the issuer's subject key identifier is the key identifier the certificate's authority key identifier
     * names; false when either is absent.
     */
    public static boolean identifiedByKeyIdentifier(X509Certificate certificate, X509Certificate issuer) {
        byte[] authorityExtension = certificate.getExtensionValue(Extension.authorityKeyIdentifier.getId());
        byte[] subjectExtension = issuer.getExtensionValue(Extension.subjectKeyIdentifier.getId());
        if (authorityExtension == null || subjectExtension == null) {
            return false;
        }
        try {
            byte[] keyIdentifier = AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(authorityExtension).getOctets())
                    .getKeyIdentifier();
            byte[] issuerKeyIdentifier = SubjectKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(subjectExtension).getOctets())
                    .getKeyIdentifier();
            return keyIdentifier != null && Arrays.equals(keyIdentifier, issuerKeyIdentifier);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Why the name constraints of the issuers, nearest first, refuse the names of the certificate or of an issuer below
     * a constraining CA; null when they allow them. As in path validation, a CA's constraints apply to every
     * certificate below it, and the names of a self-issued CA are not checked.
     */
    public static String nameConstraintRefusalOf(X509Certificate certificate, List<X509Certificate> issuers) {
        PKIXNameConstraintValidator constraints = new PKIXNameConstraintValidator();
        try {
            for (X509Certificate issuer : issuers.reversed()) {
                if (hasSubtreeBounds(issuer)) {
                    return "Issuer's name constraints set subtree bounds, which RFC 5280 does not allow";
                }
                if (!issuer.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    checkNames(constraints, issuer);
                }
                addConstraints(constraints, issuer);
            }
            checkNames(constraints, certificate);
            return null;
        } catch (NameConstraintValidatorException | IllegalArgumentException | IllegalStateException e) {
            // BouncyCastle throws IllegalStateException for a name form it cannot constrain, such as registeredID
            return "Issuer's name constraints do not allow the names of the certificates below it";
        }
    }

    private static void checkNames(NameConstraintValidator constraints, X509Certificate certificate)
            throws NameConstraintValidatorException {
        X500Name subject = X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
        if (subject.getRDNs().length > 0) {
            checkName(constraints, new GeneralName(subject));
        }
        // RFC 5280 4.2.1.10: an email address in the subject is constrained as an rfc822Name
        for (RDN rdn : subject.getRDNs(BCStyle.EmailAddress)) {
            for (AttributeTypeAndValue attribute : rdn.getTypesAndValues()) {
                if (BCStyle.EmailAddress.equals(attribute.getType())) {
                    checkName(constraints, new GeneralName(GeneralName.rfc822Name, emailAddressOf(attribute)));
                }
            }
        }
        byte[] alternativeNames = certificate.getExtensionValue(Extension.subjectAlternativeName.getId());
        if (alternativeNames != null) {
            for (GeneralName name : GeneralNames
                    .getInstance(ASN1OctetString.getInstance(alternativeNames).getOctets())
                    .getNames()) {
                checkName(constraints, name);
            }
        }
    }

    private static void checkName(NameConstraintValidator constraints, GeneralName name)
            throws NameConstraintValidatorException {
        constraints.checkPermitted(name);
        constraints.checkExcluded(name);
    }

    private static NameConstraints nameConstraintsOf(X509Certificate issuer) {
        byte[] extension = issuer.getExtensionValue(Extension.nameConstraints.getId());
        return extension == null
                ? null
                : NameConstraints.getInstance(ASN1OctetString.getInstance(extension).getOctets());
    }

    /** Whether a subtree sets a minimum other than 0 or a maximum, which path validation cannot apply. */
    private static boolean hasSubtreeBounds(X509Certificate issuer) {
        NameConstraints nameConstraints = nameConstraintsOf(issuer);
        if (nameConstraints == null) {
            return false;
        }
        return Stream
                .of(nameConstraints.getPermittedSubtrees(), nameConstraints.getExcludedSubtrees())
                .filter(Objects::nonNull)
                .flatMap(Arrays::stream)
                .anyMatch(subtree -> subtree.getMaximum() != null || subtree.getMinimum().signum() != 0);
    }

    private static void addConstraints(NameConstraintValidator constraints, X509Certificate issuer) {
        NameConstraints nameConstraints = nameConstraintsOf(issuer);
        if (nameConstraints == null) {
            return;
        }
        if (nameConstraints.getPermittedSubtrees() != null) {
            constraints.intersectPermittedSubtree(nameConstraints.getPermittedSubtrees());
        }
        if (nameConstraints.getExcludedSubtrees() != null) {
            for (GeneralSubtree excluded : nameConstraints.getExcludedSubtrees()) {
                constraints.addExcludedSubtree(excluded);
            }
        }
    }

    /** Whether the authority key identifier, when it names the issuer's issuer, names it by this directory name. */
    private static boolean namesIssuersIssuer(GeneralNames authorityNames, X509Certificate issuer) {
        if (authorityNames == null) {
            return true;
        }
        // compared as principals: X500Name equality ignores the order of the RDNs
        List<X500Principal> directoryNames = new ArrayList<>();
        for (GeneralName name : authorityNames.getNames()) {
            if (name.getTagNo() == GeneralName.directoryName) {
                try {
                    directoryNames.add(new X500Principal(name.getName().toASN1Primitive().getEncoded()));
                } catch (IOException e) {
                    return false;
                }
            }
        }
        // an issuer named only in other forms, such as a URI, cannot be checked
        return directoryNames.contains(issuer.getIssuerX500Principal());
    }

    /** The address as the attribute holds it: a string rendering would escape characters such as '+'. */
    private static String emailAddressOf(AttributeTypeAndValue attribute) {
        if (attribute.getValue() instanceof ASN1String address) {
            return address.getString();
        }
        throw new IllegalArgumentException("The email address of the subject is not a string");
    }

    /**
     * Why the issuer's trust mark keeps it out, as certificate validation reads the mark, or null when it does not: a
     * root must be marked as trusted, and a CA marked as not trusted is refused. Validation updates the stored status
     * only after the mark changes.
     */
    public static String trustRefusalOf(X509Certificate issuer, Boolean trustedCa) {
        if (signed(issuer, issuer)) {
            return Boolean.TRUE.equals(trustedCa) ? null : "Issuer is a root CA that is not marked as trusted";
        }
        return Boolean.FALSE.equals(trustedCa) ? "Issuer is marked as not trusted" : null;
    }

    private static boolean alternativeSignatureValid(X509Certificate certificate, X509Certificate issuer) {
        byte[] alternativeKey = issuer.getExtensionValue(Extension.subjectAltPublicKeyInfo.getId());
        if (alternativeKey == null) {
            return false;
        }
        try {
            return new JcaX509CertificateHolder(certificate)
                    .isAlternativeSignatureValid(new JcaContentVerifierProviderBuilder()
                            .setProvider(PROVIDER)
                            .build(CertificateUtil.getAltPublicKey(alternativeKey)));
        } catch (Exception e) {
            return false;
        }
    }
}
