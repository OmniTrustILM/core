package com.otilm.core.service.trust;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;

/**
 * A certificate the platform trusts, as the deprecated v1 API shows it: the subject, issuer, serial number, SAN string
 * and SHA-1 thumbprint as saas-provisioning wrote them in 2.20.0, with the validity of the inventory certificate. The
 * content is Core's PEM, which can differ byte for byte from what a 2.20.0 client sent.
 *
 * @param platformUuid the platform's identifier, the uuid 2.20.0 clients hold
 * @param certificateContent the certificate as PEM, in the form Core sends the platform
 * @param issuerDn the issuer as provisioning names it: its common name, or the full name without one
 * @param subjectDn the subject as provisioning names it: its common name, or the full name without one
 * @param serialNumber the serial number as provisioning writes it, upper-case hex
 * @param subjectAlternativeNames the SANs as provisioning names them, DNS names first, then IP addresses, e-mail
 * addresses and URIs
 * @param notBefore the start of validity, UTC
 * @param notAfter the end of validity, UTC
 */
public record PlatformTrustEntry(String platformUuid, byte[] certificateContent, String issuerDn, String subjectDn,
        String serialNumber, List<String> subjectAlternativeNames, LocalDateTime notBefore, LocalDateTime notAfter) {

    private static final int SAN_DNS = 2;
    private static final int SAN_IP = 7;
    private static final int SAN_EMAIL = 1;
    private static final int SAN_URI = 6;

    /** The attribute keywords Go's pkix.Name knows beyond the ones Java's RFC 2253 names. */
    private static final Map<String, String> GO_ONLY_KEYWORDS = Map
            .of("2.5.4.5", "SERIALNUMBER", "2.5.4.17", "POSTALCODE");

    /** The SHA-1 thumbprint of the DER, upper-case hex pairs joined by colons, as provisioning computes it. */
    public String sha1Thumbprint() {
        X509Certificate certificate = PlatformRecord
                .parse(certificateContent)
                .orElseThrow(() -> new IllegalStateException("Platform trust entry holds no certificate"));
        try {
            byte[] digest = MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded());
            return HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest);
        } catch (NoSuchAlgorithmException | CertificateEncodingException e) {
            throw new IllegalStateException("Cannot compute the thumbprint of a parsed certificate", e);
        }
    }

    /** The certificate as PEM with 64-character LF lines, the form Core sends the platform. */
    public static byte[] pem(byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return ("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * A subject or issuer as provisioning names it: the common name, the last one where a name carries several, as its
     * parser reads every attribute of every RDN. A name without one, or with an empty one, reads as RFC 2253 with Go's
     * keywords in the certificate's own attribute order. Provisioning's Go orders the attributes canonically, joins a
     * repeated attribute with {@code +} and writes other attribute types by OID, so the two agree for names already in
     * that order with each attribute once.
     */
    public static String provisioningName(X500Principal principal) {
        String commonName = null;
        for (RDN rdn : X500Name.getInstance(principal.getEncoded()).getRDNs()) {
            for (AttributeTypeAndValue attribute : rdn.getTypesAndValues()) {
                if (BCStyle.CN.equals(attribute.getType())) {
                    commonName = textOf(attribute.getValue());
                }
            }
        }
        return commonName == null || commonName.isEmpty()
                ? principal.getName(X500Principal.RFC2253, GO_ONLY_KEYWORDS)
                : commonName;
    }

    private static String textOf(ASN1Encodable value) {
        return value instanceof ASN1String text ? text.getString() : value.toString();
    }

    /** The serial number as provisioning writes it: upper-case hex without leading zeros. */
    public static String provisioningSerialNumber(X509Certificate certificate) {
        return certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
    }

    /**
     * The SANs of a certificate grouped by type in provisioning's order, each as {@code DNS:}, {@code IP:} and so on.
     */
    public static List<String> provisioningSans(X509Certificate certificate) {
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return List.of();
        }
        if (names == null) {
            return List.of();
        }
        List<String> sans = new ArrayList<>();
        sans.addAll(namesOfType(names, SAN_DNS, "DNS:"));
        sans.addAll(namesOfType(names, SAN_IP, "IP:").stream().map(PlatformTrustEntry::goIpForm).toList());
        sans.addAll(namesOfType(names, SAN_EMAIL, "Email:"));
        sans.addAll(namesOfType(names, SAN_URI, "URI:"));
        return sans;
    }

    private static List<String> namesOfType(Collection<List<?>> names, int type, String prefix) {
        return names
                .stream()
                .filter(name -> Objects.equals(name.get(0), type))
                .map(name -> prefix + name.get(1))
                .toList();
    }

    /** An IP address in Go's notation: IPv6 shortened as RFC 5952 writes it. */
    private static String goIpForm(String prefixedAddress) {
        String address = prefixedAddress.substring("IP:".length());
        try {
            byte[] bytes = InetAddress.getByName(address).getAddress();
            return "IP:" + (bytes.length == 16 ? shortIpv6(bytes) : InetAddress.getByAddress(bytes).getHostAddress());
        } catch (UnknownHostException e) {
            return prefixedAddress;
        }
    }

    private static String shortIpv6(byte[] bytes) {
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
        }
        int bestStart = -1;
        int bestLength = 0;
        for (int i = 0; i < 8;) {
            int length = 0;
            while (i + length < 8 && groups[i + length] == 0) {
                length++;
            }
            if (length > bestLength && length > 1) {
                bestStart = i;
                bestLength = length;
            }
            i += Math.max(length, 1);
        }
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                text.append("::");
                i += bestLength - 1;
                continue;
            }
            if (!text.isEmpty() && text.charAt(text.length() - 1) != ':') {
                text.append(':');
            }
            text.append(Integer.toHexString(groups[i]));
        }
        return text.toString();
    }

    // Overridden so the content is compared by value and kept out of logs.
    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof PlatformTrustEntry that)) {
            return false;
        }
        return Objects.equals(platformUuid, that.platformUuid)
                && Arrays.equals(certificateContent, that.certificateContent) && Objects.equals(issuerDn, that.issuerDn)
                && Objects.equals(subjectDn, that.subjectDn) && Objects.equals(serialNumber, that.serialNumber)
                && Objects.equals(subjectAlternativeNames, that.subjectAlternativeNames)
                && Objects.equals(notBefore, that.notBefore) && Objects.equals(notAfter, that.notAfter);
    }

    @Override
    public int hashCode() {
        return 31 * Objects
                .hash(platformUuid, issuerDn, subjectDn, serialNumber, subjectAlternativeNames, notBefore, notAfter)
                + Arrays.hashCode(certificateContent);
    }

    @Override
    public String toString() {
        return "PlatformTrustEntry[platformUuid=%s, subjectDn=%s]".formatted(platformUuid, subjectDn);
    }
}
