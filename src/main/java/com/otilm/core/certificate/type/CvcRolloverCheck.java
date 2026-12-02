package com.otilm.core.certificate.type;

import com.otilm.api.exception.ValidationException;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcFormatException;
import java.util.Arrays;

/**
 * What a CVCA key rollover must hold before its certificates are stored and related (TR-03110 Part 3, 2.3 and 2.4): the
 * link certificate and the certificate of the new CVCA are of CVCAs, the previous key signed the link, the new key
 * differs from the previous one and is the one of both returned certificates, and the new CVCA signed its own
 * certificate.
 */
public final class CvcRolloverCheck {

    private static final String ROLE_CVCA = "cvca";

    private CvcRolloverCheck() {
    }

    /**
     * @param current the encoding of the certificate of the CVCA whose key is replaced
     * @param newCvca the encoding of the certificate of the new CVCA
     * @param link the encoding of the link certificate
     * @throws ValidationException when the certificates do not form a rollover of the current CVCA
     */
    public static void require(byte[] current, byte[] newCvca, byte[] link) {
        CvcCertificate previous = parse(current);
        CvcCertificate successor = parse(newCvca);
        CvcCertificate linking = parse(link);
        if (!isCvca(previous) || !isCvca(successor) || !isCvca(linking)) {
            throw new ValidationException("The certificates of a CVCA rollover are certificates of a CVCA");
        }
        if (!CvcCrypto.verify(linking, previous.body().publicKey())) {
            throw new ValidationException(
                    "The link certificate is not signed with the key of the CVCA that is replaced");
        }
        if (samePoint(previous, successor)) {
            throw new ValidationException("The rollover does not change the key of the CVCA");
        }
        if (!samePoint(successor, linking)) {
            throw new ValidationException("The link certificate and the certificate of the new CVCA carry other keys");
        }
        if (!CvcCrypto.verify(successor, successor.body().publicKey())) {
            throw new ValidationException("The certificate of the new CVCA is not signed with its own key");
        }
    }

    private static CvcCertificate parse(byte[] encoded) {
        try {
            return CvcCodec.parseCertificate(encoded);
        } catch (CvcFormatException e) {
            throw new ValidationException("The authority returned a certificate that is no CVC");
        }
    }

    private static boolean isCvca(CvcCertificate certificate) {
        return ROLE_CVCA.equals(certificate.body().authorization().role());
    }

    private static boolean samePoint(CvcCertificate first, CvcCertificate second) {
        return Arrays.equals(first.body().publicKey().point(), second.body().publicKey().point());
    }
}
