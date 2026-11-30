package com.otilm.core.util;

import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import java.io.IOException;
import java.io.UncheckedIOException;

/** The sample certificates and requests under {@code src/test/resources/cvc}. */
public final class CvcFixtures {

    private CvcFixtures() {
    }

    public static byte[] read(String name) {
        try (var stream = CvcFixtures.class.getResourceAsStream("/cvc/" + name)) {
            if (stream == null) {
                throw new IllegalStateException("No CVC fixture " + name);
            }
            return stream.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static CvcCertificate certificate(String name) {
        return CvcCodec.parseCertificate(read(name));
    }

    public static CvcRequest request(String name) {
        return CvcCodec.parseRequest(read(name));
    }
}
