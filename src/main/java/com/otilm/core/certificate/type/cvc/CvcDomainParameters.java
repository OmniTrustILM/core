package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;

/** The elliptic curve domain parameters a CVC public key may carry. */
public record CvcDomainParameters(BigInteger primeModulus, BigInteger firstCoefficient, BigInteger secondCoefficient,
        byte[] basePoint, BigInteger order, BigInteger cofactor) {
}
