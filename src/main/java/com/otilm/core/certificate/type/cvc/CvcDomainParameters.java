package com.otilm.core.certificate.type.cvc;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;

/** The elliptic curve domain parameters a CVC public key may carry. */
public record CvcDomainParameters(BigInteger primeModulus, BigInteger firstCoefficient, BigInteger secondCoefficient,
        byte[] basePoint, BigInteger order, BigInteger cofactor) {

    @Override
    public boolean equals(Object other) {
        return other instanceof CvcDomainParameters(BigInteger otherPrimeModulus, BigInteger otherFirstCoefficient, BigInteger otherSecondCoefficient, byte[] otherBasePoint, BigInteger otherOrder, BigInteger otherCofactor)
                && Objects.equals(primeModulus, otherPrimeModulus)
                && Objects.equals(firstCoefficient, otherFirstCoefficient)
                && Objects.equals(secondCoefficient, otherSecondCoefficient) && Arrays.equals(basePoint, otherBasePoint)
                && Objects.equals(order, otherOrder) && Objects.equals(cofactor, otherCofactor);
    }

    @Override
    public int hashCode() {
        return Objects
                .hash(primeModulus, firstCoefficient, secondCoefficient, Arrays.hashCode(basePoint), order, cofactor);
    }

    @Override
    public String toString() {
        return "CvcDomainParameters[order=" + order + ", cofactor=" + cofactor + "]";
    }
}
