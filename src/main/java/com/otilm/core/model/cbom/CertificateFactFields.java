package com.otilm.core.model.cbom;

/** Textual certificate facts used to check a SHA-256 claim, with their normalization state. */
public record CertificateFactFields(String subjectName, String issuerName, String serialNumber, String notValidBefore,
        String notValidAfter, boolean normalized) {

    @Override
    public String toString() {
        return "CertificateFactFields";
    }
}
