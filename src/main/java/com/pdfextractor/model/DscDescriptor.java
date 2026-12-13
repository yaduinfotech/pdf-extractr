package com.pdfextractor.model;

/**
 * Summary metadata for a certificate entry discovered in a DSC keystore or token.
 */
public record DscDescriptor(
        String alias,
        boolean hasPrivateKey,
        String commonName,
        String subjectDn,
        String issuerDn,
        String serialNumberHex,
        String validFrom,
        String validTo,
        boolean currentlyValid,
        String keyAlgorithm
) {
}
