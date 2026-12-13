package com.pdfextractor.model;

import java.util.List;

/**
 * X.509 certificate metadata extracted from a PDF digital signature.
 */
public record CertificateInfo(
        String subjectDn,
        String issuerDn,
        String commonName,
        String serialNumberHex,
        String validFrom,
        String validTo,
        boolean currentlyValid,
        Boolean validAtSigningTime,
        String signatureAlgorithm,
        String publicKeyAlgorithm,
        int keySizeBits,
        boolean selfSigned,
        List<String> keyUsage
) {
}
