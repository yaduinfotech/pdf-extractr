package com.pdfextractor.model;

import java.util.List;

/**
 * Cryptographic and dictionary details of an applied PDF digital signature or timestamp.
 */
public record SignatureDetails(
        String fieldName,
        String signerName,
        String signingTime,
        String cmsSigningTime,
        String timestampTime,
        String reason,
        String location,
        String contactInfo,
        String filter,
        String subFilter,
        List<Integer> byteRange,
        boolean coversWholeDocument,
        String signatureType,
        String mdpPermission,
        List<String> lockedFields,
        boolean signatureValid,
        String verificationStatus,
        String verificationError,
        List<CertificateInfo> certificates
) {
}
