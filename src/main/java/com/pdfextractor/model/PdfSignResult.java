package com.pdfextractor.model;

import java.util.Map;

/**
 * Result of appending a digital signature (and optionally filling fields) on a PDF document.
 */
public record PdfSignResult(
        String inputFile,
        String outputFile,
        String signatureFieldName,
        int signaturesBefore,
        int signaturesAfter,
        String signerName,
        String certificateSubject,
        String subFilter,
        boolean visible,
        Map<String, String> filledFields
) {
}
