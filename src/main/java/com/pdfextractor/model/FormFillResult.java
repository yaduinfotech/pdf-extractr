package com.pdfextractor.model;

import java.util.List;
import java.util.Map;

/**
 * Result of filling AcroForm fields in a PDF document.
 */
public record FormFillResult(
        String inputFile,
        String outputFile,
        boolean incrementalSave,
        boolean flattened,
        Map<String, String> updatedFields,
        List<String> missingFields
) {
}
