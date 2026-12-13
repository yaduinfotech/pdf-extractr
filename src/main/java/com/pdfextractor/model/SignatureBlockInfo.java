package com.pdfextractor.model;

import java.util.List;

/**
 * Represents a signature field (signature block) in the PDF, whether signed or unsigned.
 */
public record SignatureBlockInfo(
        String fieldName,
        String alternateName,
        boolean signed,
        boolean required,
        boolean readOnly,
        String lockAction,
        List<String> lockedFields,
        List<WidgetBounds> widgets,
        SignatureDetails signatureDetails
) {
}
