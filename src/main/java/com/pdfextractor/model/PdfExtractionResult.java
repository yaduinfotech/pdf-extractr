package com.pdfextractor.model;

import java.util.List;

/**
 * Top-level extraction result for a PDF document.
 */
public record PdfExtractionResult(
        DocumentMetadata metadata,
        List<FormFieldInfo> formFields,
        List<SignatureBlockInfo> signatureBlocks,
        List<SignatureDetails> standaloneSignatures,
        String xfaXmlPreview
) {
}
