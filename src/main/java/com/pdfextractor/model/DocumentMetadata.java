package com.pdfextractor.model;

/**
 * General document-level metadata extracted from a PDF file.
 */
public record DocumentMetadata(
        String fileName,
        long fileSizeBytes,
        String pdfVersion,
        int pageCount,
        boolean encrypted,
        boolean hasAcroForm,
        boolean hasXfa,
        String title,
        String author,
        String subject,
        String keywords,
        String creator,
        String producer,
        String creationDate,
        String modificationDate
) {
}
