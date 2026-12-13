package com.pdfextractor.model;

/**
 * Spatial position and visibility of a PDF widget annotation on a page.
 */
public record WidgetBounds(
        int pageNumber,
        float x,
        float y,
        float width,
        float height,
        String annotationName,
        boolean hidden,
        boolean printed
) {
}
