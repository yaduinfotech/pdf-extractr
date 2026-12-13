package com.pdfextractor.model;

import java.util.List;
import java.util.Map;

/**
 * Extracted metadata and current value(s) for an AcroForm field.
 */
public record FormFieldInfo(
        String fullyQualifiedName,
        String partialName,
        String alternateName,
        String mappingName,
        String fieldType,
        String fieldClass,
        String value,
        String defaultValue,
        List<String> selectedValues,
        List<String> options,
        boolean readOnly,
        boolean required,
        boolean noExport,
        Boolean checked,
        Map<String, String> properties,
        List<WidgetBounds> widgets
) {
}
