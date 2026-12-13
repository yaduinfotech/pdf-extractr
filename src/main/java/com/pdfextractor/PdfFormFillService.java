package com.pdfextractor;

import com.pdfextractor.model.FormFillResult;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSUpdateInfo;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDCheckBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDChoice;
import org.apache.pdfbox.pdmodel.interactive.form.PDField;
import org.apache.pdfbox.pdmodel.interactive.form.PDListBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDRadioButton;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.pdmodel.interactive.form.PDTerminalField;
import org.apache.pdfbox.pdmodel.interactive.form.PDTextField;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Fills AcroForm field values in a PDF document, preserving prior signatures via incremental save when needed.
 */
public class PdfFormFillService {

    public FormFillResult fill(
            Path inputPdf,
            Path outputPdf,
            Map<String, String> fieldValues,
            String password,
            boolean flatten,
            boolean ignoreMissing,
            boolean forceIncremental
    ) throws IOException {
        byte[] inputBytes = Files.readAllBytes(inputPdf);
        try (PDDocument document = password != null
                ? PDDocument.load(inputBytes, password)
                : PDDocument.load(inputBytes)) {

            boolean alreadySigned = !document.getSignatureDictionaries().isEmpty();
            boolean useIncremental = !flatten && (alreadySigned || forceIncremental);

            FieldUpdateSummary summary = applyFieldValues(document, fieldValues, ignoreMissing);

            if (flatten) {
                if (alreadySigned) {
                    throw new IllegalStateException(
                            "Cannot flatten an already-signed PDF because flattening invalidates existing signatures.");
                }
                PDAcroForm acroForm = document.getDocumentCatalog().getAcroForm();
                if (acroForm != null) {
                    acroForm.flatten();
                }
            }

            if (outputPdf.getParent() != null) {
                Files.createDirectories(outputPdf.getParent());
            }

            if (useIncremental) {
                try (OutputStream out = Files.newOutputStream(outputPdf)) {
                    document.saveIncremental(out);
                }
            } else {
                document.save(outputPdf.toFile());
            }

            return new FormFillResult(
                    inputPdf.getFileName().toString(),
                    outputPdf.toAbsolutePath().toString(),
                    useIncremental,
                    flatten,
                    summary.updatedFields(),
                    summary.missingFields()
            );
        }
    }

    /**
     * Applies field values inside an open {@link PDDocument} and marks modified COS dictionaries
     * as needing update so incremental saves preserve existing PDF signatures.
     */
    public FieldUpdateSummary applyFieldValues(
            PDDocument document,
            Map<String, String> fieldValues,
            boolean ignoreMissing
    ) throws IOException {
        if (fieldValues == null || fieldValues.isEmpty()) {
            return new FieldUpdateSummary(Map.of(), List.of());
        }

        PDAcroForm acroForm = document.getDocumentCatalog().getAcroForm();
        if (acroForm == null) {
            if (ignoreMissing) {
                return new FieldUpdateSummary(Map.of(), new ArrayList<>(fieldValues.keySet()));
            }
            throw new IllegalArgumentException("PDF does not contain an AcroForm.");
        }

        Map<String, String> updated = new LinkedHashMap<>();
        List<String> missing = new ArrayList<>();

        for (Map.Entry<String, String> entry : fieldValues.entrySet()) {
            String fieldName = entry.getKey();
            String rawValue = entry.getValue();
            PDField field = acroForm.getField(fieldName);

            if (field == null) {
                if (ignoreMissing) {
                    missing.add(fieldName);
                    continue;
                }
                throw new IllegalArgumentException("Form field not found: '" + fieldName + "'");
            }
            if (field instanceof PDSignatureField) {
                throw new IllegalArgumentException(
                        "Field '" + fieldName + "' is a signature field; use the sign command to sign it.");
            }
            if (field.isReadOnly()) {
                throw new IllegalStateException("Form field '" + fieldName + "' is read-only and cannot be modified.");
            }

            setFieldValue(field, rawValue);
            markFieldUpdated(field);
            updated.put(fieldName, field.getValueAsString());
        }

        if (!updated.isEmpty()) {
            acroForm.getCOSObject().setNeedToBeUpdated(true);
            document.getDocumentCatalog().getCOSObject().setNeedToBeUpdated(true);
        }

        return new FieldUpdateSummary(updated, missing);
    }

    /**
     * Fills an unsigned PDF into an in-memory byte array (non-incremental) so a subsequent
     * signing step can load and incrementally sign it.
     */
    byte[] fillUnsignedToBytes(
            byte[] inputBytes,
            Map<String, String> fieldValues,
            String password,
            boolean ignoreMissing
    ) throws IOException {
        try (PDDocument document = password != null
                ? PDDocument.load(inputBytes, password)
                : PDDocument.load(inputBytes)) {
            applyFieldValues(document, fieldValues, ignoreMissing);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            document.save(baos);
            return baos.toByteArray();
        }
    }

    private static void setFieldValue(PDField field, String rawValue) throws IOException {
        String value = rawValue != null ? rawValue : "";
        if (field instanceof PDCheckBox checkBox) {
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            if ("true".equals(normalized)
                    || "yes".equals(normalized)
                    || "on".equals(normalized)
                    || "1".equals(normalized)
                    || value.equals(checkBox.getOnValue())) {
                checkBox.check();
            } else if (normalized.isEmpty()
                    || "false".equals(normalized)
                    || "no".equals(normalized)
                    || "off".equals(normalized)
                    || "0".equals(normalized)) {
                checkBox.unCheck();
            } else {
                checkBox.setValue(value);
            }
        } else if (field instanceof PDListBox listBox) {
            if (listBox.isMultiSelect() && value.contains(",")) {
                List<String> values = Arrays.stream(value.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();
                listBox.setValue(values);
            } else {
                listBox.setValue(value);
            }
        } else if (field instanceof PDChoice choice) {
            choice.setValue(value);
        } else if (field instanceof PDRadioButton radio) {
            radio.setValue(value);
        } else if (field instanceof PDTextField textField) {
            textField.setValue(value);
        } else {
            field.setValue(value);
        }
    }

    private static void markFieldUpdated(PDField field) {
        COSDictionary dict = field.getCOSObject();
        dict.setNeedToBeUpdated(true);
        PDField parent = field.getParent();
        while (parent != null) {
            parent.getCOSObject().setNeedToBeUpdated(true);
            parent = parent.getParent();
        }
        if (field instanceof PDTerminalField terminal) {
            for (PDAnnotationWidget widget : terminal.getWidgets()) {
                COSDictionary widgetDict = widget.getCOSObject();
                widgetDict.setNeedToBeUpdated(true);
                COSBase ap = widgetDict.getDictionaryObject(COSName.AP);
                if (ap instanceof COSDictionary apDict) {
                    apDict.setNeedToBeUpdated(true);
                    COSBase n = apDict.getDictionaryObject(COSName.N);
                    if (n instanceof COSUpdateInfo updateInfo) {
                        updateInfo.setNeedToBeUpdated(true);
                    }
                }
            }
        }
    }

    public record FieldUpdateSummary(Map<String, String> updatedFields, List<String> missingFields) {
    }
}
