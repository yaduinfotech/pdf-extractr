package com.pdfextractor;

import com.pdfextractor.crypto.SignatureVerifier;
import com.pdfextractor.model.DocumentMetadata;
import com.pdfextractor.model.FormFieldInfo;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.SignatureBlockInfo;
import com.pdfextractor.model.SignatureDetails;
import com.pdfextractor.model.WidgetBounds;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentCatalog;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotation;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDCheckBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDChoice;
import org.apache.pdfbox.pdmodel.interactive.form.PDComboBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDField;
import org.apache.pdfbox.pdmodel.interactive.form.PDListBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDPushButton;
import org.apache.pdfbox.pdmodel.interactive.form.PDRadioButton;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.pdmodel.interactive.form.PDTerminalField;
import org.apache.pdfbox.pdmodel.interactive.form.PDTextField;
import org.apache.pdfbox.pdmodel.interactive.form.PDXFAResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads a PDF document and extracts metadata, AcroForm/XFA form fields,
 * signature blocks (signed and unsigned), and verified cryptographic signature details.
 */
public class PdfExtractorService {

    private static final DateTimeFormatter ISO_FORMATTER =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC);

    private static final int XFA_PREVIEW_MAX_CHARS = 4000;

    private final SignatureVerifier signatureVerifier;

    public PdfExtractorService() {
        this(new SignatureVerifier());
    }

    public PdfExtractorService(SignatureVerifier signatureVerifier) {
        this.signatureVerifier = signatureVerifier;
    }

    public PdfExtractionResult extract(Path pdfPath) throws IOException {
        return extract(pdfPath, null);
    }

    public PdfExtractionResult extract(Path pdfPath, String password) throws IOException {
        byte[] pdfBytes = Files.readAllBytes(pdfPath);
        try (PDDocument document = password != null
                ? PDDocument.load(pdfBytes, password)
                : PDDocument.load(pdfBytes)) {
            return extractFromDocument(document, pdfPath.getFileName().toString(), pdfBytes);
        }
    }

    private PdfExtractionResult extractFromDocument(PDDocument document, String fileName, byte[] pdfBytes)
            throws IOException {
        PDDocumentCatalog catalog = document.getDocumentCatalog();
        PDAcroForm acroForm = catalog.getAcroForm();
        boolean hasAcroForm = acroForm != null;
        boolean hasXfa = hasAcroForm && acroForm.hasXFA();

        DocumentMetadata metadata = buildMetadata(document, fileName, pdfBytes.length, hasAcroForm, hasXfa);
        Map<COSDictionary, Integer> annotationPageIndex = buildAnnotationPageIndex(document);

        List<FormFieldInfo> formFields = new ArrayList<>();
        List<SignatureBlockInfo> signatureBlocks = new ArrayList<>();
        Map<COSDictionary, Boolean> matchedSignatureDicts = new IdentityHashMap<>();

        if (acroForm != null) {
            for (PDField field : acroForm.getFieldTree()) {
                if (field instanceof PDSignatureField sigField) {
                    SignatureBlockInfo block = extractSignatureBlock(
                            document, sigField, pdfBytes, annotationPageIndex, matchedSignatureDicts
                    );
                    signatureBlocks.add(block);
                } else if (field instanceof PDTerminalField terminalField) {
                    formFields.add(extractFormField(document, terminalField, annotationPageIndex));
                }
            }
        }

        List<SignatureDetails> standaloneSignatures = new ArrayList<>();
        for (PDSignature sig : document.getSignatureDictionaries()) {
            if (!matchedSignatureDicts.containsKey(sig.getCOSObject())) {
                standaloneSignatures.add(signatureVerifier.inspectAndVerify(null, sig, pdfBytes));
            }
        }

        String xfaPreview = hasXfa ? extractXfaPreview(acroForm.getXFA()) : null;

        return new PdfExtractionResult(
                metadata,
                formFields,
                signatureBlocks,
                standaloneSignatures,
                xfaPreview
        );
    }

    private DocumentMetadata buildMetadata(
            PDDocument document,
            String fileName,
            long fileSizeBytes,
            boolean hasAcroForm,
            boolean hasXfa
    ) {
        PDDocumentInformation info = document.getDocumentInformation();
        return new DocumentMetadata(
                fileName,
                fileSizeBytes,
                String.valueOf(document.getVersion()),
                document.getNumberOfPages(),
                document.isEncrypted(),
                hasAcroForm,
                hasXfa,
                info != null ? trimToNull(info.getTitle()) : null,
                info != null ? trimToNull(info.getAuthor()) : null,
                info != null ? trimToNull(info.getSubject()) : null,
                info != null ? trimToNull(info.getKeywords()) : null,
                info != null ? trimToNull(info.getCreator()) : null,
                info != null ? trimToNull(info.getProducer()) : null,
                info != null ? formatCalendar(info.getCreationDate()) : null,
                info != null ? formatCalendar(info.getModificationDate()) : null
        );
    }

    private FormFieldInfo extractFormField(
            PDDocument document,
            PDTerminalField field,
            Map<COSDictionary, Integer> annotationPageIndex
    ) {
        String fqName = field.getFullyQualifiedName();
        String partialName = field.getPartialName();
        String altName = trimToNull(field.getAlternateFieldName());
        String mappingName = trimToNull(field.getMappingName());
        String fieldType = field.getFieldType();
        String fieldClass = classifyField(field);
        String value = field.getValueAsString();

        String defaultValue = null;
        List<String> selectedValues = new ArrayList<>();
        List<String> options = new ArrayList<>();
        Boolean checked = null;
        Map<String, String> properties = new LinkedHashMap<>();

        if (field instanceof PDTextField textField) {
            defaultValue = textField.getDefaultValue();
            properties.put("multiline", String.valueOf(textField.isMultiline()));
            properties.put("password", String.valueOf(textField.isPassword()));
            properties.put("comb", String.valueOf(textField.isComb()));
            if (textField.getMaxLen() > 0) {
                properties.put("maxLength", String.valueOf(textField.getMaxLen()));
            }
        } else if (field instanceof PDCheckBox checkBox) {
            checked = checkBox.isChecked();
            properties.put("onValue", checkBox.getOnValue());
            try {
                options.addAll(checkBox.getOnValues());
            } catch (Exception ignored) {
            }
            if (checked) {
                selectedValues.add(checkBox.getOnValue());
            }
        } else if (field instanceof PDRadioButton radio) {
            try {
                selectedValues.addAll(radio.getSelectedExportValues());
                options.addAll(radio.getOnValues());
            } catch (Exception ignored) {
            }
            properties.put("radiosInUnison", String.valueOf(radio.isRadiosInUnison()));
        } else if (field instanceof PDChoice choice) {
            selectedValues.addAll(choice.getValue());
            value = String.join(", ", selectedValues);
            options.addAll(choice.getOptions());
            properties.put("multiSelect", String.valueOf(choice.isMultiSelect()));
            properties.put("commitOnSelChange", String.valueOf(choice.isCommitOnSelChange()));
            if (choice instanceof PDComboBox combo) {
                properties.put("editable", String.valueOf(combo.isEdit()));
            }
        }

        List<WidgetBounds> widgets = extractWidgets(document, field.getWidgets(), annotationPageIndex);

        return new FormFieldInfo(
                fqName,
                partialName,
                altName,
                mappingName,
                fieldType,
                fieldClass,
                value,
                defaultValue,
                selectedValues,
                options,
                field.isReadOnly(),
                field.isRequired(),
                field.isNoExport(),
                checked,
                properties,
                widgets
        );
    }

    private SignatureBlockInfo extractSignatureBlock(
            PDDocument document,
            PDSignatureField sigField,
            byte[] pdfBytes,
            Map<COSDictionary, Integer> annotationPageIndex,
            Map<COSDictionary, Boolean> matchedSignatureDicts
    ) {
        String fieldName = sigField.getFullyQualifiedName();
        String altName = trimToNull(sigField.getAlternateFieldName());
        PDSignature sig = sigField.getSignature();
        boolean signed = sig != null;

        SignatureDetails details = null;
        if (sig != null) {
            matchedSignatureDicts.put(sig.getCOSObject(), Boolean.TRUE);
            details = signatureVerifier.inspectAndVerify(fieldName, sig, pdfBytes);
        }

        LockSettings lock = extractFieldLock(sigField);
        List<WidgetBounds> widgets = extractWidgets(document, sigField.getWidgets(), annotationPageIndex);

        return new SignatureBlockInfo(
                fieldName,
                altName,
                signed,
                sigField.isRequired(),
                sigField.isReadOnly(),
                lock.action(),
                lock.fields(),
                widgets,
                details
        );
    }

    private LockSettings extractFieldLock(PDSignatureField sigField) {
        COSBase lockBase = sigField.getCOSObject().getDictionaryObject(COSName.getPDFName("Lock"));
        if (!(lockBase instanceof COSDictionary lockDict)) {
            return new LockSettings(null, List.of());
        }
        String action = lockDict.getNameAsString(COSName.getPDFName("Action"));
        List<String> fields = new ArrayList<>();
        COSBase fieldsBase = lockDict.getDictionaryObject(COSName.FIELDS);
        if (fieldsBase instanceof COSArray fieldsArray) {
            for (COSBase base : fieldsArray) {
                if (base instanceof COSString str) {
                    fields.add(str.getString());
                }
            }
        }
        return new LockSettings(action, fields);
    }

    private List<WidgetBounds> extractWidgets(
            PDDocument document,
            List<PDAnnotationWidget> widgets,
            Map<COSDictionary, Integer> annotationPageIndex
    ) {
        List<WidgetBounds> result = new ArrayList<>();
        if (widgets == null) {
            return result;
        }
        for (PDAnnotationWidget widget : widgets) {
            int pageNumber = resolvePageNumber(document, widget, annotationPageIndex);
            PDRectangle rect = widget.getRectangle();
            float x = rect != null ? rect.getLowerLeftX() : 0f;
            float y = rect != null ? rect.getLowerLeftY() : 0f;
            float w = rect != null ? rect.getWidth() : 0f;
            float h = rect != null ? rect.getHeight() : 0f;
            result.add(new WidgetBounds(
                    pageNumber,
                    x,
                    y,
                    w,
                    h,
                    trimToNull(widget.getAnnotationName()),
                    widget.isHidden(),
                    widget.isPrinted()
            ));
        }
        return result;
    }

    private int resolvePageNumber(
            PDDocument document,
            PDAnnotationWidget widget,
            Map<COSDictionary, Integer> annotationPageIndex
    ) {
        Integer indexed = annotationPageIndex.get(widget.getCOSObject());
        if (indexed != null) {
            return indexed;
        }
        PDPage page = widget.getPage();
        if (page != null) {
            int idx = document.getPages().indexOf(page);
            if (idx >= 0) {
                return idx + 1;
            }
        }
        return -1;
    }

    private Map<COSDictionary, Integer> buildAnnotationPageIndex(PDDocument document) throws IOException {
        Map<COSDictionary, Integer> index = new IdentityHashMap<>();
        int pageNum = 1;
        for (PDPage page : document.getPages()) {
            for (PDAnnotation annotation : page.getAnnotations()) {
                index.put(annotation.getCOSObject(), pageNum);
            }
            pageNum++;
        }
        return index;
    }

    private String extractXfaPreview(PDXFAResource xfa) {
        if (xfa == null) {
            return null;
        }
        try {
            byte[] bytes = xfa.getBytes();
            if (bytes == null || bytes.length == 0) {
                return null;
            }
            String xml = new String(bytes, StandardCharsets.UTF_8);
            if (xml.length() > XFA_PREVIEW_MAX_CHARS) {
                return xml.substring(0, XFA_PREVIEW_MAX_CHARS) + "\n... (truncated)";
            }
            return xml;
        } catch (IOException e) {
            return null;
        }
    }

    private static String classifyField(PDTerminalField field) {
        if (field instanceof PDTextField) {
            return "TextField";
        }
        if (field instanceof PDCheckBox) {
            return "CheckBox";
        }
        if (field instanceof PDRadioButton) {
            return "RadioButton";
        }
        if (field instanceof PDComboBox) {
            return "ComboBox";
        }
        if (field instanceof PDListBox) {
            return "ListBox";
        }
        if (field instanceof PDPushButton) {
            return "PushButton";
        }
        return field.getClass().getSimpleName();
    }

    private static String formatCalendar(Calendar cal) {
        if (cal == null) {
            return null;
        }
        return ISO_FORMATTER.format(cal.toInstant());
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private record LockSettings(String action, List<String> fields) {
    }
}
