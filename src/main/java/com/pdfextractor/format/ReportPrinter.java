package com.pdfextractor.format;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.pdfextractor.model.CertificateInfo;
import com.pdfextractor.model.DocumentMetadata;
import com.pdfextractor.model.DscDescriptor;
import com.pdfextractor.model.FormFieldInfo;
import com.pdfextractor.model.FormFillResult;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.PdfSignResult;
import com.pdfextractor.model.SignatureBlockInfo;
import com.pdfextractor.model.SignatureDetails;
import com.pdfextractor.model.WidgetBounds;

import java.util.List;
import java.util.Map;

/**
 * Formats extraction, form-fill, DSC-list, and signing results into JSON or readable text.
 */
public final class ReportPrinter {

    private static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .serializeNulls()
            .create();

    private ReportPrinter() {
    }

    public static String toJson(Object value) {
        return GSON.toJson(value);
    }

    public static String toHumanReadable(PdfExtractionResult result) {
        StringBuilder sb = new StringBuilder();
        DocumentMetadata meta = result.metadata();

        sb.append("====================================================================\n");
        sb.append("PDF EXTRACTION REPORT: ").append(meta.fileName()).append("\n");
        sb.append("====================================================================\n\n");

        sb.append("[Document Metadata]\n");
        appendField(sb, "File Size (bytes)", String.valueOf(meta.fileSizeBytes()));
        appendField(sb, "PDF Version", meta.pdfVersion());
        appendField(sb, "Pages", String.valueOf(meta.pageCount()));
        appendField(sb, "Encrypted", String.valueOf(meta.encrypted()));
        appendField(sb, "Has AcroForm", String.valueOf(meta.hasAcroForm()));
        appendField(sb, "Has XFA", String.valueOf(meta.hasXfa()));
        appendFieldIfPresent(sb, "Title", meta.title());
        appendFieldIfPresent(sb, "Author", meta.author());
        appendFieldIfPresent(sb, "Subject", meta.subject());
        appendFieldIfPresent(sb, "Keywords", meta.keywords());
        appendFieldIfPresent(sb, "Creator", meta.creator());
        appendFieldIfPresent(sb, "Producer", meta.producer());
        appendFieldIfPresent(sb, "Created", meta.creationDate());
        appendFieldIfPresent(sb, "Modified", meta.modificationDate());
        sb.append("\n");

        List<FormFieldInfo> fields = result.formFields();
        sb.append("[Form Fields (").append(fields.size()).append(")]\n");
        if (fields.isEmpty()) {
            sb.append("  (No non-signature AcroForm fields found)\n");
        } else {
            for (int i = 0; i < fields.size(); i++) {
                FormFieldInfo f = fields.get(i);
                sb.append("  ").append(i + 1).append(". ").append(f.fullyQualifiedName())
                        .append(" [").append(f.fieldClass())
                        .append(" / ").append(f.fieldType()).append("]\n");
                appendFieldIfPresent(sb, "     Value", f.value());
                appendFieldIfPresent(sb, "     Default Value", f.defaultValue());
                appendFieldIfPresent(sb, "     Tooltip / Alt Name", f.alternateName());
                if (f.checked() != null) {
                    appendField(sb, "     Checked", String.valueOf(f.checked()));
                }
                if (!f.selectedValues().isEmpty()) {
                    appendField(sb, "     Selected Values", String.join(", ", f.selectedValues()));
                }
                if (!f.options().isEmpty()) {
                    appendField(sb, "     Options", String.join(", ", f.options()));
                }
                appendField(sb, "     Flags", String.format(
                        "readOnly=%s, required=%s, noExport=%s",
                        f.readOnly(), f.required(), f.noExport()
                ));
                appendWidgets(sb, "     Widgets", f.widgets());
            }
        }
        sb.append("\n");

        List<SignatureBlockInfo> blocks = result.signatureBlocks();
        sb.append("[Signature Blocks (").append(blocks.size()).append(")]\n");
        if (blocks.isEmpty()) {
            sb.append("  (No signature fields/blocks found)\n");
        } else {
            for (int i = 0; i < blocks.size(); i++) {
                SignatureBlockInfo b = blocks.get(i);
                sb.append("  ").append(i + 1).append(". ").append(b.fieldName())
                        .append(" [").append(b.signed() ? "SIGNED" : "UNSIGNED / EMPTY").append("]\n");
                appendFieldIfPresent(sb, "     Alt Name", b.alternateName());
                appendField(sb, "     Flags", String.format("required=%s, readOnly=%s", b.required(), b.readOnly()));
                if (b.lockAction() != null) {
                    appendField(sb, "     Field Lock", b.lockAction()
                            + (b.lockedFields().isEmpty() ? "" : " -> " + String.join(", ", b.lockedFields())));
                }
                appendWidgets(sb, "     Signature Block Position", b.widgets());
                if (b.signatureDetails() != null) {
                    appendSignatureDetails(sb, b.signatureDetails(), "     ");
                }
            }
        }
        sb.append("\n");

        if (!result.standaloneSignatures().isEmpty()) {
            sb.append("[Standalone Signatures (").append(result.standaloneSignatures().size()).append(")]\n");
            for (int i = 0; i < result.standaloneSignatures().size(); i++) {
                sb.append("  ").append(i + 1).append(". (Unlinked Signature Dictionary)\n");
                appendSignatureDetails(sb, result.standaloneSignatures().get(i), "     ");
            }
            sb.append("\n");
        }

        if (result.xfaXmlPreview() != null) {
            sb.append("[XFA XML Preview]\n");
            sb.append(result.xfaXmlPreview()).append("\n");
        }

        return sb.toString();
    }

    public static String toHumanReadable(FormFillResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("====================================================================\n");
        sb.append("PDF FORM FILL REPORT\n");
        sb.append("====================================================================\n");
        appendField(sb, "Input File", result.inputFile());
        appendField(sb, "Output File", result.outputFile());
        appendField(sb, "Incremental Save", String.valueOf(result.incrementalSave()));
        appendField(sb, "Flattened", String.valueOf(result.flattened()));
        sb.append("\n[Updated Fields (").append(result.updatedFields().size()).append(")]\n");
        for (Map.Entry<String, String> entry : result.updatedFields().entrySet()) {
            sb.append("  - ").append(entry.getKey()).append(" = ").append(entry.getValue()).append("\n");
        }
        if (!result.missingFields().isEmpty()) {
            sb.append("\n[Missing / Skipped Fields (").append(result.missingFields().size()).append(")]\n");
            for (String m : result.missingFields()) {
                sb.append("  - ").append(m).append("\n");
            }
        }
        return sb.toString();
    }

    public static String toHumanReadable(PdfSignResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("====================================================================\n");
        sb.append("PDF SIGNATURE APPENDED\n");
        sb.append("====================================================================\n");
        appendField(sb, "Input File", result.inputFile());
        appendField(sb, "Output File", result.outputFile());
        appendField(sb, "Signature Field", result.signatureFieldName());
        appendField(sb, "Signer Name", result.signerName());
        appendField(sb, "Certificate Subject", result.certificateSubject());
        appendField(sb, "SubFilter", result.subFilter());
        appendField(sb, "Visible Signature", String.valueOf(result.visible()));
        appendField(sb, "Signatures Before -> After",
                result.signaturesBefore() + " -> " + result.signaturesAfter());
        if (!result.filledFields().isEmpty()) {
            sb.append("\n[Filled Fields (").append(result.filledFields().size()).append(")]\n");
            for (Map.Entry<String, String> entry : result.filledFields().entrySet()) {
                sb.append("  - ").append(entry.getKey()).append(" = ").append(entry.getValue()).append("\n");
            }
        }
        return sb.toString();
    }

    public static String toHumanReadableDscList(List<DscDescriptor> descriptors) {
        StringBuilder sb = new StringBuilder();
        sb.append("====================================================================\n");
        sb.append("AVAILABLE DSC CERTIFICATES (").append(descriptors.size()).append(")\n");
        sb.append("====================================================================\n");
        if (descriptors.isEmpty()) {
            sb.append("  (No certificates found)\n");
            return sb.toString();
        }
        for (int i = 0; i < descriptors.size(); i++) {
            DscDescriptor d = descriptors.get(i);
            sb.append("  ").append(i + 1).append(". Alias: ").append(d.alias())
                    .append(" [hasPrivateKey=").append(d.hasPrivateKey())
                    .append(", valid=").append(d.currentlyValid()).append("]\n");
            appendFieldIfPresent(sb, "     Common Name", d.commonName());
            appendField(sb, "     Subject", d.subjectDn());
            appendField(sb, "     Issuer", d.issuerDn());
            appendField(sb, "     Serial", d.serialNumberHex());
            appendField(sb, "     Validity", d.validFrom() + " .. " + d.validTo());
            appendFieldIfPresent(sb, "     Key Algorithm", d.keyAlgorithm());
        }
        return sb.toString();
    }

    private static void appendSignatureDetails(StringBuilder sb, SignatureDetails sig, String indent) {
        appendFieldIfPresent(sb, indent + "Signer Name", sig.signerName());
        appendFieldIfPresent(sb, indent + "Signing Time (PDF)", sig.signingTime());
        appendFieldIfPresent(sb, indent + "Signing Time (CMS)", sig.cmsSigningTime());
        appendFieldIfPresent(sb, indent + "Timestamp Time", sig.timestampTime());
        appendFieldIfPresent(sb, indent + "Reason", sig.reason());
        appendFieldIfPresent(sb, indent + "Location", sig.location());
        appendFieldIfPresent(sb, indent + "Contact Info", sig.contactInfo());
        appendFieldIfPresent(sb, indent + "Filter / SubFilter",
                joinNonNull(sig.filter(), sig.subFilter(), " / "));
        appendFieldIfPresent(sb, indent + "Signature Type", sig.signatureType());
        appendFieldIfPresent(sb, indent + "MDP Permission", sig.mdpPermission());
        if (!sig.lockedFields().isEmpty()) {
            appendField(sb, indent + "Locked Fields", String.join(", ", sig.lockedFields()));
        }
        appendField(sb, indent + "ByteRange", sig.byteRange().toString());
        appendField(sb, indent + "Covers Whole Document", String.valueOf(sig.coversWholeDocument()));
        appendField(sb, indent + "Verification Status",
                sig.verificationStatus() + " (valid=" + sig.signatureValid() + ")");
        appendFieldIfPresent(sb, indent + "Verification Error", sig.verificationError());

        if (!sig.certificates().isEmpty()) {
            sb.append(indent).append("Certificates (").append(sig.certificates().size()).append("):\n");
            for (int i = 0; i < sig.certificates().size(); i++) {
                CertificateInfo cert = sig.certificates().get(i);
                sb.append(indent).append("  [").append(i + 1).append("] CN=").append(cert.commonName())
                        .append(" (selfSigned=").append(cert.selfSigned()).append(")\n");
                appendField(sb, indent + "      Subject", cert.subjectDn());
                appendField(sb, indent + "      Issuer", cert.issuerDn());
                appendField(sb, indent + "      Serial", cert.serialNumberHex());
                appendField(sb, indent + "      Validity", cert.validFrom() + " .. " + cert.validTo()
                        + " (currentlyValid=" + cert.currentlyValid()
                        + ", validAtSigningTime=" + cert.validAtSigningTime() + ")");
                appendField(sb, indent + "      Algorithm", cert.signatureAlgorithm()
                        + " / " + cert.publicKeyAlgorithm() + " " + cert.keySizeBits() + " bits");
                if (!cert.keyUsage().isEmpty()) {
                    appendField(sb, indent + "      Key Usage", String.join(", ", cert.keyUsage()));
                }
            }
        }
    }

    private static void appendWidgets(StringBuilder sb, String label, List<WidgetBounds> widgets) {
        if (widgets == null || widgets.isEmpty()) {
            return;
        }
        for (WidgetBounds w : widgets) {
            sb.append(label).append(": page=").append(w.pageNumber())
                    .append(String.format(", rect=[x=%.2f, y=%.2f, w=%.2f, h=%.2f]", w.x(), w.y(), w.width(), w.height()))
                    .append(", hidden=").append(w.hidden())
                    .append(", printed=").append(w.printed())
                    .append("\n");
        }
    }

    private static void appendField(StringBuilder sb, String label, String value) {
        sb.append(label).append(": ").append(value).append("\n");
    }

    private static void appendFieldIfPresent(StringBuilder sb, String label, String value) {
        if (value != null && !value.isBlank()) {
            appendField(sb, label, value);
        }
    }

    private static String joinNonNull(String a, String b, String delimiter) {
        if (a != null && b != null) {
            return a + delimiter + b;
        }
        return a != null ? a : b;
    }
}
