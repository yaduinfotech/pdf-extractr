package com.pdfextractor;

import com.pdfextractor.format.ReportPrinter;
import com.pdfextractor.model.CertificateInfo;
import com.pdfextractor.model.FormFieldInfo;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.SignatureBlockInfo;
import com.pdfextractor.model.SignatureDetails;
import com.pdfextractor.util.TestPdfGenerator;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.Assert.*;

public class PdfExtractorServiceTest {

    @Rule
    public TemporaryFolder tempDir = new TemporaryFolder();

    @Test
    public void extractsFormFieldsSignatureBlocksAndVerifiesSignature() throws Exception {
        Path pdfPath = tempDir.newFile("sample-signed.pdf").toPath();
        TestPdfGenerator.createSampleFormAndSignedPdf(pdfPath);

        PdfExtractorService service = new PdfExtractorService();
        PdfExtractionResult result = service.extract(pdfPath);

        assertEquals("sample-signed.pdf", result.metadata().fileName());
        assertEquals(2, result.metadata().pageCount());
        assertTrue(result.metadata().hasAcroForm());
        assertFalse(result.metadata().hasXfa());
        assertEquals("Employment Agreement Form", result.metadata().title());
        assertEquals("HR Department", result.metadata().author());

        // Form fields (4 non-signature fields)
        Map<String, FormFieldInfo> fieldsByName = result.formFields().stream()
                .collect(Collectors.toMap(FormFieldInfo::fullyQualifiedName, Function.identity()));
        assertEquals(4, fieldsByName.size());

        FormFieldInfo fullName = fieldsByName.get("fullName");
        assertNotNull(fullName);
        assertEquals("TextField", fullName.fieldClass());
        assertEquals("Jane Doe", fullName.value());
        assertTrue(fullName.required());
        assertEquals(1, fullName.widgets().get(0).pageNumber());

        FormFieldInfo terms = fieldsByName.get("termsAccepted");
        assertNotNull(terms);
        assertEquals("CheckBox", terms.fieldClass());
        assertEquals(Boolean.TRUE, terms.checked());

        FormFieldInfo country = fieldsByName.get("country");
        assertNotNull(country);
        assertEquals("ComboBox", country.fieldClass());
        assertEquals("India", country.value());
        assertTrue(country.options().containsAll(List.of("India", "United States", "Germany")));

        FormFieldInfo contact = fieldsByName.get("preferredContact");
        assertNotNull(contact);
        assertEquals("RadioButton", contact.fieldClass());
        assertEquals("Phone", contact.value());

        // Signature blocks (1 signed + 1 unsigned)
        Map<String, SignatureBlockInfo> blocksByName = result.signatureBlocks().stream()
                .collect(Collectors.toMap(SignatureBlockInfo::fieldName, Function.identity()));
        assertEquals(2, blocksByName.size());

        SignatureBlockInfo applicantBlock = blocksByName.get("applicantSignature");
        assertNotNull(applicantBlock);
        assertTrue(applicantBlock.signed());
        assertTrue(applicantBlock.required());
        assertEquals(1, applicantBlock.widgets().get(0).pageNumber());

        SignatureDetails details = applicantBlock.signatureDetails();
        assertNotNull(details);
        assertEquals("Alice Signer", details.signerName());
        assertEquals("Contract Approval", details.reason());
        assertEquals("Bengaluru, IN", details.location());
        assertEquals("alice@example.com", details.contactInfo());
        assertEquals("Adobe.PPKLite", details.filter());
        assertEquals("adbe.pkcs7.detached", details.subFilter());
        assertTrue(details.coversWholeDocument());
        assertTrue("Expected valid signature, error=" + details.verificationError(), details.signatureValid());
        assertEquals("VALID_CRYPTOGRAPHIC_SIGNATURE", details.verificationStatus());
        assertEquals(1, details.certificates().size());

        CertificateInfo cert = details.certificates().get(0);
        assertEquals("Alice Signer", cert.commonName());
        assertEquals(2048, cert.keySizeBits());
        assertTrue(cert.selfSigned());
        assertTrue(cert.currentlyValid());
        assertEquals(Boolean.TRUE, cert.validAtSigningTime());

        SignatureBlockInfo witnessBlock = blocksByName.get("witnessSignature");
        assertNotNull(witnessBlock);
        assertFalse(witnessBlock.signed());
        assertNull(witnessBlock.signatureDetails());
        assertEquals("Include", witnessBlock.lockAction());
        assertEquals(List.of("fullName"), witnessBlock.lockedFields());
        assertEquals(2, witnessBlock.widgets().get(0).pageNumber());

        // Verify JSON & text printers work cleanly
        String json = ReportPrinter.toJson(result);
        assertTrue(json.contains("\"signerName\": \"Alice Signer\""));
        assertTrue(json.contains("\"witnessSignature\""));

        String report = ReportPrinter.toHumanReadable(result);
        assertTrue(report.contains("PDF EXTRACTION REPORT"));
        assertTrue(report.contains("VALID_CRYPTOGRAPHIC_SIGNATURE"));
    }

    @Test
    public void detectsTamperedSignedPdf() throws Exception {
        Path pdfPath = tempDir.newFile("sample-signed-tamper.pdf").toPath();
        TestPdfGenerator.createSampleFormAndSignedPdf(pdfPath);

        byte[] bytes = Files.readAllBytes(pdfPath);
        String content = new String(bytes, StandardCharsets.ISO_8859_1);
        int idx = content.indexOf("Jane Doe");
        assertTrue("Expected visible form value marker in PDF", idx > 0);
        bytes[idx] = 'X'; // Tamper 1 byte inside the signed byte range

        Path tamperedPath = tempDir.newFile("tampered.pdf").toPath();
        Files.write(tamperedPath, bytes);

        PdfExtractorService service = new PdfExtractorService();
        PdfExtractionResult result = service.extract(tamperedPath);

        SignatureBlockInfo applicantBlock = result.signatureBlocks().stream()
                .filter(b -> "applicantSignature".equals(b.fieldName()))
                .findFirst()
                .orElseThrow();

        assertNotNull(applicantBlock.signatureDetails());
        assertFalse(applicantBlock.signatureDetails().signatureValid());
        assertEquals("INVALID_SIGNATURE", applicantBlock.signatureDetails().verificationStatus());
    }
}
