package com.pdfextractor;

import com.pdfextractor.crypto.DscCredentials;
import com.pdfextractor.crypto.DscLoader;
import com.pdfextractor.model.DscDescriptor;
import com.pdfextractor.model.FormFieldInfo;
import com.pdfextractor.model.FormFillResult;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.PdfSignResult;
import com.pdfextractor.model.SignatureBlockInfo;
import com.pdfextractor.util.TestPdfGenerator;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.Assert.*;

public class PdfFormFillAndSignTest {

    @Rule
    public TemporaryFolder tempDir = new TemporaryFolder();

    @Test
    public void fillsAllAcroFormFieldTypesCleanly() throws Exception {
        Path blankPdf = tempDir.newFile("blank.pdf").toPath();
        Path filledPdf = tempDir.newFile("filled.pdf").toPath();
        TestPdfGenerator.createBlankFormPdf(blankPdf);

        Map<String, String> values = new LinkedHashMap<>();
        values.put("fullName", "Rasu Kumar");
        values.put("termsAccepted", "true");
        values.put("country", "Germany");
        values.put("preferredContact", "Email");

        PdfFormFillService fillService = new PdfFormFillService();
        FormFillResult fillResult = fillService.fill(blankPdf, filledPdf, values, null, false, false, false);

        assertFalse(fillResult.incrementalSave());
        assertEquals(4, fillResult.updatedFields().size());

        PdfExtractionResult extracted = new PdfExtractorService().extract(filledPdf);
        Map<String, FormFieldInfo> byName = extracted.formFields().stream()
                .collect(Collectors.toMap(FormFieldInfo::fullyQualifiedName, Function.identity()));

        assertEquals("Rasu Kumar", byName.get("fullName").value());
        assertEquals(Boolean.TRUE, byName.get("termsAccepted").checked());
        assertEquals("Germany", byName.get("country").value());
        assertEquals("Email", byName.get("preferredContact").value());
    }

    @Test
    public void fillsFormAndAppendsMultipleDscSignaturesAllVerified() throws Exception {
        Path blankPdf = tempDir.newFile("blank.pdf").toPath();
        Path signed1 = tempDir.newFile("signed1.pdf").toPath();
        Path signed2 = tempDir.newFile("signed2.pdf").toPath();
        Path signed3 = tempDir.newFile("signed3.pdf").toPath();
        TestPdfGenerator.createBlankFormPdf(blankPdf);

        Path alicePfx = tempDir.newFile("alice.pfx").toPath();
        TestPdfGenerator.createPkcs12Dsc(alicePfx, "pass123", "alice-key", "Alice Applicant");
        DscCredentials aliceDsc = DscLoader.loadFromKeyStore(alicePfx, "PKCS12", "pass123".toCharArray(), null, null);

        Path bobCertPem = tempDir.newFile("bob-cert.pem").toPath();
        Path bobKeyPem = tempDir.newFile("bob-key.pem").toPath();
        TestPdfGenerator.createPemDsc(bobCertPem, bobKeyPem, "Bob Witness");
        DscCredentials bobDsc = DscLoader.loadFromPem(bobCertPem, bobKeyPem, null);

        Path charliePfx = tempDir.newFile("charlie.pfx").toPath();
        TestPdfGenerator.createPkcs12Dsc(charliePfx, "charliepwd", "charlie-key", "Charlie Approver");
        DscCredentials charlieDsc = DscLoader.loadFromKeyStore(
                charliePfx, "PKCS12", "charliepwd".toCharArray(), "charlie-key", null);

        PdfSignService signService = new PdfSignService();

        // 1. Fill form fields and sign existing empty 'applicantSignature' with Alice's PKCS#12 DSC (CAdES)
        Map<String, String> fields = Map.of(
                "fullName", "Alice Applicant",
                "termsAccepted", "yes",
                "country", "India",
                "preferredContact", "Phone"
        );
        PdfSignResult res1 = signService.signAndAppend(new PdfSignService.PdfSignRequest(
                blankPdf, signed1, null, aliceDsc,
                "applicantSignature", 1, null, true,
                null, "Applicant Consent", "Bengaluru", "alice@example.com",
                "ETSI.CAdES.detached", null, null, fields, false
        ));
        assertEquals(0, res1.signaturesBefore());
        assertEquals(1, res1.signaturesAfter());
        assertEquals("applicantSignature", res1.signatureFieldName());
        assertEquals(4, res1.filledFields().size());

        // 2. Append Bob's signature onto existing empty 'witnessSignature' block using PEM DSC
        PdfSignResult res2 = signService.signAndAppend(new PdfSignService.PdfSignRequest(
                signed1, signed2, null, bobDsc,
                "witnessSignature", 2, null, true,
                null, "Witness Attestation", "Mumbai", null,
                "adbe.pkcs7.detached", null, null, Map.of(), false
        ));
        assertEquals(1, res2.signaturesBefore());
        assertEquals(2, res2.signaturesAfter());
        assertEquals("witnessSignature", res2.signatureFieldName());

        // 3. Append a 3rd new visible signature block 'approverSignature' on page 2 using Charlie's DSC
        PdfSignResult res3 = signService.signAndAppend(new PdfSignService.PdfSignRequest(
                signed2, signed3, null, charlieDsc,
                "approverSignature", 2, new float[]{300f, 650f, 220f, 60f}, true,
                null, "Final Approval", "Delhi", null,
                "adbe.pkcs7.detached", null, null, Map.of(), false
        ));
        assertEquals(2, res3.signaturesBefore());
        assertEquals(3, res3.signaturesAfter());
        assertEquals("approverSignature", res3.signatureFieldName());
        assertTrue(res3.visible());

        // Verify ALL form values and ALL 3 signatures cryptographically!
        PdfExtractionResult extracted = new PdfExtractorService().extract(signed3);
        Map<String, FormFieldInfo> extractedFields = extracted.formFields().stream()
                .collect(Collectors.toMap(FormFieldInfo::fullyQualifiedName, Function.identity()));
        assertEquals("Alice Applicant", extractedFields.get("fullName").value());
        assertEquals(Boolean.TRUE, extractedFields.get("termsAccepted").checked());
        assertEquals("India", extractedFields.get("country").value());
        assertEquals("Phone", extractedFields.get("preferredContact").value());

        Map<String, SignatureBlockInfo> blocks = extracted.signatureBlocks().stream()
                .collect(Collectors.toMap(SignatureBlockInfo::fieldName, Function.identity()));
        assertEquals(3, blocks.size());

        for (String name : List.of("applicantSignature", "witnessSignature", "approverSignature")) {
            SignatureBlockInfo b = blocks.get(name);
            assertNotNull("Missing signature block " + name, b);
            assertTrue("Expected signed block " + name, b.signed());
            assertNotNull(b.signatureDetails());
            assertTrue("Expected valid signature for " + name + ": " + b.signatureDetails().verificationError(),
                    b.signatureDetails().signatureValid());
        }

        assertFalse(blocks.get("applicantSignature").signatureDetails().coversWholeDocument());
        assertFalse(blocks.get("witnessSignature").signatureDetails().coversWholeDocument());
        assertTrue(blocks.get("approverSignature").signatureDetails().coversWholeDocument());
        assertEquals("ETSI.CAdES.detached", blocks.get("applicantSignature").signatureDetails().subFilter());
        assertEquals("Charlie Approver", blocks.get("approverSignature").signatureDetails().signerName());
    }

    @Test
    public void listsDscCertificatesAndRejectsResigningSignedField() throws Exception {
        Path pfx = tempDir.newFile("dsc.pfx").toPath();
        TestPdfGenerator.createPkcs12Dsc(pfx, "secret", "my-dsc", "Test User");

        List<DscDescriptor> list = DscLoader.listFromKeyStore(pfx, "PKCS12", "secret".toCharArray());
        assertEquals(1, list.size());
        assertEquals("my-dsc", list.get(0).alias());
        assertTrue(list.get(0).hasPrivateKey());
        assertEquals("Test User", list.get(0).commonName());
        assertTrue(list.get(0).currentlyValid());

        Path signedPdf = tempDir.newFile("already-signed.pdf").toPath();
        TestPdfGenerator.createSampleFormAndSignedPdf(signedPdf);
        DscCredentials creds = DscLoader.loadFromKeyStore(pfx, null, "secret".toCharArray(), null, null);

        Path outPdf = tempDir.newFile("out.pdf").toPath();
        PdfSignService signService = new PdfSignService();
        assertThrows(IllegalStateException.class, () ->
                signService.signAndAppend(new PdfSignService.PdfSignRequest(
                        signedPdf, outPdf, null, creds,
                        "applicantSignature", 1, null, true,
                        null, null, null, null, null, null, null, Map.of(), false
                ))
        );
    }
}
