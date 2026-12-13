package com.pdfextractor.util;

import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceEntry;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDCheckBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDComboBox;
import org.apache.pdfbox.pdmodel.interactive.form.PDRadioButton;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.pdmodel.interactive.form.PDTextField;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

import java.io.IOException;
import java.io.OutputStream;
import java.io.Writer;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Utility to generate test PDFs with AcroForm fields, empty signature blocks,
 * and valid CMS/PKCS#7 detached signatures.
 */
public final class TestPdfGenerator {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private TestPdfGenerator() {
    }

    public static void createSampleFormAndSignedPdf(Path outputPath) throws Exception {
        Path unsignedPath = Files.createTempFile("unsigned-", ".pdf");
        try {
            createUnsignedFormPdf(unsignedPath, true);
            signPdf(unsignedPath, outputPath);
        } finally {
            Files.deleteIfExists(unsignedPath);
        }
    }

    public static void createBlankFormPdf(Path outputPath) throws IOException {
        createUnsignedFormPdf(outputPath, false);
    }

    public static void createPkcs12Dsc(Path pfxPath, String password, String alias, String commonName)
            throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        X509Certificate cert = generateSelfSignedCert(keyPair, commonName);

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(alias, keyPair.getPrivate(), password.toCharArray(), new Certificate[]{cert});
        try (OutputStream os = Files.newOutputStream(pfxPath)) {
            ks.store(os, password.toCharArray());
        }
    }

    public static void createPemDsc(Path certPemPath, Path keyPemPath, String commonName) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        X509Certificate cert = generateSelfSignedCert(keyPair, commonName);

        try (Writer cw = Files.newBufferedWriter(certPemPath, StandardCharsets.UTF_8);
             JcaPEMWriter pemCertWriter = new JcaPEMWriter(cw)) {
            pemCertWriter.writeObject(cert);
        }
        try (Writer kw = Files.newBufferedWriter(keyPemPath, StandardCharsets.UTF_8);
             JcaPEMWriter pemKeyWriter = new JcaPEMWriter(kw)) {
            pemKeyWriter.writeObject(keyPair.getPrivate());
        }
    }

    private static void createUnsignedFormPdf(Path outputPath, boolean populateValues) throws IOException {
        try (PDDocument doc = new PDDocument()) {
            PDDocumentInformation info = doc.getDocumentInformation();
            info.setTitle("Employment Agreement Form");
            info.setAuthor("HR Department");
            info.setSubject("Onboarding & Signatures");
            info.setCreator("TestPdfGenerator");

            PDPage page1 = new PDPage(PDRectangle.A4);
            PDPage page2 = new PDPage(PDRectangle.A4);
            doc.addPage(page1);
            doc.addPage(page2);

            PDType1Font font = PDType1Font.HELVETICA;
            try (PDPageContentStream cs = new PDPageContentStream(doc, page1)) {
                cs.beginText();
                cs.setFont(font, 14);
                cs.newLineAtOffset(50, 780);
                cs.showText("Sample PDF Form with Signatures");
                cs.endText();
            }

            PDAcroForm acroForm = new PDAcroForm(doc);
            PDResources resources = new PDResources();
            resources.put(COSName.getPDFName("Helv"), font);
            acroForm.setDefaultResources(resources);
            acroForm.setDefaultAppearance("/Helv 11 Tf 0 g");
            doc.getDocumentCatalog().setAcroForm(acroForm);

            // Text field: fullName
            PDTextField fullName = new PDTextField(acroForm);
            fullName.setPartialName("fullName");
            fullName.setAlternateFieldName("Applicant Full Name");
            fullName.setRequired(true);
            PDAnnotationWidget nameWidget = fullName.getWidgets().get(0);
            nameWidget.setRectangle(new PDRectangle(50, 700, 220, 24));
            nameWidget.setPage(page1);
            page1.getAnnotations().add(nameWidget);
            acroForm.getFields().add(fullName);
            if (populateValues) {
                fullName.setValue("Jane Doe");
            }

            // CheckBox: termsAccepted
            PDCheckBox terms = new PDCheckBox(acroForm);
            terms.setPartialName("termsAccepted");
            terms.setAlternateFieldName("Accept Terms and Conditions");
            PDAnnotationWidget termsWidget = terms.getWidgets().get(0);
            termsWidget.setRectangle(new PDRectangle(50, 650, 18, 18));
            termsWidget.setPage(page1);
            page1.getAnnotations().add(termsWidget);
            acroForm.getFields().add(terms);
            if (populateValues) {
                terms.check();
            }

            // ComboBox: country
            PDComboBox country = new PDComboBox(acroForm);
            country.setPartialName("country");
            country.setOptions(List.of("India", "United States", "Germany"));
            PDAnnotationWidget countryWidget = country.getWidgets().get(0);
            countryWidget.setRectangle(new PDRectangle(50, 600, 180, 24));
            countryWidget.setPage(page1);
            page1.getAnnotations().add(countryWidget);
            acroForm.getFields().add(country);
            if (populateValues) {
                country.setValue("India");
            }

            // RadioButton: preferredContact
            PDRadioButton contact = new PDRadioButton(acroForm);
            contact.setPartialName("preferredContact");
            contact.setExportValues(List.of("Email", "Phone"));
            PDAnnotationWidget emailOpt = createRadioWidget(doc, page1, new PDRectangle(50, 550, 16, 16), "Email");
            PDAnnotationWidget phoneOpt = createRadioWidget(doc, page1, new PDRectangle(120, 550, 16, 16), "Phone");
            contact.setWidgets(List.of(emailOpt, phoneOpt));
            page1.getAnnotations().add(emailOpt);
            page1.getAnnotations().add(phoneOpt);
            acroForm.getFields().add(contact);
            if (populateValues) {
                contact.setValue("Phone");
            }

            // Signed Signature Block on page 1
            PDSignatureField applicantSig = new PDSignatureField(acroForm);
            applicantSig.setPartialName("applicantSignature");
            applicantSig.setAlternateFieldName("Applicant Digital Signature");
            applicantSig.setRequired(true);
            PDAnnotationWidget sigWidget1 = applicantSig.getWidgets().get(0);
            sigWidget1.setRectangle(new PDRectangle(50, 420, 220, 60));
            sigWidget1.setPage(page1);
            page1.getAnnotations().add(sigWidget1);
            acroForm.getFields().add(applicantSig);

            // Empty / Unsigned Signature Block on page 2 with Lock dictionary
            PDSignatureField witnessSig = new PDSignatureField(acroForm);
            witnessSig.setPartialName("witnessSignature");
            witnessSig.setAlternateFieldName("Witness Signature Block");
            COSDictionary lockDict = new COSDictionary();
            lockDict.setItem(COSName.TYPE, COSName.getPDFName("SigFieldLock"));
            lockDict.setItem(COSName.getPDFName("Action"), COSName.getPDFName("Include"));
            COSArray lockFields = new COSArray();
            lockFields.add(new COSString("fullName"));
            lockDict.setItem(COSName.FIELDS, lockFields);
            witnessSig.getCOSObject().setItem(COSName.getPDFName("Lock"), lockDict);

            PDAnnotationWidget sigWidget2 = witnessSig.getWidgets().get(0);
            sigWidget2.setRectangle(new PDRectangle(50, 650, 220, 60));
            sigWidget2.setPage(page2);
            page2.getAnnotations().add(sigWidget2);
            acroForm.getFields().add(witnessSig);

            doc.save(outputPath.toFile());
        }
    }

    private static PDAnnotationWidget createRadioWidget(
            PDDocument doc,
            PDPage page,
            PDRectangle rect,
            String onState
    ) {
        PDAnnotationWidget widget = new PDAnnotationWidget();
        widget.setRectangle(rect);
        widget.setPage(page);
        COSDictionary normalDict = new COSDictionary();
        normalDict.setItem(COSName.getPDFName(onState), new PDAppearanceStream(doc).getCOSObject());
        normalDict.setItem(COSName.OFF, new PDAppearanceStream(doc).getCOSObject());
        PDAppearanceDictionary ap = new PDAppearanceDictionary();
        ap.setNormalAppearance(new PDAppearanceEntry(normalDict));
        widget.setAppearance(ap);
        return widget;
    }

    private static void signPdf(Path inputPath, Path outputPath) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        X509Certificate cert = generateSelfSignedCert(keyPair, "Alice Signer");

        try (PDDocument doc = PDDocument.load(inputPath.toFile())) {
            PDAcroForm acroForm = doc.getDocumentCatalog().getAcroForm();
            PDSignatureField sigField = (PDSignatureField) acroForm.getField("applicantSignature");

            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
            signature.setName("Alice Signer");
            signature.setLocation("Bengaluru, IN");
            signature.setReason("Contract Approval");
            signature.setContactInfo("alice@example.com");
            signature.setSignDate(Calendar.getInstance());

            sigField.setValue(signature);

            SignatureOptions options = new SignatureOptions();
            options.setPreferredSignatureSize(SignatureOptions.DEFAULT_SIGNATURE_SIZE * 2);

            doc.addSignature(signature, new CmsSignatureInterface(keyPair.getPrivate(), cert), options);
            try (OutputStream os = Files.newOutputStream(outputPath)) {
                doc.saveIncremental(os);
            }
        }
    }

    private static X509Certificate generateSelfSignedCert(KeyPair keyPair, String commonName) throws Exception {
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + 365L * 24 * 60 * 60 * 1000);
        X500Name dn = new X500Name("CN=" + commonName + ", O=Example Corp, C=IN");

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                dn,
                BigInteger.valueOf(now),
                notBefore,
                notAfter,
                dn,
                keyPair.getPublic()
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private record CmsSignatureInterface(PrivateKey privateKey, X509Certificate cert)
            implements SignatureInterface {

        @Override
        public byte[] sign(java.io.InputStream content) throws IOException {
            try {
                byte[] data = content.readAllBytes();
                CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                ContentSigner sha256Signer = new JcaContentSignerBuilder("SHA256withRSA")
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(privateKey);
                gen.addSignerInfoGenerator(
                        new JcaSignerInfoGeneratorBuilder(
                                new JcaDigestCalculatorProviderBuilder()
                                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                                        .build()
                        ).build(sha256Signer, cert)
                );
                gen.addCertificates(new JcaCertStore(List.of(cert)));
                CMSSignedData signedData = gen.generate(new CMSProcessableByteArray(data), false);
                return signedData.getEncoded();
            } catch (Exception e) {
                throw new IOException("Failed to sign PDF content", e);
            }
        }
    }
}
