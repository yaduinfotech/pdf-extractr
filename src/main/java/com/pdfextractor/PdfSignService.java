package com.pdfextractor;

import com.pdfextractor.crypto.DscCredentials;
import com.pdfextractor.crypto.DscLoader;
import com.pdfextractor.model.PdfSignResult;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSUpdateInfo;
import org.apache.pdfbox.pdmodel.PDDocument;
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
import org.apache.pdfbox.pdmodel.interactive.form.PDField;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

import java.awt.Color;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Map;

/**
 * Signs a PDF or appends an additional digital signature using a DSC,
 * optionally filling form fields in the same operation.
 */
public class PdfSignService {

    private static final DateTimeFormatter DISPLAY_DATE_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final PdfFormFillService formFillService;

    public PdfSignService() {
        this(new PdfFormFillService());
    }

    public PdfSignService(PdfFormFillService formFillService) {
        this.formFillService = formFillService;
    }

    public PdfSignResult signAndAppend(PdfSignRequest request) throws Exception {
        byte[] inputBytes = Files.readAllBytes(request.inputPdf());
        Map<String, String> filledFields = Map.of();

        int signaturesBefore;
        boolean hasFieldsToFill = request.fieldsToFill() != null && !request.fieldsToFill().isEmpty();

        try (PDDocument probe = request.pdfPassword() != null
                ? PDDocument.load(inputBytes, request.pdfPassword())
                : PDDocument.load(inputBytes)) {
            signaturesBefore = probe.getSignatureDictionaries().size();
        }

        // If input is unsigned and fields are provided, commit filled fields first so incremental signing covers them cleanly
        if (hasFieldsToFill && signaturesBefore == 0) {
            try (PDDocument tempDoc = request.pdfPassword() != null
                    ? PDDocument.load(inputBytes, request.pdfPassword())
                    : PDDocument.load(inputBytes)) {
                filledFields = formFillService.applyFieldValues(
                        tempDoc, request.fieldsToFill(), request.ignoreMissingFields()).updatedFields();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                tempDoc.save(baos);
                inputBytes = baos.toByteArray();
            }
        }

        if (request.outputPdf().getParent() != null) {
            Files.createDirectories(request.outputPdf().getParent());
        }

        String resolvedFieldName;
        boolean renderedVisible;
        String signerName = resolveSignerName(request);
        String subFilter = request.subFilter() != null && !request.subFilter().isBlank()
                ? request.subFilter()
                : PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED.getName();

        try (PDDocument document = request.pdfPassword() != null
                ? PDDocument.load(inputBytes, request.pdfPassword())
                : PDDocument.load(inputBytes)) {

            if (hasFieldsToFill && signaturesBefore > 0) {
                filledFields = formFillService.applyFieldValues(
                        document, request.fieldsToFill(), request.ignoreMissingFields()).updatedFields();
            }

            PDAcroForm acroForm = document.getDocumentCatalog().getAcroForm();
            if (acroForm == null) {
                acroForm = new PDAcroForm(document);
                document.getDocumentCatalog().setAcroForm(acroForm);
            }

            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(COSName.getPDFName(subFilter));
            signature.setName(signerName);
            if (request.reason() != null && !request.reason().isBlank()) {
                signature.setReason(request.reason());
            }
            if (request.location() != null && !request.location().isBlank()) {
                signature.setLocation(request.location());
            }
            if (request.contactInfo() != null && !request.contactInfo().isBlank()) {
                signature.setContactInfo(request.contactInfo());
            }
            Calendar signDate = Calendar.getInstance();
            signature.setSignDate(signDate);

            if (request.certifyPermission() != null) {
                attachDocMdp(document, signature, request.certifyPermission());
            }

            TargetFieldResolution target = resolveOrCreateSignatureField(
                    document, acroForm, request, signature
            );
            resolvedFieldName = target.fieldName();

            SignatureOptions options = new SignatureOptions();
            options.setPreferredSignatureSize(SignatureOptions.DEFAULT_SIGNATURE_SIZE * 2);
            options.setPage(target.pageIndex());

            PDRectangle rect = target.rect();
            boolean hasVisibleBounds = rect != null && rect.getWidth() > 0f && rect.getHeight() > 0f;
            renderedVisible = request.visible() && hasVisibleBounds;
            if (renderedVisible) {
                byte[] templateBytes = createVisualSignatureTemplate(
                        document, target.pageIndex(), rect, signature, signerName
                );
                options.setVisualSignature(new ByteArrayInputStream(templateBytes));
            }

            SignatureInterface sigInterface = new DscSignatureInterface(
                    request.dsc(), subFilter, request.tsaUrl()
            );

            document.addSignature(signature, sigInterface, options);
            markIncrementalObjects(document, acroForm, target.page(), target.field());

            try (OutputStream out = Files.newOutputStream(request.outputPdf())) {
                document.saveIncremental(out);
            } finally {
                options.close();
            }
        }

        int signaturesAfter;
        byte[] outputBytes = Files.readAllBytes(request.outputPdf());
        try (PDDocument verifyDoc = request.pdfPassword() != null
                ? PDDocument.load(outputBytes, request.pdfPassword())
                : PDDocument.load(outputBytes)) {
            signaturesAfter = verifyDoc.getSignatureDictionaries().size();
        }

        return new PdfSignResult(
                request.inputPdf().getFileName().toString(),
                request.outputPdf().toAbsolutePath().toString(),
                resolvedFieldName,
                signaturesBefore,
                signaturesAfter,
                signerName,
                request.dsc().signingCertificate().getSubjectX500Principal().getName(),
                subFilter,
                renderedVisible,
                filledFields
        );
    }

    private TargetFieldResolution resolveOrCreateSignatureField(
            PDDocument document,
            PDAcroForm acroForm,
            PdfSignRequest request,
            PDSignature signature
    ) throws IOException {
        String requestedName = request.signatureFieldName();
        if (requestedName != null && !requestedName.isBlank()) {
            PDField existing = acroForm.getField(requestedName);
            if (existing != null) {
                if (!(existing instanceof PDSignatureField sigField)) {
                    throw new IllegalArgumentException(
                            "Field '" + requestedName + "' exists and is not a signature field.");
                }
                if (sigField.getSignature() != null) {
                    throw new IllegalStateException(
                            "Signature field '" + requestedName + "' is already signed. "
                                    + "Specify a new --sig-field name to append another signature.");
                }
                sigField.setValue(signature);
                PDAnnotationWidget widget = sigField.getWidgets().isEmpty()
                        ? new PDAnnotationWidget()
                        : sigField.getWidgets().get(0);
                int pageIndex = resolvePageIndex(document, widget, request.pageNumber());
                PDPage page = document.getPage(pageIndex);
                if (widget.getPage() == null) {
                    widget.setPage(page);
                }
                PDRectangle rect = request.rect() != null
                        ? new PDRectangle(request.rect()[0], request.rect()[1], request.rect()[2], request.rect()[3])
                        : widget.getRectangle();
                if (rect == null) {
                    rect = new PDRectangle(0, 0, 0, 0);
                }
                widget.setRectangle(rect);
                return new TargetFieldResolution(requestedName, sigField, page, pageIndex, rect);
            }
        }

        int pageIndex = resolveValidatedPageIndex(document, request.pageNumber());
        PDPage page = document.getPage(pageIndex);
        String fieldName = (requestedName != null && !requestedName.isBlank())
                ? requestedName
                : generateUniqueSignatureFieldName(acroForm);

        PDRectangle rect = request.rect() != null
                ? new PDRectangle(request.rect()[0], request.rect()[1], request.rect()[2], request.rect()[3])
                : (request.visible() ? new PDRectangle(50, 50, 220, 60) : new PDRectangle(0, 0, 0, 0));

        PDSignatureField sigField = new PDSignatureField(acroForm);
        sigField.setPartialName(fieldName);
        sigField.setValue(signature);
        PDAnnotationWidget widget = sigField.getWidgets().get(0);
        widget.setRectangle(rect);
        widget.setPage(page);
        page.getAnnotations().add(widget);
        acroForm.getFields().add(sigField);

        return new TargetFieldResolution(fieldName, sigField, page, pageIndex, rect);
    }

    private static void markIncrementalObjects(
            PDDocument document,
            PDAcroForm acroForm,
            PDPage page,
            PDSignatureField sigField
    ) {
        document.getDocumentCatalog().getCOSObject().setNeedToBeUpdated(true);
        acroForm.getCOSObject().setNeedToBeUpdated(true);
        COSBase fields = acroForm.getCOSObject().getDictionaryObject(COSName.FIELDS);
        if (fields instanceof COSUpdateInfo fieldsUpdate) {
            fieldsUpdate.setNeedToBeUpdated(true);
        }
        page.getCOSObject().setNeedToBeUpdated(true);
        COSBase annots = page.getCOSObject().getDictionaryObject(COSName.ANNOTS);
        if (annots instanceof COSUpdateInfo annotsUpdate) {
            annotsUpdate.setNeedToBeUpdated(true);
        }
        sigField.getCOSObject().setNeedToBeUpdated(true);
        for (PDAnnotationWidget w : sigField.getWidgets()) {
            w.getCOSObject().setNeedToBeUpdated(true);
        }
    }

    private static void attachDocMdp(PDDocument document, PDSignature signature, int accessPermissions) {
        if (accessPermissions < 1 || accessPermissions > 3) {
            throw new IllegalArgumentException("DocMDP permission must be 1, 2, or 3.");
        }
        COSDictionary sigDict = signature.getCOSObject();
        COSDictionary transformParams = new COSDictionary();
        transformParams.setItem(COSName.TYPE, COSName.getPDFName("TransformParams"));
        transformParams.setInt(COSName.P, accessPermissions);
        transformParams.setName(COSName.V, "1.2");
        transformParams.setNeedToBeUpdated(true);

        COSDictionary referenceDict = new COSDictionary();
        referenceDict.setItem(COSName.TYPE, COSName.getPDFName("SigRef"));
        referenceDict.setItem(COSName.getPDFName("TransformMethod"), COSName.DOCMDP);
        referenceDict.setItem(COSName.getPDFName("TransformParams"), transformParams);
        referenceDict.setNeedToBeUpdated(true);

        COSArray referenceArray = new COSArray();
        referenceArray.add(referenceDict);
        sigDict.setItem(COSName.REFERENCE, referenceArray);

        COSDictionary perms = document.getDocumentCatalog().getCOSObject().getCOSDictionary(COSName.PERMS);
        if (perms == null) {
            perms = new COSDictionary();
            document.getDocumentCatalog().getCOSObject().setItem(COSName.PERMS, perms);
        }
        perms.setItem(COSName.DOCMDP, signature);
        perms.setNeedToBeUpdated(true);
    }

    private static byte[] createVisualSignatureTemplate(
            PDDocument srcDoc,
            int pageIndex,
            PDRectangle rect,
            PDSignature signature,
            String signerName
    ) throws IOException {
        try (PDDocument doc = new PDDocument()) {
            PDRectangle pageBox = srcDoc.getPage(pageIndex).getMediaBox();
            PDPage page = new PDPage(pageBox);
            doc.addPage(page);

            PDAcroForm acroForm = new PDAcroForm(doc);
            doc.getDocumentCatalog().setAcroForm(acroForm);
            PDSignatureField sigField = new PDSignatureField(acroForm);
            PDAnnotationWidget widget = sigField.getWidgets().get(0);
            widget.setRectangle(rect);
            widget.setPage(page);
            page.getAnnotations().add(widget);
            acroForm.getFields().add(sigField);

            float width = rect.getWidth();
            float height = rect.getHeight();
            PDRectangle bbox = new PDRectangle(0, 0, width, height);

            PDAppearanceStream appearanceStream = new PDAppearanceStream(doc);
            appearanceStream.setBBox(bbox);
            appearanceStream.setResources(new PDResources());

            try (PDPageContentStream cs = new PDPageContentStream(doc, appearanceStream)) {
                cs.setNonStrokingColor(new Color(248, 250, 252));
                cs.addRect(0, 0, width, height);
                cs.fill();

                cs.setStrokingColor(new Color(51, 65, 85));
                cs.setLineWidth(1f);
                cs.addRect(0.5f, 0.5f, Math.max(1f, width - 1f), Math.max(1f, height - 1f));
                cs.stroke();

                List<String> lines = new ArrayList<>();
                lines.add("Digitally signed by " + (signerName != null ? signerName : "Signer"));
                if (signature.getSignDate() != null) {
                    lines.add("Date: " + DISPLAY_DATE_FORMAT.format(signature.getSignDate().toInstant()));
                }
                if (signature.getReason() != null) {
                    lines.add("Reason: " + signature.getReason());
                }
                if (signature.getLocation() != null) {
                    lines.add("Location: " + signature.getLocation());
                }

                float fontSize = Math.max(6.5f, Math.min(9.5f, (height - 10f) / (lines.size() * 1.35f)));
                float leading = fontSize * 1.3f;
                float y = height - 6f - fontSize;

                cs.setNonStrokingColor(Color.BLACK);
                for (int i = 0; i < lines.size() && y > 3f; i++) {
                    cs.beginText();
                    cs.setFont(i == 0 ? PDType1Font.HELVETICA_BOLD : PDType1Font.HELVETICA, fontSize);
                    cs.newLineAtOffset(6f, y);
                    cs.showText(truncateToFit(lines.get(i), width - 12f, fontSize));
                    cs.endText();
                    y -= leading;
                }
            }

            PDAppearanceDictionary ap = new PDAppearanceDictionary();
            ap.setNormalAppearance(new PDAppearanceEntry(appearanceStream.getCOSObject()));
            widget.setAppearance(ap);

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            doc.save(baos);
            return baos.toByteArray();
        }
    }

    private static String truncateToFit(String text, float maxWidthPts, float fontSize) {
        if (text == null) {
            return "";
        }
        int maxChars = Math.max(8, (int) (maxWidthPts / (fontSize * 0.52f)));
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars - 3) + "...";
    }

    private static int resolvePageIndex(PDDocument doc, PDAnnotationWidget widget, int requestedPageNumber) {
        PDPage widgetPage = widget.getPage();
        if (widgetPage != null) {
            int idx = doc.getPages().indexOf(widgetPage);
            if (idx >= 0) {
                return idx;
            }
        }
        return resolveValidatedPageIndex(doc, requestedPageNumber);
    }

    private static int resolveValidatedPageIndex(PDDocument doc, int pageNumber1Based) {
        int total = doc.getNumberOfPages();
        if (pageNumber1Based < 1 || pageNumber1Based > total) {
            throw new IllegalArgumentException(
                    "Invalid page number " + pageNumber1Based + " (document has " + total + " page(s)).");
        }
        return pageNumber1Based - 1;
    }

    private static String generateUniqueSignatureFieldName(PDAcroForm acroForm) {
        int idx = 1;
        while (true) {
            String candidate = "Signature" + idx;
            if (acroForm.getField(candidate) == null) {
                return candidate;
            }
            idx++;
        }
    }

    private static String resolveSignerName(PdfSignRequest request) {
        if (request.signerName() != null && !request.signerName().isBlank()) {
            return request.signerName();
        }
        String cn = DscLoader.extractCommonName(request.dsc().signingCertificate());
        if (cn != null && !cn.isBlank()) {
            return cn;
        }
        return request.dsc().signingCertificate().getSubjectX500Principal().getName();
    }

    private static final class DscSignatureInterface implements SignatureInterface {
        private final DscCredentials dsc;
        private final String subFilter;
        private final String tsaUrl;

        private DscSignatureInterface(DscCredentials dsc, String subFilter, String tsaUrl) {
            this.dsc = dsc;
            this.subFilter = subFilter;
            this.tsaUrl = tsaUrl;
        }

        @Override
        public byte[] sign(InputStream content) throws IOException {
            try {
                byte[] data = content.readAllBytes();
                X509Certificate cert = dsc.signingCertificate();
                PrivateKey key = dsc.privateKey();
                String sigAlg = selectSignatureAlgorithm(key, cert);

                JcaContentSignerBuilder contentSignerBuilder = new JcaContentSignerBuilder(sigAlg);
                Provider signingProvider = dsc.signingProvider();
                if (signingProvider != null) {
                    contentSignerBuilder.setProvider(signingProvider);
                } else {
                    contentSignerBuilder.setProvider(BouncyCastleProvider.PROVIDER_NAME);
                }
                ContentSigner contentSigner = contentSignerBuilder.build(key);

                JcaSignerInfoGeneratorBuilder sigInfoBuilder = new JcaSignerInfoGeneratorBuilder(
                        new JcaDigestCalculatorProviderBuilder()
                                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                                .build()
                );

                if ("ETSI.CAdES.detached".equalsIgnoreCase(subFilter)) {
                    byte[] certHash = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
                    ESSCertIDv2 essCert = new ESSCertIDv2(
                            new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), certHash
                    );
                    SigningCertificateV2 scv2 = new SigningCertificateV2(new ESSCertIDv2[]{essCert});
                    ASN1EncodableVector attrs = new ASN1EncodableVector();
                    attrs.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2, new DERSet(scv2)));
                    sigInfoBuilder.setSignedAttributeGenerator(
                            new DefaultSignedAttributeTableGenerator(new AttributeTable(attrs))
                    );
                }

                SignerInfoGenerator signerInfoGen = sigInfoBuilder.build(contentSigner, cert);

                CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                gen.addSignerInfoGenerator(signerInfoGen);
                gen.addCertificates(new JcaCertStore(dsc.certificateChain()));

                CMSSignedData signedData = gen.generate(new CMSProcessableByteArray(data), false);

                if (tsaUrl != null && !tsaUrl.isBlank()) {
                    signedData = attachRfc3161Timestamp(signedData, tsaUrl);
                }

                return signedData.getEncoded();
            } catch (Exception e) {
                throw new IOException("Failed to create DSC CMS signature: " + e.getMessage(), e);
            }
        }

        private static String selectSignatureAlgorithm(PrivateKey key, X509Certificate cert) {
            String alg = key.getAlgorithm();
            if ("EC".equalsIgnoreCase(alg) || "ECDSA".equalsIgnoreCase(alg)) {
                if (cert.getPublicKey() instanceof ECPublicKey ec) {
                    int bits = ec.getParams().getCurve().getField().getFieldSize();
                    if (bits >= 512) {
                        return "SHA512withECDSA";
                    }
                    if (bits >= 384) {
                        return "SHA384withECDSA";
                    }
                }
                return "SHA256withECDSA";
            }
            if ("DSA".equalsIgnoreCase(alg)) {
                return "SHA256withDSA";
            }
            if ("Ed25519".equalsIgnoreCase(alg) || "EdDSA".equalsIgnoreCase(alg)) {
                return "Ed25519";
            }
            if ("Ed448".equalsIgnoreCase(alg)) {
                return "Ed448";
            }
            return "SHA256withRSA";
        }

        private static CMSSignedData attachRfc3161Timestamp(CMSSignedData signedData, String tsaUrl)
                throws Exception {
            SignerInformationStore signerStore = signedData.getSignerInfos();
            List<SignerInformation> updatedSigners = new ArrayList<>();
            SecureRandom random = new SecureRandom();

            for (SignerInformation si : signerStore.getSigners()) {
                byte[] signatureDigest = MessageDigest.getInstance("SHA-256").digest(si.getSignature());
                TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
                reqGen.setCertReq(true);
                TimeStampRequest tsReq = reqGen.generate(
                        TSPAlgorithms.SHA256,
                        signatureDigest,
                        BigInteger.valueOf(Math.abs(random.nextLong()))
                );

                byte[] tsRespBytes = postTimestampRequest(tsaUrl, tsReq.getEncoded());
                TimeStampResponse tsResp = new TimeStampResponse(tsRespBytes);
                tsResp.validate(tsReq);
                TimeStampToken tsToken = tsResp.getTimeStampToken();

                ASN1EncodableVector unsignedAttrs = new ASN1EncodableVector();
                if (si.getUnsignedAttributes() != null) {
                    for (Object attr : si.getUnsignedAttributes().toHashtable().values()) {
                        unsignedAttrs.add((Attribute) attr);
                    }
                }
                unsignedAttrs.add(new Attribute(
                        PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
                        new DERSet(tsToken.toCMSSignedData().toASN1Structure())
                ));
                updatedSigners.add(SignerInformation.replaceUnsignedAttributes(
                        si, new AttributeTable(unsignedAttrs)
                ));
            }

            return CMSSignedData.replaceSigners(signedData, new SignerInformationStore(updatedSigners));
        }

        private static byte[] postTimestampRequest(String tsaUrl, byte[] requestBytes) throws IOException {
            HttpURLConnection conn = (HttpURLConnection) URI.create(tsaUrl).toURL().openConnection();
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(15_000);
            conn.setReadTimeout(15_000);
            conn.setRequestProperty("Content-Type", "application/timestamp-query");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(requestBytes);
            }
            int status = conn.getResponseCode();
            if (status != HttpURLConnection.HTTP_OK) {
                throw new IOException("TSA returned HTTP status " + status);
            }
            try (InputStream is = conn.getInputStream()) {
                return is.readAllBytes();
            }
        }
    }

    private record TargetFieldResolution(
            String fieldName,
            PDSignatureField field,
            PDPage page,
            int pageIndex,
            PDRectangle rect
    ) {
    }

    public record PdfSignRequest(
            Path inputPdf,
            Path outputPdf,
            String pdfPassword,
            DscCredentials dsc,
            String signatureFieldName,
            int pageNumber,
            float[] rect,
            boolean visible,
            String signerName,
            String reason,
            String location,
            String contactInfo,
            String subFilter,
            Integer certifyPermission,
            String tsaUrl,
            Map<String, String> fieldsToFill,
            boolean ignoreMissingFields
    ) {
    }
}
