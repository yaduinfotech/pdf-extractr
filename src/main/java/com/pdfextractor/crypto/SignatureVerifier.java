package com.pdfextractor.crypto;

import com.pdfextractor.model.CertificateInfo;
import com.pdfextractor.model.SignatureDetails;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignerDigestMismatchException;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.Store;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.Date;
import java.util.List;

/**
 * Extracts metadata and performs CMS/PKCS#7 cryptographic verification on PDF signatures.
 */
public class SignatureVerifier {

    private static final DateTimeFormatter ISO_FORMATTER =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC);

    private static final String[] KEY_USAGE_LABELS = {
            "digitalSignature",
            "nonRepudiation",
            "keyEncipherment",
            "dataEncipherment",
            "keyAgreement",
            "keyCertSign",
            "cRLSign",
            "encipherOnly",
            "decipherOnly"
    };

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public SignatureDetails inspectAndVerify(String fieldName, PDSignature signature, byte[] pdfBytes) {
        String signerName = trimToNull(signature.getName());
        String signingTime = formatCalendar(signature.getSignDate());
        Date signingDate = signature.getSignDate() != null ? signature.getSignDate().getTime() : null;
        String reason = trimToNull(signature.getReason());
        String location = trimToNull(signature.getLocation());
        String contactInfo = trimToNull(signature.getContactInfo());
        String filter = trimToNull(signature.getFilter());
        String subFilter = trimToNull(signature.getSubFilter());

        int[] rawByteRange = signature.getByteRange();
        List<Integer> byteRange = new ArrayList<>();
        if (rawByteRange != null) {
            for (int v : rawByteRange) {
                byteRange.add(v);
            }
        }
        boolean coversWholeDocument = isCoveringWholeDocument(rawByteRange, pdfBytes.length);

        COSDictionary sigDict = signature.getCOSObject();
        String signatureType = sigDict.getNameAsString(COSName.TYPE, "Sig");
        MdpAndLockInfo mdpInfo = extractReferenceInfo(sigDict);

        byte[] contentsBytes;
        try {
            contentsBytes = signature.getContents(pdfBytes);
        } catch (Exception e) {
            contentsBytes = null;
        }
        if (contentsBytes == null || contentsBytes.length == 0) {
            return new SignatureDetails(
                    fieldName, signerName, signingTime, null, null,
                    reason, location, contactInfo, filter, subFilter,
                    byteRange, coversWholeDocument, signatureType,
                    mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                    false, "EMPTY_CONTENTS", "Signature dictionary has empty /Contents",
                    List.of()
            );
        }

        byte[] signedContent = extractSignedBytes(rawByteRange, pdfBytes);
        if (signedContent == null) {
            return new SignatureDetails(
                    fieldName, signerName, signingTime, null, null,
                    reason, location, contactInfo, filter, subFilter,
                    byteRange, coversWholeDocument, signatureType,
                    mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                    false, "INVALID_BYTE_RANGE", "Signature ByteRange is invalid or out of bounds",
                    List.of()
            );
        }

        try {
            if ("ETSI.RFC3161".equalsIgnoreCase(subFilter) || "DocTimeStamp".equalsIgnoreCase(signatureType)) {
                return verifyTimestampSignature(
                        fieldName, signerName, signingTime, signingDate,
                        reason, location, contactInfo, filter, subFilter,
                        byteRange, coversWholeDocument, signatureType,
                        mdpInfo, contentsBytes, signedContent
                );
            }
            return verifyCmsSignature(
                    fieldName, signerName, signingTime, signingDate,
                    reason, location, contactInfo, filter, subFilter,
                    byteRange, coversWholeDocument, signatureType,
                    mdpInfo, contentsBytes, signedContent
            );
        } catch (Exception e) {
            return new SignatureDetails(
                    fieldName, signerName, signingTime, null, null,
                    reason, location, contactInfo, filter, subFilter,
                    byteRange, coversWholeDocument, signatureType,
                    mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                    false, "VERIFICATION_ERROR", e.getClass().getSimpleName() + ": " + e.getMessage(),
                    List.of()
            );
        }
    }

    private SignatureDetails verifyCmsSignature(
            String fieldName,
            String signerName,
            String signingTime,
            Date signingDate,
            String reason,
            String location,
            String contactInfo,
            String filter,
            String subFilter,
            List<Integer> byteRange,
            boolean coversWholeDocument,
            String signatureType,
            MdpAndLockInfo mdpInfo,
            byte[] contentsBytes,
            byte[] signedContent
    ) throws Exception {
        boolean isPkcs7Sha1 = "adbe.pkcs7.sha1".equalsIgnoreCase(subFilter);
        CMSSignedData cms = isPkcs7Sha1
                ? new CMSSignedData(contentsBytes)
                : new CMSSignedData(new CMSProcessableByteArray(signedContent), contentsBytes);

        List<X509Certificate> x509Certs = extractCertificates(cms.getCertificates());
        SignerInformationStore signers = cms.getSignerInfos();
        Collection<SignerInformation> signerCollection = signers.getSigners();

        if (signerCollection.isEmpty()) {
            return new SignatureDetails(
                    fieldName, signerName, signingTime, null, null,
                    reason, location, contactInfo, filter, subFilter,
                    byteRange, coversWholeDocument, signatureType,
                    mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                    false, "NO_SIGNER_INFO", "CMS SignedData contains no SignerInfo entries",
                    buildCertificateInfos(x509Certs, signingDate)
            );
        }

        boolean allValid = true;
        String cmsSigningTime = null;
        String timestampTime = null;
        StringBuilder errors = new StringBuilder();

        for (SignerInformation signer : signerCollection) {
            if (cmsSigningTime == null) {
                cmsSigningTime = extractCmsSigningTime(signer.getSignedAttributes());
            }
            if (timestampTime == null) {
                timestampTime = extractEmbeddedTimestamp(signer.getUnsignedAttributes());
            }

            X509Certificate signingCert = findMatchingCert(cms.getCertificates(), signer);
            if (signingCert == null) {
                allValid = false;
                appendError(errors, "Signer certificate not found in CMS store");
                continue;
            }

            try {
                boolean verified = signer.verify(
                        new JcaSimpleSignerInfoVerifierBuilder()
                                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                                .build(signingCert)
                );
                if (!verified) {
                    allValid = false;
                    appendError(errors, "CMS signature cryptographic verification failed");
                }
            } catch (CMSSignerDigestMismatchException mismatch) {
                allValid = false;
                appendError(errors, "CMS digest mismatch: signed PDF bytes were modified after signing");
            }

            if (isPkcs7Sha1) {
                Object encap = cms.getSignedContent() != null ? cms.getSignedContent().getContent() : null;
                if (encap instanceof byte[] encapsulatedDigest) {
                    byte[] actualSha1 = MessageDigest.getInstance("SHA-1").digest(signedContent);
                    if (!Arrays.equals(encapsulatedDigest, actualSha1)) {
                        allValid = false;
                        appendError(errors, "SHA-1 encapsulated digest does not match signed PDF bytes");
                    }
                } else {
                    allValid = false;
                    appendError(errors, "Missing encapsulated SHA-1 digest for adbe.pkcs7.sha1");
                }
            }
        }

        Date referenceDate = signingDate != null ? signingDate : parseIsoDate(cmsSigningTime);
        List<CertificateInfo> certInfos = buildCertificateInfos(x509Certs, referenceDate);

        String status = allValid ? "VALID_CRYPTOGRAPHIC_SIGNATURE" : "INVALID_SIGNATURE";
        return new SignatureDetails(
                fieldName, signerName, signingTime, cmsSigningTime, timestampTime,
                reason, location, contactInfo, filter, subFilter,
                byteRange, coversWholeDocument, signatureType,
                mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                allValid, status, errors.isEmpty() ? null : errors.toString(),
                certInfos
        );
    }

    private SignatureDetails verifyTimestampSignature(
            String fieldName,
            String signerName,
            String signingTime,
            Date signingDate,
            String reason,
            String location,
            String contactInfo,
            String filter,
            String subFilter,
            List<Integer> byteRange,
            boolean coversWholeDocument,
            String signatureType,
            MdpAndLockInfo mdpInfo,
            byte[] contentsBytes,
            byte[] signedContent
    ) throws Exception {
        CMSSignedData cms = new CMSSignedData(contentsBytes);
        TimeStampToken tst = new TimeStampToken(cms);
        Date genTime = tst.getTimeStampInfo().getGenTime();
        String timestampTime = genTime != null ? ISO_FORMATTER.format(genTime.toInstant()) : null;

        List<X509Certificate> x509Certs = extractCertificates(tst.getCertificates());
        @SuppressWarnings("unchecked")
        Collection<X509CertificateHolder> matches = tst.getCertificates().getMatches(tst.getSID());
        boolean valid = false;
        String error = null;

        if (matches.isEmpty()) {
            error = "Timestamp signer certificate not found";
        } else {
            X509CertificateHolder holder = matches.iterator().next();
            X509Certificate cert = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .getCertificate(holder);
            tst.validate(
                    new JcaSimpleSignerInfoVerifierBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(cert)
            );
            String algOid = tst.getTimeStampInfo().getMessageImprintAlgOID().getId();
            byte[] actualDigest = MessageDigest.getInstance(algOid, BouncyCastleProvider.PROVIDER_NAME)
                    .digest(signedContent);
            byte[] expectedDigest = tst.getTimeStampInfo().getMessageImprintDigest();
            if (Arrays.equals(actualDigest, expectedDigest)) {
                valid = true;
            } else {
                error = "Timestamp message imprint does not match signed PDF bytes";
            }
        }

        Date referenceDate = genTime != null ? genTime : signingDate;
        List<CertificateInfo> certInfos = buildCertificateInfos(x509Certs, referenceDate);
        return new SignatureDetails(
                fieldName, signerName, signingTime, null, timestampTime,
                reason, location, contactInfo, filter, subFilter,
                byteRange, coversWholeDocument, signatureType,
                mdpInfo.mdpPermission(), mdpInfo.lockedFields(),
                valid, valid ? "VALID_TIMESTAMP" : "INVALID_TIMESTAMP", error,
                certInfos
        );
    }

    private List<X509Certificate> extractCertificates(Store<X509CertificateHolder> certStore) throws Exception {
        List<X509Certificate> result = new ArrayList<>();
        if (certStore == null) {
            return result;
        }
        JcaX509CertificateConverter converter = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);
        for (X509CertificateHolder holder : certStore.getMatches(null)) {
            result.add(converter.getCertificate(holder));
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private X509Certificate findMatchingCert(Store<X509CertificateHolder> certStore, SignerInformation signer)
            throws Exception {
        if (certStore == null) {
            return null;
        }
        Collection<X509CertificateHolder> matches = certStore.getMatches(signer.getSID());
        if (matches.isEmpty()) {
            return null;
        }
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(matches.iterator().next());
    }

    private List<CertificateInfo> buildCertificateInfos(List<X509Certificate> certs, Date signingDate) {
        List<CertificateInfo> infos = new ArrayList<>();
        for (X509Certificate cert : certs) {
            String subjectDn = cert.getSubjectX500Principal().getName();
            String issuerDn = cert.getIssuerX500Principal().getName();
            String commonName = extractCommonName(cert);
            String serialHex = cert.getSerialNumber().toString(16).toUpperCase();
            String validFrom = ISO_FORMATTER.format(cert.getNotBefore().toInstant());
            String validTo = ISO_FORMATTER.format(cert.getNotAfter().toInstant());
            boolean currentlyValid = isValidAt(cert, new Date());
            Boolean validAtSigningTime = signingDate != null ? isValidAt(cert, signingDate) : null;
            String sigAlg = cert.getSigAlgName();
            PublicKey pubKey = cert.getPublicKey();
            String keyAlg = pubKey != null ? pubKey.getAlgorithm() : null;
            int keyBits = resolveKeySize(pubKey);
            boolean selfSigned = cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
            List<String> keyUsage = decodeKeyUsage(cert.getKeyUsage());

            infos.add(new CertificateInfo(
                    subjectDn, issuerDn, commonName, serialHex,
                    validFrom, validTo, currentlyValid, validAtSigningTime,
                    sigAlg, keyAlg, keyBits, selfSigned, keyUsage
            ));
        }
        return infos;
    }

    private static boolean isValidAt(X509Certificate cert, Date date) {
        try {
            cert.checkValidity(date);
            return true;
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            return false;
        }
    }

    private static String extractCommonName(X509Certificate cert) {
        try {
            X500Name x500Name = new X500Name(cert.getSubjectX500Principal().getName());
            RDN[] rdns = x500Name.getRDNs(BCStyle.CN);
            if (rdns.length > 0) {
                return IETFUtils.valueToString(rdns[0].getFirst().getValue());
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static int resolveKeySize(PublicKey key) {
        if (key instanceof RSAPublicKey rsa) {
            return rsa.getModulus().bitLength();
        }
        if (key instanceof ECPublicKey ec) {
            return ec.getParams().getCurve().getField().getFieldSize();
        }
        if (key instanceof DSAPublicKey dsa) {
            return dsa.getParams().getP().bitLength();
        }
        return -1;
    }

    private static List<String> decodeKeyUsage(boolean[] usage) {
        List<String> result = new ArrayList<>();
        if (usage == null) {
            return result;
        }
        for (int i = 0; i < Math.min(usage.length, KEY_USAGE_LABELS.length); i++) {
            if (usage[i]) {
                result.add(KEY_USAGE_LABELS[i]);
            }
        }
        return result;
    }

    private static String extractCmsSigningTime(AttributeTable signedAttrs) {
        if (signedAttrs == null) {
            return null;
        }
        Attribute attr = signedAttrs.get(CMSAttributes.signingTime);
        if (attr == null || attr.getAttrValues().size() == 0) {
            return null;
        }
        ASN1Encodable val = attr.getAttrValues().getObjectAt(0);
        try {
            if (val instanceof ASN1UTCTime utc) {
                return ISO_FORMATTER.format(utc.getDate().toInstant());
            }
            if (val instanceof ASN1GeneralizedTime gen) {
                return ISO_FORMATTER.format(gen.getDate().toInstant());
            }
        } catch (Exception ignored) {
        }
        return val.toString();
    }

    private static String extractEmbeddedTimestamp(AttributeTable unsignedAttrs) {
        if (unsignedAttrs == null) {
            return null;
        }
        Attribute attr = unsignedAttrs.get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
        if (attr == null || attr.getAttrValues().size() == 0) {
            return null;
        }
        try {
            byte[] encoded = attr.getAttrValues().getObjectAt(0).toASN1Primitive().getEncoded();
            TimeStampToken tst = new TimeStampToken(new CMSSignedData(encoded));
            Date genTime = tst.getTimeStampInfo().getGenTime();
            return genTime != null ? ISO_FORMATTER.format(genTime.toInstant()) : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static MdpAndLockInfo extractReferenceInfo(COSDictionary sigDict) {
        String mdpPermission = null;
        List<String> lockedFields = new ArrayList<>();
        COSBase refsBase = sigDict.getDictionaryObject(COSName.REFERENCE);
        if (!(refsBase instanceof COSArray refs)) {
            return new MdpAndLockInfo(null, List.of());
        }
        for (COSBase item : refs) {
            if (!(item instanceof COSDictionary refDict)) {
                continue;
            }
            String method = refDict.getNameAsString(COSName.getPDFName("TransformMethod"));
            COSBase paramsBase = refDict.getDictionaryObject(COSName.getPDFName("TransformParams"));
            if (!(paramsBase instanceof COSDictionary params)) {
                continue;
            }
            if ("DocMDP".equals(method)) {
                int p = params.getInt(COSName.P, -1);
                mdpPermission = switch (p) {
                    case 1 -> "P=1 (No changes permitted)";
                    case 2 -> "P=2 (Filling in forms, instantiating page templates, and signing permitted)";
                    case 3 -> "P=3 (Form filling, signing, and annotation creation/modification permitted)";
                    default -> p >= 0 ? "P=" + p : null;
                };
            } else if ("FieldMDP".equals(method)) {
                String action = params.getNameAsString(COSName.getPDFName("Action"));
                COSBase fieldsBase = params.getDictionaryObject(COSName.FIELDS);
                if (fieldsBase instanceof COSArray fields) {
                    for (COSBase f : fields) {
                        if (f instanceof COSString s) {
                            lockedFields.add((action != null ? action + ": " : "") + s.getString());
                        }
                    }
                } else if (action != null) {
                    lockedFields.add(action);
                }
            }
        }
        return new MdpAndLockInfo(mdpPermission, lockedFields);
    }

    private static boolean isCoveringWholeDocument(int[] br, int fileLength) {
        if (br == null || br.length != 4) {
            return false;
        }
        long end = (long) br[2] + (long) br[3];
        return br[0] == 0 && end == fileLength;
    }

    private static byte[] extractSignedBytes(int[] br, byte[] pdfBytes) {
        if (br == null || br.length != 4) {
            return null;
        }
        int off1 = br[0];
        int len1 = br[1];
        int off2 = br[2];
        int len2 = br[3];
        if (off1 < 0 || len1 < 0 || off2 < 0 || len2 < 0) {
            return null;
        }
        if ((long) off1 + len1 > pdfBytes.length || (long) off2 + len2 > pdfBytes.length) {
            return null;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(len1 + len2);
        out.write(pdfBytes, off1, len1);
        out.write(pdfBytes, off2, len2);
        return out.toByteArray();
    }

    private static String formatCalendar(Calendar cal) {
        if (cal == null) {
            return null;
        }
        return ISO_FORMATTER.format(cal.toInstant());
    }

    private static Date parseIsoDate(String iso) {
        if (iso == null || iso.isBlank()) {
            return null;
        }
        try {
            return Date.from(Instant.parse(iso));
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static void appendError(StringBuilder sb, String msg) {
        if (!sb.isEmpty()) {
            sb.append("; ");
        }
        sb.append(msg);
    }

    private record MdpAndLockInfo(String mdpPermission, List<String> lockedFields) {
    }
}
