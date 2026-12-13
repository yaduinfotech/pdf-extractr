package com.pdfextractor.crypto;

import com.pdfextractor.model.DscDescriptor;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMDecryptorProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;

/**
 * Loads Digital Signature Certificates (DSC) from PKCS#12 (.pfx/.p12), JKS,
 * Windows-MY certificate store, PKCS#11 hardware tokens, or PEM files.
 */
public final class DscLoader {

    private static final DateTimeFormatter ISO_FORMATTER =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC);

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private DscLoader() {
    }

    public static DscCredentials loadFromKeyStore(
            Path keystorePath,
            String keystoreType,
            char[] storePassword,
            String alias,
            char[] keyPassword
    ) throws Exception {
        String effectiveType = resolveKeyStoreType(keystorePath, keystoreType);
        KeyStore ks = KeyStore.getInstance(effectiveType);
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, storePassword);
        }
        char[] effectiveKeyPwd = keyPassword != null ? keyPassword : storePassword;
        return extractFromKeyStore(ks, alias, effectiveKeyPwd, false);
    }

    public static DscCredentials loadFromWindowsMy(String alias) throws Exception {
        KeyStore ks = openWindowsMyKeyStore();
        return extractFromKeyStore(ks, alias, null, true);
    }

    public static DscCredentials loadFromPkcs11Config(Path configPath, char[] pin, String alias) throws Exception {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IllegalStateException("SunPKCS11 security provider is not available in this JVM.");
        }
        Provider configured = base.configure(configPath.toAbsolutePath().toString());
        Security.addProvider(configured);
        KeyStore ks = KeyStore.getInstance("PKCS11", configured);
        ks.load(null, pin);
        return extractFromKeyStore(ks, alias, pin, true);
    }

    public static DscCredentials loadFromPkcs11Library(
            Path libraryPath,
            Integer slot,
            Integer slotIndex,
            char[] pin,
            String alias
    ) throws Exception {
        Path tempCfg = createTempPkcs11Config(libraryPath, slot, slotIndex);
        try {
            return loadFromPkcs11Config(tempCfg, pin, alias);
        } finally {
            Files.deleteIfExists(tempCfg);
        }
    }

    public static DscCredentials loadFromPem(Path certPemPath, Path keyPemPath, char[] keyPassword) throws Exception {
        List<X509Certificate> certs = new ArrayList<>();
        JcaX509CertificateConverter certConverter = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);
        try (Reader reader = Files.newBufferedReader(certPemPath, StandardCharsets.UTF_8);
             PEMParser parser = new PEMParser(reader)) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                if (obj instanceof X509CertificateHolder holder) {
                    certs.add(certConverter.getCertificate(holder));
                }
            }
        }
        if (certs.isEmpty()) {
            throw new IllegalArgumentException("No X.509 certificates found in PEM file: " + certPemPath);
        }

        PrivateKey privateKey = readPrivateKeyFromPem(keyPemPath, keyPassword);
        X509Certificate signingCert = certs.get(0);
        String cn = extractCommonName(signingCert);
        return new DscCredentials(cn != null ? cn : "pem-dsc", privateKey, signingCert, certs, null);
    }

    public static List<DscDescriptor> listFromKeyStore(
            Path keystorePath,
            String keystoreType,
            char[] storePassword
    ) throws Exception {
        String effectiveType = resolveKeyStoreType(keystorePath, keystoreType);
        KeyStore ks = KeyStore.getInstance(effectiveType);
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, storePassword);
        }
        return describeKeyStore(ks);
    }

    public static List<DscDescriptor> listFromWindowsMy() throws Exception {
        return describeKeyStore(openWindowsMyKeyStore());
    }

    public static List<DscDescriptor> listFromPkcs11Config(Path configPath, char[] pin) throws Exception {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IllegalStateException("SunPKCS11 security provider is not available in this JVM.");
        }
        Provider configured = base.configure(configPath.toAbsolutePath().toString());
        Security.addProvider(configured);
        KeyStore ks = KeyStore.getInstance("PKCS11", configured);
        ks.load(null, pin);
        return describeKeyStore(ks);
    }

    public static List<DscDescriptor> listFromPkcs11Library(
            Path libraryPath,
            Integer slot,
            Integer slotIndex,
            char[] pin
    ) throws Exception {
        Path tempCfg = createTempPkcs11Config(libraryPath, slot, slotIndex);
        try {
            return listFromPkcs11Config(tempCfg, pin);
        } finally {
            Files.deleteIfExists(tempCfg);
        }
    }

    private static KeyStore openWindowsMyKeyStore() throws Exception {
        if (Security.getProvider("SunMSCAPI") == null) {
            throw new IllegalStateException(
                    "Windows-MY store (SunMSCAPI / jdk.crypto.mscapi) is not available in this JVM runtime. "
                            + "Use a standard Windows JDK (Temurin/Oracle/Microsoft OpenJDK), "
                            + "or pass --pkcs11-library / --pkcs11-config for your USB DSC token, "
                            + "or pass --keystore <.pfx/.p12>.");
        }
        KeyStore ks = KeyStore.getInstance("Windows-MY", "SunMSCAPI");
        ks.load(null, null);
        return ks;
    }

    private static Path createTempPkcs11Config(Path libraryPath, Integer slot, Integer slotIndex) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("name = DSC-Token\n");
        sb.append("library = ").append(libraryPath.toAbsolutePath().toString().replace("\\", "\\\\")).append("\n");
        if (slot != null) {
            sb.append("slot = ").append(slot).append("\n");
        } else if (slotIndex != null) {
            sb.append("slotListIndex = ").append(slotIndex).append("\n");
        }
        Path tempCfg = Files.createTempFile("sunpkcs11-", ".cfg");
        Files.writeString(tempCfg, sb.toString(), StandardCharsets.UTF_8);
        return tempCfg;
    }

    private static PrivateKey readPrivateKeyFromPem(Path keyPemPath, char[] keyPassword) throws Exception {
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME);
        try (Reader reader = Files.newBufferedReader(keyPemPath, StandardCharsets.UTF_8);
             PEMParser parser = new PEMParser(reader)) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                if (obj instanceof PrivateKeyInfo pki) {
                    return converter.getPrivateKey(pki);
                }
                if (obj instanceof PEMKeyPair keyPair) {
                    return converter.getPrivateKey(keyPair.getPrivateKeyInfo());
                }
                if (obj instanceof PKCS8EncryptedPrivateKeyInfo encPki) {
                    if (keyPassword == null) {
                        throw new IllegalArgumentException("Encrypted PKCS#8 private key requires --key-password.");
                    }
                    InputDecryptorProvider decProv = new JceOpenSSLPKCS8DecryptorProviderBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(keyPassword);
                    return converter.getPrivateKey(encPki.decryptPrivateKeyInfo(decProv));
                }
                if (obj instanceof PEMEncryptedKeyPair encPair) {
                    if (keyPassword == null) {
                        throw new IllegalArgumentException("Encrypted PEM private key requires --key-password.");
                    }
                    PEMDecryptorProvider decProv = new JcePEMDecryptorProviderBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(keyPassword);
                    return converter.getPrivateKey(encPair.decryptKeyPair(decProv).getPrivateKeyInfo());
                }
            }
        }
        throw new IllegalArgumentException("No private key found in PEM file: " + keyPemPath);
    }

    private static DscCredentials extractFromKeyStore(
            KeyStore ks,
            String requestedAlias,
            char[] keyPassword,
            boolean useKeyStoreProviderForSigning
    ) throws Exception {
        String selectedAlias = resolveAlias(ks, requestedAlias);
        Key key = ks.getKey(selectedAlias, keyPassword);
        if (!(key instanceof PrivateKey privateKey)) {
            throw new IllegalArgumentException("Keystore alias '" + selectedAlias + "' does not contain a private key.");
        }

        Certificate[] rawChain = ks.getCertificateChain(selectedAlias);
        List<X509Certificate> chain = new ArrayList<>();
        if (rawChain != null) {
            for (Certificate c : rawChain) {
                if (c instanceof X509Certificate x509) {
                    chain.add(x509);
                }
            }
        }
        if (chain.isEmpty()) {
            Certificate single = ks.getCertificate(selectedAlias);
            if (single instanceof X509Certificate x509) {
                chain.add(x509);
            }
        }
        if (chain.isEmpty()) {
            throw new IllegalArgumentException("Keystore alias '" + selectedAlias + "' has no X.509 certificate.");
        }

        Provider signingProvider = useKeyStoreProviderForSigning ? ks.getProvider() : null;
        return new DscCredentials(selectedAlias, privateKey, chain.get(0), chain, signingProvider);
    }

    private static String resolveAlias(KeyStore ks, String requestedAlias) throws KeyStoreException {
        if (requestedAlias != null && !requestedAlias.isBlank()) {
            if (!ks.containsAlias(requestedAlias)) {
                throw new IllegalArgumentException("Certificate alias not found: '" + requestedAlias + "'");
            }
            return requestedAlias;
        }

        List<String> keyAliases = new ArrayList<>();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String a = aliases.nextElement();
            if (ks.isKeyEntry(a)) {
                keyAliases.add(a);
            }
        }

        if (keyAliases.isEmpty()) {
            throw new IllegalStateException("No private key entries found in DSC keystore/store.");
        }
        if (keyAliases.size() == 1) {
            return keyAliases.get(0);
        }

        // Prefer a currently-valid certificate with digitalSignature or nonRepudiation key usage
        Date now = new Date();
        List<String> signingCandidates = new ArrayList<>();
        for (String a : keyAliases) {
            Certificate cert = ks.getCertificate(a);
            if (cert instanceof X509Certificate x509 && isCurrentlyValid(x509, now) && allowsSigning(x509)) {
                signingCandidates.add(a);
            }
        }
        if (signingCandidates.size() == 1) {
            return signingCandidates.get(0);
        }

        StringBuilder msg = new StringBuilder("Multiple DSC key aliases found; specify one with --alias:\n");
        for (String a : keyAliases) {
            Certificate cert = ks.getCertificate(a);
            String cn = cert instanceof X509Certificate x509 ? extractCommonName(x509) : null;
            msg.append("  - ").append(a).append(cn != null ? " (CN=" + cn + ")" : "").append("\n");
        }
        throw new IllegalArgumentException(msg.toString().trim());
    }

    private static List<DscDescriptor> describeKeyStore(KeyStore ks) throws KeyStoreException {
        List<DscDescriptor> list = new ArrayList<>();
        Date now = new Date();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            boolean hasKey = ks.isKeyEntry(alias);
            Certificate cert = ks.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                list.add(new DscDescriptor(
                        alias,
                        hasKey,
                        extractCommonName(x509),
                        x509.getSubjectX500Principal().getName(),
                        x509.getIssuerX500Principal().getName(),
                        x509.getSerialNumber().toString(16).toUpperCase(Locale.ROOT),
                        ISO_FORMATTER.format(x509.getNotBefore().toInstant()),
                        ISO_FORMATTER.format(x509.getNotAfter().toInstant()),
                        isCurrentlyValid(x509, now),
                        x509.getPublicKey() != null ? x509.getPublicKey().getAlgorithm() : null
                ));
            }
        }
        return list;
    }

    private static boolean isCurrentlyValid(X509Certificate cert, Date now) {
        return !now.before(cert.getNotBefore()) && !now.after(cert.getNotAfter());
    }

    private static boolean allowsSigning(X509Certificate cert) {
        boolean[] ku = cert.getKeyUsage();
        if (ku == null) {
            return true;
        }
        return (ku.length > 0 && ku[0]) || (ku.length > 1 && ku[1]);
    }

    public static String extractCommonName(X509Certificate cert) {
        if (cert == null) {
            return null;
        }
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

    private static String resolveKeyStoreType(Path keystorePath, String explicitType) {
        if (explicitType != null && !explicitType.isBlank()) {
            return explicitType.trim();
        }
        String name = keystorePath.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".jks")) {
            return "JKS";
        }
        return "PKCS12";
    }
}
