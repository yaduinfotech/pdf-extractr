package com.pdfextractor.crypto;

import java.security.PrivateKey;
import java.security.Provider;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Holds a Digital Signature Certificate (DSC) private key, certificate chain,
 * and optional JCA security provider (e.g., SunMSCAPI or SunPKCS11 for hardware tokens).
 */
public record DscCredentials(
        String alias,
        PrivateKey privateKey,
        X509Certificate signingCertificate,
        List<X509Certificate> certificateChain,
        Provider signingProvider
) {
}
