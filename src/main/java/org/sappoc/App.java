package org.sappoc;

import org.sappoc.cert.*;
import org.sappoc.config.PocConfig;
import org.sappoc.jwt.JwtProcessor;
import org.sappoc.sap.SapClient;
import org.sappoc.util.PemUtil;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;


public class App {
    public static void main(String[] args) throws Exception {
        PocConfig cfg = new PocConfig();

        // 1) Create / load signing key for sample JWT (POC only)
        var rsaJwk = JwtProcessor.loadOrCreateSigningKey(cfg);

        // 2) Obtain JWT input
        String rawJwt = cfg.jwtInput == null || cfg.jwtInput.isBlank()
                ? JwtProcessor.generateSampleJwt(cfg, rsaJwk)
                : cfg.jwtInput;

        // 3) Parse and optionally validate
        var identity = JwtProcessor.parseAndOptionallyValidate(cfg, rawJwt, rsaJwk);
        String sapUser = mapToSapUser(cfg, identity.subject());

        // 4) Load or create CA
        var ca = PocCaStore.loadOrCreateCa(cfg.caKeystorePath.toString(), cfg.caKeystorePassword, cfg.caAlias);

        String caPem = PemUtil.toPem(ca.caCert());
        java.nio.file.Files.writeString(java.nio.file.Path.of("trusted-ca.pem"), caPem);
        System.out.println("Wrote trusted CA PEM to trusted-ca.pem");


        // 5) Create leaf keypair (public key embedded in leaf cert)
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair leafKp = kpg.generateKeyPair();

        String subjectDn = String.format(cfg.subjectDnTemplate, sapUser);
        X509Certificate leafCert = CertIssuer.issueLeafCert(
                ca.caPrivateKey(),
                ca.caCert(),
                leafKp.getPublic(),
                subjectDn,
                cfg.leafCertTtl
        );

        String certToSend = cfg.sendCertAsPem ? PemUtil.toPem(leafCert) : PemUtil.toBase64(leafCert);

        // Run self-test only for header-based propagation (Base64 cert)
        if (!cfg.sendCertAsPem) {
            selfTest(leafCert, ca.caCert(), certToSend);
        } else {
            System.out.println("Self-test skipped: PEM format is not HTTP-header safe.");
        }

        System.out.println("=== JWT Subject ===");
        System.out.println(identity.subject());
        System.out.println("=== Mapped SAP User ===");
        System.out.println(sapUser);
        System.out.println("=== Issued Leaf Cert Subject ===");
        System.out.println(leafCert.getSubjectX500Principal().getName());
        System.out.println("=== Sending certificate in header: " + cfg.certHeaderName + " ===");

        // 6) Call SAP (will fail until real SAP endpoint exists, but code path is ready)
        try {
            var resp = SapClient.callSap(cfg, certToSend);
            System.out.println("=== SAP Status === " + resp.statusCode());
            System.out.println(resp.body());
        } catch (Exception e) {
            System.out.println("SAP call failed (expected until SAP endpoint is reachable/configured): " + e.getMessage());
        }
    }

    private static String mapToSapUser(PocConfig cfg, String value) {
        String v = value;
        if (cfg.stripEmailDomain && v.contains("@")) {
            v = v.substring(0, v.indexOf('@'));
        }
        if (cfg.sapUserUppercase) {
            v = v.toUpperCase();
        }
        // Example: john.doe -> JOHN.DOE
        v = v.replace(".", "");
        return v;
    }

    private static void selfTest(java.security.cert.X509Certificate leafCert,
                                 java.security.cert.X509Certificate caCert,
                                 String headerValue) throws Exception {

        // 1) Validity window
        leafCert.checkValidity();

        // 2) Signature verification: proves CA private key actually signed it
        leafCert.verify(caCert.getPublicKey());

        // 3) CN presence (basic)
        String subject = leafCert.getSubjectX500Principal().getName();
        if (!subject.contains("CN=")) {
            throw new IllegalStateException("Self-test failed: CN not present in subject: " + subject);
        }

        // 4) Header safety: Base64 should not contain newlines
        if (headerValue.contains("\n") || headerValue.contains("\r")) {
            throw new IllegalStateException("Self-test failed: header value contains newline characters");
        }

        System.out.println("=== SELF-TEST PASSED ===");
    }

}