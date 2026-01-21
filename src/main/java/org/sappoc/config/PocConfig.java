package org.sappoc.config;

import java.nio.file.Path;
import java.time.Duration;

public class PocConfig {
    // ==== JWT ====
    public boolean validateJwt = true; // set false if you only want parsing
    public String expectedIssuer = "https://poc-idp.example.com";
    public String expectedAudience = "sap-gateway";
    public Path jwksPath = Path.of("poc-jwks.json"); // auto-generated at first run

    // Where JWT comes from (for now: hardcoded)
    public String jwtInput = ""; // if empty, tool will generate a sample RS256 JWT at runtime

    // ==== Mapping ====
    public String sapUserClaim = "sub"; // use sub by default
    public boolean sapUserUppercase = true;
    public boolean stripEmailDomain = true; // john@x -> JOHN

    // ==== Certificates ====
    public Duration leafCertTtl = Duration.ofMinutes(10);
    public Path caKeystorePath = Path.of("poc-ca.p12");
    public char[] caKeystorePassword = "changeit".toCharArray();
    public String caAlias = "poc-ca";

    // Subject format: CN=<sap_user>
    public String subjectDnTemplate = "CN=%s, O=ENEL-POC, C=IT";

    // ==== SAP Invocation ====
    public String sapUrl = "http://localhost:3005/sap/mock/odata/users";
    public String certHeaderName = "SSL_CLIENT_CERT";
    public boolean sendCertAsPem = false; // if false, send Base64
    public int httpTimeoutSeconds = 20;
}
