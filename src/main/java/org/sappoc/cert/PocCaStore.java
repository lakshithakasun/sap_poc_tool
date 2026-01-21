package org.sappoc.cert;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;

public class PocCaStore {

    public record CaMaterial(PrivateKey caPrivateKey, X509Certificate caCert) {}

    public static CaMaterial loadOrCreateCa(String p12Path, char[] password, String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        var file = new java.io.File(p12Path);

        if (file.exists()) {
            try (FileInputStream in = new FileInputStream(file)) {
                ks.load(in, password);
            }
            Key key = ks.getKey(alias, password);
            if (!(key instanceof PrivateKey)) {
                throw new IllegalStateException("CA private key not found under alias: " + alias);
            }
            X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
            return new CaMaterial((PrivateKey) key, cert);
        }

        // Create new CA
        ks.load(null, password);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name issuer = new X500Name("CN=ENEL-POC-CA, O=ENEL-POC, C=IT");
        Instant now = Instant.now();
        Date notBefore = Date.from(now.minusSeconds(60));
        Date notAfter  = Date.from(now.plusSeconds(365L * 24 * 3600)); // 1 year POC CA

        BigInteger serial = new BigInteger(64, new SecureRandom());

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());

        X509CertificateHolder holder = new JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore,
                notAfter,
                issuer,
                kp.getPublic()
        ).build(signer);

        X509Certificate caCert = new JcaX509CertificateConverter().getCertificate(holder);

        ks.setKeyEntry(alias, kp.getPrivate(), password, new java.security.cert.Certificate[]{caCert});

        try (FileOutputStream out = new FileOutputStream(file)) {
            ks.store(out, password);
        }

        return new CaMaterial(kp.getPrivate(), caCert);
    }
}
