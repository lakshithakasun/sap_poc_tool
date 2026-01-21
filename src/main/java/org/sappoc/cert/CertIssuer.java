package org.sappoc.cert;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

public class CertIssuer {

    public static X509Certificate issueLeafCert(
            PrivateKey caPrivateKey,
            X509Certificate caCert,
            PublicKey leafPublicKey,
            String subjectDn,
            Duration ttl
    ) throws Exception {

        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name(subjectDn);

        Instant now = Instant.now();
        Date notBefore = Date.from(now.minusSeconds(30));
        Date notAfter = Date.from(now.plusSeconds(ttl.toSeconds()));

        BigInteger serial = new BigInteger(64, new SecureRandom());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(caPrivateKey);

        X509CertificateHolder holder = new JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore,
                notAfter,
                subject,
                leafPublicKey
        ).build(signer);

        return new JcaX509CertificateConverter().getCertificate(holder);
    }
}
