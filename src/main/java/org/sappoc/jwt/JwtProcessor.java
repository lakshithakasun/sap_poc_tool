package org.sappoc.jwt;

import org.sappoc.config.PocConfig;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;

import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import java.nio.file.Path;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import com.nimbusds.jose.jwk.JWKSet;


public class JwtProcessor {

    public record JwtIdentity(String subject, String email, List<String> groups, String rawJwt) {}


    public static RSAKey loadOrCreateSigningKey(PocConfig cfg) throws Exception {
        var privatePath = Path.of("poc-jwk-private.json");

        // 1) If private exists, load it (includes private key)
        if (Files.exists(privatePath)) {
            String json = Files.readString(privatePath);
            return RSAKey.parse(json);
        }

        // 2) Create a new RSA keypair
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        RSAKey privateJwk = new RSAKey.Builder((RSAPublicKey) kp.getPublic())
                .privateKey((RSAPrivateKey) kp.getPrivate())
                .keyID("poc-key-1")
                .algorithm(JWSAlgorithm.RS256)
                .build();

        // Save private JWK (for signing)
        Files.writeString(privatePath, privateJwk.toJSONString());

        // Save public JWKS (for validation)
        JWKSet pubSet = new JWKSet(privateJwk.toPublicJWK());
        Files.writeString(cfg.jwksPath, pubSet.toJSONObject().toString());

        return privateJwk;
    }


    public static String generateSampleJwt(PocConfig cfg, RSAKey signingKey) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(cfg.expectedIssuer)
                .audience(cfg.expectedAudience)
                .subject("john.doe@enel.com")
                .claim("email", "john.doe@enel.com")
                .claim("groups", List.of("SAP_USERS"))
                .issueTime(Date.from(Instant.now()))
                .expirationTime(Date.from(Instant.now().plusSeconds(3600)))
                .build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(signingKey.getKeyID())
                .type(JOSEObjectType.JWT)
                .build();

        SignedJWT jwt = new SignedJWT(header, claims);
        JWSSigner signer = new RSASSASigner(signingKey.toPrivateKey());
        jwt.sign(signer);

        return jwt.serialize();
    }

    public static JwtIdentity parseAndOptionallyValidate(PocConfig cfg, String rawJwt, RSAKey verificationKey) throws Exception {
        SignedJWT jwt = SignedJWT.parse(rawJwt);
        JWTClaimsSet claims = jwt.getJWTClaimsSet();

        if (cfg.validateJwt) {
            // Validate signature
            JWSVerifier verifier = new RSASSAVerifier(verificationKey.toRSAPublicKey());
            if (!jwt.verify(verifier)) {
                throw new SecurityException("JWT signature verification failed");
            }
            // Validate iss/aud/exp
            if (!cfg.expectedIssuer.equals(claims.getIssuer())) {
                throw new SecurityException("Unexpected issuer (iss)");
            }
            if (!claims.getAudience().contains(cfg.expectedAudience)) {
                throw new SecurityException("Unexpected audience (aud)");
            }
            Date exp = claims.getExpirationTime();
            if (exp == null || exp.before(new Date())) {
                throw new SecurityException("JWT is expired");
            }
        }

        String sub = claims.getSubject();
        String email = (String) claims.getClaim("email");
        @SuppressWarnings("unchecked")
        List<String> groups = (List<String>) claims.getClaim("groups");

        return new JwtIdentity(sub, email, groups != null ? groups : List.of(), rawJwt);
    }
}
