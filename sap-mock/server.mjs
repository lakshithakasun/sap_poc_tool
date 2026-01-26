import express from "express";
import fs from "fs";
import crypto from "crypto";

const app = express();
app.use(express.json());

// Config
const PORT = process.env.PORT || 3005;
const CERT_HEADER = process.env.CERT_HEADER || "SSL_CLIENT_CERT";
const TRUSTED_CA_PEM_PATH = process.env.TRUSTED_CA_PEM || "./trusted-ca.pem";

// Load trusted CA certificate (PEM)
if (!fs.existsSync(TRUSTED_CA_PEM_PATH)) {
  console.error(`Missing trusted CA PEM file: ${TRUSTED_CA_PEM_PATH}`);
  console.error(`Export your CA cert from Java tool and save it as ${TRUSTED_CA_PEM_PATH}`);
  process.exit(1);
}
const caPem = fs.readFileSync(TRUSTED_CA_PEM_PATH, "utf8");
const caX509 = new crypto.X509Certificate(caPem);
//const caPublicKey = crypto.createPublicKey(caX509.publicKey);
const caPublicKey = caX509.publicKey; // already a public KeyObject


function parseCn(subjectString) {
  // subjectString example: 'C=IT\nO=ENEL-POC\nCN=JOHNDOE'
  // Node formats vary; handle both newline and comma separated forms
  const parts = subjectString.split(/[\n,]+/).map(s => s.trim());
  const cnPart = parts.find(p => p.toUpperCase().startsWith("CN="));
  return cnPart ? cnPart.substring(3) : null;
}

function isNowWithinValidity(cert) {
  const now = Date.now();
  const notBefore = Date.parse(cert.validFrom);
  const notAfter = Date.parse(cert.validTo);
  return now >= notBefore && now <= notAfter;
}

app.get("/health", (_req, res) => {
  res.status(200).json({ status: "ok", trustedCaSubject: caX509.subject });
});

// This simulates "an SAP on-prem resource" protected by principal propagation
app.get("/sap/mock/odata/users", (req, res) => {
  const headerVal = req.header(CERT_HEADER);

  if (!headerVal) {
    return res.status(401).json({ error: `Missing header: ${CERT_HEADER}` });
  }

  let certDer;
  try {
    certDer = Buffer.from(headerVal, "base64");
  } catch (e) {
    return res.status(401).json({ error: "Invalid Base64 in certificate header" });
  }

  let leaf;
  try {
    leaf = new crypto.X509Certificate(certDer);
  } catch (e) {
    return res.status(401).json({ error: "Invalid X.509 certificate (DER parse failed)" });
  }

  // Validity check
  if (!isNowWithinValidity(leaf)) {
    return res.status(401).json({
      error: "Certificate not within validity window",
      validFrom: leaf.validFrom,
      validTo: leaf.validTo
    });
  }

  // Signature check (leaf signed by trusted CA)
  try {
    const ok = leaf.verify(caPublicKey);
    if (!ok) {
      return res.status(401).json({ error: "Certificate signature verification failed (CA mismatch)" });
    }
  } catch (e) {
    return res.status(401).json({ error: "Certificate verification threw error", details: e.message });
  }

  // Extract identity (CN)
  const cn = parseCn(leaf.subject);
  if (!cn) {
    return res.status(401).json({ error: "CN not found in certificate subject", subject: leaf.subject });
  }

  // Success response (like “SAP recognized user”)
  return res.status(200).json({
    authenticated: true,
    user: cn,
    subject: leaf.subject,
    issuer: leaf.issuer,
    validFrom: leaf.validFrom,
    validTo: leaf.validTo
  });
});

app.listen(PORT, () => {
  console.log(`SAP mock server running on http://localhost:${PORT}`);
  console.log(`Health: http://localhost:${PORT}/health`);
  console.log(`Mock protected API: http://localhost:${PORT}/sap/mock/odata/users`);
  console.log(`Expecting cert header: ${CERT_HEADER}`);
  console.log(`Trusted CA: ${TRUSTED_CA_PEM_PATH}`);
});
