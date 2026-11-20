package ee.ria.taraauthserver.authentication.eudi;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A PID issuer for tests, created in memory: a signing certificate issued by a CA that exists only as a key, both
 * EC P-256. The certificate is valid around the fixed time of the test clock.
 * <p>
 * {@link #TRUSTED} is the issuer of the PIDs the EUDI wallet tests present. Whether an issuer is trusted is decided by
 * the verifier, which the tests mock.
 */
final class EudiTestPidIssuer {

    private static final Instant NOT_BEFORE = Instant.parse("2024-01-01T00:00:00Z");
    private static final Instant NOT_AFTER = Instant.parse("2034-01-01T00:00:00Z");
    private static final AtomicLong SERIAL_NUMBER = new AtomicLong(1);
    // Created after the constants above, which they use.
    static final EudiTestPidIssuer TRUSTED = new EudiTestPidIssuer("TARA test PID issuer");

    private final X509Certificate signerCertificate;
    private final PrivateKey signerKey;

    private EudiTestPidIssuer(String name) {
        try {
            KeyPair caKeyPair = generateKeyPair();
            X500Name caName = new X500Name("CN=" + name + " CA,O=Test,C=EE");
            KeyPair signerKeyPair = generateKeyPair();
            signerCertificate = issue(new X500Name("CN=" + name + ",O=Test,C=EE"), signerKeyPair, caName,
                    caKeyPair.getPrivate());
            signerKey = signerKeyPair.getPrivate();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot create the test PID issuer", e);
        }
    }

    static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    X509Certificate getSignerCertificate() {
        return signerCertificate;
    }

    PrivateKey getSignerKey() {
        return signerKey;
    }

    private static X509Certificate issue(X500Name subject, KeyPair subjectKeyPair, X500Name issuer,
                                         PrivateKey issuerKey) throws Exception {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(SERIAL_NUMBER.getAndIncrement()), Date.from(NOT_BEFORE), Date.from(NOT_AFTER),
                subject, subjectKeyPair.getPublic());
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    }

}
