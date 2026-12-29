package ee.ria.taraauthserver.config;

import eu.webeid.ocsp.exceptions.UserCertificateOCSPCheckFailedException;
import eu.webeid.ocsp.service.AiaOcspService;
import eu.webeid.ocsp.service.AiaOcspServiceConfiguration;
import eu.webeid.ocsp.service.FallbackOcspService;
import eu.webeid.ocsp.service.FallbackOcspServiceConfiguration;
import eu.webeid.ocsp.service.OcspService;
import eu.webeid.ocsp.service.OcspServiceProvider;
import eu.webeid.security.exceptions.AuthTokenException;
import org.bouncycastle.asn1.x500.X500Name;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static eu.webeid.ocsp.protocol.IssuerDistinguishedName.getIssuerDistinguishedName;

/**
 * Temporary workaround for web-eid-authtoken-validation-java 4.0.0-202604021720, where
 * {@link AiaOcspService#getFallbackService()} throws a {@link NullPointerException} when no fallback OCSP service is
 * configured for the certificate issuer.
 * <p>
 * TODO Remove and use {@link OcspServiceProvider} directly after upgrading to a library version where
 *  {@link AiaOcspService#getFallbackService()} uses {@link Optional#ofNullable(Object)}.
 */
class OptionalFallbackOcspServiceProvider extends OcspServiceProvider {

    private final AiaOcspServiceConfiguration aiaOcspServiceConfiguration;
    private final Map<X500Name, FallbackOcspService> fallbackOcspServiceMap;

    OptionalFallbackOcspServiceProvider(AiaOcspServiceConfiguration aiaOcspServiceConfiguration,
                                        Collection<FallbackOcspServiceConfiguration> fallbackOcspServiceConfigurations) {
        super(null, aiaOcspServiceConfiguration);
        this.aiaOcspServiceConfiguration = aiaOcspServiceConfiguration;
        this.fallbackOcspServiceMap = buildFallbackOcspServiceMap(fallbackOcspServiceConfigurations);
    }

    private static Map<X500Name, FallbackOcspService> buildFallbackOcspServiceMap(
            Collection<FallbackOcspServiceConfiguration> fallbackOcspServiceConfigurations) {
        Map<X500Name, FallbackOcspService> fallbackOcspServices = new HashMap<>();
        for (FallbackOcspServiceConfiguration configuration : fallbackOcspServiceConfigurations) {
            fallbackOcspServices.put(configuration.getIssuerDN(), new FallbackOcspService(configuration));
        }
        return Map.copyOf(fallbackOcspServices);
    }

    @Override
    public OcspService getService(X509Certificate certificate) throws AuthTokenException, CertificateEncodingException {
        X500Name issuerDn = getIssuerDistinguishedName(certificate).orElseThrow(() ->
                new UserCertificateOCSPCheckFailedException("Getting the issuer distinguished name failed"));
        FallbackOcspService fallbackOcspService = fallbackOcspServiceMap.get(issuerDn);
        return new OptionalFallbackAiaOcspService(aiaOcspServiceConfiguration, certificate, fallbackOcspService);
    }

    private static class OptionalFallbackAiaOcspService extends AiaOcspService {

        private final FallbackOcspService fallbackOcspService;

        OptionalFallbackAiaOcspService(AiaOcspServiceConfiguration configuration,
                                       X509Certificate certificate,
                                       FallbackOcspService fallbackOcspService) throws AuthTokenException {
            super(configuration, certificate, fallbackOcspService);
            this.fallbackOcspService = fallbackOcspService;
        }

        @Override
        public Optional<FallbackOcspService> getFallbackService() {
            return Optional.ofNullable(fallbackOcspService);
        }
    }
}
