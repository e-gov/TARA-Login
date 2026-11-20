package ee.ria.taraauthserver.config;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.EudiConfigurationProperties;
import ee.ria.taraauthserver.logging.ClientRequestLogger.Service;
import ee.ria.taraauthserver.logging.RestTemplateErrorLogger;
import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.io.HttpClientConnectionManager;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.core5.http.io.SocketConfig;
import org.apache.hc.core5.util.Timeout;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

import javax.net.ssl.SSLContext;

@Configuration
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.enabled")
public class EudiConfiguration {

    @Bean
    public RestTemplate eudiVerifierRestTemplate(RestTemplateBuilder builder,
                                                 SSLContext trustContext,
                                                 EudiConfigurationProperties eudiConfigurationProperties) {
        @SuppressWarnings("resource")
        HttpClient client = HttpClients.custom()
                .setConnectionManager(createConnectionManager(trustContext, eudiConfigurationProperties))
                // Without it a request waits for a pooled connection for the HttpClient default of 3 minutes.
                .setDefaultRequestConfig(RequestConfig.custom()
                        .setConnectionRequestTimeout(Timeout.ofMilliseconds(
                                eudiConfigurationProperties.getConnectionTimeoutMilliseconds()))
                        .build())
                .build();

        // HttpComponentsClientHttpRequestFactory no longer exposes connect-timeout configuration directly in Spring 7.
        return builder
                .requestFactory(() -> new HttpComponentsClientHttpRequestFactory(client))
                .errorHandler(new RestTemplateErrorLogger(Service.EUDI_VERIFIER))
                .build();
    }

    @Bean
    public EudiVerifierClient eudiVerifierClient(@Qualifier("eudiVerifierRestTemplate") RestTemplate eudiVerifierRestTemplate,
                                                 EudiConfigurationProperties eudiConfigurationProperties) {
        return new EudiVerifierClient(eudiVerifierRestTemplate, eudiConfigurationProperties.getVerifierUrl());
    }

    private static HttpClientConnectionManager createConnectionManager(SSLContext sslContext,
                                                                       EudiConfigurationProperties properties) {
        ConnectionConfig connectionConfig = ConnectionConfig.custom()
                .setConnectTimeout(Timeout.ofMilliseconds(properties.getConnectionTimeoutMilliseconds()))
                .build();
        SocketConfig socketConfig = SocketConfig.custom()
                .setSoTimeout(Timeout.ofMilliseconds(properties.getReadTimeoutMilliseconds()))
                .build();

        return PoolingHttpClientConnectionManagerBuilder.create()
                .setMaxConnPerRoute(properties.getMaxConnectionsTotal())
                .setMaxConnTotal(properties.getMaxConnectionsTotal())
                .setDefaultConnectionConfig(connectionConfig)
                .setDefaultSocketConfig(socketConfig)
                .setTlsSocketStrategy(new DefaultClientTlsStrategy(sslContext))
                .build();
    }

}
