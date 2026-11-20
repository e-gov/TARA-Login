package ee.ria.taraauthserver.config;

import ee.ria.taraauthserver.authentication.eudi.AuthEudiService;
import ee.ria.taraauthserver.authentication.eudi.EudiDcApiController;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient;
import ee.ria.taraauthserver.authentication.eudi.EudiWeb2AppController;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.EudiConfigurationProperties;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.RANDOM_PORT;

@TestPropertySource(
        locations = "classpath:application.yml",
        properties = {"tara.auth-methods.eudi-wallet.enabled=false"})
@SpringBootTest(webEnvironment = RANDOM_PORT)
public class EudiConfigurationDisabledTest extends DisabledConfigurationTest {

    @Test
    @Tag(value = "EUDI_AUTH_ENABLED")
    public void whenEudiWalletDisabled_beansNotLoaded() {
        assertBeanNotInitiated(EudiConfiguration.class);
        assertBeanNotInitiated(EudiConfigurationProperties.class);
        assertBeanNotInitiated("eudiVerifierRestTemplate");
        assertBeanNotInitiated(EudiVerifierClient.class);
        assertBeanNotInitiated(AuthEudiService.class);
        assertBeanNotInitiated(EudiWeb2AppController.class);
        assertBeanNotInitiated(EudiDcApiController.class);
    }
}
