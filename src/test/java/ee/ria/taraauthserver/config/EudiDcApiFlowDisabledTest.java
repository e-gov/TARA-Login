package ee.ria.taraauthserver.config;

import ee.ria.taraauthserver.BaseTest;
import ee.ria.taraauthserver.authentication.eudi.AuthEudiService;
import ee.ria.taraauthserver.authentication.eudi.EudiDcApiController;
import ee.ria.taraauthserver.authentication.eudi.EudiWeb2AppController;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.TestPropertySource;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

@TestPropertySource(
        locations = "classpath:application.yml",
        properties = {
                "tara.auth-methods.eudi-wallet.dc-api.enabled=false",
                "tara.auth-methods.eidas.enabled=false",
                // The login page test may be the first request to the mock servers in a fresh JVM.
                "tara.hydra-service.request-timeout-in-seconds=10"})
class EudiDcApiFlowDisabledTest extends BaseTest {
    private static final String TEST_LOGIN_CHALLENGE = "abcdefg098AAdsCC";

    @Autowired
    private ApplicationContext applicationContext;

    @Test
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletDcApiFlowDisabled_onlyItsControllerNotLoaded() {
        assertEquals(0, applicationContext.getBeanNamesForType(EudiDcApiController.class).length);
        assertEquals(1, applicationContext.getBeanNamesForType(EudiWeb2AppController.class).length);
        assertEquals(1, applicationContext.getBeanNamesForType(AuthEudiService.class).length);
    }

    @Test
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletDcApiFlowDisabled_loginPageOffersSameDeviceFlowOnly() {
        wireMockServer.stubFor(get(urlEqualTo("/admin/oauth2/auth/requests/login?login_challenge=" + TEST_LOGIN_CHALLENGE))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json; charset=UTF-8")
                        .withBodyFile("mock_responses/oidc/mock_response-ok_eudi-scope.json")));

        given()
                .param("login_challenge", TEST_LOGIN_CHALLENGE)
                .when()
                .get("/auth/init")
                .then()
                .assertThat()
                .statusCode(200)
                .body(containsString("id=\"eudiWalletWeb2AppForm\""))
                .body(not(containsString("eudiWalletDcApiForm")))
                .body(not(containsString("eudi-dc-api-supported")))
                // Shown on a device that cannot open the wallet on its own (the client asks for Russian).
                .body(containsString("откройте эту страницу на устройстве, на котором установлено приложение кошелька."));
    }
}
