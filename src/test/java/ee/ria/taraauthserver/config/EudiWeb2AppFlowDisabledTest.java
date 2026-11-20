package ee.ria.taraauthserver.config;

import ee.ria.taraauthserver.BaseTest;
import ee.ria.taraauthserver.authentication.eudi.AuthEudiService;
import ee.ria.taraauthserver.authentication.eudi.EudiDcApiController;
import ee.ria.taraauthserver.authentication.eudi.EudiWeb2AppController;
import ee.ria.taraauthserver.session.MockSessionFilter;
import ee.ria.taraauthserver.session.TaraAuthenticationState;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.TestPropertySource;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.anyRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.EUDI_WALLET;
import static io.restassured.RestAssured.given;
import static java.util.List.of;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A deployment that offers the Digital Credentials API flow only, so the verifier needs no public routes.
 */
@TestPropertySource(
        locations = "classpath:application.yml",
        properties = {
                "tara.auth-methods.eudi-wallet.web2app.enabled=false",
                "tara.auth-methods.eidas.enabled=false",
                // The login page test may be the first request to the mock servers in a fresh JVM.
                "tara.hydra-service.request-timeout-in-seconds=10"})
class EudiWeb2AppFlowDisabledTest extends BaseTest {
    private static final String TEST_LOGIN_CHALLENGE = "abcdefg098AAdsCC";

    @Autowired
    private ApplicationContext applicationContext;

    @Test
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletWeb2AppFlowDisabled_onlyItsControllerNotLoaded() {
        assertEquals(0, applicationContext.getBeanNamesForType(EudiWeb2AppController.class).length);
        assertEquals(1, applicationContext.getBeanNamesForType(EudiDcApiController.class).length);
        assertEquals(1, applicationContext.getBeanNamesForType(AuthEudiService.class).length);
    }

    @Test
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletWeb2AppFlowDisabled_loginPageOffersDigitalCredentialsApiFlowOnly() {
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
                .body(containsString("id=\"eudiWalletDcApiForm\""))
                .body(containsString("eudi-dc-api-supported"))
                .body(not(containsString("eudiWalletWeb2AppForm")))
                .body(not(containsString("eudi-web2app")))
                .body(not(containsString("/auth/eudi/web2app/init")))
                // Shown in a browser without the Digital Credentials API (the client asks for Russian).
                .body(containsString("кошелька цифровой идентичности ЕС </span>используйте веб-браузер, "
                        + "поддерживающий цифровые удостоверения."))
                .body(not(containsString("откройте эту страницу на устройстве")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/auth/eudi/web2app/init", "/auth/eudi/web2app/cancel"})
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletWeb2AppFlowDisabled_sameDevicePostRoutesNotFound(String path) {
        given()
                .filter(MockSessionFilter.withTaraSession()
                        .sessionRepository(sessionRepository)
                        .authenticationTypes(of(EUDI_WALLET))
                        .authenticationState(TaraAuthenticationState.INIT_AUTH_PROCESS)
                        .build())
                .when()
                .post(path)
                .then()
                .assertThat()
                .statusCode(404)
                .body("error", equalTo("Not Found"));

        wireMockServer.verify(0, anyRequestedFor(urlPathMatching("/ui/.*")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/auth/eudi/web2app/poll", "/auth/eudi/web2app/callback?response_code=3c2b1a09-5555-4666-8777-888899990000"})
    @Tag(value = "EUDI_AUTH_ENABLED")
    void whenEudiWalletWeb2AppFlowDisabled_sameDeviceGetRoutesNotFound(String path) {
        given()
                .filter(MockSessionFilter.withTaraSession()
                        .sessionRepository(sessionRepository)
                        .authenticationTypes(of(EUDI_WALLET))
                        .authenticationState(TaraAuthenticationState.WAITING_EUDI_CALLBACK)
                        .build())
                .when()
                .get(path)
                .then()
                .assertThat()
                .statusCode(404)
                .body("error", equalTo("Not Found"));

        wireMockServer.verify(0, anyRequestedFor(urlPathMatching("/ui/.*")));
    }
}
