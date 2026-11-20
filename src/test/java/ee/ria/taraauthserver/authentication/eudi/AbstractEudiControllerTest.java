package ee.ria.taraauthserver.authentication.eudi;

import ch.qos.logback.classic.spi.ILoggingEvent;
import com.github.tomakehurst.wiremock.matching.RequestPatternBuilder;
import ee.ria.taraauthserver.BaseTest;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.logging.StatisticsLogger.SessionStatistics;
import ee.ria.taraauthserver.session.MockSessionFilter;
import ee.ria.taraauthserver.session.TaraAuthenticationState;
import ee.ria.taraauthserver.session.TaraSession;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.session.Session;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import static ch.qos.logback.classic.Level.ERROR;
import static ch.qos.logback.classic.Level.INFO;
import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.EUDI_WALLET;
import static ee.ria.taraauthserver.security.SessionManagementFilter.MDC_ATTRIBUTE_KEY_FLOW_TRACE_ID;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.AUTHENTICATION_CANCELED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.AUTHENTICATION_FAILED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.EXTERNAL_TRANSACTION;
import static ee.ria.taraauthserver.session.TaraSession.TARA_SESSION;
import static io.restassured.RestAssured.given;
import static java.util.List.of;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

@TestPropertySource(
        locations = "classpath:application.yml",
        properties = {"tara.auth-methods.eidas.enabled=false"}) // Disabled to avoid EIDAS /supportedCountries API call
abstract class AbstractEudiControllerTest extends BaseTest {

    /**
     * {@code transaction_id} of mock_responses/eudi/init_transaction_response.json and of the event fixtures.
     */
    protected static final String TRANSACTION_ID =
            "raumfdHmikzO7V92ea2qxDhSgYLFVoRRDRgUNAcOo_t3XY0XUK3WiKyCCp_dw4sLz6W3QNTD1ncbjqWUvdDNIg";
    /**
     * {@code transaction_id} of mock_responses/eudi/init_dc_api_transaction_response.json.
     */
    protected static final String DC_API_TRANSACTION_ID =
            "Bq4RFpDh1ZYw2Kc0wzjkWkf4dMEbKpBNRQLPEt-pgr2Vfuq1sJXu2SDvqC1xtsrqLAlBP1Yjwh5CfTHUOBjvpg";
    /**
     * {@code client_id} of mock_responses/eudi/init_transaction_response.json.
     */
    protected static final String VERIFIER_CLIENT_ID = "x509_hash:Il9uI7CNhNkEFvmEHUgfaQYBVmwE9Scz_ls9cn4Bm58";
    /**
     * {@code authorization_request_uri} of mock_responses/eudi/init_transaction_response.json.
     */
    protected static final String AUTHORIZATION_REQUEST_URI = "openid4vp://?client_id=x509_hash%3AIl9uI7CNhNkEFvmEHUgfaQYBVmwE9Scz_ls9cn4Bm58&request_uri=https%3A%2F%2Ftara.localhost%3A15443%2Fwallet%2Frequest.jwt%2FAlcgJQjiyv_NPASMjfHM40pcxnNwgjnMxfQPQ6CDGJxHuKFE7J147crhd_26PLzFnQc3uVB0nDIX26cFD5ZQ4w&request_uri_method=get";
    /**
     * The verifier generates response codes with {@code UUID.randomUUID()}.
     */
    protected static final String RESPONSE_CODE = "3c2b1a09-5555-4666-8777-888899990000";
    /**
     * {@code tara.site-origin} of the test configuration.
     */
    protected static final String SITE_ORIGIN = "https://example.com";
    protected static final String EXPECTED_REDIRECT_URI_TEMPLATE =
            SITE_ORIGIN + "/auth/eudi/web2app/callback?response_code={RESPONSE_CODE}";
    /**
     * The registration certificate of the client of the mock sessions and of the OIDC fixtures with the eudi scope.
     */
    protected static final String REGISTRATION_CERTIFICATE = "eyJ0eXAiOiJyYy13cnArand0IiwiYWxnIjoiRVMyNTYifQ."
            + "eyJzdWIiOiIxMDAwMTIzNCIsIm5hbWUiOiJzb21lIHRlc3QgY2xpZW50In0."
            + "cmVnaXN0cmF0aW9uLWNlcnRpZmljYXRlLXNpZ25hdHVyZQ";

    protected static final String INIT_TRANSACTION_PATH = "/ui/presentations/v2";
    protected static final String INIT_DC_API_TRANSACTION_PATH = "/ui/presentations/dc-api";
    protected static final String WALLET_RESPONSE_PATH = "/ui/presentations/" + TRANSACTION_ID;
    protected static final String EVENTS_PATH = "/ui/presentations/" + TRANSACTION_ID + "/events";
    protected static final String DC_API_WALLET_RESPONSE_PATH = "/ui/presentations/" + DC_API_TRANSACTION_ID;
    protected static final String DC_API_RESPONSE_PATH = "/ui/presentations/" + DC_API_TRANSACTION_ID + "/dc-api";

    protected static final String CALLBACK_INVALID_MESSAGE =
            "Digikukru rakenduse vastust ei õnnestunud kontrollida. Palun alustage sisselogimist uuesti.";
    protected static final String INTERNAL_ERROR_MESSAGE =
            "Euroopa Liidu digikukruga autentimisel esinevad tehnilised tõrked. Palun proovige mõne aja pärast uuesti.";
    protected static final String PRESENTATION_REJECTED_MESSAGE =
            "Teie isikuandmete tõendit ei õnnestunud kontrollida. Palun proovige uuesti või valige mõni teine autentimisviis.";
    protected static final String TIMEOUT_MESSAGE =
            "Te ei esitanud tõendit ettenähtud aja jooksul. Palun proovige uuesti.";
    protected static final String USER_CANCEL_MESSAGE = "Katkestasite autentimise digikukru rakenduses.";
    protected static final String CLIENT_NOT_REGISTERED_MESSAGE = "See e-teenus ei ole<span translate=\"no\"> Euroopa "
            + "Liidu digikukruga </span>autentimiseks registreeritud. Palun valige mõni teine autentimisviis.";
    protected static final String DC_API_ERROR_MESSAGE = "Veebibrauseril ei õnnestunud digikukru rakenduselt vastust "
            + "saada. Palun alustage sisselogimist uuesti või valige mõni teine autentimisviis.";
    protected static final String SESSION_STATE_INVALID_MESSAGE = "Ebakorrektne päring. Vale seansi staatus.";

    protected void createInitTransactionStub() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withStatus(200)
                        .withBodyFile("mock_responses/eudi/init_transaction_response.json")));
    }

    protected void createInitDcApiTransactionStub() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withStatus(200)
                        .withBodyFile("mock_responses/eudi/init_dc_api_transaction_response.json")));
    }

    protected void createEventsStub(String bodyFile) {
        wireMockServer.stubFor(get(urlPathEqualTo(EVENTS_PATH))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withStatus(200)
                        .withBodyFile(bodyFile)));
    }

    protected void createEventsStub(int status) {
        wireMockServer.stubFor(get(urlPathEqualTo(EVENTS_PATH))
                .willReturn(aResponse().withStatus(status)));
    }

    protected void createWalletResponseStub(String body) {
        createWalletResponseStub(WALLET_RESPONSE_PATH, body);
    }

    protected void createWalletResponseStub(String path, String body) {
        wireMockServer.stubFor(get(urlPathEqualTo(path))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withStatus(200)
                        .withBody(body)));
    }

    protected void createWalletResponseFileStub(String bodyFile) {
        createWalletResponseFileStub(WALLET_RESPONSE_PATH, 200, bodyFile);
    }

    /**
     * The verifier answers 400 with its error code in a JSON body.
     */
    protected void createWalletResponseFileStub(String path, int status, String bodyFile) {
        wireMockServer.stubFor(get(urlPathEqualTo(path))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withStatus(status)
                        .withBodyFile(bodyFile)));
    }

    /**
     * The verifier answers 404 with an empty body.
     */
    protected void createWalletResponseStub(int status) {
        createWalletResponseStub(WALLET_RESPONSE_PATH, status);
    }

    protected void createWalletResponseStub(String path, int status) {
        wireMockServer.stubFor(get(urlPathEqualTo(path))
                .willReturn(aResponse().withStatus(status)));
    }

    protected static RequestPatternBuilder walletResponseRequested() {
        return walletResponseRequested(WALLET_RESPONSE_PATH);
    }

    protected static RequestPatternBuilder walletResponseRequested(String path) {
        return getRequestedFor(urlPathEqualTo(path))
                .withHeader("Accept", equalTo("application/json"));
    }

    protected static RequestPatternBuilder eventsRequested() {
        return getRequestedFor(urlPathEqualTo(EVENTS_PATH))
                .withHeader("Accept", equalTo("application/json"));
    }

    /**
     * The body of {@code GET /ui/presentations/{transactionId}} with one PID presentation.
     */
    protected static String walletResponse(String presentation) {
        return EudiPidPresentationBuilder.json(Map.of("vp_token", Map.of(EudiPidClaims.CREDENTIAL_ID, List.of(presentation))));
    }

    /**
     * The nonce of the transaction a test has started before it resets the requests recorded by WireMock.
     */
    protected String startedTransactionNonce;

    protected static EudiPidPresentationBuilder presentation() {
        return new EudiPidPresentationBuilder();
    }

    /**
     * The nonce of the transaction that was started in the verifier at this path. It is not kept in the session.
     */
    protected String sentNonce(String initTransactionPath) {
        String body = wireMockServer.findAll(postRequestedFor(urlPathEqualTo(initTransactionPath))).get(0).getBodyAsString();
        return JsonMapper.builder().build().readTree(body).path("nonce").asString();
    }

    protected MockSessionFilter createMockSessionFilter() {
        return createMockSessionFilter(REGISTRATION_CERTIFICATE);
    }

    protected MockSessionFilter createMockSessionFilter(String registrationCertificate) {
        return MockSessionFilter.withTaraSession()
                .sessionRepository(sessionRepository)
                .authenticationTypes(of(EUDI_WALLET))
                .authenticationState(TaraAuthenticationState.INIT_AUTH_PROCESS)
                .eudiRegistrationCertificate(registrationCertificate)
                .build();
    }

    protected TaraSession getTaraSession(MockSessionFilter sessionFilter) {
        return sessionRepository.findById(sessionFilter.getSession().getId()).getAttribute(TARA_SESSION);
    }

    /**
     * Moves the start of the transaction back, as if it had been started that many seconds ago.
     */
    protected void startedSecondsAgo(MockSessionFilter sessionFilter, long seconds) {
        Session session = sessionRepository.findById(sessionFilter.getSession().getId());
        TaraSession taraSession = session.getAttribute(TARA_SESSION);
        // The test clock is fixed at the time the transaction was started.
        taraSession.setAuthFlowStartTime(taraSession.getAuthFlowStartTime().minusSeconds(seconds));
        session.setAttribute(TARA_SESSION, taraSession);
        sessionRepository.save(session);
    }

    /**
     * Polls as the wait page of the login of this session does: with the poll token the page was rendered with.
     */
    protected ValidatableResponse poll(String path, MockSessionFilter sessionFilter) {
        return poll(path, sessionFilter, getTaraSession(sessionFilter).getEudiWeb2AppPollToken());
    }

    protected ValidatableResponse poll(String path, MockSessionFilter sessionFilter, String pollToken) {
        wireMockServer.resetRequests();
        resetMockLogAppender();
        RequestSpecification request = given();
        if (pollToken != null) {
            request.queryParam("pollToken", pollToken);
        }
        return request
                .filter(sessionFilter)
                .accept("application/json")
                .when()
                .get(path)
                .then()
                .assertThat();
    }

    protected void assertLoginFailed(MockSessionFilter sessionFilter, TaraSession.EudiFlow flow, ErrorCode errorCode) {
        assertLoginFailed(sessionFilter, flow, errorCode, 0L);
    }

    protected void assertLoginFailed(MockSessionFilter sessionFilter, TaraSession.EudiFlow flow, ErrorCode errorCode,
                                     long eventDurationNanos) {
        assertStatisticsIsLoggedOnce(ERROR, loggedFor(sessionFilter), "Authentication result: EXTERNAL_TRANSACTION",
                eudiStatisticsBuilder(flow)
                        .authenticationState(EXTERNAL_TRANSACTION)
                        .errorCode(errorCode)
                        .eventDuration(eventDurationNanos)
                        .build());
        assertStatisticsIsLoggedOnce(ERROR, loggedFor(sessionFilter), "Authentication result: AUTHENTICATION_FAILED",
                eudiStatisticsBuilder(flow).authenticationState(AUTHENTICATION_FAILED).errorCode(errorCode).build());
        assertNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
    }

    protected void assertLoginWaiting(MockSessionFilter sessionFilter, TaraAuthenticationState waitingState) {
        assertNotNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session must not be invalidated");
        assertEquals(waitingState, getTaraSession(sessionFilter).getState());
        assertStatisticsIsNotLogged(loggedFor(sessionFilter));
    }

    /**
     * Matched by the flow trace id of this test's session. The test clock is fixed, so the event duration is 0.
     */
    protected static SessionStatistics eudiStatistics(TaraSession.EudiFlow flow, String idCode, ErrorCode errorCode) {
        return eudiStatisticsBuilder(flow)
                .idCode(idCode)
                .authenticationState(EXTERNAL_TRANSACTION)
                .errorCode(errorCode)
                .eventDuration(0L)
                .build();
    }

    protected static SessionStatistics.SessionStatisticsBuilder eudiStatisticsBuilder(TaraSession.EudiFlow flow) {
        return defaultStatisticsMarkerBuilder()
                .clientId("openIdDemo")
                .sector("public")
                .registryCode("10001234")
                .country("EE")
                .authenticationType(EUDI_WALLET)
                .eudiFlow(flow);
    }

    protected void assertCancelLogged(MockSessionFilter sessionFilter, TaraSession.EudiFlow flow) {
        TaraSession taraSession = getTaraSession(sessionFilter);
        assertEquals(AUTHENTICATION_CANCELED, taraSession.getState());
        assertNull(taraSession.getEudiSession());
        assertNull(taraSession.getAuthFlowEndTime());
        assertStatisticsIsLoggedOnce(INFO, loggedFor(sessionFilter), "Authentication result: AUTHENTICATION_CANCELED",
                eudiStatisticsBuilder(flow).authenticationState(AUTHENTICATION_CANCELED).build());
    }

    protected static void assertTransactionStarted(TaraSession taraSession, TaraSession.EudiFlow flow,
                                                   String transactionId) {
        assertEquals(flow, taraSession.getEudiFlowType());
        assertEquals(transactionId, taraSession.getEudiSession().getTransactionId());
        assertNotNull(taraSession.getAuthFlowStartTime());
        assertNull(taraSession.getAuthFlowEndTime());
    }

    /**
     * Neither the nonce nor the presentation is written to the log. (The personal code is,
     * as part of the statistics of a successful authentication.)
     */
    protected void assertNoSecretIsLogged(String nonce, String presentation) {
        assertNothingIsLoggedContaining(nonce);
        assertNothingIsLoggedContaining(presentation.substring(0, 40));
        assertNothingIsLoggedContaining(EudiPidPresentationBuilder.FAMILY_NAME);
        assertNothingIsLoggedContaining(EudiPidPresentationBuilder.GIVEN_NAME);
    }

    protected static Predicate<ILoggingEvent> loggedFor(MockSessionFilter sessionFilter) {
        String flowTraceId = DigestUtils.sha256Hex(sessionFilter.getSession().getId());
        return event -> flowTraceId.equals(event.getMDCPropertyMap().get(MDC_ATTRIBUTE_KEY_FLOW_TRACE_ID));
    }

}
