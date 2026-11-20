package ee.ria.taraauthserver.authentication.eudi;

import com.github.tomakehurst.wiremock.client.WireMock;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.session.MockSessionFilter;
import ee.ria.taraauthserver.session.TaraSession;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import static ch.qos.logback.classic.Level.INFO;
import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.anyRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.BIRTH_DATE;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.FAMILY_NAME;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.GIVEN_NAME;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.ID_CODE;
import static ee.ria.taraauthserver.config.properties.AuthenticationType.EUDI_WALLET;
import static ee.ria.taraauthserver.config.properties.LevelOfAssurance.HIGH;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.NATURAL_PERSON_AUTHENTICATION_COMPLETED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_CALLBACK;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;
import static ee.ria.taraauthserver.session.TaraSession.EudiFlow.WEB2APP;
import static io.restassured.RestAssured.given;
import static java.util.List.of;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.hamcrest.Matchers.stringContainsInOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;

class EudiWeb2AppControllerTest extends AbstractEudiControllerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void eudiWeb2AppInit_sessionStateIncorrect_returnsBadRequest() {
        given()
                .filter(MockSessionFilter.withTaraSession()
                        .sessionRepository(sessionRepository)
                        .authenticationTypes(of(EUDI_WALLET))
                        .authenticationState(WAITING_EUDI_CALLBACK).build())
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: Invalid authentication state: 'WAITING_EUDI_CALLBACK', expected one of: [INIT_AUTH_PROCESS]");
        wireMockServer.verify(0, anyRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH)));
    }

    @Test
    void eudiWeb2AppInit_eudiWalletNotAllowed_returnsBadRequest() {
        given()
                .filter(MockSessionFilter.withTaraSession()
                        .sessionRepository(sessionRepository)
                        .authenticationTypes(of())
                        .authenticationState(INIT_AUTH_PROCESS).build())
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo("Ebakorrektne päring."))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: EUDI wallet authentication method is not allowed");
        wireMockServer.verify(0, anyRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH)));
    }

    @Test
    void eudiWeb2AppInit_transactionStarted_rendersWalletLink() throws Exception {
        createInitTransactionStub();
        MockSessionFilter sessionFilter = createMockSessionFilter();

        String pageHtml = startWeb2AppAuthentication(sessionFilter)
                .body(containsString("id=\"eudiWeb2AppLink\""))
                .body(containsString("href=\"" + AUTHORIZATION_REQUEST_URI.replace("&", "&amp;") + "\""))
                .body(containsString("action=\"/auth/eudi/web2app/cancel\""))
                // eudi-web2app-poll.js shows its errors with eudi-error.js, so that one runs first.
                .body(stringContainsInOrder("/scripts/eudi-error.js", "/scripts/eudi-web2app-poll.js"))
                .body(not(containsString("/scripts/eudi-dc-api.js")))
                .body(not(containsString("eudiDcApi")))
                .body(not(containsString(TRANSACTION_ID)))
                .extract().body().asString();

        TaraSession taraSession = getTaraSession(sessionFilter);
        assertEquals(WAITING_EUDI_CALLBACK, taraSession.getState());
        assertTransactionStarted(taraSession, WEB2APP, TRANSACTION_ID);
        // base64url of 32 random bytes, which the page sends with its polls
        assertEquals(43, taraSession.getEudiWeb2AppPollToken().length());
        assertThat(pageHtml, containsString("data-poll-token=\"" + taraSession.getEudiWeb2AppPollToken() + "\""));
        String nonce = sentNonce(INIT_TRANSACTION_PATH);
        // base64url of 32 random bytes
        assertEquals(43, nonce.length());

        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .withHeader("Content-Type", WireMock.equalTo("application/json"))
                .withHeader("Accept", WireMock.equalTo("application/json"))
                .withRequestBody(equalToJson("""
                        {
                          "dcql_query": {
                            "credentials": [{
                              "id": "pid",
                              "format": "mso_mdoc",
                              "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
                              "claims": [
                                {"path": ["eu.europa.ec.eudi.pid.1", "family_name"]},
                                {"path": ["eu.europa.ec.eudi.pid.1", "given_name"]},
                                {"path": ["eu.europa.ec.eudi.pid.1", "birth_date"]},
                                {"path": ["eu.europa.ec.eudi.pid.1", "personal_administrative_number"]},
                                {"path": ["eu.europa.ec.eudi.pid.1", "issuing_country"]}
                              ]
                            }]
                          },
                          "nonce": "%s",
                          "response_mode": "direct_post.jwt",
                          "jar_mode": "by_reference",
                          "request_uri_method": "get",
                          "profile": "haip",
                          "authorization_request_scheme": "openid4vp",
                          "registration_certificate": "%s",
                          "wallet_response_redirect_uri_template": "%s"
                        }""".formatted(nonce, REGISTRATION_CERTIFICATE, EXPECTED_REDIRECT_URI_TEMPLATE))));
        // Trust anchors sent with a transaction would replace the verifier's trust validator.
        assertTrue(JSON.readTree(wireMockServer.findAll(postRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH)))
                .get(0).getBodyAsString()).path("issuer_chain").isMissingNode());
        assertInfoIsLogged("Started EUDI wallet WEB2APP transaction " + TRANSACTION_ID + " for client openIdDemo");
        assertNothingIsLoggedContaining(nonce);
    }

    @Test
    void eudiWeb2AppInit_verifierUnavailable_returnsReportableInternalError() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH)).willReturn(aResponse().withStatus(503)));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier request POST https://localhost:9877/ui/presentations/v2 failed: 503");
        assertEquals(null, sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
    }

    @Test
    void eudiWeb2AppInit_clientWithoutRegistrationCertificate_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = createMockSessionFilter(null);

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(CLIENT_NOT_REGISTERED_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("User exception: Client openIdDemo has no EUDI wallet registration certificate");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
    }

    @Test
    void eudiWeb2AppInit_blankRegistrationCertificate_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = createMockSessionFilter(" ");

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(CLIENT_NOT_REGISTERED_MESSAGE));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiWeb2AppInit_verifierRefusesRegistrationCertificate_returnsClientNotRegistered() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"InvalidRegistrationCertificate\"}")));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(CLIENT_NOT_REGISTERED_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("User exception: EUDI verifier refused the registration certificate of the client: "
                + "InvalidRegistrationCertificate");
    }

    @Test
    void eudiWeb2AppInit_verifierRejectsTransaction_logsErrorCodeOnly() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"HaipNotSupported.ClientIdPrefixX509HashMustBeUsed\"}")));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE));

        assertErrorIsLogged("Service not available: EUDI verifier request POST https://localhost:9877/ui/presentations/v2 "
                + "failed: 400, error HaipNotSupported.ClientIdPrefixX509HashMustBeUsed");
    }

    @Test
    void eudiWeb2AppInit_verifierAnswersWithStackTrace_stackTraceNotInErrorMessage() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"timestamp\":\"2025-01-01T00:00:00.000+00:00\",\"path\":\"/ui/presentations/v2\","
                                + "\"status\":400,\"error\":\"Bad Request\",\"requestId\":\"1a2b3c4d\","
                                + "\"trace\":\"org.springframework.web.server.ServerWebInputException: 400 BAD_REQUEST\"}")));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(502);

        // The body, stack trace included, is logged by RestTemplateErrorLogger only.
        assertErrorIsLogged("EUDI_VERIFIER response: 400",
                "Service not available: EUDI verifier request POST https://localhost:9877/ui/presentations/v2 "
                        + "failed: 400, error Bad Request");
    }

    @Test
    void eudiWeb2AppInit_responseWithoutAuthorizationRequestUri_returnsInternalError() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"transaction_id\":\"" + TRANSACTION_ID + "\",\"client_id\":\"" + VERIFIER_CLIENT_ID + "\"}")));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE));

        assertErrorIsLogged("Service not available: EUDI verifier response to POST https://localhost:9877/ui/presentations/v2 "
                + "lacks transaction_id, client_id or authorization_request_uri");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://wallet.example.com/?request_uri=x",
            "openid4vp:?request_uri=x",
            "openid4vpx://?request_uri=x",
            "javascript://%0aalert(1)"})
    void eudiWeb2AppInit_authorizationRequestUriOfOtherScheme_returnsInternalErrorWithoutLink(String authorizationRequestUri) {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody(JSON.writeValueAsString(Map.of(
                                "transaction_id", TRANSACTION_ID,
                                "client_id", VERIFIER_CLIENT_ID,
                                "authorization_request_uri", authorizationRequestUri)))));
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE))
                .body(not(containsString("eudiWeb2AppLink")));

        assertErrorIsLogged("Service not available: EUDI verifier transaction " + TRANSACTION_ID
                + " authorization request URI does not start with openid4vp://");
        assertNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
    }

    @Test
    void eudiWeb2AppInit_authorizationRequestUriSchemeInOtherCase_rendersWalletLink() {
        // URI schemes are case-insensitive.
        String authorizationRequestUri = AUTHORIZATION_REQUEST_URI.replaceFirst("^openid4vp", "OpenID4VP");
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody(JSON.writeValueAsString(Map.of(
                                "transaction_id", TRANSACTION_ID,
                                "client_id", VERIFIER_CLIENT_ID,
                                "authorization_request_uri", authorizationRequestUri)))));

        startWeb2AppAuthentication(createMockSessionFilter())
                .body(containsString("href=\"" + authorizationRequestUri.replace("&", "&amp;") + "\""));
    }

    @Test
    void eudiCallback_walletResponseForResponseCode_authenticationSucceedsAndContinuesToAccept() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        String presentation = presentation().build();
        createWalletResponseStub(walletResponse(presentation));
        String nonce = startedTransactionNonce;

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(200)
                .header("Referrer-Policy", "no-referrer")
                .body(containsString("<form id=\"authenticationRedirectForm\" method=\"post\" action=\"/auth/accept\">"))
                .body(containsString("name=\"_csrf\""))
                .body(containsString("/scripts/form-redirect.js"));

        TaraSession taraSession = getTaraSession(sessionFilter);
        assertEquals(NATURAL_PERSON_AUTHENTICATION_COMPLETED, taraSession.getState());
        // The transaction id is not kept once the login is completed.
        assertNull(taraSession.getEudiSession());
        TaraSession.EudiAuthenticationResult result =
                (TaraSession.EudiAuthenticationResult) taraSession.getAuthenticationResult();
        assertEquals(ID_CODE, result.getIdCode());
        assertEquals("EE", result.getCountry());
        assertEquals(GIVEN_NAME, result.getFirstName());
        assertEquals(FAMILY_NAME, result.getLastName());
        assertEquals(LocalDate.parse(BIRTH_DATE), result.getDateOfBirth());
        assertEquals("EE" + ID_CODE, result.getSubject());
        assertEquals(EUDI_WALLET, result.getAmr());
        assertEquals(HIGH, result.getAcr());

        // Read once, always with the response code the browser delivered.
        wireMockServer.verify(1, walletResponseRequested()
                .withQueryParam("response_code", WireMock.equalTo(RESPONSE_CODE)));
        assertInfoIsLogged("EUDI wallet WEB2APP transaction " + TRANSACTION_ID + " completed");
        assertStatisticsIsLoggedOnce(INFO, loggedFor(sessionFilter), "Authentication result: EXTERNAL_TRANSACTION",
                eudiStatistics(WEB2APP, ID_CODE, null));
        assertNoSecretIsLogged(nonce, presentation);
        assertNothingIsLoggedContaining(RESPONSE_CODE);
    }

    @Test
    void eudiCallback_walletPresentsForeignPid_subjectCarriesIssuingCountry() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation()
                .element("personal_administrative_number", "010171-10000")
                .element("issuing_country", "LV")
                .build()));

        callback(sessionFilter, RESPONSE_CODE).statusCode(200);

        TaraSession.EudiAuthenticationResult result =
                (TaraSession.EudiAuthenticationResult) getTaraSession(sessionFilter).getAuthenticationResult();
        assertEquals("010171-10000", result.getIdCode());
        assertEquals("LV", result.getCountry());
        assertEquals("LV010171-10000", result.getSubject());
    }

    @Test
    void eudiCallback_responseCodeMissing_failsWithoutReadingWalletResponse() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();

        callback(sessionFilter, null)
                .statusCode(400)
                .body("message", equalTo(CALLBACK_INVALID_MESSAGE))
                .body("reportable", equalTo(false));

        // The verifier would return the wallet response without a response code.
        wireMockServer.verify(0, walletResponseRequested());
        assertErrorIsLogged("User exception: EUDI wallet callback response code is missing or malformed");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_CALLBACK_INVALID);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "not-a-response-code", "3c2b1a09-5555-4666-8777-88889999000",
            "3c2b1a09-5555-4666-8777-888899990000&response_code=x"})
    void eudiCallback_responseCodeMalformed_failsWithoutReadingWalletResponse(String responseCode) {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();

        callback(sessionFilter, responseCode)
                .statusCode(400)
                .body("message", equalTo(CALLBACK_INVALID_MESSAGE));

        wireMockServer.verify(0, walletResponseRequested());
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_CALLBACK_INVALID);
    }

    @ParameterizedTest
    @ValueSource(strings = {"InvalidResponseCode", "PresentationNotSubmitted"})
    void eudiCallback_verifierHasNoWalletResponseForCode_failsWithCallbackInvalid(String error) {
        // Wrong response code, wallet response not accepted, or transaction expired.
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseFileStub(WALLET_RESPONSE_PATH, 400, error.equals("InvalidResponseCode")
                ? "mock_responses/eudi/wallet_response_invalid_response_code.json"
                : "mock_responses/eudi/wallet_response_not_submitted.json");

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(CALLBACK_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: EUDI verifier returned no wallet response for the callback of transaction "
                + TRANSACTION_ID + ": " + error);
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_CALLBACK_INVALID);
    }

    @Test
    void eudiCallback_verifierAnswers400WithoutErrorCode_returnsInternalError() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(400);

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE));

        assertErrorIsLogged("Service not available: EUDI verifier returned no wallet response for the callback of "
                + "transaction " + TRANSACTION_ID + ": no error code");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiCallback_verifierDoesNotKnowTransaction_returnsReportableInternalError() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(404);

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier does not know transaction " + TRANSACTION_ID);
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiCallback_verifierUnavailable_returnsReportableInternalError() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(500);

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(502)
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier request GET https://localhost:9877/ui/presentations/"
                + TRANSACTION_ID + " failed: 500");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiCallback_userDeclinedInWallet_returnsUserCancel() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        String nonce = startedTransactionNonce;
        createWalletResponseFileStub("mock_responses/eudi/wallet_response_access_denied.json");

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(USER_CANCEL_MESSAGE))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: Wallet answered transaction " + TRANSACTION_ID + " with error access_denied");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_USER_CANCEL);
        // The invalidated session is logged as JSON; the transaction id and the nonce are not part of it.
        assertWarningIsLogged("Session has been invalidated");
        assertNothingIsLoggedContaining(nonce);
    }

    @Test
    void eudiCallback_walletAnsweredWithOtherError_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseFileStub("mock_responses/eudi/wallet_response_invalid_request.json");

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE));

        assertErrorIsLogged("User exception: Wallet answered transaction " + TRANSACTION_ID + " with error invalid_request");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @Test
    void eudiCallback_credentialOfOtherType_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation().docType("org.iso.18013.5.1.mDL").build()));

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: Presented credential is not a PID, its docType is \"org.iso.18013.5.1.mDL\"");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @Test
    void eudiCallback_twoPresentationsOfPid_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        String presentation = presentation().build();
        createWalletResponseStub(EudiPidPresentationBuilder.json(
                Map.of("vp_token", Map.of("pid", List.of(presentation, presentation)))));

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE));

        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"personal_administrative_number", "issuing_country", "given_name", "family_name", "birth_date"})
    void eudiCallback_mandatoryPidClaimNotPresented_returnsPresentationRejected(String claim) {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation().withoutElement(claim).build()));

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE));

        assertErrorIsLogged("User exception: Presented PID is missing mandatory claim \"" + claim + "\"");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @Test
    void eudiCallback_presentationTimeoutPassed_failsWithoutReadingWalletResponse() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        startedSecondsAgo(sessionFilter, 31);

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(TIMEOUT_MESSAGE))
                .body("reportable", equalTo(false));

        wireMockServer.verify(0, walletResponseRequested());
        assertErrorIsLogged("User exception: EUDI wallet transaction " + TRANSACTION_ID
                + " was not completed within 30 seconds");
    }

    @Test
    void eudiCallback_noTaraSession_returnsSessionNotFound() {
        given()
                .when()
                .queryParam("response_code", RESPONSE_CODE)
                .get("/auth/eudi/web2app/callback")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", startsWith("Käesolev leht on avanenud teises veebibrauseris"))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: Session not found on EUDI wallet callback");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiCallback_loginNotWaitingForCallback_returnsBadRequest() {
        MockSessionFilter sessionFilter = createMockSessionFilter();

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: Invalid authentication state: 'INIT_AUTH_PROCESS', "
                + "expected one of: [WAITING_EUDI_CALLBACK]");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiCallback_dcApiLogin_returnsBadRequest() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: Invalid authentication state: 'WAITING_EUDI_DC_API_RESPONSE', "
                + "expected one of: [WAITING_EUDI_CALLBACK]");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiCallback_replayedAfterSuccess_returnsBadRequest() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation().build()));
        callback(sessionFilter, RESPONSE_CODE).statusCode(200);

        callback(sessionFilter, RESPONSE_CODE)
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: Invalid authentication state: 'NATURAL_PERSON_AUTHENTICATION_COMPLETED', "
                + "expected one of: [WAITING_EUDI_CALLBACK]");
        wireMockServer.verify(1, walletResponseRequested());
    }

    @Test
    void eudiWeb2AppCancel_waitingForCallback_redirectsToAuthInit() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/cancel")
                .then()
                .assertThat()
                .statusCode(302)
                .header("Location", equalTo("/auth/init?login_challenge=abcdefg098AAdsCC"));

        assertCancelLogged(sessionFilter, WEB2APP);
        // The verifier has no API to cancel a transaction; it expires there.
        wireMockServer.verify(0, anyRequestedFor(urlPathEqualTo(WALLET_RESPONSE_PATH)));
    }

    @Test
    void eudiWeb2AppCancel_loginNotWaitingForCallback_returnsBadRequest() {
        MockSessionFilter sessionFilter = createMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/cancel")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "mock_responses/eudi/events_transaction_initialized.json",
            "mock_responses/eudi/events_request_object_retrieved.json",
            "mock_responses/eudi/events_wallet_response_posted.json",
            "mock_responses/eudi/events_wallet_response_posted_after_failure.json"})
    void eudiWeb2AppPoll_noFailure_returnsPending(String eventsFile) {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createEventsStub(eventsFile);

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(200)
                .body("status", equalTo("PENDING"));

        assertLoginWaiting(sessionFilter, WAITING_EUDI_CALLBACK);
        wireMockServer.verify(1, eventsRequested());
        // Only the callback, which carries the response code, reads the wallet response.
        wireMockServer.verify(0, walletResponseRequested());
    }

    @Test
    void eudiWeb2AppPoll_verifierRejectedWalletResponse_failsWithPresentationRejected() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createEventsStub("mock_responses/eudi/events_wallet_failed_to_post_response.json");

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE))
                .body("reportable", equalTo(false));

        assertErrorIsLogged("User exception: EUDI verifier rejected the wallet response of transaction "
                + TRANSACTION_ID + ": vp_token is not valid [InvalidDeviceSignature]");
        // Only the summary and the error codes of the verifier's cause are logged, not its descriptions.
        assertNothingIsLoggedContaining("Document at index");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_PRESENTATION_REJECTED);
        // The rejected presentation in the event is never logged.
        assertNothingIsLoggedContaining("o2d2ZXJzaW9uYzEuMGlkb2N1bWVudHOBomdkb2NU");
    }

    @Test
    void eudiWeb2AppPoll_transactionExpiredInVerifier_failsWithTimeout() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createEventsStub("mock_responses/eudi/events_presentation_expired.json");

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(400)
                .body("message", equalTo(TIMEOUT_MESSAGE));

        assertErrorIsLogged("User exception: EUDI verifier transaction " + TRANSACTION_ID + " expired");
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_TIMEOUT);
    }

    @Test
    void eudiWeb2AppPoll_presentationTimeoutPassed_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        startedSecondsAgo(sessionFilter, 31);

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(400)
                .body("message", equalTo(TIMEOUT_MESSAGE));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_TIMEOUT, 31_000_000_000L);
    }

    @Test
    void eudiWeb2AppPoll_verifierUnavailable_staysPending() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createEventsStub(503);

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(200)
                .body("status", equalTo("PENDING"));

        assertWarningIsLogged("EUDI verifier transaction " + TRANSACTION_ID + " status poll failed: "
                + "EUDI verifier request GET https://localhost:9877/ui/presentations/" + TRANSACTION_ID
                + "/events failed: 503");
        assertLoginWaiting(sessionFilter, WAITING_EUDI_CALLBACK);
    }

    @Test
    void eudiWeb2AppPoll_verifierDoesNotKnowTransaction_returnsInternalError() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createEventsStub(404);

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier does not know transaction " + TRANSACTION_ID);
        assertLoginFailed(sessionFilter, WEB2APP, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiWeb2AppPoll_loginCompletedByCallback_returnsCompletedWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation().build()));
        callback(sessionFilter, RESPONSE_CODE).statusCode(200);

        poll("/auth/eudi/web2app/poll", sessionFilter)
                .statusCode(200)
                .body("status", equalTo("COMPLETED"));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiWeb2AppPoll_noTaraSession_returnsEnded() {
        given()
                .accept("application/json")
                .when()
                .get("/auth/eudi/web2app/poll")
                .then()
                .assertThat()
                .statusCode(200)
                .body("status", equalTo("ENDED"));
    }

    @Test
    void eudiWeb2AppPoll_pageOfEarlierLoginPollsNewLogin_returnsEndedAndLeavesNewLoginAsItIs() {
        String earlierPollToken = getTaraSession(startWeb2AppAuthentication()).getEudiWeb2AppPollToken();
        // A login started later in another tab of the same browser has replaced the session of the cookie.
        MockSessionFilter newLoginSessionFilter = createMockSessionFilter();

        poll("/auth/eudi/web2app/poll", newLoginSessionFilter, earlierPollToken)
                .statusCode(200)
                .body("status", equalTo("ENDED"));

        assertLoginWaiting(newLoginSessionFilter, INIT_AUTH_PROCESS);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiWeb2AppPoll_pageOfEarlierLoginPollsNewWeb2AppLogin_returnsEndedWithoutCallingVerifier() {
        String earlierPollToken = getTaraSession(startWeb2AppAuthentication()).getEudiWeb2AppPollToken();
        MockSessionFilter newLoginSessionFilter = startWeb2AppAuthentication();
        assertNotEquals(earlierPollToken, getTaraSession(newLoginSessionFilter).getEudiWeb2AppPollToken());

        poll("/auth/eudi/web2app/poll", newLoginSessionFilter, earlierPollToken)
                .statusCode(200)
                .body("status", equalTo("ENDED"));

        assertLoginWaiting(newLoginSessionFilter, WAITING_EUDI_CALLBACK);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiWeb2AppPoll_pageOfEarlierLoginPollsCompletedNewLogin_returnsEnded() {
        String earlierPollToken = getTaraSession(startWeb2AppAuthentication()).getEudiWeb2AppPollToken();
        MockSessionFilter newLoginSessionFilter = startWeb2AppAuthentication();
        createWalletResponseStub(walletResponse(presentation().build()));
        callback(newLoginSessionFilter, RESPONSE_CODE).statusCode(200);

        poll("/auth/eudi/web2app/poll", newLoginSessionFilter, earlierPollToken)
                .statusCode(200)
                .body("status", equalTo("ENDED"));

        assertEquals(NATURAL_PERSON_AUTHENTICATION_COMPLETED, getTaraSession(newLoginSessionFilter).getState());
    }

    @Test
    void eudiWeb2AppPoll_pollTokenMissing_returnsEndedAndLeavesLoginWaiting() {
        MockSessionFilter sessionFilter = startWeb2AppAuthentication();

        poll("/auth/eudi/web2app/poll", sessionFilter, null)
                .statusCode(200)
                .body("status", equalTo("ENDED"));

        assertLoginWaiting(sessionFilter, WAITING_EUDI_CALLBACK);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiWeb2AppPoll_dcApiLogin_returnsEndedAndLeavesLoginWaiting() {
        String web2AppPollToken = getTaraSession(startWeb2AppAuthentication()).getEudiWeb2AppPollToken();
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        poll("/auth/eudi/web2app/poll", sessionFilter, web2AppPollToken)
                .statusCode(200)
                .body("status", equalTo("ENDED"));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginWaiting(sessionFilter, WAITING_EUDI_DC_API_RESPONSE);
    }

    @Test
    void eudiWeb2AppCancel_dcApiLogin_returnsBadRequest() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/cancel")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));
    }

    private MockSessionFilter startDcApiAuthentication() {
        createInitDcApiTransactionStub();
        MockSessionFilter sessionFilter = createMockSessionFilter();
        given().filter(sessionFilter).when().post("/auth/eudi/dc-api/init").then().assertThat().statusCode(200);
        wireMockServer.resetRequests();
        return sessionFilter;
    }

    private MockSessionFilter startWeb2AppAuthentication() {
        createInitTransactionStub();
        MockSessionFilter sessionFilter = createMockSessionFilter();
        startWeb2AppAuthentication(sessionFilter);
        startedTransactionNonce = sentNonce(INIT_TRANSACTION_PATH);
        wireMockServer.resetRequests();
        return sessionFilter;
    }

    private ValidatableResponse startWeb2AppAuthentication(MockSessionFilter sessionFilter) {
        return given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/web2app/init")
                .then()
                .assertThat()
                .statusCode(200);
    }

    private ValidatableResponse callback(MockSessionFilter sessionFilter, String responseCode) {
        var request = given().filter(sessionFilter);
        if (responseCode != null) {
            request.queryParam("response_code", responseCode);
        }
        return request
                .when()
                .get("/auth/eudi/web2app/callback")
                .then()
                .assertThat();
    }

}
