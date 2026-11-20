package ee.ria.taraauthserver.authentication.eudi;

import com.github.tomakehurst.wiremock.client.WireMock;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.session.MockSessionFilter;
import ee.ria.taraauthserver.session.TaraSession;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import java.io.File;
import java.time.LocalDate;

import static ch.qos.logback.classic.Level.ERROR;
import static ch.qos.logback.classic.Level.INFO;
import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.absent;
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
import static ee.ria.taraauthserver.session.TaraAuthenticationState.AUTHENTICATION_FAILED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.NATURAL_PERSON_AUTHENTICATION_COMPLETED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;
import static ee.ria.taraauthserver.session.TaraSession.EudiFlow.DC_API;
import static io.restassured.RestAssured.given;
import static java.util.List.of;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.stringContainsInOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class EudiDcApiControllerTest extends AbstractEudiControllerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    /**
     * {@code request} of mock_responses/eudi/init_dc_api_transaction_response.json.
     */
    private static final String DC_API_REQUEST = JSON.readTree(
                    new File("src/test/resources/__files/mock_responses/eudi/init_dc_api_transaction_response.json"))
            .path("request").asString();
    /**
     * What a wallet returns through the Digital Credentials API: a JWE in compact serialization, here with an empty
     * encrypted key as ECDH-ES produces it. The verifier is mocked, so its content does not matter.
     */
    private static final String JWE = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSIsImtpZCI6IjViM2U4YjRjIn0"
            + "..aXYtb2YtdGhlLXJlc3BvbnNl.ZW5jcnlwdGVkLXdhbGxldC1yZXNwb25zZQ.dGFnLW9mLXRoZS1yZXNwb25zZQ";

    @Test
    void eudiDcApiInit_transactionStarted_rendersSignedRequestOnly() {
        createInitDcApiTransactionStub();
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();

        startDcApiAuthentication(sessionFilter)
                .body(containsString("id=\"eudiDcApi\""))
                .body(containsString("data-request=\"" + DC_API_REQUEST + "\""))
                .body(containsString("id=\"eudiDcApiButton\""))
                .body(containsString("action=\"/auth/eudi/dc-api/cancel\""))
                // eudi-dc-api.js shows its errors with eudi-error.js, so that one runs first.
                .body(stringContainsInOrder("/scripts/eudi-error.js", "/scripts/eudi-dc-api.js"))
                .body(not(containsString("/scripts/eudi-web2app-poll.js")))
                .body(not(containsString("eudiWeb2AppLink")))
                .body(not(containsString("openid4vp://")))
                .body(not(containsString(DC_API_TRANSACTION_ID)));

        TaraSession taraSession = getTaraSession(sessionFilter);
        assertEquals(WAITING_EUDI_DC_API_RESPONSE, taraSession.getState());
        assertTransactionStarted(taraSession, DC_API, DC_API_TRANSACTION_ID);
        String nonce = sentNonce(INIT_DC_API_TRANSACTION_PATH);
        // base64url of 32 random bytes
        assertEquals(43, nonce.length());

        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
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
                          "origin": "%s",
                          "expected_origins": ["%s"],
                          "registration_certificate": "%s"
                        }""".formatted(nonce, SITE_ORIGIN, SITE_ORIGIN, REGISTRATION_CERTIFICATE))));
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH)));
        assertInfoIsLogged("Started EUDI wallet DC_API transaction " + DC_API_TRANSACTION_ID
                + " for client openIdDemo");
        assertNothingIsLoggedContaining(nonce);
    }

    @Test
    void eudiDcApiInit_eudiWalletNotAllowed_returnsBadRequest() {
        given()
                .filter(MockSessionFilter.withTaraSession()
                        .sessionRepository(sessionRepository)
                        .authenticationTypes(of())
                        .authenticationState(INIT_AUTH_PROCESS)
                        .eudiRegistrationCertificate(REGISTRATION_CERTIFICATE).build())
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo("Ebakorrektne päring."));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiInit_clientWithoutRegistrationCertificate_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = createMockSessionFilter(null);

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(CLIENT_NOT_REGISTERED_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("User exception: Client openIdDemo has no EUDI wallet registration certificate");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiInit_verifierRefusesRegistrationCertificate_returnsClientNotRegistered() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"InvalidRegistrationCertificate\"}")));
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(CLIENT_NOT_REGISTERED_MESSAGE));

        assertErrorIsLogged("User exception: EUDI verifier refused the registration certificate of the client: "
                + "InvalidRegistrationCertificate");
    }

    @Test
    void eudiDcApiInit_verifierRejectsTransaction_returnsReportableInternalError() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"HaipNotSupported.ClientIdPrefixX509HashMustBeUsed\"}")));
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE))
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier request POST https://localhost:9877/ui/presentations/"
                + "dc-api failed: 400, error HaipNotSupported.ClientIdPrefixX509HashMustBeUsed");
        assertNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
    }

    @Test
    void eudiDcApiInit_responseWithoutSignedRequest_returnsInternalError() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"transaction_id\":\"" + DC_API_TRANSACTION_ID + "\"}")));
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE));

        assertErrorIsLogged("Service not available: EUDI verifier response to POST https://localhost:9877/ui/presentations/"
                + "dc-api lacks transaction_id or a signed request");
    }

    @Test
    void eudiDcApiResponse_verifierAcceptsResponse_authenticationSucceeds() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        createSubmissionStub();
        String presentation = presentation().build();
        createWalletResponseStub(DC_API_WALLET_RESPONSE_PATH, walletResponse(presentation));
        String nonce = startedTransactionNonce;

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(204);

        TaraSession taraSession = getTaraSession(sessionFilter);
        assertEquals(NATURAL_PERSON_AUTHENTICATION_COMPLETED, taraSession.getState());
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

        // The encrypted response is handed to the verifier as the form field "response".
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(DC_API_RESPONSE_PATH))
                .withHeader("Content-Type", WireMock.containing("application/x-www-form-urlencoded"))
                .withHeader("Accept", WireMock.equalTo("application/json"))
                .withFormParam("response", WireMock.equalTo(JWE)));
        // A transaction of this flow has no response code.
        wireMockServer.verify(1, walletResponseRequested(DC_API_WALLET_RESPONSE_PATH)
                .withQueryParam("response_code", absent()));
        assertInfoIsLogged("EUDI wallet DC_API transaction " + DC_API_TRANSACTION_ID + " completed");
        assertStatisticsIsLoggedOnce(INFO, loggedFor(sessionFilter), "Authentication result: EXTERNAL_TRANSACTION",
                eudiStatistics(DC_API, ID_CODE, null));
        assertNoSecretIsLogged(nonce, presentation);
        assertNothingIsLoggedContaining("ZW5jcnlwdGVkLXdhbGxldC1yZXNwb25zZQ");
    }

    @Test
    void eudiDcApiResponse_credentialOfOtherType_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        createSubmissionStub();
        createWalletResponseStub(DC_API_WALLET_RESPONSE_PATH,
                walletResponse(presentation().docType("org.iso.18013.5.1.mDL").build()));

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE))
                .body("reportable", equalTo(false));

        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @ParameterizedTest
    @CsvSource(quoteCharacter = '"', value = {
            "dc_api_submission_invalid_vp_token.json, InvalidVpToken (DeviceResponse contains invalid documents [InvalidDeviceSignature]), EUDI_PRESENTATION_REJECTED, 400",
            "dc_api_submission_missing_vp_token.json, MissingVpToken (Expected 'vp_token' to be posted by wallet but was not.), EUDI_PRESENTATION_REJECTED, 400",
            "dc_api_submission_required_credential_set_not_satisfied.json, RequiredCredentialSetNotSatisfied (One or more of the required clauses of the DCQL presentation query was not answered.), EUDI_PRESENTATION_REJECTED, 400",
            "dc_api_submission_invalid_encrypted_response.json, InvalidEncryptedResponse (Invalid serialized unsecured/JWS/JWE object), EUDI_CALLBACK_INVALID, 400",
            "dc_api_submission_unexpected_response_mode.json, UnexpectedResponseMode (Wallet expected to respond with DcApiJwt but responded with DcApi), EUDI_CALLBACK_INVALID, 400",
            "dc_api_submission_presentation_not_in_expected_state.json, PresentationNotInExpectedState (The referenced presentation transaction is not in state to accept wallet response.), EUDI_CALLBACK_INVALID, 400",
            "dc_api_submission_presentation_not_found.json, PresentationNotFound (The referenced presentation transaction does not exist or has expired.), EUDI_INTERNAL_ERROR, 502"})
    void eudiDcApiResponse_verifierRejectsResponse_failsWithMappedError(String bodyFile, String loggedRejection,
                                                                        ErrorCode errorCode, int status) {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBodyFile("mock_responses/eudi/" + bodyFile)));

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(status);

        // The response with its body is logged by RestTemplateErrorLogger; the exception message carries only the
        // error code and a summary of the description.
        assertErrorIsLogged("EUDI_VERIFIER response: 400",
                (status == 400 ? "User exception: " : "Service not available: ")
                        + "EUDI verifier rejected the Digital Credentials API response of transaction "
                        + DC_API_TRANSACTION_ID + ": " + loggedRejection);
        wireMockServer.verify(0, walletResponseRequested(DC_API_WALLET_RESPONSE_PATH));
        assertLoginFailed(sessionFilter, DC_API, errorCode);
    }

    @Test
    void eudiDcApiResponse_verifierUnavailable_returnsReportableInternalError() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH)).willReturn(aResponse().withStatus(503)));

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(502)
                .body("reportable", equalTo(true));

        assertErrorIsLogged("Service not available: EUDI verifier request POST https://localhost:9877/ui/presentations/"
                + DC_API_TRANSACTION_ID + "/dc-api failed: 503");
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiDcApiResponse_acceptedButWalletResponseNotReturned_returnsInternalError() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        createSubmissionStub();
        createWalletResponseFileStub(DC_API_WALLET_RESPONSE_PATH, 400, "mock_responses/eudi/wallet_response_not_submitted.json");

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(502)
                .body("message", equalTo(INTERNAL_ERROR_MESSAGE));

        assertErrorIsLogged("Service not available: EUDI verifier returned no wallet response for the accepted Digital "
                + "Credentials API response of transaction " + DC_API_TRANSACTION_ID + ": PresentationNotSubmitted");
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_INTERNAL_ERROR);
    }

    @Test
    void eudiDcApiResponse_encryptedResponseCarriesAccessDenied_returnsUserCancel() {
        // The verifier decrypts the response and stores an error the wallet put inside it as the wallet response.
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        String nonce = startedTransactionNonce;
        createSubmissionStub();
        createWalletResponseFileStub(DC_API_WALLET_RESPONSE_PATH, 200, "mock_responses/eudi/wallet_response_access_denied.json");

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(USER_CANCEL_MESSAGE));

        assertErrorIsLogged("User exception: Wallet answered transaction " + DC_API_TRANSACTION_ID
                + " with error access_denied");
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(DC_API_RESPONSE_PATH)));
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_USER_CANCEL);
        // The invalidated session is logged as JSON; the transaction id and the nonce are not part of it.
        assertWarningIsLogged("Session has been invalidated");
        assertNothingIsLoggedContaining(nonce);
    }

    @Test
    void eudiDcApiResponse_encryptedResponseCarriesOtherError_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        createSubmissionStub();
        createWalletResponseFileStub(DC_API_WALLET_RESPONSE_PATH, 200, "mock_responses/eudi/wallet_response_invalid_request.json");

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE));

        assertErrorIsLogged("User exception: Wallet answered transaction " + DC_API_TRANSACTION_ID
                + " with error invalid_request");
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{}",
            "{\"response\":\" \"}",
            "{\"response\":\"" + JWE + "\",\"error\":\"access_denied\"}",
            "{\"response\":\"not-a-jwe\"}",
            "{\"response\":\"a.b.c\"}",
            "{\"response\":\"a.b.c.d.e%2F\"}"})
    void eudiDcApiResponse_bodyNotAResponse_failsWithoutCallingVerifier(String body) {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        dcApiResponse(sessionFilter, body)
                .statusCode(400)
                .body("message", equalTo(CALLBACK_INVALID_MESSAGE))
                .body("reportable", equalTo(false));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_CALLBACK_INVALID);
    }

    @Test
    void eudiDcApiResponse_responseTooLong_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "A".repeat(200_000) + "\"}")
                .statusCode(400)
                .body("message", equalTo(CALLBACK_INVALID_MESSAGE));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiResponse_walletDeclined_returnsUserCancelWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        dcApiResponse(sessionFilter, "{\"error\":\"access_denied\"}")
                .statusCode(400)
                .body("message", equalTo(USER_CANCEL_MESSAGE));

        assertErrorIsLogged("User exception: Wallet answered transaction " + DC_API_TRANSACTION_ID
                + " with error access_denied");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_USER_CANCEL);
    }

    @Test
    void eudiDcApiResponse_walletAnsweredWithOtherError_returnsPresentationRejected() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        dcApiResponse(sessionFilter, "{\"error\":\"invalid_request\"}")
                .statusCode(400)
                .body("message", equalTo(PRESENTATION_REJECTED_MESSAGE));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_PRESENTATION_REJECTED);
    }

    @Test
    void eudiDcApiResponse_presentationTimeoutPassed_failsWithoutCallingVerifier() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        startedSecondsAgo(sessionFilter, 31);

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(TIMEOUT_MESSAGE));

        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
        assertLoginFailed(sessionFilter, DC_API, ErrorCode.EUDI_TIMEOUT, 31_000_000_000L);
    }

    @Test
    void eudiDcApiResponse_withoutCsrfToken_isRejectedAndLoginKeepsWaiting() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        given()
                .sessionId(sessionFilter.getSession().getId())
                .contentType("application/json")
                .accept("application/json")
                .body("{\"response\":\"" + JWE + "\"}")
                .when()
                .post("/auth/eudi/dc-api/response")
                .then()
                .assertThat()
                .statusCode(403);

        assertErrorIsLogged("Access denied: Invalid CSRF token.");
        assertEquals(WAITING_EUDI_DC_API_RESPONSE, getTaraSession(sessionFilter).getState());
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiResponse_replayedAfterSuccess_returnsBadRequest() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();
        createSubmissionStub();
        createWalletResponseStub(DC_API_WALLET_RESPONSE_PATH, walletResponse(presentation().build()));
        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}").statusCode(204);

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: Invalid authentication state: 'NATURAL_PERSON_AUTHENTICATION_COMPLETED', "
                + "expected one of: [WAITING_EUDI_DC_API_RESPONSE]");
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(DC_API_RESPONSE_PATH)));
    }

    @Test
    void eudiDcApiResponse_sameDeviceLogin_returnsBadRequest() {
        createInitTransactionStub();
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();
        given().filter(sessionFilter).when().post("/auth/eudi/web2app/init").then().assertThat().statusCode(200);
        wireMockServer.resetRequests();

        dcApiResponse(sessionFilter, "{\"response\":\"" + JWE + "\"}")
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));

        assertErrorIsLogged("User exception: Invalid authentication state: 'WAITING_EUDI_CALLBACK', "
                + "expected one of: [WAITING_EUDI_DC_API_RESPONSE]");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiError_browserReportsError_failsLoginWithDcApiError() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        dcApiError(sessionFilter, "{\"name\":\"NotSupportedError\",\"message\":\"No wallet answered\"}")
                .statusCode(400)
                .body("message", equalTo(DC_API_ERROR_MESSAGE))
                .body("incident_nr", matchesPattern("[a-f0-9]{32}"))
                .body("reportable", equalTo(true));

        assertMessageWithMarkerIsLoggedOnce(EudiDcApiController.class, ERROR,
                "Client-side Digital Credentials API error: NotSupportedError",
                "tara.session.eudi.dc_api_error_message=No wallet answered");
        assertErrorIsLogged("User exception: Digital Credentials API request of EUDI wallet transaction "
                + DC_API_TRANSACTION_ID + " failed in the browser: NotSupportedError");
        assertStatisticsIsLoggedOnce(ERROR, loggedFor(sessionFilter), "Authentication result: AUTHENTICATION_FAILED",
                eudiStatisticsBuilder(DC_API)
                        .authenticationState(AUTHENTICATION_FAILED)
                        .errorCode(ErrorCode.EUDI_DC_API_ERROR)
                        .build());
        assertNull(sessionRepository.findById(sessionFilter.getSession().getId()), "Session should be invalidated");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiError_sameDeviceLogin_returnsBadRequest() {
        createInitTransactionStub();
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();
        given().filter(sessionFilter).when().post("/auth/eudi/web2app/init").then().assertThat().statusCode(200);

        dcApiError(sessionFilter, "{\"name\":\"NotSupportedError\"}")
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE))
                .body("reportable", equalTo(false));

        assertMessageIsNotLogged(EudiDcApiController.class,
                "Client-side Digital Credentials API error: NotSupportedError");
    }

    @Test
    void eudiDcApiCancel_waitingForResponse_redirectsToAuthInit() {
        MockSessionFilter sessionFilter = startDcApiAuthentication();

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/cancel")
                .then()
                .assertThat()
                .statusCode(302)
                .header("Location", equalTo("/auth/init?login_challenge=abcdefg098AAdsCC"));

        assertCancelLogged(sessionFilter, DC_API);
        // The verifier has no API to cancel a transaction; it expires there.
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void eudiDcApiCancel_sameDeviceLogin_returnsBadRequest() {
        createInitTransactionStub();
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();
        given().filter(sessionFilter).when().post("/auth/eudi/web2app/init").then().assertThat().statusCode(200);

        given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/cancel")
                .then()
                .assertThat()
                .statusCode(400)
                .body("message", equalTo(SESSION_STATE_INVALID_MESSAGE));
    }

    /**
     * The page posts JSON with the CSRF token in a header.
     */
    private MockSessionFilter createDcApiMockSessionFilter() {
        return MockSessionFilter.withTaraSession()
                .sessionRepository(sessionRepository)
                .authenticationTypes(of(EUDI_WALLET))
                .authenticationState(INIT_AUTH_PROCESS)
                .eudiRegistrationCertificate(REGISTRATION_CERTIFICATE)
                .csrfMode(MockSessionFilter.CsrfMode.HEADER)
                .build();
    }

    private MockSessionFilter startDcApiAuthentication() {
        createInitDcApiTransactionStub();
        MockSessionFilter sessionFilter = createDcApiMockSessionFilter();
        startDcApiAuthentication(sessionFilter);
        startedTransactionNonce = sentNonce(INIT_DC_API_TRANSACTION_PATH);
        wireMockServer.resetRequests();
        resetMockLogAppender();
        return sessionFilter;
    }

    private ValidatableResponse startDcApiAuthentication(MockSessionFilter sessionFilter) {
        return given()
                .filter(sessionFilter)
                .when()
                .post("/auth/eudi/dc-api/init")
                .then()
                .assertThat()
                .statusCode(200);
    }

    /**
     * The verifier accepts a response with an empty 200.
     */
    private void createSubmissionStub() {
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH)).willReturn(aResponse().withStatus(200)));
    }

    private ValidatableResponse dcApiResponse(MockSessionFilter sessionFilter, String body) {
        return given()
                .filter(sessionFilter)
                .contentType("application/json")
                .accept("application/json")
                .body(body)
                .when()
                .post("/auth/eudi/dc-api/response")
                .then()
                .assertThat();
    }

    private ValidatableResponse dcApiError(MockSessionFilter sessionFilter, String body) {
        return given()
                .filter(sessionFilter)
                .contentType("application/json")
                .accept("application/json")
                .body(body)
                .when()
                .post("/auth/eudi/dc-api/error")
                .then()
                .assertThat();
    }

}
