package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitDcApiTransactionResponse;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitTransactionResponse;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.PresentationEvents;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.VerifierRejectionException;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.WalletResponse;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.error.exceptions.ServiceNotAvailableException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.client.RestTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_PRESENTATION_EXPIRED;
import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_WALLET_FAILED_TO_POST_RESPONSE;
import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_WALLET_RESPONSE_POSTED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CLIENT_NOT_REGISTERED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EudiVerifierClientTest extends AbstractEudiControllerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    private EudiVerifierClient eudiVerifierClient;

    @Autowired
    @Qualifier("eudiVerifierRestTemplate")
    private RestTemplate eudiVerifierRestTemplate;

    @Test
    void initTransaction_returnsUsedMembersOfResponse() {
        createInitTransactionStub();

        InitTransactionResponse response = eudiVerifierClient.initTransaction(request());

        assertEquals(TRANSACTION_ID, response.transactionId());
        assertEquals(VERIFIER_CLIENT_ID, response.clientId());
        assertEquals(AUTHORIZATION_REQUEST_URI, response.authorizationRequestUri());
        assertInfoIsLogged("EUDI_VERIFIER request", "EUDI_VERIFIER response: 200");
        assertNothingIsLoggedContaining(TRANSACTION_ID);
        assertNothingIsLoggedContaining("nonce-value");
    }

    @Test
    void initTransaction_registrationCertificateRefused_throwsClientNotRegistered() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"InvalidRegistrationCertificate\"}")));

        BadRequestException exception = assertThrows(BadRequestException.class,
                () -> eudiVerifierClient.initTransaction(request()));

        assertEquals(EUDI_CLIENT_NOT_REGISTERED, exception.getErrorCode());
    }

    @Test
    void initDcApiTransaction_returnsRequestAndTransactionId() {
        createInitDcApiTransactionStub();

        InitDcApiTransactionResponse response = eudiVerifierClient.initDcApiTransaction(dcApiRequest());

        assertEquals(DC_API_TRANSACTION_ID, response.transactionId());
        assertEquals(3, response.request().split("\\.").length);
        assertEquals("InitDcApiTransactionResponse[transactionId=" + DC_API_TRANSACTION_ID + "]",
                response.toString());
        assertNothingIsLoggedContaining(DC_API_TRANSACTION_ID);
    }

    @Test
    void initDcApiTransaction_registrationCertificateRefused_throwsClientNotRegistered() {
        wireMockServer.stubFor(post(urlPathEqualTo(INIT_DC_API_TRANSACTION_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"InvalidRegistrationCertificate\"}")));

        BadRequestException exception = assertThrows(BadRequestException.class,
                () -> eudiVerifierClient.initDcApiTransaction(dcApiRequest()));

        assertEquals(EUDI_CLIENT_NOT_REGISTERED, exception.getErrorCode());
    }

    @Test
    void submitDcApiResponse_accepted_returnsNormally() {
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH)).willReturn(aResponse().withStatus(200)));

        eudiVerifierClient.submitDcApiResponse(DC_API_TRANSACTION_ID, "a.b.c.d.e");

        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(DC_API_RESPONSE_PATH))
                .withHeader("Accept", equalTo("application/json"))
                .withFormParam("response", equalTo("a.b.c.d.e")));
        assertInfoIsLogged("EUDI_VERIFIER request", "EUDI_VERIFIER response: 200");
    }

    @Test
    void submitDcApiResponse_rejected_throwsWithErrorCodeAndSummaryOnly() {
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH))
                .willReturn(aResponse()
                        .withStatus(400)
                        .withHeader("Content-Type", "application/json")
                        .withBodyFile("mock_responses/eudi/dc_api_submission_invalid_vp_token.json")));

        VerifierRejectionException exception = assertThrows(VerifierRejectionException.class,
                () -> eudiVerifierClient.submitDcApiResponse(DC_API_TRANSACTION_ID, "a.b.c.d.e"));

        assertEquals("InvalidVpToken", exception.getError());
        assertEquals("InvalidVpToken (DeviceResponse contains invalid documents [InvalidDeviceSignature])", exception.getMessage());
    }

    @Test
    void submitDcApiResponse_verifierFails_throwsInternalError() {
        wireMockServer.stubFor(post(urlPathEqualTo(DC_API_RESPONSE_PATH)).willReturn(aResponse().withStatus(500)));

        ServiceNotAvailableException exception = assertThrows(ServiceNotAvailableException.class,
                () -> eudiVerifierClient.submitDcApiResponse(DC_API_TRANSACTION_ID, "a.b.c.d.e"));

        assertEquals("EUDI verifier request POST https://localhost:9877/ui/presentations/"
                + DC_API_TRANSACTION_ID + "/dc-api failed: 500", exception.getMessage());
        assertInfoIsLogged("EUDI_VERIFIER request");
        assertErrorIsLogged("EUDI_VERIFIER response: 500");
        assertMessageIsNotLogged(EudiVerifierClient.class, "EUDI_VERIFIER response: 500");
    }

    @Test
    void initTransaction_verifierUrlWithTrailingSlash_isCalledWithoutDoubleSlash() {
        createInitTransactionStub();
        EudiVerifierClient client = new EudiVerifierClient(eudiVerifierRestTemplate, "https://localhost:9877/");

        client.initTransaction(request());

        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(INIT_TRANSACTION_PATH)));
    }

    @Test
    void initTransaction_verifierUnreachable_throwsInternalError() {
        EudiVerifierClient client = new EudiVerifierClient(eudiVerifierRestTemplate, "https://localhost:1");

        ServiceNotAvailableException exception = assertThrows(ServiceNotAvailableException.class,
                () -> client.initTransaction(request()));

        assertEquals(EUDI_INTERNAL_ERROR, exception.getErrorCode());
        assertEquals("EUDI verifier request POST https://localhost:1/ui/presentations/v2 failed: ResourceAccessException",
                exception.getMessage());
    }

    @Test
    void getEvents_knownTransaction_returnsEventNamesAndCause() {
        createEventsStub("mock_responses/eudi/events_wallet_response_posted_after_failure.json");

        PresentationEvents events = eudiVerifierClient.getEvents(TRANSACTION_ID).orElseThrow();

        assertEquals(List.of("Transaction initialized", "Request object retrieved", "Wallet failed to post response",
                        "Wallet response posted"),
                events.events().stream().map(EudiVerifierClient.PresentationEvent::event).toList());
        assertTrue(events.contains(EVENT_WALLET_RESPONSE_POSTED));
        assertTrue(events.find(EVENT_WALLET_FAILED_TO_POST_RESPONSE).orElseThrow().cause()
                .startsWith("vp_token is not valid"));
        assertFalse(events.contains(EVENT_PRESENTATION_EXPIRED));
        wireMockServer.verify(1, getRequestedFor(urlPathEqualTo(EVENTS_PATH))
                .withHeader("Accept", equalTo("application/json")));
    }

    @Test
    void getEvents_unknownTransaction_returnsEmpty() {
        createEventsStub(404);

        assertEquals(Optional.empty(), eudiVerifierClient.getEvents(TRANSACTION_ID));
    }

    @Test
    void getEvents_verifierFails_throwsAndLogsOnlyErrorResponse() {
        createEventsStub(500);

        ServiceNotAvailableException exception = assertThrows(ServiceNotAvailableException.class,
                () -> eudiVerifierClient.getEvents(TRANSACTION_ID));

        assertEquals("EUDI verifier request GET https://localhost:9877/ui/presentations/" + TRANSACTION_ID
                + "/events failed: 500", exception.getMessage());
        assertErrorIsLogged("EUDI_VERIFIER response: 500");
        assertMessageIsNotLogged(EudiVerifierClient.class, "EUDI_VERIFIER request");
    }

    @Test
    void getWalletResponse_withResponseCode_sendsItAsQueryParameter() {
        createWalletResponseFileStub("mock_responses/eudi/wallet_response_access_denied.json");

        WalletResponse response = eudiVerifierClient.getWalletResponse(TRANSACTION_ID, RESPONSE_CODE);

        assertEquals("access_denied", response.error());
        wireMockServer.verify(1, walletResponseRequested().withQueryParam("response_code", equalTo(RESPONSE_CODE)));
        assertNothingIsLoggedContaining(RESPONSE_CODE);
    }

    @Test
    void getWalletResponse_responseCodeWithReservedCharacters_isSentUnchanged() {
        createWalletResponseFileStub("mock_responses/eudi/wallet_response_access_denied.json");
        String responseCode = "a+b/c&injected=1";

        eudiVerifierClient.getWalletResponse(TRANSACTION_ID, responseCode);

        wireMockServer.verify(1, walletResponseRequested()
                .withQueryParam("response_code", equalTo(responseCode))
                .withoutQueryParam("injected"));
    }

    @Test
    void getWalletResponse_presentation_isNotPrintedByToString() {
        String presentation = new EudiPidPresentationBuilder().build();
        createWalletResponseStub(walletResponse(presentation));

        WalletResponse response = eudiVerifierClient.getWalletResponse(TRANSACTION_ID, null);

        assertEquals(presentation, response.vpToken().path("pid").path(0).asString());
        assertEquals("WalletResponse[vpToken=[REDACTED], error=null]", response.toString());
        assertNothingIsLoggedContaining(presentation.substring(0, 40));
    }

    @Test
    void getWalletResponse_notSubmitted_throwsWithErrorCode() {
        createWalletResponseFileStub(WALLET_RESPONSE_PATH, 400, "mock_responses/eudi/wallet_response_not_submitted.json");

        VerifierRejectionException exception = assertThrows(VerifierRejectionException.class,
                () -> eudiVerifierClient.getWalletResponse(TRANSACTION_ID, RESPONSE_CODE));

        assertEquals("PresentationNotSubmitted", exception.getError());
        assertEquals("PresentationNotSubmitted", exception.getMessage());
    }

    @Test
    void getWalletResponse_400WithoutBody_throwsWithoutErrorCode() {
        createWalletResponseStub(400);

        VerifierRejectionException exception = assertThrows(VerifierRejectionException.class,
                () -> eudiVerifierClient.getWalletResponse(TRANSACTION_ID, RESPONSE_CODE));

        assertNull(exception.getError());
        assertEquals("no error code", exception.getMessage());
    }

    @Test
    void getWalletResponse_unknownTransaction_throwsInternalError() {
        createWalletResponseStub(404);

        ServiceNotAvailableException exception = assertThrows(ServiceNotAvailableException.class,
                () -> eudiVerifierClient.getWalletResponse(TRANSACTION_ID, RESPONSE_CODE));

        assertEquals("EUDI verifier does not know transaction " + TRANSACTION_ID, exception.getMessage());
    }

    @Test
    void getWalletResponse_neitherVpTokenNorError_throwsInternalError() {
        wireMockServer.stubFor(get(urlPathEqualTo(WALLET_RESPONSE_PATH))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody("{}")));

        ServiceNotAvailableException exception = assertThrows(ServiceNotAvailableException.class,
                () -> eudiVerifierClient.getWalletResponse(TRANSACTION_ID, null));

        assertEquals("EUDI verifier response to GET https://localhost:9877/ui/presentations/" + TRANSACTION_ID
                + " carries neither vp_token nor error", exception.getMessage());
    }

    @Test
    void initTransactionRequest_serialized() {
        String json = JSON.writeValueAsString(request());

        assertEquals(Map.of(
                "dcql_query", Map.of("credentials", List.of()),
                "nonce", "nonce-value",
                "response_mode", "direct_post.jwt",
                "jar_mode", "by_reference",
                "request_uri_method", "get",
                "profile", "haip",
                "authorization_request_scheme", "openid4vp",
                "registration_certificate", REGISTRATION_CERTIFICATE,
                "wallet_response_redirect_uri_template", EXPECTED_REDIRECT_URI_TEMPLATE), JSON.readValue(json, Map.class));
        assertEquals("InitTransactionRequest[dcqlQuery=DcqlQuery[credentials=[]]]", request().toString());
    }

    @Test
    void initDcApiTransactionRequest_serialized() {
        String json = JSON.writeValueAsString(dcApiRequest());

        assertEquals(Map.of(
                "dcql_query", Map.of("credentials", List.of()),
                "nonce", "nonce-value",
                "origin", SITE_ORIGIN,
                "expected_origins", List.of(SITE_ORIGIN),
                "registration_certificate", REGISTRATION_CERTIFICATE), JSON.readValue(json, Map.class));
        assertFalse(dcApiRequest().toString().contains("nonce-value"));
    }

    private static EudiVerifierClient.InitTransactionRequest request() {
        return EudiVerifierClient.InitTransactionRequest.of(new EudiVerifierClient.DcqlQuery(List.of()), "nonce-value",
                "openid4vp", REGISTRATION_CERTIFICATE, EXPECTED_REDIRECT_URI_TEMPLATE);
    }

    private static EudiVerifierClient.InitDcApiTransactionRequest dcApiRequest() {
        return EudiVerifierClient.InitDcApiTransactionRequest.of(new EudiVerifierClient.DcqlQuery(List.of()),
                "nonce-value", SITE_ORIGIN, REGISTRATION_CERTIFICATE);
    }

}
