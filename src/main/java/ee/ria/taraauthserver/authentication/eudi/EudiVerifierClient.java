package ee.ria.taraauthserver.authentication.eudi;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.error.exceptions.ServiceNotAvailableException;
import ee.ria.taraauthserver.logging.ClientRequestLogger;
import lombok.Getter;
import lombok.NonNull;
import org.apache.commons.lang3.StringUtils;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.DefaultUriBuilderFactory;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.MissingNode;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CLIENT_NOT_REGISTERED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;

/**
 * Client of the backend API of the EU reference verifier (eudi-srv-verifier-endpoint). The API is called only with
 * {@code Accept: application/json}: the verifier routes on the {@code Content-Type} and {@code Accept} headers and
 * answers 404 to a request that matches none of its routes.
 * <p>
 * Request bodies and the bodies of successful responses are never logged: they carry the nonce, the transaction id
 * and the presented PID. Error responses are logged with their body by {@code RestTemplateErrorLogger}, as for the other
 * services: the verifier's error bodies carry error codes and validation summaries that name data elements but not their
 * values (checked against verifier v0.12.0 for {@code mso_mdoc}), and a stack trace for a 500. Transaction ids are logged in full, like the session ids of Mobile-ID and Smart-ID, although a
 * transaction id alone is enough to read the wallet response from the verifier: the logs must be protected like the
 * backend API of the verifier. The transaction id is also part of the URL path of every call after the init, so
 * recorders of outgoing request URLs (APM agents, proxies) see it as well.
 */
public class EudiVerifierClient {

    static final String INIT_TRANSACTION_PATH = "/ui/presentations/v2";
    static final String INIT_DC_API_TRANSACTION_PATH = "/ui/presentations/dc-api";
    static final String DC_API_RESPONSE_PATH = "/ui/presentations/{transactionId}/dc-api";
    static final String WALLET_RESPONSE_PATH = "/ui/presentations/{transactionId}";
    static final String EVENTS_PATH = "/ui/presentations/{transactionId}/events";
    static final String RESPONSE_CODE_PARAMETER = "response_code";
    static final String DC_API_RESPONSE_PARAMETER = "response";

    /**
     * The verifier's answer to a registration certificate it cannot parse or whose signature it cannot verify.
     */
    private static final String ERROR_INVALID_REGISTRATION_CERTIFICATE = "InvalidRegistrationCertificate";

    /**
     * Published when the verifier has accepted a response of the wallet (a presentation or an error response).
     */
    static final String EVENT_WALLET_RESPONSE_POSTED = "Wallet response posted";
    /**
     * Published when the verifier has rejected a response of the wallet. The transaction stays waiting.
     */
    static final String EVENT_WALLET_FAILED_TO_POST_RESPONSE = "Wallet failed to post response";
    /**
     * Published when {@code verifier.maxAge} has passed without an accepted wallet response.
     */
    static final String EVENT_PRESENTATION_EXPIRED = "Presentation expired";

    private static final Pattern ERROR_CODE = Pattern.compile("[A-Za-z0-9_. ]{1,128}");
    private static final Pattern COMPACT_JWS = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");

    private final ClientRequestLogger requestLogger =
            new ClientRequestLogger(ClientRequestLogger.Service.EUDI_VERIFIER, this.getClass());
    private final RestTemplate restTemplate;
    /**
     * Encodes URI variables strictly ({@code TEMPLATE_AND_VALUES}), unlike the {@code URI_COMPONENT} default of
     * {@link RestTemplate}, which leaves characters legal in the component unencoded: a {@code +} in the response code,
     * which comes from the browser, would reach the verifier as a space, and a {@code /} in a transaction id would
     * change the path.
     */
    private final DefaultUriBuilderFactory uriBuilderFactory;

    public EudiVerifierClient(@NonNull RestTemplate eudiVerifierRestTemplate, @NonNull String verifierUrl) {
        this.restTemplate = eudiVerifierRestTemplate;
        this.uriBuilderFactory = new DefaultUriBuilderFactory(StringUtils.removeEnd(verifierUrl, "/"));
    }

    /**
     * Starts a transaction of the same-device flow. The verifier keeps it in memory until it is cleaned up; it has no
     * API to cancel it.
     *
     * @throws BadRequestException with {@code EUDI_CLIENT_NOT_REGISTERED} when the verifier refuses the registration
     *                             certificate
     */
    public InitTransactionResponse initTransaction(@NonNull InitTransactionRequest request) {
        return postInit(INIT_TRANSACTION_PATH, request, InitTransactionResponse.class,
                body -> !StringUtils.isAnyBlank(body.transactionId(), body.clientId(), body.authorizationRequestUri()),
                "transaction_id, client_id or authorization_request_uri");
    }

    /**
     * Starts a transaction of the Digital Credentials API flow. The verifier signs the request object at once and
     * returns it; nothing else of the transaction is passed to the browser.
     *
     * @throws BadRequestException with {@code EUDI_CLIENT_NOT_REGISTERED} when the verifier refuses the registration
     *                             certificate
     */
    public InitDcApiTransactionResponse initDcApiTransaction(@NonNull InitDcApiTransactionRequest request) {
        return postInit(INIT_DC_API_TRANSACTION_PATH, request, InitDcApiTransactionResponse.class,
                body -> StringUtils.isNotBlank(body.transactionId())
                        && body.request() != null && COMPACT_JWS.matcher(body.request()).matches(),
                "transaction_id or a signed request");
    }

    /**
     * Hands the encrypted response the browser received from the wallet through the Digital Credentials API to the
     * verifier, which decrypts and validates it. The verifier answers an accepted response with an empty 200.
     *
     * @throws VerifierRejectionException when the verifier rejects the response; the transaction then stays waiting
     */
    public void submitDcApiResponse(@NonNull String transactionId, @NonNull String response) {
        URI uri = uriBuilderFactory.expand(DC_API_RESPONSE_PATH, transactionId);
        String url = uri.toString();
        requestLogger.logRequest(url, HttpMethod.POST);
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add(DC_API_RESPONSE_PARAMETER, response);
        ResponseEntity<Void> responseEntity;
        try {
            responseEntity = restTemplate.exchange(
                    uri,
                    HttpMethod.POST,
                    requestEntity(form, MediaType.APPLICATION_FORM_URLENCODED),
                    Void.class);
        } catch (HttpClientErrorException.BadRequest e) {
            throw VerifierRejectionException.of(e);
        } catch (RestClientException e) {
            throw requestFailed(HttpMethod.POST, url, e);
        }
        requestLogger.logResponse(responseEntity.getStatusCode().value());
    }

    /**
     * Reads the event log of a transaction. Reading it changes nothing in the verifier. The request and a successful
     * response are not logged, as it is polled; an error response is logged by {@code RestTemplateErrorLogger}.
     *
     * @return empty when the verifier does not know the transaction (never existed, cleaned up or lost by a restart)
     */
    public Optional<PresentationEvents> getEvents(@NonNull String transactionId) {
        URI uri = uriBuilderFactory.expand(EVENTS_PATH, transactionId);
        String url = uri.toString();
        ResponseEntity<PresentationEvents> response;
        try {
            response = restTemplate.exchange(
                    uri,
                    HttpMethod.GET,
                    requestEntity(null, null),
                    PresentationEvents.class);
        } catch (HttpClientErrorException.NotFound e) {
            return Optional.empty();
        } catch (RestClientException e) {
            throw requestFailed(HttpMethod.GET, url, e);
        }
        PresentationEvents body = response.getBody();
        if (body == null || body.events() == null) {
            throw internalError("EUDI verifier response to GET %s lacks events".formatted(url));
        }
        return Optional.of(body);
    }

    /**
     * Reads the wallet response of a transaction. The verifier compares {@code responseCode} only when it is given, so a
     * transaction of the same-device flow must always be read with the code received by the browser. A transaction of
     * the Digital Credentials API flow has no response code and is read with {@code null}.
     *
     * @throws VerifierRejectionException when the verifier answers 400: {@code PresentationNotSubmitted} while it has
     *                                    accepted no wallet response (also after a rejected one, and after expiry), or
     *                                    {@code InvalidResponseCode}
     */
    public WalletResponse getWalletResponse(@NonNull String transactionId, String responseCode) {
        // The response code is left out of the logged URL.
        URI uri = uriBuilderFactory.expand(WALLET_RESPONSE_PATH, transactionId);
        String url = uri.toString();
        requestLogger.logRequest(url, HttpMethod.GET);
        URI requestUri = responseCode == null
                ? uri
                : UriComponentsBuilder.fromUri(uri)
                        .queryParam(RESPONSE_CODE_PARAMETER, UriUtils.encode(responseCode, StandardCharsets.UTF_8))
                        .build(true)
                        .toUri();
        ResponseEntity<WalletResponse> response;
        try {
            response = restTemplate.exchange(requestUri, HttpMethod.GET, requestEntity(null, null), WalletResponse.class);
        } catch (HttpClientErrorException.BadRequest e) {
            throw VerifierRejectionException.of(e);
        } catch (HttpClientErrorException.NotFound e) {
            throw internalError("EUDI verifier does not know transaction %s".formatted(transactionId));
        } catch (RestClientException e) {
            throw requestFailed(HttpMethod.GET, url, e);
        }
        requestLogger.logResponse(response.getStatusCode().value());

        WalletResponse body = response.getBody();
        if (body == null || (body.vpToken() == null && body.error() == null)) {
            throw internalError("EUDI verifier response to GET %s carries neither vp_token nor error".formatted(url));
        }
        return body;
    }

    /**
     * @param isComplete     checks a non-null response body
     * @param requiredFields named in the error when the body is missing or {@code isComplete} fails
     */
    private <T> T postInit(String path, Object request, Class<T> responseType, Predicate<T> isComplete,
                           String requiredFields) {
        URI uri = uriBuilderFactory.expand(path);
        String url = uri.toString();
        requestLogger.logRequest(url, HttpMethod.POST);
        ResponseEntity<T> response;
        try {
            response = restTemplate.exchange(
                    uri,
                    HttpMethod.POST,
                    requestEntity(request, MediaType.APPLICATION_JSON),
                    responseType);
        } catch (HttpClientErrorException.BadRequest e) {
            String error = findErrorCode(readErrorBody(e));
            if (ERROR_INVALID_REGISTRATION_CERTIFICATE.equals(error)) {
                throw new BadRequestException(EUDI_CLIENT_NOT_REGISTERED,
                        "EUDI verifier refused the registration certificate of the client: " + error);
            }
            throw requestFailed(HttpMethod.POST, url, e);
        } catch (RestClientException e) {
            throw requestFailed(HttpMethod.POST, url, e);
        }
        requestLogger.logResponse(response.getStatusCode().value());
        T body = response.getBody();
        if (body == null || !isComplete.test(body)) {
            throw internalError("EUDI verifier response to POST %s lacks %s".formatted(url, requiredFields));
        }
        return body;
    }

    /**
     * Sets {@code Accept} on the entity: {@link RestTemplate} derives it from the message converters otherwise, and
     * sends none for a bodiless response.
     */
    private static <B> HttpEntity<B> requestEntity(B body, MediaType contentType) {
        HttpHeaders headers = new HttpHeaders();
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));
        if (contentType != null) {
            headers.setContentType(contentType);
        }
        return new HttpEntity<>(body, headers);
    }

    private static ServiceNotAvailableException internalError(String message) {
        return new ServiceNotAvailableException(EUDI_INTERNAL_ERROR, message, null);
    }

    /**
     * Only the {@code error} member of an error response, the verifier's error code, goes into the message: the body,
     * a stack trace for a 500, is already logged by {@code RestTemplateErrorLogger}.
     */
    private ServiceNotAvailableException requestFailed(HttpMethod method, String url, RestClientException e) {
        if (e instanceof RestClientResponseException responseException) {
            int status = responseException.getStatusCode().value();
            String error = findErrorCode(readErrorBody(responseException));
            return internalError("EUDI verifier request %s %s failed: %d%s".formatted(method, url, status,
                    error == null ? "" : ", error " + error));
        }
        return new ServiceNotAvailableException(EUDI_INTERNAL_ERROR,
                "EUDI verifier request %s %s failed: %s".formatted(method, url, e.getClass().getSimpleName()), e);
    }

    /**
     * @return the {@code error} member of a JSON error body when it looks like an error code, otherwise {@code null}
     */
    private static String findErrorCode(JsonNode errorBody) {
        return findMember(errorBody, "error")
                .map(error -> ERROR_CODE.matcher(error).matches() ? error : "unrecognised")
                .orElse(null);
    }

    private static Optional<String> findMember(JsonNode errorBody, String name) {
        JsonNode member = errorBody.path(name);
        return member.isString() ? Optional.of(member.asString()) : Optional.empty();
    }

    /**
     * @return the parsed response body, or a missing node when it is not JSON
     */
    private static JsonNode readErrorBody(RestClientResponseException e) {
        try {
            return JsonMapper.shared().readTree(e.getResponseBodyAsString());
        } catch (JacksonException | IllegalArgumentException ex) {
            return MissingNode.getInstance();
        }
    }

    /**
     * The verifier answered 400 with its error code: {@code {"error": "<code>"}}, for a rejected wallet response
     * together with a {@code description}. The message carries the code and a summary of the description, which for an
     * SD-JWT VC can carry exception messages of the verifier's validator.
     */
    @Getter
    public static class VerifierRejectionException extends RuntimeException {

        /**
         * The verifier's error code, {@code null} when the body carries none.
         */
        private final String error;

        private VerifierRejectionException(String error, String message) {
            super(message);
            this.error = error;
        }

        static VerifierRejectionException of(RestClientResponseException e) {
            JsonNode body = readErrorBody(e);
            String error = findErrorCode(body);
            String description = findMember(body, "description")
                    .map(EudiExceptionTranslator::summarizeCause)
                    .orElse(null);
            return new VerifierRejectionException(error, (error == null ? "no error code" : error)
                    + (description == null ? "" : " (" + description + ")"));
        }
    }

    /**
     * Body of {@code POST /ui/presentations/v2}. Every member that has an instance-wide default in the verifier is
     * sent explicitly, so that the transaction does not depend on how the verifier instance is configured. The
     * exception is {@code issuer_chain}, the trust anchors for the issuer of the presented credential: it is left
     * out, so that the verifier asks the trust validator it is configured with.
     *
     * @param dcqlQuery                         the credential and claims requested from the wallet
     * @param nonce                             bound into the device signature of the presentation; the verifier
     *                                          never generates one
     * @param responseMode                      {@code direct_post.jwt}: the wallet encrypts its response to a key of
     *                                          this transaction
     * @param jarMode                           {@code by_reference}: the wallet fetches the signed request object from
     *                                          the verifier
     * @param requestUriMethod                  {@code get}
     * @param profile                           {@code haip}: the verifier refuses to start the transaction unless its
     *                                          configuration and the request meet the OpenID4VC High Assurance
     *                                          Interoperability Profile
     * @param authorizationRequestScheme        scheme of the returned {@code authorization_request_uri}
     * @param registrationCertificate           the client's registration certificate, which the verifier puts into the
     *                                          request object as {@code verifier_info}
     * @param walletResponseRedirectUriTemplate where the wallet sends the browser after the verifier has accepted its
     *                                          response, with the placeholder {@code {RESPONSE_CODE}}
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record InitTransactionRequest(
            @JsonProperty("dcql_query") DcqlQuery dcqlQuery,
            @JsonProperty("nonce") String nonce,
            @JsonProperty("response_mode") String responseMode,
            @JsonProperty("jar_mode") String jarMode,
            @JsonProperty("request_uri_method") String requestUriMethod,
            @JsonProperty("profile") String profile,
            @JsonProperty("authorization_request_scheme") String authorizationRequestScheme,
            @JsonProperty("registration_certificate") String registrationCertificate,
            @JsonProperty("wallet_response_redirect_uri_template") String walletResponseRedirectUriTemplate) {

        private static final String RESPONSE_MODE_DIRECT_POST_JWT = "direct_post.jwt";
        private static final String JAR_MODE_BY_REFERENCE = "by_reference";
        private static final String REQUEST_URI_METHOD_GET = "get";
        private static final String PROFILE_HAIP = "haip";

        static InitTransactionRequest of(@NonNull DcqlQuery dcqlQuery,
                                         @NonNull String nonce,
                                         @NonNull String authorizationRequestScheme,
                                         @NonNull String registrationCertificate,
                                         @NonNull String walletResponseRedirectUriTemplate) {
            return new InitTransactionRequest(dcqlQuery, nonce, RESPONSE_MODE_DIRECT_POST_JWT, JAR_MODE_BY_REFERENCE,
                    REQUEST_URI_METHOD_GET, PROFILE_HAIP, authorizationRequestScheme, registrationCertificate,
                    walletResponseRedirectUriTemplate);
        }

        @Override
        public String toString() {
            return "InitTransactionRequest[dcqlQuery=%s]".formatted(dcqlQuery);
        }
    }

    /**
     * Body of {@code POST /ui/presentations/dc-api}. The verifier always signs the request object, sends it by value and
     * expects the response encrypted ({@code dc_api.jwt}), so none of that is selectable. {@code issuer_chain} is
     * left out as in {@link InitTransactionRequest}.
     *
     * @param dcqlQuery               the credential and claims requested from the wallet
     * @param nonce                   bound into the device signature of the presentation
     * @param origin                  the web origin of the page that calls the Digital Credentials API, exactly as the
     *                                browser reports it; the verifier expects it bound into the device signature
     * @param expectedOrigins         the origins the wallet may accept the request from
     * @param registrationCertificate the client's registration certificate, which the verifier puts into the request
     *                                object as {@code verifier_info}
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record InitDcApiTransactionRequest(
            @JsonProperty("dcql_query") DcqlQuery dcqlQuery,
            @JsonProperty("nonce") String nonce,
            @JsonProperty("origin") String origin,
            @JsonProperty("expected_origins") List<String> expectedOrigins,
            @JsonProperty("registration_certificate") String registrationCertificate) {

        static InitDcApiTransactionRequest of(@NonNull DcqlQuery dcqlQuery,
                                              @NonNull String nonce,
                                              @NonNull String origin,
                                              @NonNull String registrationCertificate) {
            return new InitDcApiTransactionRequest(dcqlQuery, nonce, origin, List.of(origin), registrationCertificate);
        }

        @Override
        public String toString() {
            return "InitDcApiTransactionRequest[dcqlQuery=%s, origin=%s]".formatted(dcqlQuery, origin);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DcqlQuery(@JsonProperty("credentials") List<CredentialQuery> credentials) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CredentialQuery(@JsonProperty("id") String id,
                                  @JsonProperty("format") String format,
                                  @JsonProperty("meta") Map<String, Object> meta,
                                  @JsonProperty("claims") List<ClaimsQuery> claims) {
    }

    public record ClaimsQuery(@JsonProperty("path") List<String> path) {
    }

    /**
     * @param transactionId           identifies the transaction in the backend API; also the credential for reading the
     *                                wallet response
     * @param clientId                the verifier's client identifier including its prefix, e.g.
     *                                {@code x509_hash:...}; bound into the device signature of the presentation
     * @param authorizationRequestUri what the wallet link opens: the client id and the {@code request_uri} of the
     *                                request object
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record InitTransactionResponse(@JsonProperty("transaction_id") String transactionId,
                                          @JsonProperty("client_id") String clientId,
                                          @JsonProperty("authorization_request_uri") String authorizationRequestUri) {

        @Override
        public String toString() {
            return "InitTransactionResponse[transactionId=%s, clientId=%s]"
                    .formatted(transactionId, clientId);
        }
    }

    /**
     * @param request       the signed request object (JWS in compact serialization), passed by the page to
     *                      {@code navigator.credentials.get()}
     * @param transactionId identifies the transaction in the backend API; also the credential for submitting a response
     *                      to it and for reading the wallet response, so it never reaches the browser
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record InitDcApiTransactionResponse(@JsonProperty("request") String request,
                                               @JsonProperty("transaction_id") String transactionId) {

        @Override
        public String toString() {
            return "InitDcApiTransactionResponse[transactionId=%s]".formatted(transactionId);
        }
    }

    /**
     * The event log of a transaction. Only the event names and the cause of a rejection are read: the other members
     * embed the request object, wallet responses and rejected presentations.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PresentationEvents(@JsonProperty("events") List<PresentationEvent> events) {

        public Optional<PresentationEvent> find(String eventName) {
            return events.stream()
                    .filter(event -> event != null && eventName.equals(event.event()))
                    .findFirst();
        }

        public boolean contains(String eventName) {
            return find(eventName).isPresent();
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PresentationEvent(@JsonProperty("event") String event,
                                    @JsonProperty("cause") String cause) {
    }

    /**
     * The response the wallet gave the verifier, either a presentation per requested credential id or an OAuth error.
     * It carries the presented PID and must never be logged.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WalletResponse(@JsonProperty("vp_token") JsonNode vpToken,
                                 @JsonProperty("error") String error) {

        @Override
        public String toString() {
            return "WalletResponse[vpToken=%s, error=%s]".formatted(vpToken == null ? null : "[REDACTED]", error);
        }
    }

}
