package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.DcqlQuery;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitDcApiTransactionRequest;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitDcApiTransactionResponse;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitTransactionRequest;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.InitTransactionResponse;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.PresentationEvents;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.VerifierRejectionException;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.WalletResponse;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties;
import ee.ria.taraauthserver.config.properties.AuthConfigurationProperties.EudiConfigurationProperties;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import ee.ria.taraauthserver.error.exceptions.ServiceNotAvailableException;
import ee.ria.taraauthserver.logging.StatisticsLogger;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraSession;
import ee.ria.taraauthserver.session.TaraSession.EudiFlow;
import ee.ria.taraauthserver.session.update.CancelEudiAuthenticationSessionUpdate;
import ee.ria.taraauthserver.session.update.EudiAuthenticationSuccessfulSessionUpdate;
import ee.ria.taraauthserver.session.update.InitEudiAuthenticationSessionUpdate;
import ee.ria.taraauthserver.session.update.TaraSessionUpdate;
import ee.ria.taraauthserver.utils.ElasticApmUtil;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.logstash.logback.marker.LogstashMarker;
import net.logstash.logback.marker.Markers;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;
import java.util.regex.Pattern;

import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_WALLET_RESPONSE_POSTED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CALLBACK_INVALID;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CLIENT_NOT_REGISTERED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_DC_API_ERROR;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;
import static ee.ria.taraauthserver.session.SessionUtils.assertSessionInState;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_CALLBACK;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;
import static ee.ria.taraauthserver.session.TaraSession.EudiFlow.DC_API;
import static ee.ria.taraauthserver.session.TaraSession.EudiFlow.WEB2APP;
import static ee.ria.taraauthserver.session.TaraSession.TARA_SESSION;
import static ee.ria.taraauthserver.utils.ElasticApmUtil.inSpan;
import static net.logstash.logback.argument.StructuredArguments.value;
import static net.logstash.logback.marker.Markers.append;

/**
 * EUDI wallet authentication with OpenID4VP through the EU reference verifier, in one of two flows (see
 * {@link EudiFlow}). TARA starts a transaction in the verifier with its own nonce, PID query and the registration
 * certificate of the client, reads the wallet response once the verifier has accepted it and takes the PID claims
 * from it. The presented PID is verified by the verifier only, and which PID issuers are trusted is decided by the
 * trust validator the verifier is configured with: TARA sends no trust anchors with a transaction.
 * <ul>
 *     <li>Same-device flow: the wallet app opens the authorization request URI of the verifier from a link, fetches the
 *     request object from and posts its response to the verifier, and the verifier sends the wallet back to the
 *     callback of this browser with a response code. Only the callback, which carries the response code, reads the
 *     wallet response. The page that showed the link polls the verifier's event log, which is the only place where
 *     the verifier tells that it has rejected a wallet response or let the transaction expire.</li>
 *     <li>Digital Credentials API flow: the verifier returns a signed request object bound to the site origin, the page
 *     passes it to {@code navigator.credentials.get()}, and the page posts the encrypted response it receives to TARA,
 *     which hands it to the verifier and then reads the wallet response. The wallet never contacts the verifier, and
 *     the transaction id never leaves the server.</li>
 * </ul>
 * TARA keeps its own deadline ({@code presentation-timeout-in-seconds}), because the verifier does not expose the
 * expiry time of a transaction.
 */
@Slf4j
@Service
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.enabled")
@RequiredArgsConstructor
public class AuthEudiService {
    static final String WEB2APP_CALLBACK_PATH = "/auth/eudi/web2app/callback";
    /**
     * Replaced by the verifier with the response code of the accepted wallet response.
     */
    static final String RESPONSE_CODE_PLACEHOLDER = "{RESPONSE_CODE}";
    /**
     * The verifier generates response codes with {@code UUID.randomUUID()}.
     */
    private static final Pattern RESPONSE_CODE_PATTERN =
            Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    /**
     * A JWE in compact serialization: five base64url segments, of which the encrypted key may be empty.
     */
    private static final Pattern COMPACT_JWE_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]*){4}$");
    private static final int MAX_DC_API_RESPONSE_LENGTH = 200_000;
    private static final int NONCE_LENGTH_IN_BYTES = 32;

    private static final DcqlQuery PID_QUERY = EudiPidClaims.createPidQuery();

    private final EudiVerifierClient eudiVerifierClient;
    private final EudiConfigurationProperties eudiConfigurationProperties;
    private final AuthConfigurationProperties authConfigurationProperties;
    private final StatisticsLogger statisticsLogger;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * @return the authorization request URI the wallet link opens
     */
    public String startWeb2AppAuthentication(@NonNull TaraSession taraSession) {
        assertSessionInState(taraSession, INIT_AUTH_PROCESS);
        String registrationCertificate = getRegistrationCertificate(taraSession);
        String nonce = createNonce();
        InitTransactionRequest request = InitTransactionRequest.of(PID_QUERY, nonce,
                eudiConfigurationProperties.getAuthorizationRequestScheme(), registrationCertificate,
                getSiteOrigin() + WEB2APP_CALLBACK_PATH
                        + "?" + EudiVerifierClient.RESPONSE_CODE_PARAMETER + "=" + RESPONSE_CODE_PLACEHOLDER);

        InitTransactionResponse transaction = inSpan(clock, "EUDI", "init", ElasticApmUtil.currentMethodName(),
                () -> eudiVerifierClient.initTransaction(request));
        assertAuthorizationRequestScheme(transaction);

        logTransactionStarted(taraSession, WEB2APP, transaction.transactionId(), transaction.clientId());
        // The poll token is random like the nonce, but is not sent to the verifier.
        updateSession(taraSession, new InitEudiAuthenticationSessionUpdate(
                WEB2APP, transaction.transactionId(), createNonce(), Instant.now(clock)));
        return transaction.authorizationRequestUri();
    }

    /**
     * @return the signed request object the page passes to the Digital Credentials API
     */
    public String startDcApiAuthentication(@NonNull TaraSession taraSession) {
        assertSessionInState(taraSession, INIT_AUTH_PROCESS);
        String registrationCertificate = getRegistrationCertificate(taraSession);
        String nonce = createNonce();
        InitDcApiTransactionRequest request = InitDcApiTransactionRequest.of(PID_QUERY, nonce, getSiteOrigin(),
                registrationCertificate);

        InitDcApiTransactionResponse transaction = inSpan(clock, "EUDI", "init", ElasticApmUtil.currentMethodName(),
                () -> eudiVerifierClient.initDcApiTransaction(request));

        logTransactionStarted(taraSession, DC_API, transaction.transactionId(), null);
        updateSession(taraSession, new InitEudiAuthenticationSessionUpdate(
                DC_API, transaction.transactionId(), null, Instant.now(clock)));
        return transaction.request();
    }

    public void cancelAuthentication(@NonNull TaraSession taraSession) {
        assertSessionInState(taraSession, Set.of(WAITING_EUDI_CALLBACK, WAITING_EUDI_DC_API_RESPONSE));
        updateSession(taraSession, new CancelEudiAuthenticationSessionUpdate());
    }

    /**
     * Completes a same-device login with the response code the wallet delivered to this browser through the redirect
     * URI. The verifier returns the wallet response without the code too, so a missing code is refused here.
     */
    public void completeWeb2AppAuthentication(@NonNull TaraSession taraSession, String responseCode) {
        assertSessionInState(taraSession, WAITING_EUDI_CALLBACK);
        String transactionId = taraSession.getEudiSession().getTransactionId();
        try {
            WalletResponse walletResponse;
            try {
                walletResponse = getWalletResponse(transactionId, responseCode);
            } catch (VerifierRejectionException e) {
                throw EudiExceptionTranslator.getCallbackFailure(e, transactionId);
            }
            completeAuthentication(taraSession, walletResponse);
        } catch (Exception e) {
            throw failAuthentication(taraSession, e);
        }
    }

    /**
     * Checks a waiting same-device login for failure. It never completes the login: only the callback, which carries
     * the response code, may do that.
     */
    public void pollWeb2AppAuthentication(@NonNull TaraSession taraSession) {
        assertSessionInState(taraSession, WAITING_EUDI_CALLBACK);
        String transactionId = taraSession.getEudiSession().getTransactionId();
        try {
            PresentationEvents events;
            try {
                events = inSpan(clock, "EUDI", "poll", ElasticApmUtil.currentMethodName(),
                        () -> eudiVerifierClient.getEvents(transactionId))
                        .orElseThrow(() -> new EudiPresentationFailedException(EUDI_INTERNAL_ERROR,
                                "EUDI verifier does not know transaction " + transactionId));
            } catch (ServiceNotAvailableException e) {
                // The next poll or the deadline decides.
                log.warn("EUDI verifier transaction {} status poll failed: {}",
                        value("tara.session.eudi.transaction_id", transactionId),
                        value("error.message", e.getMessage()));
                return;
            }
            if (!events.contains(EVENT_WALLET_RESPONSE_POSTED)) {
                EudiExceptionTranslator.getFailure(events, transactionId).ifPresent(failure -> {
                    throw failure;
                });
            }
        } catch (Exception e) {
            throw failAuthentication(taraSession, e);
        }
    }

    /**
     * Completes a Digital Credentials API login with what the page received from {@code navigator.credentials.get()}:
     * the encrypted response of the wallet, or an error. The verifier decrypts and validates the response; TARA then
     * reads the wallet response without a response code, which a transaction of this flow does not have.
     */
    public void completeDcApiAuthentication(@NonNull TaraSession taraSession, DcApiResponse dcApiResponse) {
        assertSessionInState(taraSession, WAITING_EUDI_DC_API_RESPONSE);
        String transactionId = taraSession.getEudiSession().getTransactionId();
        try {
            String response = getDcApiResponse(dcApiResponse, transactionId);
            try {
                inSpan(clock, "EUDI", "response", ElasticApmUtil.currentMethodName(), () -> {
                    eudiVerifierClient.submitDcApiResponse(transactionId, response);
                    return null;
                });
            } catch (VerifierRejectionException e) {
                throw EudiExceptionTranslator.getDcApiSubmissionFailure(e, transactionId);
            }
            WalletResponse walletResponse;
            try {
                walletResponse = getWalletResponse(transactionId, null);
            } catch (VerifierRejectionException e) {
                throw new EudiPresentationFailedException(EUDI_INTERNAL_ERROR,
                        "EUDI verifier returned no wallet response for the accepted Digital Credentials API response "
                                + "of transaction %s: %s".formatted(transactionId, e.getMessage()));
            }
            // An error the wallet put inside the encrypted response is stored by the verifier as the wallet response.
            completeAuthentication(taraSession, walletResponse);
        } catch (Exception e) {
            throw failAuthentication(taraSession, e);
        }
    }

    /**
     * Ends a Digital Credentials API login whose {@code navigator.credentials.get()} call failed in the browser for a
     * reason other than the user dismissing it.
     *
     * @return the exception to throw
     */
    public RuntimeException failDcApiAuthentication(@NonNull TaraSession taraSession, String errorName) {
        assertSessionInState(taraSession, WAITING_EUDI_DC_API_RESPONSE);
        return failAuthentication(taraSession, new EudiPresentationFailedException(EUDI_DC_API_ERROR,
                "Digital Credentials API request of EUDI wallet transaction %s failed in the browser: %s".formatted(
                        taraSession.getEudiSession().getTransactionId(), errorName)));
    }

    private String getDcApiResponse(DcApiResponse dcApiResponse, String transactionId) {
        boolean hasResponse = dcApiResponse != null && StringUtils.isNotBlank(dcApiResponse.response());
        boolean hasError = dcApiResponse != null && StringUtils.isNotBlank(dcApiResponse.error());
        if (hasResponse == hasError) {
            throw new EudiPresentationFailedException(EUDI_CALLBACK_INVALID,
                    "EUDI wallet Digital Credentials API response must carry either a response or an error");
        }
        if (hasError) {
            throw EudiExceptionTranslator.getWalletErrorFailure(dcApiResponse.error(), transactionId);
        }
        String response = dcApiResponse.response();
        if (response.length() > MAX_DC_API_RESPONSE_LENGTH || !COMPACT_JWE_PATTERN.matcher(response).matches()) {
            throw new EudiPresentationFailedException(EUDI_CALLBACK_INVALID,
                    "EUDI wallet Digital Credentials API response is not an encrypted response");
        }
        return response;
    }

    private String getRegistrationCertificate(TaraSession taraSession) {
        return taraSession.getEudiRegistrationCertificate()
                .orElseThrow(() -> new BadRequestException(EUDI_CLIENT_NOT_REGISTERED,
                        "Client %s has no EUDI wallet registration certificate".formatted(
                                taraSession.getLoginRequestInfo().getClientId())));
    }

    /**
     * The verifier builds the authorization request URI from the scheme TARA sent ({@code <scheme>://?client_id=...}).
     * It becomes the target of the wallet link on the login page, so a URI of any other scheme is refused.
     */
    private void assertAuthorizationRequestScheme(InitTransactionResponse transaction) {
        String expectedPrefix = eudiConfigurationProperties.getAuthorizationRequestScheme() + "://";
        if (!transaction.authorizationRequestUri().regionMatches(true, 0, expectedPrefix, 0, expectedPrefix.length())) {
            throw new ServiceNotAvailableException(EUDI_INTERNAL_ERROR,
                    "EUDI verifier transaction %s authorization request URI does not start with %s".formatted(
                            transaction.transactionId(), expectedPrefix),
                    null);
        }
    }

    private void logTransactionStarted(TaraSession taraSession, EudiFlow flow, String transactionId,
                                       String verifierClientId) {
        LogstashMarker marker = verifierClientId == null
                ? Markers.empty()
                : append("tara.session.eudi.verifier_client_id", verifierClientId);
        log.info(marker, "Started EUDI wallet {} transaction {} for client {}",
                value("tara.session.eudi.flow", flow.name()),
                value("tara.session.eudi.transaction_id", transactionId),
                value("tara.session.eudi.client_id", taraSession.getLoginRequestInfo().getClientId()));
    }

    private WalletResponse getWalletResponse(String transactionId, String responseCode) {
        return inSpan(clock, "EUDI", "result", ElasticApmUtil.currentMethodName(),
                () -> eudiVerifierClient.getWalletResponse(transactionId, responseCode));
    }

    private void completeAuthentication(TaraSession taraSession, WalletResponse walletResponse) {
        String transactionId = taraSession.getEudiSession().getTransactionId();
        if (walletResponse.error() != null) {
            throw EudiExceptionTranslator.getWalletErrorFailure(walletResponse.error(), transactionId);
        }
        EudiPidClaims pid = EudiPidClaims.from(walletResponse);

        taraSession.setAuthFlowEndTime(Instant.now(clock));
        updateSession(taraSession, new EudiAuthenticationSuccessfulSessionUpdate(
                pid.personalAdministrativeNumber(), pid.issuingCountry(), pid.givenName(), pid.familyName(),
                pid.birthDate(), eudiConfigurationProperties.getLevelOfAssurance()));
        statisticsLogger.logExternalTransaction(taraSession);
        log.info("EUDI wallet {} transaction {} completed",
                value("tara.session.eudi.flow", taraSession.getEudiFlowType().name()),
                value("tara.session.eudi.transaction_id", transactionId));
    }

    private RuntimeException failAuthentication(TaraSession taraSession, Exception e) {
        ErrorCode errorCode = EudiExceptionTranslator.getErrorCode(e);
        boolean technicalError = EudiExceptionTranslator.isTechnicalError(errorCode);
        if (taraSession.getAuthFlowEndTime() == null) {
            taraSession.setAuthFlowEndTime(Instant.now(clock));
        }
        taraSession.getAuthenticationResult().setErrorCode(errorCode);
        statisticsLogger.logExternalTransaction(taraSession, technicalError ? e : null);
        return EudiExceptionTranslator.toErrorHandlerException(errorCode, e);
    }

    private void updateSession(@NonNull TaraSession taraSession, TaraSessionUpdate update) {
        taraSession.accept(update);
        SessionUtils.getHttpSession().setAttribute(TARA_SESSION, taraSession);
    }

    /**
     * The verifier uses the origin it is given verbatim, so it must be spelled as browsers report it.
     */
    private String getSiteOrigin() {
        return authConfigurationProperties.getSiteOrigin().toString();
    }

    private String createNonce() {
        byte[] nonce = new byte[NONCE_LENGTH_IN_BYTES];
        secureRandom.nextBytes(nonce);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
    }

    /**
     * What the page received from {@code navigator.credentials.get()}: the encrypted response of the wallet
     * ({@code credential.data.response}), or an OAuth error code of the wallet.
     */
    public record DcApiResponse(String response, String error) {

        @Override
        public String toString() {
            return "DcApiResponse[response=%s, error=%s]".formatted(response == null ? null : "[REDACTED]", error);
        }
    }

}
