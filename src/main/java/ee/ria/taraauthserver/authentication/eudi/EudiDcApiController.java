package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.AuthEudiService.DcApiResponse;
import ee.ria.taraauthserver.session.TaraSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.servlet.view.RedirectView;

import java.util.Set;

import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.EUDI_VIEW;
import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.redirectToAuthInit;
import static ee.ria.taraauthserver.authentication.eudi.EudiControllerSupport.validateSession;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;
import static net.logstash.logback.argument.StructuredArguments.value;
import static net.logstash.logback.marker.Markers.append;

/**
 * Digital Credentials API flow: the page passes the signed request object of the verifier to
 * {@code navigator.credentials.get()}, the browser lets the user choose a wallet on this device or on another one, and
 * the page posts the wallet's encrypted response here. Only the session that started the transaction can complete it.
 */
@Slf4j
@Controller
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.enabled")
@ConditionalOnProperty(value = "tara.auth-methods.eudi-wallet.dc-api.enabled", matchIfMissing = true)
@RequiredArgsConstructor
public class EudiDcApiController {
    private static final int DC_API_ERROR_NAME_MAX_LENGTH = 64;
    private static final int DC_API_ERROR_MESSAGE_MAX_LENGTH = 512;

    private final AuthEudiService authEudiService;

    @PostMapping(value = "/auth/eudi/dc-api/init", produces = MediaType.TEXT_HTML_VALUE)
    public String initAuthentication(TaraSession taraSession, Model model) {
        log.info("Initiating EUDI wallet Digital Credentials API authentication session");
        validateSession(taraSession, Set.of(INIT_AUTH_PROCESS));

        String request = authEudiService.startDcApiAuthentication(taraSession);
        model.addAttribute("eudiDcApiRequest", request);
        return EUDI_VIEW;
    }

    /**
     * Completes the login with the wallet's response. The page then continues to {@code /auth/accept}.
     */
    @PostMapping(value = "/auth/eudi/dc-api/response", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Void> response(TaraSession taraSession,
                                         @RequestBody(required = false) DcApiResponse dcApiResponse) {
        log.info("Handling EUDI wallet Digital Credentials API response");
        validateSession(taraSession, Set.of(WAITING_EUDI_DC_API_RESPONSE));

        authEudiService.completeDcApiAuthentication(taraSession, dcApiResponse);
        return ResponseEntity.noContent().build();
    }

    /**
     * Reported by the page when {@code navigator.credentials.get()} fails for a reason other than the user dismissing
     * the browser's dialog. Always ends the login.
     */
    @PostMapping(value = "/auth/eudi/dc-api/error", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Void> error(TaraSession taraSession, @RequestBody DcApiError dcApiError) {
        validateSession(taraSession, Set.of(WAITING_EUDI_DC_API_RESPONSE));

        String errorName = StringUtils.abbreviate(dcApiError.name(), DC_API_ERROR_NAME_MAX_LENGTH);
        String errorMessage = StringUtils.abbreviate(dcApiError.message(), DC_API_ERROR_MESSAGE_MAX_LENGTH);
        log.error(append("tara.session.eudi.dc_api_error_message", errorMessage),
                "Client-side Digital Credentials API error: {}",
                value("tara.session.eudi.dc_api_error_name", errorName));
        throw authEudiService.failDcApiAuthentication(taraSession, errorName);
    }

    @PostMapping(value = "/auth/eudi/dc-api/cancel", produces = MediaType.TEXT_HTML_VALUE)
    public RedirectView cancelAuthentication(TaraSession taraSession) {
        log.info("Canceling EUDI wallet Digital Credentials API authentication");
        validateSession(taraSession, Set.of(WAITING_EUDI_DC_API_RESPONSE));

        authEudiService.cancelAuthentication(taraSession);
        return redirectToAuthInit(taraSession);
    }

    /**
     * The {@code name} and {@code message} of the exception {@code navigator.credentials.get()} rejected with.
     */
    record DcApiError(String name, String message) {
    }

}
