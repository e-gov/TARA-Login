package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.config.properties.AuthenticationType;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraAuthenticationState;
import ee.ria.taraauthserver.session.TaraSession;
import ee.ria.taraauthserver.utils.RequestUtils;
import lombok.experimental.UtilityClass;
import org.apache.hc.core5.net.URIBuilder;
import org.springframework.web.servlet.view.RedirectView;

import java.util.Set;

import static ee.ria.taraauthserver.error.ErrorCode.INVALID_REQUEST;
import static ee.ria.taraauthserver.utils.RequestUtils.LANG_PARAM_NAME;

@UtilityClass
class EudiControllerSupport {
    static final String EUDI_VIEW = "eudiView";

    static void validateSession(TaraSession taraSession, Set<TaraAuthenticationState> allowedStates) {
        SessionUtils.assertSessionInState(taraSession, allowedStates);
        if (!taraSession.getAllowedAuthMethods().contains(AuthenticationType.EUDI_WALLET)) {
            throw new BadRequestException(INVALID_REQUEST, "EUDI wallet authentication method is not allowed");
        }
    }

    static RedirectView redirectToAuthInit(TaraSession taraSession) {
        URIBuilder authInitUriBuilder = new URIBuilder()
                .appendPath("/auth/init")
                .addParameter("login_challenge", taraSession.getLoginRequestInfo().getChallenge());
        String chosenLanguage = RequestUtils.getLangParamValue(taraSession);
        if (chosenLanguage != null) {
            authInitUriBuilder.addParameter(LANG_PARAM_NAME, chosenLanguage);
        }
        return new RedirectView(authInitUriBuilder.toString());
    }

}
