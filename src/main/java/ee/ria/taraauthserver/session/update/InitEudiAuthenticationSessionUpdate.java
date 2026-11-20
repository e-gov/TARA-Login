package ee.ria.taraauthserver.session.update;

import ee.ria.taraauthserver.config.properties.AuthenticationType;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraSession;
import ee.ria.taraauthserver.session.TaraSession.EudiFlow;
import lombok.NonNull;
import lombok.ToString;
import lombok.Value;

import java.time.Instant;

import static ee.ria.taraauthserver.session.TaraAuthenticationState.INIT_AUTH_PROCESS;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_CALLBACK;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;

@Value
public class InitEudiAuthenticationSessionUpdate implements TaraSessionUpdate {

    @NonNull EudiFlow flow;
    @ToString.Exclude
    @NonNull String transactionId;
    /**
     * Only the same-device flow has a page that polls.
     */
    String web2AppPollToken;
    @NonNull Instant authFlowStartTime;

    @Override
    public void apply(TaraSession session) {
        SessionUtils.assertSessionInState(session, INIT_AUTH_PROCESS);

        session.setEudiSession(new TaraSession.EudiSession(transactionId));
        session.setEudiFlowType(flow);
        session.setEudiWeb2AppPollToken(web2AppPollToken);
        session.setAuthFlowStartTime(authFlowStartTime);

        TaraSession.EudiAuthenticationResult authenticationResult = new TaraSession.EudiAuthenticationResult();
        authenticationResult.setAmr(AuthenticationType.EUDI_WALLET);
        session.setAuthenticationResult(authenticationResult);

        session.setState(switch (flow) {
            case WEB2APP -> WAITING_EUDI_CALLBACK;
            case DC_API -> WAITING_EUDI_DC_API_RESPONSE;
        });
    }

}
