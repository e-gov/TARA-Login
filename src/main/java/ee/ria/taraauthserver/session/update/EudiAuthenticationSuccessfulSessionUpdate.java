package ee.ria.taraauthserver.session.update;

import ee.ria.taraauthserver.config.properties.AuthenticationType;
import ee.ria.taraauthserver.config.properties.LevelOfAssurance;
import ee.ria.taraauthserver.session.SessionUtils;
import ee.ria.taraauthserver.session.TaraSession;
import lombok.Getter;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;

import java.time.LocalDate;
import java.util.Set;

import static ee.ria.taraauthserver.session.TaraAuthenticationState.NATURAL_PERSON_AUTHENTICATION_COMPLETED;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_CALLBACK;
import static ee.ria.taraauthserver.session.TaraAuthenticationState.WAITING_EUDI_DC_API_RESPONSE;
import static java.util.Objects.requireNonNull;

@Getter
@RequiredArgsConstructor
public class EudiAuthenticationSuccessfulSessionUpdate implements TaraSessionUpdate {

    @NonNull private final String idCode;
    @NonNull private final String country;
    @NonNull private final String firstName;
    @NonNull private final String lastName;
    @NonNull private final LocalDate dateOfBirth;
    @NonNull private final LevelOfAssurance levelOfAssurance;

    @Override
    public void apply(TaraSession session) {
        SessionUtils.assertSessionInState(session, Set.of(WAITING_EUDI_CALLBACK, WAITING_EUDI_DC_API_RESPONSE));
        TaraSession.AuthenticationResult authenticationResult = requireNonNull(session.getAuthenticationResult());
        if (!(authenticationResult instanceof TaraSession.EudiAuthenticationResult eudiAuthenticationResult)) {
            throw new IllegalStateException(
                    "Cannot mark EUDI wallet authentication as successful, wrong AuthenticationResult type");
        }
        eudiAuthenticationResult.setIdCode(idCode);
        eudiAuthenticationResult.setCountry(country);
        eudiAuthenticationResult.setFirstName(firstName);
        eudiAuthenticationResult.setLastName(lastName);
        eudiAuthenticationResult.setDateOfBirth(dateOfBirth);
        eudiAuthenticationResult.setSubject(country + idCode);
        eudiAuthenticationResult.setAmr(AuthenticationType.EUDI_WALLET);
        eudiAuthenticationResult.setAcr(levelOfAssurance);
        // The verifier hands the wallet response to anyone presenting the transaction id until it cleans the
        // transaction up, so the transaction is not kept in the session once the login is completed.
        session.setEudiSession(null);
        session.setState(NATURAL_PERSON_AUTHENTICATION_COMPLETED);
    }

}
