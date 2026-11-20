package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.PresentationEvent;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.PresentationEvents;
import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.VerifierRejectionException;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.error.exceptions.BadRequestException;
import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import ee.ria.taraauthserver.error.exceptions.ServiceNotAvailableException;
import ee.ria.taraauthserver.error.exceptions.TaraException;
import lombok.experimental.UtilityClass;
import org.apache.commons.lang3.StringUtils;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_PRESENTATION_EXPIRED;
import static ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.EVENT_WALLET_FAILED_TO_POST_RESPONSE;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_CALLBACK_INVALID;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_PRESENTATION_REJECTED;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_TIMEOUT;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_USER_CANCEL;

@UtilityClass
public class EudiExceptionTranslator {

    /**
     * Caused by the user, the wallet, the presented credential or whoever produced the callback, not by TARA or the
     * verifier.
     */
    private static final Set<ErrorCode> USER_ERRORS = Set.of(
            EUDI_USER_CANCEL,
            EUDI_TIMEOUT,
            EUDI_PRESENTATION_REJECTED,
            EUDI_CALLBACK_INVALID);

    /**
     * The OAuth error a wallet returns when the user declines to present.
     */
    static final String WALLET_ERROR_ACCESS_DENIED = "access_denied";

    /**
     * Errors of the verifier's wallet response reading: nothing has been accepted for the transaction yet (also after a
     * rejected wallet response or after expiry), or the response code does not match the accepted wallet response.
     */
    private static final Set<String> RESULT_NOT_AVAILABLE_ERRORS = Set.of(
            "PresentationNotSubmitted",
            "InvalidResponseCode");
    /**
     * Errors of a Digital Credentials API response the verifier could decrypt, but whose presentation it did not
     * accept.
     */
    private static final Set<String> DC_API_PRESENTATION_ERRORS = Set.of(
            "InvalidVpToken",
            "MissingVpToken",
            "RequiredCredentialSetNotSatisfied");
    /**
     * Errors of a Digital Credentials API response that is not an encrypted response to this transaction, or of a
     * transaction that has already been answered or has expired.
     */
    private static final Set<String> DC_API_RESPONSE_ERRORS = Set.of(
            "InvalidEncryptedResponse",
            "UnexpectedResponseMode",
            "PresentationNotInExpectedState");

    /**
     * The fixed text that starts every cause the verifier writes, e.g. {@code vp_token is not valid}. What follows its
     * first ':' or '[' may be built from the wallet's input or from exception messages, so it is never logged as is.
     */
    private static final Pattern CAUSE_SUMMARY = Pattern.compile("[A-Za-z0-9_ .,'/-]{1,128}");
    /**
     * An error of a document of a rejected mdoc DeviceResponse, which the verifier lists by name in a cause, e.g.
     * {@code contains the following errors: 'InvalidIssuerSignature, X5CNotTrusted(cause=...)'}.
     */
    private static final Pattern CAUSE_DOCUMENT_ERROR = Pattern.compile("\\b(MissingValidityInfo|ExpiredValidityInfo"
            + "|IssuerKeyIsNotEC|InvalidIssuerSignature|X5CNotTrusted|DocumentTypeNotMatching|InvalidIssuerSignedItems"
            + "|NoMatchingX5CShouldBe|DocumentHasBeenRevoked|MissingDeviceSigned|DeviceKeyNotAuthorizedToSignItems"
            + "|DevicePublicKeyCannotBeParsed|DeviceKeyIsNotEC|InvalidDeviceSignature|DocumentStatusCheckFailed)\\b");
    /**
     * An OAuth error code as a wallet returns it, e.g. {@code access_denied}.
     */
    private static final Pattern WALLET_ERROR = Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final int MAX_LOGGED_ERROR_CODES = 10;

    public static ErrorCode getErrorCode(Exception e) {
        if (e instanceof TaraException taraException) {
            return taraException.getErrorCode();
        }
        return EUDI_INTERNAL_ERROR;
    }

    public static boolean isTechnicalError(ErrorCode errorCode) {
        return !USER_ERRORS.contains(errorCode);
    }

    /**
     * A failure of the verifier is a gateway error; everything else is answered as a bad request.
     */
    public static RuntimeException toErrorHandlerException(ErrorCode errorCode, Exception e) {
        if (e instanceof ServiceNotAvailableException || e instanceof BadRequestException) {
            return (RuntimeException) e;
        }
        return errorCode == EUDI_INTERNAL_ERROR
                ? new ServiceNotAvailableException(errorCode, e.getMessage(), e)
                : new BadRequestException(errorCode, e.getMessage());
    }

    /**
     * The verifier keeps a transaction waiting after rejecting a wallet response, and its only terminal states visible
     * to a backend are in the event log: a wallet response it rejected and the expiry of the transaction. An accepted
     * wallet response outranks both, as it is the result to read.
     *
     * @return the failure of a transaction without an accepted wallet response, empty while it waits for the wallet
     */
    public static Optional<EudiPresentationFailedException> getFailure(PresentationEvents events,
                                                                         String transactionId) {
        Optional<PresentationEvent> rejection = events.find(EVENT_WALLET_FAILED_TO_POST_RESPONSE);
        if (rejection.isPresent()) {
            // The rejected vp_token of the event is never read.
            return Optional.of(new EudiPresentationFailedException(EUDI_PRESENTATION_REJECTED,
                    "EUDI verifier rejected the wallet response of transaction %s: %s"
                            .formatted(transactionId, summarizeCause(rejection.get().cause()))));
        }
        if (events.contains(EVENT_PRESENTATION_EXPIRED)) {
            return Optional.of(new EudiPresentationFailedException(EUDI_TIMEOUT,
                    "EUDI verifier transaction %s expired".formatted(transactionId)));
        }
        return Optional.empty();
    }

    /**
     * Translates the verifier's refusal to return the wallet response for the response code of a same-device callback.
     */
    public static EudiPresentationFailedException getCallbackFailure(VerifierRejectionException e,
                                                                     String transactionId) {
        ErrorCode errorCode = e.getError() != null && RESULT_NOT_AVAILABLE_ERRORS.contains(e.getError())
                ? EUDI_CALLBACK_INVALID
                : EUDI_INTERNAL_ERROR;
        return new EudiPresentationFailedException(errorCode,
                "EUDI verifier returned no wallet response for the callback of transaction %s: %s"
                        .formatted(transactionId, e.getMessage()));
    }

    /**
     * Translates the verifier's rejection of a response the browser received through the Digital Credentials API.
     */
    public static EudiPresentationFailedException getDcApiSubmissionFailure(VerifierRejectionException e,
                                                                            String transactionId) {
        String error = e.getError();
        ErrorCode errorCode = EUDI_INTERNAL_ERROR;
        if (error != null && DC_API_PRESENTATION_ERRORS.contains(error)) {
            errorCode = EUDI_PRESENTATION_REJECTED;
        } else if (error != null && DC_API_RESPONSE_ERRORS.contains(error)) {
            errorCode = EUDI_CALLBACK_INVALID;
        }
        return new EudiPresentationFailedException(errorCode,
                "EUDI verifier rejected the Digital Credentials API response of transaction %s: %s"
                        .formatted(transactionId, e.getMessage()));
    }

    /**
     * Reduces the verifier's description of a failed validation to its fixed summary and the document errors it names,
     * so that no fragment of the rejected presentation reaches the log.
     */
    static String summarizeCause(String cause) {
        if (StringUtils.isBlank(cause)) {
            return "no cause given";
        }
        int end = StringUtils.indexOfAny(cause, ':', '[');
        String summary = (end < 0 ? cause : cause.substring(0, end)).strip();
        Set<String> codes = new LinkedHashSet<>();
        Matcher documentErrors = CAUSE_DOCUMENT_ERROR.matcher(cause);
        while (codes.size() < MAX_LOGGED_ERROR_CODES && documentErrors.find()) {
            codes.add(documentErrors.group(1));
        }
        if (summary.isEmpty() && !codes.isEmpty()) {
            return codes.toString();
        }
        if (!CAUSE_SUMMARY.matcher(summary).matches()) {
            summary = "unrecognised cause";
        }
        return codes.isEmpty() ? summary : summary + " " + codes;
    }

    /**
     * Translates the OAuth error of a wallet response, which the verifier accepts without checking its value.
     */
    public static EudiPresentationFailedException getWalletErrorFailure(String walletError,
                                                                        String transactionId) {
        ErrorCode errorCode = WALLET_ERROR_ACCESS_DENIED.equals(walletError)
                ? EUDI_USER_CANCEL
                : EUDI_PRESENTATION_REJECTED;
        return new EudiPresentationFailedException(errorCode,
                "Wallet answered transaction %s with error %s".formatted(transactionId,
                        walletError != null && WALLET_ERROR.matcher(walletError).matches()
                                ? walletError
                                : "that is not an error code"));
    }

}
