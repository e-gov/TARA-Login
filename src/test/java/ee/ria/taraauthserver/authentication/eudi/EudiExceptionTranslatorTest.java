package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.VerifierRejectionException;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpClientErrorException;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;

class EudiExceptionTranslatorTest {

    @Test
    void summarizeCause_invalidMdocDocuments_keepsSummaryAndDocumentErrors() {
        String cause = "vp_token is not valid: DeviceResponse contains invalid documents: "
                + "Document at index '0' with docType 'GIVEN_NAME' contains the following errors: "
                + "'X5CNotTrusted(cause=GIVEN_NAME), InvalidIssuerSignature, "
                + "eu.europa.ec.eudi.verifier.endpoint.adapter.out.mso.DocumentError$DocumentStatusCheckFailed@1b2c3d, "
                + "InvalidIssuerSignature'null";

        assertEquals("vp_token is not valid [X5CNotTrusted, InvalidIssuerSignature, DocumentStatusCheckFailed]",
                EudiExceptionTranslator.summarizeCause(cause));
    }

    @Test
    void summarizeCause_invalidMdocDocumentsOfDcApiResponse_keepsSummaryAndDocumentErrors() {
        // The description of a rejected Digital Credentials API response.
        String description = "DeviceResponse contains invalid documents: Document at index '0' with docType "
                + "'eu.europa.ec.eudi.pid.1' contains the following errors: 'InvalidDeviceSignature'";

        assertEquals("DeviceResponse contains invalid documents [InvalidDeviceSignature]",
                EudiExceptionTranslator.summarizeCause(description));
    }

    @Test
    void summarizeCause_undecodableVpToken_dropsExceptionMessage() {
        String cause = "vp_token is not valid: Failed to decode vp_token, Unexpected JSON token at offset 9: "
                + "Expected quotation mark '\"', but had 'G' instead at path: $\nJSON input: {\"pid\":[GIVEN_NAME]}";

        assertEquals("vp_token is not valid", EudiExceptionTranslator.summarizeCause(cause));
    }

    @Test
    void summarizeCause_invalidEncryptedResponse_dropsExceptionMessage() {
        assertEquals("Encrypted response is not valid", EudiExceptionTranslator.summarizeCause(
                "Encrypted response is not valid: 'Encrypted JWT rejected: GIVEN_NAME'"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Incorrect state",
            "Missing vp_token",
            "Expected 'vp_token' to be posted by wallet but was not.",
            "vp_token does not satisfy all the required credential sets of the query",
            "Unexpected response mode. Expected DirectPostJwt, actual DirectPost"})
    void summarizeCause_fixedText_keptAsIs(String cause) {
        assertEquals(cause, EudiExceptionTranslator.summarizeCause(cause));
    }

    @Test
    void summarizeCause_listOfValues_dropsValues() {
        assertEquals("MSO uses unsupported revocation mechanisms. Used", EudiExceptionTranslator.summarizeCause(
                "MSO uses unsupported revocation mechanisms. Used: 'x', allowed: 'y'"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"<script>GIVEN_NAME</script>", "\"error\"\n: GIVEN_NAME"})
    void summarizeCause_unexpectedText_notLogged(String cause) {
        assertEquals("unrecognised cause", EudiExceptionTranslator.summarizeCause(cause));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" "})
    void summarizeCause_noCause_saysSo(String cause) {
        assertEquals("no cause given", EudiExceptionTranslator.summarizeCause(cause));
    }

    @ParameterizedTest
    @CsvSource({
            "InvalidResponseCode, EUDI_CALLBACK_INVALID",
            "PresentationNotSubmitted, EUDI_CALLBACK_INVALID",
            "SomethingElse, EUDI_INTERNAL_ERROR"})
    void getCallbackFailure_mapsVerifierError(String error, ErrorCode errorCode) {
        EudiPresentationFailedException failure = EudiExceptionTranslator.getCallbackFailure(rejection(error), "tx");

        assertEquals(errorCode, failure.getErrorCode());
        assertEquals("EUDI verifier returned no wallet response for the callback of transaction tx: " + error,
                failure.getMessage());
    }

    @ParameterizedTest
    @CsvSource({
            "InvalidVpToken, EUDI_PRESENTATION_REJECTED",
            "MissingVpToken, EUDI_PRESENTATION_REJECTED",
            "RequiredCredentialSetNotSatisfied, EUDI_PRESENTATION_REJECTED",
            "InvalidEncryptedResponse, EUDI_CALLBACK_INVALID",
            "UnexpectedResponseMode, EUDI_CALLBACK_INVALID",
            "PresentationNotInExpectedState, EUDI_CALLBACK_INVALID",
            "PresentationNotFound, EUDI_INTERNAL_ERROR",
            "SomethingElse, EUDI_INTERNAL_ERROR"})
    void getDcApiSubmissionFailure_mapsVerifierError(String error, ErrorCode errorCode) {
        assertEquals(errorCode, EudiExceptionTranslator.getDcApiSubmissionFailure(rejection(error), "tx").getErrorCode());
    }

    @Test
    void getDcApiSubmissionFailure_noErrorCode_internalError() {
        VerifierRejectionException rejection = VerifierRejectionException.of(HttpClientErrorException.create(
                HttpStatus.BAD_REQUEST, "Bad Request", HttpHeaders.EMPTY, new byte[0], UTF_8));

        assertEquals(ErrorCode.EUDI_INTERNAL_ERROR,
                EudiExceptionTranslator.getDcApiSubmissionFailure(rejection, "tx").getErrorCode());
    }

    @ParameterizedTest
    @CsvSource({
            "access_denied, EUDI_USER_CANCEL, access_denied",
            "invalid_request, EUDI_PRESENTATION_REJECTED, invalid_request",
            "'<b>GIVEN_NAME</b>', EUDI_PRESENTATION_REJECTED, that is not an error code"})
    void getWalletErrorFailure_mapsAndSanitizesError(String walletError, ErrorCode errorCode, String loggedError) {
        EudiPresentationFailedException failure = EudiExceptionTranslator.getWalletErrorFailure(walletError, "tx");

        assertEquals(errorCode, failure.getErrorCode());
        assertEquals("Wallet answered transaction tx with error " + loggedError, failure.getMessage());
    }

    private static VerifierRejectionException rejection(String error) {
        return VerifierRejectionException.of(HttpClientErrorException.create(HttpStatus.BAD_REQUEST, "Bad Request",
                HttpHeaders.EMPTY, ("{\"error\":\"" + error + "\"}").getBytes(UTF_8), UTF_8));
    }

}
