package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.authentication.eudi.EudiVerifierClient.WalletResponse;
import ee.ria.taraauthserver.error.ErrorCode;
import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.BIRTH_DATE;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.FAMILY_NAME;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.GIVEN_NAME;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.ID_CODE;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.ISSUING_COUNTRY;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.PID_NAMESPACE;
import static ee.ria.taraauthserver.authentication.eudi.EudiPidPresentationBuilder.json;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;
import static ee.ria.taraauthserver.error.ErrorCode.EUDI_PRESENTATION_REJECTED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class EudiPidClaimsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String DECODING_FAILED = "Presented PID cannot be decoded as an mdoc DeviceResponse: ";

    @Test
    void from_validPresentation_returnsPidClaims() {
        EudiPidClaims claims = from(presentation().build());

        assertEquals(new EudiPidClaims(ID_CODE, ISSUING_COUNTRY, GIVEN_NAME, FAMILY_NAME, LocalDate.parse(BIRTH_DATE)),
                claims);
    }

    @Test
    void from_birthDateWithoutFullDateTag_isRead() {
        EudiPidClaims claims = from(presentation().element("birth_date", "1980-02-29").build());

        assertEquals(LocalDate.of(1980, 2, 29), claims.birthDate());
    }

    @Test
    void from_presentationWithPadding_isRead() {
        String presentation = presentation().build();
        String padded = presentation + "=".repeat((4 - presentation.length() % 4) % 4);

        assertEquals(ID_CODE, from(padded).personalAdministrativeNumber());
    }

    @Test
    void from_elementOfOtherNamespace_isIgnored() {
        EudiPidClaims claims = from(presentation()
                .additionalElement("org.example.other", "given_name", "Other")
                .build());

        assertEquals(GIVEN_NAME, claims.givenName());
    }

    @Test
    void from_elementOnlyInOtherNamespace_rejected() {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID is missing mandatory claim \"given_name\"",
                () -> from(presentation()
                        .withoutElement("given_name")
                        .additionalElement("org.example.other", "given_name", "Other")
                        .build()));
    }

    @Test
    void from_elementSignedByDeviceOnly_rejected() {
        // What the device signs is asserted by the wallet, not by the issuer.
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID is missing mandatory claim \"given_name\"",
                () -> from(presentation()
                        .withoutElement("given_name")
                        .deviceSignedElement("given_name", "Other")
                        .build()));
    }

    @Test
    void from_elementSignedByIssuerAndDevice_issuerSignedIsRead() {
        EudiPidClaims claims = from(presentation().deviceSignedElement("given_name", "Other").build());

        assertEquals(GIVEN_NAME, claims.givenName());
    }

    @Test
    void from_secondPresentationOfPid_rejected() {
        String presentation = presentation().build();
        String vpToken = json(Map.of("pid", List.of(presentation, presentation)));

        assertFailure(EUDI_PRESENTATION_REJECTED,
                "Wallet response vp_token carries 2 presentations of credential \"pid\" instead of one",
                () -> from(walletResponse(vpToken)));
    }

    @Test
    void from_otherCredentialId_rejected() {
        String vpToken = json(Map.of("mdl", List.of(presentation().build())));

        assertFailure(EUDI_PRESENTATION_REJECTED, "Wallet response vp_token does not carry exactly the credential \"pid\"",
                () -> from(walletResponse(vpToken)));
    }

    @Test
    void from_presentationNotAString_rejected() {
        String vpToken = json(Map.of("pid", List.of(Map.of("payload", "e30", "signatures", List.of()))));

        assertFailure(EUDI_PRESENTATION_REJECTED,
                "Wallet response vp_token carries a presentation that is not a string",
                () -> from(walletResponse(vpToken)));
    }

    @Test
    void from_secondDocument_rejected() {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented DeviceResponse carries 2 documents instead of one",
                () -> from(presentation().withDocument(presentation()).build()));
    }

    @Test
    void from_noDocuments_rejected() {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented DeviceResponse carries 0 documents instead of one",
                () -> from(presentation().withoutDocuments().build()));
    }

    @Test
    void from_documentWithoutDeviceSigned_rejected() {
        // The parser leaves out a document it cannot read.
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented DeviceResponse carries 0 documents instead of one",
                () -> from(presentation().withoutDeviceSigned().build()));
    }

    @Test
    void from_credentialOfOtherType_rejected() {
        assertFailure(EUDI_PRESENTATION_REJECTED,
                "Presented credential is not a PID, its docType is \"org.iso.18013.5.1.mDL\"",
                () -> from(presentation().docType("org.iso.18013.5.1.mDL").build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"personal_administrative_number", "issuing_country", "given_name", "family_name", "birth_date"})
    void from_mandatoryClaimNotPresented_rejected(String claim) {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID is missing mandatory claim \"" + claim + "\"",
                () -> from(presentation().withoutElement(claim).build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"personal_administrative_number", "given_name"})
    void from_mandatoryClaimBlank_rejected(String claim) {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID is missing mandatory claim \"" + claim + "\"",
                () -> from(presentation().element(claim, " ").build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"personal_administrative_number", "issuing_country", "given_name", "family_name", "birth_date"})
    void from_mandatoryClaimNotAString_rejected(String claim) {
        for (Object value : List.of(Map.of("value", "x"), List.of("x"), 47101010033L, true, "x".getBytes())) {
            assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID claim \"" + claim + "\" is not a string",
                    () -> from(presentation().element(claim, value).build()));
        }
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID claim \"" + claim + "\" is not a string",
                () -> from(presentation().element(claim, null).build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"E", "EST", "ee", "E1", " EE", "EE "})
    void from_issuingCountryNotAlpha2Code_rejected(String issuingCountry) {
        // Otherwise "E" + "E4710..." would give the same subject as "EE" + "4710...".
        assertFailure(EUDI_PRESENTATION_REJECTED,
                "Presented PID claim \"issuing_country\" is not an ISO 3166-1 alpha-2 country code",
                () -> from(presentation().element("issuing_country", issuingCountry).build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"01.01.1971", "1971-01-01T00:00:00Z", "1971-02-30"})
    void from_birthDateNotIsoDate_rejected(String birthDate) {
        assertFailure(EUDI_PRESENTATION_REJECTED, "Presented PID claim \"birth_date\" is not an ISO date",
                () -> from(presentation().element("birth_date", birthDate).build()));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "not base64url",
            "",
            "aGVsbG8",   // text
            "gA",        // an empty CBOR array
            "oA",        // an empty CBOR map
            "omd2ZXJzaW9uYzEuMGlkb2N1bWVudHOA"}) // version and documents, but no status
    void from_notADeviceResponse_failsWithInternalError(String presentation) {
        EudiPresentationFailedException exception = assertThrows(EudiPresentationFailedException.class,
                () -> from(presentation));

        assertEquals(EUDI_INTERNAL_ERROR, exception.getErrorCode());
    }

    @Test
    void from_notBase64Url_failsWithInternalError() {
        assertFailure(EUDI_INTERNAL_ERROR, DECODING_FAILED + "it is not base64url-encoded", () -> from("a+b/c"));
    }

    @Test
    void from_truncatedDeviceResponse_failsWithInternalError() {
        String presentation = presentation().build();

        assertFailure(EUDI_INTERNAL_ERROR, DECODING_FAILED + "it is not a CBOR DeviceResponse",
                () -> from(presentation.substring(0, presentation.length() / 2 / 4 * 4)));
    }

    @Test
    void from_statusNotOk_failsWithInternalError() {
        assertFailure(EUDI_INTERNAL_ERROR, DECODING_FAILED + "its status is not OK",
                () -> from(presentation().status(10).build()));
    }

    @Test
    void from_issuerSignedItemWithoutIdentifier_failsWithInternalError() {
        assertFailure(EUDI_INTERNAL_ERROR, DECODING_FAILED + "it has an issuer-signed item that cannot be decoded",
                () -> from(presentation().malformedIssuerSignedItem().build()));
    }

    @Test
    void from_elementTwiceInNamespace_failsWithInternalError() {
        assertFailure(EUDI_INTERNAL_ERROR,
                DECODING_FAILED + "it has data element \"given_name\" more than once in a namespace",
                () -> from(presentation().additionalElement(PID_NAMESPACE, "given_name", "Other").build()));
    }

    @Test
    void failureMessages_neverCarryClaimValues() {
        EudiPresentationFailedException exception = assertThrows(EudiPresentationFailedException.class,
                () -> from(presentation().element("birth_date", "secret-" + ID_CODE).build()));

        assertFalse(exception.getMessage().contains(ID_CODE));
    }

    private static EudiPidPresentationBuilder presentation() {
        return new EudiPidPresentationBuilder();
    }

    private static EudiPidClaims from(String presentation) {
        return from(walletResponse(json(Map.of("pid", List.of(presentation)))));
    }

    private static EudiPidClaims from(WalletResponse walletResponse) {
        return EudiPidClaims.from(walletResponse);
    }

    private static WalletResponse walletResponse(String vpToken) {
        return new WalletResponse(JSON.readTree(vpToken), null);
    }

    private static void assertFailure(ErrorCode errorCode, String message, Runnable call) {
        EudiPresentationFailedException exception = assertThrows(EudiPresentationFailedException.class, call::run);
        assertEquals(errorCode, exception.getErrorCode());
        assertEquals(message, exception.getMessage());
    }

}
