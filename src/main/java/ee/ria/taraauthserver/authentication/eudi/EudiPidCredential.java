package ee.ria.taraauthserver.authentication.eudi;

import ee.ria.taraauthserver.error.exceptions.EudiPresentationFailedException;
import eu.europa.esig.dss.attestation.mdoc.MdocDeviceResponseParser;
import eu.europa.esig.dss.attestation.mdoc.creation.MdocIssuerSignedItem;
import eu.europa.esig.dss.attestation.mdoc.model.MdocDeviceResponse;
import eu.europa.esig.dss.attestation.mdoc.model.MdocDocument;
import eu.europa.esig.dss.cbades.cbor.CBORObject;
import eu.europa.esig.dss.model.InMemoryDocument;

import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static ee.ria.taraauthserver.error.ErrorCode.EUDI_INTERNAL_ERROR;

/**
 * A document of an ISO/IEC 18013-5 mdoc {@code DeviceResponse}, which the verifier returns as base64url-encoded CBOR,
 * exactly as it received it.
 * <p>
 * The presentation is only decoded here. Verifying it is the task of the verifier: neither the issuer signature and
 * certificate chain, nor the validity period, nor the value digests, nor the device signature, nor the status of the
 * credential is checked, so the data elements are as trustworthy as the verifier and the connection to it.
 * <p>
 * Only issuer-signed data elements are read. Device-signed ones are asserted by the wallet, not by the issuer.
 * <p>
 * Every failure is a {@link EudiPresentationFailedException} with {@code EUDI_INTERNAL_ERROR}: the verifier has
 * accepted the presentation, so a presentation that cannot be decoded points to the verifier or to the way it was
 * reached. The messages never carry data element values.
 */
final class EudiPidCredential {

    private static final long STATUS_OK = 0;

    private final String docType;
    private final Map<String, Map<String, Element>> issuerSignedElements;

    private EudiPidCredential(String docType, Map<String, Map<String, Element>> issuerSignedElements) {
        this.docType = docType;
        this.issuerSignedElements = issuerSignedElements;
    }

    /**
     * @param deviceResponse the base64url-encoded CBOR {@code DeviceResponse}
     * @return its documents
     */
    static List<EudiPidCredential> parse(String deviceResponse) {
        byte[] cbor;
        try {
            cbor = Base64.getUrlDecoder().decode(deviceResponse);
        } catch (IllegalArgumentException e) {
            throw malformed("it is not base64url-encoded");
        }
        MdocDeviceResponse response;
        try {
            response = new MdocDeviceResponseParser(new InMemoryDocument(cbor)).parse();
        } catch (RuntimeException e) {
            // The parser reports invalid input with several unchecked exception types.
            throw malformed("it is not a CBOR DeviceResponse");
        }
        if (response.getStatus() != STATUS_OK) {
            throw malformed("its status is not OK");
        }
        return response.getDocuments().stream()
                .map(EudiPidCredential::of)
                .toList();
    }

    String getDocType() {
        return docType;
    }

    /**
     * @return an issuer-signed data element
     */
    Optional<Element> findElement(String namespace, String identifier) {
        return Optional.ofNullable(issuerSignedElements.getOrDefault(namespace, Map.of()).get(identifier));
    }

    private static EudiPidCredential of(MdocDocument document) {
        Map<String, Map<String, Element>> elements = new HashMap<>();
        document.getIssuerSigned().getNamespaces().forEach((namespace, items) ->
                elements.put(namespace, elementsOf(items)));
        return new EudiPidCredential(document.getDocType(), elements);
    }

    private static Map<String, Element> elementsOf(List<MdocIssuerSignedItem> items) {
        Map<String, Element> elements = new HashMap<>();
        for (MdocIssuerSignedItem item : items) {
            String identifier;
            Object value;
            try {
                // An item is decoded on first access.
                identifier = item.getName();
                value = item.getValue();
            } catch (RuntimeException e) {
                throw malformed("it has an issuer-signed item that cannot be decoded");
            }
            if (elements.putIfAbsent(identifier, Element.of(value)) != null) {
                throw malformed("it has data element \"" + identifier + "\" more than once in a namespace");
            }
        }
        return elements;
    }

    private static EudiPresentationFailedException malformed(String reason) {
        return new EudiPresentationFailedException(EUDI_INTERNAL_ERROR,
                "Presented PID cannot be decoded as an mdoc DeviceResponse: " + reason);
    }

    /**
     * The value of a data element.
     *
     * @param text the value when it is a CBOR text string, tagged (e.g. {@code full-date}) or not, otherwise
     *             {@code null}
     */
    record Element(String text) {

        private static Element of(Object value) {
            return new Element(value instanceof CBORObject cbor && cbor.isUnicodeString()
                    ? cbor.getValueAsString()
                    : null);
        }
    }

}
