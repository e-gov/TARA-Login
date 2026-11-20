package ee.ria.taraauthserver.authentication.eudi;

import co.nstant.in.cbor.CborEncoder;
import co.nstant.in.cbor.CborException;
import co.nstant.in.cbor.model.Array;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.NegativeInteger;
import co.nstant.in.cbor.model.SimpleValue;
import co.nstant.in.cbor.model.UnicodeString;
import co.nstant.in.cbor.model.UnsignedInteger;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds a PID presentation as a wallet posts it to the verifier and the verifier returns it in {@code vp_token}: a
 * base64url-encoded ISO/IEC 18013-5 {@code DeviceResponse} with one document, whose mobile security object is signed
 * with ES256 by {@link EudiTestPidIssuer#TRUSTED} and whose device authentication is signed by a device key of its own.
 * The login service only decodes it.
 */
class EudiPidPresentationBuilder {

    static final String PID_DOC_TYPE = "eu.europa.ec.eudi.pid.1";
    static final String PID_NAMESPACE = "eu.europa.ec.eudi.pid.1";
    static final String ID_CODE = "47101010033";
    static final String GIVEN_NAME = "Mari-Liis";
    static final String FAMILY_NAME = "Männik";
    static final String BIRTH_DATE = "1971-01-01";
    static final String ISSUING_COUNTRY = "EE";

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String SIGNATURE_ALGORITHM_ES256 = "SHA256withECDSAinP1363Format";
    private static final long COSE_ALGORITHM_ES256 = -7;
    private static final long COSE_HEADER_ALGORITHM = 1;
    private static final long COSE_HEADER_X5CHAIN = 33;
    private static final long TAG_ENCODED_CBOR = 24;
    private static final long TAG_DATE_TIME = 0;
    private static final long TAG_FULL_DATE = 1004;

    private final Map<String, List<DataItem>> issuerSignedItems = new LinkedHashMap<>();
    private final Map<String, DataItem> deviceSignedElements = new LinkedHashMap<>();
    private final List<EudiPidPresentationBuilder> furtherDocuments = new ArrayList<>();
    private final KeyPair deviceKeyPair;
    private String docType = PID_DOC_TYPE;
    private long status = 0;
    private int nextDigestId = 0;
    private boolean documents = true;
    private boolean deviceSigned = true;

    EudiPidPresentationBuilder() {
        try {
            deviceKeyPair = EudiTestPidIssuer.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        element("family_name", FAMILY_NAME);
        element("given_name", GIVEN_NAME);
        element("birth_date", fullDate(BIRTH_DATE));
        element("personal_administrative_number", ID_CODE);
        element("issuing_country", ISSUING_COUNTRY);
        element("issuing_authority", "Test PID issuer");
    }

    /**
     * A date as the PID rulebook encodes it: a text string with the {@code full-date} tag.
     */
    static DataItem fullDate(String date) {
        DataItem fullDate = new UnicodeString(date);
        fullDate.setTag(TAG_FULL_DATE);
        return fullDate;
    }

    /**
     * Sets an issuer-signed data element of the PID namespace.
     */
    EudiPidPresentationBuilder element(String identifier, Object value) {
        withoutElement(identifier);
        return additionalElement(PID_NAMESPACE, identifier, value);
    }

    EudiPidPresentationBuilder withoutElement(String identifier) {
        issuerSignedItems.computeIfAbsent(PID_NAMESPACE, key -> new ArrayList<>()).removeIf(item ->
                identifier.equals(((UnicodeString) get(item, "elementIdentifier")).getString()));
        return this;
    }

    /**
     * Adds an issuer-signed data element, also when the namespace already has one with the same identifier.
     */
    EudiPidPresentationBuilder additionalElement(String namespace, String identifier, Object value) {
        List<DataItem> items = issuerSignedItems.computeIfAbsent(namespace, key -> new ArrayList<>());
        int digestId = nextDigestId++;
        items.add(map(
                "digestID", new UnsignedInteger(digestId),
                "random", new ByteString(("random-salt-%04d".formatted(digestId)).getBytes(StandardCharsets.US_ASCII)),
                "elementIdentifier", new UnicodeString(identifier),
                "elementValue", cbor(value)));
        return this;
    }

    /**
     * Adds an issuer-signed item without an element identifier.
     */
    EudiPidPresentationBuilder malformedIssuerSignedItem() {
        issuerSignedItems.get(PID_NAMESPACE).add(map(
                "digestID", new UnsignedInteger(999),
                "random", new ByteString(new byte[16]),
                "elementValue", new UnicodeString("value")));
        return this;
    }

    /**
     * Sets a data element of the PID namespace that only the device has signed.
     */
    EudiPidPresentationBuilder deviceSignedElement(String identifier, Object value) {
        deviceSignedElements.put(identifier, cbor(value));
        return this;
    }

    EudiPidPresentationBuilder docType(String docType) {
        this.docType = docType;
        return this;
    }

    EudiPidPresentationBuilder status(long status) {
        this.status = status;
        return this;
    }

    /**
     * Adds a further document to the DeviceResponse.
     */
    EudiPidPresentationBuilder withDocument(EudiPidPresentationBuilder document) {
        furtherDocuments.add(document);
        return this;
    }

    EudiPidPresentationBuilder withoutDocuments() {
        this.documents = false;
        return this;
    }

    EudiPidPresentationBuilder withoutDeviceSigned() {
        this.deviceSigned = false;
        return this;
    }

    String build() {
        Array documentArray = new Array();
        if (documents) {
            documentArray.add(document());
            furtherDocuments.forEach(document -> documentArray.add(document.document()));
        }
        return base64Url(encode(map(
                "version", new UnicodeString("1.0"),
                "documents", documentArray,
                "status", new UnsignedInteger(status))));
    }

    static String json(Object value) {
        return JSON.writeValueAsString(value);
    }

    static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private DataItem document() {
        co.nstant.in.cbor.model.Map nameSpaces = new co.nstant.in.cbor.model.Map();
        co.nstant.in.cbor.model.Map valueDigests = new co.nstant.in.cbor.model.Map();
        issuerSignedItems.forEach((namespace, items) -> {
            Array itemBytes = new Array();
            co.nstant.in.cbor.model.Map digests = new co.nstant.in.cbor.model.Map();
            for (DataItem item : items) {
                DataItem encodedItem = encodedCbor(item);
                itemBytes.add(encodedItem);
                digests.put(get(item, "digestID"), new ByteString(sha256(encode(encodedItem))));
            }
            nameSpaces.put(new UnicodeString(namespace), itemBytes);
            valueDigests.put(new UnicodeString(namespace), digests);
        });

        EudiTestPidIssuer issuer = EudiTestPidIssuer.TRUSTED;
        DataItem mobileSecurityObject = map(
                "version", new UnicodeString("1.0"),
                "digestAlgorithm", new UnicodeString("SHA-256"),
                "valueDigests", valueDigests,
                "deviceKeyInfo", map("deviceKey", deviceKey()),
                "docType", new UnicodeString(docType),
                "validityInfo", map(
                        "signed", dateTime("2024-12-31T00:00:00Z"),
                        "validFrom", dateTime("2024-12-31T00:00:00Z"),
                        "validUntil", dateTime("2025-12-31T00:00:00Z")));
        co.nstant.in.cbor.model.Map issuerHeaders = new co.nstant.in.cbor.model.Map();
        try {
            issuerHeaders.put(new UnsignedInteger(COSE_HEADER_X5CHAIN),
                    new ByteString(issuer.getSignerCertificate().getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        byte[] mobileSecurityObjectBytes = encode(encodedCbor(mobileSecurityObject));
        DataItem issuerAuth = coseSign1(issuerHeaders, mobileSecurityObjectBytes, mobileSecurityObjectBytes,
                issuer.getSignerKey());

        DataItem document = map(
                "docType", new UnicodeString(docType),
                "issuerSigned", map("nameSpaces", nameSpaces, "issuerAuth", issuerAuth));
        if (deviceSigned) {
            ((co.nstant.in.cbor.model.Map) document).put(new UnicodeString("deviceSigned"), deviceSigned());
        }
        return document;
    }

    private DataItem deviceSigned() {
        co.nstant.in.cbor.model.Map deviceNameSpaces = new co.nstant.in.cbor.model.Map();
        if (!deviceSignedElements.isEmpty()) {
            co.nstant.in.cbor.model.Map elements = new co.nstant.in.cbor.model.Map();
            deviceSignedElements.forEach((identifier, value) -> elements.put(new UnicodeString(identifier), value));
            deviceNameSpaces.put(new UnicodeString(PID_NAMESPACE), elements);
        }
        DataItem deviceNameSpacesBytes = encodedCbor(deviceNameSpaces);
        // The session transcript of an OpenID4VP presentation, with an arbitrary handover hash: the login service
        // does not verify the device signature.
        Array handover = new Array();
        handover.add(new UnicodeString("OpenID4VPHandover"));
        handover.add(new ByteString(sha256("handover".getBytes(StandardCharsets.US_ASCII))));
        Array sessionTranscript = new Array();
        sessionTranscript.add(SimpleValue.NULL);
        sessionTranscript.add(SimpleValue.NULL);
        sessionTranscript.add(handover);
        Array deviceAuthentication = new Array();
        deviceAuthentication.add(new UnicodeString("DeviceAuthentication"));
        deviceAuthentication.add(sessionTranscript);
        deviceAuthentication.add(new UnicodeString(docType));
        deviceAuthentication.add(deviceNameSpacesBytes);
        DataItem deviceSignature = coseSign1(new co.nstant.in.cbor.model.Map(), null,
                encode(encodedCbor(deviceAuthentication)), deviceKeyPair.getPrivate());
        return map(
                "nameSpaces", deviceNameSpacesBytes,
                "deviceAuth", map("deviceSignature", deviceSignature));
    }

    /**
     * An untagged COSE_Sign1 with ES256.
     *
     * @param payload     the attached payload, or {@code null} for a detached one
     * @param signedBytes the payload that is signed
     */
    private static DataItem coseSign1(co.nstant.in.cbor.model.Map unprotectedHeaders, byte[] payload,
                                      byte[] signedBytes, PrivateKey key) {
        co.nstant.in.cbor.model.Map protectedHeaders = new co.nstant.in.cbor.model.Map();
        protectedHeaders.put(new UnsignedInteger(COSE_HEADER_ALGORITHM), new NegativeInteger(COSE_ALGORITHM_ES256));
        ByteString protectedHeaderBytes = new ByteString(encode(protectedHeaders));
        Array signatureStructure = new Array();
        signatureStructure.add(new UnicodeString("Signature1"));
        signatureStructure.add(protectedHeaderBytes);
        signatureStructure.add(new ByteString(new byte[0]));
        signatureStructure.add(new ByteString(signedBytes));
        Array coseSign1 = new Array();
        coseSign1.add(protectedHeaderBytes);
        coseSign1.add(unprotectedHeaders);
        coseSign1.add(payload == null ? SimpleValue.NULL : new ByteString(payload));
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM_ES256);
            signature.initSign(key);
            signature.update(encode(signatureStructure));
            coseSign1.add(new ByteString(signature.sign()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        return coseSign1;
    }

    /**
     * The device key as a COSE_Key: an EC2 key on P-256.
     */
    private DataItem deviceKey() {
        ECPublicKey deviceKey = (ECPublicKey) deviceKeyPair.getPublic();
        co.nstant.in.cbor.model.Map coseKey = new co.nstant.in.cbor.model.Map();
        coseKey.put(new UnsignedInteger(1), new UnsignedInteger(2));
        coseKey.put(new NegativeInteger(-1), new UnsignedInteger(1));
        coseKey.put(new NegativeInteger(-2), new ByteString(coordinate(deviceKey.getW().getAffineX())));
        coseKey.put(new NegativeInteger(-3), new ByteString(coordinate(deviceKey.getW().getAffineY())));
        return coseKey;
    }

    private static DataItem dateTime(String dateTime) {
        DataItem tdate = new UnicodeString(dateTime);
        tdate.setTag(TAG_DATE_TIME);
        return tdate;
    }

    /**
     * A byte string that carries an encoded CBOR data item, as the issuer-signed items, the mobile security object
     * and the device namespaces are embedded.
     */
    private static DataItem encodedCbor(DataItem dataItem) {
        DataItem encodedCbor = new ByteString(encode(dataItem));
        encodedCbor.setTag(TAG_ENCODED_CBOR);
        return encodedCbor;
    }

    private static DataItem cbor(Object value) {
        if (value instanceof DataItem dataItem) {
            return dataItem;
        } else if (value instanceof String string) {
            return new UnicodeString(string);
        } else if (value instanceof byte[] bytes) {
            return new ByteString(bytes);
        } else if (value instanceof Number number) {
            return new UnsignedInteger(number.longValue());
        } else if (value instanceof Boolean bool) {
            return bool ? SimpleValue.TRUE : SimpleValue.FALSE;
        } else if (value instanceof List<?> list) {
            Array array = new Array();
            list.forEach(element -> array.add(cbor(element)));
            return array;
        } else if (value instanceof Map<?, ?> javaMap) {
            co.nstant.in.cbor.model.Map map = new co.nstant.in.cbor.model.Map();
            javaMap.forEach((key, element) -> map.put(cbor(key), cbor(element)));
            return map;
        } else if (value == null) {
            return SimpleValue.NULL;
        }
        throw new IllegalArgumentException("Unsupported value " + value.getClass());
    }

    private static DataItem map(Object... keysAndValues) {
        co.nstant.in.cbor.model.Map map = new co.nstant.in.cbor.model.Map();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put(new UnicodeString((String) keysAndValues[i]), (DataItem) keysAndValues[i + 1]);
        }
        return map;
    }

    private static DataItem get(DataItem map, String key) {
        return ((co.nstant.in.cbor.model.Map) map).get(new UnicodeString(key));
    }

    private static byte[] encode(DataItem dataItem) {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try {
            new CborEncoder(encoded).encode(dataItem);
        } catch (CborException e) {
            throw new IllegalStateException(e);
        }
        return encoded.toByteArray();
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] coordinate = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, coordinate, 32 - length, length);
        return coordinate;
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

}
