module middleware.service_key;

import middleware.auth : getSingleRequestHeader, sendJsonError;
import middleware.crypto_compare : constantTimeEqual;
import vibe.http.server : HTTPServerRequest, HTTPServerResponse;
import vibe.http.status : HTTPStatus;

/// Verifies a single X-Service-Key header in constant time.
bool verifyServiceKey(HTTPServerRequest req, HTTPServerResponse res, string expectedKey)
{
    auto hdr = getSingleRequestHeader(req, "X-Service-Key");
    if (!hdr.ok || !hdr.present || !constantTimeEqual(hdr.value, expectedKey))
    {
        sendJsonError(
            res,
            HTTPStatus.unauthorized,
            "unauthorized",
            "Invalid or missing service credentials."
        );
        return false;
    }
    return true;
}
