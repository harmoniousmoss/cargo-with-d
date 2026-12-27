module middleware.auth;

import config.server : JsonContentType, MaxRequestBodyBytes, SecurityHeaders;
import std.algorithm : min;
import std.array : Appender;
import std.conv : to, ConvException;
import std.format : format;
import std.json : JSONValue;
import std.string : icmp, indexOf, lastIndexOf;
import vibe.http.server : HTTPServerRequest, HTTPServerResponse;
import vibe.http.status : HTTPStatus;

struct SingleHeaderResult
{
    bool ok;
    bool present;
    string value;
}

void applySecurityHeaders(HTTPServerResponse res)
{
    foreach (hdr; SecurityHeaders)
    {
        res.headers[hdr.key] = hdr.value;
    }
}

void sendJson(HTTPServerResponse res, HTTPStatus code, JSONValue payload)
{
    applySecurityHeaders(res);
    res.statusCode = code;
    res.writeBody(payload.toString(), JsonContentType);
}

void sendJsonError(HTTPServerResponse res, HTTPStatus code, string errCode, string message)
{
    JSONValue obj = JSONValue([
        "error": JSONValue(errCode),
        "message": JSONValue(message),
    ]);
    sendJson(res, code, obj);
}

/// Trims only RFC 9110 optional whitespace (SP / HTAB), never CR/LF/VT/FF.
string trimRfcOws(string s) pure nothrow @safe
{
    size_t start = 0;
    size_t end = s.length;
    while (start < end && (s[start] == ' ' || s[start] == '\t'))
        start++;
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t'))
        end--;
    return s[start .. end];
}

/// Rejects duplicate headers and control characters to prevent proxy-backend header desync.
SingleHeaderResult parseSingleHeaderValues(const(string)[] vals) pure nothrow @safe
{
    if (vals.length == 0)
        return SingleHeaderResult(true, false, "");
    if (vals.length > 1)
        return SingleHeaderResult(false, true, "");

    immutable raw = vals[0];
    foreach (char c; raw)
    {
        immutable b = cast(ubyte) c;
        if ((b < 0x20 && c != '\t') || b == 0x7f)
            return SingleHeaderResult(false, true, "");
    }
    return SingleHeaderResult(true, true, trimRfcOws(raw));
}

SingleHeaderResult getSingleRequestHeader(HTTPServerRequest req, string key)
{
    string[] vals;
    foreach (k, v; req.headers.byKeyValue)
    {
        if (icmp(k, key) == 0)
            vals ~= v;
    }
    return parseSingleHeaderValues(vals);
}

/// Validates Transfer-Encoding and Content-Length before handlers run.
bool validateRequestFraming(HTTPServerRequest req, HTTPServerResponse res)
{
    if ("Transfer-Encoding" in req.headers)
    {
        sendJsonError(
            res,
            HTTPStatus.lengthRequired,
            "chunked_not_supported",
            "Transfer-Encoding is not supported; send a fixed Content-Length body up to 32 KB."
        );
        return false;
    }

    if ("Content-Length" in req.headers)
    {
        auto clHdr = getSingleRequestHeader(req, "Content-Length");
        bool valid = clHdr.ok && clHdr.present;
        long clValue = 0;
        if (valid)
        {
            try
            {
                clValue = to!long(clHdr.value);
                if (clValue < 0)
                    valid = false;
            }
            catch (ConvException)
            {
                valid = false;
            }
        }
        if (!valid)
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_content_length", "Invalid Content-Length header.");
            return false;
        }
        if (clValue > cast(long) MaxRequestBodyBytes)
        {
            sendJsonError(
                res,
                HTTPStatus.requestEntityTooLarge,
                "payload_too_large",
                "Request body exceeds maximum allowed size of 32 KB."
            );
            return false;
        }
    }

    return true;
}

/// Reads request body safely up to MaxRequestBodyBytes (32 KB).
bool readBoundedRequestBody(HTTPServerRequest req, HTTPServerResponse res, out string bodyOut)
{
    bodyOut = "";
    if (!validateRequestFraming(req, res))
        return false;

    if (req.bodyReader is null)
        return true;

    Appender!string buf;
    ubyte[4096] chunk;
    size_t totalRead = 0;

    while (!req.bodyReader.empty)
    {
        immutable avail = req.bodyReader.leastSize;
        if (avail == 0)
            break;
        immutable toRead = min(avail, chunk.length);
        req.bodyReader.read(chunk[0 .. toRead]);

        if (totalRead + toRead > MaxRequestBodyBytes)
        {
            sendJsonError(
                res,
                HTTPStatus.requestEntityTooLarge,
                "payload_too_large",
                "Request body exceeds maximum allowed size of 32 KB."
            );
            return false;
        }

        buf.put(cast(const(char)[]) chunk[0 .. toRead]);
        totalRead += toRead;
    }

    bodyOut = buf.data;
    return true;
}

/// Redacts embedded URL userinfo (scheme://user:pass@host -> scheme://***@host).
string redactUrlCredentials(string raw) pure @safe
{
    Appender!string result;
    size_t i = 0;
    while (i < raw.length)
    {
        immutable sep = raw.indexOf("://", i);
        if (sep < 0)
        {
            result.put(raw[i .. $]);
            break;
        }
        immutable authStart = cast(size_t) sep + 3;
        result.put(raw[i .. authStart]);

        size_t authEnd = authStart;
        while (authEnd < raw.length)
        {
            immutable c = raw[authEnd];
            if (c == '/' || c == '?' || c == '#' || c == ' ' || c == '\t'
                || c == '\r' || c == '\n' || c == '"' || c == '\'')
                break;
            authEnd++;
        }

        immutable authority = raw[authStart .. authEnd];
        immutable atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0)
        {
            result.put("***@");
            result.put(authority[cast(size_t) atIdx + 1 .. $]);
        }
        else
        {
            result.put(authority);
        }
        i = authEnd;
    }
    return result.data;
}

/// Escapes control/non-ASCII bytes and truncates untrusted values to prevent log injection.
string sanitizeForLog(string raw, size_t maxLen = 256) pure @safe
{
    Appender!string result;
    bool truncated = false;
    foreach (char c; raw)
    {
        if (result.data.length >= maxLen)
        {
            truncated = true;
            break;
        }
        immutable b = cast(ubyte) c;
        if (b < 0x20 || b >= 0x7f)
        {
            immutable escaped = format!"\\x%02X"(b);
            if (result.data.length + escaped.length > maxLen)
            {
                truncated = true;
                break;
            }
            result.put(escaped);
        }
        else
        {
            result.put(c);
        }
    }
    if (truncated)
        result.put("...");
    return result.data;
}

string sanitizeErrorForLog(string raw, size_t maxLen = 256) pure @safe
{
    return sanitizeForLog(redactUrlCredentials(raw), maxLen);
}
