module models.test_run;

import config.server : MaxIterations;
import std.datetime.date : DateTime;
import std.datetime.systime : Clock;
import std.datetime.timezone : UTC;
import std.format : format;
import std.json : JSONException, JSONType, JSONValue, parseJSON;
import std.string : strip;

struct TestRunInfo
{
    long id;
    string domain;
    int iterations;
    int totalRequests;
    string status;
    string createdAt;
    string finishedAt;

    JSONValue toJson() const
    {
        JSONValue[string] obj;
        obj["id"] = JSONValue(id);
        obj["domain"] = JSONValue(domain);
        obj["iterations"] = JSONValue(iterations);
        obj["totalRequests"] = JSONValue(totalRequests);
        obj["status"] = JSONValue(status);
        obj["createdAt"] = JSONValue(createdAt);
        if (finishedAt.length > 0)
            obj["finishedAt"] = JSONValue(finishedAt);
        return JSONValue(obj);
    }
}

struct TestRunResult
{
    long id;
    string url;
    int statusCode;
    string error;
    string timestamp;

    JSONValue toJson() const
    {
        JSONValue[string] obj;
        obj["url"] = JSONValue(url);
        obj["statusCode"] = JSONValue(statusCode);
        if (error.length > 0)
            obj["error"] = JSONValue(error);
        obj["timestamp"] = JSONValue(timestamp);
        return JSONValue(obj);
    }
}

struct StartTestRequest
{
    string domain;
    int iterations;
}

string utcNowIso8601()
{
    auto now = Clock.currTime(UTC());
    auto dt = cast(DateTime) now;
    return format!"%04d-%02d-%02dT%02d:%02d:%02dZ"(
        dt.year, cast(int) dt.month, dt.day,
        dt.hour, dt.minute, dt.second
    );
}

string utcNowIso8601Micro()
{
    auto now = Clock.currTime(UTC());
    auto dt = cast(DateTime) now;
    immutable usecs = now.fracSecs.total!"usecs";
    return format!"%04d-%02d-%02dT%02d:%02d:%02d.%06dZ"(
        dt.year, cast(int) dt.month, dt.day,
        dt.hour, dt.minute, dt.second,
        usecs
    );
}

JSONValue emptyJsonArray()
{
    JSONValue[] empty;
    return JSONValue(empty);
}

JSONValue runsToJsonArray(const(TestRunInfo)[] runs)
{
    JSONValue[] arr;
    arr.reserve(runs.length);
    foreach (ref r; runs)
        arr ~= r.toJson();
    return JSONValue(arr);
}

JSONValue resultsToJsonArray(const(TestRunResult)[] results)
{
    JSONValue[] arr;
    arr.reserve(results.length);
    foreach (ref r; results)
        arr ~= r.toJson();
    return JSONValue(arr);
}

/// Parses and validates the JSON body for POST /api/start-test.
bool parseStartTestRequest(
    string bodyStr,
    string defaultDomain,
    out StartTestRequest reqOut,
    out string errMsg
)
{
    JSONValue parsed;
    try
    {
        parsed = parseJSON(bodyStr);
    }
    catch (JSONException)
    {
        errMsg = "Invalid JSON request body.";
        return false;
    }

    if (parsed.type != JSONType.object)
    {
        errMsg = "Request body must be a JSON object.";
        return false;
    }

    string domain = defaultDomain;
    if (auto domainPtr = "domain" in parsed.object)
    {
        if (domainPtr.type == JSONType.string)
        {
            immutable candidate = domainPtr.str.strip();
            if (candidate.length > 0)
                domain = candidate;
        }
        else if (domainPtr.type != JSONType.null_)
        {
            errMsg = "Field 'domain' must be a string.";
            return false;
        }
    }

    if (domain.length == 0)
    {
        errMsg = "Field 'domain' is required when DEFAULT_DOMAIN is not configured.";
        return false;
    }

    int iterations = 1;
    if (auto iterPtr = "iterations" in parsed.object)
    {
        long rawIter;
        if (iterPtr.type == JSONType.integer)
            rawIter = iterPtr.integer;
        else if (iterPtr.type == JSONType.uinteger)
            rawIter = cast(long) iterPtr.uinteger;
        else if (iterPtr.type == JSONType.null_)
            rawIter = 1;
        else
        {
            errMsg = "Field 'iterations' must be an integer.";
            return false;
        }

        if (rawIter < 1 || rawIter > MaxIterations)
        {
            errMsg = format!"Field 'iterations' must be between 1 and %d."(MaxIterations);
            return false;
        }
        iterations = cast(int) rawIter;
    }

    reqOut = StartTestRequest(domain, iterations);
    return true;
}
