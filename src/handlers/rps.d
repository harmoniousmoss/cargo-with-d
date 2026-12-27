module handlers.rps;

import config.config : AppConfig;
import config.server : DefaultPageLimit, MaxPageLimit;
import database.database : Database;
import middleware.auth : readBoundedRequestBody, sanitizeErrorForLog, sendJson, sendJsonError;
import models.test_run :
    emptyJsonArray,
    parseStartTestRequest,
    resultsToJsonArray,
    runsToJsonArray,
    StartTestRequest,
    TestRunInfo;
import runner.load_runner : LoadRunner, StartTestStatus;
import std.conv : to, ConvException;
import std.format : format;
import std.json : JSONValue;
import std.stdio : stderr;
import std.string : strip;
import vibe.http.server : HTTPServerRequest, HTTPServerRequestDelegate, HTTPServerResponse;
import vibe.http.status : HTTPStatus;

private bool parseQueryInt(
    HTTPServerRequest req,
    string key,
    int defaultVal,
    int minVal,
    int maxVal,
    out int valueOut,
    out string errMsg
)
{
    valueOut = defaultVal;
    errMsg = "";

    auto ptr = key in req.query;
    if (ptr is null)
        return true;

    immutable raw = (*ptr).strip();
    if (raw.length == 0)
        return true;

    int parsed;
    try
    {
        parsed = to!int(raw);
    }
    catch (ConvException)
    {
        errMsg = format!"Query parameter '%s' must be an integer."(key);
        return false;
    }

    if (parsed < minVal || parsed > maxVal)
    {
        errMsg = format!"Query parameter '%s' must be between %d and %d."(key, minVal, maxVal);
        return false;
    }

    valueOut = parsed;
    return true;
}

HTTPServerRequestDelegate handleStartTest(AppConfig cfg, LoadRunner runner)
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        string bodyStr;
        if (!readBoundedRequestBody(req, res, bodyStr))
            return;

        StartTestRequest startReq;
        string parseErr;
        if (!parseStartTestRequest(bodyStr, cfg.defaultDomain, startReq, parseErr))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_request", parseErr);
            return;
        }

        auto outcome = runner.startTest(startReq.domain, startReq.iterations);
        final switch (outcome.status)
        {
            case StartTestStatus.started:
                sendJson(res, HTTPStatus.accepted, JSONValue([
                    "message": JSONValue("RPS test started"),
                    "runId": JSONValue(outcome.runID),
                    "domain": JSONValue(outcome.normalizedDomain),
                    "iterations": JSONValue(outcome.iterations),
                    "totalRequests": JSONValue(outcome.totalRequests),
                ]));
                return;
            case StartTestStatus.invalidTarget:
                sendJsonError(res, HTTPStatus.badRequest, "invalid_target", outcome.errorMessage);
                return;
            case StartTestStatus.forbiddenTarget:
                sendJsonError(res, HTTPStatus.forbidden, "forbidden_target", outcome.errorMessage);
                return;
            case StartTestStatus.dnsFailure:
                sendJsonError(res, HTTPStatus.unprocessableEntity, "dns_resolution_failed", outcome.errorMessage);
                return;
            case StartTestStatus.alreadyRunning:
                sendJsonError(res, HTTPStatus.conflict, "test_already_running", outcome.errorMessage);
                return;
            case StartTestStatus.databaseError:
                sendJsonError(res, HTTPStatus.internalServerError, "database_error", outcome.errorMessage);
                return;
        }
    };
}

HTTPServerRequestDelegate handleCurrentResults(Database db, LoadRunner runner)
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        int since = 0;
        int limit = DefaultPageLimit;
        string errMsg;

        if (!parseQueryInt(req, "since", 0, 0, int.max, since, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }
        if (!parseQueryInt(req, "limit", DefaultPageLimit, 1, MaxPageLimit, limit, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }

        long runID;
        bool isRunning;
        int total;
        runner.getCurrentRunState(runID, isRunning, total);

        if (runID == 0)
        {
            sendJson(res, HTTPStatus.ok, JSONValue([
                "results": emptyJsonArray(),
                "running": JSONValue(false),
                "total": JSONValue(0),
                "runId": JSONValue(0),
                "hasMore": JSONValue(false),
            ]));
            return;
        }

        try
        {
            bool hasMore = false;
            auto results = db.getResultsSince(runID, since, limit, hasMore);
            sendJson(res, HTTPStatus.ok, JSONValue([
                "results": resultsToJsonArray(results),
                "running": JSONValue(isRunning),
                "total": JSONValue(total),
                "runId": JSONValue(runID),
                "hasMore": JSONValue(hasMore),
            ]));
        }
        catch (Exception e)
        {
            stderr.writeln("Failed to fetch current results: ", sanitizeErrorForLog(e.msg));
            sendJsonError(res, HTTPStatus.internalServerError, "database_error", "Failed to fetch results.");
        }
    };
}

HTTPServerRequestDelegate handleListRuns(Database db)
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        int offset = 0;
        int limit = DefaultPageLimit;
        string errMsg;

        if (!parseQueryInt(req, "offset", 0, 0, int.max, offset, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }
        if (!parseQueryInt(req, "limit", DefaultPageLimit, 1, MaxPageLimit, limit, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }

        try
        {
            bool hasMore = false;
            auto runs = db.getTestRuns(limit, offset, hasMore);
            sendJson(res, HTTPStatus.ok, JSONValue([
                "runs": runsToJsonArray(runs),
                "hasMore": JSONValue(hasMore),
            ]));
        }
        catch (Exception e)
        {
            stderr.writeln("Failed to list test runs: ", sanitizeErrorForLog(e.msg));
            sendJsonError(res, HTTPStatus.internalServerError, "database_error", "Failed to fetch test runs.");
        }
    };
}

HTTPServerRequestDelegate handleRunResults(Database db)
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        auto idPtr = "id" in req.params;
        if (idPtr is null)
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_run_id", "Invalid run ID.");
            return;
        }

        long runID;
        try
        {
            runID = to!long((*idPtr).strip());
        }
        catch (ConvException)
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_run_id", "Invalid run ID.");
            return;
        }

        if (runID <= 0)
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_run_id", "Run ID must be a positive integer.");
            return;
        }

        int offset = 0;
        int limit = DefaultPageLimit;
        string errMsg;

        immutable offsetKey = ("offset" in req.query) !is null ? "offset" : "since";
        if (!parseQueryInt(req, offsetKey, 0, 0, int.max, offset, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }
        if (!parseQueryInt(req, "limit", DefaultPageLimit, 1, MaxPageLimit, limit, errMsg))
        {
            sendJsonError(res, HTTPStatus.badRequest, "invalid_query", errMsg);
            return;
        }

        try
        {
            TestRunInfo runInfo;
            if (!db.getTestRun(runID, runInfo))
            {
                sendJsonError(res, HTTPStatus.notFound, "not_found", "Test run not found.");
                return;
            }

            bool hasMore = false;
            auto results = db.getResultsSince(runID, offset, limit, hasMore);
            sendJson(res, HTTPStatus.ok, JSONValue([
                "run": runInfo.toJson(),
                "results": resultsToJsonArray(results),
                "hasMore": JSONValue(hasMore),
            ]));
        }
        catch (Exception e)
        {
            stderr.writeln("Failed to fetch run results: ", sanitizeErrorForLog(e.msg));
            sendJsonError(res, HTTPStatus.internalServerError, "database_error", "Failed to fetch results.");
        }
    };
}
