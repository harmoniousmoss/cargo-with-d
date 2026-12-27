module app;

import config.config : AppConfig;
import config.server : MaxRequestBodyBytes, MaxRequestHeaderBytes;
import core.atomic : atomicLoad, atomicStore;
import core.stdc.signal : SIGINT, signal, SIGTERM;
import core.time : MonoTime, msecs;
import database.database : Database;
import middleware.auth :
    applySecurityHeaders,
    sanitizeErrorForLog,
    sanitizeForLog,
    sendJsonError,
    validateRequestFraming;
import routes.routes : buildRouter;
import runner.load_runner : LoadRunner;
import std.conv : to;
import std.stdio : stderr, stdout;
import vibe.core.core : exitEventLoop, runApplication, setTimer;
import vibe.http.server :
    HTTPServerErrorInfo,
    HTTPServerOption,
    HTTPServerRequest,
    HTTPServerRequestDelegate,
    HTTPServerResponse,
    HTTPServerSettings,
    listenHTTP;
import vibe.http.status : HTTPStatus;

private shared bool gShutdownRequested = false;

extern (C) nothrow @nogc
private void handleShutdownSignal(int sig)
{
    cast(void) sig;
    atomicStore(gShutdownRequested, true);
}

private void handleServerError(HTTPServerRequest req, HTTPServerResponse res, HTTPServerErrorInfo error)
{
    cast(void) req;
    applySecurityHeaders(res);

    if (error.code == HTTPStatus.notFound)
    {
        sendJsonError(res, HTTPStatus.notFound, "not_found", "Route not found.");
        return;
    }
    if (error.code == HTTPStatus.methodNotAllowed)
    {
        sendJsonError(res, HTTPStatus.methodNotAllowed, "method_not_allowed", "Method not allowed.");
        return;
    }
    if (error.code == HTTPStatus.requestEntityTooLarge)
    {
        sendJsonError(
            res,
            HTTPStatus.requestEntityTooLarge,
            "payload_too_large",
            "Request body exceeds maximum allowed size of 32 KB."
        );
        return;
    }
    if (error.code >= 400 && error.code < 500)
    {
        sendJsonError(res, cast(HTTPStatus) error.code, "bad_request", "Invalid request.");
        return;
    }

    if (error.exception !is null)
        stderr.writeln("Unhandled server error: ", sanitizeErrorForLog(error.exception.msg));
    sendJsonError(res, HTTPStatus.internalServerError, "internal_error", "Internal server error.");
}

void runServer(AppConfig cfg, Database db, LoadRunner runner)
{
    auto router = buildRouter(cfg, db, runner);

    HTTPServerRequestDelegate rootHandler = (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        immutable started = MonoTime.currTime;
        applySecurityHeaders(res);

        if (validateRequestFraming(req, res))
        {
            router.handleRequest(req, res);
            if (!res.headerWritten)
                sendJsonError(res, HTTPStatus.notFound, "not_found", "Route not found.");
        }

        immutable elapsedUs = (MonoTime.currTime - started).total!"usecs";
        immutable safePath = sanitizeForLog(req.requestPath.toString());
        stdout.writefln("%s %s -> %d (%dus)", to!string(req.method), safePath, res.statusCode, elapsedUs);
        stdout.flush();
    };

    auto settings = new HTTPServerSettings();
    settings.port = cfg.port;
    settings.bindAddresses = [cfg.host];
    settings.maxRequestSize = MaxRequestBodyBytes;
    settings.maxRequestHeaderSize = MaxRequestHeaderBytes;
    settings.options = HTTPServerOption.none;
    settings.errorPageHandler = (HTTPServerRequest req, HTTPServerResponse res, HTTPServerErrorInfo err) @trusted {
        handleServerError(req, res, err);
    };

    signal(SIGINT, &handleShutdownSignal);
    signal(SIGTERM, &handleShutdownSignal);

    auto listener = listenHTTP(settings, rootHandler);
    scope (exit) listener.stopListening();

    auto shutdownTimer = setTimer(250.msecs, () @trusted {
        if (atomicLoad(gShutdownRequested))
        {
            stdout.writeln("Shutdown signal received, stopping Cargo backend...");
            stdout.flush();
            exitEventLoop();
        }
    }, true);
    scope (exit) shutdownTimer.stop();

    stdout.writefln(
        "Cargo backend listening on http://%s:%d (env=%s, paths=%d)",
        cfg.host, cfg.port, to!string(cfg.appEnv), runner.pathCount()
    );
    stdout.flush();

    runApplication();
}
