module routes.routes;

import config.config : AppConfig;
import database.database : Database;
import handlers.health : handleHealth, handlePing;
import handlers.rps : handleCurrentResults, handleListRuns, handleRunResults, handleStartTest;
import middleware.service_key : verifyServiceKey;
import runner.load_runner : LoadRunner;
import vibe.http.router : URLRouter;
import vibe.http.server : HTTPServerRequest, HTTPServerRequestDelegate, HTTPServerResponse;

URLRouter buildRouter(AppConfig cfg, Database db, LoadRunner runner)
{
    auto router = new URLRouter();

    HTTPServerRequestDelegate protect(HTTPServerRequestDelegate next)
    {
        return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
            if (!verifyServiceKey(req, res, cfg.serviceApiKey))
                return;
            next(req, res);
        };
    }

    // Public health probe only
    router.get("/health", handleHealth(db));

    // Protected API routes (require valid X-Service-Key)
    router.get("/api/ping", protect(handlePing()));
    router.post("/api/start-test", protect(handleStartTest(cfg, runner)));
    router.get("/api/results", protect(handleCurrentResults(db, runner)));
    router.get("/api/runs", protect(handleListRuns(db)));
    router.get("/api/runs/:id/results", protect(handleRunResults(db)));

    return router;
}
