module handlers.health;

import database.database : Database;
import middleware.auth : sendJson;
import std.json : JSONValue;
import vibe.http.server : HTTPServerRequest, HTTPServerRequestDelegate, HTTPServerResponse;
import vibe.http.status : HTTPStatus;

HTTPServerRequestDelegate handleHealth(Database db)
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        cast(void) req;
        if (db.ping())
        {
            sendJson(res, HTTPStatus.ok, JSONValue([
                "status": JSONValue("ok"),
                "database": JSONValue("ok"),
            ]));
        }
        else
        {
            sendJson(res, HTTPStatus.serviceUnavailable, JSONValue([
                "status": JSONValue("degraded"),
                "database": JSONValue("error"),
            ]));
        }
    };
}

HTTPServerRequestDelegate handlePing()
{
    return (HTTPServerRequest req, HTTPServerResponse res) @trusted {
        cast(void) req;
        sendJson(res, HTTPStatus.ok, JSONValue([
            "ok": JSONValue(true),
            "service": JSONValue("cargo"),
        ]));
    };
}
