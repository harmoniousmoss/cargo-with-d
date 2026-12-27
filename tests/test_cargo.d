module test_cargo;

import config.config;
import config.server : MaxIterations;
import database.database : Database;
import etc.c.curl : CurlError;
import middleware.auth :
    parseSingleHeaderValues,
    redactUrlCredentials,
    sanitizeErrorForLog,
    sanitizeForLog,
    trimRfcOws;
import middleware.crypto_compare : constantTimeEqual;
import models.test_run;
import runner.load_runner :
    formatCurlResolveEntry,
    LoadRunner,
    normalizeCurlError,
    resolveAndValidateTargetIp,
    StartTestStatus;
import std.exception : assertThrown;
import std.file : exists, remove, tempDir;
import std.path : buildPath;
import std.process : thisProcessID;
import std.conv : to;

// ---------------------------------------------------------------------------
// Config & SSRF IP validation tests
// ---------------------------------------------------------------------------
unittest
{
    assert(parseAppEnv("production") == AppEnv.production);
    assert(parseAppEnv("prod") == AppEnv.production);
    assert(parseAppEnv("development") == AppEnv.development);
    assert(parseAppEnv("dev") == AppEnv.development);
    assert(parseAppEnv("test") == AppEnv.development);
    assertThrown!ConfigException(parseAppEnv("staging"));
}

unittest
{
    // Production secret rules
    assert(!isValidProductionSecret("short"));
    assert(!isValidProductionSecret("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert(!isValidProductionSecret("dev-1234567890abcdefghijklmnopqrstuvwxyz"));
    assert(!isValidProductionSecret("change-me-1234567890abcdefghijklmnop"));
    assert(!isValidProductionSecret("my-secret-1234567890abcdefghijklmnop"));
    assert(!isValidProductionSecret(" 9f8e7d6c5b4a3210fedcba9876543210abcd"));
    assert(!isValidProductionSecret("9f8e7d6c5b4a3210\nfedcba9876543210abcd"));
    assert(isValidProductionSecret("9f8e7d6c5b4a3210fedcba9876543210ab12"));
}

unittest
{
    // Public vs blocked IPv4 and IPv6 ranges
    assert(isPublicIpAddress("93.184.216.34"));
    assert(isPublicIpAddress("1.1.1.1"));
    assert(isPublicIpAddress("2606:2800:220:1:248:1893:25c8:1946"));

    assert(!isPublicIpAddress("127.0.0.1"));
    assert(!isPublicIpAddress("10.0.0.1"));
    assert(!isPublicIpAddress("172.16.0.1"));
    assert(!isPublicIpAddress("192.168.1.10"));
    assert(!isPublicIpAddress("169.254.169.254"));
    assert(!isPublicIpAddress("100.64.0.1"));
    assert(!isPublicIpAddress("0.0.0.0"));
    assert(!isPublicIpAddress("224.0.0.1"));
    assert(!isPublicIpAddress("::1"));
    assert(!isPublicIpAddress("::"));
    assert(!isPublicIpAddress("fe80::1"));
    assert(!isPublicIpAddress("fc00::1"));
    assert(!isPublicIpAddress("::ffff:169.254.169.254"));
    assert(!isPublicIpAddress("::ffff:127.0.0.1"));
    assert(!isPublicIpAddress("64:ff9b::10.0.0.1"));
    assert(!isPublicIpAddress("not-an-ip"));

    assert(isLoopbackIpAddress("127.0.0.1"));
    assert(isLoopbackIpAddress("::1"));
    assert(!isLoopbackIpAddress("169.254.169.254"));
    assert(!isLoopbackIpAddress("10.0.0.1"));
}

unittest
{
    // Target domain parsing & normalization
    auto p1 = parseAndValidateTargetDomain("https://Example.COM///", AppEnv.production);
    assert(p1.scheme == "https");
    assert(p1.host == "example.com");
    assert(p1.port == 443);
    assert(p1.normalizedOrigin == "https://example.com");

    auto p2 = parseAndValidateTargetDomain("http://example.com:8080/", AppEnv.production);
    assert(p2.scheme == "http");
    assert(p2.port == 8080);
    assert(p2.normalizedOrigin == "http://example.com:8080");

    // Loopback allowed in development, blocked in production
    auto pDev = parseAndValidateTargetDomain("http://127.0.0.1:9000/", AppEnv.development);
    assert(pDev.host == "127.0.0.1");
    assert(pDev.normalizedOrigin == "http://127.0.0.1:9000");

    assertThrown!ConfigException(parseAndValidateTargetDomain("http://127.0.0.1:9000", AppEnv.production));
    assertThrown!ConfigException(parseAndValidateTargetDomain("http://localhost:8080", AppEnv.production));
    assertThrown!ConfigException(parseAndValidateTargetDomain("http://169.254.169.254", AppEnv.development));
    assertThrown!ConfigException(parseAndValidateTargetDomain("http://10.0.0.5", AppEnv.development));
    assertThrown!ConfigException(parseAndValidateTargetDomain("ftp://example.com", AppEnv.production));
    assertThrown!ConfigException(parseAndValidateTargetDomain("https://user:pass@example.com", AppEnv.production));
    assertThrown!ConfigException(parseAndValidateTargetDomain("https://example.com/path", AppEnv.production));
    assertThrown!ConfigException(parseAndValidateTargetDomain("https://example.com?q=1", AppEnv.production));
}

unittest
{
    // Allowlist parsing & host matching
    auto allowed = parseAllowedDomains("api.example.com, https://staging.example.com:8443/", "example.com");
    assert(isHostAllowed("example.com", allowed));
    assert(isHostAllowed("API.EXAMPLE.COM", allowed));
    assert(isHostAllowed("staging.example.com", allowed));
    assert(!isHostAllowed("evil.example.net", allowed));
}

unittest
{
    // URL paths file validation
    auto paths = validatePathLines("/news1.php\r\n/search?q=keyword2\n\n/api/data\n");
    assert(paths.length == 3);
    assert(paths[0] == "/news1.php");
    assert(paths[1] == "/search?q=keyword2");
    assert(paths[2] == "/api/data");

    assertThrown!ConfigException(validatePathLines(""));
    assertThrown!ConfigException(validatePathLines("relative/path"));
    assertThrown!ConfigException(validatePathLines("//evil.com/path"));
    assertThrown!ConfigException(validatePathLines("/http://evil.com"));
    assertThrown!ConfigException(validatePathLines("/path with space"));
    assertThrown!ConfigException(validatePathLines("/user@host"));
}

// ---------------------------------------------------------------------------
// Security middleware & helpers tests
// ---------------------------------------------------------------------------
unittest
{
    assert(constantTimeEqual("abc123", "abc123"));
    assert(!constantTimeEqual("abc123", "abc124"));
    assert(!constantTimeEqual("abc123", "abc1234"));
    assert(!constantTimeEqual("", "a"));
    assert(constantTimeEqual("", ""));
}

unittest
{
    assert(trimRfcOws(" \t value \t ") == "value");

    auto absent = parseSingleHeaderValues([]);
    assert(absent.ok && !absent.present);

    auto single = parseSingleHeaderValues(["  my-key\t"]);
    assert(single.ok && single.present && single.value == "my-key");

    auto dup = parseSingleHeaderValues(["key1", "key2"]);
    assert(!dup.ok && dup.present);

    auto ctrl = parseSingleHeaderValues(["key\r\nInjected: yes"]);
    assert(!ctrl.ok && ctrl.present);
}

unittest
{
    assert(redactUrlCredentials("https://alice:s3cr3t@example.com/path") == "https://***@example.com/path");
    assert(redactUrlCredentials("http://example.com/ok") == "http://example.com/ok");

    assert(sanitizeForLog("/api/runs\r\nfake-log") == "/api/runs\\x0D\\x0Afake-log");
    assert(sanitizeErrorForLog("err https://u:p@host.io\nboom") == "err https://***@host.io\\x0Aboom");
}

// ---------------------------------------------------------------------------
// Model parsing & serialization tests
// ---------------------------------------------------------------------------
unittest
{
    StartTestRequest req;
    string err;

    assert(parseStartTestRequest(`{"domain":"https://example.com","iterations":5}`, "", req, err));
    assert(req.domain == "https://example.com");
    assert(req.iterations == 5);

    // Fallback to defaultDomain and iterations = 1
    assert(parseStartTestRequest(`{}`, "https://default.example.com", req, err));
    assert(req.domain == "https://default.example.com");
    assert(req.iterations == 1);

    // Invalid cases
    assert(!parseStartTestRequest(`not-json`, "https://default.example.com", req, err));
    assert(!parseStartTestRequest(`[]`, "https://default.example.com", req, err));
    assert(!parseStartTestRequest(`{}`, "", req, err));
    assert(!parseStartTestRequest(`{"iterations":0}`, "https://default.example.com", req, err));
    assert(!parseStartTestRequest(`{"iterations":` ~ to!string(MaxIterations + 1) ~ `}`, "https://default.example.com", req, err));
    assert(!parseStartTestRequest(`{"iterations":"5"}`, "https://default.example.com", req, err));

    assert(emptyJsonArray().toString() == "[]");
    assert(utcNowIso8601().length == 20);
}

// ---------------------------------------------------------------------------
// SQLite database CRUD, pagination & crash recovery tests
// ---------------------------------------------------------------------------
unittest
{
    immutable dbPath = buildPath(tempDir(), "cargo_test_" ~ to!string(thisProcessID()) ~ ".db");
    scope (exit)
    {
        foreach (suffix; ["", "-wal", "-shm"])
        {
            immutable f = dbPath ~ suffix;
            if (exists(f))
                remove(f);
        }
    }

    long staleRunID = 0;
    {
        auto db = new Database(dbPath);
        scope (exit) db.close();

        assert(db.ping());

        staleRunID = db.createTestRun("https://example.com", 2, 4);
        assert(staleRunID > 0);

        db.insertResult(staleRunID, "https://example.com/a", 200, "", "2026-01-01T00:00:00.000001Z");
        db.insertResult(staleRunID, "https://example.com/b", 404, "", "2026-01-01T00:00:00.000002Z");
        db.insertResult(staleRunID, "https://example.com/c", 0, "timeout", "2026-01-01T00:00:00.000003Z");

        assert(db.getResultCount(staleRunID) == 3);

        // Paginated results check
        bool hasMore = false;
        auto page1 = db.getResultsSince(staleRunID, 0, 2, hasMore);
        assert(page1.length == 2);
        assert(hasMore);
        assert(page1[0].url == "https://example.com/a");
        assert(page1[0].statusCode == 200);
        assert(page1[1].statusCode == 404);

        auto page2 = db.getResultsSince(staleRunID, 2, 2, hasMore);
        assert(page2.length == 1);
        assert(!hasMore);
        assert(page2[0].error == "timeout");

        // Second run marked completed
        immutable completedID = db.createTestRun("https://example.com", 1, 2);
        db.finishTestRun(completedID, "completed");

        auto runsPage = db.getTestRuns(1, 0, hasMore);
        assert(runsPage.length == 1);
        assert(runsPage[0].id == completedID);
        assert(runsPage[0].status == "completed");
        assert(hasMore);
    }

    // Reopen DB: stale 'running' run must be marked 'aborted' automatically on startup
    {
        auto db2 = new Database(dbPath);
        scope (exit) db2.close();

        TestRunInfo info;
        assert(db2.getTestRun(staleRunID, info));
        assert(info.status == "aborted");
        assert(info.finishedAt.length > 0);
    }
}

// ---------------------------------------------------------------------------
// Runner error normalization, IP pinning & allowlist enforcement tests
// ---------------------------------------------------------------------------
unittest
{
    assert(normalizeCurlError(CurlError.operation_timedout) == "timeout");
    assert(normalizeCurlError(CurlError.couldnt_resolve_host) == "dns_error");
    assert(normalizeCurlError(CurlError.couldnt_connect) == "connection_failed");
    assert(normalizeCurlError(CurlError.ssl_connect_error) == "tls_error");
    assert(normalizeCurlError(CurlError.ssl_cacert) == "tls_error");
    assert(normalizeCurlError(999) == "request_failed");

    assert(formatCurlResolveEntry("example.com", 443, "93.184.216.34") == "example.com:443:93.184.216.34");
    assert(formatCurlResolveEntry("example.com", 443, "2606:2800::1") == "example.com:443:[2606:2800::1]");

    // Direct IP validation in resolveAndValidateTargetIp
    string pinned;
    StartTestStatus status;
    string msg;
    auto loopbackTarget = ParsedTargetUrl("http", "127.0.0.1", 8080, "http://127.0.0.1:8080");
    assert(resolveAndValidateTargetIp(loopbackTarget, AppEnv.development, pinned, status, msg));
    assert(pinned == "127.0.0.1");

    assert(!resolveAndValidateTargetIp(loopbackTarget, AppEnv.production, pinned, status, msg));
    assert(status == StartTestStatus.forbiddenTarget);

    auto imdsTarget = ParsedTargetUrl("http", "169.254.169.254", 80, "http://169.254.169.254");
    assert(!resolveAndValidateTargetIp(imdsTarget, AppEnv.development, pinned, status, msg));
    assert(status == StartTestStatus.forbiddenTarget);

    // LoadRunner allowlist & bounds enforcement
    auto db = new Database(":memory:");
    scope (exit) db.close();

    auto cfg = AppConfig(
        AppEnv.production,
        "127.0.0.1",
        8080,
        "9f8e7d6c5b4a3210fedcba9876543210ab12",
        ":memory:",
        "urls.txt",
        "https://example.com",
        ["example.com"]
    );
    auto runner = new LoadRunner(cfg, db, ["/a", "/b"]);

    auto badIter = runner.startTest("https://example.com", 0);
    assert(badIter.status == StartTestStatus.invalidTarget);

    auto forbidden = runner.startTest("https://other.example.net", 1);
    assert(forbidden.status == StartTestStatus.forbiddenTarget);
}

void main()
{
    import std.stdio : writeln;
    writeln("All Cargo unit tests passed.");
}
