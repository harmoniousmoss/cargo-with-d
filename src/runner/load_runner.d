module runner.load_runner;

import config.config :
    AppConfig,
    AppEnv,
    ConfigException,
    isHostAllowed,
    isIpLiteral,
    isLoopbackIpAddress,
    isPublicIpAddress,
    parseAndValidateTargetDomain,
    ParsedTargetUrl;
import config.server : ConnectTimeoutSeconds, MaxConcurrency, MaxIterations, RequestTimeoutSeconds;
import core.atomic : atomicOp;
import core.stdc.config : c_long;
import core.sync.mutex : Mutex;
import core.sys.posix.arpa.inet : inet_ntop;
import core.sys.posix.netdb : addrinfo, freeaddrinfo, getaddrinfo;
import core.sys.posix.netinet.in_ : sockaddr_in, sockaddr_in6;
import core.sys.posix.sys.socket : AF_INET, AF_INET6, AF_UNSPEC, SOCK_STREAM;
import core.thread : Thread;
import database.database : Database;
import etc.c.curl;
import middleware.auth : sanitizeErrorForLog;
import models.test_run : utcNowIso8601Micro;
import std.algorithm : min;
import std.conv : to;
import std.stdio : stderr, stdout;
import std.string : fromStringz, indexOf, toStringz;

enum StartTestStatus
{
    started,
    invalidTarget,
    forbiddenTarget,
    dnsFailure,
    alreadyRunning,
    databaseError,
}

struct StartTestOutcome
{
    StartTestStatus status;
    string errorMessage;
    long runID;
    string normalizedDomain;
    int iterations;
    int totalRequests;
}

// Explicit libcurl numeric option constants for cross-version portability.
private enum CurlOption optResolve = cast(CurlOption) 10203;        // CURLOPT_RESOLVE
private enum CurlOption optProtocolsStr = cast(CurlOption) 10318;   // CURLOPT_PROTOCOLS_STR
private enum CurlOption optRedirProtocols = cast(CurlOption) 182;   // CURLOPT_REDIR_PROTOCOLS
private enum c_long protoHttpHttps = (1L << 0) | (1L << 1);         // CURLPROTO_HTTP | CURLPROTO_HTTPS

extern (C) nothrow @nogc
private size_t discardWriteCallback(char* ptr, size_t size, size_t nmemb, void* userdata)
{
    cast(void) ptr;
    cast(void) userdata;
    return size * nmemb;
}

/// Normalizes libcurl error codes into safe categories without leaking internal network details.
string normalizeCurlError(int code) pure nothrow @safe @nogc
{
    switch (code)
    {
        case CurlError.operation_timedout:
            return "timeout";
        case CurlError.couldnt_resolve_host:
        case CurlError.couldnt_resolve_proxy:
            return "dns_error";
        case CurlError.couldnt_connect:
        case CurlError.got_nothing:
        case CurlError.recv_error:
        case CurlError.send_error:
        case CurlError.partial_file:
            return "connection_failed";
        case CurlError.ssl_connect_error:
        case CurlError.ssl_certproblem:
        case CurlError.ssl_cipher:
        case CurlError.peer_failed_verification:
        case CurlError.ssl_cacert:
        case CurlError.ssl_cacert_badfile:
            return "tls_error";
        default:
            return "request_failed";
    }
}

/// Validates every resolved IP address for a target host and returns one pinned IP.
bool resolveAndValidateTargetIp(
    ParsedTargetUrl target,
    AppEnv appEnv,
    out string pinnedIp,
    out StartTestStatus errStatus,
    out string errMsg
)
{
    pinnedIp = "";
    errStatus = StartTestStatus.started;
    errMsg = "";

    if (isIpLiteral(target.host))
    {
        if (appEnv == AppEnv.production && !isPublicIpAddress(target.host))
        {
            errStatus = StartTestStatus.forbiddenTarget;
            errMsg = "Target IP address is not publicly routable.";
            return false;
        }
        if (appEnv == AppEnv.development && !isPublicIpAddress(target.host) && !isLoopbackIpAddress(target.host))
        {
            errStatus = StartTestStatus.forbiddenTarget;
            errMsg = "Target IP address is not allowed.";
            return false;
        }
        pinnedIp = target.host;
        return true;
    }

    addrinfo hints;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = null;
    immutable portStr = to!string(target.port);
    immutable rc = getaddrinfo(target.host.toStringz, portStr.toStringz, &hints, &res);
    if (rc != 0 || res is null)
    {
        errStatus = StartTestStatus.dnsFailure;
        errMsg = "Unable to resolve target domain.";
        return false;
    }
    scope (exit) freeaddrinfo(res);

    string firstIpv4 = "";
    string firstIpv6 = "";

    for (addrinfo* rp = res; rp !is null; rp = rp.ai_next)
    {
        char[64] ipBuf = 0;
        const(char)* converted = null;
        if (rp.ai_family == AF_INET)
        {
            auto sa = cast(const(sockaddr_in)*) rp.ai_addr;
            converted = inet_ntop(AF_INET, &sa.sin_addr, ipBuf.ptr, cast(uint) ipBuf.length);
        }
        else if (rp.ai_family == AF_INET6)
        {
            auto sa6 = cast(const(sockaddr_in6)*) rp.ai_addr;
            converted = inet_ntop(AF_INET6, &sa6.sin6_addr, ipBuf.ptr, cast(uint) ipBuf.length);
        }
        else
        {
            continue;
        }

        if (converted is null)
            continue;

        immutable ipStr = fromStringz(converted).idup;

        // Every resolved IP must pass SSRF policy (prevents dual-record bypasses).
        immutable bool ipAllowed = (appEnv == AppEnv.production)
            ? isPublicIpAddress(ipStr)
            : (isPublicIpAddress(ipStr) || isLoopbackIpAddress(ipStr));

        if (!ipAllowed)
        {
            errStatus = StartTestStatus.forbiddenTarget;
            errMsg = "Target domain resolved to a blocked non-public IP address.";
            return false;
        }

        if (rp.ai_family == AF_INET && firstIpv4.length == 0)
            firstIpv4 = ipStr;
        else if (rp.ai_family == AF_INET6 && firstIpv6.length == 0)
            firstIpv6 = ipStr;
    }

    pinnedIp = (firstIpv4.length > 0) ? firstIpv4 : firstIpv6;
    if (pinnedIp.length == 0)
    {
        errStatus = StartTestStatus.dnsFailure;
        errMsg = "Target domain did not resolve to a usable IP address.";
        return false;
    }

    return true;
}

/// Builds a libcurl CURLOPT_RESOLVE entry: "host:port:ip" (bracketing IPv6 addresses).
string formatCurlResolveEntry(string host, ushort port, string pinnedIp) pure @safe
{
    immutable formattedIp = (pinnedIp.indexOf(':') >= 0) ? ("[" ~ pinnedIp ~ "]") : pinnedIp;
    return host ~ ":" ~ to!string(port) ~ ":" ~ formattedIp;
}

class LoadRunner
{
    private AppConfig cfg;
    private Database db;
    private immutable(string)[] paths;

    private Mutex stateMutex;
    private long currentRunID;
    private bool running;
    private int totalRequests;

    this(AppConfig cfg, Database db, const(string)[] loadedPaths)
    {
        this.cfg = cfg;
        this.db = db;
        this.paths = loadedPaths.idup;
        this.stateMutex = new Mutex();
        this.currentRunID = 0;
        this.running = false;
        this.totalRequests = 0;
    }

    void getCurrentRunState(out long runID, out bool isRunning, out int total)
    {
        synchronized (stateMutex)
        {
            runID = currentRunID;
            isRunning = running;
            total = totalRequests;
        }
    }

    size_t pathCount() const pure nothrow @safe
    {
        return paths.length;
    }

    /// Validates target, reserves active run slot atomically, creates DB row synchronously,
    /// and launches a bounded worker-thread pool in the background.
    StartTestOutcome startTest(string rawDomain, int iterations)
    {
        if (iterations < 1 || iterations > MaxIterations)
        {
            return StartTestOutcome(
                StartTestStatus.invalidTarget,
                "Iterations must be between 1 and " ~ to!string(MaxIterations) ~ "."
            );
        }

        ParsedTargetUrl target;
        try
        {
            target = parseAndValidateTargetDomain(rawDomain, cfg.appEnv);
        }
        catch (ConfigException e)
        {
            return StartTestOutcome(StartTestStatus.invalidTarget, e.msg);
        }

        if (!isHostAllowed(target.host, cfg.allowedTargetDomains))
        {
            return StartTestOutcome(
                StartTestStatus.forbiddenTarget,
                "Target domain is not in ALLOWED_TARGET_DOMAINS."
            );
        }

        string pinnedIp;
        StartTestStatus dnsErrStatus;
        string dnsErrMsg;
        if (!resolveAndValidateTargetIp(target, cfg.appEnv, pinnedIp, dnsErrStatus, dnsErrMsg))
        {
            return StartTestOutcome(dnsErrStatus, dnsErrMsg);
        }

        immutable int total = cast(int) paths.length * iterations;
        long runID = 0;

        synchronized (stateMutex)
        {
            if (running)
            {
                return StartTestOutcome(
                    StartTestStatus.alreadyRunning,
                    "A load test run is already in progress."
                );
            }

            try
            {
                runID = db.createTestRun(target.normalizedOrigin, iterations, total);
            }
            catch (Exception e)
            {
                stderr.writeln("Failed to create test run: ", sanitizeErrorForLog(e.msg));
                return StartTestOutcome(StartTestStatus.databaseError, "Failed to initialize test run.");
            }

            currentRunID = runID;
            running = true;
            totalRequests = total;
        }

        // Launch coordinator thread to manage bounded worker pool and finalize the run.
        auto coordinator = new Thread(() {
            runCoordinator(runID, target, pinnedIp, iterations, total);
        });
        coordinator.isDaemon = true;
        coordinator.start();

        return StartTestOutcome(
            StartTestStatus.started,
            "",
            runID,
            target.normalizedOrigin,
            iterations,
            total
        );
    }

    private void finalizeRun(long runID, string finalStatus)
    {
        try
        {
            db.finishTestRun(runID, finalStatus);
        }
        catch (Exception e)
        {
            stderr.writeln("Failed to finalize test run #", runID, ": ", sanitizeErrorForLog(e.msg));
        }

        synchronized (stateMutex)
        {
            running = false;
        }
    }

    private void runCoordinator(
        long runID,
        ParsedTargetUrl target,
        string pinnedIp,
        int iterations,
        int total
    )
    {
        string finalStatus = "aborted";
        scope (exit) finalizeRun(runID, finalStatus);

        try
        {
            stdout.writefln(
                "Starting RPS test run #%d with %d iterations (%d total requests)",
                runID, iterations, total
            );
            stdout.flush();

            shared int* nextIndex = new shared int;
            immutable int workerCount = min(MaxConcurrency, total);
            immutable bool useResolvePin = !isIpLiteral(target.host);
            immutable string resolveEntry = useResolvePin
                ? formatCurlResolveEntry(target.host, target.port, pinnedIp)
                : "";

            Thread[] workers;
            workers.reserve(workerCount);

            foreach (w; 0 .. workerCount)
            {
                auto worker = new Thread(() {
                    runWorker(runID, target.normalizedOrigin, resolveEntry, nextIndex, total);
                });
                worker.start();
                workers ~= worker;
            }

            foreach (worker; workers)
            {
                worker.join(false);
            }

            finalStatus = "completed";
            stdout.writefln("RPS test run #%d completed (%d requests processed)", runID, total);
            stdout.flush();
        }
        catch (Throwable t)
        {
            stderr.writeln("Unexpected error during test run #", runID, ": ", sanitizeErrorForLog(t.msg));
        }
    }

    private void runWorker(
        long runID,
        string origin,
        string resolveEntry,
        shared(int)* nextIndex,
        int total
    )
    {
        CURL* curl = curl_easy_init();
        if (curl is null)
        {
            while (true)
            {
                immutable int idx = atomicOp!"+="( *nextIndex, 1 ) - 1;
                if (idx >= total)
                    break;
                immutable url = origin ~ paths[idx % paths.length];
                recordResultSafe(runID, url, 0, "request_failed", utcNowIso8601Micro());
            }
            return;
        }
        scope (exit) curl_easy_cleanup(curl);

        curl_slist* resolveList = null;
        if (resolveEntry.length > 0)
        {
            resolveList = curl_slist_append(null, resolveEntry.toStringz);
            if (resolveList !is null)
                curl_easy_setopt(curl, optResolve, resolveList);
        }
        scope (exit)
        {
            if (resolveList !is null)
                curl_slist_free_all(resolveList);
        }

        // Strict outbound client hardening:
        // - thread-safe signal suppression (nosignal=1)
        // - no redirects (followlocation=0)
        // - bounded connect + total timeouts
        // - full TLS certificate and hostname verification
        // - protocol restriction to http & https only
        // - response body discarded without buffering
        curl_easy_setopt(curl, CurlOption.nosignal, cast(c_long) 1);
        curl_easy_setopt(curl, CurlOption.followlocation, cast(c_long) 0);
        curl_easy_setopt(curl, CurlOption.connecttimeout, cast(c_long) ConnectTimeoutSeconds);
        curl_easy_setopt(curl, CurlOption.timeout, cast(c_long) RequestTimeoutSeconds);
        curl_easy_setopt(curl, CurlOption.ssl_verifypeer, cast(c_long) 1);
        curl_easy_setopt(curl, CurlOption.ssl_verifyhost, cast(c_long) 2);
        curl_easy_setopt(curl, CurlOption.writefunction, &discardWriteCallback);
        curl_easy_setopt(curl, CurlOption.useragent, "Cargo/1.0".ptr);

        immutable protoRc = curl_easy_setopt(curl, optProtocolsStr, "http,https".ptr);
        if (protoRc != CurlError.ok)
            curl_easy_setopt(curl, CurlOption.protocols, protoHttpHttps);
        curl_easy_setopt(curl, optRedirProtocols, cast(c_long) 0);

        while (true)
        {
            immutable int idx = atomicOp!"+="( *nextIndex, 1 ) - 1;
            if (idx >= total)
                break;

            immutable path = paths[idx % paths.length];
            immutable fullUrl = origin ~ path;
            immutable timestamp = utcNowIso8601Micro();

            curl_easy_setopt(curl, CurlOption.url, fullUrl.toStringz);
            immutable res = curl_easy_perform(curl);

            if (res != CurlError.ok)
            {
                recordResultSafe(runID, fullUrl, 0, normalizeCurlError(res), timestamp);
            }
            else
            {
                c_long statusCode = 0;
                curl_easy_getinfo(curl, CurlInfo.response_code, &statusCode);
                recordResultSafe(runID, fullUrl, cast(int) statusCode, "", timestamp);
            }
        }
    }

    private void recordResultSafe(long runID, string url, int statusCode, string errCategory, string timestamp)
    {
        try
        {
            db.insertResult(runID, url, statusCode, errCategory, timestamp);
        }
        catch (Exception e)
        {
            stderr.writeln("Failed to record result for run #", runID, ": ", sanitizeErrorForLog(e.msg));
        }
    }
}
