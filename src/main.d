module main;

import app : runServer;
import config.config : ConfigException, loadAndValidatePaths, loadConfigFromEnv;
import core.time : seconds;
import database.database : Database, DatabaseException;
import etc.c.curl : curl_global_cleanup, curl_global_init, CurlGlobal;
import middleware.auth : sanitizeErrorForLog;
import runner.load_runner : LoadRunner;
import std.conv : to, ConvException;
import std.process : environment;
import std.socket : InternetAddress, SocketOption, SocketOptionLevel, TcpSocket;
import std.stdio : stderr;
import std.string : startsWith, strip;

private int runHealthcheck()
{
    ushort port = 8080;
    auto portEnv = environment.get("PORT");
    if (portEnv !is null)
    {
        try
        {
            immutable parsed = to!int(portEnv.strip());
            if (parsed > 0 && parsed <= 65535)
                port = cast(ushort) parsed;
        }
        catch (ConvException)
        {
            return 1;
        }
    }

    try
    {
        auto sock = new TcpSocket();
        scope (exit) sock.close();

        sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, 2.seconds);
        sock.setOption(SocketOptionLevel.SOCKET, SocketOption.SNDTIMEO, 2.seconds);
        sock.connect(new InternetAddress("127.0.0.1", port));

        immutable req = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        if (sock.send(req) <= 0)
            return 1;

        char[256] buf;
        immutable received = sock.receive(buf[]);
        if (received <= 0)
            return 1;

        immutable resp = cast(string) buf[0 .. cast(size_t) received];
        return (resp.startsWith("HTTP/1.1 200") || resp.startsWith("HTTP/1.0 200")) ? 0 : 1;
    }
    catch (Exception)
    {
        return 1;
    }
}

int main(string[] args)
{
    if (args.length > 1 && args[1] == "--healthcheck")
        return runHealthcheck();

    if (curl_global_init(CurlGlobal.all) != 0)
    {
        stderr.writeln("Failed to initialize libcurl.");
        return 1;
    }
    scope (exit) curl_global_cleanup();

    try
    {
        auto cfg = loadConfigFromEnv();
        auto paths = loadAndValidatePaths(cfg.urlsFile);
        auto db = new Database(cfg.databasePath);
        scope (exit) db.close();

        auto runner = new LoadRunner(cfg, db, paths);
        runServer(cfg, db, runner);
        return 0;
    }
    catch (ConfigException e)
    {
        stderr.writeln("Configuration error: ", sanitizeErrorForLog(e.msg));
        return 1;
    }
    catch (DatabaseException e)
    {
        stderr.writeln("Database error: ", sanitizeErrorForLog(e.msg));
        return 1;
    }
    catch (Exception e)
    {
        stderr.writeln("Fatal startup error: ", sanitizeErrorForLog(e.msg));
        return 1;
    }
}
