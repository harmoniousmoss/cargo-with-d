module config.config;

import core.sys.posix.arpa.inet : inet_pton;
import core.sys.posix.sys.socket : AF_INET, AF_INET6;
import std.algorithm.searching : canFind;
import std.conv : to, ConvException;
import std.file : readText, FileException;
import std.process : environment;
import std.string : endsWith, indexOf, split, splitLines, startsWith, strip, toLower, toStringz;

enum AppEnv
{
    development,
    production,
}

enum ConfigErrorKind
{
    invalidPort,
    invalidAppEnv,
    insecureProductionSecret,
    invalidTargetDomain,
    invalidAllowedDomains,
    invalidPathsFile,
    missingRequiredEnv,
}

class ConfigException : Exception
{
    ConfigErrorKind kind;

    this(ConfigErrorKind kind, string msg, string file = __FILE__, size_t line = __LINE__)
    {
        this.kind = kind;
        super(msg, file, line);
    }
}

struct ParsedTargetUrl
{
    string scheme;
    string host;
    ushort port;
    string normalizedOrigin;
}

struct AppConfig
{
    AppEnv appEnv;
    string host;
    ushort port;
    string serviceApiKey;
    string databasePath;
    string urlsFile;
    string defaultDomain;
    string[] allowedTargetDomains;
}

bool hasControlOrBoundaryWhitespace(string value) pure nothrow @safe
{
    if (value.length == 0)
        return false;

    immutable first = value[0];
    immutable last = value[$ - 1];
    if (first == ' ' || first == '\t' || first == '\r' || first == '\n'
        || last == ' ' || last == '\t' || last == '\r' || last == '\n')
        return true;

    foreach (char c; value)
    {
        if (cast(ubyte) c < 0x20 || cast(ubyte) c == 0x7f)
            return true;
    }
    return false;
}

AppEnv parseAppEnv(string raw)
{
    immutable normalized = raw.strip().toLower();
    switch (normalized)
    {
        case "production":
        case "prod":
            return AppEnv.production;
        case "development":
        case "dev":
        case "test":
            return AppEnv.development;
        default:
            throw new ConfigException(ConfigErrorKind.invalidAppEnv, "Invalid APP_ENV: " ~ raw);
    }
}

private bool containsAsciiByte(string s, ubyte target) pure nothrow @safe @nogc
{
    foreach (char c; s)
    {
        if (cast(ubyte) c == target)
            return true;
    }
    return false;
}

private string toLowerAscii(string s) pure nothrow @safe
{
    char[] buf = new char[s.length];
    foreach (i, char c; s)
    {
        buf[i] = (c >= 'A' && c <= 'Z') ? cast(char)(c + 32) : c;
    }
    return buf.idup;
}

bool isLoopbackHost(string host) pure nothrow @safe
{
    string cleaned = toLowerAscii(host);
    if (cleaned.startsWith("[") && cleaned.endsWith("]") && cleaned.length >= 2)
        cleaned = cleaned[1 .. $ - 1];

    return cleaned == "localhost"
        || cleaned == "127.0.0.1"
        || cleaned == "::1"
        || cleaned.endsWith(".localhost");
}

bool isBlockedIpv4Bytes(ubyte a, ubyte b, ubyte c, ubyte d) pure nothrow @safe @nogc
{
    if (a == 0) return true;                                 // 0.0.0.0/8 (unspecified)
    if (a == 10) return true;                                // 10.0.0.0/8 (RFC 1918)
    if (a == 100 && b >= 64 && b <= 127) return true;        // 100.64.0.0/10 (CGNAT)
    if (a == 127) return true;                               // 127.0.0.0/8 (loopback)
    if (a == 169 && b == 254) return true;                   // 169.254.0.0/16 (link-local / cloud IMDS)
    if (a == 172 && b >= 16 && b <= 31) return true;         // 172.16.0.0/12 (RFC 1918)
    if (a == 192 && b == 0 && c == 0) return true;           // 192.0.0.0/24 (IETF protocol)
    if (a == 192 && b == 0 && c == 2) return true;           // 192.0.2.0/24 (TEST-NET-1)
    if (a == 192 && b == 168) return true;                   // 192.168.0.0/16 (RFC 1918)
    if (a == 198 && (b == 18 || b == 19)) return true;       // 198.18.0.0/15 (benchmarking)
    if (a == 198 && b == 51 && c == 100) return true;        // 198.51.100.0/24 (TEST-NET-2)
    if (a == 203 && b == 0 && c == 113) return true;         // 203.0.113.0/24 (TEST-NET-3)
    if (a >= 224) return true;                               // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    cast(void) d;
    return false;
}

bool isLoopbackIpAddress(string ipStr) @trusted nothrow
{
    string cleaned = cleanIpLiteral(ipStr);
    if (cleaned.length == 0 || containsAsciiByte(cleaned, '%'))
        return false;

    ubyte[4] v4;
    if (inet_pton(AF_INET, cleaned.toStringz, v4.ptr) == 1)
        return v4[0] == 127;

    ubyte[16] v6;
    if (inet_pton(AF_INET6, cleaned.toStringz, v6.ptr) == 1)
    {
        foreach (i; 0 .. 15)
        {
            if (v6[i] != 0)
                return false;
        }
        return v6[15] == 1;
    }

    return false;
}

bool isPublicIpAddress(string ipStr) @trusted nothrow
{
    string cleaned = cleanIpLiteral(ipStr);
    if (cleaned.length == 0 || containsAsciiByte(cleaned, '%'))
        return false;

    ubyte[4] v4;
    if (inet_pton(AF_INET, cleaned.toStringz, v4.ptr) == 1)
        return !isBlockedIpv4Bytes(v4[0], v4[1], v4[2], v4[3]);

    ubyte[16] v6;
    if (inet_pton(AF_INET6, cleaned.toStringz, v6.ptr) == 1)
    {
        // Unspecified ::
        bool allZero = true;
        foreach (x; v6)
        {
            if (x != 0)
            {
                allZero = false;
                break;
            }
        }
        if (allZero) return false;

        // Loopback ::1
        bool loopback6 = true;
        foreach (i; 0 .. 15)
        {
            if (v6[i] != 0)
            {
                loopback6 = false;
                break;
            }
        }
        if (loopback6 && v6[15] == 1) return false;

        // IPv4-mapped IPv6 ::ffff:a.b.c.d
        bool isV4Mapped = true;
        foreach (i; 0 .. 10)
        {
            if (v6[i] != 0)
            {
                isV4Mapped = false;
                break;
            }
        }
        if (isV4Mapped && v6[10] == 0xff && v6[11] == 0xff)
            return !isBlockedIpv4Bytes(v6[12], v6[13], v6[14], v6[15]);

        // NAT64 well-known prefix 64:ff9b::/96
        if (v6[0] == 0x00 && v6[1] == 0x64 && v6[2] == 0xff && v6[3] == 0x9b)
            return !isBlockedIpv4Bytes(v6[12], v6[13], v6[14], v6[15]);

        // ULA fc00::/7
        if ((v6[0] & 0xfe) == 0xfc) return false;
        // Link-local fe80::/10
        if (v6[0] == 0xfe && (v6[1] & 0xc0) == 0x80) return false;
        // Site-local (deprecated) fec0::/10
        if (v6[0] == 0xfe && (v6[1] & 0xc0) == 0xc0) return false;
        // Multicast ff00::/8
        if (v6[0] == 0xff) return false;
        // Documentation 2001:db8::/32
        if (v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x0d && v6[3] == 0xb8) return false;
        // Discard-only 100::/64
        if (v6[0] == 0x01 && v6[1] == 0x00 && v6[2] == 0x00 && v6[3] == 0x00) return false;

        return true;
    }

    return false;
}

bool isIpLiteral(string host) @trusted nothrow
{
    string cleaned = cleanIpLiteral(host);
    if (cleaned.length == 0 || containsAsciiByte(cleaned, '%'))
        return false;

    ubyte[4] v4;
    if (inet_pton(AF_INET, cleaned.toStringz, v4.ptr) == 1)
        return true;

    ubyte[16] v6;
    if (inet_pton(AF_INET6, cleaned.toStringz, v6.ptr) == 1)
        return true;

    return false;
}

private string cleanIpLiteral(string raw) pure nothrow @safe
{
    size_t start = 0;
    size_t end = raw.length;
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '['))
        start++;
    while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == ']'))
        end--;
    return raw[start .. end];
}

private bool isValidHostname(string host) pure nothrow @safe
{
    if (host.length == 0 || host.length > 253)
        return false;
    if (host[0] == '.' || host[$ - 1] == '.' || host[0] == '-' || host[$ - 1] == '-')
        return false;

    foreach (i, char c; host)
    {
        immutable bool ok = (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9')
            || c == '-' || c == '.';
        if (!ok)
            return false;
        if (c == '.' && i > 0 && host[i - 1] == '.')
            return false;
    }
    return true;
}

ParsedTargetUrl parseAndValidateTargetDomain(string rawDomain, AppEnv appEnv)
{
    string trimmed = rawDomain.strip();
    while (trimmed.endsWith("/"))
        trimmed = trimmed[0 .. $ - 1];

    if (trimmed.length == 0)
        throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain cannot be empty.");

    foreach (char c; trimmed)
    {
        if (cast(ubyte) c <= 0x20 || cast(ubyte) c == 0x7f)
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain must not contain whitespace or control characters.");
    }

    string scheme;
    string rest;
    immutable lowerPrefix = trimmed.toLower();
    if (lowerPrefix.startsWith("https://"))
    {
        scheme = "https";
        rest = trimmed["https://".length .. $];
    }
    else if (lowerPrefix.startsWith("http://"))
    {
        scheme = "http";
        rest = trimmed["http://".length .. $];
    }
    else
    {
        throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain must start with http:// or https://.");
    }

    if (rest.length == 0)
        throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain is missing host.");

    foreach (char c; rest)
    {
        if (c == '@')
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain must not embed credentials.");
        if (c == '/' || c == '?' || c == '#' || c == '\\')
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Target domain must only contain scheme, host, and optional port.");
    }

    string host;
    ushort port = (scheme == "https") ? 443 : 80;
    bool hasExplicitPort = false;

    if (rest[0] == '[')
    {
        immutable closeIdx = rest.indexOf(']');
        if (closeIdx <= 1)
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Invalid IPv6 host in target domain.");
        host = rest[1 .. closeIdx].toLower();
        if (!isIpLiteral(host))
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Invalid IPv6 address in target domain.");

        if (closeIdx + 1 < rest.length)
        {
            if (rest[closeIdx + 1] != ':')
                throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Invalid authority syntax in target domain.");
            port = parsePortString(rest[closeIdx + 2 .. $], ConfigErrorKind.invalidTargetDomain, "Invalid port in target domain.");
            hasExplicitPort = true;
        }
    }
    else
    {
        immutable colonIdx = rest.indexOf(':');
        if (colonIdx >= 0)
        {
            if (rest.indexOf(':', colonIdx + 1) >= 0)
                throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "IPv6 host must be enclosed in brackets.");
            host = rest[0 .. colonIdx].toLower();
            port = parsePortString(rest[colonIdx + 1 .. $], ConfigErrorKind.invalidTargetDomain, "Invalid port in target domain.");
            hasExplicitPort = true;
        }
        else
        {
            host = rest.toLower();
        }

        if (!isIpLiteral(host) && !isValidHostname(host))
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Invalid host in target domain.");
    }

    if (appEnv == AppEnv.production)
    {
        if (isLoopbackHost(host))
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Loopback target domains are not allowed in production.");
        if (isIpLiteral(host) && !isPublicIpAddress(host))
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Private or reserved IP targets are not allowed in production.");
    }
    else
    {
        if (isIpLiteral(host) && !isPublicIpAddress(host) && !isLoopbackIpAddress(host))
            throw new ConfigException(ConfigErrorKind.invalidTargetDomain, "Non-loopback private or reserved IP targets are not allowed.");
    }

    string formattedHost = (host.indexOf(':') >= 0) ? ("[" ~ host ~ "]") : host;
    string normalizedOrigin = scheme ~ "://" ~ formattedHost;
    if (hasExplicitPort && !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)))
        normalizedOrigin ~= ":" ~ to!string(port);

    return ParsedTargetUrl(scheme, host, port, normalizedOrigin);
}

string normalizeAllowlistEntry(string raw)
{
    string s = raw.strip().toLower();
    if (s.length == 0)
        throw new ConfigException(ConfigErrorKind.invalidAllowedDomains, "Allowlist entry cannot be empty.");

    if (s.startsWith("http://") || s.startsWith("https://"))
    {
        // Accept full origin entries in ALLOWED_TARGET_DOMAINS by extracting host.
        auto parsed = parseAndValidateTargetDomain(s, AppEnv.development);
        return parsed.host;
    }

    if (s.startsWith("[") && s.endsWith("]") && s.length >= 2)
        s = s[1 .. $ - 1];

    foreach (char c; s)
    {
        if (cast(ubyte) c <= 0x20 || cast(ubyte) c == 0x7f || c == '/' || c == '?' || c == '#' || c == '@')
            throw new ConfigException(ConfigErrorKind.invalidAllowedDomains, "Invalid host in ALLOWED_TARGET_DOMAINS.");
    }

    if (!isIpLiteral(s) && !isValidHostname(s))
        throw new ConfigException(ConfigErrorKind.invalidAllowedDomains, "Invalid host in ALLOWED_TARGET_DOMAINS: " ~ raw);

    return s;
}

string[] parseAllowedDomains(string rawAllowlist, string defaultDomainHost)
{
    string[] result;
    bool[string] seen;

    void addHost(string h)
    {
        if (h.length == 0)
            return;
        if ((h in seen) is null)
        {
            seen[h] = true;
            result ~= h;
        }
    }

    if (defaultDomainHost.length > 0)
        addHost(defaultDomainHost.toLower());

    immutable trimmed = rawAllowlist.strip();
    if (trimmed.length > 0)
    {
        foreach (item; trimmed.split(","))
        {
            immutable candidate = item.strip();
            if (candidate.length == 0)
                continue;
            addHost(normalizeAllowlistEntry(candidate));
        }
    }

    return result;
}

bool isHostAllowed(string host, const(string)[] allowlist) pure nothrow @safe
{
    if (allowlist.length == 0)
        return false;
    string target = toLowerAscii(host);
    if (target.startsWith("[") && target.endsWith("]") && target.length >= 2)
        target = target[1 .. $ - 1];

    foreach (allowed; allowlist)
    {
        if (target == allowed)
            return true;
    }
    return false;
}

bool isValidProductionSecret(string value) pure nothrow @safe
{
    if (value.length < 32)
        return false;
    if (hasControlOrBoundaryWhitespace(value))
        return false;

    bool[256] seen;
    size_t distinctCount = 0;
    foreach (char c; value)
    {
        immutable idx = cast(ubyte) c;
        if (!seen[idx])
        {
            seen[idx] = true;
            distinctCount++;
        }
    }
    if (distinctCount < 12)
        return false;

    immutable lower = toLowerAscii(value);
    if (lower.startsWith("dev-") || lower.startsWith("dev_"))
        return false;

    static immutable string[] forbidden = [
        "change-me",
        "changeme",
        "secret",
        "placeholder",
        "replace-me",
        "your-key",
        "password",
        "default-",
        "default_",
    ];
    foreach (word; forbidden)
    {
        if (canFind(cast(const(ubyte)[]) lower, cast(const(ubyte)[]) word))
            return false;
    }

    return true;
}

string[] validatePathLines(string content)
{
    string[] paths;
    foreach (rawLine; content.splitLines())
    {
        string line = rawLine;
        if (line.endsWith("\r"))
            line = line[0 .. $ - 1];
        if (line.length == 0)
            continue;
        if (line.length > 2048)
            throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URL path line exceeds 2048 characters.");
        if (line[0] != '/')
            throw new ConfigException(ConfigErrorKind.invalidPathsFile, "Every URL path must start with '/'.");
        if (line.startsWith("//"))
            throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URL path must not start with '//'.");
        if (line.indexOf("://") >= 0)
            throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URL path must not contain a scheme ('://').");

        foreach (char c; line)
        {
            if (cast(ubyte) c <= 0x20 || cast(ubyte) c == 0x7f || c == '@' || c == '\\')
                throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URL path contains forbidden character.");
        }

        paths ~= line;
    }

    if (paths.length == 0)
        throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URL paths file contains no valid paths.");

    return paths;
}

string[] loadAndValidatePaths(string filePath)
{
    string content;
    try
    {
        content = readText(filePath);
    }
    catch (FileException e)
    {
        throw new ConfigException(ConfigErrorKind.invalidPathsFile, "Unable to read URL paths file: " ~ filePath);
    }

    return validatePathLines(content);
}

private ushort parsePortString(string raw, ConfigErrorKind kind, string msg)
{
    if (raw.length == 0)
        throw new ConfigException(kind, msg);
    int parsed;
    try
    {
        parsed = to!int(raw);
    }
    catch (ConvException)
    {
        throw new ConfigException(kind, msg);
    }
    if (parsed <= 0 || parsed > 65535)
        throw new ConfigException(kind, msg);
    return cast(ushort) parsed;
}

private string getEnvOrDefault(string key, string defaultVal)
{
    auto val = environment.get(key);
    return (val is null) ? defaultVal : val;
}

private string getSecretEnv(string key, string defaultVal)
{
    immutable fileKey = key ~ "_FILE";
    auto filePathPtr = environment.get(fileKey);
    if (filePathPtr !is null)
    {
        immutable path = filePathPtr.strip();
        if (path.length == 0)
            throw new ConfigException(ConfigErrorKind.missingRequiredEnv, fileKey ~ " is set but empty.");

        string raw;
        try
        {
            raw = readText(path);
        }
        catch (FileException)
        {
            throw new ConfigException(ConfigErrorKind.missingRequiredEnv, "Unable to read secret file configured in " ~ fileKey);
        }

        if (raw.endsWith("\r\n"))
            raw = raw[0 .. $ - 2];
        else if (raw.endsWith("\n") || raw.endsWith("\r"))
            raw = raw[0 .. $ - 1];
        return raw;
    }

    return getEnvOrDefault(key, defaultVal);
}

AppConfig loadConfigFromEnv()
{
    // Fail-closed: default to production when APP_ENV is unset.
    immutable appEnv = parseAppEnv(getEnvOrDefault("APP_ENV", "production"));
    immutable host = getEnvOrDefault("HOST", "127.0.0.1").strip();
    if (host.length == 0 || hasControlOrBoundaryWhitespace(host))
        throw new ConfigException(ConfigErrorKind.missingRequiredEnv, "HOST must not be empty or contain control characters.");

    immutable port = parsePortString(
        getEnvOrDefault("PORT", "8080").strip(),
        ConfigErrorKind.invalidPort,
        "PORT must be between 1 and 65535."
    );

    // Never embed fallback development secrets in release builds.
    string defaultKey = "";
    version (assert)
    {
        if (appEnv == AppEnv.development)
            defaultKey = "dev-cargo-service-key-local-only";
    }
    immutable serviceApiKey = getSecretEnv("SERVICE_API_KEY", defaultKey);

    if (serviceApiKey.length == 0)
        throw new ConfigException(ConfigErrorKind.missingRequiredEnv, "SERVICE_API_KEY (or SERVICE_API_KEY_FILE) is required.");
    if (hasControlOrBoundaryWhitespace(serviceApiKey))
        throw new ConfigException(ConfigErrorKind.insecureProductionSecret, "SERVICE_API_KEY must not contain control characters or boundary whitespace.");
    if (appEnv == AppEnv.production && !isValidProductionSecret(serviceApiKey))
        throw new ConfigException(ConfigErrorKind.insecureProductionSecret, "SERVICE_API_KEY does not meet production secret requirements.");

    immutable databasePath = getEnvOrDefault("DATABASE_PATH", "cargo.db").strip();
    if (databasePath.length == 0 || hasControlOrBoundaryWhitespace(databasePath))
        throw new ConfigException(ConfigErrorKind.missingRequiredEnv, "DATABASE_PATH must not be empty.");

    immutable urlsFile = getEnvOrDefault("URLS_FILE", "urls.txt").strip();
    if (urlsFile.length == 0 || hasControlOrBoundaryWhitespace(urlsFile))
        throw new ConfigException(ConfigErrorKind.invalidPathsFile, "URLS_FILE must not be empty.");

    string rawDefaultDomain = getEnvOrDefault("DEFAULT_DOMAIN", "").strip();
    if (rawDefaultDomain.length == 0)
        rawDefaultDomain = getEnvOrDefault("DOMAIN", "").strip();

    string normalizedDefaultDomain = "";
    string defaultDomainHost = "";
    if (rawDefaultDomain.length > 0)
    {
        auto parsedDefault = parseAndValidateTargetDomain(rawDefaultDomain, appEnv);
        normalizedDefaultDomain = parsedDefault.normalizedOrigin;
        defaultDomainHost = parsedDefault.host;
    }

    auto allowedDomains = parseAllowedDomains(
        getEnvOrDefault("ALLOWED_TARGET_DOMAINS", ""),
        defaultDomainHost
    );

    if (appEnv == AppEnv.production && allowedDomains.length == 0)
    {
        throw new ConfigException(
            ConfigErrorKind.invalidAllowedDomains,
            "At least one allowed target domain must be configured via ALLOWED_TARGET_DOMAINS or DEFAULT_DOMAIN in production."
        );
    }

    return AppConfig(
        appEnv,
        host,
        port,
        serviceApiKey,
        databasePath,
        urlsFile,
        normalizedDefaultDomain,
        allowedDomains
    );
}
