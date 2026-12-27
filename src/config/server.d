module config.server;

enum size_t MaxRequestBodyBytes = 32 * 1024;
enum size_t MaxRequestHeaderBytes = 8 * 1024;

enum int MaxConcurrency = 50;
enum int MaxIterations = 100;
enum int RequestTimeoutSeconds = 15;
enum int ConnectTimeoutSeconds = 5;

enum int DefaultPageLimit = 500;
enum int MaxPageLimit = 500;

enum string JsonContentType = "application/json; charset=utf-8";

struct HeaderPair
{
    string key;
    string value;
}

immutable HeaderPair[] SecurityHeaders = [
    HeaderPair("X-Content-Type-Options", "nosniff"),
    HeaderPair("X-Frame-Options", "DENY"),
    HeaderPair("Referrer-Policy", "no-referrer"),
    HeaderPair("Cache-Control", "no-store"),
    HeaderPair("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    HeaderPair("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
];
