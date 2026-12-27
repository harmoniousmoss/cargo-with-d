module middleware.crypto_compare;

/// Compares two strings in constant time without short-circuiting on mismatches.
bool constantTimeEqual(const(char)[] a, const(char)[] b) pure nothrow @safe @nogc
{
    size_t diff = a.length ^ b.length;
    immutable size_t minLen = a.length < b.length ? a.length : b.length;
    foreach (i; 0 .. minLen)
    {
        diff |= cast(size_t)(cast(ubyte) a[i] ^ cast(ubyte) b[i]);
    }
    return diff == 0;
}
