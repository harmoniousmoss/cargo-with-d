module database.database;

import core.sync.mutex : Mutex;
import etc.c.sqlite3;
import models.test_run : TestRunInfo, TestRunResult, utcNowIso8601;
import std.conv : to;
import std.string : fromStringz, toStringz;

class DatabaseException : Exception
{
    this(string msg, string file = __FILE__, size_t line = __LINE__)
    {
        super(msg, file, line);
    }
}

class Database
{
    private sqlite3* db;
    private Mutex mutex;

    this(string dbPath)
    {
        mutex = new Mutex();
        immutable flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        immutable rc = sqlite3_open_v2(dbPath.toStringz, &db, flags, null);
        if (rc != SQLITE_OK || db is null)
        {
            string msg = db !is null ? fromStringz(sqlite3_errmsg(db)).idup : "sqlite3_open_v2 failed";
            if (db !is null)
            {
                sqlite3_close(db);
                db = null;
            }
            throw new DatabaseException("Failed to open SQLite database: " ~ msg);
        }

        try
        {
            configurePragmas();
            createSchema();
            markRunningRunsAborted();
        }
        catch (Exception e)
        {
            close();
            throw e;
        }
    }

    ~this()
    {
        // Never touch GC-managed fields (such as mutex) inside a GC finalizer.
        if (db !is null)
        {
            sqlite3_close(db);
            db = null;
        }
    }

    void close()
    {
        if (mutex is null)
            return;
        synchronized (mutex)
        {
            if (db !is null)
            {
                sqlite3_close(db);
                db = null;
            }
        }
    }

    private void execSimple(string sql)
    {
        char* errPtr = null;
        immutable rc = sqlite3_exec(db, sql.toStringz, null, null, &errPtr);
        if (rc != SQLITE_OK)
        {
            string errMsg = errPtr !is null ? fromStringz(errPtr).idup : "sqlite3_exec failed";
            if (errPtr !is null)
                sqlite3_free(errPtr);
            throw new DatabaseException("SQLite error: " ~ errMsg);
        }
    }

    private void configurePragmas()
    {
        synchronized (mutex)
        {
            execSimple("PRAGMA journal_mode = WAL;");
            execSimple("PRAGMA busy_timeout = 5000;");
            execSimple("PRAGMA foreign_keys = ON;");
            execSimple("PRAGMA synchronous = NORMAL;");
        }
    }

    private void createSchema()
    {
        synchronized (mutex)
        {
            execSimple(`
                CREATE TABLE IF NOT EXISTS test_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    iterations INTEGER NOT NULL,
                    total_requests INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'running',
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
            `);
            execSimple(`
                CREATE TABLE IF NOT EXISTS test_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    url TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES test_runs(id)
                );
            `);
            execSimple(`
                CREATE INDEX IF NOT EXISTS idx_test_results_run_id
                ON test_results(run_id, id);
            `);
        }
    }

    /// Marks any unfinished test runs left over from a previous crash/restart as aborted.
    int markRunningRunsAborted()
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = "UPDATE test_runs SET status = 'aborted', finished_at = ? WHERE status = 'running'";
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            bindText(stmt, 1, utcNowIso8601());
            immutable rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE)
                throw lastError("Failed to mark stale runs as aborted");

            return sqlite3_changes(db);
        }
    }

    /// Lightweight readiness probe for GET /health.
    bool ping()
    {
        synchronized (mutex)
        {
            if (db is null)
                return false;
            sqlite3_stmt* stmt = null;
            if (sqlite3_prepare_v2(db, "SELECT 1", -1, &stmt, null) != SQLITE_OK)
                return false;
            scope (exit) sqlite3_finalize(stmt);

            return sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1;
        }
    }

    long createTestRun(string domain, int iterations, int totalRequests)
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = `
                INSERT INTO test_runs (domain, iterations, total_requests, status, created_at)
                VALUES (?, ?, ?, 'running', ?)
            `;
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            bindText(stmt, 1, domain);
            sqlite3_bind_int(stmt, 2, iterations);
            sqlite3_bind_int(stmt, 3, totalRequests);
            bindText(stmt, 4, utcNowIso8601());

            immutable rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE)
                throw lastError("Failed to insert test run");

            return cast(long) sqlite3_last_insert_rowid(db);
        }
    }

    void insertResult(long runID, string url, int statusCode, string errMsg, string timestamp)
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = `
                INSERT INTO test_results (run_id, url, status_code, error, timestamp)
                VALUES (?, ?, ?, ?, ?)
            `;
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            sqlite3_bind_int64(stmt, 1, runID);
            bindText(stmt, 2, url);
            sqlite3_bind_int(stmt, 3, statusCode);
            bindText(stmt, 4, errMsg);
            bindText(stmt, 5, timestamp);

            immutable rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE)
                throw lastError("Failed to insert test result");
        }
    }

    void finishTestRun(long runID, string status = "completed")
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = "UPDATE test_runs SET status = ?, finished_at = ? WHERE id = ?";
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            bindText(stmt, 1, status);
            bindText(stmt, 2, utcNowIso8601());
            sqlite3_bind_int64(stmt, 3, runID);

            immutable rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE)
                throw lastError("Failed to update test run status");
        }
    }

    bool getTestRun(long runID, out TestRunInfo info)
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = `
                SELECT id, domain, iterations, total_requests, status, created_at, finished_at
                FROM test_runs
                WHERE id = ?
            `;
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            sqlite3_bind_int64(stmt, 1, runID);

            immutable rc = sqlite3_step(stmt);
            if (rc == SQLITE_DONE)
                return false;
            if (rc != SQLITE_ROW)
                throw lastError("Failed to query test run");

            info = readTestRunRow(stmt);
            return true;
        }
    }

    TestRunInfo[] getTestRuns(int limit, int offset, out bool hasMore)
    {
        synchronized (mutex)
        {
            ensureOpen();
            hasMore = false;

            sqlite3_stmt* stmt = null;
            immutable sql = `
                SELECT id, domain, iterations, total_requests, status, created_at, finished_at
                FROM test_runs
                ORDER BY id DESC
                LIMIT ? OFFSET ?
            `;
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            sqlite3_bind_int(stmt, 1, limit + 1);
            sqlite3_bind_int(stmt, 2, offset);

            TestRunInfo[] runs;
            while (true)
            {
                immutable rc = sqlite3_step(stmt);
                if (rc == SQLITE_DONE)
                    break;
                if (rc != SQLITE_ROW)
                    throw lastError("Failed to list test runs");

                if (runs.length >= cast(size_t) limit)
                {
                    hasMore = true;
                    break;
                }
                runs ~= readTestRunRow(stmt);
            }
            return runs;
        }
    }

    TestRunResult[] getResultsSince(long runID, int offset, int limit, out bool hasMore)
    {
        synchronized (mutex)
        {
            ensureOpen();
            hasMore = false;

            sqlite3_stmt* stmt = null;
            immutable sql = `
                SELECT id, url, status_code, error, timestamp
                FROM test_results
                WHERE run_id = ?
                ORDER BY id ASC
                LIMIT ? OFFSET ?
            `;
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            sqlite3_bind_int64(stmt, 1, runID);
            sqlite3_bind_int(stmt, 2, limit + 1);
            sqlite3_bind_int(stmt, 3, offset);

            TestRunResult[] results;
            while (true)
            {
                immutable rc = sqlite3_step(stmt);
                if (rc == SQLITE_DONE)
                    break;
                if (rc != SQLITE_ROW)
                    throw lastError("Failed to fetch test results");

                if (results.length >= cast(size_t) limit)
                {
                    hasMore = true;
                    break;
                }
                results ~= TestRunResult(
                    cast(long) sqlite3_column_int64(stmt, 0),
                    columnText(stmt, 1),
                    sqlite3_column_int(stmt, 2),
                    columnText(stmt, 3),
                    columnText(stmt, 4)
                );
            }
            return results;
        }
    }

    int getResultCount(long runID)
    {
        synchronized (mutex)
        {
            ensureOpen();
            sqlite3_stmt* stmt = null;
            immutable sql = "SELECT COUNT(*) FROM test_results WHERE run_id = ?";
            prepareStmt(sql, &stmt);
            scope (exit) sqlite3_finalize(stmt);

            sqlite3_bind_int64(stmt, 1, runID);

            immutable rc = sqlite3_step(stmt);
            if (rc != SQLITE_ROW)
                throw lastError("Failed to count test results");

            return sqlite3_column_int(stmt, 0);
        }
    }

    private void ensureOpen()
    {
        if (db is null)
            throw new DatabaseException("SQLite database is closed.");
    }

    private void prepareStmt(string sql, sqlite3_stmt** stmt)
    {
        immutable rc = sqlite3_prepare_v2(db, sql.toStringz, -1, stmt, null);
        if (rc != SQLITE_OK || *stmt is null)
            throw lastError("Failed to prepare SQLite statement");
    }

    private void bindText(sqlite3_stmt* stmt, int index, string value)
    {
        immutable ptr = value.length > 0 ? value.ptr : "".ptr;
        immutable rc = sqlite3_bind_text(stmt, index, ptr, cast(int) value.length, SQLITE_TRANSIENT);
        if (rc != SQLITE_OK)
            throw lastError("Failed to bind SQLite text parameter #" ~ to!string(index));
    }

    private TestRunInfo readTestRunRow(sqlite3_stmt* stmt)
    {
        return TestRunInfo(
            cast(long) sqlite3_column_int64(stmt, 0),
            columnText(stmt, 1),
            sqlite3_column_int(stmt, 2),
            sqlite3_column_int(stmt, 3),
            columnText(stmt, 4),
            columnText(stmt, 5),
            columnText(stmt, 6)
        );
    }

    private string columnText(sqlite3_stmt* stmt, int col)
    {
        auto ptr = cast(const(char)*) sqlite3_column_text(stmt, col);
        if (ptr is null)
            return "";
        immutable len = sqlite3_column_bytes(stmt, col);
        if (len <= 0)
            return "";
        return ptr[0 .. cast(size_t) len].idup;
    }

    private DatabaseException lastError(string prefix)
    {
        string detail = db !is null ? fromStringz(sqlite3_errmsg(db)).idup : "unknown error";
        return new DatabaseException(prefix ~ ": " ~ detail);
    }
}
