// W859 (item 84): the one way the Console opens its own SQLite files (accounts, mail).
import { Database } from "bun:sqlite";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Opens `dbPath` in a 0700 folder as a 0600 file with durable WAL and FULL sync
 * (W644, M-04), and refuses a schema newer than `maxVersion`. Returns the
 * database and its current `user_version`; the caller creates its tables and
 * raises the version.
 */
export function openPrivateDatabase(
  dbPath: string,
  label: string,
  maxVersion: number,
): { db: Database; currentVersion: number } {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
  }
  const db = new Database(dbPath);
  db.exec(
    "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON; PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;",
  );
  if (dbPath !== ":memory:") {
    for (const suffix of ["", "-wal", "-shm"]) {
      try {
        chmodSync(`${dbPath}${suffix}`, 0o600);
      } catch {
        // Sidecar files may not exist yet before the first write.
      }
    }
  }
  const row = db.query("PRAGMA user_version").get() as { user_version?: number } | null;
  const currentVersion = row?.user_version ?? 0;
  if (currentVersion > maxVersion) {
    db.close();
    throw new Error(
      `Unsupported ${label} database schema version ${currentVersion}; expected <= ${maxVersion}.`,
    );
  }
  return { db, currentVersion };
}
