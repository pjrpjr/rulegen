import { DatabaseSync, type SQLInputValue } from "node:sqlite";

function normalizeBindValue(value: unknown): SQLInputValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "bigint" ||
    value instanceof Uint8Array
  ) {
    return value;
  }
  if (value === undefined) {
    return null;
  }
  if (typeof value === "boolean") {
    return value ? 1 : 0;
  }
  return String(value);
}

function makeD1Meta(changes = 0, lastRowId = 0): D1Meta & Record<string, unknown> {
  return {
    duration: 0,
    size_after: 0,
    rows_read: 0,
    rows_written: changes,
    last_row_id: lastRowId,
    changed_db: changes > 0,
    changes,
  };
}

class SqliteD1PreparedStatement implements D1PreparedStatement {
  readonly query: string;
  readonly values: SQLInputValue[];
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync, query: string, values: SQLInputValue[] = []) {
    this.db = db;
    this.query = query;
    this.values = values;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new SqliteD1PreparedStatement(
      this.db,
      this.query,
      values.map(normalizeBindValue),
    );
  }

  async first<T = unknown>(colName: string): Promise<T | null>;
  async first<T = Record<string, unknown>>(): Promise<T | null>;
  async first<T = unknown>(colName?: string): Promise<T | null> {
    const stmt = this.db.prepare(this.query);
    const row = stmt.get(...this.values) as Record<string, unknown> | undefined;
    if (!row) {
      return null;
    }
    if (colName !== undefined) {
      return (row[colName] ?? null) as T | null;
    }
    return { ...row } as T;
  }

  executeSync<T = Record<string, unknown>>(): D1Result<T> {
    const trimmed = this.query.trimStart().toUpperCase();
    const isReader =
      trimmed.startsWith("SELECT") ||
      trimmed.startsWith("PRAGMA") ||
      trimmed.startsWith("WITH") ||
      /\bRETURNING\b/i.test(this.query);

    const stmt = this.db.prepare(this.query);
    if (isReader) {
      const rows = stmt.all(...this.values).map((r) => ({ ...r }) as T);
      return {
        results: rows,
        success: true,
        meta: makeD1Meta(0, 0),
      };
    }

    const res = stmt.run(...this.values);
    return {
      results: [] as T[],
      success: true,
      meta: makeD1Meta(Number(res.changes), Number(res.lastInsertRowid)),
    };
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.executeSync<T>();
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.db.prepare(this.query);
    const rows = stmt.all(...this.values).map((r) => ({ ...r }) as T);
    return {
      results: rows,
      success: true,
      meta: makeD1Meta(0, 0),
    };
  }

  async raw<T = unknown[]>(options: {
    columnNames: true;
  }): Promise<[string[], ...T[]]>;
  async raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: {
    columnNames?: boolean;
  }): Promise<T[] | [string[], ...T[]]> {
    const stmt = this.db.prepare(this.query);
    const rows = stmt.all(...this.values) as Record<string, unknown>[];
    const firstRow = rows[0];
    const columnNames = firstRow ? Object.keys(firstRow) : [];
    const values = rows.map(
      (row) => columnNames.map((col) => row[col]) as T,
    );
    if (options?.columnNames) {
      return [columnNames, ...values];
    }
    return values;
  }
}

/**
 * Real SQLite-backed Cloudflare D1 adapter using Node's built-in `node:sqlite`.
 * Enforces SQLite CHECK, FOREIGN KEY, and UNIQUE constraints identically to D1,
 * executes `batch()` inside a real ACID transaction, and closes cleanly with zero FD leaks.
 */
export class SqliteD1Database implements D1Database {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(location = ":memory:") {
    this.db = new DatabaseSync(location);
    this.db.exec("PRAGMA foreign_keys = ON;");
  }

  prepare(query: string): D1PreparedStatement {
    return new SqliteD1PreparedStatement(this.db, query);
  }

  async batch<T = unknown>(
    statements: D1PreparedStatement[],
  ): Promise<D1Result<T>[]> {
    const results: D1Result<T>[] = [];
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const statement of statements) {
        if (!(statement instanceof SqliteD1PreparedStatement)) {
          throw new Error("Unsupported D1PreparedStatement implementation");
        }
        results.push(statement.executeSync<T>());
      }
      this.db.exec("COMMIT");
      return results;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // Ignore secondary rollback failure if SQLite already aborted transaction.
      }
      throw err;
    }
  }

  async exec(query: string): Promise<D1ExecResult> {
    const start = performance.now();
    this.db.exec(query);
    const duration = performance.now() - start;
    return { count: 1, duration };
  }

  withSession(_constraintOrBookmark?: string): D1DatabaseSession {
    return {
      prepare: (query: string) => this.prepare(query),
      batch: <T = unknown>(statements: D1PreparedStatement[]) =>
        this.batch<T>(statements),
      getBookmark: () => null,
    };
  }

  async dump(): Promise<ArrayBuffer> {
    return new ArrayBuffer(0);
  }

  /**
   * Direct synchronous SQL escape hatch exclusively for test inspection & tamper simulation.
   */
  rawSqlite(): DatabaseSync {
    return this.db;
  }

  close(): void {
    if (!this.closed) {
      this.db.close();
      this.closed = true;
    }
  }
}
