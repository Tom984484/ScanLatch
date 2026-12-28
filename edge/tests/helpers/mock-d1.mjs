/**
 * Lightweight D1-compatible mock backed by Node's built-in SQLite.
 * Implements only prepare().bind().first()/all()/run() and batch().
 */

import { DatabaseSync } from "node:sqlite";

class MockStatement {
  constructor(owner, sql, params = []) {
    this.owner = owner;
    this.sql = sql;
    this.params = params;
  }

  bind(...params) {
    return new MockStatement(this.owner, this.sql, params);
  }

  _checkFailure() {
    if (this.owner.failAll) throw new Error("D1_ERROR: simulated database outage");
    if (this.owner.failAfterQueries !== null && this.owner.queryCount >= this.owner.failAfterQueries) {
      throw new Error("D1_ERROR: simulated runtime query outage");
    }
    this.owner.queryCount += 1;
  }

  _execute() {
    this._checkFailure();
    const statement = this.owner.sqlite.prepare(this.sql);
    return statement.run(...this.params);
  }

  async first(columnName) {
    this._checkFailure();
    const statement = this.owner.sqlite.prepare(this.sql);
    const row = statement.get(...this.params) ?? null;
    if (row === null) return null;
    const plain = { ...row };
    if (columnName !== undefined) {
      if (!(columnName in plain)) throw new Error(`D1_COLUMN_NOT_FOUND: ${columnName}`);
      return plain[columnName];
    }
    return plain;
  }

  async all() {
    this._checkFailure();
    const statement = this.owner.sqlite.prepare(this.sql);
    const rows = statement.all(...this.params).map((row) => ({ ...row }));
    return { success: true, results: rows, meta: { changes: 0, duration: 0 } };
  }

  async run() {
    const result = this._execute();
    return {
      success: true,
      results: [],
      meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid), duration: 0 },
    };
  }
}

export class MockD1 {
  constructor() {
    this.sqlite = new DatabaseSync(":memory:");
    this.queryCount = 0;
    this.failAll = false;
    this.failAfterQueries = null;
    this.batchCalls = 0;
    this.batchSizes = [];
  }

  prepare(sql) {
    return new MockStatement(this, sql, []);
  }

  async batch(statements) {
    if (this.failAll) throw new Error("D1_ERROR: simulated database outage");
    if (this.failAfterQueries !== null && this.queryCount >= this.failAfterQueries) {
      throw new Error("D1_ERROR: simulated runtime query outage");
    }
    this.batchCalls += 1;
    this.batchSizes.push(statements.length);
    this.sqlite.exec("BEGIN IMMEDIATE");
    try {
      const results = [];
      for (const statement of statements) {
        const result = statement._execute();
        results.push({
          success: true,
          results: [],
          meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid), duration: 0 },
        });
      }
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      try {
        this.sqlite.exec("ROLLBACK");
      } catch {
        // Ignore rollback errors from an already-closed transaction.
      }
      throw error;
    }
  }

  exec(sql) {
    this.sqlite.exec(sql);
  }

  close() {
    this.sqlite.close();
  }

  snapshotCounts() {
    const tables = [
      "__scanlatch_challenges",
      "__scanlatch_requests",
      "__scanlatch_grants",
      "__scanlatch_sessions",
      "__scanlatch_nonces",
      "__scanlatch_audit",
    ];
    const out = {};
    for (const table of tables) {
      out[table] = Number(this.sqlite.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get().c);
    }
    return out;
  }
}
