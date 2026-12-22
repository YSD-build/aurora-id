import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import { COLLECTIONS } from './db.js';

/**
 * SQLite 后端示例：与 src/store/db.js 的 Store 保持同 API。
 * 每个集合一张表：id TEXT PRIMARY KEY, data TEXT（整条 JSON），created_at TEXT。
 * 用于演示"业务层与存储解耦"；不是默认后端。
 */
export class SqliteStore {
  constructor(dataDir, options = {}) {
    this.file = options.file ?? path.join(dataDir, 'db.sqlite');
    this.db = null;
  }

  load() {
    this.db = new DatabaseSync(this.file);
    for (const name of COLLECTIONS) {
      this.db.exec('CREATE TABLE IF NOT EXISTS "' + name + '" (id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT)');
    }
    return this;
  }

  _rows(name) {
    return this.db.prepare('SELECT data FROM "' + name + '"').all().map((row) => JSON.parse(row.data));
  }

  collection(name) {
    return this._rows(name);
  }

  find(name, predicate) {
    return this._rows(name).filter(predicate);
  }

  findOne(name, predicate) {
    return this._rows(name).find(predicate) ?? null;
  }

  get(name, id) {
    const row = this.db.prepare('SELECT data FROM "' + name + '" WHERE id = ?').get(id);
    return row ? JSON.parse(row.data) : null;
  }

  insert(name, doc) {
    const record = { id: doc.id ?? crypto.randomUUID(), createdAt: doc.createdAt ?? new Date().toISOString(), ...doc };
    this.db.prepare('INSERT OR REPLACE INTO "' + name + '" (id, data, created_at) VALUES (?, ?, ?)').run(record.id, JSON.stringify(record), record.createdAt);
    return record;
  }

  update(name, id, patch) {
    const doc = this.get(name, id);
    if (!doc) return null;
    const changes = typeof patch === 'function' ? patch(doc) : patch;
    Object.assign(doc, changes, { updatedAt: new Date().toISOString() });
    this.db.prepare('INSERT OR REPLACE INTO "' + name + '" (id, data, created_at) VALUES (?, ?, ?)').run(id, JSON.stringify(doc), doc.createdAt);
    return doc;
  }

  remove(name, id) {
    return this.db.prepare('DELETE FROM "' + name + '" WHERE id = ?').run(id).changes > 0;
  }

  removeWhere(name, predicate) {
    const docs = this._rows(name).filter(predicate);
    const stmt = this.db.prepare('DELETE FROM "' + name + '" WHERE id = ?');
    for (const doc of docs) stmt.run(doc.id);
    return docs.length;
  }

  async flush() { /* SQLite 写操作同步落盘，无需额外 flush */ }
  close() { if (this.db) this.db.close(); }
}

export function openSqliteStore(dataDir) {
  return new SqliteStore(dataDir).load();
}
