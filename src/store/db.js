import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const COLLECTIONS = ['users', 'clients', 'authCodes', 'authRequests', 'refreshTokens', 'sessions', 'consents', 'auditLogs', 'revokedJtis', 'emailTokens', 'resetTokens', 'captchaChallenges', 'captchaVerifiers', 'captchaUsages', 'mfaSetups', 'mfaLogins', 'rateLimits', 'settings', 'webauthnCredentials', 'webauthnChallenges'];

function nowIso() {
  return new Date().toISOString();
}

function newId() {
  return crypto.randomUUID();
}

function writeFileAtomic(file, data) {
  const tmp = file + '.tmp-' + crypto.randomBytes(4).toString('hex');
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/**
 * 零依赖 JSON 文档存储：
 *  - 全部数据保存在内存中，同步读写（单进程、无并发写冲突）
 *  - 变更后短延迟合并落盘（原子写：临时文件 + rename）
 *  - flush()/close() 可立即持久化
 */
export class Store {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.file = path.join(dataDir, 'db.json');
    this.data = null;
    this._dirty = false;
    this._saveTimer = null;
    this._writeChain = Promise.resolve();
    this._lastSaveError = null;
  }

  load() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    if (fs.existsSync(this.file)) {
      let parsed;
      try {
        parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      } catch (error) {
        throw new Error('数据文件损坏，无法解析: ' + this.file + ' （' + error.message + '）');
      }
      this.data = parsed && typeof parsed === 'object' ? parsed : {};
    } else {
      this.data = { version: 1 };
    }
    for (const name of COLLECTIONS) {
      if (!Array.isArray(this.data[name])) this.data[name] = [];
    }
    if (!this.data.version) this.data.version = 1;
    return this;
  }

  collection(name) {
    if (!this.data[name]) this.data[name] = [];
    return this.data[name];
  }

  find(name, predicate) {
    return this.collection(name).filter(predicate);
  }

  findOne(name, predicate) {
    const found = this.collection(name).find(predicate);
    return found ?? null;
  }

  get(name, id) {
    return this.collection(name).find((doc) => doc.id === id) ?? null;
  }

  insert(name, doc) {
    const record = { id: doc.id ?? newId(), createdAt: doc.createdAt ?? nowIso(), ...doc };
    this.collection(name).push(record);
    this._markDirty();
    return record;
  }

  update(name, id, patch) {
    const doc = this.get(name, id);
    if (!doc) return null;
    const changes = typeof patch === 'function' ? patch(doc) : patch;
    Object.assign(doc, changes, { updatedAt: nowIso() });
    this._markDirty();
    return doc;
  }

  remove(name, id) {
    const collection = this.collection(name);
    const index = collection.findIndex((doc) => doc.id === id);
    if (index === -1) return false;
    collection.splice(index, 1);
    this._markDirty();
    return true;
  }

  removeWhere(name, predicate) {
    const collection = this.collection(name);
    let removed = 0;
    for (let i = collection.length - 1; i >= 0; i -= 1) {
      if (predicate(collection[i])) {
        collection.splice(i, 1);
        removed += 1;
      }
    }
    if (removed > 0) this._markDirty();
    return removed;
  }

  _markDirty() {
    this._dirty = true;
    if (this._saveTimer) return;
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this.flush().catch((error) => {
        this._lastSaveError = error;
        console.error('[store] 写入数据文件失败:', error.message);
      });
    }, 15);
    if (typeof this._saveTimer.unref === 'function') this._saveTimer.unref();
  }

  /** 立即把当前内存快照原子写入磁盘。写入按调用顺序串行执行。 */
  async flush() {
    if (!this._dirty) {
      await this._writeChain;
      return;
    }
    this._dirty = false;
    const snapshot = JSON.stringify(this.data, null, 2);
    this._writeChain = this._writeChain.then(() => {
      writeFileAtomic(this.file, snapshot);
    });
    await this._writeChain;
  }

  async close() {
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
    }
    await this.flush();
    await this._writeChain;
  }
}

export function openStore(dataDir) {
  const store = new Store(dataDir);
  store.load();
  return store;
}