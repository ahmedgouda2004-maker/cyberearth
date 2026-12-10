import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { config } from './config.js';

fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
fs.mkdirSync(config.backupDir, { recursive: true });

/** Newest backup file, if any. */
export function latestBackup(): string | null {
  const files = fs.readdirSync(config.backupDir).filter((f) => /^cyberearth-.*\.db$/.test(f)).sort();
  return files.length ? path.join(config.backupDir, files.at(-1)!) : null;
}

/**
 * Recovery after an unexpected shutdown: SQLite's WAL journal normally repairs itself.
 * If the file is still damaged, keep it aside and restore the newest backup.
 */
function checkIntegrity() {
  if (!fs.existsSync(config.dbPath)) return;
  let ok = false;
  try {
    const probe = new DatabaseSync(config.dbPath);
    const row = probe.prepare('PRAGMA quick_check').get() as Record<string, string>;
    ok = Object.values(row)[0] === 'ok';
    probe.close();
  } catch { ok = false; }
  if (ok) return;
  const aside = `${config.dbPath}.corrupt-${Date.now()}`;
  fs.renameSync(config.dbPath, aside);
  for (const ext of ['-wal', '-shm']) fs.rmSync(config.dbPath + ext, { force: true });
  const backup = latestBackup();
  if (backup) fs.copyFileSync(backup, config.dbPath);
  console.error(`[db] database failed its integrity check; moved to ${path.basename(aside)}` +
    (backup ? `, restored ${path.basename(backup)}` : ', starting with an empty database'));
}
checkIntegrity();

export const db = new DatabaseSync(config.dbPath);

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS threat_event (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  observed_at TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  day TEXT NOT NULL,
  source_feed TEXT NOT NULL,
  threat_type TEXT NOT NULL,
  indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL,
  malware_family TEXT,
  confidence INTEGER,
  src_country TEXT,
  src_lat REAL,
  src_lon REAL,
  src_asn INTEGER,
  src_org TEXT,
  reference TEXT,
  raw TEXT,
  UNIQUE (indicator, threat_type, source_feed, day)
);
CREATE INDEX IF NOT EXISTS idx_event_observed ON threat_event (observed_at);
CREATE INDEX IF NOT EXISTS idx_event_country ON threat_event (src_country);

CREATE TABLE IF NOT EXISTS country_pair_stat (
  window_start TEXT NOT NULL,
  src_country TEXT NOT NULL,
  dst_country TEXT NOT NULL,
  attack_share REAL NOT NULL,
  PRIMARY KEY (window_start, src_country, dst_country)
);

CREATE TABLE IF NOT EXISTS vulnerability (
  cve_id TEXT PRIMARY KEY,
  vendor TEXT,
  product TEXT,
  name TEXT,
  date_added TEXT,
  known_ransomware_use TEXT
);

CREATE TABLE IF NOT EXISTS feed_status (
  source_feed TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_run_at TEXT,
  last_success_at TEXT,
  last_error TEXT,
  events_last_run INTEGER
);
`);

// Migrations for databases created by earlier versions.
const cols = (db.prepare('PRAGMA table_info(feed_status)').all() as { name: string }[]).map((c) => c.name);
if (!cols.includes('consecutive_failures')) db.exec('ALTER TABLE feed_status ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0');
db.exec(`
CREATE INDEX IF NOT EXISTS idx_event_filters ON threat_event (observed_at, source_feed, threat_type);
CREATE INDEX IF NOT EXISTS idx_pair_window ON country_pair_stat (window_start);
CREATE INDEX IF NOT EXISTS idx_vuln_added ON vulnerability (date_added);
`);

/** Consistent online backup (safe while the app is writing); keeps the newest BACKUP_KEEP files. */
export function backupDatabase(): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const file = path.join(config.backupDir, `cyberearth-${stamp}.db`);
  db.exec(`VACUUM INTO '${file.replace(/'/g, "''")}'`);
  const files = fs.readdirSync(config.backupDir).filter((f) => /^cyberearth-.*\.db$/.test(f)).sort();
  for (const old of files.slice(0, Math.max(0, files.length - config.backupKeep))) fs.rmSync(path.join(config.backupDir, old), { force: true });
  return file;
}

/** Sizes in bytes of the database (with its WAL journal) and the backup folder. */
export function storageUsage() {
  const size = (p: string) => (fs.existsSync(p) ? fs.statSync(p).size : 0);
  const backups = fs.readdirSync(config.backupDir).reduce((sum, f) => sum + size(path.join(config.backupDir, f)), 0);
  return { databaseBytes: size(config.dbPath) + size(`${config.dbPath}-wal`), backupBytes: backups };
}

/** Convert undefined to null so node:sqlite accepts the value. */
export const v = <T>(x: T | undefined | null) => (x === undefined ? null : x);
