use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{AppError, Result};
use crate::types::{HistoryItem, HistoryKind, SecretSlot, Settings, WorkspaceInfo};

pub struct Db(Mutex<Connection>);

const SCHEMA: &str = "
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS records (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, created_at TEXT NOT NULL, value TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS records_by_time ON records (created_at DESC);
    CREATE TABLE IF NOT EXISTS workspaces (id TEXT PRIMARY KEY, opened_at TEXT NOT NULL, value TEXT NOT NULL);
";

fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| AppError::Storage(e.to_string().into()))
}
fn decode<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| AppError::Storage(tr!("Stored data could not be read: {error}", error = e)))
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        // A deleted record is overwritten, not only unlinked.
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(conn)))
    }

    fn conn(&self) -> MutexGuard<'_, Connection> { self.0.lock().expect("no panic while holding the db lock") }

    fn read_kv<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let text: Option<String> =
            self.conn().query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get(0)).optional()?;
        text.map(|t| decode(&t)).transpose()
    }
    fn write_kv<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.conn().execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2)", params![key, encode(value)?])?;
        Ok(())
    }

    pub fn settings(&self) -> Result<Settings> { Ok(self.read_kv("settings")?.unwrap_or_default()) }
    pub fn save_settings(&self, settings: &Settings) -> Result<()> { self.write_kv("settings", settings) }

    /// Which slots are filled, never the values. Asking the keychain instead would show the
    /// user an access prompt per slot on every start of an unsigned build.
    pub fn filled_slots(&self) -> Result<Vec<SecretSlot>> { Ok(self.read_kv("filled_slots")?.unwrap_or_default()) }
    pub fn mark_slot(&self, slot: SecretSlot, filled: bool) -> Result<()> {
        let mut slots = self.filled_slots()?;
        slots.retain(|s| *s != slot);
        if filled { slots.push(slot); }
        self.write_kv("filled_slots", &slots)
    }

    pub fn insert<T: Serialize>(&self, id: &str, kind: HistoryKind, label: &str, at: DateTime<Utc>, value: &T) -> Result<()> {
        self.conn().execute(
            "INSERT INTO records (id, kind, label, created_at, value) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, encode(&kind)?, label, at.to_rfc3339(), encode(value)?],
        )?;
        Ok(())
    }
    pub fn load<T: DeserializeOwned>(&self, id: &str, kind: HistoryKind) -> Result<T> {
        let text: Option<String> = self
            .conn()
            .query_row("SELECT value FROM records WHERE id = ?1 AND kind = ?2", params![id, encode(&kind)?], |r| r.get(0))
            .optional()?;
        decode(&text.ok_or_else(|| AppError::NotFound(tr!("This item is not in the history")))?)
    }
    pub fn delete(&self, id: &str) -> Result<()> {
        self.conn().execute("DELETE FROM records WHERE id = ?1", [id])?;
        Ok(())
    }
    pub fn history(&self) -> Result<Vec<HistoryItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT id, kind, label, created_at FROM records ORDER BY created_at DESC LIMIT 500")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, DateTime<Utc>>(3)?))
        })?;
        rows.map(|row| {
            let (id, kind, label, created_at) = row?;
            Ok(HistoryItem { id, kind: decode(&kind)?, label, created_at })
        })
        .collect()
    }

    pub fn put_workspace(&self, w: &WorkspaceInfo) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO workspaces (id, opened_at, value) VALUES (?1, ?2, ?3)",
            params![w.id, Utc::now().to_rfc3339(), encode(w)?],
        )?;
        Ok(())
    }
    /// Most recently opened first.
    pub fn workspaces(&self) -> Result<Vec<WorkspaceInfo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT value FROM workspaces ORDER BY opened_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| decode(&r?)).collect()
    }
    pub fn workspace(&self, id: &str) -> Result<WorkspaceInfo> {
        self.workspaces()?.into_iter().find(|w| w.id == id).ok_or_else(|| AppError::NotFound(tr!("This workspace was not found")))
    }
    pub fn delete_workspace(&self, id: &str) -> Result<()> {
        self.conn().execute("DELETE FROM workspaces WHERE id = ?1", [id])?;
        Ok(())
    }
}
