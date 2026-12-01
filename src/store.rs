use crate::baits::Bait;
use crate::models::{Connection, Event, EventKind, PersistenceItem, ProcessInfo, SysSample};
use rusqlite::{Connection as Db, params, params_from_iter, types::Value};
use std::path::{Path, PathBuf};

pub struct Store {
    db: Db,
    path: PathBuf,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Db::open(path)?;
        db.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             PRAGMA cache_size=-8000;
             PRAGMA journal_size_limit=67108864;
             PRAGMA auto_vacuum=INCREMENTAL;
             CREATE TABLE IF NOT EXISTS events (
               id TEXT PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
               severity INTEGER NOT NULL, pid INTEGER, process TEXT NOT NULL,
               cmd TEXT NOT NULL, detail TEXT NOT NULL, extra TEXT,
               path TEXT NOT NULL, parent INTEGER, lifetime INTEGER,
               risk INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind, ts DESC);
             CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity, ts DESC);
             CREATE TABLE IF NOT EXISTS samples (
               ts INTEGER PRIMARY KEY, cpu REAL, cores TEXT, freqs TEXT,
               mem_pct REAL, mem_used INTEGER, mem_total INTEGER,
               commit_used INTEGER, commit_limit INTEGER,
               disk_r REAL, disk_w REAL, net_r REAL, net_t REAL,
               procs INTEGER, temp REAL, gpu REAL, vram_used INTEGER,
               vram_total INTEGER, gpu_temp REAL
             );
             CREATE TABLE IF NOT EXISTS procs (
               ts INTEGER NOT NULL, pid INTEGER NOT NULL, name TEXT NOT NULL,
               path TEXT NOT NULL, cmd TEXT NOT NULL, parent INTEGER NOT NULL,
               cpu REAL NOT NULL, mem INTEGER NOT NULL, disk_r REAL NOT NULL,
               disk_w REAL NOT NULL, net_r REAL NOT NULL, net_t REAL NOT NULL,
               started INTEGER NOT NULL, threads INTEGER NOT NULL, user TEXT NOT NULL,
               PRIMARY KEY(ts, pid)
             );
             CREATE INDEX IF NOT EXISTS idx_procs_ts ON procs(ts DESC);
             CREATE TABLE IF NOT EXISTS conns (
               ts INTEGER NOT NULL, pid INTEGER NOT NULL, process TEXT NOT NULL,
               protocol TEXT NOT NULL, local_addr TEXT NOT NULL,
               remote_addr TEXT NOT NULL, state TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_conns_ts ON conns(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_conns_pid ON conns(pid, ts DESC);
             CREATE TABLE IF NOT EXISTS persistence (
               fingerprint TEXT PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL,
               name TEXT NOT NULL, value TEXT NOT NULL, location TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS baits (
               id TEXT PRIMARY KEY, kind TEXT NOT NULL, path TEXT NOT NULL UNIQUE,
               created INTEGER NOT NULL, active INTEGER NOT NULL
             );",
        )?;
        ensure_column(&db, "events", "risk", "INTEGER NOT NULL DEFAULT 0");
        Ok(Self {
            db,
            path: path.to_path_buf(),
        })
    }

    pub fn database_bytes(&self) -> u64 {
        let main = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let wal = std::fs::metadata(self.path.with_extension("db-wal"))
            .map(|m| m.len())
            .unwrap_or(0);
        main.saturating_add(wal)
    }

    pub fn insert_events(&self, events: &[Event]) -> anyhow::Result<()> {
        let mut stmt = self.db.prepare(
            "INSERT OR IGNORE INTO events
             (id,ts,kind,severity,risk,pid,process,cmd,detail,extra,path,parent,lifetime)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        )?;
        for event in events {
            stmt.execute(params![
                event.id,
                event.ts,
                event.kind.as_str(),
                event.severity,
                event.risk,
                event.pid.map(|v| v as i64),
                event.process,
                event.command_line,
                event.detail,
                event.extra.as_ref().map(|v| v.to_string()),
                event.path,
                event.parent_pid.map(|v| v as i64),
                event.lifetime_ms,
            ])?;
        }
        Ok(())
    }

    pub fn insert_sample(&self, sample: &SysSample) -> anyhow::Result<()> {
        let cores = serde_json::to_string(&sample.cores)?;
        let freqs = serde_json::to_string(&sample.core_freq_mhz)?;
        self.db.execute(
            "INSERT OR REPLACE INTO samples VALUES
             (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            params![
                sample.ts,
                sample.cpu_pct,
                cores,
                freqs,
                sample.mem_pct,
                sample.mem_used as i64,
                sample.mem_total as i64,
                sample.commit_used as i64,
                sample.commit_limit as i64,
                sample.disk_read_bps,
                sample.disk_write_bps,
                sample.net_rx_bps,
                sample.net_tx_bps,
                sample.proc_count,
                sample.temp_c,
                sample.gpu_pct,
                sample.gpu_vram_used.map(|v| v as i64),
                sample.gpu_vram_total.map(|v| v as i64),
                sample.gpu_temp_c,
            ],
        )?;
        Ok(())
    }

    pub fn insert_processes(&self, procs: &[ProcessInfo]) -> anyhow::Result<()> {
        let mut stmt = self.db.prepare(
            "INSERT OR REPLACE INTO procs
             (ts,pid,name,path,cmd,parent,cpu,mem,disk_r,disk_w,net_r,net_t,started,threads,user)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        )?;
        for p in procs {
            stmt.execute(params![
                p.ts,
                p.pid as i64,
                p.name,
                p.path,
                p.command_line,
                p.parent_pid as i64,
                p.cpu_pct,
                p.mem_bytes as i64,
                p.disk_read_bps,
                p.disk_write_bps,
                p.net_rx_bps,
                p.net_tx_bps,
                p.started,
                p.thread_count as i64,
                p.user,
            ])?;
        }
        Ok(())
    }

    pub fn insert_connections(&self, conns: &[Connection]) -> anyhow::Result<()> {
        let mut stmt = self.db.prepare(
            "INSERT INTO conns (ts,pid,process,protocol,local_addr,remote_addr,state)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
        )?;
        for c in conns {
            stmt.execute(params![
                c.ts,
                c.pid as i64,
                c.process,
                c.protocol,
                c.local,
                c.remote,
                c.state,
            ])?;
        }
        Ok(())
    }

    pub fn replace_persistence(&mut self, items: &[PersistenceItem]) -> anyhow::Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM persistence", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO persistence (fingerprint,ts,source,name,value,location)
                 VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for item in items {
                let fp = format!(
                    "{}|{}|{}|{}",
                    item.source, item.name, item.value, item.location
                );
                stmt.execute(params![
                    fp,
                    item.ts,
                    item.source,
                    item.name,
                    item.value,
                    item.location
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn events(
        &self,
        from: i64,
        to: i64,
        kinds: &[EventKind],
        min_severity: u8,
        search: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<Event>> {
        let mut sql = String::from(
            "SELECT id,ts,kind,severity,risk,pid,process,cmd,detail,extra,path,parent,lifetime
             FROM events WHERE ts>=? AND ts<=? AND severity>=?",
        );
        let mut values: Vec<Value> = vec![
            Value::Integer(from),
            Value::Integer(to),
            Value::Integer(min_severity as i64),
        ];
        if !kinds.is_empty() {
            let marks = kinds.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            sql.push_str(&format!(" AND kind IN ({marks})"));
            for k in kinds {
                values.push(Value::Text(k.as_str().to_string()));
            }
        }
        if !search.trim().is_empty() {
            let like = format!("%{}%", search.trim());
            sql.push_str(" AND (process LIKE ? OR cmd LIKE ? OR detail LIKE ? OR path LIKE ?)");
            for _ in 0..4 {
                values.push(Value::Text(like.clone()));
            }
        }
        sql.push_str(" ORDER BY ts DESC LIMIT ?");
        values.push(Value::Integer(limit as i64));
        let mut stmt = self.db.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values), |r| {
            Ok(Event {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: EventKind::parse(&r.get::<_, String>(2)?),
                severity: r.get(3)?,
                risk: r.get(4)?,
                pid: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                process: r.get(6)?,
                command_line: r.get(7)?,
                detail: r.get(8)?,
                extra: r
                    .get::<_, Option<String>>(9)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                path: r.get(10)?,
                parent_pid: r.get::<_, Option<i64>>(11)?.map(|v| v as u32),
                lifetime_ms: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn nearest_process_start(&self, pid: u32, ts: i64) -> anyhow::Result<Option<Event>> {
        let mut stmt = self.db.prepare(
            "SELECT id,ts,kind,severity,risk,pid,process,cmd,detail,extra,path,parent,lifetime
             FROM events WHERE kind='process_start' AND pid=? AND ts BETWEEN ? AND ?
             ORDER BY ABS(ts-?) LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![pid as i64, ts - 15_000, ts + 15_000, ts], |r| {
            Ok(Event {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: EventKind::parse(&r.get::<_, String>(2)?),
                severity: r.get(3)?,
                risk: r.get(4)?,
                pid: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                process: r.get(6)?,
                command_line: r.get(7)?,
                detail: r.get(8)?,
                extra: r
                    .get::<_, Option<String>>(9)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                path: r.get(10)?,
                parent_pid: r.get::<_, Option<i64>>(11)?.map(|v| v as u32),
                lifetime_ms: r.get(12)?,
            })
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// The most recent process-start event for `pid` at or before `ts`.
    pub fn process_start_before(&self, pid: u32, ts: i64) -> anyhow::Result<Option<Event>> {
        let mut stmt = self.db.prepare(
            "SELECT id,ts,kind,severity,risk,pid,process,cmd,detail,extra,path,parent,lifetime
             FROM events WHERE kind='process_start' AND pid=? AND ts<=? AND ts>=?
             ORDER BY ts DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![pid as i64, ts, ts - 6 * 3_600_000], |r| {
            Ok(Event {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: EventKind::parse(&r.get::<_, String>(2)?),
                severity: r.get(3)?,
                risk: r.get(4)?,
                pid: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                process: r.get(6)?,
                command_line: r.get(7)?,
                detail: r.get(8)?,
                extra: r
                    .get::<_, Option<String>>(9)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                path: r.get(10)?,
                parent_pid: r.get::<_, Option<i64>>(11)?.map(|v| v as u32),
                lifetime_ms: r.get(12)?,
            })
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// Rebuild the ancestor chain of a launch from stored process-start events.
    /// Returns root-first: `explorer.exe -> cmd.exe -> powershell.exe`.
    pub fn process_chain(&self, pid: u32, ts: i64) -> Vec<(String, u32, String)> {
        let mut chain = Vec::new();
        let mut current = pid;
        let mut when = ts;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10 {
            if !seen.insert(current) {
                break;
            }
            let Ok(Some(event)) = self.process_start_before(current, when) else {
                break;
            };
            chain.push((event.process.clone(), current, event.command_line.clone()));
            let Some(parent) = event.parent_pid else {
                break;
            };
            if parent == 0 || parent == current {
                break;
            }
            current = parent;
            when = event.ts.saturating_sub(1);
        }
        chain.reverse();
        chain
    }

    /// Count, first and last sample timestamps in a range. Used for a coverage readout.
    pub fn sample_bounds(&self, from: i64, to: i64) -> anyhow::Result<(i64, i64, i64)> {
        Ok(self.db.query_row(
            "SELECT COUNT(*), COALESCE(MIN(ts),0), COALESCE(MAX(ts),0)
             FROM samples WHERE ts>=? AND ts<=?",
            params![from, to],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }

    pub fn samples(&self, from: i64, to: i64, limit: usize) -> anyhow::Result<Vec<SysSample>> {
        let mut stmt = self.db.prepare(
            "SELECT ts,cpu,cores,freqs,mem_pct,mem_used,mem_total,commit_used,commit_limit,
             disk_r,disk_w,net_r,net_t,procs,temp,gpu,vram_used,vram_total,gpu_temp
             FROM samples WHERE ts>=? AND ts<=? ORDER BY ts DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![from, to, limit as i64], |r| {
            let cores: String = r.get(2)?;
            let freqs: String = r.get(3)?;
            Ok(SysSample {
                ts: r.get(0)?,
                cpu_pct: r.get(1)?,
                cores: serde_json::from_str(&cores).unwrap_or_default(),
                core_freq_mhz: serde_json::from_str(&freqs).unwrap_or_default(),
                mem_pct: r.get(4)?,
                mem_used: r.get::<_, i64>(5)? as u64,
                mem_total: r.get::<_, i64>(6)? as u64,
                commit_used: r.get::<_, i64>(7)? as u64,
                commit_limit: r.get::<_, i64>(8)? as u64,
                disk_read_bps: r.get(9)?,
                disk_write_bps: r.get(10)?,
                net_rx_bps: r.get(11)?,
                net_tx_bps: r.get(12)?,
                proc_count: r.get::<_, i64>(13)? as u32,
                temp_c: r.get(14)?,
                gpu_pct: r.get(15)?,
                gpu_vram_used: r.get::<_, Option<i64>>(16)?.map(|v| v as u64),
                gpu_vram_total: r.get::<_, Option<i64>>(17)?.map(|v| v as u64),
                gpu_temp_c: r.get(18)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn processes_at(&self, from: i64, limit: usize) -> anyhow::Result<Vec<ProcessInfo>> {
        let mut stmt = self.db.prepare(
            "SELECT p.ts,p.pid,p.name,p.path,p.cmd,p.parent,p.cpu,p.mem,p.disk_r,p.disk_w,
             p.net_r,p.net_t,p.started,p.threads,p.user FROM procs p
             INNER JOIN (SELECT MAX(ts) AS ts FROM procs WHERE ts>=?) m ON p.ts=m.ts
             ORDER BY p.cpu DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![from, limit as i64], |r| {
            Ok(ProcessInfo {
                ts: r.get(0)?,
                pid: r.get::<_, i64>(1)? as u32,
                name: r.get(2)?,
                path: r.get(3)?,
                command_line: r.get(4)?,
                parent_pid: r.get::<_, i64>(5)? as u32,
                cpu_pct: r.get(6)?,
                mem_bytes: r.get::<_, i64>(7)? as u64,
                disk_read_bps: r.get(8)?,
                disk_write_bps: r.get(9)?,
                net_rx_bps: r.get(10)?,
                net_tx_bps: r.get(11)?,
                started: r.get(12)?,
                thread_count: r.get::<_, i64>(13)? as usize,
                user: r.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// The closest stored process snapshot to `ts`, within `window_ms`.
    /// Unlike `processes_at`, this can look backwards as well as forwards, which
    /// is what graph clicks need.
    pub fn processes_near(
        &self,
        ts: i64,
        window_ms: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<ProcessInfo>> {
        let mut stmt = self.db.prepare(
            "SELECT p.ts,p.pid,p.name,p.path,p.cmd,p.parent,p.cpu,p.mem,p.disk_r,p.disk_w,
             p.net_r,p.net_t,p.started,p.threads,p.user FROM procs p
             INNER JOIN (SELECT ts FROM procs WHERE ts BETWEEN ?1 AND ?2
                         ORDER BY ABS(ts-?3) LIMIT 1) m ON p.ts=m.ts
             ORDER BY p.cpu DESC LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![ts - window_ms, ts + window_ms, ts, limit as i64],
            |r| {
                Ok(ProcessInfo {
                    ts: r.get(0)?,
                    pid: r.get::<_, i64>(1)? as u32,
                    name: r.get(2)?,
                    path: r.get(3)?,
                    command_line: r.get(4)?,
                    parent_pid: r.get::<_, i64>(5)? as u32,
                    cpu_pct: r.get(6)?,
                    mem_bytes: r.get::<_, i64>(7)? as u64,
                    disk_read_bps: r.get(8)?,
                    disk_write_bps: r.get(9)?,
                    net_rx_bps: r.get(10)?,
                    net_tx_bps: r.get(11)?,
                    started: r.get(12)?,
                    thread_count: r.get::<_, i64>(13)? as usize,
                    user: r.get(14)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn process_history(
        &self,
        pid: u32,
        from: i64,
        to: i64,
        limit: usize,
    ) -> anyhow::Result<Vec<ProcessInfo>> {
        let mut stmt = self.db.prepare(
            "SELECT ts,pid,name,path,cmd,parent,cpu,mem,disk_r,disk_w,net_r,net_t,started,threads,user
             FROM procs WHERE pid=? AND ts>=? AND ts<=? ORDER BY ts ASC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![pid as i64, from, to, limit as i64], |r| {
            Ok(ProcessInfo {
                ts: r.get(0)?,
                pid: r.get::<_, i64>(1)? as u32,
                name: r.get(2)?,
                path: r.get(3)?,
                command_line: r.get(4)?,
                parent_pid: r.get::<_, i64>(5)? as u32,
                cpu_pct: r.get(6)?,
                mem_bytes: r.get::<_, i64>(7)? as u64,
                disk_read_bps: r.get(8)?,
                disk_write_bps: r.get(9)?,
                net_rx_bps: r.get(10)?,
                net_tx_bps: r.get(11)?,
                started: r.get(12)?,
                thread_count: r.get::<_, i64>(13)? as usize,
                user: r.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn connections(&self, from: i64, to: i64, limit: usize) -> anyhow::Result<Vec<Connection>> {
        let mut stmt = self.db.prepare(
            "SELECT ts,pid,process,protocol,local_addr,remote_addr,state FROM conns
             WHERE ts=(SELECT MAX(ts) FROM conns WHERE ts>=? AND ts<=?)
             ORDER BY pid, protocol LIMIT ?",
        )?;
        let rows = stmt.query_map(params![from, to, limit as i64], |r| {
            Ok(Connection {
                ts: r.get(0)?,
                pid: r.get::<_, i64>(1)? as u32,
                process: r.get(2)?,
                protocol: r.get(3)?,
                local: r.get(4)?,
                remote: r.get(5)?,
                state: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn persistence(&self) -> anyhow::Result<Vec<PersistenceItem>> {
        let mut stmt = self.db.prepare(
            "SELECT ts,source,name,value,location FROM persistence ORDER BY source,name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PersistenceItem {
                ts: r.get(0)?,
                source: r.get(1)?,
                name: r.get(2)?,
                value: r.get(3)?,
                location: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn load_baits(&self) -> anyhow::Result<Vec<Bait>> {
        let mut stmt = self
            .db
            .prepare("SELECT id, kind, path, created, active FROM baits ORDER BY kind, path")?;
        let rows = stmt.query_map([], |row| {
            Ok(Bait {
                id: row.get(0)?,
                kind: row.get(1)?,
                path: row.get(2)?,
                created: row.get(3)?,
                active: row.get::<_, i64>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn replace_baits(&self, baits: &[Bait]) -> anyhow::Result<()> {
        self.db.execute("DELETE FROM baits", [])?;
        let mut stmt = self.db.prepare(
            "INSERT OR REPLACE INTO baits (id, kind, path, created, active)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for bait in baits {
            stmt.execute(params![
                bait.id,
                bait.kind,
                bait.path,
                bait.created,
                if bait.active { 1i64 } else { 0i64 },
            ])?;
        }
        Ok(())
    }

    pub fn clear_baits(&self) -> anyhow::Result<()> {
        self.db.execute("DELETE FROM baits", [])?;
        Ok(())
    }

    pub fn prune(&self, events_before: i64, snapshots_before: i64) -> anyhow::Result<()> {
        self.db
            .execute("DELETE FROM events WHERE ts<?", params![events_before])?;
        self.db
            .execute("DELETE FROM samples WHERE ts<?", params![events_before])?;
        self.db
            .execute("DELETE FROM procs WHERE ts<?", params![snapshots_before])?;
        self.db
            .execute("DELETE FROM conns WHERE ts<?", params![snapshots_before])?;
        let _ = self.db.execute_batch(
            "PRAGMA incremental_vacuum(4000); PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);",
        );
        Ok(())
    }

    /// Reclaim free pages and shrink the file. `VACUUM` rewrites the database, so
    /// this is a user-triggered or rare maintenance action, not a per-tick one.
    pub fn compact(&self) -> anyhow::Result<()> {
        self.db
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA optimize;")?;
        Ok(())
    }

    /// Keep the database under `max_bytes` by removing the oldest rows. This is
    /// an estimate-then-vacuum operation: SQLite does not shrink on DELETE, so a
    /// VACUUM runs once after the trim.
    pub fn trim_to_size(&self, max_bytes: u64) -> anyhow::Result<bool> {
        let size = self.database_bytes();
        if size <= max_bytes {
            return Ok(false);
        }
        // Leave a little headroom so the next few samples do not immediately
        // put the file over the limit again.
        let keep_ratio = (max_bytes as f64 / size as f64 * 0.85).clamp(0.05, 0.95);
        for table in ["events", "samples", "procs", "conns"] {
            let count: i64 =
                self.db
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
            let keep = ((count as f64) * keep_ratio).max(1.0) as i64;
            let delete = (count - keep).max(0);
            if delete > 0 {
                self.db.execute(
                    &format!(
                        "DELETE FROM {table} WHERE rowid IN
                         (SELECT rowid FROM {table} ORDER BY ts ASC LIMIT ?1)"
                    ),
                    params![delete],
                )?;
            }
        }
        self.compact()?;
        Ok(true)
    }

    /// A self-describing JSON bundle intended for an agent or a human reading a
    /// dump. It includes samples and events, plus the range and top processes.
    pub fn export_agent_json(&self, from: i64, to: i64) -> anyhow::Result<String> {
        let events = self.events(from, to, &[], 0, "", 200_000)?;
        let samples = self.samples(from, to, 50_000)?;
        let processes = self.processes_near(to, 120_000, 100).unwrap_or_default();
        let value = serde_json::json!({
            "tool": "Watchdog",
            "version": env!("CARGO_PKG_VERSION"),
            "range": { "from": from, "to": to },
            "counts": {
                "events": events.len(),
                "samples": samples.len(),
            },
            "processes": processes,
            "events": events,
            "samples": samples,
        });
        Ok(serde_json::to_string_pretty(&value)?)
    }

    pub fn export_events(&self, from: i64, to: i64, json: bool) -> anyhow::Result<String> {
        let events = self.events(from, to, &[], 0, "", 500_000)?;
        if json {
            return Ok(serde_json::to_string_pretty(&events)?);
        }
        let mut out = String::from(
            "timestamp,severity,risk,kind,pid,process,parent_pid,lifetime_ms,path,command_line,detail\n",
        );
        for e in events {
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{}\n",
                chrono::DateTime::from_timestamp_millis(e.ts)
                    .map(|d| d.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                    .unwrap_or_default(),
                e.severity,
                e.risk,
                e.kind.as_str(),
                e.pid.unwrap_or(0),
                csv(&e.process),
                e.parent_pid.unwrap_or(0),
                e.lifetime_ms.unwrap_or(0),
                csv(&e.path),
                csv(&e.command_line),
                csv(&e.detail),
            ));
        }
        Ok(out)
    }
}

/// Add a column to an existing table when a newer build needs it. SQLite has no
/// `ADD COLUMN IF NOT EXISTS`, so check `PRAGMA table_info` first.
fn ensure_column(db: &Db, table: &str, column: &str, declaration: &str) {
    let exists = db
        .prepare(&format!("PRAGMA table_info({table})"))
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get::<_, String>(1))
                .ok()
                .map(|rows| rows.flatten().any(|name| name.eq_ignore_ascii_case(column)))
        })
        .unwrap_or(false);
    if !exists {
        let _ = db.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {declaration}"),
            [],
        );
    }
}

pub fn csv(value: &str) -> String {
    // CSV formula injection: a process name like `=cmd|...` should not become a
    // live formula when the export is opened in Excel.
    let value = if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::csv;

    #[test]
    fn csv_escapes_formula_prefixes() {
        assert_eq!(csv("=1+1"), "'=1+1");
        assert_eq!(csv("@cmd"), "'@cmd");
        assert_eq!(csv("-2"), "'-2");
    }

    #[test]
    fn csv_quotes_commas_and_quotes() {
        assert_eq!(csv("a,b"), "\"a,b\"");
        assert_eq!(csv("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
