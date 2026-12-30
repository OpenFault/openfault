use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

type Job = Box<dyn FnOnce(&mut Connection) + Send>;
const READERS: usize = 3;

/// One writer thread (owns the only write connection) + a small pool of read-only connections.
#[derive(Clone)]
pub struct Db {
    tx: mpsc::Sender<Job>,
    readers: Arc<Mutex<Vec<Connection>>>,
    path: Arc<std::path::PathBuf>,
    /// deviation: live-update channel lives on Db (not just AppState) so `process::run` and `apply_action`, which only get a Db, can publish.
    pub live: tokio::sync::broadcast::Sender<crate::live::LiveEvent>,
    /// effective instance settings, see `config::get`.
    pub cfg: crate::config::Cache,
}

#[derive(Debug)]
pub struct DbError(pub String);
impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        DbError(e.to_string())
    }
}
impl std::error::Error for DbError {}
pub type Result<T> = std::result::Result<T, DbError>;

fn pragmas(c: &Connection, cache_kb: i64) -> rusqlite::Result<()> {
    c.execute_batch(&format!(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;
         PRAGMA foreign_keys=ON; PRAGMA cache_size=-{cache_kb}; PRAGMA mmap_size=0;"
    ))
}

fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    pragmas(&c, 8000)?;
    Ok(c)
}

impl Db {
    pub fn open(path: &Path) -> Result<Db> {
        let mut w = Connection::open(path)?;
        // auto_vacuum must be set before the first table exists; no-op afterwards.
        w.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        pragmas(&w, 16000)?;
        let check: String = w.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(DbError(format!(
                "integrity check failed ({check}); restore from backup"
            )));
        }
        w.execute_batch(include_str!("schema.sql"))?;
        let tx = w.transaction()?;
        if tx.execute(
            "UPDATE schema_version SET version = 2 WHERE version = 1",
            [],
        )? > 0
        {
            // Sampled-out events from before the upgrade have no per-issue receipt time.
            tx.execute(
                "INSERT INTO issue_mute_counts (issue_id, received_at, count)
                 SELECT i.id, e.received_at, count(*) FROM issues i JOIN events e ON e.issue_id = i.id
                 WHERE i.status = 'muted' AND i.mute_after_count IS NOT NULL AND i.mute_window_min IS NOT NULL
                   AND e.received_at >= ?1 - i.mute_window_min * 60
                   AND e.received_at > coalesce((SELECT created_at FROM issue_activity WHERE issue_id = i.id AND kind = 'mute' ORDER BY id DESC LIMIT 1), 0)
                 GROUP BY i.id, e.received_at",
                [now()],
            )?;
        }
        tx.commit()?;
        crate::notify::migrate(&w)?;
        // resolve_baseline: latest release when resolved-in-next-release (process::upsert_release).
        let has: bool = w.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('issues') WHERE name = 'resolve_baseline'",
            [],
            |r| r.get(0),
        )?;
        if !has {
            w.execute("ALTER TABLE issues ADD COLUMN resolve_baseline TEXT", [])?;
        }
        crate::teams::migrate(&w)?;
        let readers = (0..READERS)
            .map(|_| open_reader(path))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // deviation: tokio bounded mpsc instead of std::sync_channel so a full queue awaits instead of blocking a runtime worker.
        let (tx, mut rx) = mpsc::channel::<Job>(256);
        std::thread::Builder::new()
            .name("sqlite-writer".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    job(&mut w);
                }
            })
            .map_err(|e| DbError(e.to_string()))?;
        Ok(Db {
            tx,
            readers: Arc::new(Mutex::new(readers)),
            path: Arc::new(path.to_owned()),
            live: tokio::sync::broadcast::channel(1024).0,
            cfg: Default::default(),
        })
    }

    pub async fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let (otx, orx) = oneshot::channel();
        let job: Job = Box::new(move |c| {
            let _ = otx.send(f(c));
        });
        self.tx
            .send(job)
            .await
            .map_err(|_| DbError("writer gone".into()))?;
        Ok(orx
            .await
            .map_err(|_| DbError("writer dropped job".into()))??)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronous read on the caller's thread. ponytail: for one-row lookups only (config cache refresh).
    pub fn read_now<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        let popped = self.readers.lock().unwrap().pop();
        let c = match popped {
            Some(c) => c,
            None => open_reader(&self.path)?,
        };
        let r = f(&c);
        let mut p = self.readers.lock().unwrap();
        if p.len() < READERS {
            p.push(c);
        }
        Ok(r?)
    }

    pub async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let pool = self.readers.clone();
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let popped = pool.lock().unwrap().pop();
            // ponytail: pool exhausted → open a throwaway reader; a Condvar wait is the upgrade if this shows up in profiles.
            let c = match popped {
                Some(c) => c,
                None => open_reader(&path)?,
            };
            let r = f(&c);
            let mut p = pool.lock().unwrap();
            if p.len() < READERS {
                p.push(c);
            }
            Ok(r?)
        })
        .await
        .map_err(|e| DbError(e.to_string()))?
    }
}

pub fn now() -> i64 {
    jiff::Timestamp::now().as_second() + time_offset()
}

/// Test-only (tests/soak.rs): seconds read from `OPENFAULT_TIME_OFFSET_FILE` are added to `now()` to fast-forward. Unset in prod → 0.
fn time_offset() -> i64 {
    static PATH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| std::env::var("OPENFAULT_TIME_OFFSET_FILE").ok())
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok()?.trim().parse().ok())
        .unwrap_or(0)
}

/// ponytail: dev/test seed until the M2 setup wizard exists. Creates org 1 + project 1 "dev" if no projects exist.
pub fn seed_dev(c: &mut Connection, key: &str) -> rusqlite::Result<()> {
    let n: i64 = c.query_row("SELECT count(*) FROM projects", [], |r| r.get(0))?;
    if n > 0 {
        return Ok(());
    }
    let t = now();
    let tx = c.transaction()?;
    tx.execute(
        "INSERT INTO orgs (id, name, slug, created_at) VALUES (1, 'Dev', 'dev', ?1)",
        [t],
    )?;
    tx.execute(
        "INSERT INTO projects (id, org_id, slug, name, created_at) VALUES (1, 1, 'dev', 'dev', ?1)",
        [t],
    )?;
    tx.execute(
        "INSERT INTO dsn_keys (project_id, public_key, created_at) VALUES (1, ?1, ?2)",
        rusqlite::params![key, t],
    )?;
    tx.commit()
}
