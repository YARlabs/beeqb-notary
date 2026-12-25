//! Shared by the test suites of the server, the CLI, the MCP server and the Rust SDK.
#![allow(dead_code)]

use std::path::Path;

use notary_server::config::ServerConfig;
use sqlx::{Connection, PgConnection};

/// The PostgreSQL server for tests, with a role that may create databases.
fn admin_url() -> String {
    std::env::var("NOTARY_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://notary:notary@127.0.0.1:5433/notary".into())
}

async fn admin(sql: &str) {
    let mut db = PgConnection::connect(&admin_url())
        .await
        .unwrap_or_else(|e| {
            panic!(
                "The tests need PostgreSQL: run `docker compose up -d --wait postgres` in the \
                 repository, or set NOTARY_TEST_DATABASE_URL. {e}"
            )
        });
    sqlx::query(sql).execute(&mut db).await.expect(sql);
}

/// A database of its own for one test, dropped with this value, also when the test fails.
pub struct TestDb {
    name: String,
    pub url: String,
}

impl TestDb {
    pub async fn new() -> Self {
        let name = format!("notary_test_{}", uuid::Uuid::new_v4().simple());
        admin(&format!("CREATE DATABASE {name}")).await;
        let base = admin_url();
        let (server, _) = base.rsplit_once('/').expect("a database URL");
        Self {
            url: format!("{server}/{name}"),
            name,
        }
    }

    /// Settings for a server on this database that keeps its files in `dir`.
    pub fn config(&self, notary_id: &str, dir: &Path) -> ServerConfig {
        ServerConfig {
            notary_id: notary_id.into(),
            bind_addr: "127.0.0.1:0".into(),
            database_url: self.url.clone(),
            log_dir: dir.join("log"),
            evidence_dir: dir.join("evidence"),
            rate_limit_per_min: 1000,
            ..Default::default()
        }
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let sql = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        // Drop runs inside the test's runtime, which cannot be blocked on itself.
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("a runtime")
                .block_on(admin(&sql));
        })
        .join();
    }
}
