use pishoo_sdk::db::{self, Executor, RowExt};
struct Counter;

#[cfg(feature = "worker")]
impl pishoo_sdk::worker::Guest for Counter {
    fn run(stop: &pishoo_sdk::worker::Pollable) -> Result<(), String> {
        if stop.ready() {
            return Ok(());
        }
        db::migrate(&db::MigrationPlan {
            target: 1,
            fresh: "CREATE TABLE counter(id INTEGER PRIMARY KEY CHECK(id=1), n INTEGER NOT NULL);
                    INSERT INTO counter VALUES(1,0);",
            upgrades: &[],
        })
        .map_err(|_| "counter_init")?;
        while !stop.ready() {
            let tick = wasip2::clocks::monotonic_clock::subscribe_duration(1_000_000_000);
            wasip2::io::poll::poll(&[stop, &tick]);
            if stop.ready() {
                break;
            }
            db::transaction(db::TxMode::Immediate, |tx| {
                tx.execute("UPDATE counter SET n=n+1 WHERE id=1", &[])?;
                Ok::<_, db::DbError>(())
            })
            .map_err(|_| "counter_commit")?;
        }
        Ok(())
    }
}
#[cfg(feature = "worker")]
pishoo_sdk::worker::export!(Counter);

#[cfg(feature = "http")]
fn sample() -> Result<Option<i64>, db::DbError> {
    let version: i32 = db::HostDb.query_one("PRAGMA user_version", &[])?.get(0)?;
    if version == 0 {
        return Ok(None);
    }
    Ok(Some(
        db::HostDb
            .query_one("SELECT n FROM counter WHERE id=1", &[])?
            .get(0)?,
    ))
}

#[cfg(feature = "http")]
impl wasip2::exports::http::incoming_handler::Guest for Counter {
    fn handle(
        req: wasip2::http::types::IncomingRequest,
        out: wasip2::http::types::ResponseOutparam,
    ) {
        use pishoo_sdk::http::incoming::{respond_empty, respond_json};
        if !pishoo_sdk::identity::current().is_owner() {
            return respond_empty(out, 403);
        }
        if !matches!(req.method(), wasip2::http::types::Method::Get)
            || req.path_with_query().as_deref() != Some("/count")
        {
            return respond_empty(out, 404);
        }
        match sample() {
            Ok(n) => respond_json(
                out,
                200,
                &serde_json::json!({"count":n,"version":env!("CARGO_PKG_VERSION")}),
            ),
            Err(_) => respond_empty(out, 500),
        }
    }
}
#[cfg(feature = "http")]
wasip2::http::proxy::export!(Counter);
