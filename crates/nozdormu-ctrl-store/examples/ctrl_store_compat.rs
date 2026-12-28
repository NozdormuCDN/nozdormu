//! One phase of release/compat.py. Only synthetic, per-run databases; no DSN/path input.
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use nozdormu_ctrl_store::{
    CtrlStore, DeltaResult, DnsDeltaResult, EnvelopeCipher, RedbCtrlStore, project_site, sha256_hex,
};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, DnsConfigDeltaOp, DnsZoneConfig, DnsZoneId,
    EdgeConfigDeltaOp, IpAclConfig, Revision, SiteConfig, SiteId, SiteWafBinding, TenantId,
    UpstreamPoolId,
};
use redb::{Database, ReadableDatabase, TableHandle};
use serde_json::{Value, json};
use tokio::sync::broadcast::{Receiver, error::TryRecvError};
use tokio::time::timeout;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn check(ok: bool) -> Result<()> {
    if !ok {
        return Err("store invariant".into());
    }
    Ok(())
}

// Preserve the two append-only witnesses. Only the temporary edit at r3 is
// reversed, at r5; even the SOA serial of the reverted zone must move forward.
fn row(rev: u64) -> (&'static str, u64) {
    match rev {
        1 | 5 => ("base", 1),
        2 => ("first", 2),
        3 => ("base", 3),
        4 => ("second", 4),
        6 => ("test", 6),
        _ => unreachable!("unregistered revision"),
    }
}

fn site(run: &str, rev: u64) -> SiteConfig {
    let (id, version) = row(rev);
    SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new(id),
        tenant_id: TenantId::new(run),
        hosts: vec![format!("v{version}.invalid")],
        upstream_pool: UpstreamPoolId::new("fixture"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    }
}

fn zone(run: &str, rev: u64) -> DnsZoneConfig {
    let (id, version) = row(rev);
    DnsZoneConfig {
        id: DnsZoneId::new(id),
        tenant_id: TenantId::new(run),
        origin: format!("{id}.invalid"),
        primary_ns: "ns.invalid".into(),
        admin_mbox: "admin.invalid".into(),
        soa_serial: rev.try_into().unwrap_or_default(),
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60 + u32::try_from(version).unwrap_or_default(),
        ns_records: vec!["ns.invalid".into()],
        dnssec_enabled: false,
        enabled: true,
    }
}

async fn events(
    s: &dyn CtrlStore,
    cipher: &EnvelopeCipher,
    run: &str,
    n: u64,
    floor: u64,
) -> Result<Vec<u64>> {
    let mut observed = vec![];
    for since in 0..=n + 1 {
        let edge = s.list_events_since(Revision(since), cipher).await?;
        let dns = s.list_dns_events_since(Revision(since), cipher).await?;
        if since + 1 < floor || since > n {
            check(
                edge == DeltaResult::SnapshotRequired && dns == DnsDeltaResult::SnapshotRequired,
            )?;
            continue;
        }
        let (DeltaResult::Deltas(edge), DnsDeltaResult::Deltas(dns)) = (edge, dns) else {
            return Err("unexpected gap".into());
        };
        check(edge.len() == usize::try_from(n - since)? && dns.len() == edge.len())?;
        for ((e, d), rev) in edge.iter().zip(&dns).zip(since + 1..=n) {
            check(e.revision == Revision(rev) && d.revision == Revision(rev))?;
            check(
                e.op == EdgeConfigDeltaOp::UpsertSite(Box::new(project_site(
                    &site(run, rev),
                    cipher,
                )?)),
            )?;
            check(d.op == DnsConfigDeltaOp::UpsertZone(Box::new(zone(run, rev))))?;
            if since + 1 == floor {
                observed.push(e.revision.as_u64());
            }
        }
    }
    Ok(observed)
}

async fn observe(s: &dyn CtrlStore, run: &str, n: u64, floor: u64) -> Result<Value> {
    let cipher = EnvelopeCipher::new(1, [0; 32])?;
    let edge = s.current_revision().await?;
    let dns = s.current_dns_revision().await?;
    check(edge == Revision(n) && dns == Revision(n))?;
    let retained = events(s, &cipher, run, n, floor).await?;
    let sites = s.list_sites(None).await?;
    let zones = s.list_dns_zones(None).await?;
    let es = s.build_edge_snapshot(&cipher).await?;
    let ds = s.build_dns_snapshot(&cipher).await?;
    check(es.revision == edge && ds.revision == dns && ds.zones == zones)?;
    check(
        es.upstreams.is_empty()
            && es.certificates.is_empty()
            && es.waf_profiles.is_empty()
            && es.purge_watermarks.is_empty()
            && ds.records.is_empty()
            && ds.gslb_pools.is_empty()
            && ds.dnssec_keys.is_empty()
            && ds.geo_overrides.is_empty(),
    )?;
    let mut latest = std::collections::BTreeMap::new();
    for r in 1..=n {
        latest.insert(row(r).0, r);
    }
    check(
        sites.len() == latest.len() && zones.len() == sites.len() && es.sites.len() == sites.len(),
    )?;
    let mut rows = vec![];
    for (i, &r) in latest.values().enumerate() {
        check(sites[i] == site(run, r) && zones[i] == zone(run, r))?;
        check(es.sites[i] == project_site(&sites[i], &cipher)?)?;
        rows.push(json!([
            sites[i].tenant_id.as_str(),
            sites[i].id.as_str(),
            sites[i].hosts,
            zones[i].id.as_str(),
            zones[i].minimum_ttl_secs,
            zones[i].soa_serial
        ]));
    }
    Ok(
        json!({"edge":edge.as_u64(), "dns":dns.as_u64(), "retained":retained,
        "rows_sha256":sha256_hex(&serde_json::to_vec(&rows)?)}),
    )
}

struct Notices {
    edge: Receiver<Revision>,
    dns: Receiver<Revision>,
}

impl Notices {
    fn quiet(&mut self) -> Result<()> {
        check(
            matches!(self.edge.try_recv(), Err(TryRecvError::Empty))
                && matches!(self.dns.try_recv(), Err(TryRecvError::Empty)),
        )
    }
}

async fn lease(s: &dyn CtrlStore, start: u64) -> Result<&'static str> {
    let name = "fixture";
    match start {
        0 => {
            check(s.try_acquire_named_lease(name, "a", 1, 1000).await?)?;
            Ok("acquired")
        }
        2 | 4 => {
            let (old, new, at) = if start == 2 {
                ("a", "b", 2000)
            } else {
                ("b", "a", 3000)
            };
            check(!s.release_lease(name, new).await?)?;
            check(!s.try_acquire_named_lease(name, new, 1, at - 1).await?)?;
            check(s.try_acquire_named_lease(name, new, 1, at).await?)?;
            check(!s.release_lease(name, old).await?)?;
            if start == 4 {
                check(s.release_lease(name, new).await?)?;
                return Ok("released");
            }
            Ok("taken")
        }
        _ => {
            check(!s.release_lease(name, "a").await? && !s.release_lease(name, "b").await?)?;
            Ok("absent")
        }
    }
}

fn revisions(phase: &str) -> Result<(u64, u64)> {
    Ok(match phase {
        "seed" => (0, 2),
        "upgrade" => (2, 4),
        "return" => (4, 5),
        "reopen" => (5, 5),
        "restore" => (5, 6),
        "reread" => (6, 6),
        _ => return Err("phase".into()),
    })
}

async fn exercise(
    s: &dyn CtrlStore,
    mut notices: Notices,
    run: &str,
    phase: &str,
) -> Result<Value> {
    let (start, end) = revisions(phase)?;
    let mut floor = if start < 4 { 1 } else { 3 };
    let before = observe(s, run, start, floor).await?;
    let state = lease(s, start).await?;
    check(s.delete_site(&SiteId::new("missing")).await?.is_none())?;
    check(
        s.delete_dns_zone(&DnsZoneId::new("missing"))
            .await?
            .is_none(),
    )?;
    notices.quiet()?;
    let mut writes = vec![];
    for r in start + 1..=end {
        let edge = s.upsert_site(site(run, r)).await?;
        let e = timeout(Duration::from_secs(3), notices.edge.recv()).await??;
        check(
            edge == Revision(r) && e == edge && s.current_dns_revision().await? == Revision(r - 1),
        )?;
        notices.quiet()?;
        let dns = s.upsert_dns_zone(zone(run, r)).await?;
        let d = timeout(Duration::from_secs(3), notices.dns.recv()).await??;
        check(dns == Revision(r) && d == dns)?;
        let visible = observe(s, run, r, floor).await?;
        writes.push(json!({"ack":[edge.as_u64(),dns.as_u64()], "notify":[e.as_u64(),d.as_u64()], "visible":visible}));
    }
    let mut pruned = [0, 0];
    if phase == "upgrade" {
        floor = 3;
        pruned = [
            s.compact_changelog_before(Revision(floor)).await?,
            s.compact_dns_changelog_before(Revision(floor)).await?,
        ];
        check(pruned == [2, 2])?;
        check(
            s.compact_changelog_before(Revision(floor)).await? == 0
                && s.compact_dns_changelog_before(Revision(floor)).await? == 0,
        )?;
    }
    let after = observe(s, run, end, floor).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    notices.quiet()?;
    Ok(json!({"before":before,"lease":state,"writes":writes,"pruned":pruned,"after":after}))
}

fn redb_schema(path: &Path) -> Result<String> {
    let db = Database::open(path)?;
    let tx = db.begin_read()?;
    let mut names: Vec<_> = tx.list_tables()?.map(|t| t.name().to_owned()).collect();
    names.sort();
    check(names.len() == 24 && tx.list_multimap_tables()?.next().is_none())?;
    Ok(sha256_hex(names.join("\n").as_bytes()))
}

async fn redb(run: &str, phase: &str, restored: bool) -> Result<(Value, String)> {
    let dir = if restored { "copy" } else { "live" };
    let file = format!("{dir}-{run}.redb");
    let path = Path::new(&file);
    let prior = if phase == "seed" {
        check(!path.try_exists()? && !path.is_symlink())?;
        None
    } else {
        let md = fs::symlink_metadata(path)?;
        check(md.is_file() && md.nlink() == 1 && md.len() > 0)?;
        Some(redb_schema(path)?)
    };
    let s = RedbCtrlStore::open(path).await?;
    let notices = Notices {
        edge: s.subscribe_revisions().ok_or("edge")?,
        dns: s.subscribe_dns_revisions().ok_or("dns")?,
    };
    let record = exercise(&s, notices, run, phase).await?;
    drop(s);
    let schema = redb_schema(path)?;
    check(prior.is_none_or(|p| p == schema))?;
    Ok((record, schema))
}

#[cfg(feature = "postgres")]
async fn postgres(run: &str, phase: &str, restored: bool) -> Result<(Value, String)> {
    use nozdormu_ctrl_store::{PgCtrlStore, PgStoreConfig, PgTlsMode};
    check(Path::new("/.dockerenv").is_file() && std::env::current_dir()? == Path::new("/probe"))?;
    let db = if restored { "copy" } else { "live" };
    let dsn = format!("host=/var/run/postgresql user=postgres dbname={db}_{run} sslmode=disable");
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls).await?;
    tokio::spawn(conn);
    let prior = pg_schema(&client).await?;
    let s = PgCtrlStore::connect(PgStoreConfig::new(&dsn, PgTlsMode::Disable)).await?;
    let listener = PgCtrlStore::connect(PgStoreConfig::new(&dsn, PgTlsMode::Disable)).await?;
    let notices = Notices {
        edge: listener.subscribe_pg_notifications(),
        dns: listener.subscribe_pg_dns_notifications(),
    };
    let schema = pg_schema(&client).await?;
    check(schema != sha256_hex(b"[]"))?;
    if phase == "seed" {
        check(prior == sha256_hex(b"[]"))?;
    } else {
        check(prior == schema)?;
    }
    let record = exercise(&s, notices, run, phase).await?;
    check(pg_schema(&client).await? == schema)?;
    Ok((record, schema))
}

#[cfg(feature = "postgres")]
async fn pg_schema(client: &tokio_postgres::Client) -> Result<String> {
    let schema = client.query("SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default, '')
        FROM information_schema.columns WHERE table_schema='public'
        UNION ALL SELECT tablename, indexname, indexdef, '', '' FROM pg_indexes WHERE schemaname='public'
        ORDER BY 1, 2, 3", &[]).await?;
    let rows: Vec<Vec<String>> = schema
        .iter()
        .map(|r| (0..5).map(|i| r.get(i)).collect())
        .collect();
    Ok(sha256_hex(&serde_json::to_vec(&rows)?))
}

async fn probe() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [_, backend, phase, run] = args.as_slice() else {
        return Err("arguments".into());
    };
    check(
        run.len() == 32
            && run
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
    )?;
    revisions(phase)?;
    check(fs::read_to_string(".g4-fixture")? == *run)?;
    let restored = matches!(phase.as_str(), "restore" | "reread");
    let (record, schema) = match backend.as_str() {
        "redb" => redb(run, phase, restored).await?,
        #[cfg(feature = "postgres")]
        "postgres" => postgres(run, phase, restored).await?,
        _ => return Err("backend".into()),
    };
    let result = json!({"protocol":1,"run":run,"backend":backend,"phase":phase,"schema_sha256":schema,"record":record});
    writeln!(io::stdout().lock(), "{result}")?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if probe().await.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
