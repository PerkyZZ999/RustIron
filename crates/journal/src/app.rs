//! Modern app hosting journal tables (schema v43, W597, D-099).
//!
//! An app site is a provision with an `apps` row and matching `proxy_routes`
//! rows committed in the same transaction. Releases (`app_releases` +
//! `app_release_steps`) and unit lifecycle transitions (`app_lifecycles`)
//! record durable intent before host effects, preserve exact idempotent
//! retries, enforce one open release/lifecycle per site, and validate every
//! invariant on open. Nothing here touches a host.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use rustiron_contracts::{
    Id, Timestamp,
    approval::{
        AppDatabase, AppLifecycleAction, AppRuntime, AppTopology, IngressEngine,
        MAX_APP_MEMORY_MIB, MAX_APP_QUOTA_MIB, MAX_APP_RELEASE_BYTES, MAX_APP_RELEASE_FILES,
        MAX_APP_TASKS_MAX, MAX_PROXY_ROUTES, MIN_APP_MEMORY_MIB, MIN_APP_QUOTA_MIB,
        MIN_APP_TASKS_MAX, Sha256Digest, SiteId, app_routable_port, routable_port,
        valid_entrypoint, valid_env_keys, valid_frontend_dir, valid_health_path, valid_prefix,
        valid_release_id,
    },
};

use crate::{
    Admitted, FixtureJournal, JournalError, Provision, ProvisionIntent, ProxyFacts, StepState,
    provision::Origin, storage,
};

mod journal;
mod store;

// Items moved into the phase modules keep their old paths.
pub(crate) use store::{
    facts, facts_by_site, fullstack_spec, fullstack_spec_by_site, has_done_release, insert,
    load_lifecycle, load_release, ports_taken, validate,
};
use store::{
    lifecycle_basis_holds, load_caddy_generation, release_basis_holds, step_is_done,
    stored_lifecycle, stored_release,
};

/// Maximum age of a capture bound to a migrating `app_deploy` (24 hours).
pub const APP_MIGRATION_CAPTURE_MAX_AGE_SECONDS: u64 = 24 * 3600;

/// Active blue/green runtime slot for a D-102 app (`a` or `b`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppSlot {
    /// Primary slot (`port` / `frontend_port`).
    A,
    /// Standby slot (`standby_port` / `frontend_standby_port`).
    B,
}

impl AppSlot {
    /// Closed wire/column identifier (`"a"` or `"b"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// The opposite slot for blue/green cutover.
    pub const fn opposite(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn from_name(name: &str) -> Result<Self, JournalError> {
        match name {
            "a" => Ok(Self::A),
            "b" => Ok(Self::B),
            _ => Err(JournalError::Unavailable),
        }
    }
}

/// D-102 full-stack metadata stored alongside an `apps` row (journal v45).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppFullstackSpec {
    /// Edge ingress engine (`ols` or `caddy`).
    pub ingress: IngressEngine,
    /// Deployment topology (`static_spa`, `backend_api`, `fullstack_split`, `fullstack_dual_ssr`).
    pub topology: AppTopology,
    /// Selected per-app database engine (`none`, `sqlite`, `mariadb`, `postgresql_18`).
    pub database: AppDatabase,
    /// Whether zero-downtime blue/green slot cutover is enabled.
    pub blue_green: bool,
    /// Currently active blue/green slot (`a` by default).
    pub active_slot: AppSlot,
    /// Standby loopback port for blue/green cutover.
    pub standby_port: Option<u16>,
    /// Whether Caddy enables SPA `try_files {path} /index.html`.
    pub spa_fallback: bool,
    /// Relative static frontend directory (`static_spa` / `fullstack_split`).
    pub frontend_dir: Option<String>,
    /// SSR frontend runtime (`fullstack_dual_ssr`).
    pub frontend_runtime: Option<AppRuntime>,
    /// SSR frontend entrypoint (`fullstack_dual_ssr`).
    pub frontend_entrypoint: Option<String>,
    /// SSR frontend loopback port (`fullstack_dual_ssr`).
    pub frontend_port: Option<u16>,
    /// SSR frontend standby loopback port (`fullstack_dual_ssr` + `blue_green`).
    pub frontend_standby_port: Option<u16>,
    /// Sorted unique unbuffered SSE prefixes (Caddy only).
    pub sse_prefixes: Vec<String>,
    /// Sorted unique API prefixes stripped before upstream forwarding (Caddy only).
    pub strip_api_prefixes: Vec<String>,
}

impl AppFullstackSpec {
    /// Returns every non-zero loopback port reserved by `(facts, self)`.
    pub fn all_ports(&self, facts: &AppFacts) -> Vec<u16> {
        let mut ports = Vec::new();
        if facts.port != 0 {
            ports.push(facts.port);
        }
        if let Some(p) = self.standby_port {
            ports.push(p);
        }
        if let Some(p) = self.frontend_port {
            ports.push(p);
        }
        if let Some(p) = self.frontend_standby_port {
            ports.push(p);
        }
        ports
    }

    /// Validates `(facts, self)` against the closed D-102 full-stack contract.
    pub fn is_valid_with(&self, facts: &AppFacts) -> bool {
        let common_ok = facts
            .worker_entrypoint
            .as_deref()
            .is_none_or(valid_entrypoint)
            && valid_health_path(&facts.health_path)
            && valid_env_keys(&facts.env_keys)
            && (MIN_APP_MEMORY_MIB..=MAX_APP_MEMORY_MIB).contains(&facts.memory_max_mib)
            && (MIN_APP_TASKS_MAX..=MAX_APP_TASKS_MAX).contains(&facts.tasks_max)
            && (MIN_APP_QUOTA_MIB..=MAX_APP_QUOTA_MIB).contains(&facts.quota_mib);
        if !common_ok {
            return false;
        }
        let prefixes_ok = |list: &[String], allow_root: bool| -> bool {
            list.len() <= MAX_PROXY_ROUTES
                && list
                    .iter()
                    .all(|p| valid_prefix(p) && (allow_root || p != "/"))
                && list.windows(2).all(|w| w[0] < w[1])
        };
        if !self.sse_prefixes.is_empty()
            && (self.ingress != IngressEngine::Caddy
                || self.topology == AppTopology::StaticSpa
                || !prefixes_ok(&self.sse_prefixes, true))
        {
            return false;
        }
        if !self.strip_api_prefixes.is_empty() {
            let route_set: BTreeSet<&str> = facts
                .routes
                .routes
                .iter()
                .map(|r| r.prefix.as_str())
                .collect();
            if self.ingress != IngressEngine::Caddy
                || !prefixes_ok(&self.strip_api_prefixes, false)
                || !self
                    .strip_api_prefixes
                    .iter()
                    .all(|p| route_set.contains(p.as_str()))
            {
                return false;
            }
        }
        match self.topology {
            AppTopology::StaticSpa => {
                self.ingress == IngressEngine::Caddy
                    && facts.runtime == AppRuntime::StaticV1
                    && facts.port == 0
                    && !self.blue_green
                    && self.active_slot == AppSlot::A
                    && self.standby_port.is_none()
                    && facts.routes.routes.is_empty()
                    && facts.routes.websockets.is_empty()
                    && facts.entrypoint.is_empty()
                    && facts.worker_entrypoint.is_none()
                    && self.frontend_dir.as_deref().is_some_and(valid_frontend_dir)
                    && self.frontend_runtime.is_none()
                    && self.frontend_entrypoint.is_none()
                    && self.frontend_port.is_none()
                    && self.frontend_standby_port.is_none()
                    && self.database == AppDatabase::None
                    && facts.health_path == "/"
            }
            AppTopology::BackendApi => {
                let single_ports_ok = if self.blue_green {
                    self.standby_port
                        .is_some_and(|sp| app_routable_port(sp) && sp != facts.port)
                } else {
                    self.standby_port.is_none() && self.active_slot == AppSlot::A
                };
                facts.runtime.is_process_runtime()
                    && app_routable_port(facts.port)
                    && facts.is_valid()
                    && !self.spa_fallback
                    && self.frontend_dir.is_none()
                    && self.frontend_runtime.is_none()
                    && self.frontend_entrypoint.is_none()
                    && self.frontend_port.is_none()
                    && self.frontend_standby_port.is_none()
                    && single_ports_ok
            }
            AppTopology::FullstackSplit => {
                let single_ports_ok = if self.blue_green {
                    self.standby_port
                        .is_some_and(|sp| app_routable_port(sp) && sp != facts.port)
                } else {
                    self.standby_port.is_none() && self.active_slot == AppSlot::A
                };
                self.ingress == IngressEngine::Caddy
                    && facts.runtime.is_process_runtime()
                    && app_routable_port(facts.port)
                    && valid_entrypoint(&facts.entrypoint)
                    && self.frontend_dir.as_deref().is_some_and(valid_frontend_dir)
                    && facts.routes.is_valid_app_split()
                    && facts
                        .routes
                        .routes
                        .iter()
                        .chain(&facts.routes.websockets)
                        .all(|r| r.port == facts.port)
                    && self.frontend_runtime.is_none()
                    && self.frontend_entrypoint.is_none()
                    && self.frontend_port.is_none()
                    && self.frontend_standby_port.is_none()
                    && single_ports_ok
            }
            AppTopology::FullstackDualSsr => {
                let (Some(fr), Some(fe), Some(fp)) = (
                    self.frontend_runtime,
                    self.frontend_entrypoint.as_deref(),
                    self.frontend_port,
                ) else {
                    return false;
                };
                if self.ingress != IngressEngine::Caddy
                    || !facts.runtime.is_process_runtime()
                    || !fr.is_process_runtime()
                    || !app_routable_port(facts.port)
                    || !app_routable_port(fp)
                    || !valid_entrypoint(&facts.entrypoint)
                    || !valid_entrypoint(fe)
                    || self.frontend_dir.is_some()
                    || self.spa_fallback
                    || !facts.routes.is_valid()
                    || !facts
                        .routes
                        .routes
                        .iter()
                        .chain(&facts.routes.websockets)
                        .all(|r| r.port == facts.port || r.port == fp)
                    || !facts
                        .routes
                        .routes
                        .iter()
                        .any(|r| r.prefix == "/" && r.port == fp)
                    || !facts
                        .routes
                        .routes
                        .iter()
                        .any(|r| r.prefix != "/" && r.port == facts.port)
                {
                    return false;
                }
                let mut ports = BTreeSet::from([facts.port, fp]);
                if self.blue_green {
                    let (Some(sp), Some(fsp)) = (self.standby_port, self.frontend_standby_port)
                    else {
                        return false;
                    };
                    if !app_routable_port(sp) || !app_routable_port(fsp) {
                        return false;
                    }
                    ports.insert(sp);
                    ports.insert(fsp);
                    ports.len() == 4
                } else {
                    self.standby_port.is_none()
                        && self.frontend_standby_port.is_none()
                        && self.active_slot == AppSlot::A
                        && ports.len() == 2
                }
            }
        }
    }
}

/// Host-level Caddy ingress mode (D-102 owner choice A1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaddyIngressMode {
    /// Dedicated app host where Caddy directly owns TCP 80/443 and UDP 443.
    CaddyOnly,
    /// Multi-IP mixed host where Caddy binds its own enrolled IP.
    CaddyMultiIp,
    /// Single-IP mixed host where Caddy owns `:80/:443` and proxies WordPress to OLS on `127.0.0.1:8080`.
    CaddyEdgeOverOls,
}

impl CaddyIngressMode {
    /// Closed wire/column identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CaddyOnly => "caddy_only",
            Self::CaddyMultiIp => "caddy_multi_ip",
            Self::CaddyEdgeOverOls => "caddy_edge_over_ols",
        }
    }

    fn from_name(name: &str) -> Result<Self, JournalError> {
        match name {
            "caddy_only" => Ok(Self::CaddyOnly),
            "caddy_multi_ip" => Ok(Self::CaddyMultiIp),
            "caddy_edge_over_ols" => Ok(Self::CaddyEdgeOverOls),
            _ => Err(JournalError::Unavailable),
        }
    }
}

/// Lifecycle state of a journaled Caddy generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaddyGenerationState {
    /// Validated candidate written before reload.
    Staged,
    /// Live active Caddy generation.
    Active,
    /// Superseded or reverted after failed reload.
    RolledBack,
}

impl CaddyGenerationState {
    /// Closed wire/column identifier (`"staged"`, `"active"`, or `"rolled_back"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::RolledBack => "rolled_back",
        }
    }

    fn from_name(name: &str) -> Result<Self, JournalError> {
        match name {
            "staged" => Ok(Self::Staged),
            "active" => Ok(Self::Active),
            "rolled_back" => Ok(Self::RolledBack),
            _ => Err(JournalError::Unavailable),
        }
    }
}

/// One journaled Caddy configuration generation (journal v45, D-102).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaddyGeneration {
    /// Unique generation identifier.
    pub generation_id: Id,
    /// Associated operation ID (`config_activate` or blue/green `app_deploy`).
    pub operation_id: Id,
    /// Enrolled host Caddy ingress mode.
    pub ingress_mode: CaddyIngressMode,
    /// SHA-256 of the rendered canonical `Caddyfile` bundle.
    pub config_sha256: Sha256Digest,
    /// Number of rendered sites in this generation.
    pub site_count: u64,
    /// Creation timestamp (Unix seconds).
    pub created_at: Timestamp,
    /// Current state (`staged`, `active`, or `rolled_back`).
    pub state: CaddyGenerationState,
}

/// Signed runtime, port, entrypoint, resource, and proxy-route facts of one app site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppFacts {
    /// Pinned runtime profile (`node_22_v1` or `bun_1_v1`).
    pub runtime: AppRuntime,
    /// Loopback port on `127.0.0.1`.
    pub port: u16,
    /// Relative release entrypoint for the HTTP app unit.
    pub entrypoint: String,
    /// Optional relative release entrypoint for a companion worker unit.
    pub worker_entrypoint: Option<String>,
    /// Loopback HTTP health check path.
    pub health_path: String,
    /// Sorted, unique declared environment variable key names (never values).
    pub env_keys: Vec<String>,
    /// Cgroup `MemoryMax` in MiB.
    pub memory_max_mib: u64,
    /// Cgroup `TasksMax`.
    pub tasks_max: u64,
    /// Site filesystem quota in MiB.
    pub quota_mib: u64,
    /// CP08 proxy routes and WebSocket paths, all targeting `port`.
    pub routes: ProxyFacts,
}

impl AppFacts {
    /// Validates every intrinsic invariant against the D-099 contract.
    pub fn is_valid(&self) -> bool {
        routable_port(self.port)
            && valid_entrypoint(&self.entrypoint)
            && self
                .worker_entrypoint
                .as_deref()
                .is_none_or(valid_entrypoint)
            && valid_health_path(&self.health_path)
            && valid_env_keys(&self.env_keys)
            && (MIN_APP_MEMORY_MIB..=MAX_APP_MEMORY_MIB).contains(&self.memory_max_mib)
            && (MIN_APP_TASKS_MAX..=MAX_APP_TASKS_MAX).contains(&self.tasks_max)
            && (MIN_APP_QUOTA_MIB..=MAX_APP_QUOTA_MIB).contains(&self.quota_mib)
            && self.routes.is_valid()
            && self
                .routes
                .routes
                .iter()
                .chain(&self.routes.websockets)
                .all(|route| route.port == self.port)
    }
}

/// Admitted signed app release deployment intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppReleaseIntent {
    /// Release deployment operation ID.
    pub operation_id: Id,
    /// Retry key bound to every field.
    pub idempotency_key: Id,
    /// Signed grant ID.
    pub grant_id: Id,
    /// Single-use signed nonce.
    pub nonce: Id,
    /// Complete plan digest.
    pub plan_digest: Sha256Digest,
    /// Complete canonical grant digest.
    pub grant_digest: Sha256Digest,
    /// Enrolled host ID.
    pub host_id: Id,
    /// Enrolled host epoch.
    pub host_epoch: Id,
    /// Target app site ID.
    pub site_id: SiteId,
    /// Unique release identifier for this site.
    pub release_id: String,
    /// Runtime profile matching the app site.
    pub runtime: AppRuntime,
    /// SHA-256 of the prepared release archive.
    pub artifact_sha256: Sha256Digest,
    /// SHA-256 of the sorted per-file manifest.
    pub manifest_sha256: Sha256Digest,
    /// File count in the release archive.
    pub file_count: u64,
    /// Total unpacked bytes in the release archive.
    pub total_bytes: u64,
    /// Optional bounded migration entrypoint run as `rs_<site_id>`.
    pub migration_entrypoint: Option<String>,
    /// Capture operation ID (required when `migration_entrypoint` is `Some`).
    pub capture_operation_id: Option<Id>,
    /// Loopback HTTP health check path.
    pub health_path: String,
    /// Normal grant deadline.
    pub expires_at: Timestamp,
}

impl AppReleaseIntent {
    fn is_valid(&self) -> bool {
        let migration_ok = match (&self.migration_entrypoint, &self.capture_operation_id) {
            (Some(entry), Some(_)) => valid_entrypoint(entry),
            (Some(_), None) => false,
            (None, _) => true,
        };
        valid_release_id(&self.release_id)
            && (1..=MAX_APP_RELEASE_FILES).contains(&self.file_count)
            && (1..=MAX_APP_RELEASE_BYTES).contains(&self.total_bytes)
            && migration_ok
            && valid_health_path(&self.health_path)
    }
}

/// Recorded outcome of an app release deployment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppReleaseState {
    /// Open: steps or rollback may still be in progress or unverified.
    Intent,
    /// Activated and verified healthy on loopback.
    Done,
    /// Failed and rolled back cleanly to the previous release.
    RolledBack,
}

impl AppReleaseState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Done => "done",
            Self::RolledBack => "rolled_back",
        }
    }

    fn from_name(name: &str) -> Result<Self, JournalError> {
        match name {
            "intent" => Ok(Self::Intent),
            "done" => Ok(Self::Done),
            "rolled_back" => Ok(Self::RolledBack),
            _ => Err(JournalError::Unavailable),
        }
    }
}

/// Ordered steps of an `app_deploy` execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppReleaseStep {
    /// Unpack archive as site account and verify file manifest.
    Unpack,
    /// Run optional bounded migration as site account (with pre-migration snapshot).
    Migrate,
    /// Atomically switch `current` symlink and restart unit(s).
    Activate,
    /// Bounded loopback HTTP health check and systemd active check.
    Health,
    /// Automatic or reconciled rollback to previous release on failure.
    Rollback,
}

impl AppReleaseStep {
    /// Every step in fixed position order.
    pub const ALL: [Self; 5] = [
        Self::Unpack,
        Self::Migrate,
        Self::Activate,
        Self::Health,
        Self::Rollback,
    ];

    /// Numeric column position in `app_release_steps`.
    pub fn position(self) -> i64 {
        match self {
            Self::Unpack => 0,
            Self::Migrate => 1,
            Self::Activate => 2,
            Self::Health => 3,
            Self::Rollback => 4,
        }
    }

    fn from_position(position: i64) -> Result<Self, JournalError> {
        Self::ALL
            .into_iter()
            .find(|step| step.position() == position)
            .ok_or(JournalError::Unavailable)
    }
}

/// One recorded release step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppReleaseStepRecord {
    /// Which step.
    pub step: AppReleaseStep,
    /// Step state (`intent`, `done`, or `failed`).
    pub state: StepState,
}

/// One recorded app release deployment with its steps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppRelease {
    /// Deployment operation ID.
    pub operation_id: Id,
    /// Target app site ID.
    pub site_id: SiteId,
    /// Release identifier.
    pub release_id: String,
    /// Runtime profile.
    pub runtime: AppRuntime,
    /// Archive SHA-256.
    pub artifact_sha256: Sha256Digest,
    /// Manifest SHA-256.
    pub manifest_sha256: Sha256Digest,
    /// File count.
    pub file_count: u64,
    /// Total unpacked bytes.
    pub total_bytes: u64,
    /// Optional migration entrypoint.
    pub migration_entrypoint: Option<String>,
    /// Optional capture operation ID.
    pub capture_operation_id: Option<Id>,
    /// Health path.
    pub health_path: String,
    /// Steps recorded so far.
    pub steps: Vec<AppReleaseStepRecord>,
    /// Overall deployment outcome.
    pub state: AppReleaseState,
}

/// Admitted signed `app_lifecycle` intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppLifecycleIntent {
    /// Lifecycle operation ID.
    pub operation_id: Id,
    /// Retry key bound to every field.
    pub idempotency_key: Id,
    /// Signed grant ID.
    pub grant_id: Id,
    /// Single-use signed nonce.
    pub nonce: Id,
    /// Complete plan digest.
    pub plan_digest: Sha256Digest,
    /// Complete canonical grant digest.
    pub grant_digest: Sha256Digest,
    /// Enrolled host ID.
    pub host_id: Id,
    /// Enrolled host epoch.
    pub host_epoch: Id,
    /// Target app site ID.
    pub site_id: SiteId,
    /// Requested action (`start`, `stop`, `restart`).
    pub action: AppLifecycleAction,
    /// Normal grant deadline.
    pub expires_at: Timestamp,
}

/// One recorded app lifecycle operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppLifecycle {
    /// Lifecycle operation ID.
    pub operation_id: Id,
    /// Target app site ID.
    pub site_id: SiteId,
    /// Action requested.
    pub action: AppLifecycleAction,
    /// Current state (`intent`, `done`, or `failed`).
    pub state: StepState,
}

fn runtime_from_str(text: &str) -> Result<AppRuntime, JournalError> {
    match text {
        "node_22_v1" => Ok(AppRuntime::Node22V1),
        "bun_1_v1" => Ok(AppRuntime::Bun1V1),
        "static_v1" => Ok(AppRuntime::StaticV1),
        _ => Err(JournalError::Unavailable),
    }
}

fn ingress_from_str(text: &str) -> Result<IngressEngine, JournalError> {
    match text {
        "ols" => Ok(IngressEngine::Ols),
        "caddy" => Ok(IngressEngine::Caddy),
        _ => Err(JournalError::Unavailable),
    }
}

fn topology_from_str(text: &str) -> Result<AppTopology, JournalError> {
    match text {
        "static_spa" => Ok(AppTopology::StaticSpa),
        "backend_api" => Ok(AppTopology::BackendApi),
        "fullstack_split" => Ok(AppTopology::FullstackSplit),
        "fullstack_dual_ssr" => Ok(AppTopology::FullstackDualSsr),
        _ => Err(JournalError::Unavailable),
    }
}

fn database_from_str(text: &str) -> Result<AppDatabase, JournalError> {
    match text {
        "none" => Ok(AppDatabase::None),
        "sqlite" => Ok(AppDatabase::Sqlite),
        "mariadb" => Ok(AppDatabase::Mariadb),
        "postgresql_18" => Ok(AppDatabase::Postgresql18),
        _ => Err(JournalError::Unavailable),
    }
}

fn action_from_str(text: &str) -> Result<AppLifecycleAction, JournalError> {
    match text {
        "start" => Ok(AppLifecycleAction::Start),
        "stop" => Ok(AppLifecycleAction::Stop),
        "restart" => Ok(AppLifecycleAction::Restart),
        _ => Err(JournalError::Unavailable),
    }
}

fn step_state(text: &str) -> Result<StepState, JournalError> {
    match text {
        "intent" => Ok(StepState::Intent),
        "done" => Ok(StepState::Done),
        "failed" => Ok(StepState::Failed),
        _ => Err(JournalError::Unavailable),
    }
}
