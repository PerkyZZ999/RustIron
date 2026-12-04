//! Admission behavior against synthetic keys and a real on-disk fixture registry.
//! Keys are disposable SYNTHETIC_ONLY material; they prove crypto behavior only.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

use crate::support;
use rustiron_contracts::{
    ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    execution::{OutcomeState, SubmissionReply, encode_submission},
    local,
};
use rustiron_contracts::{
    Id, Timestamp,
    approval::{FixtureGrant, FixturePlan},
};
use rustiron_executor::{
    AdmissionRequest, Executor, ExecutorError, Fault, TrustAnchor, admit, serve,
};
use rustiron_journal::{Admitted, ProvisionState, ProvisionStep, RecordedState, StepState};
use serde_json::{Value, json};
use support::{KEYGEN, hex, new_key, private_dir, private_file, sign};

#[path = "admission/certificate.rs"]
mod certificate;
#[path = "admission/compensation.rs"]
mod compensation;
#[path = "admission/epochs.rs"]
mod epochs;
#[path = "admission/execute.rs"]
mod execute;
#[path = "admission/import.rs"]
mod import;
#[path = "admission/journal.rs"]
mod journal;
#[path = "admission/mark.rs"]
mod mark;
#[path = "admission/power_loss.rs"]
mod power_loss;
#[path = "admission/provision.rs"]
mod provision;
#[path = "admission/server_limits.rs"]
mod server_limits;
#[path = "admission/signature.rs"]
mod signature;
#[path = "admission/socket.rs"]
mod socket;

const PLAN: &str = include_str!("../../contracts/tests/fixtures/fixture-plan.json");
const GRANT: &str = include_str!("../../contracts/tests/fixtures/fixture-grant.json");
const OLD_CONTENT: &[u8] = b"alpha fixture\n";
const NEW_CONTENT: &[u8] = b"beta fixture\n";

/// Labs run one at a time: a child spawned by one test thread briefly inherits
/// another thread's journal lease descriptor between fork and exec, which makes
/// an immediate reopen see the writer lock as held. The executor itself is
/// single-threaded, so this is a harness constraint, not a product race.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Lab {
    _serial: std::sync::MutexGuard<'static, ()>,
    root: PathBuf,
    anchor: TrustAnchor,
    plan: Vec<u8>,
    grant: Vec<u8>,
    grant_value: Value,
    signature: Vec<u8>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Lab {
    fn new(name: &str) -> Self {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = std::env::temp_dir().join(format!("ri-executor-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        private_dir(&root);
        let (policy_dir, registry_dir, scratch_dir, journal_dir, mark_dir) = (
            root.join("policy"),
            root.join("registry"),
            root.join("scratch"),
            root.join("journal"),
            root.join("mark"),
        );
        for dir in [
            &policy_dir,
            &registry_dir,
            &scratch_dir,
            &journal_dir,
            &mark_dir,
            &root.join("keys"),
        ] {
            private_dir(dir);
        }
        for key in ["key", "other"] {
            new_key(&root.join("keys").join(key));
        }
        let mut plan: Value = serde_json::from_str(PLAN).unwrap();
        plan["observations"][0]["content_digest"] = json!(hex(OLD_CONTENT));
        plan["artifact_digests"][0]["digest"] = json!(hex(NEW_CONTENT));
        let plan = serde_json::to_vec(&plan).unwrap();
        let mut grant: Value = serde_json::from_str(GRANT).unwrap();
        grant["plan_digest"] = json!(FixturePlan::decode(&plan).unwrap().digest().as_str());
        let lab = Self {
            _serial: serial,
            anchor: TrustAnchor {
                owner_uid: rustix::process::getuid().as_raw(),
                policy_dir,
                registry_dir,
                scratch_dir,
                journal_dir: journal_dir.clone(),
                mark_dir,
                recipes_dir: journal_dir,
                admin_socket: None,
            },
            root,
            plan,
            grant: Vec::new(),
            grant_value: grant,
            signature: Vec::new(),
        };
        let mut lab = lab;
        lab.write_policy(json!({}));
        lab.allow("key");
        private_file(&lab.anchor.policy_dir.join("revocations"), b"");
        lab.write_registry();
        lab.resign("key");
        lab
    }

    fn write_policy(&self, overrides: Value) {
        let grant = &self.grant_value;
        let mut policy = json!({
            "schema_version": 1, "host_id": grant["host_id"], "host_epoch": grant["host_epoch"],
            "profile_digest": grant["profile_digest"], "requester": grant["requester"],
            "requester_uid": 4242, "issuer": grant["issuer"],
            "signer_policy_epoch": grant["signer_policy_epoch"],
            "verifier_sha256": hex(&fs::read(KEYGEN).unwrap()),
        });
        for (key, value) in overrides.as_object().unwrap() {
            policy[key] = value.clone();
        }
        private_file(
            &self.anchor.policy_dir.join("policy.json"),
            &serde_json::to_vec(&policy).unwrap(),
        );
    }

    fn allow(&self, key: &str) {
        let public = fs::read_to_string(self.root.join("keys").join(format!("{key}.pub"))).unwrap();
        let public: Vec<_> = public.split_whitespace().take(2).collect();
        let line = format!(
            "operator_1 namespaces=\"rustiron-plan-v1\" {}\n",
            public.join(" ")
        );
        private_file(
            &self.anchor.policy_dir.join("allowed_signers"),
            line.as_bytes(),
        );
    }

    fn write_registry(&self) {
        let resource = self.anchor.registry_dir.join("fixture_1");
        for generation in ["gen_old", "gen_new"] {
            let dir = resource.join("generations").join(generation);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("content"), format!("{generation} placeholder\n")).unwrap();
        }
        fs::write(resource.join("generations/gen_old/content"), OLD_CONTENT).unwrap();
        fs::write(resource.join("generations/gen_new/content"), NEW_CONTENT).unwrap();
        symlink("generations/gen_old", resource.join("current")).unwrap();
    }

    fn resign(&mut self, key: &str) {
        self.grant = serde_json::to_vec(&self.grant_value).unwrap();
        self.signature = sign(
            &self.root.join("keys").join(key),
            &self.root.join("message"),
            FixtureGrant::decode(&self.grant).unwrap().as_bytes(),
            "rustiron-plan-v1",
        );
    }

    fn request(&self) -> AdmissionRequest<'_> {
        AdmissionRequest {
            peer_uid: 4242,
            plan: &self.plan,
            grant: &self.grant,
            signature: &self.signature,
            operation_id: id("operation_1"),
            idempotency_key: id("retry_1"),
            now: Some(Timestamp::try_from(1200).unwrap()),
        }
    }

    fn admit(&self) -> Result<rustiron_journal::Intent, ExecutorError> {
        admit(&self.anchor, &self.request())
    }

    fn current(&self) -> PathBuf {
        self.anchor.registry_dir.join("fixture_1/current")
    }
}

fn id(value: &str) -> Id {
    Id::try_from(value.to_owned()).unwrap()
}

fn anchor(lab: &Lab) -> TrustAnchor {
    TrustAnchor {
        owner_uid: lab.anchor.owner_uid,
        policy_dir: lab.anchor.policy_dir.clone(),
        registry_dir: lab.anchor.registry_dir.clone(),
        scratch_dir: lab.anchor.scratch_dir.clone(),
        journal_dir: lab.anchor.journal_dir.clone(),
        mark_dir: lab.anchor.mark_dir.clone(),
        recipes_dir: lab.anchor.recipes_dir.clone(),
        admin_socket: None,
    }
}

fn executed(lab: &Lab) -> (Executor, rustiron_journal::Operation) {
    let mut executor = Executor::initialize(anchor(lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let operation = executor
        .execute(&id("operation_1"), lab.request().now)
        .unwrap();
    (executor, operation)
}

fn current_target(lab: &Lab) -> String {
    fs::read_link(lab.current())
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn socket_round_trip(lab: &Lab, executor: &mut Executor, frame: &[u8]) -> SubmissionReply {
    let path = lab.root.join("run/executor.sock");
    let listener = serve::bind(&path, lab.anchor.owner_uid).unwrap();
    let client_frame = frame.to_vec();
    let client = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + local::DEADLINE;
        let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
        local::write_frame(
            &mut stream,
            &client_frame,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .unwrap();
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .unwrap();
        fs::remove_file(&path).unwrap();
        serde_json::from_slice(&reply).unwrap()
    });
    let (stream, _) = listener.accept().unwrap();
    assert!(serve::handle(executor, stream));
    client.join().unwrap()
}

fn socket_status_round_trip(lab: &Lab, executor: &mut Executor, frame: &[u8]) -> Value {
    let path = lab.root.join("run/executor.sock");
    let listener = serve::bind(&path, lab.anchor.owner_uid).unwrap();
    let client_frame = frame.to_vec();
    let client = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + local::DEADLINE;
        let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
        local::write_frame(
            &mut stream,
            &client_frame,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .unwrap();
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .unwrap();
        fs::remove_file(&path).unwrap();
        serde_json::from_slice(&reply).unwrap()
    });
    let (stream, _) = listener.accept().unwrap();
    assert!(serve::handle(executor, stream));
    client.join().unwrap()
}

fn socket_lab(name: &str) -> Lab {
    let lab = Lab::new(name);
    fs::create_dir(lab.root.join("run")).unwrap();
    fs::set_permissions(lab.root.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
    lab
}

/// Real system time is far past the fixture window; re-sign for a fresh one.
fn use_current_window(lab: &mut Lab) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut plan: Value = serde_json::from_slice(&lab.plan).unwrap();
    plan["valid_from"] = json!(now - 10);
    plan["expires_at"] = json!(now + 600);
    plan["compensation"]["valid_until"] = json!(now + 600);
    plan["observations"][0]["observed_at"] = json!(now - 20);
    lab.plan = serde_json::to_vec(&plan).unwrap();
    lab.grant_value["plan_digest"] =
        json!(FixturePlan::decode(&lab.plan).unwrap().digest().as_str());
    lab.grant_value["valid_from"] = json!(now - 10);
    lab.grant_value["expires_at"] = json!(now + 600);
    lab.grant_value["compensation"]["valid_until"] = json!(now + 600);
    lab.resign("key");
}

fn frame(lab: &Lab) -> Vec<u8> {
    encode_submission(
        &id("operation_1"),
        &id("retry_1"),
        &lab.plan,
        &lab.grant,
        std::str::from_utf8(&lab.signature).unwrap(),
    )
    .unwrap()
}

fn time(value: u64) -> Option<Timestamp> {
    Some(Timestamp::try_from(value).unwrap())
}

fn repoint(lab: &Lab, target: &str) {
    fs::remove_file(lab.current()).unwrap();
    symlink(target, lab.current()).unwrap();
}

/// Crash after the switch, then the target link is corrupted externally.
fn needs_attention_after_attempt(lab: &Lab) -> Executor {
    let mut executor = Executor::initialize(anchor(lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    executor.inject_fault(Fault::AfterSwitch);
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::Unavailable)
    );
    drop(executor);
    repoint(lab, "generations/gen_missing");
    let mut executor = Executor::open(anchor(lab)).unwrap();
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::NeedsAttention);
    assert!(operation.effect_attempted);
    executor
}

const SITE_PLAN: &str = include_str!("../../contracts/tests/fixtures/site-plan.json");
const SITE_GRANT: &str = include_str!("../../contracts/tests/fixtures/site-grant.json");

/// A signed site_provision request bound to this lab's enrolled policy.
fn site_request(lab: &Lab, key: &str, nonce: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    site_request_from(lab, SITE_PLAN, key, nonce)
}

/// W341: the default v2 vector (signed 5 GiB / 500,000 inode limits).
fn site_v2_plan() -> String {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../contracts/tests/fixtures/site-plan-v2-vectors.json"
    ))
    .unwrap();
    vectors[0]["plan_input"].as_str().unwrap().to_owned()
}

/// [`site_request`] from another plan template.
fn site_request_from(
    lab: &Lab,
    template: &str,
    key: &str,
    nonce: &str,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut plan: Value = serde_json::from_str(template).unwrap();
    for (field, value) in [
        ("host_id", lab.grant_value["host_id"].clone()),
        ("host_epoch", lab.grant_value["host_epoch"].clone()),
        ("profile_digest", lab.grant_value["profile_digest"].clone()),
        ("requester", lab.grant_value["requester"].clone()),
    ] {
        plan[field] = value;
    }
    plan["recipe_digest"] = json!("e".repeat(64));
    // A site id no host account can already use, so the unprivileged test
    // fails on privilege, not on a collision with real lab sites.
    let site = format!("u{}", std::process::id());
    let host = format!("{site}.example.test");
    plan["site_id"] = json!(site);
    plan["hostname"] = json!(host);
    plan["observations"][0]["site_id"] = json!(site);
    plan["observations"][0]["hostname"] = json!(host);
    let plan_id = plan["plan_id"].clone();
    let plan = serde_json::to_vec(&plan).unwrap();
    let mut grant: Value = serde_json::from_str(SITE_GRANT).unwrap();
    for field in [
        "host_id",
        "host_epoch",
        "profile_digest",
        "requester",
        "issuer",
        "signer_policy_epoch",
    ] {
        grant[field] = lab.grant_value[field].clone();
    }
    grant["plan_digest"] = json!(
        rustiron_contracts::approval::SitePlan::decode(&plan)
            .unwrap()
            .digest()
            .as_str()
    );
    grant["plan_id"] = plan_id;
    grant["nonce"] = json!(nonce);
    grant["site_ids"] = json!([site]);
    grant["grant_id"] = json!(format!("grant_{nonce}"));
    let grant = serde_json::to_vec(&grant).unwrap();
    let canonical = rustiron_contracts::approval::SiteGrant::decode(&grant).unwrap();
    let signature = sign(
        &lab.root.join("keys").join(key),
        &lab.root.join("site-message"),
        canonical.as_bytes(),
        "rustiron-plan-v1",
    );
    (plan, grant, signature)
}

fn enroll_provisioning(lab: &Lab) {
    lab.write_policy(json!({"provisioning": {
        "wordpress_713_sha256": "e".repeat(64),
        "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
    }}));
}

fn site_admission<'a>(
    lab: &'a Lab,
    parts: &'a (Vec<u8>, Vec<u8>, Vec<u8>),
) -> AdmissionRequest<'a> {
    let mut request = lab.request();
    request.plan = &parts.0;
    request.grant = &parts.1;
    request.signature = &parts.2;
    request.operation_id = id("site_op_1");
    request.idempotency_key = id("site_key_1");
    request
}

// Review F-01: an admission high-water mark outside the journal directory.

const JOURNAL_FILE: &str = "fixture-journal.sqlite";

fn mark_text(lab: &Lab) -> String {
    fs::read_to_string(lab.anchor.mark_dir.join("admission-mark")).unwrap()
}

// W184: concurrent reading under limits, with one processing thread.

fn spawn_server(lab: &Lab, executor: Executor, limits: serve::Limits) -> PathBuf {
    let path = lab.root.join("run/executor.sock");
    let listener = serve::bind(&path, lab.anchor.owner_uid).unwrap();
    std::thread::spawn(move || {
        let mut executor = executor;
        let _ = serve::serve_with(&mut executor, &listener, limits);
    });
    path
}

fn ask(path: &std::path::Path, frame: &[u8]) -> Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
    // A refused connection may already be closed for writing.
    let _ = local::write_frame(
        &mut stream,
        frame,
        MAX_REQUEST_BYTES,
        ErrorCode::RequestTooLarge,
        deadline,
    );
    let reply = local::read_frame(
        &mut stream,
        MAX_RESPONSE_BYTES,
        ErrorCode::ResponseTooLarge,
        deadline,
    )
    .unwrap();
    serde_json::from_slice(&reply).unwrap()
}

fn idle(path: &std::path::Path, count: usize) -> Vec<std::os::unix::net::UnixStream> {
    let streams: Vec<_> = (0..count)
        .map(|_| std::os::unix::net::UnixStream::connect(path).unwrap())
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(200));
    streams
}

const STATUS_Q: &[u8] = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"operation_1"}}"#;

fn status_lab(name: &str) -> (Lab, Executor) {
    let lab = socket_lab(name);
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut request = lab.request();
    request.peer_uid = uid;
    executor.submit(&request).unwrap();
    (lab, executor)
}

// ---- W214 (B10): real power-loss cut points (SIGKILL of a child process) ----

const CUT_ROOT: &str = "RI_W214_CUT_ROOT";

fn anchor_at(root: &std::path::Path) -> TrustAnchor {
    TrustAnchor {
        owner_uid: rustix::process::getuid().as_raw(),
        policy_dir: root.join("policy"),
        registry_dir: root.join("registry"),
        scratch_dir: root.join("scratch"),
        journal_dir: root.join("journal"),
        mark_dir: root.join("mark"),
        recipes_dir: root.join("journal"),
        admin_socket: None,
    }
}

fn run_child(root: &std::path::Path, kill_after: Option<std::time::Duration>) -> bool {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "admission::power_loss::w214_power_loss_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CUT_ROOT, root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    if let Some(delay) = kill_after {
        let start = std::time::Instant::now();
        while start.elapsed() < delay {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::hint::spin_loop();
        }
        let _ = child.kill(); // SIGKILL: no destructors, no journal close
    }
    child.wait().unwrap();
    root.join("child.done").exists()
}

fn wait_for_writer_lease(lab: &Lab, cut: u32) {
    let lock = fs::File::open(lab.anchor.journal_dir.join("writer.lock")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return,
            Err(rustix::io::Errno::AGAIN) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("cut {cut}: writer lease did not clear: {error}"),
        }
    }
}

const W332_EJECT_PLAN: &str = include_str!("../../contracts/tests/fixtures/eject-plan.json");
const W332_EJECT_GRANT: &str = include_str!("../../contracts/tests/fixtures/eject-grant.json");
const W332_OLS_PLAN: &str = include_str!("../../contracts/tests/fixtures/ols-plan.json");
const W332_OLS_GRANT: &str = include_str!("../../contracts/tests/fixtures/ols-grant.json");
const W332_CAPTURE_PLAN: &str = include_str!("../../contracts/tests/fixtures/capture-plan.json");
const W332_CAPTURE_GRANT: &str = include_str!("../../contracts/tests/fixtures/capture-grant.json");
const W332_PROBE_PLAN: &str = include_str!("../../contracts/tests/fixtures/probe-plan.json");
const W332_PROBE_GRANT: &str = include_str!("../../contracts/tests/fixtures/probe-grant.json");

// ---- W380 (B06, F1): the remaining verbs under a re-enrolled epoch ----

/// The journal bytes and the admission mark, for a byte-identical check.
fn w380_state(lab: &Lab) -> (Vec<u8>, String) {
    (
        fs::read(lab.anchor.journal_dir.join(JOURNAL_FILE)).unwrap(),
        mark_text(lab),
    )
}

/// Moves the plan and the grant of `lab` to `epoch` and signs again.
/// `digest` is the plan digest of the verb's plan type.
type W380Digest = fn(&[u8]) -> String;

fn w380_epoch(lab: &mut Lab, epoch: &str, digest: W380Digest) {
    let mut plan: Value = serde_json::from_slice(&lab.plan).unwrap();
    plan["host_epoch"] = json!(epoch);
    lab.plan = serde_json::to_vec(&plan).unwrap();
    lab.grant_value["host_epoch"] = json!(epoch);
    lab.grant_value["plan_digest"] = json!(digest(&lab.plan));
    lab.grant = serde_json::to_vec(&lab.grant_value).unwrap();
    lab.signature = sign(
        &lab.root.join("keys/key"),
        &lab.root.join("message"),
        rustiron_contracts::CanonicalObject::decode(&lab.grant)
            .unwrap()
            .as_bytes(),
        "rustiron-plan-v1",
    );
}

fn w380_fixture_digest(plan: &[u8]) -> String {
    FixturePlan::decode(plan)
        .unwrap()
        .digest()
        .as_str()
        .to_owned()
}

fn w380_capture_digest(plan: &[u8]) -> String {
    rustiron_contracts::approval::CapturePlan::decode(plan)
        .unwrap()
        .digest()
        .as_str()
        .to_owned()
}

fn w380_probe_digest(plan: &[u8]) -> String {
    rustiron_contracts::approval::ProbePlan::decode(plan)
        .unwrap()
        .digest()
        .as_str()
        .to_owned()
}

const IMPORT_PLAN: &str = include_str!("../../contracts/tests/fixtures/import-plan.json");
const IMPORT_GRANT: &str = include_str!("../../contracts/tests/fixtures/import-grant.json");

/// W446 (D-053): a signed `site_import` for a site id no host account uses.
fn import_request(lab: &Lab, key: &str, nonce: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    import_request_from(lab, key, nonce, None)
}

/// D-070: as [`import_request`], renamed from `source` when given.
fn import_request_from(
    lab: &Lab,
    key: &str,
    nonce: &str,
    source: Option<&str>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    import_request_with(lab, key, nonce, |plan| {
        if let Some(source) = source {
            plan["schema_version"] = json!(2);
            plan["source_hostname"] = json!(source);
        }
    })
}

/// A signed `site_import` whose plan `edit` changes before signing.
fn import_request_with(
    lab: &Lab,
    key: &str,
    nonce: &str,
    edit: impl Fn(&mut Value),
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut plan: Value = serde_json::from_str(IMPORT_PLAN).unwrap();
    edit(&mut plan);
    for field in ["host_id", "host_epoch", "profile_digest", "requester"] {
        plan[field] = lab.grant_value[field].clone();
    }
    let site = format!("i{}", std::process::id());
    let host = format!("{site}.example.test");
    plan["site_id"] = json!(site);
    plan["hostname"] = json!(host);
    plan["observations"][0]["site_id"] = json!(site);
    plan["observations"][0]["hostname"] = json!(host);
    let plan_bytes = serde_json::to_vec(&plan).unwrap();
    let mut grant: Value = serde_json::from_str(IMPORT_GRANT).unwrap();
    for field in [
        "host_id",
        "host_epoch",
        "profile_digest",
        "requester",
        "issuer",
        "signer_policy_epoch",
    ] {
        grant[field] = lab.grant_value[field].clone();
    }
    grant["plan_digest"] = json!(
        rustiron_contracts::approval::ImportPlan::decode(&plan_bytes)
            .unwrap()
            .digest()
            .as_str()
    );
    grant["nonce"] = json!(nonce);
    grant["site_ids"] = json!([site]);
    grant["grant_id"] = json!(format!("grant_{nonce}"));
    let grant = serde_json::to_vec(&grant).unwrap();
    let canonical = rustiron_contracts::approval::ImportGrant::decode(&grant).unwrap();
    let signature = sign(
        &lab.root.join("keys").join(key),
        &lab.root.join("import-message"),
        canonical.as_bytes(),
        "rustiron-plan-v1",
    );
    (plan_bytes, grant, signature)
}

fn enroll_import(lab: &Lab) {
    lab.write_policy(json!({
        "provisioning": {
            "wordpress_713_sha256": "e".repeat(64),
            "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
            "quota": {"block_hard_kib": 5_242_880, "inode_hard": 500_000},
        },
        "migration": {"php_versions": ["8.2"]},
    }));
}

const SCRUB_PLAN: &str = include_str!("../../contracts/tests/fixtures/scrub-plan.json");
const SCRUB_GRANT: &str = include_str!("../../contracts/tests/fixtures/scrub-grant.json");

/// W459 (D-057): a signed `import_scrub` for an import this journal lacks.
fn scrub_request(lab: &Lab, key: &str, nonce: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut plan: Value = serde_json::from_str(SCRUB_PLAN).unwrap();
    for field in ["host_id", "host_epoch", "profile_digest", "requester"] {
        plan[field] = lab.grant_value[field].clone();
    }
    let plan_bytes = serde_json::to_vec(&plan).unwrap();
    let mut grant: Value = serde_json::from_str(SCRUB_GRANT).unwrap();
    for field in [
        "host_id",
        "host_epoch",
        "profile_digest",
        "requester",
        "issuer",
        "signer_policy_epoch",
    ] {
        grant[field] = lab.grant_value[field].clone();
    }
    grant["plan_digest"] = json!(
        rustiron_contracts::approval::ScrubPlan::decode(&plan_bytes)
            .unwrap()
            .digest()
            .as_str()
    );
    grant["nonce"] = json!(nonce);
    grant["grant_id"] = json!(format!("grant_{nonce}"));
    let grant = serde_json::to_vec(&grant).unwrap();
    let canonical = rustiron_contracts::approval::ScrubGrant::decode(&grant).unwrap();
    let signature = sign(
        &lab.root.join("keys").join(key),
        &lab.root.join("scrub-message"),
        canonical.as_bytes(),
        "rustiron-plan-v1",
    );
    (plan_bytes, grant, signature)
}

const CERT_PLAN: &str = include_str!("../../contracts/tests/fixtures/certificate-plan.json");
const CERT_GRANT: &str = include_str!("../../contracts/tests/fixtures/certificate-grant.json");

/// W462 (D-059): a signed `certificate_issue` for a site this journal lacks.
fn certificate_request(lab: &Lab, key: &str, nonce: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    certificate_request_with(lab, key, nonce, |_| {})
}

fn certificate_request_with(
    lab: &Lab,
    key: &str,
    nonce: &str,
    edit: impl Fn(&mut Value),
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut plan: Value = serde_json::from_str(CERT_PLAN).unwrap();
    edit(&mut plan);
    for field in ["host_id", "host_epoch", "profile_digest", "requester"] {
        plan[field] = lab.grant_value[field].clone();
    }
    let plan_bytes = serde_json::to_vec(&plan).unwrap();
    let mut grant: Value = serde_json::from_str(CERT_GRANT).unwrap();
    for field in [
        "host_id",
        "host_epoch",
        "profile_digest",
        "requester",
        "issuer",
        "signer_policy_epoch",
    ] {
        grant[field] = lab.grant_value[field].clone();
    }
    grant["plan_digest"] = json!(
        rustiron_contracts::approval::CertificatePlan::decode(&plan_bytes)
            .unwrap()
            .digest()
            .as_str()
    );
    grant["nonce"] = json!(nonce);
    grant["grant_id"] = json!(format!("grant_{nonce}"));
    let grant = serde_json::to_vec(&grant).unwrap();
    let canonical = rustiron_contracts::approval::CertificateGrant::decode(&grant).unwrap();
    let signature = sign(
        &lab.root.join("keys").join(key),
        &lab.root.join("certificate-message"),
        canonical.as_bytes(),
        "rustiron-plan-v1",
    );
    (plan_bytes, grant, signature)
}

fn enroll_certificates(lab: &Lab) {
    lab.write_policy(json!({
        "provisioning": {
            "wordpress_713_sha256": "e".repeat(64),
            "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
            "quota": {"block_hard_kib": 5_242_880, "inode_hard": 500_000},
        },
        "ols": {"listener": "G0", "address": "127.0.0.1:8090", "adopted": [],
                "parent_sha256": "a".repeat(64), "webadmin_port": 7080,
                "tls_address": "127.0.0.1:8443"},
        "acme": {"directory": "https://acme.lab.test:8009/acme/local/directory"},
    }));
}
