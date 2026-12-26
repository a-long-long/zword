//! The server's use of worker processes (`zword::isolation`): which tools
//! run in a worker, the command-line options, the worker entry point and
//! the dispatch hook in `call_tool`.
//!
//! Split. A tool runs in a worker when it may open an input file or a
//! stored snapshot: imports, identification, discovery and index builds,
//! decompilation, sweeps, emulation, debug-info loading, container
//! materialisation and every read that decodes image bytes. That is every
//! tool except these, which stay in the server process:
//! - `debug_*`: they talk to a debugger the user started, keep per-session
//!   connections, and parse no input file;
//! - `list_store` and `discover_tools`: they list store records and tool
//!   schemas.
//! A tool that is not known here runs in a worker. Background jobs (sweep
//! jobs, index preparation) run in the worker that started them; their
//! status and cancel calls are sent to that worker.
//!
//! Shared work. The one-call query tools build a binary's indexes on first
//! use (`PREPARES`): concurrent such calls for a binary the pool has not
//! seen answered wait for the one that runs, instead of each building the
//! indexes in a worker of its own. Identical read-only calls in flight
//! (`COALESCE`) share one run and its reply.

use std::{
    ffi::OsString,
    sync::{Arc, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rmcp::{
    ServerHandler,
    model::{CallToolRequestParams, CallToolResponse, CallToolResult},
    service::{RequestContext, RoleServer},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zword::isolation::{
    self,
    os_limits::Limits,
    pool::{Call, Class, Deadlines, Outcome, Pool, PoolConfig, Route},
    worker::{self, TEST_HOOK_TOOL},
};

use super::{Cli, State, Zword, busy};

/// Blocking threads of a worker's runtime. Each reserves a full stack.
const WORKER_BLOCKING_THREADS: usize = 64;

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct IsolationArgs {
    /// Run every tool in the server process instead of in analysis worker
    /// processes. For debugging: a stack overflow, an allocation failure or
    /// a hang while parsing an input then stops or stalls every client.
    #[arg(long)]
    in_process: bool,

    /// Analysis worker processes (concurrent analysis calls). Defaults to --jobs.
    /// One starts with the server; the others start when concurrent calls
    /// need them.
    #[arg(long)]
    workers: Option<usize>,

    /// Seconds an analysis worker beyond the first may stay idle before it
    /// exits; 0 keeps every worker that started.
    #[arg(long, default_value_t = 120)]
    worker_idle_secs: u64,

    /// Memory limit of each worker in MiB. Defaults to half of physical
    /// memory shared by the workers, at least 1024 and at most 4096 each.
    #[arg(long)]
    worker_memory_mb: Option<u64>,

    /// CPU-time limit of each worker process in seconds, summed over its
    /// life; 0 for none. A worker past it is replaced.
    #[arg(long, default_value_t = 6 * 3600)]
    worker_cpu_secs: u64,

    /// Stack of each analysis thread in a worker, in MiB.
    #[arg(long, default_value_t = 32)]
    worker_stack_mb: u64,

    /// Wall-clock deadlines per tool class, as class=seconds pairs separated
    /// by commas: read (default 300), analysis (900), long (3600: imports,
    /// sweeps, index builds, materialisation, diffs).
    #[arg(long, default_value = "")]
    worker_deadline_secs: String,

    /// Internal: run as an analysis worker of a parent server.
    #[arg(long, hide = true)]
    worker_process: bool,

    /// Internal: the worker's slot in its parent's pool.
    #[arg(long, hide = true)]
    worker_slot: Option<usize>,

    /// Internal, debug builds only: offer the containment test tool.
    #[arg(long, hide = true)]
    worker_test_hooks: bool,
}

static POOL: OnceLock<(Arc<Pool>, bool)> = OnceLock::new();

fn limits(args: &IsolationArgs, workers: usize) -> Result<Limits> {
    const MIB: u64 = 1024 * 1024;
    ensure!(
        (1..=1024).contains(&args.worker_stack_mb),
        "worker-stack-mb must be between 1 and 1024"
    );
    let memory_bytes = match args.worker_memory_mb {
        Some(mb) => {
            ensure!(mb >= 64, "worker-memory-mb must be at least 64");
            mb.saturating_mul(MIB)
        }
        None => isolation::default_memory_limit(workers),
    };
    let stack_bytes = args.worker_stack_mb * MIB;
    Ok(Limits {
        memory_bytes,
        cpu: (args.worker_cpu_secs > 0).then(|| Duration::from_secs(args.worker_cpu_secs)),
        stack_bytes,
        data_headroom_bytes: (WORKER_BLOCKING_THREADS as u64 + 4) * stack_bytes,
    })
}

fn deadlines(text: &str) -> Result<Deadlines> {
    let mut deadlines = Deadlines::default();
    for pair in text
        .split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
    {
        let (class, seconds) = pair
            .split_once('=')
            .context("worker-deadline-secs takes class=seconds pairs")?;
        let seconds: u64 = seconds
            .trim()
            .parse()
            .with_context(|| format!("worker-deadline-secs: {pair}"))?;
        ensure!(
            (1..=7 * 24 * 3600).contains(&seconds),
            "worker-deadline-secs: {pair} is out of range"
        );
        let value = Duration::from_secs(seconds);
        match class.trim() {
            "read" => deadlines.read = value,
            "analysis" => deadlines.analysis = value,
            "long" => deadlines.long = value,
            other => anyhow::bail!("worker-deadline-secs: unknown class {other}"),
        }
    }
    Ok(deadlines)
}

/// In worker mode: apply the limits and wait for the parent's start
/// message, before anything opens the store. Returns the notes for the
/// ready message; `None` for a server.
pub(crate) fn prepare_worker(cli: &Cli) -> Result<Option<Vec<String>>> {
    let args = &cli.isolation;
    if !args.worker_process {
        ensure!(
            !args.worker_test_hooks || cfg!(debug_assertions),
            "worker-test-hooks exists only in debug builds"
        );
        return Ok(None);
    }
    ensure!(cli.listen.is_none(), "a worker does not listen");
    let limits = limits(args, args.workers.unwrap_or(cli.jobs))?;
    let mut notes = isolation::os_limits::apply_in_worker(&limits);
    notes.push(format!(
        "analysis thread stack {} bytes",
        limits.stack_bytes
    ));
    worker::await_start()?;
    Ok(Some(notes))
}

/// The runtime: two core threads as before; in a worker, analysis threads
/// with the large explicit stack.
pub(crate) fn runtime(cli: &Cli) -> Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(2).enable_all();
    if cli.isolation.worker_process {
        let stack = usize::try_from(cli.isolation.worker_stack_mb * 1024 * 1024)?;
        builder
            .thread_stack_size(stack)
            .max_blocking_threads(WORKER_BLOCKING_THREADS);
    }
    Ok(builder.build()?)
}

/// Start the worker pool of a server, unless the server runs in process.
pub(crate) fn start_pool(cli: &Cli, state: &Arc<State>, bootstrap: bool) -> Result<()> {
    let args = &cli.isolation;
    if args.in_process {
        eprintln!("zword-mcp: --in-process: tools run in the server process, without isolation");
        return Ok(());
    }
    if bootstrap {
        eprintln!(
            "zword-mcp: a bootstrap capsule store runs in the server process, without worker isolation"
        );
        return Ok(());
    }
    let workers = args.workers.unwrap_or(cli.jobs);
    ensure!(
        (1..=super::MAX_WORKERS).contains(&workers),
        "workers must be between 1 and {}",
        super::MAX_WORKERS
    );
    let limits = limits(args, workers)?;
    let deadlines = deadlines(&args.worker_deadline_secs)?;
    let mut worker_args: Vec<OsString> = vec![
        "--store".into(),
        cli.store.clone().into(),
        "--max-input-bytes".into(),
        cli.max_input_bytes.to_string().into(),
        "--jobs".into(),
        cli.jobs.to_string().into(),
        "--tools".into(),
        cli.tools.clone().into(),
        "--workers".into(),
        workers.to_string().into(),
        "--worker-memory-mb".into(),
        (limits.memory_bytes / (1024 * 1024)).to_string().into(),
        "--worker-cpu-secs".into(),
        args.worker_cpu_secs.to_string().into(),
        "--worker-stack-mb".into(),
        args.worker_stack_mb.to_string().into(),
        "--worker-process".into(),
    ];
    if let Some(sweep) = cli.sweep_jobs {
        worker_args.extend(["--sweep-jobs".into(), sweep.to_string().into()]);
    }
    if let Some(per_binary) = cli.jobs_per_binary {
        worker_args.extend(["--jobs-per-binary".into(), per_binary.to_string().into()]);
    }
    // A worker refuses the reference index bounds the server would.
    for (option, ceiling) in [
        ("--xref-max-graphs", cli.xref_max_graphs),
        ("--xref-max-instructions", cli.xref_max_instructions),
        ("--xref-max-references", cli.xref_max_references),
    ] {
        if let Some(ceiling) = ceiling {
            worker_args.extend([option.into(), ceiling.to_string().into()]);
        }
    }
    if cli.structured_content {
        worker_args.push("--structured-content".into());
    }
    // Every option that decides what a tool may open, write or trust: a
    // worker must answer as the server would (the security options).
    for root in &cli.import_root {
        worker_args.extend(["--import-root".into(), root.clone().into()]);
    }
    for sid in &cli.trust_windows_sid {
        worker_args.extend(["--trust-windows-sid".into(), sid.clone().into()]);
    }
    if zword::windows_path_trust::strict_path_trust() {
        worker_args.push("--strict-path-trust".into());
    }
    if cli.hydrate_received {
        worker_args.push("--hydrate-received".into());
    }
    if cli.recompute_unauthenticated {
        worker_args.push("--recompute-unauthenticated".into());
    }
    if let Some(directory) = &cli.patch_output_dir {
        worker_args.extend(["--patch-output-dir".into(), directory.clone().into()]);
    }
    if let Some(symbol_path) = &cli.symbol_path {
        worker_args.extend(["--symbol-path".into(), symbol_path.into()]);
    }
    // Path opens, the default budget and the output cap, as resolved.
    worker_args.extend(state.launch.worker_args());
    let hooks = args.worker_test_hooks && cfg!(debug_assertions);
    if hooks {
        worker_args.push("--worker-test-hooks".into());
    }
    let resolver = state.clone();
    let pool = Pool::start(PoolConfig {
        program: std::env::current_exe().context("locating the zword-mcp executable")?,
        args: worker_args,
        workers,
        warm: 1,
        idle_exit: (args.worker_idle_secs > 0).then(|| Duration::from_secs(args.worker_idle_secs)),
        limits: limits.clone(),
        deadlines,
        cancel_grace: Duration::from_secs(2),
        max_input_bytes: cli.max_input_bytes,
        resolve_path: Some(Arc::new(move |path: &str| {
            resolver.import_file(path).ok().map(|(_, file)| file)
        })),
        check_reply: Arc::new(|value: &Value| {
            CallToolResult::deserialize(value)
                .map(|_| ())
                .map_err(|error| format!("not a tool result: {error}"))
        }),
    });
    eprintln!(
        "zword-mcp: up to {workers} analysis worker processes (1 kept warm, others on demand), {} MiB memory limit each, deadlines read {} s, analysis {} s, long {} s",
        limits.memory_bytes / (1024 * 1024),
        deadlines.read.as_secs(),
        deadlines.analysis.as_secs(),
        deadlines.long.as_secs(),
    );
    let _ = POOL.set((pool, hooks));
    Ok(())
}

/// Whether no analysis worker runs a call or a background job (sweep,
/// index preparation): each live worker is asked. True without a pool.
pub(crate) async fn workers_quiescent() -> bool {
    match POOL.get() {
        Some((pool, _)) => pool.quiescent(Duration::from_secs(2)).await,
        None => true,
    }
}

const IN_PROCESS: &[&str] = &[
    "list_store",
    "discover_tools",
    "session_info",
    "show_in_gui",
    "set_session_focus",
];
const ATTACHED: &[&str] = &["sweep_job_status", "cancel_sweep", "dex_sweep_progress"];
const STICKY: &[&str] = &["start_sweep", "run_dex_sweep_slice"];
const LONG: &[&str] = &[
    "import_artifact",
    "prepare_binary",
    "prepare_sweep",
    "run_sweep_slice",
    "start_sweep",
    "prepare_cil_sweep",
    "run_cil_sweep_slice",
    "prepare_dex_sweep",
    "run_dex_sweep_slice",
    "prepare_jvm_sweep",
    "run_jvm_sweep_slice",
    "prepare_wasm_sweep",
    "run_wasm_sweep_slice",
    "build_reference_index",
    "build_string_index",
    "build_source_symbol_index",
    "index_source_directory",
    "diff_binaries",
    "materialize_member",
    "materialize_slice",
    "materialize_img4_payload",
    "materialize_dmg_volume",
    "materialize_apfs_file",
    "materialize_hfs_file",
    "apple_firmware",
    "apple_platform",
    "dyld_cache",
    "kernelcache",
    "kernelcache_select_kext",
    "interop_import",
    "load_debug_info",
    "apply_signatures",
    "patch_write",
];

/// One-call tools that agents call side by side: each may build its
/// binary's function, reference and string indexes when the store has none
/// (`Call::prepares`).
const PREPARES: &[&str] = &[
    "find_function",
    "metadata",
    "list_functions",
    "function_at",
    "resolve_data",
    "function_coverage",
    "decompile",
    "xrefs",
    "callers",
    "callees",
    "find_string",
    "prepare_binary",
    "value_origin",
    "value_uses",
    "caller_args",
    "emulate_function",
    "emulate_until",
    "list_classes",
    "read_class",
    "search_bytes",
    "search_instructions",
    "search_constants",
];

/// Read-only tools whose reply is a function of their arguments and the
/// store: identical calls in flight share one run (`Call::coalesce`).
const COALESCE: &[&str] = &[
    "find_function",
    "metadata",
    "list_functions",
    "function_at",
    "resolve_data",
    "function_coverage",
    "decompile",
    "xrefs",
    "callers",
    "callees",
    "find_string",
    "value_origin",
    "value_uses",
    "caller_args",
    "list_classes",
    "read_class",
    "search_bytes",
    "search_instructions",
    "search_constants",
];

/// The tool that runs and its arguments: a compact session names the
/// canonical tool inside the arguments of its gateway.
fn canonical<'a>(
    name: &'a str,
    arguments: Option<&'a Map<String, Value>>,
) -> (&'a str, Option<&'a Map<String, Value>>) {
    if !matches!(name, "invoke_tool" | "invoke_read_tool") {
        return (name, arguments);
    }
    let tool = arguments
        .and_then(|arguments| arguments.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(name);
    if tool == name {
        return (name, arguments);
    }
    let inner = arguments
        .and_then(|arguments| arguments.get("arguments"))
        .and_then(Value::as_object);
    (tool, inner)
}

/// How the pool schedules a call besides its route: whether it may build
/// its binary's indexes, and whether identical calls in flight share it.
fn sharing(name: &str, arguments: Option<&Map<String, Value>>, hooks: bool) -> (bool, bool) {
    let (tool, inner) = canonical(name, arguments);
    if tool == TEST_HOOK_TOOL {
        // A test chooses, so it can run hook calls as either kind.
        let flag = |key: &str| {
            hooks
                && inner
                    .and_then(|arguments| arguments.get(key))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        };
        return (flag("prepares"), flag("coalesce"));
    }
    (PREPARES.contains(&tool), COALESCE.contains(&tool))
}

/// Where a call runs: `None` in the server process, otherwise its deadline
/// class and route in the pool.
fn routing(
    name: &str,
    arguments: Option<&Map<String, Value>>,
    hooks: bool,
) -> Option<(Class, Route)> {
    // Compact sessions name the canonical tool inside the arguments.
    let (tool, inner) = canonical(name, arguments);
    if tool == TEST_HOOK_TOOL {
        // The read deadline, so a test can shorten it without shortening
        // the deadline of the real calls it makes.
        return hooks.then_some((Class::Read, Route::Analysis));
    }
    if tool.starts_with("debug_") || IN_PROCESS.contains(&tool) {
        return None;
    }
    let cancel = tool == "run_dex_sweep_slice"
        && inner
            .and_then(|arguments| arguments.get("cancel"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let route = if ATTACHED.contains(&tool) || cancel {
        Route::Attached
    } else if STICKY.contains(&tool) {
        Route::Sticky
    } else {
        Route::Analysis
    };
    let class = if route == Route::Attached
        || tool.starts_with("read_")
        || tool.ends_with("_progress")
        || matches!(
            tool,
            "annotations" | "types" | "patches" | "signature_matches"
        ) {
        Class::Read
    } else if LONG.contains(&tool) {
        Class::Long
    } else {
        Class::Analysis
    };
    Some((class, route))
}

/// The dispatch hook of `call_tool`: run the call in a worker when the
/// server has a pool and the tool is isolated. `None`: run it here.
pub(crate) async fn forward(
    request: &CallToolRequestParams,
    context: &RequestContext<RoleServer>,
    local_client_id: Option<u64>,
    use_compact_gateway: bool,
) -> Option<CallToolResponse> {
    let (pool, hooks) = POOL.get()?;
    let (class, route) = routing(&request.name, request.arguments.as_ref(), *hooks)?;
    let (prepares, coalesce) = sharing(&request.name, request.arguments.as_ref(), *hooks);
    let client = if let Some(id) = local_client_id {
        format!("local:{id}")
    } else {
        context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.headers.get("mcp-session-id"))
            .and_then(|value| value.to_str().ok())
            .map_or_else(|| "stdio".to_owned(), |session| format!("http:{session}"))
    };
    // A compact session's invoke_tool names the tool that runs, and its
    // arguments name the input.
    let subject = matches!(request.name.as_ref(), "invoke_tool" | "invoke_read_tool")
        .then(|| {
            let arguments = request.arguments.as_ref()?;
            let name = arguments.get("name")?.as_str()?.to_owned();
            let inner = arguments
                .get("arguments")
                .and_then(Value::as_object)
                .cloned();
            Some((name, inner))
        })
        .flatten();
    let call = Call {
        client,
        tool: request.name.to_string(),
        arguments: request.arguments.clone(),
        subject,
        class,
        route,
        prepares,
        coalesce,
    };
    let call = if use_compact_gateway && call.subject.is_none() {
        via_compact_gateway(call, "invoke_tool")
    } else {
        call
    };
    let outcome = pool.call(call).await;
    Some(CallToolResponse::Complete(match outcome {
        Outcome::Reply(value) => serde_json::from_value(value).unwrap_or_else(|error| {
            CallToolResult::structured_error(json!({
                "status": "failed",
                "error": "worker_exited",
                "reason": "malformed_reply",
                "message": format!("worker_exited: malformed_reply. {error}"),
            }))
        }),
        Outcome::Failed(value) => CallToolResult::structured_error(value),
        Outcome::Busy => busy(),
    }))
}

fn via_compact_gateway(mut call: Call, gateway: &str) -> Call {
    let tool = std::mem::replace(&mut call.tool, gateway.to_owned());
    let arguments = call.arguments.take();
    let inner = json!({
        "name": tool,
        "arguments": arguments.as_ref().cloned().unwrap_or_default(),
    });
    call.arguments = inner.as_object().cloned();
    call.subject = Some((tool, arguments));
    call
}

/// Snapshot a sweep owned by an isolated worker. The binary ID selects
/// the existing sticky worker, just as sweep_job_status does for a client.
pub(super) async fn local_sweep_status(
    binary_id: &str,
    sweep_id: &str,
    compact_worker: bool,
) -> Option<CallToolResult> {
    let (pool, _) = POOL.get()?;
    let arguments = json!({"binary_id": binary_id, "sweep_id": sweep_id});
    let call = Call {
        client: "local-session-progress".to_owned(),
        tool: "sweep_job_status".to_owned(),
        arguments: arguments.as_object().cloned(),
        subject: None,
        class: Class::Read,
        route: Route::Attached,
        prepares: false,
        coalesce: false,
    };
    let call = if compact_worker {
        via_compact_gateway(call, "invoke_read_tool")
    } else {
        call
    };
    let outcome = pool.call(call).await;
    match outcome {
        Outcome::Reply(value) => serde_json::from_value(value).ok(),
        Outcome::Failed(value) => Some(CallToolResult::structured_error(value)),
        Outcome::Busy => None,
    }
}

/// Worker mode: serve the parent's calls with this process's tools.
pub(crate) async fn serve_worker(zword: Zword, notes: Vec<String>, cli: &Cli) -> Result<()> {
    use tokio::io::AsyncReadExt;

    // A request context needs a peer; this one is connected to an
    // in-memory pipe whose other end discards what tools send.
    let state = zword.state.clone();
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let running = rmcp::service::serve_directly(zword.clone(), tokio::io::split(ours), None);
    let peer = running.peer().clone();
    tokio::spawn(async move {
        let _running = running;
        let mut theirs = theirs;
        let mut sink = vec![0_u8; 16 * 1024];
        while theirs.read(&mut sink).await.is_ok_and(|read| read > 0) {}
    });
    let next = Arc::new(std::sync::atomic::AtomicI64::new(1));
    let dispatch: worker::Dispatch = Arc::new(move |tool, arguments| {
        let id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let context = RequestContext::new(rmcp::model::NumberOrString::Number(id), peer.clone());
        let cancel = context.ct.clone();
        let zword = zword.clone();
        let running = async move {
            let mut request = CallToolRequestParams::new(tool);
            if let Some(arguments) = arguments {
                request = request.with_arguments(arguments);
            }
            let result = match ServerHandler::call_tool(&zword, request, context).await {
                Ok(CallToolResponse::Complete(result)) => result,
                Ok(_) => CallToolResult::structured_error(json!({
                    "status": "unsupported",
                    "message": "the tool asked for client input, which a worker cannot relay",
                })),
                Err(error) => CallToolResult::structured_error(json!({
                    "status": "failed",
                    "message": error.message,
                })),
            };
            serde_json::to_value(result).unwrap_or(Value::Null)
        };
        (
            Box::new(move || cancel.cancel()) as Box<dyn FnOnce() + Send>,
            Box::pin(running) as _,
        )
    });
    let hooks = cli.isolation.worker_test_hooks && cfg!(debug_assertions);
    worker::serve(dispatch, Arc::new(move || state.quiescent()), notes, hooks).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_route_by_what_they_read() {
        let route = |name: &str, arguments: Value| routing(name, arguments.as_object(), false);
        assert_eq!(route("debug_open", json!({})), None);
        assert_eq!(route("list_store", json!({})), None);
        assert_eq!(
            route("decompile", json!({"path": "a"})),
            Some((Class::Analysis, Route::Analysis))
        );
        assert_eq!(
            route("start_sweep", json!({"path": "a"})),
            Some((Class::Long, Route::Sticky))
        );
        assert_eq!(
            route("sweep_job_status", json!({})),
            Some((Class::Read, Route::Attached))
        );
        assert_eq!(
            route("run_dex_sweep_slice", json!({"cancel": true})),
            Some((Class::Read, Route::Attached))
        );
        assert_eq!(
            route("read_decompilation", json!({})),
            Some((Class::Read, Route::Analysis))
        );
        assert_eq!(
            route(
                "invoke_tool",
                json!({"name": "debug_read", "arguments": {}})
            ),
            None
        );
        assert_eq!(
            route(
                "invoke_tool",
                json!({"name": "import_artifact", "arguments": {}})
            ),
            Some((Class::Long, Route::Analysis))
        );
        assert_eq!(route(TEST_HOOK_TOOL, json!({})), None);
        // A tool this table does not know is isolated.
        assert_eq!(
            route("some_future_tool", json!({})),
            Some((Class::Analysis, Route::Analysis))
        );
    }

    #[test]
    fn index_building_and_read_only_tools_share_work() {
        let share = |name: &str, arguments: Value| sharing(name, arguments.as_object(), false);
        // A query that builds indexes, read-only: both.
        assert_eq!(share("decompile", json!({"path": "a"})), (true, true));
        assert_eq!(share("xrefs", json!({"binary_id": "a"})), (true, true));
        assert_eq!(share("find_string", json!({"path": "a"})), (true, true));
        // Builds indexes but writes the store or runs long: never one run
        // for two calls.
        assert_eq!(share("prepare_binary", json!({"path": "a"})), (true, false));
        assert_eq!(
            share("emulate_function", json!({"path": "a"})),
            (true, false)
        );
        // Neither: imports, writes, sweeps, job reads, local tools.
        for tool in [
            "import_artifact",
            "annotate",
            "define_function",
            "start_sweep",
            "sweep_job_status",
            "read_decompilation",
            "list_store",
        ] {
            assert_eq!(share(tool, json!({"path": "a"})), (false, false), "{tool}");
        }
        // A compact session's gateway is judged by the tool it runs.
        assert_eq!(
            share(
                "invoke_read_tool",
                json!({"name": "callers", "arguments": {"path": "a"}})
            ),
            (true, true)
        );
        assert_eq!(
            share(
                "invoke_tool",
                json!({"name": "annotate", "arguments": {"path": "a"}})
            ),
            (false, false)
        );
        // The test hook chooses, and only with hooks on.
        let hook = json!({"prepares": true, "coalesce": true});
        assert_eq!(share(TEST_HOOK_TOOL, hook.clone()), (false, false));
        assert_eq!(
            sharing(TEST_HOOK_TOOL, hook.as_object(), true),
            (true, true)
        );
    }

    #[test]
    fn deadline_pairs_parse_strictly() {
        let parsed = deadlines("read=5, long=7").unwrap();
        assert_eq!(parsed.read, Duration::from_secs(5));
        assert_eq!(parsed.analysis, Deadlines::default().analysis);
        assert_eq!(parsed.long, Duration::from_secs(7));
        assert!(deadlines("fast=1").is_err());
        assert!(deadlines("read=0").is_err());
        assert!(deadlines("read").is_err());
    }
}
