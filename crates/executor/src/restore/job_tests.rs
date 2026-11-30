use super::{ProbeTarget, unit_arguments};

/// W280: probe jobs yield CPU to the site pools (W279 measured their
/// tail cost on untouched sites).
#[test]
fn probe_jobs_run_at_a_low_cpu_weight() {
    let target = ProbeTarget {
        account: "rs_x",
        hostname: "x.example.test",
        snapshot: "0",
        probe: "rp_abcdef",
    };
    let args = unit_arguments(&target, "u", &[], &["/bin/true"]);
    let properties: Vec<&str> = args
        .windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].as_str())
        .collect();
    assert!(properties.contains(&"CPUWeight=20"), "{properties:?}");
    assert!(properties.contains(&"MemoryMax=512M"));
}

#[test]
fn probe_jobs_leave_no_core_dump() {
    // W383 r3: a render that its file size limit killed (SIGXFSZ) left a
    // core of restored code in /var/lib/systemd/coredump, outside the
    // sandbox and outside cleanup.
    let target = ProbeTarget {
        account: "rs_x",
        hostname: "x.example.test",
        snapshot: "0",
        probe: "rp_abcdef",
    };
    let args = unit_arguments(&target, "u", &[], &["/bin/true"]);
    assert!(
        args.windows(2)
            .any(|pair| pair[0] == "--property" && pair[1] == "LimitCORE=0"),
        "{args:?}"
    );
}
