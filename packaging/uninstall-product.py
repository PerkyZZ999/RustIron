#!/usr/bin/env python3
"""Remove the Rustiron product installation that install-product.py made (W385).

The command reads /var/lib/rustiron/install-record.json and acts only on
the paths, units, accounts, and policy modules that the record names. It
refuses a recorded file whose bytes, owner, or mode changed, and an entry
in an installed folder or a Rustiron unit path that the installation did
not make. It never changes site files, site databases, or site accounts.

By default it moves the evidence (the policy, the signer files, the
journal, the admission mark, the coordinator store, and the credentials)
to a new root-only folder below /var/lib/rustiron-archive. Only
--destroy-evidence deletes the evidence. W392: the receipt private key is
deleted before the archive move; the archive keeps the public key.

The operator chooses the OLS parent:

  --ols-parent keep     The Rustiron parent, its include, the ejected
                        configuration, and the site PHP units and modules
                        stay, so the served sites keep serving.
  --ols-parent package  The package parent comes back with its bytes,
                        owner, mode, and label. OLS stays stopped, and no
                        site that the Rustiron include served is served.
                        D-037 (W387): when the include serves sites that
                        site_eject made standalone, the command writes a
                        standalone parent instead, copies each standalone
                        vhost into the OLS configuration folder, starts
                        OLS, and checks that each of those sites answers.

The command prints each action and changes nothing without --apply.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
# W845: the phases live in packaging/rustiron_uninstall/ next to this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from rustiron_uninstall import host_facts  # noqa: E402
from rustiron_uninstall import planner  # noqa: E402


def show(plan, report=print):
    for line in plan.notes:
        report(line)
    for text, _function in plan.actions:
        report(text)


def execute(plan, runner, report=print):
    """Run each action in order and stop at the first failure; nothing rolls back."""
    for line in plan.notes:
        report(line)
    for text, function in plan.actions:
        report(text)
        function(runner)


def query(*arguments):
    return subprocess.run(
        arguments,
        check=True,
        text=True,
        capture_output=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    ).stdout


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--ols-parent",
        choices=("keep", "package"),
        required=True,
        help="keep the Rustiron parent and the serving set, or restore the package parent",
    )
    parser.add_argument(
        "--leave-managed-sites",
        action="store_true",
        help="with keep: leave sites that are not ejected served by the Rustiron-rendered include",
    )
    parser.add_argument(
        "--unserve-sites",
        action="store_true",
        help="with package: accept that no site of the Rustiron include is served",
    )
    parser.add_argument(
        "--destroy-evidence", action="store_true", help="delete the evidence instead of moving it to the archive"
    )
    parser.add_argument(
        "--accept-unresolved", action="store_true", help="archive the journal with unresolved operations"
    )
    parser.add_argument("--apply", action="store_true", help="act; without it, print the plan only")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_arguments(argv)
    if (os.getuid(), os.geteuid(), os.getegid()) != (0, 0, 0):
        print("REFUSED root:root is required", file=sys.stderr)
        return 2
    os.umask(0o077)
    options = host_facts.Options(
        args.ols_parent, args.leave_managed_sites, args.unserve_sites, args.destroy_evidence, args.accept_unresolved
    )
    try:
        plan = planner.build_plan(Path("/"), options, query)
    except host_facts.Refused as refused:
        for reason in refused.reasons:
            print(f"REFUSED {reason}", file=sys.stderr)
        return 1
    if not args.apply:
        print("DRY RUN: each action below is planned; nothing changes", flush=True)
        show(plan, lambda line: print(line, flush=True))
        print("DRY RUN: no change. Repeat the command with --apply to act", flush=True)
        return 0
    try:
        execute(plan, host_facts.installer.run, lambda line: print(line, flush=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # The actions printed above ran. Nothing is rolled back.
        print(f"FAILED incomplete uninstallation: {error}", file=sys.stderr)
        return 1
    if options.ols_parent == "keep":
        print("PASS management removed; the serving set stays", flush=True)
    elif plan.standalone:
        print(
            f"PASS uninstalled; lshttpd.service serves {', '.join(plan.standalone)} with the standalone parent",
            flush=True,
        )
    else:
        print("PASS uninstalled; lshttpd.service stays stopped with the package parent", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
