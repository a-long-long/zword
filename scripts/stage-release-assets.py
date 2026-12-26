#!/usr/bin/env python3
"""Stage the exact independently qualified release archives and receipts."""

import argparse
import hashlib
from importlib import import_module
import json
from pathlib import Path
import re
import shutil
import sys


TARGETS = {
    "aarch64-apple-darwin": "tar.gz",
    "aarch64-pc-windows-msvc": "zip",
    "x86_64-pc-windows-msvc": "zip",
    "aarch64-unknown-linux-gnu": "tar.gz",
    "x86_64-unknown-linux-gnu": "tar.gz",
}
BOUNDARY_CASES = frozenset({"apple_archive", "generated_output", "generated_concurrency", "patch",
                            "http_concurrency", "debugger_path"})
WINDOWS_BOUNDARY_CASES = frozenset({"windows_store_state"})
NATIVE_ACL_TARGETS = frozenset({"x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
                               "x86_64-apple-darwin", "aarch64-apple-darwin"})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def validate_native_acl_evidence(target, name, case):
    witness = case["acl_witness"]
    if case["acl_policy_status"] == "complete":
        if "windows" in target:
            def private_file(value):
                return (isinstance(value, dict) and value.get("status") == "complete"
                        and value.get("fixed_drive") is True
                        and value.get("persistent_acls") is True
                        and value.get("owner") == "current_user"
                        and value.get("dacl_protected") is True
                        and value.get("ace_count") == 3
                        and value.get("allow_full_control") == [
                            "current_user", "SYSTEM", "Administrators"]
                        and value.get("inherited_aces") == 0)

            files = ("child", "admission_lock") if name == "generated_output" else ("output",)
            require(all(private_file(witness.get(file)) for file in files),
                    f"{target} lacks the private {name} DACL witness")
            require((case.get("unsafe_shared_directory") if name == "generated_output"
                     else witness.get("unsafe_shared_directory")) == "rejected",
                    f"{target} lacks the shared-writable {name} refusal")
        else:
            require(witness.get("named_mutation_acl") == "present"
                    and witness.get("named_mutation_acl_mode") == "0700"
                    and witness.get("named_mutation_output") == "rejected"
                    and witness.get("child_extended_acl" if name == "generated_output"
                                    else "output_extended_acl") == "absent",
                    f"{target} lacks the named-ACL {name} refusal")
        if name == "generated_output":
            require(case.get("reported_digest_matches_file") is True
                    and isinstance(case.get("child_sha256"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", case["child_sha256"])
                    and case.get("partial_then_complete") == "verified"
                    and case.get("temporary_data_left") == 0,
                    f"{target} lacks generated-child byte identity")
        else:
            require(isinstance(case.get("output_sha256"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", case["output_sha256"])
                    and case.get("abandoned_preview_reclaimed") is True
                    and case.get("original_bytes") == "ff4300d1"
                    and case.get("proposed_bytes") == "1f2003d5",
                    f"{target} lacks patch-output byte identity")
    account = case["other_account_access"]
    if account["status"] == "complete":
        require(account.get("same_directory_control_read") == "allowed"
                and account.get("digest_read") == "denied"
                and account.get("digest_write_open") == "denied"
                and account.get("digest_sha256_unchanged") is True,
                f"{target} lacks the other-account {name} denial witness")
        if "windows" in target:
            require(account.get("account_attempted") is True
                    and account.get("account_removed") is True,
                    f"{target} lacks alternate-account creation and cleanup proof")
        else:
            require(account.get("account") == "_www"
                    and account.get("digest_append_open") == "denied",
                    f"{target} lacks the macOS alternate-account append denial")


def validate_windows_store_state_evidence(target, case):
    require(case.get("acl_policy_status") in ("complete", "unsupported")
            and isinstance(case.get("acl_witness"), dict),
            f"{target} lacks the Windows store/state ACL policy witness")
    witness = case["acl_witness"]
    require(set(witness) == {"store_root", "state_root", "staging_directory",
                             "installation_key", "snapshot", "managed_result"},
            f"{target} lacks a Windows store/state ACL witness")
    trusted = ["current_user", "SYSTEM", "Administrators"]

    def private_directory(value, inherited_ok=False):
        return (isinstance(value, dict) and value.get("status") == "complete"
                and value.get("owner") == "current_user"
                and (value.get("dacl_protected") is True or inherited_ok)
                and value.get("ace_count") == 3
                and value.get("allow_full_control") == trusted
                and value.get("inherited_aces") in ((0, 3) if inherited_ok else (0,)))

    def private_file(value):
        return (private_directory(value) and value.get("fixed_drive") is True
                and value.get("persistent_acls") is True)

    if case["acl_policy_status"] == "complete":
        require(all(private_directory(witness[name]) for name in
                    ("store_root", "state_root"))
                and private_directory(witness["staging_directory"], inherited_ok=True)
                and all(private_file(witness[name]) for name in
                        ("installation_key", "snapshot", "managed_result")),
                f"{target} lacks private Windows store/state DACLs")
    require(case.get("unsafe_nonempty_staging") == "rejected"
            and case.get("unsafe_local_cached_read") == "refused"
            and case.get("received_public_cache") == "labelled_unauthenticated"
            and case.get("valid_input_control") == "imported"
            and isinstance(case.get("original_snapshot_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", case["original_snapshot_sha256"]),
            f"{target} lacks Windows staging refusal or original-byte identity")
    accounts = case.get("other_account_access")
    require(isinstance(accounts, dict)
            and set(accounts) == {"installation_key", "snapshot", "managed_result"},
            f"{target} lacks Windows store/state/managed alternate-account probes")
    for name, account in accounts.items():
        require(isinstance(account, dict) and account.get("status") in ("complete", "unsupported"),
                f"{target} has invalid Windows {name} alternate-account result")
        if account["status"] == "complete":
            require(account.get("same_directory_control_read") == "allowed"
                    and account.get("digest_read") == "denied"
                    and account.get("digest_write_open") == "denied"
                    and account.get("digest_sha256_unchanged") is True
                    and account.get("account_attempted") is True
                    and account.get("account_removed") is True,
                    f"{target} lacks Windows {name} second-user read/write denial")
        else:
            require(isinstance(account.get("reason"), str) and account["reason"].strip(),
                    f"{target} lacks Windows {name} second-user limitation")
    transient = case.get("staging_file_other_account")
    require(isinstance(transient, dict) and transient.get("status") == "untested"
            and isinstance(transient.get("reason"), str) and transient["reason"].strip(),
            f"{target} must disclose untested transient staging-file access")
    managed = case.get("managed_sweep")
    require(isinstance(managed, dict) and managed.get("format") == "wasm"
            and isinstance(managed.get("input_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", managed["input_sha256"])
            and isinstance(managed.get("sweep_id"), str)
            and re.fullmatch(r"[0-9a-f]{64}", managed["sweep_id"])
            and managed.get("published_result_batches") == 1,
            f"{target} lacks the authored managed sweep result witness")
    if case["status"] == "complete":
        require(case["acl_policy_status"] == "complete"
                and all(account["status"] == "complete" for account in accounts.values()),
                f"{target} promotes incomplete Windows store/state ACL or second-user proof")


def load_receipt(path, target, revision, archive, checksum):
    record = json.loads(path.read_text(encoding="utf-8"))
    require(record.get("target") == target and record.get("archive_name") == archive.name,
            f"{path.name} does not identify {archive.name}")
    require(record.get("expected_source_revision") == revision
            and record.get("reported_build_commit") in (revision, revision[:12]),
            f"{path.name} does not identify the release source revision")
    require(record.get("archive_sha256") == checksum,
            f"{path.name} has the wrong archive digest")
    require(record.get("member_checksums_verified") is True
            and record.get("packaged_guides_verified") is True
            and record.get("packaged_guide_links_verified") is True
            and isinstance(record.get("packaged_licenses"), dict),
            f"{path.name} lacks package verification")
    require(record.get("offline_replay", {}).get("published_rows", 0) > 0
            and record.get("interruption_replay", {}).get("resumed_processed", 0) > 0,
            f"{path.name} lacks detached replay or interruption evidence")
    return record


def boundary_status(record, target, required):
    boundary = record.get("boundary_smoke")
    if boundary is None and not required:
        return {"status": "not_evaluated", "cases": {}}
    require(isinstance(boundary, dict) and isinstance(boundary.get("cases"), dict),
            f"{target} lacks boundary smoke evidence")
    cases = boundary["cases"]
    expected_cases = BOUNDARY_CASES | (WINDOWS_BOUNDARY_CASES if "windows" in target else frozenset())
    require(set(cases) == expected_cases,
            f"{target} has missing or unexpected boundary smoke cases")
    states = {}
    for name, case in cases.items():
        require(isinstance(case, dict) and case.get("status") in ("complete", "unsupported"),
                f"{target} has an invalid boundary status for {name}")
        state = {"status": case["status"]}
        if case["status"] == "unsupported":
            require(isinstance(case.get("reason"), str) and case["reason"].strip(),
                    f"{target} lacks the reason {name} is unsupported")
            state["reason"] = case["reason"]
        native_acl = target in NATIVE_ACL_TARGETS and name in ("generated_output", "patch")
        label = name.replace("_", "-")
        if native_acl:
            require("acl_policy_status" in case and "other_account_access" in case,
                    f"{target} lacks mandatory {label} ACL facets")
        if name in ("generated_output", "patch") and "acl_policy_status" in case:
            require(case["acl_policy_status"] in ("complete", "unsupported")
                    and isinstance(case.get("acl_witness"), dict),
                    f"{target} lacks a valid {label} ACL policy witness")
            state["acl_policy_status"] = case["acl_policy_status"]
            state["acl_witness"] = case["acl_witness"]
            if case["acl_policy_status"] != "complete":
                require(case["status"] == "unsupported",
                        f"{target} promotes an incomplete {label} ACL policy")
        if name in ("generated_output", "patch") and "other_account_access" in case:
            account = case["other_account_access"]
            require(isinstance(account, dict)
                    and account.get("status") in ("complete", "unsupported"),
                    f"{target} lacks a valid other-account {label} state")
            if account["status"] == "unsupported":
                require(isinstance(account.get("reason"), str) and account["reason"].strip()
                        and case["status"] == "unsupported",
                        f"{target} promotes an unqualified other-account {label} state")
            state["other_account_access"] = account
        if native_acl:
            validate_native_acl_evidence(target, name, case)
            require(case["status"] != "complete"
                    or (state["acl_policy_status"] == "complete"
                        and state["other_account_access"]["status"] == "complete"),
                    f"{target} promotes incomplete {label} ACL facets")
        if name == "debugger_path" and target in NATIVE_ACL_TARGETS:
            witness = {key: case.get(key) for key in (
                "safe_profile_startup", "trusted_profile_spawn", "unsafe_shared_profile")}
            if target.endswith("apple-darwin"):
                witness["named_acl_profile"] = case.get("named_acl_profile")
            if case["status"] == "complete":
                require(witness["safe_profile_startup"] == "passed"
                        and witness["trusted_profile_spawn"] == "passed"
                        and witness["unsafe_shared_profile"] == "rejected"
                        and (not target.endswith("apple-darwin")
                             or witness["named_acl_profile"] == "rejected"),
                        f"{target} promotes incomplete debugger path controls")
            state["witness"] = witness
        if name == "windows_store_state":
            validate_windows_store_state_evidence(target, case)
            state["acl_policy_status"] = case["acl_policy_status"]
            state["acl_witness"] = case["acl_witness"]
            state["other_account_access"] = case["other_account_access"]
            state["unsafe_nonempty_staging"] = case["unsafe_nonempty_staging"]
            state["staging_file_other_account"] = case["staging_file_other_account"]
        states[name] = state
    complete = all(case["status"] == "complete" for case in states.values())
    require(boundary.get("status") == ("complete" if complete else "partial"),
            f"{target} boundary summary contradicts its case states")
    return {"status": boundary["status"], "cases": states}


def require_stageable_boundary(observed, target, allow_partial):
    require(allow_partial or observed["status"] == "complete",
            f"{target} has partial or unevaluated boundary qualification")


def load_upgrade(path, target, revision, checksum, build_record, baseline_run):
    result = json.loads(path.read_text(encoding="utf-8"))
    require(result.get("target") == target
            and result.get("new_revision") == revision
            and result.get("new_archive_sha256") == checksum,
            f"{path.name} does not identify the qualified archive")
    old_revision = result.get("old_revision")
    old_checksum = result.get("old_archive_sha256")
    require(isinstance(old_revision, str) and re.fullmatch(r"[0-9a-f]{40}", old_revision)
            and old_revision != revision
            and isinstance(old_checksum, str) and re.fullmatch(r"[0-9a-f]{64}", old_checksum)
            and old_checksum != checksum,
            f"{path.name} does not identify a previous archive")
    if baseline_run is not None:
        require(result.get("baseline_run_id") == baseline_run,
                f"{path.name} identifies a different baseline run")
    for field in ("fixture_sha256", "sweep_id", "new_sweep_id",
                  "previous_graph_and_pseudocode_sha256"):
        value = result.get(field)
        require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value),
                f"{path.name} lacks a valid {field}")
    require(result["fixture_sha256"] == build_record["offline_replay"].get("fixture_sha256"),
            f"{path.name} used a different smoke fixture")
    require(result["new_sweep_id"] != result["sweep_id"],
            f"{path.name} reports the earlier sweep as the new one")
    # The newer release answers the earlier sweep and graph as unsupported,
    # changes none of the earlier files, and finishes a sweep of its own.
    for field in ("preserved_rows", "unchanged_store_files", "new_sweep_rows",
                  "snapshot_count_removed"):
        value = result.get(field)
        require(type(value) is int and value > 0, f"{path.name} lacks positive {field}")
    versions = (result.get("old_version"), result.get("new_version"))
    require(all(isinstance(version, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
                for version in versions)
            and tuple(map(int, versions[0].split("."))) < tuple(map(int, versions[1].split("."))),
            f"{path.name} does not identify an earlier and a later release")
    require(result.get("earlier_graph_pin") == "unsupported"
            and result.get("earlier_decompilation_pin") in ("unsupported", "served_as_stored")
            and isinstance(result.get("unsupported_sweep_tools"), list)
            and "run_sweep_slice" in result["unsupported_sweep_tools"],
            f"{path.name} lacks the earlier release's unsupported states")
    return old_revision


def stage(args):
    require(re.fullmatch(r"v[0-9][A-Za-z0-9._+-]*", args.tag), "invalid release label")
    require(re.fullmatch(r"[0-9a-f]{40}", args.source_revision), "invalid source revision")
    if args.baseline_run_id is not None:
        require(re.fullmatch(r"[1-9][0-9]*", args.baseline_run_id), "invalid baseline run ID")
    receipts = []
    assets = []
    old_revisions = set()
    boundary_targets = {}
    for target, extension in TARGETS.items():
        archive = args.builds / f"zword-{args.tag}-{target}.{extension}"
        checksum = digest(archive)
        sidecar = archive.with_name(archive.name + ".sha256")
        require(sidecar.read_text(encoding="utf-8").strip() == f"{checksum}  {archive.name}",
                f"checksum sidecar does not match {archive.name}")
        build = args.builds / f"verification-{target}.json"
        clean = args.qualification / f"qualification-{target}.json"
        build_record = load_receipt(build, target, args.source_revision, archive, checksum)
        clean_record = load_receipt(clean, target, args.source_revision, archive, checksum)
        require(build_record == clean_record,
                f"build and independent qualification diverge for {archive.name}")
        boundary_targets[target] = boundary_status(
            build_record, target, args.require_boundary_smoke,
        )
        require_stageable_boundary(boundary_targets[target], target,
                                   args.allow_partial_boundary_smoke)
        if args.require_arm64e_coverage:
            try:
                import_module("verify-release-archive").require_restored_arm64e_coverage(
                    build_record.get("arm64e_coverage"),
                )
            except ValueError as error:
                raise ValueError(f"{archive.name}: {error}") from error
        if (args.require_linux_glibc_floor or args.require_linux_runtime_floor) and target.endswith("-linux-gnu"):
            from release_linux_abi import require_linux_abi

            try:
                require_linux_abi(build_record.get("linux_abi"), target)
            except ValueError as error:
                raise ValueError(f"{archive.name}: {error}") from error
        receipts.extend((build, clean))
        upgrade = args.qualification / f"upgrade-{target}.json"
        if upgrade.is_file():
            old_revisions.add(load_upgrade(
                upgrade, target, args.source_revision, checksum, build_record, args.baseline_run_id,
            ))
            receipts.append(upgrade)
        elif args.require_upgrade or args.baseline_run_id is not None:
            raise ValueError(f"missing prior-store qualification for {target}")
        if args.require_linux_runtime_floor and target.endswith("-linux-gnu"):
            from release_linux_runtime import runtime_receipt

            runtime = args.qualification / f"linux-runtime-{target}.json"
            require(runtime.is_file(), f"missing glibc 2.34 runtime qualification for {target}")
            require(json.loads(runtime.read_text(encoding="utf-8")) == runtime_receipt(target, clean, upgrade),
                    f"{runtime.name} has the wrong runtime or qualification evidence")
            receipts.append(runtime)
        assets.append((archive, checksum))

    require(len(old_revisions) <= 1, "upgrade receipts identify different previous source revisions")
    boundary_qualification = {
        "source_revision": args.source_revision,
        "qualification_scope": "packaged_boundary_smoke",
        "qualification_status": ("complete" if all(
            target["status"] == "complete" for target in boundary_targets.values()) else "partial"),
        "release_readiness": "not_assessed",
        "targets": boundary_targets,
    }
    args.output.mkdir()
    for archive, _ in assets:
        shutil.copyfile(archive, args.output / archive.name)
    for receipt in receipts:
        shutil.copyfile(receipt, args.output / receipt.name)
    boundary_file = args.output / "qualification-status.json"
    boundary_file.write_text(json.dumps(boundary_qualification, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
    checksums = [
        (archive.name, checksum) for archive, checksum in assets
    ] + [(receipt.name, digest(receipt)) for receipt in receipts] + [
        (boundary_file.name, digest(boundary_file))]
    (args.output / "SHA256SUMS").write_text(
        "".join(f"{checksum}  {name}\n" for name, checksum in sorted(checksums)), encoding="utf-8"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--builds", required=True, type=Path)
    parser.add_argument("--qualification", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--require-upgrade", action="store_true")
    parser.add_argument("--require-arm64e-coverage", action="store_true",
                        help="Require verified ARM64e restoration on every target")
    parser.add_argument("--require-linux-glibc-floor", action="store_true",
                        help="Require the packaged Linux ELF glibc 2.34 ABI checks")
    parser.add_argument("--require-linux-runtime-floor", action="store_true",
                        help="Require Linux package execution evidence at glibc 2.34")
    parser.add_argument("--require-boundary-smoke", action="store_true",
                        help="Require named packaged security and concurrent-client cases")
    parser.add_argument("--allow-partial-boundary-smoke", action="store_true",
                        help="Stage explicitly partial private build-only diagnostics without public qualification")
    parser.add_argument("--baseline-run-id")
    stage(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"release staging failed: {error}")
