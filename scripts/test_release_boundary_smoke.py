import ast
import base64
import hashlib
from importlib import import_module
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parent))
archive = import_module("verify-release-archive")
stage = import_module("stage-release-assets")
qualify = import_module("qualify-release-asset")


class BoundarySmokeTests(unittest.TestCase):
    def test_direct_child_uses_directory_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "generated"
            parent.mkdir()
            child = parent / "child"
            child.write_bytes(b"x")
            outside = root / "outside"
            outside.mkdir()
            escaped = outside / "child"
            escaped.write_bytes(b"y")
            self.assertTrue(archive.direct_child(child, parent))
            self.assertFalse(archive.direct_child(escaped, parent))
            if sys.platform == "win32":
                extended = Path("\\\\?\\" + str(child))
                self.assertTrue(archive.direct_child(extended, parent))

    @unittest.skipUnless(sys.platform == "win32", "Windows junction control")
    def test_direct_child_rejects_junction_alias(self):
        with tempfile.TemporaryDirectory(dir=os.environ["LOCALAPPDATA"]) as directory:
            root = Path(directory)
            parent = root / "generated"
            parent.mkdir()
            (parent / "child").write_bytes(b"x")
            alias = root / "redirected"
            created = subprocess.run(["cmd.exe", "/c", "mklink", "/J", alias, parent],
                                     capture_output=True, text=True, encoding="utf-8",
                                     errors="replace")
            self.assertEqual(created.returncode, 0, created.stderr)
            try:
                self.assertFalse(archive.direct_child(alias / "child", parent))
                self.assertFalse(archive.direct_child(alias / "child", alias))
            finally:
                alias.rmdir()

    @unittest.skipUnless(sys.platform == "win32", "Windows scratch location")
    def test_windows_scratch_parent_avoids_shared_temp(self):
        self.assertIn(str(Path(os.environ["LOCALAPPDATA"]).resolve()).casefold(),
                      archive.scratch_parent().casefold())

    @staticmethod
    def windows_scripts(*names):
        """The PowerShell literals of the named verifier functions, keyed by (function, variable)."""
        source = Path(archive.__file__).read_text(encoding="utf-8")
        return {(function.name, node.targets[0].id): node.value.value
                for function in ast.parse(source).body
                if isinstance(function, ast.FunctionDef) and function.name in names
                for node in function.body
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str) and node.targets[0].id in (
                    "script", "child_script")}

    def test_windows_second_account_child_fits_the_logon_command_line(self):
        scripts = self.windows_scripts("windows_other_account_access")
        control = scripts["windows_other_account_access", "script"]
        # CreateProcessWithLogonW refuses a command line over 1024 characters
        # ("The parameter is incorrect"), so the child script, about 1,500
        # characters before its two paths, cannot travel as -EncodedCommand.
        arguments = ("'-NoProfile -NonInteractive -Command "
                     "\"$s = [Console]::In.ReadToEnd(); & ([scriptblock]::Create($s.Substring($s.IndexOf([char]36))))\"'")
        self.assertIn(f"[Diagnostics.ProcessStartInfo]::new($program, {arguments})", control)
        # With a UTF-8 console code page .NET puts a byte-order mark on the
        # redirected input when the process starts. The child starts at the
        # first dollar sign, so its first statement, the error preference,
        # takes effect whatever the mark decodes to.
        self.assertIn("$s.Substring($s.IndexOf([char]36))", arguments)
        self.assertTrue(scripts["windows_other_account_access", "child_script"].startswith(
            "$ErrorActionPreference = 'Stop'\n"))
        self.assertIn("$process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)", control)
        self.assertNotIn("StandardInput.Write(", control)
        child = scripts["windows_other_account_access", "child_script"]
        self.assertTrue(child.isascii() and control.isascii())
        self.assertNotIn("EncodedCommand", control)
        self.assertLess(len(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ")
                        + len(arguments), 1024)
        # The exit code is read from the process the control started itself.
        self.assertIn("$process = [Diagnostics.Process]::Start($start)", control)
        self.assertIn("switch ($process.ExitCode) {", control)

    @unittest.skipUnless(sys.platform == "win32", "Windows hosted-account scripts")
    def test_windows_second_account_child_reports_through_its_exit_code(self):
        child = self.windows_scripts("windows_other_account_access")[
            "windows_other_account_access", "child_script"]
        root = Path(os.environ["SystemRoot"]) / "System32"
        powershell = root / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        identity = subprocess.run([root / "whoami.exe", "/user", "/fo", "csv", "/nh"],
                                  capture_output=True, text=True, errors="replace",
                                  check=True)
        sid = identity.stdout.strip().rsplit(",", 1)[1].strip('"')
        groups = subprocess.run([root / "whoami.exe", "/groups", "/fo", "csv", "/nh"],
                                capture_output=True, text=True, errors="replace",
                                check=True).stdout
        # An elevated token carries the high mandatory label regardless of
        # the localized status text in `whoami /groups`.
        administrator = "S-1-16-12288" in groups

        def run(target, control, account, mark=b"\xef\xbb\xbf"):
            body = child
            for marker, path in (("__TARGET_B64__", target), ("__CONTROL_B64__", control)):
                body = body.replace(
                    marker, base64.b64encode(str(path).encode("utf-8")).decode("ascii"))
            done = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-Command",
                 "$s = [Console]::In.ReadToEnd(); & ([scriptblock]::Create($s.Substring($s.IndexOf([char]36))))"],
                input=mark + body.replace("__SID__", account).encode("ascii"),
                capture_output=True, timeout=60)
            # A statement that fails prints its error: the control then calls
            # the result inconclusive instead of complete.
            self.assertEqual(done.stdout + done.stderr, b"")
            return done.returncode

        with tempfile.TemporaryDirectory(dir=os.environ["LOCALAPPDATA"]) as directory:
            control = Path(directory) / "cross-account-control"
            control.write_bytes(b"zword cross-account control")
            target = Path(directory) / "target"
            target.write_bytes(b"private bytes")
            self.assertEqual(run(target, control, "S-1-5-21-1-2-3-1001"), 50)
            self.assertEqual(run(target, control, "S-1-5-21-1-2-3-1001", mark=b""), 50)
            if administrator:
                self.assertEqual(run(target, control, sid), 51)
                return
            # This account can read its own file: the child must say so.
            self.assertEqual(run(target, control, sid), 20)
            self.assertEqual(run(target, Path(directory) / "missing-control", sid), 10)
            control.write_bytes(b"other bytes")
            self.assertEqual(run(target, control, sid), 11)
            control.write_bytes(b"zword cross-account control")
            icacls = root / "icacls.exe"
            for denied, expected in (("(RD)", 30), ("(RD,WD)", 0)):
                with self.subTest(denied=denied):
                    done = subprocess.run([icacls, target, "/deny", f"*{sid}:{denied}"],
                                          capture_output=True, text=True,
                                          errors="replace")
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                    self.assertEqual(run(target, control, sid), expected)
            self.assertEqual(target.stat().st_size, len(b"private bytes"))

    @unittest.skipUnless(sys.platform == "win32", "Windows hosted-account scripts")
    def test_windows_hosted_account_scripts_parse_without_execution(self):
        scripts = list(self.windows_scripts(
            "windows_other_account_access", "windows_private_directory_acl",
            "windows_private_acl").values())
        self.assertEqual(len(scripts), 4)
        # A cmdlet that makes PowerShell find and load a module by itself
        # (ConvertTo-Json, ConvertTo-SecureString, Invoke-Expression, the
        # account cmdlets without Import-Module) cost 15 to 33 seconds a call
        # on the hosted Windows runners, most on ARM64. Start-Process returns
        # no exit code with -Credential.
        for script in scripts:
            for cmdlet in ("ConvertTo-Json", "ConvertTo-SecureString", "Invoke-Expression",
                           "Start-Process"):
                self.assertNotIn(cmdlet, script)
        control = self.windows_scripts("windows_other_account_access")[
            "windows_other_account_access", "script"]
        self.assertLess(control.index("Import-Module"), control.index("Get-Command"))
        powershell = (Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell"
                      / "v1.0" / "powershell.exe")
        parser = ("$tokens=$null; $errors=$null; "
                  "[System.Management.Automation.Language.Parser]::ParseInput("
                  "$env:ZWORD_PARSE_SOURCE,[ref]$tokens,[ref]$errors) | Out-Null; "
                  "if($errors.Count){ exit 1 }")
        for script in scripts:
            with self.subTest(script=script[:32]):
                env = os.environ.copy()
                env["ZWORD_PARSE_SOURCE"] = script
                result = subprocess.run([powershell, "-NoProfile", "-NonInteractive",
                                         "-Command", parser], capture_output=True,
                                        text=True, encoding="utf-8", errors="replace",
                                        env=env, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(sys.platform == "win32", "Windows DACL probes")
    def test_windows_acl_probes_read_private_and_shared_dacls(self):
        icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        whoami = Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"
        user = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True,
                              text=True, errors="replace",
                              check=True).stdout.strip().rsplit(",", 1)[1].strip('"')

        def run(*arguments):
            done = subprocess.run([icacls, *arguments], capture_output=True, text=True,
                                  errors="replace")
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

        expected = {"status": "complete", "owner": "current_user", "dacl_protected": True,
                    "ace_count": 3, "inherited_aces": 0,
                    "allow_full_control": ["current_user", "SYSTEM", "Administrators"]}
        with tempfile.TemporaryDirectory(dir=os.environ["LOCALAPPDATA"]) as directory:
            folder = Path(directory) / "private"
            folder.mkdir()
            file = folder / "child"
            file.write_bytes(b"x")
            for path, inherit in ((folder, "(OI)(CI)"), (file, "")):
                run(path, "/setowner", f"*{user}")
                run(path, "/inheritance:r", "/grant:r", f"*{user}:{inherit}(F)",
                    f"*S-1-5-18:{inherit}(F)", f"*S-1-5-32-544:{inherit}(F)")
            self.assertEqual(archive.windows_private_directory_acl(folder), expected)
            self.assertEqual(archive.windows_private_acl(file),
                             dict(expected, fixed_drive=True, persistent_acls=True))
            for path, probe, grant in (
                    (file, archive.windows_private_acl, "*S-1-1-0:(R)"),
                    (folder, archive.windows_private_directory_acl, "*S-1-1-0:(OI)(CI)(R)")):
                with self.subTest(path=path.name, change="shared read"):
                    run(path, "/grant", grant)
                    with self.assertRaisesRegex(ValueError, "DACL differs"):
                        probe(path)
                    run(path, "/remove", "*S-1-1-0")
                    self.assertEqual(probe(path)["status"], "complete")
                with self.subTest(path=path.name, change="modify only"):
                    run(path, "/grant:r", "*S-1-5-32-544:(M)")
                    with self.assertRaisesRegex(ValueError, "DACL differs"):
                        probe(path)

    def test_windows_account_cleanup_is_confirmed_by_the_account_database(self):
        name = "zwsmk0123456789"
        reason = "cleanup could not be confirmed"

        def confirm(lookups, deleted=archive.NERR_SUCCESS):
            with patch.object(archive, "windows_account_lookup", side_effect=lookups) as lookup, \
                 patch.object(archive, "windows_account_delete", return_value=deleted) as delete:
                try:
                    archive.confirm_windows_account_removed(name)
                finally:
                    calls = (lookup.call_count, delete.call_count)
            return calls

        missing, present = archive.NERR_USER_NOT_FOUND, archive.NERR_SUCCESS
        self.assertEqual(confirm([missing]), (1, 0))
        self.assertEqual(confirm([present, missing]), (2, 1))
        for lookups, deleted in (([present, present], present),   # deletion had no effect
                                 ([present, missing], 5),          # deletion was refused
                                 ([5], present),                   # the lookup was refused
                                 ([present, 5], present),
                                 ([OSError("no netapi32")], present)):
            with self.subTest(lookups=lookups, deleted=deleted), \
                 self.assertRaisesRegex(ValueError, reason):
                confirm(lookups, deleted)
        # Only the probe's own generated names are ever looked up or deleted.
        for other in ("Administrator", "zwsmk", "zwsmk012345678g", "zwsmk0123456789 "):
            with self.subTest(name=other), \
                 patch.object(archive, "windows_account_lookup", side_effect=AssertionError), \
                 patch.object(archive, "windows_account_delete", side_effect=AssertionError), \
                 self.assertRaisesRegex(ValueError, reason):
                archive.confirm_windows_account_removed(other)

    @unittest.skipUnless(sys.platform == "win32", "Windows account database")
    def test_windows_account_lookup_tells_missing_from_present(self):
        self.assertEqual(archive.windows_account_lookup("zwsmk" + os.urandom(5).hex()),
                         archive.NERR_USER_NOT_FOUND)
        if os.environ.get("USERDOMAIN", "").casefold() == os.environ["COMPUTERNAME"].casefold():
            self.assertEqual(archive.windows_account_lookup(os.environ["USERNAME"]),
                             archive.NERR_SUCCESS)

    def test_cached_function_directory_is_the_container_directory(self):
        binary_id = "ab" * 32
        container = f"{0x450:016x}-{0x4ac:016x}-{'c' * 64}.zwb"
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "store"
            item = store / "objects" / binary_id[:2] / binary_id
            packs = item / "packs"
            find = archive.windows_cached_function_directory
            # The earlier per-function layout alone no longer witnesses a cached function.
            (item / "functions" / f"{0x450:016x}").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "missing or redirected"):
                find(store, binary_id, 0x450)
            packs.mkdir()
            with self.assertRaisesRegex(ValueError, "does not hold the swept function"):
                find(store, binary_id, 0x450)
            for name, data in ((container, b""),
                               (".stage-" + container, b"x"),
                               (container.upper(), b"x"),
                               (container.removesuffix(".zwb"), b"x"),
                               (f"{0x470:016x}-{0x4ac:016x}-{'c' * 64}.zwb", b"x"),
                               (f"{0x100:016x}-{0x44f:016x}-{'c' * 64}.zwb", b"x")):
                (packs / name).write_bytes(data)
                with self.subTest(name=name), \
                     self.assertRaisesRegex(ValueError, "does not hold the swept function"):
                    find(store, binary_id, 0x450)
                (packs / name).unlink()
            (packs / container).mkdir()
            with self.assertRaisesRegex(ValueError, "does not hold the swept function"):
                find(store, binary_id, 0x450)
            (packs / container).rmdir()
            (packs / container).write_bytes(b"x")
            self.assertEqual(find(store, binary_id, 0x450), packs)
            self.assertEqual(find(store, binary_id, 0x4ac), packs)
            with self.assertRaisesRegex(ValueError, "does not hold the swept function"):
                find(store, binary_id, 0x4ad)

    @unittest.skipUnless(os.name == "posix", "symbolic link control")
    def test_cached_function_directory_rejects_a_redirected_container_directory(self):
        binary_id = "ab" * 32
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "store"
            item = store / "objects" / binary_id[:2] / binary_id
            item.mkdir(parents=True)
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / f"{0x450:016x}-{0x450:016x}-{'c' * 64}.zwb").write_bytes(b"x")
            (item / "packs").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "missing or redirected"):
                archive.windows_cached_function_directory(store, binary_id, 0x450)

    @unittest.skipUnless(sys.platform == "win32", "Windows junction control")
    def test_cached_function_directory_rejects_a_junction(self):
        binary_id = "ab" * 32
        with tempfile.TemporaryDirectory(dir=os.environ["LOCALAPPDATA"]) as directory:
            store = Path(directory) / "store"
            item = store / "objects" / binary_id[:2] / binary_id
            item.mkdir(parents=True)
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / f"{0x450:016x}-{0x450:016x}-{'c' * 64}.zwb").write_bytes(b"x")
            created = subprocess.run(["cmd.exe", "/c", "mklink", "/J", item / "packs", outside],
                                     capture_output=True, text=True, encoding="utf-8",
                                     errors="replace")
            self.assertEqual(created.returncode, 0, created.stderr)
            try:
                with self.assertRaisesRegex(ValueError, "missing or redirected"):
                    archive.windows_cached_function_directory(store, binary_id, 0x450)
            finally:
                (item / "packs").rmdir()

    @unittest.skipUnless(sys.platform == "win32", "Windows hosted-account guard")
    def test_windows_second_account_control_is_inert_off_hosted_runner(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true",
                                     "RUNNER_ENVIRONMENT": "self-hosted",
                                     "RUNNER_OS": "Windows"}), \
             patch.object(archive.subprocess, "run", side_effect=AssertionError(
                 "account mutation was attempted")):
            observed = archive.windows_other_account_access(
                Path("C:/not-used/child"), Path("C:/not-used/output"), Path("C:/not-used/work"))
        self.assertEqual(observed["status"], "unsupported")

    def test_macos_second_account_control_is_inert_off_hosted_runner(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true",
                                     "RUNNER_ENVIRONMENT": "self-hosted",
                                     "RUNNER_OS": "macOS"}), \
             patch.object(archive.subprocess, "run", side_effect=AssertionError(
                 "alternate-account operation was attempted")):
            observed = archive.macos_other_account_access(Path("/not-used"), {})
            patch_observed = archive.macos_patch_other_account_access(
                Path("/not-used"), {}, Path("/not-used"))
        self.assertEqual(observed["status"], "unsupported")
        self.assertEqual(patch_observed["status"], "unsupported")

    @unittest.skipUnless(os.name == "posix", "POSIX file-mode control")
    def test_macos_account_witness_requires_write_and_append_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "generated"
            output.mkdir()
            child = output / "child"
            child.write_bytes(b"private bytes")
            child.chmod(0o600)
            calls = []

            def denied(command, **kwargs):
                calls.append(command)
                if "/usr/bin/id" in command:
                    return SimpleNamespace(returncode=0, stdout=b"_www\n", stderr=b"")
                if "/bin/cat" in command and Path(command[-1]).name == "cross-account-control":
                    return SimpleNamespace(returncode=0, stdout=b"zword cross-account control",
                                           stderr=b"")
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"Permission denied")

            with patch.object(archive.subprocess, "run", side_effect=denied):
                observed = archive.macos_check_file_denial(root, output, child, b"private bytes")
            self.assertEqual(observed["digest_write_open"], "denied")
            self.assertEqual(observed["digest_append_open"], "denied")
            self.assertTrue(any("/bin/dd" in command and "conv=notrunc" in command
                                for command in calls))
            self.assertTrue(any("/bin/sh" in command for command in calls))
            self.assertEqual(child.read_bytes(), b"private bytes")

            def write_allowed(command, **kwargs):
                response = denied(command, **kwargs)
                if "/bin/dd" in command:
                    return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                return response

            with patch.object(archive.subprocess, "run", side_effect=write_allowed):
                with self.assertRaisesRegex(ValueError, "write-data"):
                    archive.macos_check_file_denial(root, output, child, b"private bytes")
            self.assertEqual(child.read_bytes(), b"private bytes")

    def test_authored_archive_has_two_original_entries(self):
        encoded, child = archive.boundary_archive()
        self.assertEqual(encoded.count(b"AA01"), 2)
        self.assertEqual(child, b"zword release boundary")
        self.assertEqual(hashlib.sha256(encoded).hexdigest(),
                         "684aeb26829559e729ba8f02d9c27b73e010b82598e6d4fd50f2a981ef2075af")

    def record(self, status="complete", missing=None, unsupported=None, target=None):
        cases = {name: {"status": "complete"} for name in stage.BOUNDARY_CASES}
        private_file = {"status": "complete", "fixed_drive": True,
                        "persistent_acls": True, "owner": "current_user",
                        "dacl_protected": True, "ace_count": 3,
                        "allow_full_control": ["current_user", "SYSTEM", "Administrators"],
                        "inherited_aces": 0}
        account = {"status": "complete", "same_directory_control_read": "allowed",
                   "digest_read": "denied", "digest_write_open": "denied",
                   "digest_append_open": "denied",
                   "digest_sha256_unchanged": True, "account_attempted": True,
                   "account_removed": True, "account": "_www"}
        cases["generated_output"].update({
            "acl_policy_status": "complete", "reported_digest_matches_file": True,
            "child_sha256": "a" * 64, "unsafe_shared_directory": "rejected",
            "partial_then_complete": "verified", "temporary_data_left": 0,
            "acl_witness": {"child": private_file, "admission_lock": private_file,
                            "child_extended_acl": "absent", "named_mutation_acl": "present",
                            "named_mutation_acl_mode": "0700", "named_mutation_output": "rejected"},
            "other_account_access": account.copy()})
        cases["patch"].update({
            "acl_policy_status": "complete", "output_sha256": "b" * 64,
            "abandoned_preview_reclaimed": True, "original_bytes": "ff4300d1",
            "proposed_bytes": "1f2003d5",
            "acl_witness": {"output": private_file, "unsafe_shared_directory": "rejected",
                            "output_extended_acl": "absent", "named_mutation_acl": "present",
                            "named_mutation_acl_mode": "0700", "named_mutation_output": "rejected"},
            "other_account_access": account.copy()})
        cases["debugger_path"].update({
            "safe_profile_startup": "passed", "trusted_profile_spawn": "passed",
            "unsafe_shared_profile": "rejected", "named_acl_profile": "rejected"})
        if target is not None and "windows" in target:
            private_directory = {key: private_file[key] for key in (
                "status", "owner", "dacl_protected", "ace_count",
                "allow_full_control", "inherited_aces")}
            cases["windows_store_state"] = {
                "status": "complete", "acl_policy_status": "complete",
                "acl_witness": {
                    "store_root": private_directory.copy(),
                    "state_root": private_directory.copy(),
                    "staging_directory": private_directory.copy(),
                    "installation_key": private_file.copy(),
                    "snapshot": private_file.copy(),
                    "managed_result": private_file.copy(),
                },
                "other_account_access": {
                    "installation_key": account.copy(), "snapshot": account.copy(),
                    "managed_result": account.copy()},
                "unsafe_nonempty_staging": "rejected",
                "unsafe_local_cached_read": "refused",
                "received_public_cache": "labelled_unauthenticated",
                "valid_input_control": "imported",
                "original_snapshot_sha256": "c" * 64,
                "managed_sweep": {"format": "wasm", "input_sha256": "d" * 64,
                                  "sweep_id": "e" * 64, "published_result_batches": 1},
                "staging_file_other_account": {
                    "status": "untested", "reason": "transient file removed before second-user probe"},
            }
        if missing is not None:
            del cases[missing]
        if unsupported is not None:
            cases[unsupported]["status"] = "unsupported"
            cases[unsupported]["reason"] = "native ACL unqualified"
            if unsupported in ("generated_output", "patch"):
                cases[unsupported]["other_account_access"] = {
                    "status": "unsupported", "reason": "second account unavailable"}
        return {"boundary_smoke": {"status": status, "cases": cases}}

    def test_complete_requires_all_named_cases(self):
        observed = stage.boundary_status(self.record(), "x86_64-unknown-linux-gnu", True)
        self.assertEqual(observed["status"], "complete")
        self.assertEqual(set(observed["cases"]), stage.BOUNDARY_CASES)
        for name in stage.BOUNDARY_CASES:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "missing or unexpected"):
                stage.boundary_status(self.record(missing=name), "x86_64-unknown-linux-gnu", True)

    def test_windows_store_state_case_is_required_only_on_windows(self):
        target = "x86_64-pc-windows-msvc"
        record = self.record(target=target)
        observed = stage.boundary_status(record, target, True)
        self.assertEqual(set(observed["cases"]),
                         stage.BOUNDARY_CASES | stage.WINDOWS_BOUNDARY_CASES)
        del record["boundary_smoke"]["cases"]["windows_store_state"]
        with self.assertRaisesRegex(ValueError, "missing or unexpected"):
            stage.boundary_status(record, target, True)
        with self.assertRaisesRegex(ValueError, "missing or unexpected"):
            stage.boundary_status(self.record(target=target), "x86_64-unknown-linux-gnu", True)

    def test_windows_store_state_cannot_promote_missing_acl_or_account_proof(self):
        target = "aarch64-pc-windows-msvc"
        for missing in ("store_root", "state_root", "staging_directory",
                        "installation_key", "snapshot", "managed_result"):
            with self.subTest(missing=missing):
                record = self.record(target=target)
                record["boundary_smoke"]["cases"]["windows_store_state"]["acl_witness"].pop(missing)
                with self.assertRaisesRegex(ValueError, "store/state ACL witness"):
                    stage.boundary_status(record, target, True)
        for missing in ("installation_key", "snapshot", "managed_result"):
            with self.subTest(account=missing):
                record = self.record(target=target)
                record["boundary_smoke"]["cases"]["windows_store_state"]["other_account_access"].pop(missing)
                with self.assertRaisesRegex(ValueError, "Windows store/state/managed"):
                    stage.boundary_status(record, target, True)
        record = self.record(target=target)
        record["boundary_smoke"]["cases"]["windows_store_state"]["other_account_access"]["snapshot"].pop("digest_read")
        with self.assertRaisesRegex(ValueError, "second-user read/write denial"):
            stage.boundary_status(record, target, True)
        for name in ("unsafe_nonempty_staging", "unsafe_local_cached_read",
                     "received_public_cache", "valid_input_control", "staging_file_other_account",
                     "managed_sweep"):
            with self.subTest(control=name):
                record = self.record(target=target)
                record["boundary_smoke"]["cases"]["windows_store_state"].pop(name)
                with self.assertRaises(ValueError):
                    stage.boundary_status(record, target, True)
        record = self.record(target=target)
        record["boundary_smoke"]["cases"]["windows_store_state"]["managed_sweep"]["published_result_batches"] = 0
        with self.assertRaisesRegex(ValueError, "managed sweep result witness"):
            stage.boundary_status(record, target, True)
        record = self.record(target=target)
        record["boundary_smoke"]["cases"]["windows_store_state"]["acl_witness"]["managed_result"]["dacl_protected"] = False
        with self.assertRaisesRegex(ValueError, "private Windows store/state DACLs"):
            stage.boundary_status(record, target, True)

    def test_windows_store_state_accepts_trusted_inherited_staging_aces_only(self):
        target = "x86_64-pc-windows-msvc"
        record = self.record(target=target)
        staging = record["boundary_smoke"]["cases"]["windows_store_state"]["acl_witness"]["staging_directory"]
        staging["dacl_protected"] = False
        staging["inherited_aces"] = 3
        self.assertEqual(stage.boundary_status(record, target, True)["status"], "complete")
        staging["inherited_aces"] = 1
        with self.assertRaisesRegex(ValueError, "private Windows store/state DACLs"):
            stage.boundary_status(record, target, True)

    def test_windows_store_state_without_a_second_account_stays_partial(self):
        target = "x86_64-pc-windows-msvc"
        record = self.record(status="partial", target=target,
                             unsupported="windows_store_state")
        case = record["boundary_smoke"]["cases"]["windows_store_state"]
        case["other_account_access"]["snapshot"] = {
            "status": "unsupported", "reason": "second account unavailable"}
        observed = stage.boundary_status(record, target, True)
        self.assertEqual(observed["status"], "partial")
        with self.assertRaisesRegex(ValueError, "partial or unevaluated"):
            stage.require_stageable_boundary(observed, target, False)
        case["status"] = "complete"
        record["boundary_smoke"]["status"] = "complete"
        with self.assertRaisesRegex(ValueError, "promotes incomplete Windows store/state"):
            stage.boundary_status(record, target, True)

    def test_unsupported_is_partial_with_a_reason(self):
        observed = stage.boundary_status(
            self.record(status="partial", unsupported="generated_output",
                        target="x86_64-pc-windows-msvc"),
            "x86_64-pc-windows-msvc", True)
        self.assertEqual(observed["status"], "partial")
        self.assertEqual(observed["cases"]["generated_output"]["reason"],
                         "native ACL unqualified")
        with self.assertRaisesRegex(ValueError, "contradicts"):
            stage.boundary_status(self.record(unsupported="generated_output",
                                              target="x86_64-pc-windows-msvc"),
                                  "x86_64-pc-windows-msvc", True)
        bad = self.record(status="partial", unsupported="generated_output",
                          target="x86_64-pc-windows-msvc")
        bad["boundary_smoke"]["cases"]["generated_output"].pop("reason")
        with self.assertRaisesRegex(ValueError, "lacks the reason"):
            stage.boundary_status(bad, "x86_64-pc-windows-msvc", True)

    def test_acl_policy_witness_cannot_promote_missing_second_account(self):
        record = self.record(status="partial", unsupported="generated_output",
                             target="x86_64-pc-windows-msvc")
        generated = record["boundary_smoke"]["cases"]["generated_output"]
        generated["acl_policy_status"] = "complete"
        generated["other_account_access"] = {
            "status": "unsupported", "reason": "a separate account was not exercised"}
        observed = stage.boundary_status(record, "x86_64-pc-windows-msvc", True)
        self.assertEqual(observed["status"], "partial")
        self.assertEqual(observed["cases"]["generated_output"]["acl_policy_status"], "complete")
        with self.assertRaisesRegex(ValueError, "partial or unevaluated"):
            stage.require_stageable_boundary(observed, "x86_64-pc-windows-msvc", False)
        generated["status"] = "complete"
        record["boundary_smoke"]["status"] = "complete"
        with self.assertRaisesRegex(ValueError, "promotes an unqualified other-account"):
            stage.boundary_status(record, "x86_64-pc-windows-msvc", True)

    def test_native_acl_facets_cannot_be_omitted(self):
        for target in stage.NATIVE_ACL_TARGETS:
            for name in ("generated_output", "patch"):
                with self.subTest(target=target, case=name):
                    record = self.record(target=target)
                    case = record["boundary_smoke"]["cases"][name]
                    case.pop("acl_policy_status")
                    case.pop("other_account_access")
                    with self.assertRaisesRegex(ValueError, f"lacks mandatory {name.replace('_', '-')} ACL facets"):
                        stage.boundary_status(record, target, True)

    def test_native_complete_acl_witness_cannot_be_sparse(self):
        for target in stage.NATIVE_ACL_TARGETS:
            for name in ("generated_output", "patch"):
                with self.subTest(target=target, case=name, witness="other_account"):
                    record = self.record(target=target)
                    account = record["boundary_smoke"]["cases"][name]["other_account_access"]
                    account.pop("same_directory_control_read")
                    with self.assertRaisesRegex(ValueError, "lacks the other-account"):
                        stage.boundary_status(record, target, True)
                with self.subTest(target=target, case=name, witness="acl_policy"):
                    record = self.record(target=target)
                    record["boundary_smoke"]["cases"][name]["acl_witness"] = {}
                    with self.assertRaisesRegex(ValueError, "lacks the .*ACL|lacks the named-ACL"):
                        stage.boundary_status(record, target, True)
                with self.subTest(target=target, case=name, witness="recovery"):
                    record = self.record(target=target)
                    case = record["boundary_smoke"]["cases"][name]
                    case.pop("partial_then_complete" if name == "generated_output"
                             else "abandoned_preview_reclaimed")
                    with self.assertRaisesRegex(ValueError, "lacks .* byte identity"):
                        stage.boundary_status(record, target, True)
        for target in ("x86_64-apple-darwin", "aarch64-apple-darwin"):
            for name in ("generated_output", "patch"):
                with self.subTest(target=target, case=name, witness="append_data"):
                    record = self.record()
                    record["boundary_smoke"]["cases"][name]["other_account_access"].pop(
                        "digest_append_open")
                    with self.assertRaisesRegex(ValueError, "append denial"):
                        stage.boundary_status(record, target, True)

    def test_native_debugger_controls_cannot_be_omitted(self):
        for target in stage.NATIVE_ACL_TARGETS:
            with self.subTest(target=target):
                record = self.record(target=target)
                record["boundary_smoke"]["cases"]["debugger_path"].pop("trusted_profile_spawn")
                with self.assertRaisesRegex(ValueError, "promotes incomplete debugger path controls"):
                    stage.boundary_status(record, target, True)
        for target in ("x86_64-apple-darwin", "aarch64-apple-darwin"):
            with self.subTest(target=target, control="named_acl_profile"):
                record = self.record(target=target)
                record["boundary_smoke"]["cases"]["debugger_path"].pop("named_acl_profile")
                with self.assertRaisesRegex(ValueError, "promotes incomplete debugger path controls"):
                    stage.boundary_status(record, target, True)

    def test_required_missing_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "lacks boundary"):
            stage.boundary_status({}, "aarch64-apple-darwin", True)
        self.assertEqual(stage.boundary_status({}, "aarch64-apple-darwin", False)["status"],
                         "not_evaluated")

    def test_partial_cannot_enter_public_ready_stage(self):
        partial = stage.boundary_status(
            self.record(status="partial", unsupported="debugger_path"),
            "aarch64-apple-darwin", True)
        with self.assertRaisesRegex(ValueError, "partial or unevaluated"):
            stage.require_stageable_boundary(partial, "aarch64-apple-darwin", False)
        stage.require_stageable_boundary(partial, "aarch64-apple-darwin", True)
        stage.require_stageable_boundary(
            stage.boundary_status(self.record(), "x86_64-unknown-linux-gnu", True),
            "x86_64-unknown-linux-gnu", False)

    def staged_inputs(self, root, *, unsupported=None, missing=None):
        builds, qualification, output = (root / name for name in
                                         ("builds", "qualification", "staged"))
        builds.mkdir()
        qualification.mkdir()
        revision = "a" * 40
        tag = "v0.1.0-test"
        for target, extension in stage.TARGETS.items():
            archive_name = f"zword-{tag}-{target}.{extension}"
            archive_path = builds / archive_name
            archive_path.write_bytes(target.encode("utf-8"))
            checksum = stage.digest(archive_path)
            (builds / f"{archive_name}.sha256").write_text(
                f"{checksum}  {archive_name}\n", encoding="utf-8")
            boundary = self.record(
                status="partial" if unsupported == target else "complete",
                unsupported="generated_output" if unsupported == target else None,
                missing="patch" if missing == target else None,
                target=target,
            )["boundary_smoke"]
            record = {"target": target, "archive_name": archive_name,
                      "expected_source_revision": revision, "reported_build_commit": revision,
                      "archive_sha256": checksum, "member_checksums_verified": True,
                      "packaged_guides_verified": True, "packaged_guide_links_verified": True,
                      "packaged_licenses": {}, "offline_replay": {"published_rows": 1},
                      "interruption_replay": {"resumed_processed": 1},
                      "boundary_smoke": boundary}
            encoded = json.dumps(record, sort_keys=True)
            (builds / f"verification-{target}.json").write_text(encoded, encoding="utf-8")
            (qualification / f"qualification-{target}.json").write_text(encoded,
                                                                          encoding="utf-8")
        return SimpleNamespace(tag=tag, source_revision=revision, builds=builds,
                               qualification=qualification, output=output, require_upgrade=False,
                               require_arm64e_coverage=False, require_linux_glibc_floor=False,
                               require_linux_runtime_floor=False, baseline_run_id=None,
                               require_boundary_smoke=True, allow_partial_boundary_smoke=False)

    def test_stage_labels_complete_and_partial_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.staged_inputs(Path(directory))
            stage.stage(args)
            status = json.loads((args.output / "qualification-status.json").read_text())
            self.assertEqual(status["qualification_status"], "complete")
            self.assertEqual(status["qualification_scope"], "packaged_boundary_smoke")
            self.assertEqual(status["release_readiness"], "not_assessed")
            self.assertIn("qualification-status.json", (args.output / "SHA256SUMS").read_text())

        with tempfile.TemporaryDirectory() as directory:
            args = self.staged_inputs(Path(directory), unsupported="x86_64-pc-windows-msvc")
            with self.assertRaisesRegex(ValueError, "partial or unevaluated"):
                stage.stage(args)
            self.assertFalse(args.output.exists())
            args.allow_partial_boundary_smoke = True
            stage.stage(args)
            status = json.loads((args.output / "qualification-status.json").read_text())
            self.assertEqual(status["qualification_status"], "partial")
            self.assertEqual(status["targets"]["x86_64-pc-windows-msvc"]["cases"]
                             ["generated_output"]["status"], "unsupported")

    def test_stage_rejects_missing_case_even_for_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.staged_inputs(Path(directory), missing="aarch64-apple-darwin")
            args.allow_partial_boundary_smoke = True
            with self.assertRaisesRegex(ValueError, "missing or unexpected"):
                stage.stage(args)
            self.assertFalse(args.output.exists())

    def test_clean_qualifier_repeats_a_build_receipts_boundary_smoke(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive_path = root / "archive.tar.gz"
            archive_path.write_bytes(b"diagnostic")
            notice = root / "THIRD-PARTY-NOTICES.txt"
            notice.write_text("notice", encoding="utf-8")
            output = root / "qualification"
            output.mkdir()
            receipt = {"expected_source_revision": "a" * 40,
                       "archive_sha256": stage.digest(archive_path),
                       "boundary_smoke": self.record()["boundary_smoke"],
                       "hosted_account_smoke_requested": True}
            observed_args = []

            def fake_verifier(name, *arguments):
                observed_args.extend(arguments)
                return receipt

            args = SimpleNamespace(archive=archive_path, receipt=root / "verification.json",
                                   target="x86_64-unknown-linux-gnu", source_revision="a" * 40,
                                   output=output, baseline_directory=root / "no-baseline",
                                   baseline_run_id=None, expected_third_party_notices=notice,
                                   require_arm64e_coverage=False,
                                   require_linux_glibc_floor=False,
                                   require_boundary_smoke=False,
                                   allow_hosted_account_smoke=True)
            with patch.object(qualify, "verified_receipt", return_value=receipt), \
                 patch.object(qualify, "run_verifier", side_effect=fake_verifier):
                qualify.qualify(args)
            self.assertIn("--require-boundary-smoke", observed_args)
            self.assertIn("--allow-hosted-account-smoke", observed_args)
            args.allow_hosted_account_smoke = False
            with patch.object(qualify, "verified_receipt", return_value=receipt), \
                 patch.object(qualify, "run_verifier", side_effect=AssertionError(
                     "a receipt triggered account mutation without qualifier opt-in")):
                with self.assertRaisesRegex(ValueError, "matching explicit qualifier opt-in"):
                    qualify.qualify(args)

    def test_upgrade_receipt_records_the_versioned_store_contract(self):
        # A release never resumes another release's sweep: the receipt
        # records the earlier sweep answered unsupported and a sweep of the
        # new release finished beside it, not resumed rows.
        target = "x86_64-unknown-linux-gnu"
        build_record = {"offline_replay": {"fixture_sha256": "f" * 64}}
        receipt = {
            "target": target, "new_revision": "b" * 40, "new_archive_sha256": "c" * 64,
            "old_revision": "d" * 40, "old_archive_sha256": "e" * 64,
            "old_version": "0.2.0", "new_version": "0.2.1",
            "fixture_sha256": "f" * 64, "sweep_id": "1" * 64, "new_sweep_id": "2" * 64,
            "previous_graph_and_pseudocode_sha256": "3" * 64,
            "preserved_rows": 1, "unchanged_store_files": 9, "new_sweep_rows": 3,
            "snapshot_count_removed": 1,
            "unsupported_sweep_tools": ["sweep_progress", "run_sweep_slice"],
            "earlier_graph_pin": "unsupported", "earlier_decompilation_pin": "served_as_stored",
        }

        def load(result):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / f"upgrade-{target}.json"
                path.write_text(json.dumps(result), encoding="utf-8")
                return stage.load_upgrade(path, target, "b" * 40, "c" * 64, build_record, None)

        self.assertEqual(load(receipt), "d" * 40)
        resumed = {key: value for key, value in receipt.items()
                   if key not in ("new_sweep_id", "new_sweep_rows")}
        resumed["resumed_rows"] = 2
        for broken in (
            resumed,
            dict(receipt, old_version="0.2.1"),
            dict(receipt, new_sweep_id="1" * 64),
            dict(receipt, earlier_graph_pin="served_as_stored"),
            dict(receipt, unchanged_store_files=0),
        ):
            with self.assertRaises(ValueError):
                load(broken)


if __name__ == "__main__":
    unittest.main()
