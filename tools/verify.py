"""Run the Windows publication gates and check source-bound receipts at push time."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PROGRAMS = ("cargo", "rustc", "clippy-driver", "pwsh", "python")
GATES = ("cargo-policy", "semantic-controls", "clippy", "tests")
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
TEST_RESULT = re.compile(rb"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored")
_DB = "sql" + "ite"
MANIFEST = re.compile("|".join((_DB, "ru" + _DB, "lib" + _DB + "3", "sql" + "x", _DB + "-sys")), re.IGNORECASE)
HOOK_MARKER = b"# membus-scratchpads verification adapter"


def run(*command, **options):
    return subprocess.run(
        command, cwd=ROOT, check=True,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, **options,
    )


def git(*args):
    return run("git", *args, stdout=subprocess.PIPE).stdout


def git_id(*args):
    return git(*args).decode("ascii").strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scratch():
    name = os.environ.get("EVAL_LAUNCHER_SCRATCH")
    if not name:
        raise ValueError("Set EVAL_LAUNCHER_SCRATCH to a private verification directory")
    path = Path(name).resolve(strict=True)
    if not path.is_dir() or path.is_relative_to(ROOT):
        raise ValueError("Verification scratch must be a directory outside the checkout")
    return path


def source(staged):
    head = git_id("rev-parse", "HEAD")
    if staged:
        run("git", "diff", "--quiet", "--")
        if git("ls-files", "--others", "--exclude-standard", "-z"):
            raise ValueError("Stage the entire candidate before running verification")
        return head, git_id("write-tree")
    if git("status", "--porcelain=v1", "-z", "--untracked-files=all"):
        raise ValueError("Verification requires a clean checkout")
    return head, git_id("rev-parse", "HEAD^{tree}")


def check_cargo_policy():
    manifests = []
    failures = []

    def scan_error(error):
        raise error

    for directory, children, files in os.walk(ROOT, onerror=scan_error):
        children[:] = [name for name in children if name.casefold() not in (".git", "target")]
        for name in files:
            if name.casefold() not in ("cargo.toml", "cargo.lock"):
                continue
            path = Path(directory, name)
            manifests.append(path.relative_to(ROOT).as_posix())
            for line_number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
                if MANIFEST.search(line):
                    failures.append(f"{path.relative_to(ROOT)}:{line_number}: {line}")
    if not manifests or failures:
        raise ValueError("\n".join(failures) or "No Cargo.toml or Cargo.lock files found")
    print(f"Zero embedded-database check passed across {len(manifests)} Cargo manifests and lockfiles")
    return sorted(manifests)


def read_tools():
    tools = {}
    for name in PROGRAMS:
        if name == "python":
            path = sys.executable
            version = platform.python_version()
        elif name == "pwsh":
            path = shutil.which(name)
            if not path:
                raise ValueError("PowerShell 7 (pwsh) is required")
            version = run(path, "--version", stdout=subprocess.PIPE).stdout.decode().strip()
        else:
            path = run("rustup", "which", name, stdout=subprocess.PIPE).stdout.decode().strip()
            version = run(path, "--version", stdout=subprocess.PIPE).stdout.decode().strip()
        tools[name] = {"version": version, "sha256": digest(Path(path).read_bytes())}
    return tools


def logged(output, name, command, env):
    path = output / f"{name}.log"
    print(f"Running {' '.join(command)}", flush=True)
    with path.open("wb") as stream:
        try:
            run(*command, env=env, stdout=stream, stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError:
            print(f"{name} failed. Log saved at {path}", file=sys.stderr)
            raise
    return path.read_bytes()


def write_receipt(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def verify(staged):
    if platform.system() != "Windows":
        raise ValueError("The Windows gates require a native Windows checkout")
    head, tree = source(staged)
    directory = scratch()
    receipt_path = directory / (
        f"verification-staged-{tree}.json" if staged else f"verification-{head}.json"
    )
    receipt_path.unlink(missing_ok=True)
    output = Path(tempfile.mkdtemp(prefix="verify-", dir=directory))
    env = dict(os.environ, TEMP=str(output), TMP=str(output), TMPDIR=str(output))
    jobs = env.get("CARGO_BUILD_JOBS", "8")
    tools = read_tools()
    manifests = check_cargo_policy()
    commands = (
        ("semantic-controls", ("pwsh", "-NoProfile", "-NonInteractive", "-File",
                               "tools/check-semantic-controls.ps1")),
        ("clippy", ("cargo", "clippy", "--locked", "--all-targets", "-j", jobs, "--", "-D", "warnings")),
        ("tests", ("cargo", "test", "--locked", "--no-fail-fast", "-j", jobs)),
    )
    checks = {"cargo-policy": {"exit": 0, "manifests": manifests}}
    for name, command in commands:
        log = logged(output, name, command, env)
        checks[name] = {"command": command, "exit": 0, "log_sha256": digest(log)}
    counts = {"passed": 0, "failed": 0, "ignored": 0}
    for passed, failed, ignored in TEST_RESULT.findall(log):
        counts["passed"] += int(passed)
        counts["failed"] += int(failed)
        counts["ignored"] += int(ignored)
    if counts["passed"] < 1 or counts["failed"]:
        raise ValueError("Cargo did not report a successful test suite")
    if source(staged) != (head, tree):
        raise ValueError("Candidate moved during verification")
    write_receipt(receipt_path, {
        "format": 1, "source": None if staged else head, "staging_base": head if staged else None,
        "tree": tree, "os": platform.system(), "arch": platform.machine(),
        "cargo_lock_sha256": digest(git("cat-file", "blob", f"{tree}:Cargo.lock")),
        "tools": tools, "checks": checks, "tests": counts, "exit": 0, "logs": output.name,
    })
    print(f"{counts['passed']} tests passed, {counts['ignored']} ignored. Receipt saved at {receipt_path}")


def require_receipt(data, tree, lock):
    if (data["format"] != 1 or data["os"] != "Windows" or data["arch"] != platform.machine()
            or data["tree"] != tree or data["cargo_lock_sha256"] != lock or data["exit"] != 0
            or set(data["checks"]) != set(GATES)
            or any(type(gate["exit"]) is not int or gate["exit"] != 0 for gate in data["checks"].values())
            or set(data["tools"]) != set(PROGRAMS)
            or any(not tool["version"] or not re.fullmatch(r"[0-9a-f]{64}", tool["sha256"])
                   for tool in data["tools"].values())
            or type(data["tests"]["passed"]) is not int or data["tests"]["passed"] < 1
            or data["tests"]["failed"] != 0):
        raise ValueError("Invalid or unsuccessful Windows verification receipt")


def bind_staged():
    head, tree = source(False)
    directory = scratch()
    data = json.loads((directory / f"verification-staged-{tree}.json").read_bytes())
    lock = digest(git("cat-file", "blob", f"{tree}:Cargo.lock"))
    require_receipt(data, tree, lock)
    if data["source"] is not None or git_id("rev-parse", "HEAD^") != data["staging_base"]:
        raise ValueError("The staged receipt does not match this commit's parent")
    data["source"] = head
    write_receipt(directory / f"verification-{head}.json", data)
    print(f"Bound the tested whole tree {tree} to commit {head}")


def outgoing_commits(lines):
    for line in lines:
        ref, candidate, remote_ref, previous = line.decode("utf-8").split()
        if not OID.fullmatch(candidate) or not OID.fullmatch(previous) or len(candidate) != len(previous):
            raise ValueError(f"Invalid pre-push object tuple for {ref} to {remote_ref}")
        if set(candidate) != {"0"}:
            yield candidate


def check_push():
    commits = dict.fromkeys(outgoing_commits(sys.stdin.buffer))
    if not commits:
        return
    source(False)
    directory = scratch()
    for candidate in commits:
        tree = git_id("rev-parse", "--verify", f"{candidate}^{{commit}}^{{tree}}")
        lock = digest(git("cat-file", "blob", f"{tree}:Cargo.lock"))
        path = directory / f"verification-{candidate}.json"
        try:
            data = json.loads(path.read_bytes())
            if data["source"] != candidate:
                raise ValueError("Receipt belongs to a different source")
            require_receipt(data, tree, lock)
        except (OSError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{candidate} needs a valid Windows verification receipt ({error})") from error
        print(f"Verified Windows receipt for {candidate}")


def install_hook():
    git_dir = Path(git_id("rev-parse", "--absolute-git-dir")).resolve()
    hook = (ROOT / os.fsdecode(git("rev-parse", "--git-path", "hooks/pre-push").strip())).resolve()
    if hook.parent != git_dir / "hooks":
        raise ValueError("Install in this checkout's Git hooks directory")
    prior = hook.with_name("pre-push.before-scratchpads")
    original = hook.read_bytes()
    wrapper = (ROOT / "tools/pre-push.sh").read_bytes().replace(b"\r\n", b"\n")
    if HOOK_MARKER in original.splitlines():
        if not prior.is_file():
            raise ValueError("The composed hook is missing its original pre-push hook")
        if original == wrapper:
            return
    else:
        if prior.exists() and prior.read_bytes() != original:
            raise ValueError("An earlier pre-push backup already exists with different bytes")
        if not prior.exists():
            shutil.copy2(hook, prior)
    with tempfile.NamedTemporaryFile(dir=scratch(), delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(wrapper)
            stream.close()
            temporary.chmod(stat.S_IMODE(hook.stat().st_mode) | stat.S_IXUSR)
            temporary.replace(hook)
        finally:
            temporary.unlink(missing_ok=True)
    print("Installed the verification adapter with the original pre-push hook preserved")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify").add_argument("--staged", action="store_true")
    commands.add_parser("bind-staged")
    commands.add_parser("check-push")
    commands.add_parser("install-hook")
    args = parser.parse_args()
    try:
        if args.command == "verify":
            verify(args.staged)
        else:
            {"bind-staged": bind_staged, "check-push": check_push, "install-hook": install_hook}[args.command]()
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
