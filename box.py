#!/usr/bin/env python3
"""box - universal per-project sandbox for LLM agents (or any program).

Filesystem: system read-only (/nix, /etc, ...); /home is a tmpfs with a
persistent per-profile home bind-mounted at its real path and used as $HOME;
host PATH entries not already covered by a system mount are bind-mounted
read-only at the same path; the cwd bind-mounted read-write at its real path.
TMPDIR is a per-profile host dir bound at the same path, so temp paths printed
inside the sandbox also work on the host.

Network: own netns via pasta (user-mode NAT); nftables drops RFC1918,
link-local, CGNAT and ULA, so only the internet is reachable; the host
loopback is unreachable but the sandbox has its own.

Config: walks up for a .box.toml naming the profile and declaring env and
mounts; errors if none found unless --tmp (throwaway home) or --profile
(named profile); both ignore .box.toml.
"""

import argparse
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from pathlib import Path


# host /etc entries exposed read-only; /etc is otherwise a fresh tmpfs
ETC_ENTRIES = [
    # passwd/group are synthesized (see identity_files), not taken from the host
    "hosts", "nsswitch.conf",       # name resolution configuration
    "services", "protocols",        # network name databases (iana-etc)
    "ssl",                          # CA certificates as configured on the host
    "nix",                          # nix.conf and flake registry for the daemon client
    "profiles",                     # NixOS per-user package profiles
    "localtime", "machine-id", "os-release",
    "terminfo",                     # terminal descriptions, if present
    # NixOS: /etc/static backs the symlinks above (resolves into /nix/store)
    "static",
]

# ioctl to open the user namespace owning a namespace fd (linux/nsfs.h)
NS_GET_USERNS = 0xb701

# must match policy.nft and resolv.conf
GUEST_ADDR = "10.64.0.2"
GUEST_GW = "10.64.0.1"
GUEST_DNS = "10.64.0.3"
GUEST_MASK = "24"

ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# name presented for the caller's uid/gid inside the sandbox; only the names
# are synthetic, the ids stay the caller's (see identity_files)
BOX_USER = "user"

# tmpfs mounts forming the ephemeral skeleton. All but WRITABLE_TMPFS are
# remounted read-only once the rest of the tree is in place (build_bwrap_args),
# so a skeleton path is writable only by explicit opt-in -- fail closed: a new
# tmpfs added here is frozen unless it is also listed as writable.
TMPFS_DIRS = ("/tmp", "/run", "/home", "/root", "/etc")
WRITABLE_TMPFS = frozenset({"/tmp", "/run"})

# PATH dirs under these are already inside the sandbox via the wholesale
# system mounts in build_bwrap_args, so they need no per-dir bind. Keep this
# list in sync with those mounts.
COVERED_PREFIXES = ("/nix/", "/run/current-system/", "/etc/profiles/",
                    "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="box",
        description="Runs a command (default: your shell) in a sandbox scoped to the\n"
                    "current working directory and a per-profile persistent home.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--init", metavar="NAME",
                        help="write a .box.toml with profile NAME into the current "
                             "directory, then exit")
    parser.add_argument("--tmp", action="store_true",
                        help="use a throwaway profile: a fresh home that is deleted on "
                             "exit; any .box.toml (profile, env, mount) is ignored")
    parser.add_argument("--profile", metavar="NAME",
                        help="use the profile NAME; any .box.toml (profile, env, mount) "
                             "is ignored")
    parser.add_argument("command", nargs=argparse.REMAINDER, metavar="command",
                        help="command to run in the sandbox (default: your shell)")
    args = parser.parse_args()

    if args.tmp and args.profile:
        parser.error("--tmp and --profile are mutually exclusive")

    # REMAINDER keeps a leading -- and swallows unknown options; fix both
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if args.command and args.command[0].startswith("-"):
        parser.error(f"unknown option: {args.command[0]} "
                     "(use -- to separate the command)")

    try:
        if args.init is not None:
            do_init(args)
            return 0
        return run(args)
    except BoxError as e:
        print(f"box: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130 # SIGINT


def do_init(args: argparse.Namespace) -> None:
    if args.command:
        raise BoxError("--init does not take a command")
    if args.tmp:
        raise BoxError("--init and --tmp are mutually exclusive")
    if args.profile:
        raise BoxError("--init and --profile are mutually exclusive")
    profile = args.init
    if not PROFILE_NAME.match(profile):
        raise BoxError(f"invalid profile name: '{profile}'")
    if os.path.lexists(".box.toml"):
        raise BoxError(f".box.toml already exists in {os.getcwd()}")
    template = (share_dir() / "box.toml").read_text()
    Path(".box.toml").write_text(template.replace("@PROFILE@", profile))
    print(f"box: wrote {os.getcwd()}/.box.toml with profile '{profile}'")


def run(args: argparse.Namespace) -> int:
    home = os.environ.get("HOME")
    if not home:
        raise BoxError("HOME is not set")
    pwd_real = os.getcwd()
    cmd = args.command or [os.environ.get("SHELL", "bash")]

    if args.tmp:
        # throwaway profile: .box.toml ignored, home deleted on exit
        cfg = None
        profile = "tmp." + secrets.token_hex(6)
    elif args.profile:
        # explicit profile: .box.toml ignored, home persists as usual
        cfg = None
        profile = args.profile
        if not PROFILE_NAME.match(profile):
            raise BoxError(f"invalid profile name: '{profile}'")
    else:
        box_file = find_box_file(Path(pwd_real))
        if box_file is None:
            raise BoxError(
                f"no .box.toml found between {pwd_real} and /.\n"
                "Create one with 'box --init' in the project root or any parent,\n"
                "run with --profile NAME to pick a profile directly,\n"
                "or run with --tmp for the scratch profile.")
        cfg = Config(box_file)
        profile = cfg.profile
        if not PROFILE_NAME.match(profile):
            raise BoxError(f"invalid profile name: '{profile}'")

    data_dir = os.environ.get("BOX_DATA_DIR") or os.path.join(
        os.environ.get("XDG_DATA_HOME") or f"{home}/.local/share", "box")

    # may re-expose the real home if the cwd contains it
    confirm_cwd(pwd_real, data_dir)

    scratch = Path(tempfile.mkdtemp(prefix="box.", dir=os.environ.get("XDG_RUNTIME_DIR", "/tmp")))
    tmp_dir = None
    try:
        tmp_dir = shared_tmp_dir(profile)
        if args.tmp:
            profile_home = scratch / "home"
        else:
            profile_home = Path(data_dir) / "profiles" / profile / "home"
        profile_home.mkdir(parents=True, exist_ok=True)

        # silence zsh startup wizard
        (profile_home / ".zshrc").touch()

        # entry.sh (at the stable /run/box path) plus the net-ready/net-failed flags
        sbox = scratch / "sandbox"
        sbox.mkdir()
        shutil.copy(share_dir() / "entry.sh", sbox / "entry.sh")
        (sbox / "entry.sh").chmod(0o755)

        # synthesized /etc/passwd and /etc/group (bound in build_bwrap_args)
        passwd, group = identity_files(os.path.realpath(profile_home))
        (sbox / "passwd").write_text(passwd)
        (sbox / "group").write_text(group)

        bwrap = build_bwrap_args(profile, profile_home, pwd_real, sbox, cfg, tmp_dir)

        # fail cleanly before opening fds that Popen would otherwise leak
        if shutil.which(bwrap[0]) is None:
            raise BoxError(f"{bwrap[0]} not found on PATH")

        info_r, info_w = os.pipe()

        # Pass options on a memfd, not argv, so bwrap's ps entry doesn't leak
        # the --setenv secrets. --info-fd rides along; net_setup reads the pid from it.
        opts = [*bwrap[1:], "--info-fd", str(info_w)]
        args_fd = os.memfd_create("box-args")
        os.write(args_fd, b"\0".join(a.encode() for a in opts))
        os.lseek(args_fd, 0, os.SEEK_SET)

        # bwrap is PID 1, so its env is world-readable via /proc/1/environ; give
        # it only PATH (the child's env comes from --setenv) to avoid leaking secrets
        proc = subprocess.Popen(
            [bwrap[0], "--args", str(args_fd), "--", "/run/box/entry.sh", *cmd],
            env={"PATH": os.environ.get("PATH", "")},
            pass_fds=(info_w, args_fd))
        os.close(info_w)
        os.close(args_fd)
        threading.Thread(target=net_setup, args=(info_r, sbox),
                         daemon=True).start()

        while True:
            try:
                status = proc.wait()
                break
            except KeyboardInterrupt:
                # SIGINT already hit the whole group; wait for the sandbox to exit
                continue
        return 128 - status if status < 0 else status
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        if args.tmp and tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)


def shared_tmp_dir(profile: str) -> Path:
    """Host dir used as the sandbox's TMPDIR, shared by sessions of a profile.
    Without XDG_RUNTIME_DIR it lives under the world-writable /tmp, where
    another user could pre-create the predictable parent, so the parent must
    be a real directory owned by the caller and closed to group and other."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        parent = Path(runtime) / "box" / "tmp"
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    else:
        parent = Path(f"/tmp/box-{os.getuid()}")
        try:
            parent.mkdir(mode=0o700)
        except FileExistsError:
            pass
        st = os.lstat(parent)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() \
                or st.st_mode & 0o077:
            raise BoxError(f"{parent} is not a private directory owned by you; "
                           "remove it or set XDG_RUNTIME_DIR")
    tmp_dir = parent / profile
    tmp_dir.mkdir(mode=0o700, exist_ok=True)
    return tmp_dir


def find_box_file(start: Path) -> Path | None:
    for d in [start, *start.parents]:
        f = d / ".box.toml"
        if f.is_file():
            return f
    return None


class Config:
    def __init__(self, path: Path):
        self.path = path
        with open(path, "rb") as f:
            try:
                data = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                raise BoxError(f"invalid TOML in {path}: {e}")

        self.profile = data.get("profile")
        if not isinstance(self.profile, str) or not self.profile:
            raise BoxError(f'{path} does not set a profile name (profile = "...")')

        env = data.get("env") or {}
        if not isinstance(env, dict):
            raise BoxError(f"[env] in {path} must be a table")
        self.env_literal: dict[str, str] = {}
        self.env_pass: list[str] = []
        for name, value in env.items():
            if not ENV_NAME.match(name):
                raise BoxError(f"invalid variable name in [env] of {path}: '{name}'")
            # "literal", number, or {passthrough = bool}; reject bare bool
            # (bool checked before int since it subclasses int)
            if isinstance(value, dict) and set(value) == {"passthrough"} \
                    and isinstance(value["passthrough"], bool):
                if value["passthrough"]:
                    self.env_pass.append(name)
            elif not isinstance(value, bool) and isinstance(value, (str, int, float)):
                self.env_literal[name] = str(value)
            else:
                raise BoxError(
                    f"[env] in {path}: invalid value for: {name}\n"
                    'Use VAR = "literal" or VAR.passthrough = true.')

        mounts = data.get("mount") or {}
        if not isinstance(mounts, dict):
            raise BoxError(f"[mount] in {path} must be a table")
        self.mounts_ro = self._read_mounts(mounts, "ro")
        self.mounts_rw = self._read_mounts(mounts, "rw")

    def _read_mounts(self, mounts: dict, table: str) -> list[tuple[str, str]]:
        """(host, sandbox) pairs. Key is the sandbox path, value the host path;
        true means same path on both sides, false disables the entry. The host
        path comes back expanded; the sandbox path stays raw, because its ~
        is the profile home, which is only known in build_bwrap_args."""
        box_dir = self.path.parent
        table_data = mounts.get(table) or {}
        if not isinstance(table_data, dict):
            raise BoxError(f"[mount.{table}] in {self.path} must be a table")
        out = []
        for sandbox, host in table_data.items():
            if host is True:
                host = sandbox
            elif host is False:
                continue
            elif not isinstance(host, str):
                raise BoxError(
                    f"[mount.{table}] in {self.path}: invalid value for: {sandbox}\n"
                    'Use "SANDBOX_PATH" = "HOST_PATH" or "PATH" = true '
                    "for the same path on both sides.")
            out.append((expand_path(host, box_dir, os.environ["HOME"]), sandbox))
        return out


def expand_path(p: str, box_dir: Path, home: str) -> str:
    """~/ is home; relative paths resolve against the .box.toml dir."""
    if p == "~":
        return home
    if p.startswith("~/"):
        return f"{home}/{p[2:]}"
    if p.startswith("/"):
        return p
    return str(box_dir / p)


def confirm_cwd(pwd_real: str, data_dir: str) -> None:
    """Confirm the read-write cwd bind on first use in a directory, then record
    the approval (one path per line under the data dir). Prompt defaults to yes."""
    approved = Path(data_dir) / "approved-dirs"
    try:
        known = set(approved.read_text().splitlines())
    except FileNotFoundError:
        known = set()
    if pwd_real in known:
        return
    # bare Enter or non-interactive stdin proceeds; only "no" aborts
    if sys.stdin.isatty():
        try:
            answer = input(
                f"box: {pwd_real} will be mounted read-write inside the sandbox.\n"
                "Proceed? [Y/n] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() in ("n", "no"):
            raise BoxError("aborted")
    approved.parent.mkdir(parents=True, exist_ok=True)
    with approved.open("a") as f:
        f.write(pwd_real + "\n")


def identity_files(sandbox_home: str) -> tuple[str, str]:
    """Minimal /etc/passwd and /etc/group for the sandbox. The user namespace
    maps only the caller's uid/gid; every other owner shows up as 65534, so
    naming those two ids plus nobody/nogroup covers everything the sandbox can
    display. root is included only for the rare tool that calls getpwuid(0)."""
    uid, gid = os.getuid(), os.getgid()
    shell = os.environ.get("SHELL", "/bin/sh")
    passwd = (f"{BOX_USER}:x:{uid}:{gid}::{sandbox_home}:{shell}\n"
              "nobody:x:65534:65534:Nobody:/:/sbin/nologin\n"
              "root:x:0:0::/root:/sbin/nologin\n")
    group = (f"users:x:{gid}:\n"
             "nogroup:x:65534:\n"
             "root:x:0:\n")
    return passwd, group


def build_bwrap_args(profile: str, profile_home: Path, pwd_real: str,
                     sbox: Path, cfg: Config | None, tmp_dir: Path) -> list[str]:
    uid = os.getuid()
    user = BOX_USER
    # Present the persistent home at its real (canonical) host path instead of
    # remapping it onto the login $HOME. Because that path resolves identically
    # inside the sandbox and to the host nix-daemon, the GC roots nix registers
    # for a profile under it stay valid on the host -- so packages installed
    # with `nix profile install` survive nix-store gc (paired with the
    # use-xdg-base-directories setenv below, which puts that default profile in
    # the writable home rather than the read-only /nix/var/nix/profiles tree).
    sandbox_home = os.path.realpath(profile_home)

    args = [
        "bwrap",
        "--die-with-parent",
        "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--unshare-cgroup-try", "--unshare-net",
        "--hostname", "box",
        "--proc", "/proc",
        "--dev", "/dev",
    ]
    for d in TMPFS_DIRS:
        args += ["--tmpfs", d]
    args += [
        "--ro-bind", "/nix", "/nix",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/sys", "/sys",
        "--ro-bind-try", "/run/current-system", "/run/current-system",
        "--perms", "0700", "--dir", f"/run/user/{uid}",
        "--bind", str(profile_home), sandbox_home,
        "--bind", str(tmp_dir), str(tmp_dir),
    ]
    for entry in ETC_ENTRIES:
        args += ["--ro-bind-try", f"/etc/{entry}", f"/etc/{entry}"]
    args += ["--ro-bind", str(share_dir() / "resolv.conf"), "/etc/resolv.conf"]
    args += ["--ro-bind", str(sbox / "passwd"), "/etc/passwd",
             "--ro-bind", str(sbox / "group"), "/etc/group"]
    args += host_tool_binds()
    # after host tool binds so a project PATH entry stays writable
    args += [
        "--bind", pwd_real, pwd_real,
        "--ro-bind", str(sbox), "/run/box",
        "--chdir", pwd_real,
        "--clearenv",
        "--setenv", "HOME", sandbox_home,
        "--setenv", "USER", user,
        "--setenv", "LOGNAME", user,
        "--setenv", "SHELL", os.environ.get("SHELL", "/bin/sh"),
        # the sandbox's own nix profile (installs land here under XDG) first, so
        # `nix profile install` output is found ahead of the host's read-only copies
        "--setenv", "PATH",
        f"{sandbox_home}/.local/state/nix/profile/bin:" + os.environ.get("PATH", ""),
        "--setenv", "TERM", os.environ.get("TERM", "xterm"),
        "--setenv", "XDG_RUNTIME_DIR", f"/run/user/{uid}",
        # put the default `nix profile` in the writable home rather than the
        # read-only /nix/var/nix/profiles/per-user tree, so in-sandbox installs
        # work; combined with the identity home above they also survive gc
        "--setenv", "NIX_CONFIG", "use-xdg-base-directories = true",
        "--setenv", "BOX_PROFILE", profile,
        "--setenv", "TMPDIR", str(tmp_dir),
    ]
    # /etc/set-environment vars NixOS programs need; passed through when set
    for var in ["LANG", "COLORTERM", "LOCALE_ARCHIVE", "TZDIR", "NIX_PATH",
                "XDG_DATA_DIRS", "TERMINFO_DIRS"] \
            + [v for v in os.environ if v.startswith("LC_")]:
        if os.environ.get(var):
            args += ["--setenv", var, os.environ[var]]

    if cfg:
        # passthrough reads host env, literal carries its value; keys can't collide
        for var in cfg.env_pass:
            if os.environ.get(var):
                args += ["--setenv", var, os.environ[var]]
        for var, value in cfg.env_literal.items():
            args += ["--setenv", var, value]
        for flag, table, pairs in [("--ro-bind", "ro", cfg.mounts_ro),
                                   ("--bind", "rw", cfg.mounts_rw)]:
            for host, sandbox in pairs:
                real = os.path.realpath(host)
                if not os.path.exists(real):
                    raise BoxError(f"[mount.{table}] host path does not exist: {host}")
                args += [flag, real, expand_path(sandbox, cfg.path.parent, sandbox_home)]
    # Freeze the ephemeral skeleton read-only so accidental writes fail loudly
    # (EROFS) rather than silently vanishing on exit. --remount-ro is
    # non-recursive, so the rw sub-mounts ($HOME, the cwd, the writable tmpfs,
    # the .box.toml binds) keep their flags; this must come last, after every
    # mount is in place. Default-deny: the root catch-all covers bare skeleton
    # dirs (/var, /opt, ...), and every tmpfs not opted into WRITABLE_TMPFS.
    args += ["--remount-ro", "/"]
    for d in TMPFS_DIRS:
        if d not in WRITABLE_TMPFS:
            args += ["--remount-ro", d]
    return args


def host_tool_binds() -> list[str]:
    """Bind each PATH entry not already present via a wholesale system mount,
    read-only at the same path (symlinks resolved host-side, so
    ~/.nix-profile/bin and similar work). This is the set that would otherwise
    be missing: the home PATH dirs (home is a fresh tmpfs) plus stray dirs like
    /run/wrappers/bin. Entries under /nix, /run/current-system, /etc/profiles
    and the like are skipped -- their whole tree is already mounted."""
    binds = []
    seen = set()
    for d in os.environ.get("PATH", "").split(":"):
        if not d or d in seen:
            continue
        seen.add(d)
        if any(d == p.rstrip("/") or d.startswith(p) for p in COVERED_PREFIXES):
            continue
        real = os.path.realpath(d)
        if os.path.isdir(real):
            binds += ["--ro-bind", real, d]
    return binds


def net_setup(info_read_fd: int, sbox: Path) -> None:
    """Reads the sandbox PID from bwrap's info fd, applies the nftables policy,
    then attaches pasta. Policy first so a failure leaves pasta unstarted and
    the netns fails closed; entry.sh waits for the net-ready/net-failed verdict
    before running the payload.

    nft and pasta need CAP_NET_ADMIN over the netns, owned by the outer user
    namespace the sandbox pid can't name. It's opened via ioctl(NS_GET_USERNS)
    on the netns fd; nsenter --preserve-credentials --keep-caps enters both."""

    def fail(msg: str) -> None:
        print(f"box: {msg}", file=sys.stderr)
        (sbox / "net-failed").touch()

    buf = b""
    child = None
    try:
        while chunk := os.read(info_read_fd, 4096):
            buf += chunk
            try:
                child = json.loads(buf)["child-pid"]
                break
            except (json.JSONDecodeError, KeyError):
                continue
    finally:
        os.close(info_read_fd)
    if child is None:
        return fail("could not determine sandbox PID")

    # wait for the owner namespace's uid map so helpers keep caps across exec
    uid_map = Path(f"/proc/{child}/uid_map")
    for _ in range(400):
        try:
            if uid_map.read_text().strip():
                break
        except OSError:
            return fail("sandbox exited before its network could be configured")
        time.sleep(0.005)
    else:
        return fail("timed out waiting for the sandbox user namespace")

    netns_fd = userns_fd = None
    try:
        try:
            netns_fd = os.open(f"/proc/{child}/ns/net", os.O_RDONLY)
            userns_fd = fcntl.ioctl(netns_fd, NS_GET_USERNS)
        except OSError as e:
            return fail(f"could not open the sandbox network namespace: {e}")
        enter = ["nsenter", "--preserve-credentials", "--keep-caps",
                 f"--user=/proc/self/fd/{userns_fd}"]

        # bound both calls so a missing/hung helper fails to a verdict, not a hang
        try:
            nft = subprocess.run(
                [*enter, f"--net=/proc/self/fd/{netns_fd}",
                 "--", "nft", "-f", str(share_dir() / "policy.nft")],
                capture_output=True, text=True, timeout=10,
                pass_fds=(userns_fd, netns_fd))
            if nft.returncode != 0:
                return fail("failed to apply network policy, leaving sandbox offline:\n"
                            + nft.stderr)

            # pasta joins only the netns (socket stays host-side) and takes the
            # pid path: from inside the owner ns the kernel won't reopen a
            # /proc/self/fd nsfs link
            pasta = subprocess.run(
                [*enter, "--",
                 "pasta", "--config-net", "-q",
                 "-a", GUEST_ADDR, "-n", GUEST_MASK, "-g", GUEST_GW,
                 "--dns-forward", GUEST_DNS, "--no-map-gw",
                 "--netns", f"/proc/{child}/ns/net"],
                capture_output=True, text=True, timeout=10,
                pass_fds=(userns_fd,))
            if pasta.returncode != 0:
                return fail("pasta failed, sandbox has no connectivity:\n" + pasta.stderr)
        except FileNotFoundError as e:
            return fail(f"network helper not found, leaving sandbox offline: {e}")
        except subprocess.TimeoutExpired:
            return fail("network setup timed out, leaving sandbox offline")
    finally:
        for fd in (netns_fd, userns_fd):
            if fd is not None:
                os.close(fd)

    (sbox / "net-ready").touch()


def share_dir() -> Path:
    """Shipped data files: ../share/box when installed, runtime/ in a checkout."""
    script = Path(__file__).resolve()
    for candidate in (script.parent.parent / "share" / "box", script.parent / "runtime"):
        if (candidate / "entry.sh").is_file():
            return candidate
    raise BoxError("data files not found (looked for entry.sh)")


class BoxError(Exception):
    pass


if __name__ == "__main__":
    sys.exit(main())
