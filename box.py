#!/usr/bin/env python3
"""box - universal per-project sandbox for LLM agents (or any program).

Filesystem: system read-only (/nix, /etc, ...); /home is a tmpfs with a
persistent per-profile home bind-mounted at its real path and used as $HOME;
host PATH entries not already covered by a system mount are bind-mounted
read-only at the same path; the cwd bind-mounted read-write at its real path.
TMPDIR is a per-profile host dir bound at the same path, so temp paths printed
inside the sandbox also work on the host.

Network: own netns via pasta (user-mode NAT); nftables drops RFC1918,
link-local, CGNAT, ULA and multicast, so only the internet is reachable; the host
loopback is unreachable but the sandbox has its own.

Devices: /dev holds only the basic nodes; /sys exposes only CPU, memory and
cgroup info, and /proc hides its hardware listings. .box.toml can opt in to
all USB devices with [devices] usb = true, or to some with a list of
vendor:product IDs, to /dev/kvm with kvm = true, and to the GPU with
gpu = true (render nodes, the /sys entries libdrm reads, NVIDIA nodes and
the host driver libraries).

Config: walks up for a .box.toml naming the profile and declaring env,
mounts and devices; errors if none found unless --tmp (throwaway home) or --profile
(named profile); both ignore .box.toml. [mount.rw] "." = true binds the whole
directory holding .box.toml read-write, not only the cwd.

Approval: the sandbox can write the cwd, so it could edit .box.toml or plant
one in a subdirectory to widen its own access on the next run. box keeps a
copy of every .box.toml you approved under <data dir>/approved-configs, at the
file's path mirrored below it. When the file is new or its bytes differ from
that copy (comments and whitespace included), box shows it, as a diff against
the approved copy when there is one, and asks; the answer defaults to no and
a non-interactive stdin aborts. The directory mounted read-write (see
confirm_dir) is approved once too, listed in <data dir>/approved-dirs; that
prompt defaults to yes, and when both are due they are one prompt. box --init
approves the file it writes. Both stores are bound read-only into the sandbox
wherever a read-write mount would expose them.

Shared home files: every file under ${XDG_CONFIG_HOME:-~/.config}/box/home
shows up at the same path in every profile home, --tmp included, so
~/.config/box/home/.config/foo/foo.conf becomes ~/.config/foo/foo.conf inside
each box. Each source is a plain file or a symlink into /nix/store (as
home-manager makes). The dir is bound read-only at /run/box/home, and on each
start the home gets a symlink per file: straight to the resolved /nix/store
path, or for a plain file to /run/box/home/<path>, so host edits show up live.
Parent dirs are ordinary writable dirs. A file the home already
has at that path is kept and box warns; delete it to switch to the shared one.
Links whose source file is gone are removed on the next start.
"""

import argparse
import difflib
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

# The only parts of the host /sys exposed by default: what runtimes read to
# size thread pools and allocators. Everything else in /sys describes hardware.
SYS_ENTRIES = [
    "devices/system/cpu",           # online CPUs, topology, cache sizes
    "devices/system/node",          # NUMA layout
    "fs/cgroup",                    # CPU and memory limits
    "kernel/mm/transparent_hugepage",
]

# /proc entries listing host hardware, masked by an empty read-only tmpfs
# (dirs) or an empty file (files)
PROC_MASK_DIRS = ["acpi", "asound", "bus", "driver", "irq", "scsi", "tty"]
PROC_MASK_FILES = ["consoles", "diskstats", "dma", "fb", "interrupts",
                   "ioports", "iomem", "misc", "mtd", "mtrr", "partitions",
                   "swaps"]

# ioctl to open the user namespace owning a namespace fd (linux/nsfs.h)
NS_GET_USERNS = 0xb701

# must match policy.nft and resolv.conf
GUEST_ADDR = "10.64.0.2"
GUEST_GW = "10.64.0.1"
GUEST_DNS = "10.64.0.3"
GUEST_MASK = "24"

ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
USB_ID = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")
PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# name presented for the caller's uid/gid inside the sandbox; only the names
# are synthetic, the ids stay the caller's (see identity_files)
BOX_USER = "user"

# where $XDG_CONFIG_HOME/box/home is bound read-only inside the sandbox;
# profile homes get symlinks into it for its plain files (see sync_home_files)
HOME_FILES_MOUNT = "/run/box/home"
NIX_STORE = "/nix/store"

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
    raw = template.replace("@PROFILE@", profile).encode()
    box_file = Path(os.getcwd(), ".box.toml")
    box_file.write_bytes(raw)
    # the user asked for exactly this file, so it needs no review
    record_config(approved_config_copy(box_data_dir(), box_file), raw)
    print(f"box: wrote {os.getcwd()}/.box.toml with profile '{profile}'")


def box_data_dir() -> str:
    home = os.environ.get("HOME")
    if not home:
        raise BoxError("HOME is not set")
    return os.environ.get("BOX_DATA_DIR") or os.path.join(
        os.environ.get("XDG_DATA_HOME") or f"{home}/.local/share", "box")


def run(args: argparse.Namespace) -> int:
    data_dir = box_data_dir()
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
        cfg = Config(box_file, box_file.read_bytes())
        profile = cfg.profile
        if not PROFILE_NAME.match(profile):
            raise BoxError(f"invalid profile name: '{profile}'")

    # may re-expose the real home if the confirmed directory contains it
    confirm(confirm_dir(pwd_real, cfg), cfg, data_dir)
    # created up front so build_bwrap_args can bind them read-only
    stores = [Path(data_dir) / "approved-dirs", Path(data_dir) / "approved-configs"]
    stores[1].mkdir(parents=True, exist_ok=True)
    stores[0].touch()

    scratch = Path(tempfile.mkdtemp(prefix="box.", dir=os.environ.get("XDG_RUNTIME_DIR", "/tmp")))
    tmp_dir = None
    try:
        tmp_dir = shared_tmp_dir(profile)
        if args.tmp:
            profile_home = scratch / "home"
        else:
            profile_home = Path(data_dir) / "profiles" / profile / "home"
        profile_home.mkdir(parents=True, exist_ok=True)

        # entry.sh (at the stable /run/box path) plus the net-ready/net-failed flags
        sbox = scratch / "sandbox"
        sbox.mkdir()
        shutil.copy(share_dir() / "entry.sh", sbox / "entry.sh")
        (sbox / "entry.sh").chmod(0o755)

        home_src = Path(os.environ.get("XDG_CONFIG_HOME")
                        or f"{os.environ['HOME']}/.config") / "box" / "home"
        home_src = home_src.resolve() if home_src.is_dir() else None
        if home_src:
            (sbox / "home").mkdir()  # mount point for the bind
            sync_home_files(home_src, profile_home,
                            None if args.tmp else profile_home.parent / "home-files.json")

        # silence zsh startup wizard; lexists so a managed or dangling link is kept
        if not os.path.lexists(profile_home / ".zshrc"):
            (profile_home / ".zshrc").touch()

        # synthesized /etc/passwd and /etc/group (bound in build_bwrap_args)
        passwd, group = identity_files(os.path.realpath(profile_home))
        (sbox / "passwd").write_text(passwd)
        (sbox / "group").write_text(group)
        (sbox / "empty").touch()

        bwrap = build_bwrap_args(profile, profile_home, pwd_real, sbox, cfg, tmp_dir,
                                 home_src, tuple(os.path.realpath(p) for p in stores))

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


def sync_home_files(src: Path, home: Path, manifest: Path | None) -> None:
    """Make every file under src appear at the same relative path in home, as
    a symlink, so only the file is managed and its parent dirs stay ordinary
    writable dirs. A source that resolves into /nix/store gets a link straight
    to that store path, rewritten on each start so rebuilds show up. A plain
    file gets a link into src itself, which the sandbox sees read-only at
    HOME_FILES_MOUNT, so host edits show up live.

    A destination is box's only if it is a symlink into one of those two
    places and manifest (outside home) lists it, or, with no manifest (a
    throwaway home), it already points at the expected target. Anything else
    belongs to the user and is left alone with a warning. Links listed in the
    manifest whose source is gone are removed."""
    files = collect_home_files(src)
    owned: set[str] = set()
    if manifest is not None:
        try:
            data = json.loads(manifest.read_text())
            if isinstance(data, list):
                owned = {r for r in data if isinstance(r, str)}
        except (FileNotFoundError, json.JSONDecodeError):
            pass

    home_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    placed = []
    try:
        for rel, target in files.items():
            if link_home_file(home_fd, rel, target, rel in owned):
                placed.append(rel)
        for rel in sorted(owned - files.keys()):
            unlink_home_file(home_fd, rel)
    finally:
        os.close(home_fd)

    if manifest is not None and (placed or owned):
        tmp = manifest.with_name(manifest.name + ".tmp")
        tmp.write_text(json.dumps(placed) + "\n")
        tmp.replace(manifest)


def collect_home_files(src: Path) -> dict[str, str]:
    """Relative path -> link target for every file under src, following
    symlinked dirs. Sources resolving into /nix/store link there. A plain file
    links to HOME_FILES_MOUNT/<rel>, but only if no part of its path below
    src is a symlink: a symlink would be resolved inside the sandbox, where
    host paths outside the bind are missing. Anything else is skipped with a
    warning."""
    files: dict[str, str] = {}
    seen = set()
    for d, dirs, names in src.walk(follow_symlinks=True):
        if d.resolve() in seen:
            dirs.clear()  # symlink loop or a dir reached twice
            continue
        seen.add(d.resolve())
        dirs.sort()
        for name in sorted(names):
            p = d / name
            rel = p.relative_to(src)
            real = p.resolve()
            if p.is_file() and real.is_relative_to(NIX_STORE):
                files[rel.as_posix()] = str(real)
            elif p.is_file() and not any(
                    (src / part).is_symlink() for part in [rel, *rel.parents][:-1]):
                files[rel.as_posix()] = f"{HOME_FILES_MOUNT}/{rel.as_posix()}"
            else:
                warn(f"skipping {p}: neither a plain file nor a link to a "
                     f"file in {NIX_STORE}")
    return files


def open_home_dir(home_fd: int, parts: list[str], create: bool) -> int | None:
    """fd of the dir parts below home_fd, creating missing ones if create.
    Never follows a symlink: the sandbox owns home and could point one at a
    host path. None if a component is missing, a symlink or not a dir."""
    fd = os.dup(home_fd)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, dir_fd=fd)
                except FileExistsError:
                    pass
            nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                          dir_fd=fd)
            os.close(fd)
            fd = nfd
    except OSError:
        os.close(fd)
        return None
    return fd


def link_home_file(home_fd: int, rel: str, target: str, owned: bool) -> bool:
    """Ensure home/rel is a link to target. An existing link is replaced only
    if box owns it (see sync_home_files). False, with a warning, if something
    of the user's is in the way."""
    *parents, name = rel.split("/")
    fd = open_home_dir(home_fd, parents, create=True)
    if fd is None:
        warn(f"not placing ~/{rel}: a parent in the profile home is not a directory")
        return False
    try:
        try:
            os.symlink(target, name, dir_fd=fd)
            return True
        except FileExistsError:
            pass
        current = read_link(fd, name)
        if current == target:
            return True
        if owned and is_box_target(current):
            # new link beside the old one, renamed over it atomically
            tmp = f".{name}.box-{secrets.token_hex(4)}"
            os.symlink(target, tmp, dir_fd=fd)
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            return True
        warn(f"not placing ~/{rel}: the profile home already has its own; "
             "delete it there to use the shared file")
        return False
    finally:
        os.close(fd)


def unlink_home_file(home_fd: int, rel: str) -> None:
    """Remove home/rel if it is still a link box made; leave anything else."""
    *parents, name = rel.split("/")
    fd = open_home_dir(home_fd, parents, create=False)
    if fd is None:
        return
    try:
        if is_box_target(read_link(fd, name)):
            os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)


def read_link(dir_fd: int, name: str) -> str | None:
    try:
        return os.readlink(name, dir_fd=dir_fd)
    except OSError:  # missing, or not a symlink
        return None


def is_box_target(target: str | None) -> bool:
    """Whether a link with this target can be one box made."""
    return target is not None and any(
        target.startswith(p + "/") for p in (NIX_STORE, HOME_FILES_MOUNT))


def warn(msg: str) -> None:
    print(f"box: {msg}", file=sys.stderr)


def find_box_file(start: Path) -> Path | None:
    for d in [start, *start.parents]:
        f = d / ".box.toml"
        if f.is_file():
            return f
    return None


class Config:
    def __init__(self, path: Path, raw: bytes):
        """raw is the file's content, read once so the bytes approved in
        confirm are the bytes parsed here."""
        self.path = path
        self.raw = raw
        try:
            data = tomllib.loads(raw.decode())
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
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

        devices = data.get("devices") or {}
        if not isinstance(devices, dict):
            raise BoxError(f"[devices] in {path} must be a table")
        unknown = set(devices) - {"usb", "kvm", "gpu"}
        if unknown:
            raise BoxError(f"[devices] in {path}: unknown key: {sorted(unknown)[0]}")
        usb = devices.get("usb", False)
        if isinstance(usb, list) and all(isinstance(i, str) for i in usb):
            usb = [i.lower() for i in usb]
            for i in usb:
                if not USB_ID.match(i):
                    raise BoxError(f"[devices] in {path}: invalid USB ID: '{i}'\n"
                                   'Use "vendor:product" in hex, as lsusb prints it.')
        elif not isinstance(usb, bool):
            raise BoxError(f"[devices] in {path}: usb must be true, false "
                           'or a list of "vendor:product" IDs')
        self.usb: bool | list[str] = usb
        self.kvm = devices.get("kvm", False)
        if not isinstance(self.kvm, bool):
            raise BoxError(f"[devices] in {path}: kvm must be true or false")
        self.gpu = devices.get("gpu", False)
        if not isinstance(self.gpu, bool):
            raise BoxError(f"[devices] in {path}: gpu must be true or false")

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


def confirm_dir(pwd_real: str, cfg: Config | None) -> str:
    """The directory to confirm on first use: the outermost [mount.rw] host
    directory containing the cwd (with "." = true, the .box.toml dir), since
    it makes more than the cwd writable, or the cwd when there is none."""
    outer = pwd_real
    for host, _ in (cfg.mounts_rw if cfg else []):
        real = os.path.realpath(host)
        if Path(outer).is_relative_to(real):
            outer = real
    return outer


def confirm(dir_real: str, cfg: Config | None, data_dir: str) -> None:
    """Ask before first use of the read-write directory dir_real (see
    confirm_dir) and before using a .box.toml whose content was never
    approved; record both approvals. The directory alone defaults to yes. A
    new or changed config defaults to no and needs a terminal, since the
    sandbox itself may have written it; its prompt covers the directory too."""
    approved_dirs = Path(data_dir) / "approved-dirs"
    try:
        dir_new = dir_real not in approved_dirs.read_text().splitlines()
    except FileNotFoundError:
        dir_new = True
    mount_note = (f"box: {printable(dir_real)} will be mounted read-write "
                  "inside the sandbox.\n")

    copy = approved_config_copy(data_dir, cfg.path) if cfg else None
    old = None
    if copy is not None:
        try:
            old = copy.read_bytes()
        except FileNotFoundError:
            pass
    if cfg and old != cfg.raw:
        state = "is new" if old is None else "changed since you last approved it"
        if not sys.stdin.isatty():
            raise BoxError(f"{printable(str(cfg.path))} {state}; "
                           "run box from a terminal to review it")
        new_lines = cfg.raw.decode().removesuffix("\n").split("\n")
        if old is None:
            shown = [f"+{line}" for line in new_lines]
        else:
            old_lines = old.decode(errors="replace").removesuffix("\n").split("\n")
            # whole file as context, so every change shows under its [table]
            shown = list(difflib.unified_diff(
                old_lines, new_lines, "approved", str(cfg.path),
                n=max(len(old_lines), len(new_lines)), lineterm=""))[2:] \
                or ["(only line endings or the final newline differ)"]
        sys.stderr.write(f"box: {printable(str(cfg.path))} {state}:\n"
                         + "".join(f"  {printable(line)}\n" for line in shown)
                         + (mount_note if dir_new else ""))
        if ask("Use this config? [y/N] ") not in ("y", "yes"):
            raise BoxError("aborted")
        record_config(copy, cfg.raw)
    elif dir_new and sys.stdin.isatty():
        # bare Enter or non-interactive stdin proceeds; only "no" aborts
        sys.stderr.write(mount_note)
        if ask("Proceed? [Y/n] ") in ("n", "no"):
            raise BoxError("aborted")
    if dir_new:
        approved_dirs.parent.mkdir(parents=True, exist_ok=True)
        with approved_dirs.open("a") as f:
            f.write(dir_real + "\n")


def ask(prompt: str) -> str:
    """Answer read from the terminal, lowercased; prompt goes to stderr so a
    redirected stdout doesn't swallow it. EOF counts as an empty answer."""
    sys.stderr.write(prompt)
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower()


# Control characters and bidi overrides, which could make a config shown for
# approval display differently from what it contains.
HIDDEN_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f"
                          r"\u202a-\u202e\u2066-\u2069\ufeff]")


def printable(text: str) -> str:
    return HIDDEN_CHARS.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def approved_config_copy(data_dir: str, box_file: Path) -> Path:
    """Where the last approved content of box_file is kept: its path mirrored
    under <data_dir>/approved-configs. Keyed by the real path of the dir
    holding it, not of the file, so a .box.toml symlinked to a config approved
    elsewhere still counts as new here."""
    key = Path(os.path.realpath(box_file.parent), box_file.name)
    return Path(data_dir, "approved-configs", *key.parts[1:])


def record_config(copy: Path, raw: bytes) -> None:
    copy.parent.mkdir(parents=True, exist_ok=True)
    tmp = copy.with_name(copy.name + ".tmp")
    tmp.write_bytes(raw)
    tmp.replace(copy)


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
                     sbox: Path, cfg: Config | None, tmp_dir: Path,
                     home_src: Path | None = None,
                     protect: tuple[str, ...] = ()) -> list[str]:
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
    proc_masks = [f"/proc/{d}" for d in PROC_MASK_DIRS
                  if os.path.isdir(f"/proc/{d}")]
    for d in proc_masks:
        args += ["--tmpfs", d]
    for f in PROC_MASK_FILES:
        if os.path.exists(f"/proc/{f}"):
            args += ["--ro-bind", str(sbox / "empty"), f"/proc/{f}"]
    for d in TMPFS_DIRS:
        args += ["--tmpfs", d]
    args += [
        "--ro-bind", "/nix", "/nix",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/run/current-system", "/run/current-system",
        "--perms", "0700", "--dir", f"/run/user/{uid}",
        "--bind", str(profile_home), sandbox_home,
        "--bind", str(tmp_dir), str(tmp_dir),
    ]
    for entry in SYS_ENTRIES:
        args += ["--ro-bind-try", f"/sys/{entry}", f"/sys/{entry}"]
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
        *(["--ro-bind", str(home_src), HOME_FILES_MOUNT] if home_src else []),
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

    rw_binds = [(sandbox_home, sandbox_home), (pwd_real, pwd_real),
                (os.path.realpath(tmp_dir), str(tmp_dir))]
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
                dest = expand_path(sandbox, cfg.path.parent, sandbox_home)
                args += [flag, real, dest]
                if table == "rw":
                    rw_binds.append((real, dest))
    # Bind the approval stores read-only wherever a read-write bind exposes
    # them, so the sandbox can't approve its own config. A rw bind of one of
    # their ancestors still lets it rename that ancestor away, but such a bind
    # (say, of the real home) already hands it ~/.bashrc and the like.
    for path in protect:
        for host, dest in rw_binds:
            if Path(path).is_relative_to(host):
                args += ["--ro-bind", path, str(Path(dest, Path(path).relative_to(host)))]
    if cfg and cfg.kvm:
        if os.path.exists("/dev/kvm"):
            args += ["--dev-bind", "/dev/kvm", "/dev/kvm"]
        else:
            print("box: /dev/kvm does not exist, continuing without KVM",
                  file=sys.stderr)
    if cfg and cfg.gpu:
        args += gpu_binds()
    if cfg and isinstance(cfg.usb, list):
        args += usb_device_binds(cfg.usb)
    elif cfg and cfg.usb:
        usb_roots = usb_sysfs_roots()
        for d in ["/sys/bus/usb", *usb_roots]:
            args += ["--ro-bind-try", d, d]
        args += ["--dev-bind-try", "/dev/bus/usb", "/dev/bus/usb"]
        for node in usb_dev_nodes(usb_roots):
            args += ["--dev-bind-try", node, node]
    # Freeze the ephemeral skeleton read-only so accidental writes fail loudly
    # (EROFS) rather than silently vanishing on exit. --remount-ro is
    # non-recursive, so the rw sub-mounts ($HOME, the cwd, the writable tmpfs,
    # the .box.toml binds) keep their flags; this must come last, after every
    # mount is in place. Default-deny: the root catch-all covers bare skeleton
    # dirs (/var, /opt, ...), and every tmpfs not opted into WRITABLE_TMPFS.
    args += ["--remount-ro", "/"]
    for d in [*TMPFS_DIRS, *proc_masks]:
        if d not in WRITABLE_TMPFS:
            args += ["--remount-ro", d]
    return args


def gpu_binds() -> list[str]:
    """bwrap args exposing the host GPUs for rendering and compute.

    Only render nodes (/dev/dri/renderD*): they cover GL, Vulkan, VA-API and
    compute, while card nodes add modesetting and DRM master, which nothing
    in a sandbox should need. libdrm finds devices by listing /dev/dri, then
    reads /sys/dev/char/MAJ:MIN and the device dir it points to (bus type,
    PCI IDs, the drm subdir); without those Mesa's Vulkan drivers find no
    device. So each render node brings its device's sysfs dir (the parent for
    virtio GPUs) and the /sys/dev/char and /sys/class/drm links to it.

    The proprietary NVIDIA driver uses /dev/nvidia* and /proc/driver/nvidia
    instead. Driver libraries come from /run/opengl-driver on NixOS (where
    its libglvnd and Vulkan loader look) and /usr elsewhere, already bound;
    /etc/vulkan, /etc/glvnd and /etc/OpenCL hold vendor files on other
    distributions."""
    args = []
    try:
        names = sorted(n for n in os.listdir("/dev/dri") if n.startswith("renderD"))
    except FileNotFoundError:
        names = []
    for name in names:
        node = f"/dev/dri/{name}"
        try:
            rdev = os.stat(node).st_rdev
        except OSError:
            continue
        link = f"/sys/dev/char/{os.major(rdev)}:{os.minor(rdev)}"
        class_dir = os.path.realpath(link)
        device = os.path.realpath(f"{link}/device")
        if os.path.basename(os.path.realpath(f"{device}/subsystem")) == "virtio":
            device = os.path.dirname(device)
        if not os.path.isdir(class_dir) or not os.path.isdir(device):
            continue
        args += ["--dev-bind", node, node,
                 "--ro-bind", device, device,
                 "--symlink", class_dir, link,
                 "--symlink", class_dir, f"/sys/class/drm/{name}"]
    nvidia = sorted(f"/dev/{n}" for n in os.listdir("/dev")
                    if re.fullmatch(r"nvidia(\d+|ctl|-uvm|-uvm-tools|-modeset)", n))
    if os.path.isdir("/dev/nvidia-caps"):
        nvidia.append("/dev/nvidia-caps")
    for node in nvidia:
        args += ["--dev-bind", node, node]
    if nvidia:
        args += ["--ro-bind-try", "/proc/driver/nvidia", "/proc/driver/nvidia"]
    if not names and not nvidia:
        print("box: no GPU render node or NVIDIA device found, continuing "
              "without GPU", file=sys.stderr)
        return []
    for d in ["/run/opengl-driver", "/run/opengl-driver-32",
              "/etc/vulkan", "/etc/glvnd", "/etc/OpenCL"]:
        args += ["--ro-bind-try", d, d]
    return args


def usb_sysfs_roots() -> list[str]:
    """sysfs dirs of the USB root hubs (/sys/devices/.../usbN). Every USB
    device, its interfaces and the class devices it spawns (ttyACM, video,
    hidraw, block, ...) live below one of them."""
    base = "/sys/bus/usb/devices"
    try:
        names = os.listdir(base)
    except FileNotFoundError:
        return []
    return sorted(os.path.realpath(f"{base}/{n}") for n in names
                  if re.fullmatch(r"usb\d+", n))


def usb_dev_nodes(roots: list[str]) -> list[str]:
    """/dev nodes of char and block devices backed by a USB device present
    now. /dev/bus/usb is bound whole instead, so it is skipped here."""
    nodes = []
    for kind in ("char", "block"):
        base = f"/sys/dev/{kind}"
        try:
            entries = os.listdir(base)
        except FileNotFoundError:
            continue
        for entry in entries:
            real = os.path.realpath(f"{base}/{entry}")
            if not any(real.startswith(r + "/") for r in roots):
                continue
            node = dev_node(real)
            if node and not node.startswith("/dev/bus/usb/"):
                nodes.append(node)
    return sorted(nodes)


def usb_device_binds(ids: list[str]) -> list[str]:
    """bwrap args exposing only the USB devices with the given vendor:product
    IDs that are connected now: their sysfs dirs, /sys/bus/usb/devices links
    for them and their interfaces, their usbfs nodes and the nodes of class
    devices under them. Devices that re-enumerate later (reset into a
    bootloader, replugged) get a new usbfs node and stay invisible."""
    base = "/sys/bus/usb/devices"
    try:
        names = sorted(os.listdir(base))
    except FileNotFoundError:
        names = []
    args = []
    found = set()
    for name in names:
        if ":" in name:
            continue
        real = os.path.realpath(f"{base}/{name}")
        try:
            vid = Path(real, "idVendor").read_text().strip()
            pid = Path(real, "idProduct").read_text().strip()
        except OSError:
            continue
        if f"{vid}:{pid}" not in ids:
            continue
        found.add(f"{vid}:{pid}")
        args += ["--ro-bind", real, real]
        for n in names:
            if n == name or n.startswith(name + ":"):
                args += ["--symlink", os.path.realpath(f"{base}/{n}"), f"{base}/{n}"]
        node = dev_node(real)
        for n in ([node] if node else []) + usb_dev_nodes([real]):
            args += ["--dev-bind-try", n, n]
    for i in ids:
        if i not in found:
            print(f"box: USB device {i} is not connected", file=sys.stderr)
    return args


def dev_node(sysfs_dir: str) -> str | None:
    """/dev path of the device at sysfs_dir, from its uevent DEVNAME."""
    try:
        uevent = Path(sysfs_dir, "uevent").read_text()
    except OSError:
        return None
    m = re.search(r"^DEVNAME=(.+)$", uevent, re.M)
    return "/dev/" + m.group(1) if m else None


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
                 # keeps host loopback listeners unreachable from the sandbox
                 "-T", "none", "-U", "none",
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
