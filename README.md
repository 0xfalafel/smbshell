# smbshell.py — a fully-interactive ConPTY shell over SMB

![Live demo](./demo.gif)

A psexec-style remote shell that gives you a **fully interactive terminal** on a
Windows target, tunnelled entirely over SMB (port 445). Where classic `psexec`
pipes line-buffered stdin/stdout, `smbshell.py` spawns a **Windows Pseudo
Console (ConPTY)** on the target and relays its raw byte stream, so you get:

- arrow keys, history, tab-completion (cmd + PowerShell PSReadLine, with `-EditMode Emacs` set by default so Ctrl-A/E/K/… work)
- `Ctrl-C` / signals delivered to the remote process
- full ANSI colour and cursor control, full-screen TUIs
- **live window resize** (`SIGWINCH` → `ResizePseudoConsole`)
- nested interactive programs (`powershell`, `wsl`, etc.)
- **in-session file transfer** over the same SMB session (ssh-style `~C` → `get`/`put`)

all without opening any extra port or needing a return path to your host — ideal
when the target is only reachable on 445.

> Inspired by antonioCoco's **ConPtyShell**, re-worked to use an SMB named-pipe
> transport instead of a TCP socket.

## Install

Install straight from GitHub with [pipx](https://pipx.pypa.io/) (gets you an
isolated environment and a `smbshell` command on your `PATH`):

```
pipx install git+https://github.com/0xfalafel/smbshell
```

Upgrade or remove later with:

```
pipx upgrade smbshell      # pull the latest from GitHub
pipx uninstall smbshell
```

Or with plain `pip` (ideally inside a virtualenv):

```
pip install git+https://github.com/0xfalafel/smbshell
```

Either way the only dependency, [impacket](https://github.com/fortra/impacket),
is pulled in automatically, and the ConPTY payload is embedded in the module — no
extra files to carry.

To hack on it instead, clone and install editable:

```
git clone https://github.com/0xfalafel/smbshell
cd smbshell
pipx install --editable .      # or: pip install -e .
```

> The installed command is `smbshell`; running the script directly as
> `python3 smbshell.py` (or `./smbshell.py`) also works if you'd rather not install.

## Usage

```
smbshell.py SERVER -u USER -p PASSWORD [options]
```

| option | meaning |
|--------|---------|
| `-u, --username` | account to authenticate as (**must be a local admin**) |
| `-p, --password` | password |
| `-d, --domain`   | domain (default: workgroup / local) |
| `-H, --hashes LM:NT` | pass-the-hash instead of a password (`:NT` is fine) |
| `-k, --kerberos` | use Kerberos authentication. With no secret supplied, pulls a TGT from the ccache file in `KRB5CCNAME` (populated by `kinit` or `impacket-getTGT`); otherwise uses the `-p` / `-H` / `--aes-key` value. For SPN resolution the target should be a hostname/FQDN, not an IP. |
| `--aes-key HEXKEY` | AES128/256 Kerberos key (hex). Implies `-k`. |
| `--dc-ip IP`     | IP or hostname of the KDC (domain controller). Defaults to the domain part of the target. |
| `-P, --port`     | SMB port (default 445) |
| `-c, --command`  | process to run in the pty (default `powershell.exe`) |
| `--cmd`          | spawn `cmd.exe` instead of the default `powershell.exe` |
| `--edit EDIT_EXE`| upload a local [Microsoft Edit](https://github.com/microsoft/edit) `edit.exe` and put it on `PATH`, so `edit` works in the remote shell (removed on exit) |
| `--escape CHAR`  | escape character for the in-session transfer prompt (default `~`; `^X` for a control char, `none` to disable) |
| `--keep`         | leave the payload + service on the target (debugging) |
| `--cleanup`      | connect, delete every leftover artifact from past sessions (`cpt_*` payloads, tool dirs and services under `C:\Windows\Temp`), then exit without spawning a shell |

### File transfer (ssh-style escape)

The session forwards your keystrokes raw to the remote pty, so transfers are
driven by an **ssh-style escape** recognised only at the **start of a line**
(so it won't disturb normal typing or full-screen TUIs):

| sequence | action |
|----------|--------|
| `~C` | open the local `smbshell>` prompt (`get` / `put`) |
| `~.` | disconnect |
| `~?` | list the escapes |
| `~~` | send a literal `~` at the start of a line |

At the `smbshell>` prompt:

```
~C
[*] Transfer prompt - 'help' for commands, empty line (or Ctrl-C) to resume.
smbshell:C:\Windows\Temp> cd C:\inetpub\wwwroot
remote dir: C:\inetpub\wwwroot
smbshell:C:\inetpub\wwwroot> get web.config
[+] got C:\inetpub\wwwroot\web.config -> ./web.config  (4.1 KB in 0.1s)
smbshell:C:\inetpub\wwwroot> put ./tool.exe
[+] put ./tool.exe -> C:\inetpub\wwwroot\tool.exe  (811.0 KB in 0.2s)
smbshell:C:\inetpub\wwwroot>        # empty line / Ctrl-C / Ctrl-D resumes the shell
```

The prompt shows a **remote working directory** (it starts at `C:\Windows\Temp`):

- `get <remote> [local]` downloads. The **local** side defaults to the current
  folder with the original filename, so `get web.config` just drops `./web.config`.
- `put <local> [remote]` uploads. With **no remote path** it lands in the remote
  working dir keeping the local name; a remote ending in `\` is treated as a dir.
- `ls [remote]` / `lls [local]` list a remote or local directory (defaulting to
  the remote and local working dirs).
- `cd [dir]` / `pwd` change or show the remote dir; `lcd` / `lpwd` do the same
  locally. A relative path is taken under the remote dir; `C:\...` is absolute.
- `exit` (or an empty line / Ctrl-C / Ctrl-D) just **leaves the prompt** and
  returns you to the shell — to end the whole session use the `~.` escape.
- **Tab completes paths** for the argument under the cursor — local files for the
  local side (`put`, `lls`, `lcd`) and remote files over SMB for the remote side
  (`get`, `ls`, `cd`). A unique match fills in; otherwise it extends to the common
  prefix and lists the candidates.
- Paths may be quoted for spaces (`put x "C:\Program Files\y.exe"`); backslashes
  are kept literally.
- The remote dir is the prompt's own base — **not** the interactive shell's cwd.
  Transfers go over the **admin shares** (`C$`) on a fresh SMB connection with
  **your** credentials (independent of the shell's account) and don't disturb the
  live session. The prompt stays in raw mode and does its own line editing
  (Backspace, Ctrl-U to clear, Ctrl-C/Ctrl-D to leave).

### Examples

```bash
# interactive SYSTEM PowerShell (default, with PSReadLine syntax highlighting)
smbshell.py 192.168.56.106 -u olivier -p betterpassword

# interactive cmd.exe instead
smbshell.py 192.168.56.106 -u olivier -p betterpassword --cmd

# bundle Microsoft Edit so the `edit` command is available on the target
smbshell.py 192.168.56.106 -u olivier -p betterpassword --edit ./edit.exe

# use ^] as the transfer-prompt escape instead of ~ (or 'none' to disable)
smbshell.py 192.168.56.106 -u olivier -p betterpassword --escape '^]'

# pass-the-hash against a domain host
smbshell.py dc01.lab.local -u Administrator -d LAB -H :fc525c9683e8fe067095ba2ddc971889

# Kerberos against a domain host (password-less; needs the FQDN for SPN resolution)
smbshell.py dc01.lab.local -u Administrator -p p@ss -d LAB.LOCAL -k --dc-ip 10.0.0.1

# Kerberos with an existing ticket from the KRB5CCNAME ccache (kinit / getTGT)
KRB5CCNAME=./administrator.ccache \
    smbshell.py dc01.lab.local -u Administrator -d LAB.LOCAL -k --dc-ip 10.0.0.1

# Kerberos with an AES key (overkey / --aes-key implies -k)
smbshell.py dc01.lab.local -u Administrator -d LAB.LOCAL \
    --aes-key b1a8f1...e3 --dc-ip 10.0.0.1

# sweep leftovers from crashed or --keep sessions, then exit (no shell)
smbshell.py 192.168.56.106 -u olivier -p betterpassword --cleanup
```

Type `exit` (or quit the remote process) to end the session; the tool restores
your terminal and removes everything it created.

## How it works

```
    operator (Linux)                         target (Windows, SMB/445)
 ┌───────────────────┐                     ┌────────────────────────────────┐
 │ raw local terminal│                     │  Windows service (transient)   │
 │   stdin  ─────────┼──  \pipe\cpin_*  ──▶│   cmd /c powershell -File x.ps1 │
 │   stdout ◀────────┼──  \pipe\cpout_* ───│     │                          │
 │   SIGWINCH ───────┼──  \pipe\cpctl_* ──▶│     ▼                          │
 └───────────────────┘                     │  ConPTY (CreatePseudoConsole)  │
                                           │     │  ⇅ pipes                  │
                                           │  cmd.exe / powershell.exe      │
                                           └────────────────────────────────┘
```

1. **Authenticate** to the target over SMB (impacket).
2. **Deliver** the ConPTY payload (`Invoke-ConPtyPipeShell.ps1`) to
   `C:\Windows\Temp` via the `ADMIN$` share.
3. **Launch** it psexec-style by creating and starting a transient Windows
   service (`cmd.exe /c powershell -File ...`). It runs as `NT AUTHORITY\SYSTEM`.
4. The payload `Add-Type`s a small C# class that calls the real ConPTY API
   (`CreatePseudoConsole` / `ResizePseudoConsole`), spawns the shell attached to
   the pseudo console, and exposes the pty over three named pipes:
   - `cpout_*` — pty output → operator
   - `cpin_*`  — operator keystrokes → pty input
   - `cpctl_*` — `"<cols> <rows>"` resize messages → `ResizePseudoConsole`
5. The client opens each pipe over SMB (one dedicated connection per pipe, since
   impacket isn't safe for concurrent blocking calls on one socket), puts the
   local terminal in raw mode, and relays bytes both ways.
6. On exit it stops/deletes the service and deletes the payload file.

## Requirements

- **Operator:** Python 3 + `impacket` (`apt install python3-impacket` or
  `pip install impacket`).
- **Credentials:** a **local administrator** on the target (needed to write
  `ADMIN$` and create a service).
- **Target:** Windows 10 1809 / Server 2019 or newer (ConPTY API), reachable on
  SMB/445, with the `ADMIN$` share enabled. .NET Framework (in-box) is used to
  compile the payload via `Add-Type`.

## Notes & limitations

- The payload is launched with `cmd.exe /c` deliberately: `powershell.exe` run
  *directly* as a service image fails to initialise in session 0.
- The reader connection uses a long socket timeout + TCP keepalive so an idle
  prompt doesn't drop the session; a dead peer is still detected via a
  pipe-closed response or TCP reset.
- `--edit` takes the **operator-side** path to an `edit.exe` you already have
  (grab a release from [microsoft/edit](https://github.com/microsoft/edit) and
  extract the `.exe` from the zip). It's uploaded to a per-session
  `C:\Windows\Temp\cpt_<token>\` dir that is prepended to the shell's `PATH`, so
  `edit` works in both cmd and PowerShell, and both the file and the dir are
  deleted on exit (left in place with `--keep`). The architecture of `edit.exe`
  is up to you — ship an `x64` build for a 64-bit target.
- Every on-target artifact — the payload `cpt_<token>.ps1`, the tool dir
  `cpt_<token>\`, and the service `cpt_<token>` — shares one prefix
  (`ARTIFACT_PREFIX`, `cpt_`). Normal exit removes the current session's own
  artifacts by exact name; `--cleanup` instead sweeps **all** `cpt_*` payloads,
  tool dirs and services under `C:\Windows\Temp` and in the service database,
  which is how you reclaim leftovers from a session that crashed or ran with
  `--keep` (whose random token you no longer know). It authenticates, deletes,
  and exits — it never spawns a shell, so it's safe to run unattended.
- Full-screen apps like `edit` probe the host terminal with query escape
  sequences — OSC **4/5** (palette) and **10/11/12** (fg/bg/cursor) colour
  queries, DA, DSR, the kitty-keyboard query, XTVERSION, and
  `CSI 14/16/18/19/20/21 t` window-size reports. Each makes the operator's
  *local* terminal reply, and over SMB that reply round-trips too slowly — it
  arrives after the app has started reading input and leaks in as stray text
  (e.g. `;rgb:a6a6/e2e2/2e2e` or `8;24;80t` at the top of the file). tmux answers
  such queries itself; we can't, so we strip them on both legs. The reader drops
  the *query* from the pty output stream (`_filter_output`) so the local terminal
  never sees it, and — belt-and-suspenders, since many terminals still answer —
  the writer drops the *reply* from stdin (`_filter_input`) before it reaches the
  app. The reply would otherwise show up inside `edit` as stray text plus a
  control char (an OSC colour report ends in BEL, i.e. a phantom Ctrl-G).
  - This is terminal-dependent: **VTE**-based terminals (GNOME Terminal, Tilix,
    Blackbox, elementary Terminal) answer the OSC 4 palette queries and so leaked
    the `;rgb:...` fragments; Alacritty and Kitty don't answer OSC 4, so they
    never showed it. The fix is terminal-agnostic — on stdin *every* complete OSC
    is dropped (the terminal only ever sends an OSC up the tty as a query reply),
    and CSI replies are matched by shape.
  - Only queries and their replies are touched; colour *sets* (`OSC 4;n;rgb:...`),
    SGR, cursor moves, mode sets, title push/pop, and every real keystroke
    (arrows, F-keys, Esc, bracketed paste) pass through untouched.
- OPSEC: this is a noisy, lab-grade tool — it writes a `.ps1` to `C:\Windows\Temp`
  and creates a service (Event ID 7045). The payload is not obfuscated and the
  named pipes are granted a permissive DACL. Intended for **authorized** testing,
  CTFs, and administration only.

## Files

- `smbshell.py` — the client (self-contained; embeds the payload).
- `pyproject.toml` — packaging metadata; defines the `smbshell` entry point and
  the `impacket` dependency for `pipx`/`pip` installs.
- `payload/Invoke-ConPtyPipeShell.ps1` — readable standalone copy of the
  server-side ConPTY payload (kept in sync with the embedded copy).
