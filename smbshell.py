#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
smbshell.py - a psexec-style, fully-interactive shell over SMB.

Unlike a classic psexec (which pipes line-buffered stdin/stdout), this spawns a
Windows Pseudo Console (ConPTY) on the target and tunnels its raw byte stream
back over SMB named pipes, giving you a *fully interactive* terminal: arrow
keys, tab-completion, Ctrl-C, ANSI colours, full-screen TUIs, PowerShell PSRL,
live window resize - all over port 445, no extra listener or return path needed.
An ssh-style escape (`~C`) opens a local prompt for get/put file transfer over
the same SMB session.

    Delivery (psexec-style):  upload ConPTY payload -> ADMIN$\\Temp,
                              launch it via a transient Windows service.
    Transport:                three one-way SMB named pipes -
                              pty output -> you, your keystrokes -> pty input,
                              and terminal resize -> ResizePseudoConsole.

Inspired by antonioCoco's ConPtyShell, re-worked for an SMB named-pipe transport.

Usage:
    smbshell.py SERVER -u USER -p PASSWORD [options]

Examples:
    smbshell.py 192.168.56.106 -u olivier -p betterpassword              # powershell.exe
    smbshell.py 192.168.56.106 -u olivier -p betterpassword --cmd        # cmd.exe
    smbshell.py 192.168.56.106 -u olivier -p betterpassword --edit ./edit.exe
    smbshell.py dc01.lab.local -u admin -d LAB -H :<nthash>
    smbshell.py dc01.lab.local -u admin -d LAB.LOCAL -k --dc-ip 10.0.0.1 # Kerberos
    smbshell.py dc01.lab.local -u admin -k                               # use KRB5CCNAME ccache

For authorized security testing / administration only.
"""

import argparse
import glob
import os
import random
import re
import select
import shlex
import socket
import signal
import string
import sys
import threading
import time
import urllib.parse

try:
    from impacket.smbconnection import SMBConnection
    from impacket.dcerpc.v5 import transport, scmr
    from impacket.smb3structs import (
        FILE_READ_DATA, FILE_WRITE_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    )
except ImportError:
    sys.stderr.write("[!] impacket is required:  pip install impacket  (or apt install python3-impacket)\n")
    raise

# ---------------------------------------------------------------------------
# ConPTY payload (server-side). Authoritative copy; payload/Invoke-ConPtyPipeShell.ps1
# is the readable source. Keep them in sync.
# ---------------------------------------------------------------------------
PAYLOAD_PS1 = r'''param(
    [Parameter(Mandatory=$true)][string]$PipeOut,
    [Parameter(Mandatory=$true)][string]$PipeIn,
    [Parameter(Mandatory=$true)][string]$PipeCtl,
    [int]$Rows = 24,
    [int]$Cols = 80,
    [string]$Command = "cmd.exe",
    [string]$EditDir = ""
)
$ErrorActionPreference = "Stop"
# Prepend an upload dir to PATH so a bundled tool (e.g. edit.exe) is callable by
# name. CreateProcess below inherits this process's environment, so the spawned
# shell sees the change.
if ($EditDir -ne "") { $env:Path = $EditDir + ";" + $env:Path }
# Default powershell.exe gets two tweaks baked in. Base64-encoded so the whole
# init payload crosses cmd.exe /c "..." and PowerShell -Command without any
# nested-quote escaping. -c "powershell.exe -NoProfile" (or any other arg)
# opts out, because the exact-string match no longer holds.
#   1. PSReadLine Emacs edit mode (Ctrl-A/E/K/...) - more usable over the
#      high-latency SMB pty than arrow-key history recall.
#   2. A prompt function that emits OSC 7 ('ESC ] 7 ; file://host/path BEL')
#      on each prompt. The client sniffs that to track the shell's cwd so the
#      ~C transfer prompt opens in whatever folder the shell is currently in.
if ($Command -eq "powershell.exe") {
    $init = @'
Set-PSReadLineOption -EditMode Emacs
function global:prompt {
    $p = $PWD.Path
    [char]27 + ']7;file://' + $env:COMPUTERNAME + '/' + ($p -replace '\\','/') + [char]7 + 'PS ' + $p + '> '
}
'@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($init))
    $Command = "powershell.exe -NoExit -EncodedCommand $enc"
}
$source = @"
using System;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public static class ConPtyPipe
{
    [StructLayout(LayoutKind.Sequential)]
    struct COORD { public short X; public short Y; }

    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFO
    {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute; public int dwFlags;
        public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }

    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const int  PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr phPC);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int ResizePseudoConsole(IntPtr hPC, COORD size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void ClosePseudoConsole(IntPtr hPC);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcess(string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment,
        string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    static IntPtr _hPC = IntPtr.Zero;

    static PipeSecurity BuildPipeSecurity()
    {
        PipeSecurity ps = new PipeSecurity();
        SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        ps.AddAccessRule(new PipeAccessRule(everyone,
            PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
            AccessControlType.Allow));
        return ps;
    }

    public static void Run(string pipeOutName, string pipeInName, string pipeCtlName, int rows, int cols, string command)
    {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.bInheritHandle = 1; sa.lpSecurityDescriptor = IntPtr.Zero;

        IntPtr inputReadSide, inputWriteSide, outputReadSide, outputWriteSide;
        if (!CreatePipe(out inputReadSide, out inputWriteSide, ref sa, 0))
            throw new Exception("CreatePipe(input) failed: " + Marshal.GetLastWin32Error());
        if (!CreatePipe(out outputReadSide, out outputWriteSide, ref sa, 0))
            throw new Exception("CreatePipe(output) failed: " + Marshal.GetLastWin32Error());

        COORD size; size.X = (short)cols; size.Y = (short)rows;
        int hr = CreatePseudoConsole(size, inputReadSide, outputWriteSide, 0, out _hPC);
        if (hr != 0) throw new Exception("CreatePseudoConsole failed, HRESULT=0x" + hr.ToString("X8"));
        CloseHandle(inputReadSide); CloseHandle(outputWriteSide);

        STARTUPINFOEX siEx = new STARTUPINFOEX();
        siEx.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
        IntPtr lpSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref lpSize);
        siEx.lpAttributeList = Marshal.AllocHGlobal(lpSize);
        if (!InitializeProcThreadAttributeList(siEx.lpAttributeList, 1, 0, ref lpSize))
            throw new Exception("InitializeProcThreadAttributeList failed: " + Marshal.GetLastWin32Error());
        if (!UpdateProcThreadAttribute(siEx.lpAttributeList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                _hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
            throw new Exception("UpdateProcThreadAttribute failed: " + Marshal.GetLastWin32Error());

        PROCESS_INFORMATION pi;
        bool ok = CreateProcess(null, command, IntPtr.Zero, IntPtr.Zero, false,
            EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, null, ref siEx, out pi);
        if (!ok) throw new Exception("CreateProcess('" + command + "') failed: " + Marshal.GetLastWin32Error());

        FileStream ptyWrite = new FileStream(new SafeFileHandle(inputWriteSide, true), FileAccess.Write);
        FileStream ptyRead  = new FileStream(new SafeFileHandle(outputReadSide, true), FileAccess.Read);

        PipeSecurity sec = BuildPipeSecurity();
        NamedPipeServerStream pipeOut = new NamedPipeServerStream(pipeOutName, PipeDirection.Out, 1,
            PipeTransmissionMode.Byte, PipeOptions.None, 0x10000, 0x10000, sec);
        NamedPipeServerStream pipeIn = new NamedPipeServerStream(pipeInName, PipeDirection.In, 1,
            PipeTransmissionMode.Byte, PipeOptions.None, 0x10000, 0x10000, sec);
        NamedPipeServerStream pipeCtl = new NamedPipeServerStream(pipeCtlName, PipeDirection.In, 1,
            PipeTransmissionMode.Byte, PipeOptions.None, 0x1000, 0x1000, sec);

        pipeOut.WaitForConnection();
        pipeIn.WaitForConnection();
        pipeCtl.WaitForConnection();

        object deadLock = new object(); bool dead = false;
        Action die = delegate() { lock (deadLock) { dead = true; Monitor.PulseAll(deadLock); } };

        Thread tOut = new Thread(delegate() {
            byte[] buf = new byte[0x4000];
            try { int n; while ((n = ptyRead.Read(buf, 0, buf.Length)) > 0) { pipeOut.Write(buf, 0, n); pipeOut.Flush(); } }
            catch { } die();
        }); tOut.IsBackground = true;

        Thread tIn = new Thread(delegate() {
            byte[] buf = new byte[0x4000];
            try { int n; while ((n = pipeIn.Read(buf, 0, buf.Length)) > 0) { ptyWrite.Write(buf, 0, n); ptyWrite.Flush(); } }
            catch { } die();
        }); tIn.IsBackground = true;

        // control channel: "<cols> <rows>\n" -> ResizePseudoConsole
        Thread tCtl = new Thread(delegate() {
            byte[] buf = new byte[64];
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            try {
                int n;
                while ((n = pipeCtl.Read(buf, 0, buf.Length)) > 0) {
                    for (int i = 0; i < n; i++) {
                        char ch = (char)buf[i];
                        if (ch == '\n') {
                            string[] parts = sb.ToString().Trim().Split(new char[] { ' ', ';', ',' },
                                StringSplitOptions.RemoveEmptyEntries);
                            sb.Length = 0;
                            short cc, rr;
                            if (parts.Length == 2 && short.TryParse(parts[0], out cc) && short.TryParse(parts[1], out rr)
                                && cc > 0 && rr > 0) {
                                COORD nz; nz.X = cc; nz.Y = rr;
                                ResizePseudoConsole(_hPC, nz);
                            }
                        } else { sb.Append(ch); }
                    }
                }
            } catch { }
        }); tCtl.IsBackground = true;

        tOut.Start(); tIn.Start(); tCtl.Start();

        while (true) {
            if (WaitForSingleObject(pi.hProcess, 150) == 0) break;
            lock (deadLock) { if (dead) break; }
        }

        try { ClosePseudoConsole(_hPC); } catch { }
        try { pipeOut.Dispose(); } catch { }
        try { pipeIn.Dispose(); } catch { }
        try { pipeCtl.Dispose(); } catch { }
        try { DeleteProcThreadAttributeList(siEx.lpAttributeList); Marshal.FreeHGlobal(siEx.lpAttributeList); } catch { }
        try { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } catch { }
    }
}
"@
Add-Type -TypeDefinition $source -Language CSharp -ReferencedAssemblies System.Core | Out-Null
[ConPtyPipe]::Run($PipeOut, $PipeIn, $PipeCtl, $Rows, $Cols, $Command)
'''

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
COMSPEC = r"C:\Windows\System32\cmd.exe"

# Every on-target artifact (payload .ps1, tool dir, service) is named
# <ARTIFACT_PREFIX><token>. A single prefix lets --cleanup find and remove
# leftovers from crashed or --keep sessions whose random token we no longer know.
ARTIFACT_PREFIX = "cpt_"

# The reader connection issues a blocking SMB read that only returns when the
# pty produces output; an interactive shell can sit idle at a prompt for a long
# time, so its socket must not time out. A dead peer is still detected promptly
# via a pipe-closed response or a TCP reset (helped by keepalive, below).
LONG_TIMEOUT = 7 * 24 * 3600
LOGIN_TIMEOUT = 15


def rand_name(n=10):
    return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def log(msg):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f PB" % n


def escape_display(b):
    """Human-readable form of an escape byte, e.g. ord('~')->'~', 0x1d->'^]'."""
    if b < 0x20:
        return "^" + chr(b ^ 0x40)
    if b == 0x7f:
        return "^?"
    return chr(b)


def parse_escape(spec):
    """'~' -> 0x7e, '^]' -> 0x1d, 'none' -> None. Raises ValueError otherwise."""
    if spec is None:
        return ord("~")
    if spec.lower() == "none":
        return None
    if len(spec) == 2 and spec[0] == "^":
        return ord(spec[1].upper()) ^ 0x40        # ^] -> 0x1d, ^A -> 0x01
    if len(spec) == 1 and ord(spec) < 128:
        return ord(spec)
    raise ValueError("invalid --escape value: %r (use a single char, ^X, or 'none')" % spec)


def split_remote(path):
    """Map a Windows path to an (admin-share, relative-path) pair for SMB.

    'C:\\Users\\me\\f.txt' -> ('C$', 'Users\\me\\f.txt').
    """
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if not m:
        raise ValueError(
            "remote path must be absolute with a drive letter, "
            "e.g. C:\\Users\\me\\file.txt")
    return m.group(1).upper() + "$", m.group(2).replace("/", "\\")


def normalize_win_path(p):
    """Collapse '.'/'..' in an absolute 'X:\\...' path (purely lexical)."""
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", p.replace("/", "\\"))
    if not m:
        return p
    drive = m.group(1).upper() + ":"
    parts = []
    for seg in m.group(2).split("\\"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return drive + "\\" + "\\".join(parts)


def enable_keepalive(conn):
    """Best-effort TCP keepalive so an idle reader notices a dead peer."""
    try:
        import socket
        sock = conn.getSMBServer().get_socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        pass


class SmbShell(object):
    def __init__(self, target, username, password, domain, lmhash, nthash,
                 port, command, keep, edit_path=None, escape=ord("~"),
                 do_kerberos=False, aes_key="", kdc_host=None):
        self.target = target
        self.username = username
        self.password = password
        self.domain = domain
        self.lmhash = lmhash
        self.nthash = nthash
        self.port = port
        self.command = command
        self.keep = keep
        self.edit_path = edit_path                         # local edit.exe to upload, or None
        self.escape = escape                               # escape byte value, or None to disable
        self.do_kerberos = do_kerberos                     # use kerberosLogin() instead of login()
        self.aes_key = aes_key                             # Kerberos AES128/256 key (hex)
        self.kdc_host = kdc_host                           # DC/KDC IP or hostname, or None
        # SPN target for Kerberos. When `target` is an IP, kerberosLogin would
        # ask the KDC for 'cifs/<ip>' which does not exist in AD. Resolved lazily
        # on the first _connect() via an anonymous SMB negotiate (like nxc does),
        # then cached for every connection the session opens.
        self._spn_target = None

        token = rand_name(8)
        base = ARTIFACT_PREFIX + token                     # cpt_<token>
        self.script_name = base + ".ps1"                   # under C:\Windows\Temp
        self.script_remote_path = r"Temp\%s" % self.script_name   # relative to ADMIN$
        self.pipe_out = "cpout_%s" % token                 # server -> client (pty output)
        self.pipe_in = "cpin_%s" % token                   # client -> server (keystrokes)
        self.pipe_ctl = "cpctl_%s" % token                 # client -> server (resize)
        self.service_name = base

        # Per-session dir on the target holding bundled tools (edit.exe). Kept a
        # separate dir so edit.exe keeps its real name (callable as `edit`) while
        # the token still avoids collisions between concurrent sessions.
        self.tool_dir_remote = r"Temp\%s" % base           # relative to ADMIN$
        self.edit_remote_path = self.tool_dir_remote + r"\edit.exe"
        self.tool_dir_win = r"C:\Windows\Temp\%s" % base

        self.stop = threading.Event()
        self.winch = threading.Event()

        # ssh-style escape state (writer thread) + output serialization.
        self.io_lock = threading.Lock()   # held around stdout writes / the local prompt
        self._esc_pending = False         # saw the escape char at start of line
        self._at_line_start = True        # next byte begins a fresh line
        self._win = None                  # (conn, tid, fid) for the input pipe
        self._stdin_fd = None
        self._old_termios = None
        self._interactive = False

        # Working directory for the transfer prompt. It is the prompt's own base
        # for relative remote paths - the separate SMB transfer session can't see
        # the pty shell's cwd directly, so the default PowerShell prompt emits
        # OSC 7 ('ESC]7;file://host/path') on every prompt and _emit_osc below
        # sniffs it to keep this in step. Still settable from the prompt with
        # 'cd'. C:\Windows\Temp is the pre-first-prompt fallback (always writable).
        self.rcwd = r"C:\Windows\Temp"

        # Streaming filter state for stripping terminal *queries* from pty output
        # (see _filter_output): 0=normal, 1=after ESC, 2=inside OSC, 3=ESC in OSC,
        # 4=inside CSI.
        self._osc_state = 0
        self._osc_buf = bytearray()
        # Defer a trailing 'show cursor' (CSI ?25h) past the end of a read so
        # back-to-back PSReadLine renders stay under one 'cursor hidden' bracket.
        # PSReadLine emits the input-line render as two pipe writes a couple of
        # ms apart (a vestigial 'home + first prompt char + show' then the real
        # 'position + text + show'); the cursor visibly flashes at column 2
        # between them. Strip the trailing show on each read, flag it pending,
        # and let _cursor_restorer put it back once output has been idle.
        self._cursor_pending_show = False
        self._cursor_last_write = 0.0
        # Streaming filter state for stripping terminal query *replies* from stdin
        # (see _filter_input) before they reach the remote app.
        self._in_state = 0
        self._in_buf = bytearray()

    # -- connections -------------------------------------------------------
    def _resolve_spn_target(self):
        """Figure out the hostname to use for the Kerberos SPN. The target the
        user types may be an IP, a bare NetBIOS name, or the domain's FQDN
        (which can resolve to a DC but doesn't match the server's real SPN).
        Probe the server to get its reported DNS name and use that; cache the
        result for every later connection.

        An SMB negotiate alone doesn't carry the server's hostname - it arrives
        in the NTLMSSP Type-2 challenge's TargetInfo block during session setup.
        So the probe fires a null-session NTLM login: impacket parses the
        challenge and populates _Session['ServerDNSHostName'] regardless of
        whether the login itself is accepted (DCs usually refuse '' creds).
        """
        if self._spn_target is not None:
            return self._spn_target
        name = ""
        try:
            probe = SMBConnection(self.target, self.target, sess_port=self.port,
                                  timeout=LOGIN_TIMEOUT)
            try:
                probe.login('', '')                        # just enough to trigger NTLMSSP
            except Exception:
                pass                                       # expected on hardened DCs
            for getter in ("getServerDNSHostName", "getServerName"):
                try:
                    v = getattr(probe, getter)() or ""
                except Exception:
                    v = ""
                v = v.strip().rstrip("\x00")
                if v and v.upper() != "N/A":
                    name = v
                    break
            try:
                probe.close()
            except Exception:
                pass
        except Exception as e:
            log("[!] Could not probe server for SPN resolution (%s); using %r." % (e, self.target))
            self._spn_target = self.target
            return self._spn_target
        if not name:
            log("[!] Server did not report a hostname; using %r as SPN target." % self.target)
            self._spn_target = self.target
            return self._spn_target
        self._spn_target = name
        if name.lower() != self.target.lower():
            log("[+] Kerberos SPN target resolved: cifs/%s (socket -> %s)" % (name, self.target))
        return self._spn_target

    def _connect(self, timeout=LOGIN_TIMEOUT):
        if self.do_kerberos:
            # Keep the IP for the TCP socket but use the hostname for the SPN,
            # otherwise the KDC returns KDC_ERR_S_PRINCIPAL_UNKNOWN for cifs/<ip>.
            remote_name = self._resolve_spn_target()
            c = SMBConnection(remote_name, self.target, sess_port=self.port, timeout=timeout)
            # useCache=True lets `-k` alone pick up an existing TGT from KRB5CCNAME
            # (klist / kinit / impacket-getTGT output) when no secret is supplied.
            # Any of password / NT hash / AES key still overrides the cache.
            c.kerberosLogin(self.username, self.password, self.domain,
                            self.lmhash, self.nthash, self.aes_key,
                            self.kdc_host, useCache=True)
        else:
            c = SMBConnection(self.target, self.target, sess_port=self.port, timeout=timeout)
            c.login(self.username, self.password, self.domain, self.lmhash, self.nthash)
        return c

    # -- delivery ----------------------------------------------------------
    def upload_payload(self, conn):
        data = PAYLOAD_PS1.encode("utf-8")
        pos = {"i": 0}

        def cb(size):
            chunk = data[pos["i"]:pos["i"] + size]
            pos["i"] += len(chunk)
            return chunk

        conn.putFile("ADMIN$", self.script_remote_path, cb)
        log("[+] Uploaded payload -> C:\\Windows\\%s (%d bytes)" % (self.script_remote_path, len(data)))

    def upload_edit(self, conn):
        with open(self.edit_path, "rb") as f:
            data = f.read()
        try:
            conn.createDirectory("ADMIN$", self.tool_dir_remote)
        except Exception:
            pass  # directory may already exist (e.g. --keep from a prior run)
        pos = {"i": 0}

        def cb(size):
            chunk = data[pos["i"]:pos["i"] + size]
            pos["i"] += len(chunk)
            return chunk

        conn.putFile("ADMIN$", self.edit_remote_path, cb)
        log("[+] Uploaded edit.exe -> %s\\edit.exe (%d bytes); 'edit' is on PATH" % (
            self.tool_dir_win, len(data)))

    def _bin_path(self, rows, cols):
        # NB: powershell.exe launched *directly* as a SCM service image fails to
        # initialise in session 0; wrapping in `cmd.exe /c` is required (same
        # reason psexec-style tools do it).
        script = r"C:\Windows\Temp\%s" % self.script_name
        # -EditDir (named) is consumed first; the rest bind positionally. The dir
        # has no spaces, so it needs no quoting inside the cmd /c "..." wrapper.
        editarg = (" -EditDir %s" % self.tool_dir_win) if self.edit_path else ""
        inner = ('%s -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -File %s%s '
                 '%s %s %s %d %d %s') % (POWERSHELL, script, editarg, self.pipe_out,
                                         self.pipe_in, self.pipe_ctl, rows, cols, self.command)
        return r'%s /c "%s"' % (COMSPEC, inner)

    def start_service(self, rows, cols):
        # Use a throwaway connection: hRStartServiceW blocks ~30s (the launched
        # process is not a real service and never checks in with the SCM), so it
        # runs in a background thread that poisons this connection. We never
        # reuse it; cleanup opens fresh connections.
        svc_conn = self._connect()
        rpc = transport.SMBTransport(self.target, self.port, r'\svcctl', smb_connection=svc_conn)
        dce = rpc.get_dce_rpc()
        dce.connect()
        dce.bind(scmr.MSRPC_UUID_SCMR)
        scm = scmr.hROpenSCManagerW(dce)['lpScHandle']

        binpath = self._bin_path(rows, cols)
        svc = scmr.hRCreateServiceW(
            dce, scm, self.service_name + '\x00', self.service_name + '\x00',
            dwServiceType=scmr.SERVICE_WIN32_OWN_PROCESS,
            dwStartType=scmr.SERVICE_DEMAND_START,
            dwErrorControl=scmr.SERVICE_ERROR_IGNORE,
            lpBinaryPathName=binpath + '\x00',
        )['lpServiceHandle']
        log("[+] Created service '%s'" % self.service_name)

        def _start():
            try:
                scmr.hRStartServiceW(dce, svc)
            except Exception:
                pass  # expected: ERROR_SERVICE_REQUEST_TIMEOUT (the pty is already up)
        threading.Thread(target=_start, daemon=True).start()
        log("[+] Service launched -> ConPTY payload starting")
        return svc_conn  # keep a reference alive; not reused

    def cleanup(self):
        """Stop/delete the service and remove the payload, on fresh connections."""
        if self.keep:
            log("[*] --keep set: leaving service '%s' and payload in place" % self.service_name)
            return
        try:
            c = self._connect()
            rpc = transport.SMBTransport(self.target, self.port, r'\svcctl', smb_connection=c)
            dce = rpc.get_dce_rpc()
            dce.connect()
            dce.bind(scmr.MSRPC_UUID_SCMR)
            scm = scmr.hROpenSCManagerW(dce)['lpScHandle']
            svc = scmr.hROpenServiceW(dce, scm, self.service_name + '\x00')['lpServiceHandle']
            try:
                scmr.hRControlService(dce, svc, scmr.SERVICE_CONTROL_STOP)
            except Exception:
                pass
            scmr.hRDeleteService(dce, svc)
            log("[+] Service '%s' deleted" % self.service_name)
            try:
                c.deleteFile("ADMIN$", self.script_remote_path)
                log("[+] Payload file removed")
            except Exception as e:
                log("[!] Could not delete payload file: %s" % e)
            if self.edit_path:
                try:
                    c.deleteFile("ADMIN$", self.edit_remote_path)
                    c.deleteDirectory("ADMIN$", self.tool_dir_remote)
                    log("[+] edit.exe removed")
                except Exception as e:
                    log("[!] Could not delete edit.exe: %s" % e)
            c.close()
        except Exception as e:
            log("[!] Cleanup error: %s" % e)

    # -- sweep leftovers (--cleanup) ---------------------------------------
    def cleanup_leftovers(self):
        """Remove on-target artifacts this tool leaves behind - the payload
        .ps1, the per-session tool dir, and the service - including those from
        crashed or --keep sessions whose random token we no longer know. Matches
        everything named <ARTIFACT_PREFIX>* under C:\\Windows\\Temp and in the
        service database. Does not spawn a shell. Returns the count removed."""
        removed = 0
        try:
            c = self._connect()
        except Exception as e:
            log("[!] Could not connect: %s" % e)
            return 0
        log("[+] Authenticated to %s as %s\\%s (%s)" % (
            self.target, self.domain or ".", self.username, c.getServerOS()))

        # 1) Files and tool dirs under C:\Windows\Temp (served as ADMIN$\Temp).
        try:
            entries = c.listPath("ADMIN$", r"Temp\%s*" % ARTIFACT_PREFIX)
        except Exception as e:
            entries = []
            log("[!] Could not list C:\\Windows\\Temp: %s" % e)
        for e in entries:
            name = e.get_longname()
            if name in (".", ".."):
                continue
            rel = r"Temp\%s" % name
            try:
                if e.is_directory():
                    removed += self._rmtree_admin(c, rel)
                else:
                    c.deleteFile("ADMIN$", rel)
                    removed += 1
                    log("[+] Removed C:\\Windows\\%s" % rel)
            except Exception as ex:
                log("[!] Could not remove C:\\Windows\\%s: %s" % (rel, ex))

        # 2) Leftover services.
        removed += self._delete_services_by_prefix(c)

        try:
            c.close()
        except Exception:
            pass
        if removed:
            log("[*] Cleanup complete: %d item(s) removed." % removed)
        else:
            log("[*] Nothing to clean up (no %s* artifacts found)." % ARTIFACT_PREFIX)
        return removed

    def _rmtree_admin(self, c, rel_dir):
        """Delete a directory under ADMIN$ and everything inside it. Returns the
        number of entries removed (files + the dir itself)."""
        n = 0
        try:
            children = c.listPath("ADMIN$", rel_dir + r"\*")
        except Exception as ex:
            children = []
            log("[!] Could not list C:\\Windows\\%s: %s" % (rel_dir, ex))
        for e in children:
            name = e.get_longname()
            if name in (".", ".."):
                continue
            child = rel_dir + "\\" + name
            try:
                if e.is_directory():
                    n += self._rmtree_admin(c, child)
                else:
                    c.deleteFile("ADMIN$", child)
                    n += 1
            except Exception as ex:
                log("[!] Could not remove C:\\Windows\\%s: %s" % (child, ex))
        try:
            c.deleteDirectory("ADMIN$", rel_dir)
            n += 1
            log("[+] Removed C:\\Windows\\%s\\" % rel_dir)
        except Exception as ex:
            log("[!] Could not remove dir C:\\Windows\\%s: %s" % (rel_dir, ex))
        return n

    def _delete_services_by_prefix(self, c):
        """Stop and delete every service named <ARTIFACT_PREFIX>*. Returns the
        number deleted."""
        n = 0
        try:
            rpc = transport.SMBTransport(self.target, self.port, r'\svcctl', smb_connection=c)
            dce = rpc.get_dce_rpc()
            dce.connect()
            dce.bind(scmr.MSRPC_UUID_SCMR)
            scm = scmr.hROpenSCManagerW(dce)['lpScHandle']
        except Exception as e:
            log("[!] Could not open the service manager: %s" % e)
            return 0
        try:
            # SERVICE_STATE_ALL: a leftover service is usually stopped/inactive.
            services = scmr.hREnumServicesStatusW(
                dce, scm, dwServiceState=scmr.SERVICE_STATE_ALL)
        except Exception as e:
            log("[!] Could not enumerate services: %s" % e)
            return 0
        for svc in services:
            name = svc['lpServiceName'].rstrip('\x00')
            if not name.startswith(ARTIFACT_PREFIX):
                continue
            try:
                h = scmr.hROpenServiceW(dce, scm, name + '\x00')['lpServiceHandle']
                try:
                    scmr.hRControlService(dce, h, scmr.SERVICE_CONTROL_STOP)
                except Exception:
                    pass  # not running; delete anyway
                scmr.hRDeleteService(dce, h)
                n += 1
                log("[+] Deleted service '%s'" % name)
            except Exception as ex:
                log("[!] Could not delete service '%s': %s" % (name, ex))
        return n

    # -- pipe plumbing -----------------------------------------------------
    def open_pipe(self, conn, pipe_name, for_read, attempts=60):
        tid = conn.connectTree("IPC$")
        last = None
        for _ in range(attempts):
            try:
                conn.waitNamedPipe(tid, pipe_name, timeout=2)
                fid = conn.openFile(
                    tid, "\\" + pipe_name,
                    desiredAccess=(FILE_READ_DATA if for_read else FILE_WRITE_DATA),
                    shareMode=FILE_SHARE_READ | FILE_SHARE_WRITE,
                    creationOption=FILE_NON_DIRECTORY_FILE,
                    creationDisposition=FILE_OPEN,
                )
                return tid, fid
            except Exception as e:
                last = e
                time.sleep(0.5)
        raise RuntimeError("timed out opening pipe '%s': %s" % (pipe_name, last))

    # -- interactive loop --------------------------------------------------
    # Terminal *queries* an app sends to probe the host terminal. Each makes the
    # local terminal reply; over SMB that reply round-trips too slowly and leaks
    # into the app as stray input (e.g. ';rgb:...' or '8;24;80t' at the top of a
    # file in `edit`). tmux answers these itself; we can't, so we drop the query
    # and the app falls back to defaults.
    #
    # OSC colour queries. Apps probe both the dynamic colours (fg/bg/cursor,
    # OSC 10/11/12) and, like `edit`, the whole 16-entry palette (OSC 4;n;? -
    # VTE answers every one; that palette reply, e.g. ';rgb:a6a6/e2e2/2e2e' for
    # colour 2, is the leak Blackbox/Tilix/elementary show). OSC 5;n;? is the
    # special-colour variant. Only the query form (trailing ';?') is matched, so
    # colour *sets* (';rgb:...') pass through untouched.
    #   OSC 10/11/12   ESC ] 1[012] ; ?
    #   OSC 4/5        ESC ] [45] ; <n> ; ?
    _OSC_COLOR_QUERY = re.compile(rb"^\x1b\](?:1[012];|[45];[0-9]+;)\?")
    # OSC 7 cwd report ('ESC]7;file://host/path ST'). The default PowerShell
    # prompt we install emits one on every prompt so the ~C transfer prompt can
    # open in the shell's current folder; we sniff it here and still pass it
    # through, since local terminals use it for their own tab cwd. Terminator
    # is BEL (0x07) or ST (ESC '\'); host is captured to skip past, path kept.
    _OSC_CWD = re.compile(rb"^\x1b\]7;file://[^/\x07\x1b]*/([^\x07\x1b]*)(?:\x07|\x1b\\)$")
    # CSI queries that elicit a reply. We match the *whole* CSI sequence so normal
    # output (SGR colours, cursor moves, mode sets ?...h/l, title push/pop 22/23 t)
    # is never touched - only these report requests are dropped:
    #   DA1/2/3     ESC [ [>=]? digits c       -> ESC [ ? ... c
    #   DSR         ESC [ ?? digits n          -> ESC [ ... n / ESC [ r ; c R
    #   kitty kbd   ESC [ ? u                  -> ESC [ ? flags u
    #   DECRQM      ESC [ ? digits/;  $ p      -> ESC [ ? ... $ y
    #   XTVERSION   ESC [ > digits? q          -> DCS > | ... ST
    #   window ops  ESC [ (14|16|18|19|20|21) t-> ESC [ 8 ; r ; c t  etc.
    _CSI_QUERY = re.compile(rb"""^\x1b\[(?:
          [>=]?[0-9]*c
        | \??[0-9]+n
        | \?u
        | \?[0-9;]*\$p
        | >[0-9]*q
        | (?:14|16|18|19|20|21)t
        )$""", re.VERBOSE)

    def _filter_output(self, data):
        """Strip terminal *queries* from pty output so the local terminal never
        replies to them (its reply would leak into the app over the slow SMB
        channel). Streaming: a partial sequence is carried in self._osc_buf across
        reads. States: 0=normal, 1=after ESC, 2=inside OSC, 3=ESC inside OSC,
        4=inside CSI.
        """
        res = bytearray()
        buf = self._osc_buf
        st = self._osc_state
        for byte in data:
            if st == 0:
                if byte == 0x1b:            # ESC - might begin OSC or CSI
                    buf = bytearray((0x1b,))
                    st = 1
                else:
                    res.append(byte)
            elif st == 1:
                if byte == 0x5d:            # ']' -> OSC introducer
                    buf.append(byte)
                    st = 2
                elif byte == 0x5b:          # '[' -> CSI introducer
                    buf.append(byte)
                    st = 4
                else:                       # not OSC/CSI; flush ESC and reprocess
                    res.extend(buf)
                    buf = bytearray()
                    if byte == 0x1b:
                        buf = bytearray((0x1b,))
                        st = 1
                    else:
                        res.append(byte)
                        st = 0
            elif st == 2:
                buf.append(byte)
                if byte == 0x07:            # BEL terminator
                    res.extend(self._emit_osc(buf)); buf = bytearray(); st = 0
                elif byte == 0x1b:          # maybe start of ST (ESC '\')
                    st = 3
                elif len(buf) > 512:        # runaway; pass through untouched
                    res.extend(buf); buf = bytearray(); st = 0
            elif st == 3:
                buf.append(byte)
                if byte == 0x5c:            # '\' -> ST terminator
                    res.extend(self._emit_osc(buf)); buf = bytearray(); st = 0
                else:
                    st = 2                  # lone ESC inside OSC; keep collecting
            else:  # st == 4: inside CSI, collecting params/intermediates
                if byte == 0x1b:            # ESC aborts this CSI; flush, restart
                    res.extend(buf)
                    buf = bytearray((0x1b,)); st = 1
                elif 0x40 <= byte <= 0x7e:  # final byte -> sequence complete
                    buf.append(byte)
                    res.extend(self._emit_csi(buf)); buf = bytearray(); st = 0
                elif 0x20 <= byte <= 0x3f:  # params (0x30-0x3f) / intermediates
                    buf.append(byte)
                    if len(buf) > 128:      # runaway; pass through untouched
                        res.extend(buf); buf = bytearray(); st = 0
                else:                       # stray C0 control; flush and reprocess
                    res.extend(buf); buf = bytearray(); st = 0
                    res.append(byte)
        self._osc_buf = buf
        self._osc_state = st
        return bytes(res)

    def _emit_osc(self, buf):
        """A complete OSC sequence: drop it if it is a colour query, else keep
        it. OSC 7 cwd reports are also sniffed (self.rcwd) on the way through."""
        b = bytes(buf)
        m = self._OSC_CWD.match(b)
        if m:
            self._update_rcwd_from_osc7(m.group(1))
        return b"" if self._OSC_COLOR_QUERY.match(b) else b

    def _update_rcwd_from_osc7(self, path_bytes):
        """Decode an OSC 7 'file://host/<path>' payload and, if it parses as a
        Windows drive-letter path, update self.rcwd so the ~C transfer prompt
        opens in the shell's current dir. The remote prompt sends $PWD.Path with
        '\\' already turned into '/'; URL-decode then flip the slashes back.
        Unparseable payloads are ignored (self.rcwd keeps its prior value)."""
        try:
            s = urllib.parse.unquote(path_bytes.decode("utf-8", "replace"))
        except Exception:
            return
        p = s.replace("/", "\\")
        if re.match(r"^[A-Za-z]:(\\|$)", p):
            self.rcwd = normalize_win_path(p)

    def _emit_csi(self, buf):
        """A complete CSI sequence: drop it if it is a terminal query, else keep it."""
        return b"" if self._CSI_QUERY.match(bytes(buf)) else bytes(buf)

    # Terminal query *replies* that leak back up stdin when the local terminal
    # (not us) answers a query the app sent - e.g. VTE terminals (Blackbox, Tilix,
    # elementary) answer `edit`'s OSC 4 palette queries and the reports arrive in
    # the file as ';rgb:a6a6/e2e2/2e2e' (palette colour 2) plus a Ctrl-G (the BEL
    # terminator). We can't stop the terminal replying, so we strip the reply here
    # before forwarding stdin to the pty.
    #
    # OSC: a human never types ESC], and the terminal only ever sends an OSC up the
    # tty as a reply to a query the app made (colours, clipboard, ...), so we drop
    # *every* complete OSC on stdin - no need to enumerate which (see _emit_in_osc).
    # CSI: match only reply shapes; arrow/nav/function keys are CSI ending in @-~
    # letters or '~', never the c/n/R/u/t/$y finals below, so they pass through.
    _IN_CSI_REPLY = re.compile(rb"""^\x1b\[(?:
          [?>=]?[0-9;]*c          # DA1/2/3 reply (ESC[?...c etc.)
        | \??[0-9]+n              # DSR reply (ESC[0n / ESC[?...n)
        | [0-9]+;[0-9]+R          # cursor-position report (ESC[row;colR)
        | \?[0-9;]*u              # kitty-keyboard flags reply (ESC[?...u)
        | \?[0-9;]*\$y            # DECRPM reply (ESC[?...$y)
        | [0-9]+(?:;[0-9]+)*t     # window-size report (ESC[8;r;ct etc.)
        )$""", re.VERBOSE)

    def _filter_input(self, data):
        """Strip terminal query *replies* from stdin before they reach the remote
        app. Carries a partial sequence across reads in self._in_buf. A dangling
        lone ESC (st 1) is flushed at end of call so the Escape key is never held;
        replies arrive atomically so this does not miss them. States: 0=normal,
        1=after ESC, 2=inside OSC, 3=ESC inside OSC, 4=inside CSI, 5=inside DCS,
        6=ESC inside DCS.
        """
        res = bytearray()
        buf = self._in_buf
        st = self._in_state

        def emit_osc():
            return b""   # any complete OSC on stdin is a query reply; drop it

        def emit_csi():
            return b"" if self._IN_CSI_REPLY.match(bytes(buf)) else bytes(buf)

        for byte in data:
            if st == 0:
                if byte == 0x1b:
                    buf = bytearray((0x1b,)); st = 1
                else:
                    res.append(byte)
            elif st == 1:                   # after ESC
                if byte == 0x5d:            # ']' -> OSC
                    buf.append(byte); st = 2
                elif byte == 0x5b:          # '[' -> CSI
                    buf.append(byte); st = 4
                elif byte == 0x50:          # 'P' -> DCS
                    buf.append(byte); st = 5
                else:                       # not a reply introducer; flush ESC, reprocess
                    res.extend(buf); buf = bytearray()
                    if byte == 0x1b:
                        buf = bytearray((0x1b,)); st = 1
                    else:
                        res.append(byte); st = 0
            elif st == 2:                   # inside OSC
                buf.append(byte)
                if byte == 0x07:            # BEL
                    res.extend(emit_osc()); buf = bytearray(); st = 0
                elif byte == 0x1b:          # maybe ST (ESC '\')
                    st = 3
                elif len(buf) > 512:        # runaway; forward untouched
                    res.extend(buf); buf = bytearray(); st = 0
            elif st == 3:                   # ESC inside OSC
                buf.append(byte)
                if byte == 0x5c:            # ST terminator
                    res.extend(emit_osc()); buf = bytearray(); st = 0
                else:
                    st = 2
            elif st == 4:                   # inside CSI
                if byte == 0x1b:            # ESC aborts; flush, restart
                    res.extend(buf); buf = bytearray((0x1b,)); st = 1
                elif 0x40 <= byte <= 0x7e:  # final byte
                    buf.append(byte)
                    res.extend(emit_csi()); buf = bytearray(); st = 0
                elif 0x20 <= byte <= 0x3f:  # params / intermediates
                    buf.append(byte)
                    if len(buf) > 128:      # runaway; forward untouched
                        res.extend(buf); buf = bytearray(); st = 0
                else:                       # stray control; flush and reprocess
                    res.extend(buf); buf = bytearray(); st = 0
                    res.append(byte)
            elif st == 5:                   # inside DCS
                buf.append(byte)
                if byte == 0x1b:
                    st = 6
                elif len(buf) > 512:
                    res.extend(buf); buf = bytearray(); st = 0
            else:  # st == 6: ESC inside DCS
                buf.append(byte)
                if byte == 0x5c:            # ST -> drop whole DCS (never user input)
                    buf = bytearray(); st = 0
                else:
                    st = 5
        # Never hold a lone ESC across reads: it would stall the Escape key. Replies
        # arrive atomically, so flushing a dangling ESC can't lose one.
        if st == 1:
            res.extend(buf); buf = bytearray(); st = 0
        self._in_buf = buf
        self._in_state = st
        return bytes(res)

    _CUR_SHOW = b"\x1b[?25h"
    _CUR_HIDE = b"\x1b[?25l"
    _CURSOR_IDLE = 0.02   # 20 ms: how long output must be quiet before the
                          # deferred show-cursor is written back out.

    def _defer_cursor_show(self, data):
        """Fold back-to-back PSReadLine renders under one 'cursor hidden'
        bracket by stripping a trailing CSI ?25h (show cursor) and flagging it
        pending; _cursor_restorer emits it later. If the stream itself ends
        with CSI ?25l (hide) - e.g. vim - we clear the pending flag so the
        cursor stays hidden as the app intended.

        Only the LAST pair in the chunk matters: any interleaved show/hide
        earlier in the chunk is left as-is (there is no gap between them for
        the terminal to render a wrong-position cursor into).
        """
        last_show = data.rfind(self._CUR_SHOW)
        last_hide = data.rfind(self._CUR_HIDE)
        if last_show > last_hide:
            data = data[:last_show] + data[last_show + len(self._CUR_SHOW):]
            self._cursor_pending_show = True
        elif last_hide > last_show:
            self._cursor_pending_show = False
        return data

    def _cursor_restorer(self):
        """Background thread: once pty output has been idle for _CURSOR_IDLE
        seconds, put back the show-cursor that _defer_cursor_show held. During
        fast typing, renders arrive closer together than that, so the cursor
        stays hidden across them and never flashes at the vestigial position."""
        out = sys.stdout.buffer
        step = self._CURSOR_IDLE / 2
        while not self.stop.wait(step):
            if not self._cursor_pending_show:
                continue
            if time.monotonic() - self._cursor_last_write < self._CURSOR_IDLE:
                continue
            with self.io_lock:
                if not self._cursor_pending_show:
                    continue
                out.write(self._CUR_SHOW)
                out.flush()
                self._cursor_pending_show = False

    def reader_loop(self, conn, tid, fid):
        """pty output (remote) -> local stdout."""
        out = sys.stdout.buffer
        try:
            while not self.stop.is_set():
                try:
                    data = conn.readFile(tid, fid, bytesToRead=65536, singleCall=True)
                except Exception:
                    # Any read failure means the channel is gone (remote process
                    # exited, or we shut the socket down on disconnect) - just stop.
                    break
                if not data:
                    break
                data = self._filter_output(data)
                if not data:
                    continue
                data = self._defer_cursor_show(data)
                # Serialize with the local command prompt so remote output never
                # interleaves with it (see _command_prompt).
                with self.io_lock:
                    if data:
                        out.write(data)
                        out.flush()
                    self._cursor_last_write = time.monotonic()
        finally:
            self.stop.set()

    def writer_loop(self, conn, tid, fid):
        """local stdin -> pty input (remote)."""
        self._win = (conn, tid, fid)
        stdin_fd = sys.stdin.fileno()
        escape_on = self.escape is not None and self._interactive
        try:
            while not self.stop.is_set():
                r, _, _ = select.select([stdin_fd], [], [], 0.2)
                if not r:
                    continue
                data = os.read(stdin_fd, 4096)
                if not data:
                    break
                data = self._filter_input(data)   # strip leaked terminal query replies
                if not data:
                    continue
                if escape_on:
                    self._apply_escape(data)   # sends bytes itself; may open prompt/disconnect
                    if self.stop.is_set():
                        break
                else:
                    try:
                        conn.writeFile(tid, fid, data)
                    except Exception:
                        break
        finally:
            self.stop.set()

    # -- ssh-style escape + file transfer ----------------------------------
    def _send_now(self, data):
        if not data:
            return
        conn, tid, fid = self._win
        try:
            conn.writeFile(tid, fid, data)
        except Exception:
            self.stop.set()

    def _apply_escape(self, data):
        """Forward stdin to the pty, intercepting a line-initial escape char.

        Mirrors ssh: the escape is only recognized as the first byte of a line.
        `<esc>.` disconnects, `<esc>C` opens the smbshell> prompt, `<esc>?` shows
        help, `<esc><esc>` sends one literal escape; any other byte after the
        escape is passed through together with it.
        """
        esc = self.escape
        out = bytearray()

        def flush():
            if out:
                self._send_now(bytes(out))
                del out[:]

        for b in data:
            if self._esc_pending:
                self._esc_pending = False
                if b == esc:                         # <esc><esc> -> literal escape
                    out.append(esc)
                    self._at_line_start = False
                elif b == 0x2e:                      # '.' -> disconnect
                    flush()
                    log("\r\n[*] Escape '.' - closing session.")
                    self.stop.set()
                    return
                elif b in (0x43, 0x63):              # 'C'/'c' -> command prompt
                    flush()
                    self._command_prompt()
                    self._at_line_start = True
                elif b == 0x3f:                      # '?' -> help
                    flush()
                    self._print_escape_help()
                    self._at_line_start = True
                else:                                # unrecognized: send esc + byte
                    out.append(esc)
                    out.append(b)
                    self._at_line_start = b in (0x0d, 0x0a)
            elif self._at_line_start and b == esc:
                self._esc_pending = True             # hold; decide on next byte
            else:
                out.append(b)
                self._at_line_start = b in (0x0d, 0x0a)
        flush()

    def _print_escape_help(self):
        ec = escape_display(self.escape)
        lines = [
            "",
            "Supported escape sequences (type at the start of a line):",
            "  %s.   terminate the session" % ec,
            "  %sC   open the smbshell> prompt (get/put file transfer)" % ec,
            "  %s?   display this list" % ec,
            "  %s%s   send a literal '%s'" % (ec, ec, ec),
            "",
        ]
        with self.io_lock:
            sys.stdout.write("\r\n" + "\r\n".join(lines) + "\r\n")
            sys.stdout.flush()

    def _pr(self, msg=""):
        """Write one line to the local terminal with a CR+LF (we stay in raw mode,
        where a bare '\\n' would not return the cursor to the left margin)."""
        sys.stdout.buffer.write((msg + "\r\n").encode("utf-8", "replace"))
        sys.stdout.buffer.flush()

    def _read_line_raw(self, prompt):
        """Read one input line while the terminal stays in raw mode.

        We can't rely on cooked-mode line discipline here (the session keeps the
        tty raw for the pty), so echo and editing are done by hand. Returns the
        line, or None to leave the prompt (Ctrl-C / Ctrl-D / EOF).
        """
        fd = self._stdin_fd
        sys.stdout.buffer.write(prompt.encode())
        sys.stdout.buffer.flush()
        buf = bytearray()
        while True:
            try:
                ch = os.read(fd, 1)
            except OSError:
                return None
            if not ch:                       # EOF
                return None
            b = ch[0]
            if b in (0x0d, 0x0a):            # Enter
                sys.stdout.buffer.write(b"\r\n")
                sys.stdout.buffer.flush()
                return buf.decode("utf-8", "replace")
            if b == 0x03:                    # Ctrl-C -> cancel, leave prompt
                sys.stdout.buffer.write(b"^C\r\n")
                sys.stdout.buffer.flush()
                return None
            if b == 0x04:                    # Ctrl-D -> leave prompt if line empty
                if not buf:
                    sys.stdout.buffer.write(b"\r\n")
                    sys.stdout.buffer.flush()
                    return None
                continue
            if b in (0x7f, 0x08):            # Backspace / DEL
                if buf:
                    buf.pop()
                    sys.stdout.buffer.write(b"\b \b")
                    sys.stdout.buffer.flush()
                continue
            if b == 0x15:                    # Ctrl-U -> clear line
                if buf:
                    sys.stdout.buffer.write(b"\b \b" * len(buf))
                    sys.stdout.buffer.flush()
                    del buf[:]
                continue
            if b == 0x09:                    # Tab -> path completion
                self._complete_line(prompt, buf)
                continue
            if b == 0x0c:                    # Ctrl-L -> clear screen, redraw
                sys.stdout.buffer.write(b"\x1b[H\x1b[2J")
                self._redraw(prompt, buf)
                continue
            if b < 0x20:                     # ignore other control bytes
                continue
            buf.append(b)
            sys.stdout.buffer.write(ch)      # echo the raw byte (UTF-8 safe)
            sys.stdout.buffer.flush()

    def _redraw(self, prompt, buf):
        """Repaint the current input line (used after a completion rewrites it)."""
        sys.stdout.buffer.write(b"\r\x1b[K")          # CR + clear to end of line
        sys.stdout.buffer.write(prompt.encode("utf-8", "replace"))
        sys.stdout.buffer.write(bytes(buf))
        sys.stdout.buffer.flush()

    @staticmethod
    def _completion_target(cmd, argno):
        """Map (command, 1-based arg index) to (scope, dirs_only), or None."""
        table = {
            "put": {1: ("local", False), 2: ("remote", False)},
            "upload": {1: ("local", False), 2: ("remote", False)},
            "get": {1: ("remote", False), 2: ("local", False)},
            "download": {1: ("remote", False), 2: ("local", False)},
            "ls": {1: ("remote", False)},
            "dir": {1: ("remote", False)},
            "lls": {1: ("local", False)},
            "ldir": {1: ("local", False)},
            "cd": {1: ("remote", True)},
            "rcd": {1: ("remote", True)},
            "lcd": {1: ("local", True)},
        }
        return table.get(cmd, {}).get(argno)

    def _local_matches(self, word, dirs_only):
        """Local filesystem completions for `word` as (replacement, is_dir)."""
        import glob
        out = []
        home = os.path.expanduser("~")
        for p in glob.glob(os.path.expanduser(word) + "*"):
            is_dir = os.path.isdir(p)
            if dirs_only and not is_dir:
                continue
            repl = p
            if word.startswith("~") and p.startswith(home):   # re-contract ~
                repl = "~" + p[len(home):]
            out.append((repl, is_dir))
        return sorted(out, key=lambda x: x[0].lower())

    def _remote_matches(self, word, dirs_only):
        """Remote (SMB) completions for `word` as (replacement, is_dir)."""
        w = word.replace("/", "\\")
        idx = w.rfind("\\")
        dirpart, base = (w[:idx + 1], w[idx + 1:]) if idx >= 0 else ("", w)
        listdir = self._resolve_remote(dirpart) if dirpart else self.rcwd
        try:
            share, rel = split_remote(listdir)
        except ValueError:
            return []
        pattern = (rel.rstrip("\\") + "\\*") if rel else "*"
        try:
            conn = self._connect()
        except Exception:
            return []
        try:
            entries = conn.listPath(share, pattern)
        except Exception:
            return []
        finally:
            try:
                conn.close()
            except Exception:
                pass
        out = []
        bl = base.lower()
        for f in entries:
            name = f.get_longname()
            if name in (".", ".."):
                continue
            if not name.lower().startswith(bl):
                continue
            is_dir = f.is_directory()
            if dirs_only and not is_dir:
                continue
            out.append((dirpart + name, is_dir))
        return sorted(out, key=lambda x: x[0].lower())

    def _complete_line(self, prompt, buf):
        """Tab completion for the path token under the cursor (always at end)."""
        s = bytes(buf).decode("utf-8", "replace")
        parts = s.split(" ")
        word = parts[-1]
        before = [p for p in parts[:-1] if p != ""]
        if not before:
            return                       # still typing the command itself
        tgt = self._completion_target(before[0].lower(), len(before))
        if not tgt:
            return
        scope, dirs_only = tgt
        if scope == "local":
            matches, sep, word_cmp = self._local_matches(word, dirs_only), os.sep, word
        else:
            matches, sep, word_cmp = self._remote_matches(word, dirs_only), "\\", word.replace("/", "\\")
        if not matches:
            return
        repls = [m[0] for m in matches]
        if len(matches) == 1:
            repl, is_dir = matches[0]
            parts[-1] = repl + (sep if is_dir else "")
            buf[:] = " ".join(parts).encode("utf-8")
            self._redraw(prompt, buf)
            return
        common = os.path.commonprefix(repls)
        if len(common) > len(word_cmp):
            parts[-1] = common
            buf[:] = " ".join(parts).encode("utf-8")
            self._redraw(prompt, buf)
        else:                            # ambiguous -> list candidates
            self._pr("")
            names = []
            for repl, is_dir in matches:
                base = re.split(r"[\\/]", repl)[-1]
                names.append(base + (sep if is_dir else ""))
            self._pr("  ".join(names))
            self._redraw(prompt, buf)

    def _resolve_remote(self, p):
        """Resolve a user-typed remote path against the prompt's working dir.

        Absolute ('C:\\...') stays as-is; a leading '\\' is rooted on the current
        drive; anything else is taken relative to self.rcwd. '.'/'..' collapse.
        """
        q = p.replace("/", "\\")
        if re.match(r"^[A-Za-z]:\\", q):
            full = q
        elif q.startswith("\\"):
            full = self.rcwd.split(":", 1)[0] + ":" + q
        else:
            full = self.rcwd.rstrip("\\") + "\\" + q
        return normalize_win_path(full)

    def _command_prompt(self):
        """Local prompt for get/put. Stays in raw mode; Ctrl-C/Ctrl-D or an empty
        line resumes the pty session."""
        # Hold io_lock for the whole prompt so reader_loop can't print over it.
        with self.io_lock:
            # The pty-side renderer (PSReadLine) may have left the cursor
            # hidden - we strip and defer its show-cursor to kill a per-keystroke
            # flicker. Make sure it is visible before we own stdout for the
            # transfer prompt.
            if self._cursor_pending_show:
                sys.stdout.buffer.write(self._CUR_SHOW)
                self._cursor_pending_show = False
            self._pr()
            self._pr("[*] Transfer prompt - 'help' for commands, "
                     "empty line (or Ctrl-C) to resume.")
            while True:
                line = self._read_line_raw("smbshell %s> " % self.rcwd)
                if line is None:             # Ctrl-C / Ctrl-D / EOF -> resume
                    break
                line = line.strip()
                if not line:                 # blank line -> resume
                    break
                if not self._run_transfer_cmd(line):
                    break
            self._pr()

    @staticmethod
    def _split_cmd(line):
        """Tokenize a prompt line. Uses non-POSIX mode so Windows backslashes are
        kept literally (POSIX mode would treat '\\' as an escape), then strips any
        surrounding quotes so paths with spaces can be quoted."""
        toks = shlex.split(line, posix=False)
        out = []
        for t in toks:
            if len(t) >= 2 and t[0] == t[-1] and t[0] in ("\"", "'"):
                t = t[1:-1]
            out.append(t)
        return out

    def _run_transfer_cmd(self, line):
        """Execute one prompt command. Returns False to resume the session."""
        try:
            parts = self._split_cmd(line)
        except ValueError as e:
            self._pr("[!] parse error: %s" % e)
            return True
        if not parts:
            return True
        cmd = parts[0].lower()
        args = parts[1:]
        if cmd in ("get", "download"):
            self._do_get(args)
        elif cmd in ("put", "upload"):
            self._do_put(args)
        elif cmd in ("ls", "dir"):
            self._do_ls(args)
        elif cmd in ("lls", "ldir"):
            self._do_lls(args)
        elif cmd in ("cd", "rcd"):
            if args:
                self.rcwd = self._resolve_remote(args[0])
            self._pr("remote dir: %s" % self.rcwd)
        elif cmd in ("pwd", "rpwd"):
            self._pr("remote dir: %s" % self.rcwd)
        elif cmd == "lpwd":
            self._pr("local dir:  %s" % os.getcwd())
        elif cmd == "lcd":
            if not args:
                self._pr("usage: lcd <local-dir>")
            else:
                try:
                    os.chdir(os.path.expanduser(args[0]))
                    self._pr("local dir:  %s" % os.getcwd())
                except OSError as e:
                    self._pr("[!] lcd failed: %s" % e)
        elif cmd in ("clear", "cls"):
            sys.stdout.buffer.write(b"\x1b[H\x1b[2J")
            sys.stdout.buffer.flush()
        elif cmd in ("help", "?"):
            self._pr("  get <remote> [local]   download to the local current folder (keeps the name)")
            self._pr("  put <local> [remote]   upload (to the remote dir below if no path given)")
            self._pr("  ls [remote|glob]       list a remote dir, or files matching a glob (e.g. ls *.txt)")
            self._pr("  lls [local|glob]       list a local dir, or files matching a glob (e.g. lls *.txt)")
            self._pr("  cd [dir] / pwd         show or change the remote dir (base for relative paths)")
            self._pr("  lcd [dir] / lpwd       show or change the local dir")
            self._pr("  clear / cls / Ctrl-L   clear the screen")
            self._pr("  exit / <empty line>    leave this prompt, back to the shell")
            self._pr("  (to end the whole session, use the '%s.' escape)" % escape_display(self.escape))
            self._pr("  a relative remote path is taken under the remote dir; 'C:\\...' is absolute")
        elif cmd in ("exit", "quit"):
            return False            # leave the prompt only; resume the shell
        else:
            self._pr("[!] unknown command: %s (try 'help')" % cmd)
        return True

    def _do_get(self, args):
        if not args:
            self._pr("usage: get <remote-path> [local-path]")
            return
        remote = self._resolve_remote(args[0])
        local = args[1] if len(args) > 1 else (
            os.path.basename(remote.replace("\\", "/").rstrip("/")) or "download.bin")
        try:
            share, path = split_remote(remote)
        except ValueError as e:
            self._pr("[!] %s" % e)
            return
        try:
            conn = self._connect()
        except Exception as e:
            self._pr("[!] connect failed: %s" % e)
            return
        count = {"n": 0}
        t0 = time.time()
        try:
            with open(local, "wb") as f:
                def cb(chunk):
                    f.write(chunk)
                    count["n"] += len(chunk)
                conn.getFile(share, path, cb)
            self._pr("[+] got %s -> %s  (%s in %.1fs)" % (
                remote, local, human_bytes(count["n"]), time.time() - t0))
        except Exception as e:
            self._pr("[!] get failed: %s" % e)
            if count["n"] == 0:
                try:
                    os.remove(local)
                except OSError:
                    pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _do_put(self, args):
        if not args:
            self._pr("usage: put <local-path> [remote-path]")
            return
        local = os.path.expanduser(args[0])
        if not os.path.isfile(local):
            self._pr("[!] local file not found: %s" % local)
            return
        # No remote given -> upload into the remote dir with the same name. A
        # remote ending in '\' is a directory; keep the local basename.
        if len(args) > 1:
            remote = self._resolve_remote(args[1])
            if args[1].rstrip().endswith(("\\", "/")):
                remote = remote.rstrip("\\") + "\\" + os.path.basename(local)
        else:
            remote = self.rcwd.rstrip("\\") + "\\" + os.path.basename(local)
        try:
            share, path = split_remote(remote)
        except ValueError as e:
            self._pr("[!] %s" % e)
            return
        try:
            data = open(local, "rb").read()
        except OSError as e:
            self._pr("[!] cannot read local file: %s" % e)
            return
        pos = {"i": 0}

        def cb(size):
            chunk = data[pos["i"]:pos["i"] + size]
            pos["i"] += len(chunk)
            return chunk

        try:
            conn = self._connect()
        except Exception as e:
            self._pr("[!] connect failed: %s" % e)
            return
        t0 = time.time()
        try:
            conn.putFile(share, path, cb)
            self._pr("[+] put %s -> %s  (%s in %.1fs)" % (
                local, remote, human_bytes(len(data)), time.time() - t0))
        except Exception as e:
            self._pr("[!] put failed: %s (does the remote directory exist?)" % e)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _print_listing(self, label, dirs, files):
        self._pr("%s:" % label)
        if not dirs and not files:
            self._pr("  (empty)")
        for name in sorted(dirs, key=str.lower):
            self._pr("  <DIR>  %12s  %s" % ("", name))
        for name, size in sorted(files, key=lambda x: x[0].lower()):
            self._pr("  %5s  %12s  %s" % ("", human_bytes(size), name))

    def _do_ls(self, args):
        arg = args[0].replace("/", "\\") if args else None
        # A trailing glob (e.g. `ls *.txt` or `ls C:\dir\*.log`) is passed to the
        # SMB server as a native search wildcard rather than listing a directory.
        if arg is not None and glob.has_magic(arg.rsplit("\\", 1)[-1]):
            idx = arg.rfind("\\")
            dirpart, globpart = (arg[:idx], arg[idx + 1:]) if idx != -1 else ("", arg)
            if re.match(r"^[A-Za-z]:$", dirpart):
                dirpart += "\\"  # keep a drive root like 'C:' rooted
            target = self._resolve_remote(dirpart) if dirpart else self.rcwd
            try:
                share, path = split_remote(target)
            except ValueError as e:
                self._pr("[!] %s" % e)
                return
            pattern = (path.rstrip("\\") + "\\" + globpart) if path else globpart
        else:
            target = self._resolve_remote(arg) if arg else self.rcwd
            try:
                share, path = split_remote(target)
            except ValueError as e:
                self._pr("[!] %s" % e)
                return
            pattern = (path.rstrip("\\") + "\\*") if path else "*"
        try:
            conn = self._connect()
        except Exception as e:
            self._pr("[!] connect failed: %s" % e)
            return
        try:
            entries = conn.listPath(share, pattern)
        except Exception as e:
            self._pr("[!] ls failed: %s" % e)
            return
        finally:
            try:
                conn.close()
            except Exception:
                pass
        dirs, files = [], []
        for f in entries:
            name = f.get_longname()
            if name in (".", ".."):
                continue
            if f.is_directory():
                dirs.append(name)
            else:
                files.append((name, f.get_filesize()))
        self._print_listing(target, dirs, files)

    def _do_lls(self, args):
        arg = os.path.expanduser(args[0]) if args else "."
        if glob.has_magic(arg):
            # A glob pattern (e.g. `lls *.txt`): list only matching entries.
            matches = glob.glob(arg)
            header = os.path.abspath(os.path.dirname(arg) or ".")
            entries = [(os.path.basename(m), m) for m in matches]
        else:
            try:
                names = os.listdir(arg)
            except OSError as e:
                self._pr("[!] lls failed: %s" % e)
                return
            header = os.path.abspath(arg)
            entries = [(name, os.path.join(arg, name)) for name in names]
        dirs, files = [], []
        for name, full in entries:
            if os.path.isdir(full):
                dirs.append(name)
            else:
                try:
                    files.append((name, os.path.getsize(full)))
                except OSError:
                    files.append((name, 0))
        self._print_listing(header, dirs, files)

    def resize_loop(self, conn, tid, fid):
        """On SIGWINCH, send the new terminal size to the pty (ResizePseudoConsole)."""
        last = None
        while not self.stop.is_set():
            self.winch.wait(0.3)
            self.winch.clear()
            if self.stop.is_set():
                break
            try:
                ts = os.get_terminal_size()
                size = (ts.columns, ts.lines)
            except OSError:
                continue
            if size == last:
                continue
            last = size
            try:
                conn.writeFile(tid, fid, ("%d %d\n" % size).encode())
            except Exception:
                break

    def run(self):
        import termios
        import tty

        # Latch SIGWINCH as early as possible (not after raw-mode setup below)
        # so a resize during SMB connect/upload/service-create isn't lost; the
        # resize thread, started much later, picks it up on its first tick.
        prev_winch = None
        if sys.stdin.isatty():
            try:
                prev_winch = signal.signal(signal.SIGWINCH, lambda *_: self.winch.set())
            except (ValueError, OSError):
                prev_winch = None  # not on main thread / unsupported

        ctrl = self._connect()
        log("[+] Authenticated to %s as %s\\%s (%s)" % (
            self.target, self.domain or ".", self.username, ctrl.getServerOS()))
        self.upload_payload(ctrl)
        if self.edit_path:
            self.upload_edit(ctrl)
        ctrl.close()  # delivery only; everything else uses dedicated connections

        # Capture terminal size HERE, not at the top of run(). The SMB work
        # above takes a couple of seconds; sampling now carries the freshest
        # size into the service binpath, so the ConPTY is created at the right
        # dimensions and the first prompt renders correctly. Still falls back
        # to 24x80 when stdout is not a tty.
        rows, cols = 24, 80
        try:
            ts = os.get_terminal_size()
            cols, rows = ts.columns, ts.lines
        except OSError:
            pass

        svc_conn = self.start_service(rows, cols)

        # Dedicated SMB connection per direction (impacket isn't safe for
        # concurrent blocking calls on one socket). The reader waits on blocking
        # reads that may idle for a long time -> long timeout + keepalive.
        conn_out = self._connect(timeout=LONG_TIMEOUT)
        enable_keepalive(conn_out)
        conn_in = self._connect()
        conn_ctl = self._connect()

        hint = "type 'exit' to quit"
        if self.escape is not None and sys.stdin.isatty():
            ec = escape_display(self.escape)
            hint += "; '%sC' for file transfer, '%s?' for escapes" % (ec, ec)
        log("[*] Attaching to ConPTY (%dx%d) ... %s." % (cols, rows, hint))
        tid_out, fid_out = self.open_pipe(conn_out, self.pipe_out, for_read=True)
        tid_in, fid_in = self.open_pipe(conn_in, self.pipe_in, for_read=False)
        tid_ctl, fid_ctl = self.open_pipe(conn_ctl, self.pipe_ctl, for_read=False)

        stdin_fd = sys.stdin.fileno()
        old = None
        interactive = sys.stdin.isatty()
        if interactive:
            old = termios.tcgetattr(stdin_fd)
            tty.setraw(stdin_fd)
        # Share terminal state with the escape/transfer prompt (see _command_prompt).
        self._stdin_fd = stdin_fd
        self._old_termios = old
        self._interactive = interactive

        rt = threading.Thread(target=self.reader_loop, args=(conn_out, tid_out, fid_out), daemon=True)
        rt.start()
        # Prime the resize event so the loop's first tick fires immediately, not
        # after the 300 ms wait. That re-sends the current size to the ConPTY as
        # soon as we are attached, correcting any resize that slipped between
        # the size capture above and the shell actually coming up.
        self.winch.set()
        zt = threading.Thread(target=self.resize_loop, args=(conn_ctl, tid_ctl, fid_ctl), daemon=True)
        zt.start()
        # Puts back the deferred show-cursor once pty output goes quiet.
        ct = threading.Thread(target=self._cursor_restorer, daemon=True)
        ct.start()

        try:
            self.writer_loop(conn_in, tid_in, fid_in)
        except KeyboardInterrupt:
            self.stop.set()
        finally:
            self.stop.set()
            self.winch.set()  # unblock resize thread
            # The reader thread is parked in a blocking SMB read on conn_out; if we
            # disconnected while the remote shell was still alive it will never
            # return on its own, and touching conn_out from here would deadlock on
            # the shared socket. Shut that socket down so the read fails out first.
            try:
                conn_out.getSMBServer().get_socket().shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            rt.join(timeout=3)
            if prev_winch is not None:
                try:
                    signal.signal(signal.SIGWINCH, prev_winch)
                except (ValueError, OSError):
                    pass
            if interactive and old is not None:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old)
            sys.stdout.write("\r\n")
            sys.stdout.flush()
            log("[*] Session closed. Cleaning up ...")
            for conn, tid, fid in ((conn_out, tid_out, fid_out),
                                   (conn_in, tid_in, fid_in),
                                   (conn_ctl, tid_ctl, fid_ctl)):
                try:
                    conn.closeFile(tid, fid)
                except Exception:
                    pass
            self.cleanup()
            for c in (conn_out, conn_in, conn_ctl, svc_conn):
                try:
                    c.close()
                except Exception:
                    pass


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="smbshell.py",
        description="psexec-style, fully-interactive ConPTY shell over SMB",
    )
    p.add_argument("server", help="target host (IP or name)")
    p.add_argument("-u", "--username", required=True, help="username")
    p.add_argument("-p", "--password", default="", help="password")
    p.add_argument("-d", "--domain", default="", help="domain (default: workgroup)")
    p.add_argument("-H", "--hashes", metavar="LM:NT", help="NTLM hashes, format LM:NT (or :NT)")
    p.add_argument("-k", "--kerberos", action="store_true",
                   help="use Kerberos authentication. Grabs credentials from the ccache "
                        "file in KRB5CCNAME if no secret is given, otherwise uses the "
                        "-p / -H / --aes-key value. For SPN resolution, the target should "
                        "be the FQDN (not an IP).")
    p.add_argument("--aes-key", default="", metavar="HEXKEY",
                   help="AES key for Kerberos authentication (128 or 256 bits, hex). "
                        "Implies -k.")
    p.add_argument("--dc-ip", default=None, metavar="IP",
                   help="IP address or hostname of the domain controller (KDC). "
                        "If omitted, the domain part of the target is used.")
    p.add_argument("-P", "--port", type=int, default=445, help="SMB port (default 445)")
    p.add_argument("-c", "--command", default=None,
                   help="process to spawn in the pty (default powershell.exe)")
    p.add_argument("--cmd", action="store_true",
                   help="spawn cmd.exe instead of the default powershell.exe")
    p.add_argument("--edit", metavar="EDIT_EXE",
                   help="local path to Microsoft Edit (edit.exe) to upload; makes the "
                        "'edit' command available in the remote shell, removed on exit")
    p.add_argument("--escape", default="~", metavar="CHAR",
                   help="escape character for the in-session transfer prompt, recognized "
                        "at the start of a line (ssh-style): '<esc>C' opens get/put, "
                        "'<esc>.' disconnects, '<esc>?' lists them. Use ^X for a control "
                        "char (e.g. ^]) or 'none' to disable. Default: ~")
    p.add_argument("--keep", action="store_true", help="do not delete payload/service on exit")
    p.add_argument("--cleanup", action="store_true",
                   help="connect and remove any leftover artifacts from previous "
                        "sessions (payload .ps1, tool dirs and services named %s*) "
                        "under C:\\Windows\\Temp, then exit without spawning a shell" % ARTIFACT_PREFIX)
    args = p.parse_args(argv)
    if args.command is None:
        args.command = "cmd.exe" if args.cmd else "powershell.exe"
    elif args.cmd:
        p.error("argument --cmd: not allowed with -c/--command")
    return args


def main():
    args = parse_args(sys.argv[1:])
    lmhash = nthash = ""
    if args.hashes:
        if ":" in args.hashes:
            lmhash, nthash = args.hashes.split(":", 1)
        else:
            nthash = args.hashes
        lmhash = lmhash or ""

    if args.edit and not os.path.isfile(args.edit):
        log("[!] --edit: file not found: %s" % args.edit)
        sys.exit(1)

    # --aes-key implies -k, matching impacket's convention.
    if args.aes_key and not args.kerberos:
        args.kerberos = True

    try:
        escape = parse_escape(args.escape)
    except ValueError as e:
        log("[!] %s" % e)
        sys.exit(1)

    shell = SmbShell(
        target=args.server, username=args.username, password=args.password,
        domain=args.domain, lmhash=lmhash, nthash=nthash, port=args.port,
        command=args.command, keep=args.keep, edit_path=args.edit, escape=escape,
        do_kerberos=args.kerberos, aes_key=args.aes_key, kdc_host=args.dc_ip,
    )

    if args.cleanup:
        # Sweep leftovers and exit; no pty, no raw mode, Ctrl-C may abort normally.
        try:
            shell.cleanup_leftovers()
        except Exception as e:
            log("[!] %s: %s" % (type(e).__name__, e))
            sys.exit(1)
        return

    # Keep Ctrl-C flowing to the remote pty (raw mode) rather than killing us.
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    try:
        shell.run()
    except Exception as e:
        log("[!] %s: %s" % (type(e).__name__, e))
        sys.exit(1)


if __name__ == "__main__":
    main()
