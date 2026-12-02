<#
    Invoke-ConPtyPipeShell.ps1  (standalone copy)

    Server-side ConPTY payload for smbshell.py. The authoritative copy is the
    PAYLOAD_PS1 string embedded in smbshell.py; this file is kept in sync for
    readability and standalone use.

    Creates a Windows Pseudo Console (ConPTY), spawns an interactive child
    process attached to it, and relays the pty byte stream over three SMB named
    pipes:  <out> pty->client,  <in> client->pty,  <ctl> resize events.

    Usage:
        powershell -ep bypass -nop -f Invoke-ConPtyPipeShell.ps1 [-EditDir <dir>] <out> <in> <ctl> <rows> <cols> [cmd]
#>

param(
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
