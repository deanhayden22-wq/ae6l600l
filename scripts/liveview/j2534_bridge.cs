// j2534_bridge.cs -- 32-bit helper that talks to the Tactrix OpenPort 2.0
// through its J2534 driver (op20pt32.dll is 32-bit only, so this must be an
// x86 process; liveview.py runs on 64-bit Python and drives this over
// stdin/stdout).
//
// Build:  scripts\liveview\build_bridge.ps1   (uses the .NET Framework csc.exe
//         that ships with Windows; produces j2534_bridge.exe next to this file)
//
// Protocol: one command per line on stdin, one reply line on stdout.
//   OPEN                 -> "OK <dll path>"            open cable + CAN channel
//   VBATT                -> "OK <millivolts>"          OBD pin 16 voltage seen by the cable
//   REQ <hex payload>    -> "RSP <hex payload>"        one SSM request to ECU 0x7E0, reply from 0x7E8
//   CLOSE                -> "OK"
//   QUIT                 -> exits
// Any failure           -> "ERR <message>"
//
// The payload is the SSM message WITHOUT the CAN id: e.g. "A8 00 FF 66 24".
// READ ONLY: this file only ever sends what liveview.py hands it, and
// liveview.py only sends 0xA8 (read addresses) and 0xAA (ECU info).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

static class Bridge
{
    // ---- J2534 constants (SAE J2534-1 04.04) ----
    const uint ISO15765 = 6;
    const uint FLOW_CONTROL_FILTER = 3;
    const uint ISO15765_FRAME_PAD = 0x40;
    const uint READ_VBATT = 0x03;
    const uint CLEAR_RX_BUFFER = 0x08;
    const uint RX_TX_MSG_TYPE = 0x01;      // loop-back of our own frame
    const uint RX_START_OF_MESSAGE = 0x02; // first-frame indication
    const uint RX_TX_DONE = 0x08;          // ISO15765 TxDone indication
    const uint ECU_TX_ID = 0x7E0, ECU_RX_ID = 0x7E8;

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct PASSTHRU_MSG
    {
        public uint ProtocolID, RxStatus, TxFlags, Timestamp, DataSize, ExtraDataIndex;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4128)] public byte[] Data;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dOpen(IntPtr name, out uint dev);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dClose(uint dev);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dConnect(uint dev, uint proto, uint flags, uint baud, out uint chan);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dDisconnect(uint chan);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dRead(uint chan, ref PASSTHRU_MSG msg, ref uint num, uint timeout);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dWrite(uint chan, ref PASSTHRU_MSG msg, ref uint num, uint timeout);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dFilter(uint chan, uint type, ref PASSTHRU_MSG mask, ref PASSTHRU_MSG pattern, ref PASSTHRU_MSG fc, out uint id);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dIoctl(uint id, uint ioctl, IntPtr input, IntPtr output);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dLastErr(StringBuilder sb);

    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Ansi)] static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr h, string name);

    static dOpen pOpen; static dClose pClose; static dConnect pConnect; static dDisconnect pDisconnect;
    static dRead pRead; static dWrite pWrite; static dFilter pFilter; static dIoctl pIoctl; static dLastErr pLastErr;
    static string dllPath;
    static bool loaded, opened, connected;
    static uint dev, chan;

    static T Fn<T>(IntPtr h, string name) where T : class
    {
        IntPtr p = GetProcAddress(h, name);
        if (p == IntPtr.Zero) throw new Exception("driver has no export " + name);
        return Marshal.GetDelegateForFunctionPointer(p, typeof(T)) as T;
    }

    static string FindDriver()
    {
        // 32-bit process: HKLM\SOFTWARE is redirected to WOW6432Node automatically.
        using (var root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\PassThruSupport.04.04"))
        {
            if (root == null) throw new Exception("no J2534 drivers registered (PassThruSupport.04.04 missing)");
            foreach (var sub in root.GetSubKeyNames())
                using (var k = root.OpenSubKey(sub))
                {
                    var lib = k.GetValue("FunctionLibrary") as string;
                    if (lib != null && sub.IndexOf("OpenPort", StringComparison.OrdinalIgnoreCase) >= 0) return lib;
                }
            foreach (var sub in root.GetSubKeyNames())
                using (var k = root.OpenSubKey(sub))
                {
                    var lib = k.GetValue("FunctionLibrary") as string;
                    if (lib != null) return lib;
                }
        }
        throw new Exception("no J2534 FunctionLibrary found");
    }

    static void Load()
    {
        if (loaded) return;
        dllPath = FindDriver();
        IntPtr h = LoadLibrary(dllPath);
        if (h == IntPtr.Zero) throw new Exception("LoadLibrary failed for " + dllPath + " (win32 error " + Marshal.GetLastWin32Error() + ")");
        pOpen = Fn<dOpen>(h, "PassThruOpen"); pClose = Fn<dClose>(h, "PassThruClose");
        pConnect = Fn<dConnect>(h, "PassThruConnect"); pDisconnect = Fn<dDisconnect>(h, "PassThruDisconnect");
        pRead = Fn<dRead>(h, "PassThruReadMsgs"); pWrite = Fn<dWrite>(h, "PassThruWriteMsgs");
        pFilter = Fn<dFilter>(h, "PassThruStartMsgFilter"); pIoctl = Fn<dIoctl>(h, "PassThruIoctl");
        pLastErr = Fn<dLastErr>(h, "PassThruGetLastError");
        loaded = true;
    }

    static void Check(int rc, string what)
    {
        if (rc == 0) return;
        var sb = new StringBuilder(256);
        try { pLastErr(sb); } catch { }
        throw new Exception(what + " failed: code " + rc + " " + sb.ToString().Trim());
    }

    static PASSTHRU_MSG Msg(uint proto, uint txflags, byte[] data)
    {
        var m = new PASSTHRU_MSG { ProtocolID = proto, TxFlags = txflags, Data = new byte[4128] };
        Array.Copy(data, m.Data, data.Length);
        m.DataSize = (uint)data.Length;
        return m;
    }

    static byte[] Id(uint id) { return new byte[] { (byte)(id >> 24), (byte)(id >> 16), (byte)(id >> 8), (byte)id }; }

    static string Open()
    {
        Load();
        if (!opened) { Check(pOpen(IntPtr.Zero, out dev), "PassThruOpen"); opened = true; }
        if (!connected)
        {
            Check(pConnect(dev, ISO15765, 0, 500000, out chan), "PassThruConnect(ISO15765 500k)");
            connected = true;
            var mask = Msg(ISO15765, ISO15765_FRAME_PAD, new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
            var pattern = Msg(ISO15765, ISO15765_FRAME_PAD, Id(ECU_RX_ID));
            var fc = Msg(ISO15765, ISO15765_FRAME_PAD, Id(ECU_TX_ID));
            uint fid;
            Check(pFilter(chan, FLOW_CONTROL_FILTER, ref mask, ref pattern, ref fc, out fid), "PassThruStartMsgFilter");
        }
        return "OK " + dllPath;
    }

    static string VBatt()
    {
        Load();
        if (!opened) { Check(pOpen(IntPtr.Zero, out dev), "PassThruOpen"); opened = true; }
        IntPtr outp = Marshal.AllocHGlobal(4);
        try
        {
            Check(pIoctl(dev, READ_VBATT, IntPtr.Zero, outp), "READ_VBATT");
            return "OK " + (uint)Marshal.ReadInt32(outp);
        }
        finally { Marshal.FreeHGlobal(outp); }
    }

    static string Req(byte[] payload)
    {
        if (!connected) throw new Exception("not open");
        pIoctl(chan, CLEAR_RX_BUFFER, IntPtr.Zero, IntPtr.Zero);
        var data = new byte[4 + payload.Length];
        Array.Copy(Id(ECU_TX_ID), data, 4);
        Array.Copy(payload, 0, data, 4, payload.Length);
        var tx = Msg(ISO15765, ISO15765_FRAME_PAD, data);
        uint n = 1;
        Check(pWrite(chan, ref tx, ref n, 1000), "PassThruWriteMsgs");

        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 1000)
        {
            var rx = new PASSTHRU_MSG { Data = new byte[4128] };
            uint m = 1;
            int rc = pRead(chan, ref rx, ref m, 200);
            if (m == 0) { if (rc != 0 && rc != 0x10 /*ERR_BUFFER_EMPTY*/ && rc != 0x09 /*ERR_TIMEOUT*/) Check(rc, "PassThruReadMsgs"); continue; }
            if ((rx.RxStatus & (RX_TX_MSG_TYPE | RX_START_OF_MESSAGE | RX_TX_DONE)) != 0) continue;
            if (rx.DataSize <= 4) continue;
            uint id = (uint)(rx.Data[0] << 24 | rx.Data[1] << 16 | rx.Data[2] << 8 | rx.Data[3]);
            if (id != ECU_RX_ID) continue;
            var sb = new StringBuilder("RSP ");
            for (int i = 4; i < rx.DataSize; i++) sb.Append(rx.Data[i].ToString("X2"));
            return sb.ToString();
        }
        throw new Exception("no reply from ECU within 1000 ms");
    }

    static string Close()
    {
        if (connected) { pDisconnect(chan); connected = false; }
        if (opened) { pClose(dev); opened = false; }
        return "OK";
    }

    static byte[] Hex(string s)
    {
        s = s.Replace(" ", "");
        if (s.Length % 2 != 0) throw new Exception("odd hex length");
        var b = new byte[s.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(2 * i, 2), 16);
        return b;
    }

    static int Main()
    {
        Console.OutputEncoding = Encoding.ASCII;
        string line;
        while ((line = Console.ReadLine()) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            string cmd = line.Split(' ')[0].ToUpperInvariant();
            string arg = line.Length > cmd.Length ? line.Substring(cmd.Length).Trim() : "";
            string reply;
            try
            {
                switch (cmd)
                {
                    case "OPEN": reply = Open(); break;
                    case "VBATT": reply = VBatt(); break;
                    case "REQ": reply = Req(Hex(arg)); break;
                    case "CLOSE": reply = Close(); break;
                    case "QUIT": try { Close(); } catch { } return 0;
                    default: reply = "ERR unknown command " + cmd; break;
                }
            }
            catch (Exception e) { reply = "ERR " + e.Message.Replace('\n', ' '); }
            Console.WriteLine(reply);
            Console.Out.Flush();
        }
        try { Close(); } catch { }
        return 0;
    }
}
