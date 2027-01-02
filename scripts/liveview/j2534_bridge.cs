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
//   CANCLOSE             -> "OK"                       close only the CAN channel
//   KOPEN                -> "OK"                       open a K-line (ISO9141, 4800 baud) channel
//   KREQ <hex frame>     -> "KRSP <hex frame>"         one full SSM K-line frame (80 10 F0 ..), reply frame
//   KCHECK <hex frame>   -> "OK" or "ERR <why>"        is this K-line frame allowed? sends nothing
//   KCLOSE               -> "OK"
//   CLOSE                -> "OK"                       close everything
//   QUIT                 -> exits
// Any failure           -> "ERR <message>"
//
// CAN payload is the SSM message WITHOUT the CAN id: e.g. "A8 00 FF 66 24".
// CAN is READ ONLY: liveview.py only sends 0xA8 (read addresses) and 0xAA (ECU info).
//
// K-line can WRITE, so this file enforces its own allow-list independent of
// liveview.py (KlineAllowed): a K-line frame must be well formed, addressed
// to the ECU (0x10) from 0xF0, and be either 0xA8 (read) or 0xB8 (write one
// address) to exactly 0x00006F (timing retard), 0x000070 or 0x000071 (idle
// adjust). keep_test.py (does kept memory survive key-off?) adds one block
// write, 0xB0 to 0xFF3FE4 with A5 5A C3 3C or 00 00 00 00, and reads of the
// few cells in KeepRead. Anything else is refused before it reaches the cable. The K-line
// setup copies RomRaider's J2534ConnectionISO9141 (the path that worked on
// this car): ISO9141_NO_CHECKSUM, 4800 baud, P1_MAX=1, P3_MIN=1, P4_MIN=0,
// LOOPBACK=1, 8 data bits, no parity, pass-all filter.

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
    const uint ISO9141 = 3;
    const uint ISO9141_NO_CHECKSUM = 0x200;
    const uint PASS_FILTER = 1;
    const uint SET_CONFIG = 0x02;
    const uint CFG_DATA_RATE = 0x01, CFG_LOOPBACK = 0x03, CFG_P1_MAX = 0x07, CFG_P3_MIN = 0x0A,
               CFG_P4_MIN = 0x0C, CFG_PARITY = 0x16, CFG_DATA_BITS = 0x20;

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
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dFilterNoFc(uint chan, uint type, ref PASSTHRU_MSG mask, ref PASSTHRU_MSG pattern, IntPtr fc, out uint id);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dIoctl(uint id, uint ioctl, IntPtr input, IntPtr output);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate int dLastErr(StringBuilder sb);

    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Ansi)] static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr h, string name);

    static dOpen pOpen; static dClose pClose; static dConnect pConnect; static dDisconnect pDisconnect;
    static dRead pRead; static dWrite pWrite; static dFilter pFilter; static dFilterNoFc pFilterNoFc; static dIoctl pIoctl; static dLastErr pLastErr;
    static string dllPath;
    static bool loaded, opened, connected, kconnected;
    static uint dev, chan, kchan;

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
        pFilter = Fn<dFilter>(h, "PassThruStartMsgFilter"); pFilterNoFc = Fn<dFilterNoFc>(h, "PassThruStartMsgFilter"); pIoctl = Fn<dIoctl>(h, "PassThruIoctl");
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

    static string CanClose()
    {
        if (connected) { pDisconnect(chan); connected = false; }
        return "OK";
    }

    static void SetConfig(uint ch, uint[,] items)
    {
        int n = items.GetLength(0);
        IntPtr arr = Marshal.AllocHGlobal(8 * n);
        IntPtr list = Marshal.AllocHGlobal(8);
        try
        {
            for (int i = 0; i < n; i++)
            {
                Marshal.WriteInt32(arr, 8 * i, (int)items[i, 0]);
                Marshal.WriteInt32(arr, 8 * i + 4, (int)items[i, 1]);
            }
            Marshal.WriteInt32(list, 0, n);
            Marshal.WriteIntPtr(list, 4, arr);
            Check(pIoctl(ch, SET_CONFIG, list, IntPtr.Zero), "SET_CONFIG");
        }
        finally { Marshal.FreeHGlobal(arr); Marshal.FreeHGlobal(list); }
    }

    static string KOpen()
    {
        Load();
        if (!opened) { Check(pOpen(IntPtr.Zero, out dev), "PassThruOpen"); opened = true; }
        if (!kconnected)
        {
            Check(pConnect(dev, ISO9141, ISO9141_NO_CHECKSUM, 4800, out kchan), "PassThruConnect(ISO9141 4800)");
            kconnected = true;
            SetConfig(kchan, new uint[,] { { CFG_P1_MAX, 1 }, { CFG_P3_MIN, 1 }, { CFG_P4_MIN, 0 },
                                            { CFG_LOOPBACK, 1 }, { CFG_DATA_BITS, 0 }, { CFG_PARITY, 0 } });
            var mask = Msg(ISO9141, 0, new byte[] { 0x00 });
            var pattern = Msg(ISO9141, 0, new byte[] { 0x00 });
            uint fid;
            Check(pFilterNoFc(kchan, PASS_FILTER, ref mask, ref pattern, IntPtr.Zero, out fid), "PassThruStartMsgFilter(pass all)");
        }
        return "OK";
    }

    static byte Sum(byte[] b, int start, int count)
    {
        int s = 0;
        for (int i = start; i < start + count; i++) s += b[i];
        return (byte)s;
    }

    // Read-only cells of keep_test.py: the test bytes, the kept-memory marker,
    // engine speed (float) and the four learned fuel trims (float).
    static bool KeepRead(int a)
    {
        return (a >= 0xFF3FE4 && a <= 0xFF3FE7) || a == 0xFF2000 || a == 0xFF2001
            || (a >= 0xFF6624 && a <= 0xFF6627)
            || (a >= 0xFF316C && a <= 0xFF3187 && ((a - 0xFF316C) & 4) == 0);
    }

    // The bridge's own allow-list for K-line frames (see header).
    static string KlineAllowed(byte[] f)
    {
        if (f.Length < 6 || f[0] != 0x80 || f[1] != 0x10 || f[2] != 0xF0) return "not an SSM frame to the ECU";
        if (f[3] != f.Length - 5) return "length byte does not match frame";
        if (Sum(f, 0, f.Length - 1) != f[f.Length - 1]) return "bad checksum";
        byte cmd = f[4];
        if (cmd == 0xA8)
        {
            if ((f.Length - 7) % 3 != 0) return "bad read frame";
            for (int i = 6; i < f.Length - 1; i += 3)
            {
                int a = f[i] << 16 | f[i + 1] << 8 | f[i + 2];
                if (a != 0x6F && a != 0x70 && a != 0x71 && !KeepRead(a)) return "K-line read of 0x" + a.ToString("X6") + " is not on the list";
            }
            return null;
        }
        if (cmd == 0xB8)
        {
            if (f.Length != 10) return "bad write frame";
            int a = f[5] << 16 | f[6] << 8 | f[7];
            if (a != 0x6F && a != 0x70 && a != 0x71) return "write to 0x" + a.ToString("X6") + " refused: only 0x6F, 0x70, 0x71 are allowed";
            return null;
        }
        if (cmd == 0xB0)
        {
            string body = BitConverter.ToString(f, 5, f.Length - 6);
            if (body == "FF-3F-E4-A5-5A-C3-3C" || body == "FF-3F-E4-00-00-00-00") return null;
            return "block write refused: only the kept-memory test bytes at 0xFF3FE4 are allowed";
        }
        return "only 0xA8, 0xB8 and the kept-memory test write are allowed on K-line";
    }

    static string KReq(byte[] frame)
    {
        string why = KlineAllowed(frame);
        if (why != null) throw new Exception("refused by bridge: " + why);
        if (!kconnected) throw new Exception("K-line not open");
        pIoctl(kchan, CLEAR_RX_BUFFER, IntPtr.Zero, IntPtr.Zero);
        var tx = Msg(ISO9141, 0, frame);
        uint n = 1;
        Check(pWrite(kchan, ref tx, ref n, 1000), "PassThruWriteMsgs(K-line)");

        var buf = new List<byte>();
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 1500)
        {
            var rx = new PASSTHRU_MSG { Data = new byte[4128] };
            uint m = 1;
            pRead(kchan, ref rx, ref m, 100);
            if (m == 1 && (rx.RxStatus & RX_TX_MSG_TYPE) == 0)
                for (int i = 0; i < rx.DataSize; i++) buf.Add(rx.Data[i]);
            // find a complete reply frame 80 F0 10 LL .. CS anywhere in what has arrived
            for (int s = 0; s + 4 < buf.Count; s++)
            {
                if (buf[s] != 0x80 || buf[s + 1] != 0xF0 || buf[s + 2] != 0x10) continue;
                int len = buf[s + 3] + 5;
                if (s + len > buf.Count) break;
                var f = buf.GetRange(s, len).ToArray();
                if (Sum(f, 0, len - 1) != f[len - 1]) continue;
                var sb = new StringBuilder("KRSP ");
                foreach (var b in f) sb.Append(b.ToString("X2"));
                return sb.ToString();
            }
        }
        var raw = new StringBuilder();
        foreach (var b in buf) raw.Append(b.ToString("X2"));
        throw new Exception("no K-line reply from ECU within 1500 ms (received: " + (raw.Length > 0 ? raw.ToString() : "nothing") + ")");
    }

    static string KClose()
    {
        if (kconnected) { pDisconnect(kchan); kconnected = false; }
        return "OK";
    }

    static string Close()
    {
        KClose();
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
                    case "CANCLOSE": reply = CanClose(); break;
                    case "KOPEN": reply = KOpen(); break;
                    case "KCHECK": { string why = KlineAllowed(Hex(arg)); reply = why == null ? "OK" : "ERR " + why; break; }  // no cable needed
                    case "KREQ": reply = KReq(Hex(arg)); break;
                    case "KCLOSE": reply = KClose(); break;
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
