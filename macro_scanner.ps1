[CmdletBinding()]
param(
    [ValidateSet('', 'y', 'n')]
    [string]$InInstance = '',

    [ValidateRange(0, 10080)]
    [int]$SinceMinutes = 0
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
try { chcp 65001 | Out-Null } catch {}

if (-not ('MacroDetector.NativeEngineV5' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace MacroDetector
{
    public sealed class InputDeviceInfo
    {
        public string Kind; // "mouse" or "keyboard"
        public string InstanceId;
        public string Name;
        public string BusDesc;
        public string Manufacturer;
        public bool IsPresent;
        public DateTime? FirstInstall;
        public DateTime? LastArrival;
        public DateTime? LastRemoval;
    }

    public sealed class PrefetchEntry
    {
        public string FileName;
        public string FullPath;
        public string ExecutableName;
        public int Version;
        public int RunCount;
        public List<DateTime> RunTimes = new List<DateTime>();
        public DateTime FileLastWrite;
        public List<string> ScriptReferences = new List<string>();
        public bool MatchedByName;
    }

    public sealed class PrefetchScanReport
    {
        public List<PrefetchEntry> Entries = new List<PrefetchEntry>();
        public List<string> ReadOnlyFiles = new List<string>();
        public List<string> InvalidFiles = new List<string>();
        public List<string> SpoofedFiles = new List<string>();
        public bool DirReadOnly;
        public int TotalScanned;
    }

    public sealed class UsnEvent
    {
        public string Drive;
        public DateTime FirstTime;
        public DateTime LastTime;
        public string FileName;
        public string FullPath;
        public uint CombinedReasons;
        public bool IsDirectory;
        public bool InWatchedFolder;
        public bool IsMacroPrefetchDelete;
        public string MatchCategory;
        public bool StillExists;
    }

    public sealed class UsnVolumeReport
    {
        public string Drive;
        public bool Success;
        public string Error;
        public DateTime? OldestRecordTime;
        public int TotalRecordsScanned;
        public int BulkPrefetchDeleteCount;
        public DateTime? BulkPrefetchDeleteTime;
        public List<UsnEvent> Events = new List<UsnEvent>();
    }

    public sealed class SqliteOverlayResult
    {
        public bool Success;
        public string EffectiveText;
        public string HistoricalText;
        public int LiveWalFrames;
        public int StaleWalFrames;
        public DateTime LastModified;
    }

    public static class NativeEngineV5
    {
        // -------------------- SetupAPI --------------------
        [StructLayout(LayoutKind.Sequential)]
        private struct SP_DEVINFO_DATA
        {
            public uint cbSize;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DEVPROPKEY
        {
            public Guid fmtid;
            public uint pid;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SetupDiGetClassDevs(ref Guid ClassGuid, string Enumerator, IntPtr hwndParent, uint Flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiEnumDeviceInfo(IntPtr DeviceInfoSet, uint MemberIndex, ref SP_DEVINFO_DATA DeviceInfoData);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceProperty(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData,
            ref DEVPROPKEY PropertyKey, out uint PropertyType, byte[] PropertyBuffer, uint PropertyBufferSize, out uint RequiredSize, uint Flags);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceInstanceId(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData,
            StringBuilder DeviceInstanceId, uint DeviceInstanceIdSize, out uint RequiredSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

        private static readonly Guid GUID_DEVCLASS_MOUSE    = new Guid("4d36e96f-e325-11ce-bfc1-08002be10318");
        private static readonly Guid GUID_DEVCLASS_KEYBOARD = new Guid("4d36e96b-e325-11ce-bfc1-08002be10318");
        private static readonly Guid GUID_DEVCLASS_USB      = new Guid("36fc9e60-c465-11cf-8056-444553540000");
        private static readonly Guid FMTID_83DA = new Guid("83da6326-97a6-4088-9453-a1923f573b29");
        private static readonly Guid FMTID_A45C = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0");
        private static readonly Guid FMTID_540B = new Guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2");

        private static string GetDevStr(IntPtr h, ref SP_DEVINFO_DATA d, Guid g, uint pid)
        {
            DEVPROPKEY k = new DEVPROPKEY { fmtid = g, pid = pid };
            uint t, req;
            byte[] buf = new byte[1024];
            if (!SetupDiGetDeviceProperty(h, ref d, ref k, out t, buf, (uint)buf.Length, out req, 0) || req == 0) return "";
            return Encoding.Unicode.GetString(buf, 0, (int)Math.Min(req, (uint)buf.Length)).TrimEnd('\0');
        }

        private static DateTime? GetDevDate(IntPtr h, ref SP_DEVINFO_DATA d, Guid g, uint pid)
        {
            DEVPROPKEY k = new DEVPROPKEY { fmtid = g, pid = pid };
            uint t, req;
            byte[] buf = new byte[16];
            if (!SetupDiGetDeviceProperty(h, ref d, ref k, out t, buf, (uint)buf.Length, out req, 0) || req < 8) return null;
            long ft = BitConverter.ToInt64(buf, 0);
            if (ft <= 0) return null;
            try { return DateTime.FromFileTimeUtc(ft).ToLocalTime(); } catch { return null; }
        }

        private static bool GetDevBool(IntPtr h, ref SP_DEVINFO_DATA d, Guid g, uint pid)
        {
            DEVPROPKEY k = new DEVPROPKEY { fmtid = g, pid = pid };
            uint t, req;
            byte[] buf = new byte[4];
            if (!SetupDiGetDeviceProperty(h, ref d, ref k, out t, buf, (uint)buf.Length, out req, 0) || req < 1) return false;
            return buf[0] != 0;
        }

        private static string ExtractVidPid(string instanceId)
        {
            if (string.IsNullOrEmpty(instanceId)) return "";
            string up = instanceId.ToUpperInvariant();
            int v = up.IndexOf("VID_");
            int p = up.IndexOf("PID_");
            if (v >= 0 && p >= 0 && v + 8 <= up.Length && p + 8 <= up.Length)
                return up.Substring(v, 8) + "&" + up.Substring(p, 8);
            return "";
        }

        private static void EnumClassDevices(Guid classGuid, string kind, Dictionary<string, string> usbDescs, List<InputDeviceInfo> output)
        {
            Guid g = classGuid;
            IntPtr h = SetupDiGetClassDevs(ref g, null, IntPtr.Zero, 0);
            if (h == new IntPtr(-1)) return;
            try
            {
                for (uint i = 0; ; i++)
                {
                    SP_DEVINFO_DATA d = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA)) };
                    if (!SetupDiEnumDeviceInfo(h, i, ref d)) break;
                    var sb = new StringBuilder(512);
                    uint req;
                    SetupDiGetDeviceInstanceId(h, ref d, sb, (uint)sb.Capacity, out req);
                    string id = sb.ToString();
                    string desc = GetDevStr(h, ref d, FMTID_A45C, 2).Trim();
                    string friendly = GetDevStr(h, ref d, FMTID_A45C, 14).Trim();
                    string mfr = GetDevStr(h, ref d, FMTID_A45C, 13).Trim();
                    string bus = GetDevStr(h, ref d, FMTID_540B, 4).Trim();
                    if (string.IsNullOrEmpty(bus))
                    {
                        string vp = ExtractVidPid(id);
                        if (!string.IsNullOrEmpty(vp) && usbDescs.ContainsKey(vp)) bus = usbDescs[vp];
                    }
                    output.Add(new InputDeviceInfo
                    {
                        Kind         = kind,
                        InstanceId   = id,
                        Name         = !string.IsNullOrEmpty(friendly) ? friendly : desc,
                        BusDesc      = bus,
                        Manufacturer = mfr,
                        IsPresent    = GetDevBool(h, ref d, FMTID_540B, 5),
                        FirstInstall = GetDevDate(h, ref d, FMTID_83DA, 101),
                        LastArrival  = GetDevDate(h, ref d, FMTID_83DA, 102),
                        LastRemoval  = GetDevDate(h, ref d, FMTID_83DA, 103)
                    });
                }
            }
            finally { SetupDiDestroyDeviceInfoList(h); }
        }

        public static List<InputDeviceInfo> EnumerateInputDevices()
        {
            var usbDescs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Guid gUsb = GUID_DEVCLASS_USB;
            IntPtr hUsb = SetupDiGetClassDevs(ref gUsb, "USB", IntPtr.Zero, 4);
            if (hUsb != new IntPtr(-1))
            {
                try
                {
                    for (uint i = 0; ; i++)
                    {
                        SP_DEVINFO_DATA d = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA)) };
                        if (!SetupDiEnumDeviceInfo(hUsb, i, ref d)) break;
                        var sb = new StringBuilder(512);
                        uint req;
                        if (!SetupDiGetDeviceInstanceId(hUsb, ref d, sb, (uint)sb.Capacity, out req)) continue;
                        string vp = ExtractVidPid(sb.ToString());
                        if (string.IsNullOrEmpty(vp)) continue;
                        string bus = GetDevStr(hUsb, ref d, FMTID_540B, 4).Trim();
                        if (!string.IsNullOrEmpty(bus) && (!usbDescs.ContainsKey(vp) || bus.Length > usbDescs[vp].Length))
                            usbDescs[vp] = bus;
                    }
                }
                finally { SetupDiDestroyDeviceInfoList(hUsb); }
            }

            var list = new List<InputDeviceInfo>();
            EnumClassDevices(GUID_DEVCLASS_MOUSE,    "mouse",    usbDescs, list);
            EnumClassDevices(GUID_DEVCLASS_KEYBOARD, "keyboard", usbDescs, list);
            return list;
        }

        // -------------------- Prefetch MAM / SCCA Parser --------------------
        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(ushort CompressionFormatAndEngine,
            out uint CompressBufferWorkSpaceSize, out uint CompressFragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlDecompressBufferEx(ushort CompressionFormat,
            byte[] UncompressedBuffer, int UncompressedBufferSize,
            byte[] CompressedBuffer, int CompressedBufferSize,
            out int FinalUncompressedSize, byte[] WorkSpace);

        private const ushort COMPRESSION_FORMAT_XPRESS_HUFF = 0x0004;

        public static byte[] DecompressPrefetchBytes(byte[] raw)
        {
            if (raw == null || raw.Length < 8) return null;
            if (raw[4] == 0x53 && raw[5] == 0x43 && raw[6] == 0x43 && raw[7] == 0x41) return raw;
            if (raw[0] == 0x4D && raw[1] == 0x41 && raw[2] == 0x4D)
            {
                int headerSize = ((raw[3] & 0x80) != 0) ? 12 : 8;
                if (raw.Length <= headerSize) return null;
                int uncompressedSize = BitConverter.ToInt32(raw, 4);
                if (uncompressedSize <= 0 || uncompressedSize > 64 * 1024 * 1024) return null;

                uint wsComp, wsFrag;
                if (RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF, out wsComp, out wsFrag) != 0)
                    return null;

                byte[] compressed = new byte[raw.Length - headerSize];
                Buffer.BlockCopy(raw, headerSize, compressed, 0, compressed.Length);
                byte[] output = new byte[uncompressedSize];
                byte[] workspace = new byte[wsFrag];
                int finalSize;
                uint status = RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF,
                    output, output.Length, compressed, compressed.Length, out finalSize, workspace);
                if (status != 0) return null;
                return output;
            }
            return null;
        }

        public static PrefetchEntry ParsePrefetchBytes(byte[] raw, string fileName, string fullPath, DateTime fileLastWrite,
            string[] exeNamePatterns, string[] scriptExtensions)
        {
            byte[] data = DecompressPrefetchBytes(raw);
            if (data == null || data.Length < 0x90) return null;
            if (data[4] != 0x53 || data[5] != 0x43 || data[6] != 0x43 || data[7] != 0x41) return null;

            int version = BitConverter.ToInt32(data, 0);
            string exeName = Encoding.Unicode.GetString(data, 0x10, 60);
            int nul = exeName.IndexOf('\0');
            if (nul >= 0) exeName = exeName.Substring(0, nul);

            int metricsOffset = BitConverter.ToInt32(data, 0x54);
            int stringsOffset = BitConverter.ToInt32(data, 0x64);
            int stringsSize   = BitConverter.ToInt32(data, 0x68);

            var runTimes = new List<DateTime>();
            int timeOffset = (version == 17) ? 0x78 : 0x80;
            int timeCount  = (version >= 26) ? 8 : 1;
            for (int i = 0; i < timeCount; i++)
            {
                int pos = timeOffset + (i * 8);
                if (pos + 8 > data.Length) break;
                long ft = BitConverter.ToInt64(data, pos);
                if (ft > 116444736000000000L && ft < 2650467744000000000L)
                {
                    try { runTimes.Add(DateTime.FromFileTimeUtc(ft).ToLocalTime()); } catch { }
                }
            }

            int runCountOffset = -1;
            if (version == 17) runCountOffset = 0x90;
            else if (version == 23) runCountOffset = 0x98;
            else if (version == 26) runCountOffset = 0xD0;
            else if (version >= 30) runCountOffset = (metricsOffset == 0x128) ? 0xC8 : 0xD0;

            int runCount = (runCountOffset > 0 && runCountOffset + 4 <= data.Length)
                ? BitConverter.ToInt32(data, runCountOffset) : 0;

            string upperExe = (exeName + " " + fileName).ToUpperInvariant();
            bool matchedByName = false;
            if (exeNamePatterns != null)
            {
                for (int i = 0; i < exeNamePatterns.Length; i++)
                {
                    if (upperExe.Contains(exeNamePatterns[i])) { matchedByName = true; break; }
                }
            }

            // ONLY extract actual macro script references (.ahk, .au3, .mgn, .amc, .rec, etc.) - never spam JSON/DLLs!
            var scriptRefs = new List<string>();
            if (scriptExtensions != null && stringsOffset > 0 && stringsSize > 0 && stringsOffset + stringsSize <= data.Length)
            {
                string allStr = Encoding.Unicode.GetString(data, stringsOffset, stringsSize);
                string[] parts = allStr.Split('\0');
                var seenRef = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int p = 0; p < parts.Length; p++)
                {
                    string s = parts[p];
                    if (string.IsNullOrEmpty(s)) continue;
                    string up = s.ToUpperInvariant();
                    // Skip AutoHotkey's own bundled installer/UX scripts inside Program Files / AppData\Local\Programs\AutoHotkey
                    if (up.Contains(@"\AUTOHOTKEY\UX\") || up.EndsWith(@"\AUTOHOTKEY\INSTALLER.AHK")) continue;
                    for (int e = 0; e < scriptExtensions.Length; e++)
                    {
                        if (up.EndsWith(scriptExtensions[e]))
                        {
                            if (seenRef.Add(s)) scriptRefs.Add(s);
                            break;
                        }
                    }
                }
            }

            if (!matchedByName && scriptRefs.Count == 0) return null;

            return new PrefetchEntry
            {
                FileName         = fileName,
                FullPath         = fullPath,
                ExecutableName   = exeName,
                Version          = version,
                RunCount         = runCount,
                RunTimes         = runTimes,
                FileLastWrite    = fileLastWrite,
                ScriptReferences = scriptRefs,
                MatchedByName    = matchedByName
            };
        }

        private static bool IsValidPfFileName(string fileName)
        {

            if (string.IsNullOrEmpty(fileName) || fileName.Length < 14) return false;
            if (!fileName.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)) return false;
            int dash = fileName.LastIndexOf('-');
            if (dash <= 0 || fileName.Length - dash != 12) return false;
            for (int i = dash + 1; i < dash + 9; i++)
            {
                char c = fileName[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
                if (!hex) return false;
            }
            return true;
        }

        public static PrefetchScanReport ScanPrefetchDirectory(string prefetchDir,
            string[] exeNamePatterns, string[] scriptExtensions)
        {
            var report = new PrefetchScanReport();
            if (!Directory.Exists(prefetchDir)) return report;
            try
            {
                var di = new DirectoryInfo(prefetchDir);
                if ((di.Attributes & FileAttributes.ReadOnly) != 0) report.DirReadOnly = true;
            }
            catch { }

            string[] files;
            try { files = Directory.GetFiles(prefetchDir, "*.pf"); } catch { return report; }

            for (int i = 0; i < files.Length; i++)
            {
                try
                {
                    string f = files[i];
                    var fi = new FileInfo(f);
                    report.TotalScanned++;

                    if ((fi.Attributes & FileAttributes.ReadOnly) != 0)
                        report.ReadOnlyFiles.Add(fi.Name);

                    if (!IsValidPfFileName(fi.Name))
                    {
                        report.InvalidFiles.Add(fi.Name + " (bad filename format)");
                        continue;
                    }

                    byte[] raw = File.ReadAllBytes(f);
                    if (raw.Length < 100)
                    {
                        report.InvalidFiles.Add(fi.Name + " (" + raw.Length + " B - empty/echoed)");
                        continue;
                    }

                    byte[] dec = DecompressPrefetchBytes(raw);
                    if (dec == null || dec.Length < 0x90 || dec[4] != 0x53 || dec[5] != 0x43 || dec[6] != 0x43 || dec[7] != 0x41)
                    {
                        report.InvalidFiles.Add(fi.Name + " (corrupt/echoed non-SCCA)");
                        continue;
                    }

                    string internalExe = Encoding.Unicode.GetString(dec, 0x10, 60);
                    int nul = internalExe.IndexOf('\0');
                    if (nul >= 0) internalExe = internalExe.Substring(0, nul);
                    string expectedPrefix = fi.Name.Substring(0, fi.Name.LastIndexOf('-'));
                    if (!string.IsNullOrEmpty(internalExe) && !expectedPrefix.Equals(internalExe, StringComparison.OrdinalIgnoreCase))
                    {

                        string truncExpected = expectedPrefix.Length > 29 ? expectedPrefix.Substring(0, 29) : expectedPrefix;
                        if (!truncExpected.Equals(internalExe, StringComparison.OrdinalIgnoreCase))
                            report.SpoofedFiles.Add(fi.Name + " (internal: " + internalExe + ")");
                    }

                    var entry = ParsePrefetchBytes(dec, fi.Name, f, fi.LastWriteTime, exeNamePatterns, scriptExtensions);
                    if (entry != null) report.Entries.Add(entry);
                }
                catch { }
            }
            return report;
        }

        private static uint ReadBE32(byte[] b, int o)
        {
            return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
        }

        private static byte[] ReadAllBytesShared(string path, int maxBytes)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int len = (int)Math.Min(fs.Length, maxBytes);
                if (len <= 0) return new byte[0];
                byte[] buf = new byte[len];
                int total = 0;
                while (total < len)
                {
                    int n = fs.Read(buf, total, len - total);
                    if (n <= 0) break;
                    total += n;
                }
                if (total == len) return buf;
                byte[] exact = new byte[total];
                Buffer.BlockCopy(buf, 0, exact, 0, total);
                return exact;
            }
        }

        public static SqliteOverlayResult ReadSqliteWithWal(string dbPath)
        {
            var res = new SqliteOverlayResult();
            try
            {
                if (!File.Exists(dbPath)) return res;
                var dbFi = new FileInfo(dbPath);
                res.LastModified = dbFi.LastWriteTime;
                byte[] db = ReadAllBytesShared(dbPath, 32 * 1024 * 1024);

                string walPath = dbPath + "-wal";
                if (!File.Exists(walPath))
                {
                    res.EffectiveText = Encoding.UTF8.GetString(db);
                    res.HistoricalText = "";
                    res.Success = true;
                    return res;
                }

                var walFi = new FileInfo(walPath);
                if (walFi.LastWriteTime > res.LastModified) res.LastModified = walFi.LastWriteTime;
                byte[] wal = ReadAllBytesShared(walPath, 32 * 1024 * 1024);

                if (wal.Length < 32)
                {
                    res.EffectiveText = Encoding.UTF8.GetString(db);
                    res.HistoricalText = "";
                    res.Success = true;
                    return res;
                }

                uint magic = ReadBE32(wal, 0);
                int pgSz = (int)ReadBE32(wal, 8);
                if ((magic != 0x377F0682 && magic != 0x377F0683) || pgSz < 512 || pgSz > 65536)
                {
                    res.EffectiveText = Encoding.UTF8.GetString(db);
                    res.HistoricalText = Encoding.UTF8.GetString(wal);
                    res.Success = true;
                    return res;
                }

                uint s1 = ReadBE32(wal, 16);
                uint s2 = ReadBE32(wal, 20);
                int frameSize = 24 + pgSz;
                int pos = 32;
                int dbPages = db.Length / pgSz;
                int committedMaxPage = dbPages;

                var committedOverlay = new Dictionary<int, int>();
                var pendingBatch = new List<KeyValuePair<int, int>>();
                var histBuilder = new StringBuilder();
                bool inLive = true;

                while (pos + frameSize <= wal.Length)
                {
                    int pgNo = (int)ReadBE32(wal, pos);
                    int dbSizeCommit = (int)ReadBE32(wal, pos + 4);
                    uint fs1 = ReadBE32(wal, pos + 8);
                    uint fs2 = ReadBE32(wal, pos + 12);

                    if (inLive && (fs1 != s1 || fs2 != s2))
                        inLive = false;

                    int dataOff = pos + 24;
                    if (inLive && pgNo > 0)
                    {
                        res.LiveWalFrames++;
                        pendingBatch.Add(new KeyValuePair<int, int>(pgNo, dataOff));
                        if (dbSizeCommit > 0)
                        {
                            foreach (var kv in pendingBatch)
                            {

                                int prevOff;
                                if (committedOverlay.TryGetValue(kv.Key, out prevOff))
                                    histBuilder.Append(Encoding.UTF8.GetString(wal, prevOff, pgSz));
                                committedOverlay[kv.Key] = kv.Value;
                            }
                            pendingBatch.Clear();
                            committedMaxPage = dbSizeCommit;
                        }
                    }
                    else
                    {
                        res.StaleWalFrames++;
                        histBuilder.Append(Encoding.UTF8.GetString(wal, dataOff, pgSz));
                    }
                    pos += frameSize;
                }

                foreach (int pgNo in committedOverlay.Keys)
                {
                    int origOff = (pgNo - 1) * pgSz;
                    if (origOff >= 0 && origOff + pgSz <= db.Length)
                        histBuilder.Append(Encoding.UTF8.GetString(db, origOff, pgSz));
                }

                int effPages = Math.Max(committedMaxPage, 0);
                byte[] effective = new byte[effPages * pgSz];
                int baseCopy = Math.Min(db.Length, effective.Length);
                if (baseCopy > 0) Buffer.BlockCopy(db, 0, effective, 0, baseCopy);
                foreach (var kv in committedOverlay)
                {
                    int dstOff = (kv.Key - 1) * pgSz;
                    if (dstOff >= 0 && dstOff + pgSz <= effective.Length)
                        Buffer.BlockCopy(wal, kv.Value, effective, dstOff, pgSz);
                }

                res.EffectiveText = Encoding.UTF8.GetString(effective);
                res.HistoricalText = histBuilder.ToString();
                res.Success = true;
            }
            catch { }
            return res;
        }

        private const uint GENERIC_READ  = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FSCTL_QUERY_USN_JOURNAL = 0x000900F4;
        private const uint FSCTL_READ_USN_JOURNAL  = 0x000900BB;

        private const uint USN_REASON_DATA_OVERWRITE    = 0x00000001;
        private const uint USN_REASON_DATA_EXTEND       = 0x00000002;
        private const uint USN_REASON_DATA_TRUNCATION   = 0x00000004;
        private const uint USN_REASON_FILE_CREATE       = 0x00000100;
        private const uint USN_REASON_FILE_DELETE       = 0x00000200;
        private const uint USN_REASON_RENAME_OLD_NAME   = 0x00001000;
        private const uint USN_REASON_RENAME_NEW_NAME   = 0x00002000;

        [StructLayout(LayoutKind.Sequential)]
        private struct USN_JOURNAL_DATA_V0
        {
            public ulong UsnJournalID;
            public long FirstUsn;
            public long NextUsn;
            public long LowestValidUsn;
            public long MaxUsn;
            public ulong MaximumSize;
            public ulong AllocationDelta;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct READ_USN_JOURNAL_DATA_V0
        {
            public long StartUsn;
            public uint ReasonMask;
            public uint ReturnOnlyOnClose;
            public ulong Timeout;
            public ulong BytesToWaitFor;
            public ulong UsnJournalID;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public uint CreationTimeLow, CreationTimeHigh;
            public uint LastAccessTimeLow, LastAccessTimeHigh;
            public uint LastWriteTimeLow, LastWriteTimeHigh;
            public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks;
            public uint FileIndexHigh, FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_ID_DESCRIPTOR
        {
            public uint dwSize;
            public uint Type;
            public long FileId;
            public long Padding;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode,
            IntPtr lpInBuffer, int nInBufferSize, IntPtr lpOutBuffer, int nOutBufferSize,
            out int lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenFileById(IntPtr hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,
            uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static readonly IntPtr INVALID_HANDLE = new IntPtr(-1);

        private static ulong GetDirectoryFrn(string path)
        {
            IntPtr h = CreateFile(path, 0, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (h == INVALID_HANDLE) return 0;
            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (GetFileInformationByHandle(h, out info))
                    return ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
                return 0;
            }
            finally { CloseHandle(h); }
        }

        private static void CollectWatchedFrns(string rootPath, HashSet<ulong> frns, string[] noiseFolders, int maxDepth, int depth)
        {
            if (depth > maxDepth || !Directory.Exists(rootPath)) return;
            string up = rootPath.ToUpperInvariant();
            for (int i = 0; i < noiseFolders.Length; i++)
                if (up.Contains(noiseFolders[i])) return;

            ulong frn = GetDirectoryFrn(rootPath);
            if (frn != 0) frns.Add(frn);

            if (depth < maxDepth)
            {
                try
                {
                    foreach (string sub in Directory.GetDirectories(rootPath))
                        CollectWatchedFrns(sub, frns, noiseFolders, maxDepth, depth + 1);
                }
                catch { }
            }
        }

        private struct DirNode { public ulong ParentFrn; public string Name; }

        private static string ResolveFrnPath(IntPtr hVol, ulong frn, Dictionary<ulong, string> cache,
            Dictionary<ulong, DirNode> dirMap, string driveLetter, int depth)
        {
            if (frn == 0 || depth > 24) return null;
            string cached;
            if (cache.TryGetValue(frn, out cached)) return cached;

            var fid = new FILE_ID_DESCRIPTOR { dwSize = 24, Type = 0, FileId = (long)frn };
            IntPtr h = OpenFileById(hVol, ref fid, 0, FILE_SHARE_ALL, IntPtr.Zero, FILE_FLAG_BACKUP_SEMANTICS);
            if (h != INVALID_HANDLE)
            {
                try
                {
                    var sb = new StringBuilder(512);
                    uint len = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                    if (len > 0 && len < sb.Capacity)
                    {
                        string p = sb.ToString();
                        if (p.StartsWith(@"\\?\")) p = p.Substring(4);
                        cache[frn] = p;
                        return p;
                    }
                }
                finally { CloseHandle(h); }
            }

            DirNode node;
            if (dirMap.TryGetValue(frn, out node) && node.ParentFrn != frn)
            {
                string parentPath = ResolveFrnPath(hVol, node.ParentFrn, cache, dirMap, driveLetter, depth + 1);
                string resolved = !string.IsNullOrEmpty(parentPath)
                    ? Path.Combine(parentPath, node.Name)
                    : (driveLetter + @":\<deleted>\" + node.Name);
                cache[frn] = resolved;
                return resolved;
            }

            cache[frn] = null;
            return null;
        }

        private static bool IsImportantSuiteConfigFile(string upperName)
        {
            if (upperName == "SETTINGS.DB" || upperName == "SETTINGS.DB-WAL" || upperName == "SETTINGS.JSON" ||
                upperName == "DATABASE.DB" || upperName == "DATABASE.DB-WAL" || upperName == "GG.DB" ||
                upperName == "CONFIG.DB"   || upperName == "CONFIG.DB-WAL"   || upperName == "CONFIG.CUECFG" ||
                upperName == "MACRO.DATA"  || upperName == "PRO.DATA"        ||
                upperName == "XMBCSETTINGS.XML" || upperName == "SETTING.DB" || upperName == "SEQUENCE.DAT")
                return true;

            if (upperName.EndsWith(".MGN") || upperName.EndsWith(".AMC") || upperName.EndsWith(".BWP") ||
                upperName.EndsWith(".CUEPROFILE") || upperName.EndsWith(".REWASD") || upperName.EndsWith(".MACRO") ||
                upperName.EndsWith(".MAC") || upperName.EndsWith(".PR0") || upperName.EndsWith(".XMBCS") ||
                upperName.EndsWith(".XMBS") || upperName.EndsWith(".MCR") || upperName.EndsWith(".PMC") ||
                upperName.EndsWith(".TKM") || upperName.EndsWith(".REC") || upperName.EndsWith(".MG") ||
                upperName.EndsWith(".AHK") || upperName.EndsWith(".AU3") || upperName.EndsWith(".LUA"))
                return true;

            if (upperName.EndsWith(".XML") && (upperName.Contains("MACRO") || upperName.Contains("PROFILE") || upperName.Contains("XMBC")))
                return true;

            return false;
        }

        public static UsnVolumeReport ScanUsnJournal(
            string driveLetter,
            DateTime cutoffLocal,
            DateTime recentCutoffLocal,
            string[] watchedDirectories,
            string[] macroExtensions,
            string[] pureMacroKeywords,
            string[] allMacroPfKeywords,
            string[] noiseFolders)
        {
            var report = new UsnVolumeReport { Drive = driveLetter + ":" };
            string volPath = @"\\.\" + driveLetter + ":";

            IntPtr hVol = CreateFile(volPath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (hVol == INVALID_HANDLE)
                hVol = CreateFile(volPath, GENERIC_READ, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (hVol == INVALID_HANDLE)
            {
                int err = Marshal.GetLastWin32Error();
                report.Error = "Cannot open volume " + volPath + " (Win32 error " + err + ")";
                return report;
            }

            try
            {
                int qSize = Marshal.SizeOf(typeof(USN_JOURNAL_DATA_V0));
                IntPtr qBuf = Marshal.AllocHGlobal(qSize);
                USN_JOURNAL_DATA_V0 journal;
                try
                {
                    int returned;
                    if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, IntPtr.Zero, 0, qBuf, qSize, out returned, IntPtr.Zero))
                    {
                        int err = Marshal.GetLastWin32Error();
                        report.Error = "USN journal unavailable (Win32 error " + err + ")";
                        return report;
                    }
                    journal = (USN_JOURNAL_DATA_V0)Marshal.PtrToStructure(qBuf, typeof(USN_JOURNAL_DATA_V0));
                }
                finally { Marshal.FreeHGlobal(qBuf); }

                var watchedFrns = new HashSet<ulong>();
                string drivePrefix = driveLetter + @":\";
                if (watchedDirectories != null)
                {
                    foreach (string dir in watchedDirectories)
                    {
                        if (!string.IsNullOrEmpty(dir) && dir.StartsWith(drivePrefix, StringComparison.OrdinalIgnoreCase))
                            CollectWatchedFrns(dir, watchedFrns, noiseFolders, 4, 0);
                    }
                }
                ulong prefetchFrn = 0;
                if (driveLetter.Equals("C", StringComparison.OrdinalIgnoreCase))
                    prefetchFrn = GetDirectoryFrn(@"C:\Windows\Prefetch");

                long cutoffFileTime = cutoffLocal.ToUniversalTime().ToFileTimeUtc();
                long recentFileTime = recentCutoffLocal.ToUniversalTime().ToFileTimeUtc();
                const int bufSize = 1024 * 1024;
                IntPtr outBuf = Marshal.AllocHGlobal(bufSize);
                int rSize = Marshal.SizeOf(typeof(READ_USN_JOURNAL_DATA_V0));
                IntPtr inBuf = Marshal.AllocHGlobal(rSize);
                byte[] managedBuf = new byte[bufSize];

                var dirMap = new Dictionary<ulong, DirNode>(4096);
                var pathCache = new Dictionary<ulong, string>(1024);
                var grouped = new Dictionary<string, UsnEvent>(StringComparer.OrdinalIgnoreCase);
                var pfDeleteTimestamps = new List<long>();

                try
                {
                    var readData = new READ_USN_JOURNAL_DATA_V0
                    {
                        StartUsn = 0,
                        ReasonMask = 0xFFFFFFFF,
                        ReturnOnlyOnClose = 0,
                        Timeout = 0,
                        BytesToWaitFor = 0,
                        UsnJournalID = journal.UsnJournalID
                    };

                    const uint interestingReasons =
                        USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION |
                        USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE |
                        USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;

                    bool anyReadOk = false;
                    while (readData.StartUsn < journal.NextUsn)
                    {
                        Marshal.StructureToPtr(readData, inBuf, false);
                        int bytesReturned;
                        if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, inBuf, rSize, outBuf, bufSize, out bytesReturned, IntPtr.Zero))
                        {
                            int err = Marshal.GetLastWin32Error();
                            if (!anyReadOk && err != 38)
                            {
                                report.Error = "FSCTL_READ_USN_JOURNAL failed (Win32 error " + err + ")";
                                return report;
                            }
                            break;
                        }
                        anyReadOk = true;
                        if (bytesReturned <= 8) break;

                        Marshal.Copy(outBuf, managedBuf, 0, bytesReturned);
                        long nextUsn = BitConverter.ToInt64(managedBuf, 0);
                        if (nextUsn <= readData.StartUsn) break;
                        readData.StartUsn = nextUsn;

                        int pos = 8;
                        while (pos + 60 <= bytesReturned)
                        {
                            int recLen = BitConverter.ToInt32(managedBuf, pos);
                            if (recLen <= 0 || pos + recLen > bytesReturned) break;

                            ushort major = BitConverter.ToUInt16(managedBuf, pos + 4);
                            ulong frn, parentFrn;
                            long ts;
                            uint reason, attrs;
                            ushort nameLen, nameOff;

                            if (major == 2)
                            {
                                frn       = BitConverter.ToUInt64(managedBuf, pos + 8);
                                parentFrn = BitConverter.ToUInt64(managedBuf, pos + 16);
                                ts        = BitConverter.ToInt64(managedBuf, pos + 32);
                                reason    = BitConverter.ToUInt32(managedBuf, pos + 40);
                                attrs     = BitConverter.ToUInt32(managedBuf, pos + 52);
                                nameLen   = BitConverter.ToUInt16(managedBuf, pos + 56);
                                nameOff   = BitConverter.ToUInt16(managedBuf, pos + 58);
                            }
                            else if (major == 3 && pos + 76 <= bytesReturned)
                            {
                                frn       = BitConverter.ToUInt64(managedBuf, pos + 8);
                                parentFrn = BitConverter.ToUInt64(managedBuf, pos + 24);
                                ts        = BitConverter.ToInt64(managedBuf, pos + 48);
                                reason    = BitConverter.ToUInt32(managedBuf, pos + 56);
                                attrs     = BitConverter.ToUInt32(managedBuf, pos + 68);
                                nameLen   = BitConverter.ToUInt16(managedBuf, pos + 72);
                                nameOff   = BitConverter.ToUInt16(managedBuf, pos + 74);
                            }
                            else
                            {
                                pos += recLen;
                                continue;
                            }

                            report.TotalRecordsScanned++;
                            if (!report.OldestRecordTime.HasValue && ts > 0)
                            {
                                try { report.OldestRecordTime = DateTime.FromFileTimeUtc(ts).ToLocalTime(); } catch { }
                            }

                            bool isDir = (attrs & 0x10) != 0;
                            string fileName = (nameLen > 0 && pos + nameOff + nameLen <= bytesReturned)
                                ? Encoding.Unicode.GetString(managedBuf, pos + nameOff, nameLen)
                                : "";

                            if (isDir && !string.IsNullOrEmpty(fileName))
                            {
                                dirMap[frn] = new DirNode { ParentFrn = parentFrn, Name = fileName };
                                if (watchedFrns.Contains(parentFrn))
                                    watchedFrns.Add(frn);
                            }

                            if (ts < cutoffFileTime || (reason & interestingReasons) == 0 || string.IsNullOrEmpty(fileName) || isDir)
                            {
                                pos += recLen;
                                continue;
                            }

                            string upperName = fileName.ToUpperInvariant();
                            if (upperName.StartsWith("MACRO_DETECTOR"))
                            {
                                pos += recLen;
                                continue;
                            }

                            bool isDelete = (reason & USN_REASON_FILE_DELETE) != 0;
                            bool inWatched = watchedFrns.Contains(parentFrn);
                            bool inPrefetch = (prefetchFrn != 0 && parentFrn == prefetchFrn);

                            string category = null;
                            bool isMacroPfDel = false;

                            if (inPrefetch && isDelete && upperName.EndsWith(".PF"))
                            {

                                pfDeleteTimestamps.Add(ts);

                                for (int k = 0; k < allMacroPfKeywords.Length; k++)
                                {
                                    if (upperName.Contains(allMacroPfKeywords[k]))
                                    {
                                        category = "MacroPrefetchDeleted";
                                        isMacroPfDel = true;
                                        break;
                                    }
                                }
                            }
                            else if (inWatched)
                            {

                                if (IsImportantSuiteConfigFile(upperName) && (isDelete || ts >= recentFileTime))
                                    category = "SuiteConfig";
                            }
                            else
                            {

                                for (int e = 0; e < macroExtensions.Length; e++)
                                {
                                    if (upperName.EndsWith(macroExtensions[e]))
                                    {
                                        category = "MacroScript";
                                        break;
                                    }
                                }

                                if (category == null &&
                                    (upperName.EndsWith(".EXE") || upperName.EndsWith(".ZIP") || upperName.EndsWith(".RAR") ||
                                     upperName.EndsWith(".7Z")  || upperName.EndsWith(".LNK") || upperName.EndsWith(".MSI")))
                                {
                                    for (int k = 0; k < pureMacroKeywords.Length; k++)
                                    {
                                        if (upperName.Contains(pureMacroKeywords[k]))
                                        {
                                            category = "MacroBinary";
                                            break;
                                        }
                                    }
                                }

                                if (category == null && isDelete &&
                                    (upperName == "SETTINGS.DB" || upperName == "MACRO.DATA" || upperName == "PRO.DATA" ||
                                     upperName == "XMBCSETTINGS.XML" || upperName == "GG.DB" || upperName == "CONFIG.CUECFG"))
                                {
                                    string candParent = ResolveFrnPath(hVol, parentFrn, pathCache, dirMap, driveLetter, 0);
                                    string upParent = candParent != null ? candParent.ToUpperInvariant() : "";
                                    if (upParent.Contains(@"\LGHUB") || upParent.Contains(@"\ATTACK SHARK") || upParent.Contains(@"\ATTACKSHARK") ||
                                        upParent.Contains(@"\STEELSERIES") || upParent.Contains(@"\CORSAIR") || upParent.Contains(@"\XMOUSEBUTTONCONTROL") ||
                                        upParent.Contains(@"\RAZER") || upParent.Contains(@"\BLOODY") || upParent.Contains(@"\GLORIOUS"))
                                    {
                                        category = "SuiteConfig";
                                    }
                                }
                            }

                            if (category != null)
                            {
                                string parentPath = ResolveFrnPath(hVol, parentFrn, pathCache, dirMap, driveLetter, 0);
                                string fullPath = !string.IsNullOrEmpty(parentPath)
                                    ? Path.Combine(parentPath, fileName)
                                    : (driveLetter + @":\<unknown>\" + fileName);

                                string upperFull = fullPath.ToUpperInvariant();
                                bool isNoise = false;
                                if (!isMacroPfDel)
                                {

                                    if (upperFull.Contains(@"\AUTOHOTKEY\UX\") || upperFull.EndsWith(@"\AUTOHOTKEY\INSTALLER.AHK"))
                                        isNoise = true;
                                    for (int n = 0; !isNoise && n < noiseFolders.Length; n++)
                                    {
                                        if (upperFull.Contains(noiseFolders[n])) { isNoise = true; break; }
                                    }
                                }

                                if (!isNoise)
                                {
                                    DateTime localTime = DateTime.FromFileTimeUtc(ts).ToLocalTime();
                                    string groupKey = frn.ToString("X16") + "|" + fileName;
                                    UsnEvent ev;
                                    if (!grouped.TryGetValue(groupKey, out ev))
                                    {
                                        ev = new UsnEvent
                                        {
                                            Drive = driveLetter + ":",
                                            FirstTime = localTime,
                                            LastTime = localTime,
                                            FileName = fileName,
                                            FullPath = fullPath,
                                            CombinedReasons = reason,
                                            IsDirectory = false,
                                            InWatchedFolder = inWatched,
                                            IsMacroPrefetchDelete = isMacroPfDel,
                                            MatchCategory = category
                                        };
                                        grouped[groupKey] = ev;
                                    }
                                    else
                                    {
                                        if (localTime < ev.FirstTime) ev.FirstTime = localTime;
                                        if (localTime > ev.LastTime) ev.LastTime = localTime;
                                        ev.CombinedReasons |= reason;
                                        if (inWatched) ev.InWatchedFolder = true;
                                        if (isMacroPfDel) ev.IsMacroPrefetchDelete = true;
                                    }
                                }
                            }

                            pos += recLen;
                        }
                    }

                    if (pfDeleteTimestamps.Count >= 20)
                    {
                        pfDeleteTimestamps.Sort();
                        int bestCount = 0;
                        long bestTs = 0;
                        const long fiveSecTicks = 50000000L;
                        int left = 0;
                        for (int right = 0; right < pfDeleteTimestamps.Count; right++)
                        {
                            while (pfDeleteTimestamps[right] - pfDeleteTimestamps[left] > fiveSecTicks) left++;
                            int cnt = right - left + 1;
                            if (cnt > bestCount) { bestCount = cnt; bestTs = pfDeleteTimestamps[right]; }
                        }
                        if (bestCount >= 20)
                        {
                            report.BulkPrefetchDeleteCount = bestCount;
                            report.BulkPrefetchDeleteTime = DateTime.FromFileTimeUtc(bestTs).ToLocalTime();
                        }
                    }

                    foreach (var ev in grouped.Values)
                    {
                        ev.StillExists = File.Exists(ev.FullPath);
                        report.Events.Add(ev);
                    }
                    report.Success = true;
                }
                finally
                {
                    Marshal.FreeHGlobal(outBuf);
                    Marshal.FreeHGlobal(inBuf);
                }
            }
            finally { CloseHandle(hVol); }
            return report;
        }
    }
}
'@
}

$UsbVidBrands = @{
    '046D' = 'Logitech'
    '1532' = 'Razer'
    '09DA' = 'A4Tech / Bloody'
    '1038' = 'SteelSeries'
    '1B1C' = 'Corsair'
    '1E7D' = 'ROCCAT'
    '258A' = 'Sinowealth OEM (Glorious / Ajazz)'
    '3554' = 'Compx OEM (Attack Shark / ATK / VGN / WLmouse)'
    '1D57' = 'OEM Wireless (Attack Shark / Ajazz / Kysona)'
    '25A7' = 'Areson OEM (Attack Shark / Redragon / Ajazz)'
    '24AE' = 'Rapoo'
    '0B05' = 'ASUS ROG'
    '1462' = 'MSI'
    '0951' = 'HyperX'
    '03F0' = 'HP / HyperX'
    '3710' = 'Pulsar'
    '361D' = 'Finalmouse'
    '3057' = 'Endgame Gear'
    '373B' = 'LAMZU'
    '2516' = 'Cooler Master'
    '04D9' = 'Holtek OEM (Redragon / Delux / Fantech)'
    '3434' = 'Keychron'
    '31E3' = 'Wooting'
    '0738' = 'Mad Catz'
    '2EA8' = 'Trust Gaming'
    '18F8' = 'Maxxter / Zelotes'
    '2DC8' = '8BitDo'
    '3367' = 'Ninjutso / Vaxee'
}

$OemChipsetVids = @{
    '1D57' = @('Attack Shark', 'Ajazz', 'Kysona', 'VGN', 'Darmoshark')
    '3554' = @('Attack Shark', 'ATK', 'VGN', 'VXE', 'WLmouse', 'Darmoshark', 'Zaopin', 'LAMZU')
    '25A7' = @('Attack Shark', 'Redragon', 'Ajazz', 'Marvo')
    '04D9' = @('Redragon', 'Delux', 'Fantech', 'Motospeed')
    '258A' = @('Glorious', 'Ajazz', 'Redragon')
}

$VirtualMouseIds = @{
    'VID_046D&PID_C231' = 'Logitech G HUB Virtual Mouse'
    'VID_046D&PID_C232' = 'Logitech G HUB Virtual Keyboard'
    'VID_1532&PID_0000' = 'Razer Synapse Virtual Device'
}

$TextBrandKeywords = @(
    @{ Kw = 'attack shark'; Brand = 'Attack Shark' }, @{ Kw = 'attackshark'; Brand = 'Attack Shark' }
    @{ Kw = 'logitech';     Brand = 'Logitech' },     @{ Kw = 'razer';       Brand = 'Razer' }
    @{ Kw = 'steelseries';  Brand = 'SteelSeries' },  @{ Kw = 'corsair';     Brand = 'Corsair' }
    @{ Kw = 'bloody';       Brand = 'Bloody' },       @{ Kw = 'a4tech';      Brand = 'Bloody' }
    @{ Kw = 'roccat';       Brand = 'ROCCAT' },       @{ Kw = 'glorious';    Brand = 'Glorious' }
    @{ Kw = 'zowie';        Brand = 'ZOWIE' },        @{ Kw = 'hyperx';      Brand = 'HyperX' }
    @{ Kw = 'pulsar';       Brand = 'Pulsar' },       @{ Kw = 'finalmouse';  Brand = 'Finalmouse' }
    @{ Kw = 'endgame gear'; Brand = 'Endgame Gear' }, @{ Kw = 'lamzu';       Brand = 'LAMZU' }
    @{ Kw = 'redragon';     Brand = 'Redragon' },     @{ Kw = 'darmoshark';  Brand = 'Darmoshark' }
    @{ Kw = 'wlmouse';      Brand = 'WLmouse' },      @{ Kw = 'ajazz';       Brand = 'Ajazz' }
    @{ Kw = 'keychron';     Brand = 'Keychron' },     @{ Kw = 'wooting';     Brand = 'Wooting' }
    @{ Kw = 'rewasd';       Brand = 'reWASD Virtual' }, @{ Kw = 'interception'; Brand = 'Interception Virtual' }
)

$MacroScriptExtensions = @(
    '.AHK', '.AU3', '.MGN', '.AMC', '.BWP', '.MCR', '.PMC', '.TKM',
    '.REWASD', '.MG', '.REC', '.RMS', '.MMMAC', '.PR0', '.CUEPROFILE',
    '.XMBCS', '.XMBS', '.MACRO', '.ACT', '.FAC', '.AKP', '.EMR', '.PAM'
)

$PureMacroKeywords = @(
    'AUTOHOTKEY', 'AUTOIT', 'AUTOCLICK', 'CLICKER', 'MACROGAMER', 'TINYTASK',
    'XMOUSE', 'REWASD', 'TGMACRO', 'JITBIT', 'PULOVER', 'GHOSTMOUSE', 'MURGE',
    'CLICKERMANN', 'KEYDOMINATOR', 'BLOODY', 'MINIMOUSEMACRO', 'MACROTOOLWORKS',
    'MACRORECORDER', 'MACROCREATOR', 'SPEEDAUTO', 'OPAUTO', 'GSAUTO', 'FASTCLICK',
    'INTERCEPTION', 'HIDHIDE', 'DS4WINDOWS', 'ANTIMICRO', 'JOYTOKEY'
)

$MouseSuiteKeywords = @(
    'LGHUB', 'LCORE', 'SYNAPSE', 'STEELSERIES', 'ICUE', 'GLORIOUS', 'ROCCAT',
    'REDRAGON', 'ATTACKSHARK', 'ATKHUB', 'VGNHUB', 'VXEHUB', 'LAMZU',
    'DARMOSHARK', 'WLMOUSE', 'WOOTILITY', 'ARMOURYCRATE', 'NGENUITY', 'BYCOMBO'
)

$AllExecutionKeywords = $PureMacroKeywords + $MouseSuiteKeywords

$HelperNoiseRegex = '(?i)(UPDATER|CRASHPAD|INSTALLER|UNINS000|SETUP|SOFTWARE_MANAGER|CEFSHARP|WEBVIEW|DIAGNOSTIC|TELEMETRY|ELEVATOR|BOOTSTRAP)'
$IgnoredShellsRegex = '(?i)^(powershell|pwsh|cmd|conhost|openconsole|windowsterminal)(\.exe)?$'

$NoiseFolders = @(
    '\CACHE\', '\GPUCACHE\', '\CODE CACHE\', '\SESSION STORAGE\', '\INDEXEDDB\',
    '\DICTIONARIES\', '\CRASHPAD\', '\CRASHREPORTS\', '\SERVICE WORKER\',
    '\LOCAL STORAGE\', '\BLOB_STORAGE\', '\DAWNCACHE\', '\GRSHADERCACHE\',
    '\WINDOWS\WINSXS\', '\WINDOWS\SERVICING\', '\WINDOWS\SOFTWAREDISTRIBUTION\',
    '\WINDOWS\ASSEMBLY\', '\WINDOWS\SYSTEM32\CONFIG\', '\$EXTEND\',
    '\PROGRAMDATA\MICROSOFT\WINDOWS DEFENDER\', '\NODE_MODULES\', '\.GIT\'
)

function Get-WatchedConfigProfiles {
    $profiles = @(
        @{ Name = 'Logitech G HUB';           Type = 'LGHUB';       Paths = @("$env:LOCALAPPDATA\LGHUB", "$env:APPDATA\LGHUB_BKP") }
        @{ Name = 'Logitech Gaming Software'; Type = 'XML';         Paths = @("$env:LOCALAPPDATA\Logitech\Logitech Gaming Software", "$env:APPDATA\Logitech\Logitech Gaming Software") }
        @{ Name = 'Razer Synapse';            Type = 'RAZER';       Paths = @("$env:APPDATA\Razer\Synapse3\MacroData", "$env:APPDATA\Razer\Synapse3\Settings", "$env:APPDATA\Razer\Synapse3\Accounts", "$env:LOCALAPPDATA\Razer\Synapse3\Accounts", "$env:PROGRAMDATA\Razer\Synapse3") }
        @{ Name = 'SteelSeries GG';           Type = 'STEELSERIES'; Paths = @("$env:PROGRAMDATA\SteelSeries\GG\db", "$env:APPDATA\SteelSeries\GG\db") }
        @{ Name = 'Corsair iCUE';             Type = 'ICUE';        Paths = @("$env:APPDATA\Corsair\CUE5", "$env:APPDATA\Corsair\CUE4", "$env:APPDATA\Corsair\CUE") }
        @{ Name = 'Bloody / A4Tech';          Type = 'BLOODY';      Paths = @('C:\Program Files (x86)\Bloody7', 'C:\Program Files (x86)\Bloody6', 'C:\Program Files (x86)\KeyDominator2', 'C:\Program Files (x86)\KeyDominator3', "$env:APPDATA\Bloody", "$env:LOCALAPPDATA\Bloody") }
        @{ Name = 'X-Mouse Button Control';   Type = 'XMBC';        Paths = @("$env:APPDATA\Highresolution Enterprises\XMouseButtonControl") }
        @{ Name = 'Attack Shark';             Type = 'ATTACKSHARK'; Paths = @('C:\Program Files (x86)\Attack Shark Software\Data', 'C:\Program Files\Attack Shark Software\Data', "$env:APPDATA\AttackShark", "$env:LOCALAPPDATA\AttackShark") }
        @{ Name = 'Glorious CORE';            Type = 'JSON';        Paths = @("$env:APPDATA\glorious-core-app", "$env:LOCALAPPDATA\GloriousCore", "$env:APPDATA\BYCOMBO-2") }
        @{ Name = 'ROCCAT Swarm';             Type = 'XML';         Paths = @("$env:APPDATA\ROCCAT\SWARM\macro", "$env:APPDATA\ROCCAT\ROCCAT Swarm") }
        @{ Name = 'ASUS Armoury Crate';       Type = 'XML';         Paths = @("$env:LOCALAPPDATA\ASUS\ArmouryCrate", "$env:USERPROFILE\Documents\ASUS\ROG\ROG Armoury") }
        @{ Name = 'HyperX NGENUITY';          Type = 'GENERIC';     Paths = @("$env:APPDATA\HyperX\NGENUITY", "$env:LOCALAPPDATA\Packages\33C30B79.HyperXNGenuity_0a78dr3hq0pvt\LocalState\Settings") }
        @{ Name = 'Redragon';                 Type = 'GENERIC';     Paths = @("$env:APPDATA\REDRAGON", "$env:LOCALAPPDATA\REDRAGON") }
        @{ Name = 'ATK / VGN / VXE Hub';      Type = 'JSON';        Paths = @("$env:APPDATA\ATK Hub", "$env:LOCALAPPDATA\VGN Hub", "$env:LOCALAPPDATA\VXE Hub") }
        @{ Name = 'LAMZU / Pulsar / WLmouse'; Type = 'GENERIC';     Paths = @("$env:LOCALAPPDATA\LAMZU", "$env:APPDATA\Pulsar", "$env:LOCALAPPDATA\Darmoshark", "$env:APPDATA\WLmouse", "$env:APPDATA\Endgame Gear", "$env:LOCALAPPDATA\BY-COMBO", "$env:LOCALAPPDATA\BYCOMBO-2") }
        @{ Name = 'reWASD';                   Type = 'BINARY';      Paths = @("$env:PROGRAMDATA\Disc Soft\reWASD", "$env:PUBLIC\Documents\reWASD") }
        @{ Name = 'DS4Windows / AntiMicroX';  Type = 'XML';         Paths = @("$env:APPDATA\DS4Windows\Profiles", "$env:LOCALAPPDATA\antimicrox", "$env:USERPROFILE\Documents\JoyToKey") }
        @{ Name = 'Macro / Clicker Apps';     Type = 'BINARY';      Paths = @(
            "$env:APPDATA\MacroGamer", "$env:APPDATA\OPAutoClicker", "$env:APPDATA\GSAutoClicker",
            "$env:APPDATA\SpeedAutoClicker", "$env:APPDATA\TinyTask", "$env:APPDATA\TGMacro",
            "$env:APPDATA\Jitbit\MacroRecorder", "$env:APPDATA\MacroCreator", "$env:APPDATA\GhostMouse",
            "$env:APPDATA\MiniMouseMacro", "$env:APPDATA\MacroToolworks", "$env:APPDATA\Murgee",
            "$env:APPDATA\wootility", "$env:APPDATA\VIA"
        ) }
    )

    foreach ($drv in [IO.DriveInfo]::GetDrives()) {
        if ($drv.IsReady -and $drv.DriveType -eq 'Fixed' -and $drv.Name -ne 'C:\') {
            foreach ($sub in @('Program Files (x86)\Bloody7', 'Program Files\Bloody7', 'Bloody7')) {
                $p = Join-Path $drv.Name $sub
                if (Test-Path -LiteralPath $p) { $profiles[5].Paths += $p }
            }
        }
    }

    $dynPaths = [Collections.Generic.List[string]]::new()
    $existing = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pr in $profiles) { foreach ($ep in $pr.Paths) { [void]$existing.Add($ep.TrimEnd('\')) } }
    foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($item in (Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue)) {
            $dn  = [string]$item.DisplayName
            $loc = ([string]$item.InstallLocation).Trim().Trim('"').TrimEnd('\')
            if (-not $dn -or -not $loc -or -not (Test-Path -LiteralPath $loc -PathType Container)) { continue }
            if ($dn -match '(?i)(attack\s*shark|bloody|a4tech|keydominator|redragon|glorious|roccat|motospeed|fantech|delux|ajazz|marvo|lamzu|darmoshark|wlmouse|vgn|vxe|atk\s*hub|x-mouse|macrogamer|tinytask|autoclick|tgmacro|rewasd|pulover|jitbit|ghostmouse|clickermann)') {
                $dataSub = Join-Path $loc 'Data'
                $target  = if (Test-Path -LiteralPath $dataSub -PathType Container) { $dataSub } else { $loc }
                if ($existing.Add($target)) { $dynPaths.Add($target) }
            }
        }
    }
    if ($dynPaths.Count -gt 0) {
        $profiles += @{ Name = 'Mouse Suite (Install Dir)'; Type = 'GENERIC'; Paths = $dynPaths.ToArray() }
    }
    return $profiles
}

$script:HighFindings = [Collections.Generic.List[PSCustomObject]]::new()
$script:HighByKey    = @{}
$script:MedFindings  = [Collections.Generic.List[string]]::new()
$script:MarginLeft   = 4
$script:UiWidth      = 92
$script:TagMaxWidth  = 10
$script:TagSlotWidth = 14
$script:ContentWidth = 78
$script:SubWidth     = 75
$script:UseVt        = $false
$script:Esc          = [string][char]27
$script:PrevHadSubs  = $false
$script:SecRowCount  = 0

$script:GlyphSquare  = [string][char]0x25A0
$script:GlyphDot     = [string][char]0x00B7
$script:GlyphRule    = [string][char]0x2500
$script:GlyphPipe    = [string][char]0x2502
$script:GlyphTee     = [string][char]0x251C
$script:GlyphCorner  = [string][char]0x2514

$script:Theme = @{

    PillAlert  = @{ Fg = @(255, 255, 255); Bg = @(220, 38, 38);  Bold = $true;  FgCol = 'White';      BgCol = 'DarkRed'    }
    AlertNote  = @{ Fg = @(252, 165, 165); Bg = $null;           Bold = $false; FgCol = 'Red';        BgCol = $null        }
    AlertTime  = @{ Fg = @(248, 113, 113); Bg = $null;           Bold = $false; FgCol = 'Red';        BgCol = $null        }

    Sky        = @{ Fg = @(251, 191, 36);  Bg = $null;           Bold = $false; FgCol = 'Yellow';     BgCol = $null        }
    SkyBold    = @{ Fg = @(251, 191, 36);  Bg = $null;           Bold = $true;  FgCol = 'Yellow';     BgCol = $null        }
    ReviewTime = @{ Fg = @(217, 155, 38);  Bg = $null;           Bold = $false; FgCol = 'DarkYellow'; BgCol = $null        }

    Device     = @{ Fg = @(74, 222, 128);  Bg = $null;           Bold = $false; FgCol = 'Green';      BgCol = $null        }
    CleanIce   = @{ Fg = @(52, 211, 153);  Bg = $null;           Bold = $false; FgCol = 'Green';      BgCol = $null        }

    SecNum     = @{ Fg = @(56, 189, 248);  Bg = $null;           Bold = $true;  FgCol = 'Cyan';       BgCol = $null        }
    ModeChip   = @{ Fg = @(186, 230, 253); Bg = @(22, 44, 70);   Bold = $false; FgCol = 'Cyan';       BgCol = 'DarkBlue'   }

    Passive    = @{ Fg = @(100, 116, 139); Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }
    PassiveTxt = @{ Fg = @(148, 163, 184); Bg = $null;           Bold = $false; FgCol = 'Gray';       BgCol = $null        }
    Steel      = @{ Fg = @(100, 116, 139); Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }
    Snow       = @{ Fg = @(241, 245, 249); Bg = $null;           Bold = $false; FgCol = 'White';      BgCol = $null        }
    SnowBold   = @{ Fg = @(255, 255, 255); Bg = $null;           Bold = $true;  FgCol = 'White';      BgCol = $null        }
    CoolMist   = @{ Fg = @(203, 213, 225); Bg = $null;           Bold = $false; FgCol = 'Gray';       BgCol = $null        }
    Rail       = @{ Fg = @(51, 65, 85);    Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }
    RailBright = @{ Fg = @(71, 85, 105);   Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }

    VerdictHi  = @{ Fg = @(255, 255, 255); Bg = @(220, 38, 38);  Bold = $true;  FgCol = 'White';      BgCol = 'DarkRed'    }
    VerdictRv  = @{ Fg = @(28, 18, 2);     Bg = @(245, 158, 11); Bold = $true;  FgCol = 'Black';      BgCol = 'DarkYellow' }
    VerdictOk  = @{ Fg = @(4, 33, 22);     Bg = @(52, 211, 153); Bold = $true;  FgCol = 'Black';      BgCol = 'DarkGreen'  }
}

function Initialize-ConsoleTheme {
    $script:UseVt = $false

    $winW = 80
    try {
        if (-not [Console]::IsOutputRedirected) {
            $w = [Console]::WindowWidth
            if ($w -ge 60) { $winW = $w }
        }
    } catch {}

    if ($winW -ge 98) {
        $script:MarginLeft = 4
        $script:UiWidth    = [Math]::Min(94, $winW - 8)
    } else {
        $script:MarginLeft = 2
        $script:UiWidth    = [Math]::Max(72, [Math]::Min(76, $winW - 4))
    }
    $script:ContentWidth = $script:UiWidth - $script:TagSlotWidth
    $script:SubWidth     = $script:ContentWidth - 3

    try {
        if ($Host.Name -ne 'ConsoleHost' -or [Console]::IsOutputRedirected) { return }
        $build = 0
        try {
            $bVal = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction SilentlyContinue).CurrentBuildNumber
            [void][int]::TryParse([string]$bVal, [ref]$build)
        } catch {}
        if ($build -lt 15063) { return }

        if (-not ('MacroDetector.ConsoleVt' -as [type])) {
            Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace MacroDetector {
    public static class ConsoleVt {
        private const int STD_OUTPUT_HANDLE = -11;
        private const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

        public static bool Enable() {
            try {
                IntPtr h = GetStdHandle(STD_OUTPUT_HANDLE);
                if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
                uint mode;
                if (!GetConsoleMode(h, out mode)) return false;
                if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0) return true;
                if (!SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) return false;
                uint check;
                return GetConsoleMode(h, out check) && ((check & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0);
            } catch {
                return false;
            }
        }
    }
}
'@
        }
        $script:UseVt = [MacroDetector.ConsoleVt]::Enable()
    } catch {
        $script:UseVt = $false
    }
}

function Write-UiToken {
    param(
        [string]$Text,
        [string]$Token = 'Snow',
        [switch]$NewLine
    )
    if ($null -eq $Text) { $Text = '' }
    $t = $script:Theme[$Token]
    if (-not $t) { $t = $script:Theme['Snow'] }

    if ($script:UseVt) {
        $codes = [Collections.Generic.List[string]]::new()
        if ($t.Bold) { $codes.Add('1') }
        if ($t.Fg)   { $codes.Add(('38;2;{0};{1};{2}' -f $t.Fg[0], $t.Fg[1], $t.Fg[2])) }
        if ($t.Bg)   { $codes.Add(('48;2;{0};{1};{2}' -f $t.Bg[0], $t.Bg[1], $t.Bg[2])) }
        $seq = "{0}[{1}m{2}{0}[0m" -f $script:Esc, ($codes -join ';'), $Text
        if ($NewLine) { [Console]::WriteLine($seq) } else { [Console]::Write($seq) }
    } else {
        if ($t.BgCol) {
            if ($NewLine) { Write-Host $Text -ForegroundColor $t.FgCol -BackgroundColor $t.BgCol }
            else          { Write-Host $Text -ForegroundColor $t.FgCol -BackgroundColor $t.BgCol -NoNewline }
        } else {
            if ($NewLine) { Write-Host $Text -ForegroundColor $t.FgCol }
            else          { Write-Host $Text -ForegroundColor $t.FgCol -NoNewline }
        }
    }
}

function Write-UiRaw {
    param([string]$Text = '', [switch]$NewLine)
    if ($script:UseVt) {
        if ($NewLine) { [Console]::WriteLine($Text) } else { [Console]::Write($Text) }
    } else {
        if ($NewLine) { Write-Host $Text } else { Write-Host $Text -NoNewline }
    }
}

function Write-Margin {
    Write-UiRaw (' ' * $script:MarginLeft)
}

function Write-TagSlot {
    param(
        [string]$Tag,
        [string]$Glyph = '',
        [string]$GlyphToken = 'Sky',
        [string]$Token = 'Sky',
        [switch]$AsPill
    )
    $clean = Truncate-UiText $Tag $script:TagMaxWidth
    if ($AsPill) {
        $pill = " $clean "
        $pad  = [Math]::Max(2, $script:TagSlotWidth - $pill.Length)
        Write-UiToken -Text $pill -Token $Token
        Write-UiRaw (' ' * $pad)
    } else {
        $prefixLen = if ($Glyph) { 2 } else { 0 }
        $pad = [Math]::Max(2, $script:TagSlotWidth - $prefixLen - $clean.Length)
        if ($Glyph) { Write-UiToken -Text "$Glyph " -Token $GlyphToken }
        Write-UiToken -Text $clean -Token $Token
        Write-UiRaw (' ' * $pad)
    }
}

function Truncate-UiText([string]$Text, [int]$MaxLen) {
    if ([string]::IsNullOrEmpty($Text) -or $MaxLen -le 0) { return '' }
    if ($Text.Length -le $MaxLen) { return $Text }
    if ($MaxLen -le 3) { return $Text.Substring(0, $MaxLen) }
    return $Text.Substring(0, $MaxLen - 3).TrimEnd() + '...'
}

function Wrap-UiText([string]$Text, [int]$MaxLen) {
    $lines = [Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrEmpty($Text) -or $MaxLen -le 4) { return @() }
    $rem = ($Text -replace '[\r\n]+', ' ').Trim()
    $isPath = $rem -match '^[A-Za-z]:\\'
    while ($rem.Length -gt $MaxLen) {
        if ($isPath) {
            $sep = [Math]::Max($rem.LastIndexOf('\', $MaxLen - 1), $rem.LastIndexOf('/', $MaxLen - 1))
            if ($sep -ge [int]($MaxLen * 0.3)) {
                $lines.Add($rem.Substring(0, $sep + 1))
                $rem = $rem.Substring($sep + 1)
                continue
            }
        }
        $cut = $rem.LastIndexOf(' ', $MaxLen)
        if ($cut -ge [int]($MaxLen * 0.4)) {
            $lines.Add($rem.Substring(0, $cut).TrimEnd())
            $rem = $rem.Substring($cut).TrimStart()
            continue
        }
        $sep = [Math]::Max($rem.LastIndexOf('\', $MaxLen - 1), $rem.LastIndexOf('/', $MaxLen - 1))
        if ($sep -ge [int]($MaxLen * 0.35)) {
            $lines.Add($rem.Substring(0, $sep + 1))
            $rem = $rem.Substring($sep + 1)
            continue
        }
        $lines.Add($rem.Substring(0, $MaxLen))
        $rem = $rem.Substring($MaxLen)
    }
    if ($rem.Length -gt 0) { $lines.Add($rem) }
    return $lines.ToArray()
}

function Add-High {
    param(
        [string]$Tag,
        [string]$Title,
        [string]$Detail = '',
        [string]$Time = '',
        [string]$Key = '',
        [int]$Priority = 1
    )
    $item = [PSCustomObject]@{
        Tag      = $Tag
        Title    = $Title
        Detail   = $Detail
        Time     = $Time
        Priority = $Priority
    }
    if ($Key) {
        $k = $Key.ToUpperInvariant()
        if ($script:HighByKey.ContainsKey($k)) {
            $existing = $script:HighByKey[$k]
            if ($Priority -gt $existing.Priority) {
                $idx = $script:HighFindings.IndexOf($existing)
                if ($idx -ge 0) { $script:HighFindings[$idx] = $item }
                $script:HighByKey[$k] = $item
            }
            return
        }
        $script:HighByKey[$k] = $item
    }
    $script:HighFindings.Add($item)
}

function Add-Med([string]$Msg) { $script:MedFindings.Add($Msg) }

function Write-Divider {
    param([switch]$Bright)
    Write-Margin
    Write-UiToken -Text ($script:GlyphRule * $script:UiWidth) -Token $(if ($Bright) { 'RailBright' } else { 'Rail' }) -NewLine
}

function Write-Section {
    param([string]$Num, [string]$Title, [string]$Meta = '')
    $script:PrevHadSubs = $false
    $script:SecRowCount = 0

    Write-UiRaw '' -NewLine
    Write-UiRaw '' -NewLine
    $metaDisp = Truncate-UiText $Meta 36
    $rightExt = if ($metaDisp) { 2 + $metaDisp.Length } else { 0 }
    $maxTitle = $script:UiWidth - $Num.Length - 3 - 2 - 4 - $rightExt
    $tDisp    = Truncate-UiText $Title ([Math]::Max(8, $maxTitle))
    $ruleLen  = [Math]::Max(4, $script:UiWidth - $Num.Length - 3 - $tDisp.Length - 2 - $rightExt)

    Write-Margin
    Write-UiToken -Text $Num -Token 'SecNum'
    Write-UiRaw '   '
    Write-UiToken -Text $tDisp -Token 'SnowBold'
    Write-UiRaw '  '
    Write-UiToken -Text ($script:GlyphRule * $ruleLen) -Token 'Rail'
    if ($metaDisp) {
        Write-UiRaw '  '
        Write-UiToken -Text $metaDisp -Token 'Steel' -NewLine
    } else {
        Write-UiRaw '' -NewLine
    }
    Write-UiRaw '' -NewLine
}

function Write-Row {
    param(
        [ValidateSet('high', 'review', 'active', 'clean', 'passive')]
        [string]$Severity = 'active',
        [string]$Tag,
        [string]$Title,
        [string]$Right = '',
        [string]$RightToken = '',
        [array]$SubLines = @(),
        [switch]$SpaceBefore
    )
    $validSubs = [Collections.Generic.List[hashtable]]::new()
    if ($SubLines -and $SubLines.Count -gt 0) {
        foreach ($sub in $SubLines) {
            if ($null -eq $sub) { continue }
            if ($sub -is [string]) {
                if ($sub.Trim()) { $validSubs.Add(@{ Text = $sub; Token = 'CoolMist' }) }
            } elseif ($sub.Text -and ([string]$sub.Text).Trim()) {
                $validSubs.Add(@{ Text = [string]$sub.Text; Token = $(if ($sub.Token) { [string]$sub.Token } else { 'CoolMist' }) })
            }
        }
    }

    if ($script:SecRowCount -gt 0 -and ($SpaceBefore -or $script:PrevHadSubs -or $validSubs.Count -gt 0)) {
        Write-UiRaw '' -NewLine
    }

    switch ($Severity) {
        'high'    { $pill = $true;  $glyph = '';                  $gTok = 'Sky';      $tTok = 'PillAlert'; $hTok = 'SnowBold';   $rDef = 'AlertTime'  }
        'review'  { $pill = $false; $glyph = $script:GlyphSquare; $gTok = 'Sky';      $tTok = 'SkyBold';   $hTok = 'Snow';       $rDef = 'ReviewTime' }
        'active'  { $pill = $false; $glyph = $script:GlyphDot;    $gTok = 'Device';   $tTok = 'Device';    $hTok = 'Snow';       $rDef = 'Steel'      }
        'clean'   { $pill = $false; $glyph = $script:GlyphDot;    $gTok = 'CleanIce'; $tTok = 'CleanIce';  $hTok = 'CoolMist';   $rDef = 'Steel'      }
        default   { $pill = $false; $glyph = $script:GlyphDot;    $gTok = 'Passive';  $tTok = 'Passive';   $hTok = 'PassiveTxt'; $rDef = 'Steel'      }
    }
    if (-not $RightToken) { $RightToken = $rDef }

    $rightDisp = if ($Right) { Truncate-UiText $Right 32 } else { '' }

    Write-Margin
    Write-TagSlot -Tag $Tag -Glyph $glyph -GlyphToken $gTok -Token $tTok -AsPill:$pill

    if ($rightDisp) {
        $maxTitle  = $script:ContentWidth - $rightDisp.Length - 2
        $titleDisp = Truncate-UiText $Title $maxTitle
        $pad       = [Math]::Max(2, $script:ContentWidth - $titleDisp.Length - $rightDisp.Length)
        Write-UiToken -Text $titleDisp -Token $hTok
        Write-UiRaw (' ' * $pad)
        Write-UiToken -Text $rightDisp -Token $RightToken -NewLine
    } else {
        Write-UiToken -Text (Truncate-UiText $Title $script:ContentWidth) -Token $hTok -NewLine
    }

    if ($validSubs.Count -gt 0) {
        $indent = ' ' * ($script:MarginLeft + $script:TagSlotWidth)
        for ($i = 0; $i -lt $validSubs.Count; $i++) {
            $isLast  = ($i -eq $validSubs.Count - 1)
            $branch  = if ($isLast) { "$($script:GlyphCorner)$($script:GlyphRule) " } else { "$($script:GlyphTee)$($script:GlyphRule) " }
            $cont    = if ($isLast) { '   ' } else { "$($script:GlyphPipe)  " }
            $wrapped = @(Wrap-UiText $validSubs[$i].Text $script:SubWidth)
            for ($k = 0; $k -lt $wrapped.Count; $k++) {
                Write-UiRaw $indent
                Write-UiToken -Text $(if ($k -eq 0) { $branch } else { $cont }) -Token 'Rail'
                Write-UiToken -Text $wrapped[$k] -Token $validSubs[$i].Token -NewLine
            }
        }
    }

    $script:SecRowCount++
    $script:PrevHadSubs = ($validSubs.Count -gt 0)
}

function Write-Clean {
    param([string]$Text = 'no macro activity detected', [string]$Right = '', [switch]$SpaceBefore)
    Write-Row -Severity 'clean' -Tag 'clean' -Title $Text -Right $Right -SpaceBefore:$SpaceBefore
}

function Read-InstanceMode {
    if ($SinceMinutes -gt 0) { return $true }
    if ($InInstance -eq 'y') { return $true }
    if ($InInstance -eq 'n') { return $false }

    Write-UiRaw '' -NewLine
    while ($true) {
        Write-Margin
        Write-UiToken -Text "$($script:GlyphSquare)  " -Token 'SecNum'
        Write-UiToken -Text 'in instance?' -Token 'Snow'
        Write-UiToken -Text ' (y/n): ' -Token 'Steel'
        $ans = if ([Console]::IsInputRedirected) {
            $line = [Console]::In.ReadLine()
            if ($null -eq $line) { return $true }
            Write-UiToken -Text $line -Token 'CleanIce' -NewLine
            $line
        } else {
            Read-Host
        }
        $norm = $ans.Trim().ToLowerInvariant()
        if ($norm -eq 'y') { return $true }
        if ($norm -eq 'n') { return $false }
        Write-Margin
        Write-UiRaw '   '
        Write-UiToken -Text 'type y (since boot) or n (all history) and press Enter' -Token 'Steel' -NewLine
    }
}

function Write-SessionBar {
    param([bool]$IsAdmin, [DateTime]$BootTime, [bool]$InInstanceOnly)

    $now    = Get-Date
    $uptime = $now - $BootTime
    $upStr  = if ($uptime.TotalDays -ge 1) {
        '{0}d {1}h' -f [int][Math]::Floor($uptime.TotalDays), $uptime.Hours
    } else {
        '{0}h {1}m' -f [int][Math]::Floor($uptime.TotalHours), $uptime.Minutes
    }
    $modeChip  = if ($SinceMinutes -gt 0) { " last ${SinceMinutes}m " }
                 elseif ($InInstanceOnly) { ' in instance ' }
                 else                     { ' all history ' }
    $privText  = if ($IsAdmin) { 'admin' } else { 'non-admin' }
    $privTok   = if ($IsAdmin) { 'CleanIce' } else { 'Sky' }

    $bootInfo  = 'boot {0:dd.MM HH:mm} ({1})' -f $BootTime, $upStr
    $rightLen  = $modeChip.Length + 3 + $privText.Length
    $maxHost   = $script:UiWidth - 5 - $bootInfo.Length - 2 - $rightLen
    $hostStr   = Truncate-UiText ("{0}@{1}" -f $env:USERNAME, $env:COMPUTERNAME) ([Math]::Max(8, $maxHost))
    $leftLen   = $hostStr.Length + 5 + $bootInfo.Length
    $pad       = [Math]::Max(2, $script:UiWidth - $leftLen - $rightLen)

    Write-UiRaw '' -NewLine
    Write-Divider -Bright
    Write-Margin
    Write-UiToken -Text $hostStr -Token 'Snow'
    Write-UiToken -Text "  $($script:GlyphDot)  " -Token 'Rail'
    Write-UiToken -Text $bootInfo -Token 'Steel'
    Write-UiRaw (' ' * $pad)
    Write-UiToken -Text $modeChip -Token 'ModeChip'
    Write-UiToken -Text " $($script:GlyphDot) " -Token 'Rail'
    Write-UiToken -Text $privText -Token $privTok -NewLine
}

function Format-Age([DateTime]$Dt) {
    $span = (Get-Date) - $Dt
    if ($span.TotalSeconds -lt 0)   { return 'now' }
    if ($span.TotalMinutes -lt 1)   { return ('{0}s ago' -f [int][Math]::Floor($span.TotalSeconds)) }
    if ($span.TotalHours -lt 1)     { return ('{0}m ago' -f [int][Math]::Floor($span.TotalMinutes)) }
    if ($span.TotalDays -lt 1)      { return ('{0}h {1}m ago' -f [int][Math]::Floor($span.TotalHours), $span.Minutes) }
    return ('{0}d ago' -f [int][Math]::Floor($span.TotalDays))
}

function Format-UsnReasons([uint32]$Mask) {
    $tags = [Collections.Generic.List[string]]::new()
    if ($Mask -band 0x00000200) { $tags.Add('deleted') }
    if ($Mask -band 0x00003000) { $tags.Add('renamed') }
    if ($Mask -band 0x00000100) { $tags.Add('created') }
    if ($Mask -band 0x00000007) { $tags.Add('edited') }
    if ($tags.Count -eq 0) { $tags.Add(('0x{0:X}' -f $Mask)) }
    return ($tags -join '+')
}

function Get-FileHint([string]$FileName, [string]$Category, [bool]$IsDeleted) {
    $ext = [IO.Path]::GetExtension($FileName).ToUpperInvariant()
    $up  = $FileName.ToUpperInvariant()
    if ($Category -eq 'MacroPrefetchDeleted') { return 'macro prefetch deleted (trace cleanup)' }
    switch ($ext) {
        '.AHK'        { return $(if ($IsDeleted) { 'AutoHotkey script deleted' } else { 'AutoHotkey script' }) }
        '.AU3'        { return $(if ($IsDeleted) { 'AutoIt script deleted' } else { 'AutoIt script' }) }
        '.MGN'        { return $(if ($IsDeleted) { 'Bloody macro deleted' } else { 'Bloody macro file' }) }
        '.AMC'        { return $(if ($IsDeleted) { 'Bloody Oscar macro deleted' } else { 'Bloody Oscar macro' }) }
        '.REC'        { return $(if ($IsDeleted) { 'TinyTask recording deleted' } else { 'TinyTask macro recording' }) }
        '.REWASD'     { return $(if ($IsDeleted) { 'reWASD config deleted' } else { 'reWASD macro config' }) }
        '.MCR'        { return 'Jitbit macro file' }
        '.PMC'        { return 'Pulover macro file' }
        '.TKM'        { return 'TGMacro file' }
        '.MG'         { return 'MacroGamer profile' }
        '.CUEPROFILE' { return 'Corsair iCUE profile' }
    }
    if ($up -eq 'SETTINGS.DB')     { return $(if ($IsDeleted) { 'G HUB database deleted (macro/config wipe)' } else { 'G HUB database changed (macro add/edit/delete)' }) }
    if ($up -eq 'SETTINGS.DB-WAL') { return $(if ($IsDeleted) { 'G HUB WAL removed (app exit checkpoint or cleanup)' } else { 'G HUB database changed (macro add/edit/delete)' }) }
    if ($up -in @('DATABASE.DB', 'DATABASE.DB-WAL', 'GG.DB')) { return $(if ($IsDeleted -and -not $up.EndsWith('-WAL')) { 'SteelSeries GG database deleted' } else { 'SteelSeries GG database changed' }) }
    if ($up -in @('CONFIG.DB', 'CONFIG.DB-WAL', 'CONFIG.CUECFG')) { return $(if ($IsDeleted -and -not $up.EndsWith('-WAL')) { 'Corsair iCUE config deleted' } else { 'Corsair iCUE config changed' }) }
    if ($up -eq 'MACRO.DATA') { return $(if ($IsDeleted) { 'Attack Shark macro file deleted' } else { 'Attack Shark macro file changed' }) }
    if ($up -eq 'PRO.DATA')   { return $(if ($IsDeleted) { 'Attack Shark mouse profile deleted' } else { 'Attack Shark mouse profile changed' }) }
    if ($up -eq 'XMBCSETTINGS.XML') { return $(if ($IsDeleted) { 'X-Mouse Button Control settings deleted' } else { 'X-Mouse Button Control settings changed' }) }
    if ($Category -eq 'MacroBinary') { return $(if ($IsDeleted) { 'macro/clicker binary deleted' } else { 'macro/clicker binary' }) }
    return 'macro/mouse config changed'
}

function Read-TextShared([string]$Path, [int]$MaxBytes = 8388608) {
    $fs = $null
    try {
        $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        $len = [int][Math]::Min($fs.Length, $MaxBytes)
        if ($len -le 0) { return '' }
        $buf = New-Object byte[] $len
        $read = $fs.Read($buf, 0, $len)
        return [Text.Encoding]::UTF8.GetString($buf, 0, $read)
    } catch { return $null }
    finally { if ($fs) { $fs.Dispose() } }
}

function Get-InstalledOemBrands {
    $found = [Collections.Generic.List[string]]::new()
    $seen  = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $candidates = @(
        @{ Brand = 'Attack Shark'; Rx = '(?i)attack\s*shark' }
        @{ Brand = 'Ajazz';        Rx = '(?i)\bajazz\b' }
        @{ Brand = 'Kysona';       Rx = '(?i)\bkysona\b' }
        @{ Brand = 'Darmoshark';   Rx = '(?i)darmoshark' }
        @{ Brand = 'ATK';          Rx = '(?i)\batk\s*hub\b' }
        @{ Brand = 'VGN';          Rx = '(?i)\bvgn\b' }
        @{ Brand = 'VXE';          Rx = '(?i)\bvxe\b' }
        @{ Brand = 'WLmouse';      Rx = '(?i)wlmouse' }
        @{ Brand = 'LAMZU';        Rx = '(?i)\blamzu\b' }
        @{ Brand = 'Glorious';     Rx = '(?i)glorious' }
        @{ Brand = 'Redragon';     Rx = '(?i)redragon' }
        @{ Brand = 'Delux';        Rx = '(?i)\bdelux\b' }
        @{ Brand = 'Fantech';      Rx = '(?i)fantech' }
    )
    $sources = [Collections.Generic.List[string]]::new()
    foreach ($h in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($item in (Get-ItemProperty -Path $h -ErrorAction SilentlyContinue)) {
            if ($item.DisplayName) { $sources.Add([string]$item.DisplayName) }
        }
    }
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        if ($p.ProcessName) { $sources.Add($p.ProcessName) }
    }
    $blob = $sources -join "`n"
    foreach ($c in $candidates) {
        if ($blob -match $c.Rx -and $seen.Add($c.Brand)) { $found.Add($c.Brand) }
    }
    return $found.ToArray()
}

function Resolve-MouseBrand([string]$InstanceId, [string]$Name, [string]$BusDesc, [string]$Mfr, [string[]]$InstalledOemBrands = @()) {
    $idUp = if ($InstanceId) { $InstanceId.ToUpperInvariant() } else { '' }
    foreach ($vp in $VirtualMouseIds.Keys) {
        if ($idUp.Contains($vp)) { return @{ Brand = $VirtualMouseIds[$vp]; IsVirtual = $true } }
    }
    $combined = "$Name $BusDesc $Mfr $InstanceId"
    foreach ($kw in $TextBrandKeywords) {
        if ($combined.IndexOf($kw.Kw, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return @{ Brand = $kw.Brand; IsVirtual = ($kw.Brand -like '*Virtual*') }
        }
    }
    if ($idUp -match 'VID_([0-9A-F]{4})') {
        $vid = $Matches[1]
        if ($OemChipsetVids.ContainsKey($vid) -and $InstalledOemBrands.Count -gt 0) {
            $matched = @($InstalledOemBrands | Where-Object { $OemChipsetVids[$vid] -contains $_ })
            if ($matched.Count -eq 1) { return @{ Brand = "$($matched[0]) (OEM)"; IsVirtual = $false } }
            if ($matched.Count -gt 1) { return @{ Brand = "$(($matched -join ' / ')) (OEM)"; IsVirtual = $false } }
        }
        if ($UsbVidBrands.ContainsKey($vid)) { return @{ Brand = $UsbVidBrands[$vid]; IsVirtual = $false } }
    }
    return @{ Brand = 'Unknown'; IsVirtual = $false }
}

function Resolve-KnownFolderPath([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or -not $Path.StartsWith('{')) { return $Path }
    $map = @{
        '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = [Environment]::GetFolderPath('Desktop')
        '{374DE290-123F-4565-9164-39C4925E467B}' = (Join-Path $env:USERPROFILE 'Downloads')
        '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}' = [Environment]::GetFolderPath('MyDocuments')
        '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
        '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles
        '{905E63B6-C1BF-494E-B29C-65B732D3D21A}' = $env:ProgramFiles
        '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = (Join-Path $env:SystemRoot 'System32')
        '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = (Join-Path $env:SystemRoot 'SysWOW64')
        '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:SystemRoot
        '{5E6C858F-0E22-4760-9AFE-EA3317B67173}' = $env:USERPROFILE
        '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}' = $env:LOCALAPPDATA
        '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}' = $env:APPDATA
        '{625B53C3-AB48-4EC1-BA1F-A1EF4146FC19}' = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu')
        '{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}' = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
        '{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}' = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs')
    }
    foreach ($guid in $map.Keys) {
        if ($Path.StartsWith($guid, [StringComparison]::OrdinalIgnoreCase) -and $map[$guid]) {
            return $map[$guid] + $Path.Substring($guid.Length)
        }
    }
    return $Path
}

function Convert-DevicePathToDrive {
    param([string]$DevicePath, [hashtable]$VolumeMap)
    if ([string]::IsNullOrEmpty($DevicePath)) { return $DevicePath }
    foreach ($prefix in $VolumeMap.Keys) {
        if ($DevicePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            return $VolumeMap[$prefix] + $DevicePath.Substring($prefix.Length)
        }
    }
    if ($DevicePath -match '^\\VOLUME\{[^\}]+\}\\(.+)$') {
        $rel = $Matches[1]
        foreach ($drv in [IO.DriveInfo]::GetDrives()) {
            if ($drv.IsReady -and $drv.DriveType -eq 'Fixed') {
                $cand = Join-Path $drv.Name $rel
                if (Test-Path -LiteralPath $cand) { return $cand }
            }
        }
        return 'C:\' + $rel
    }
    return $DevicePath
}

function Get-NtVolumeMap {
    $map = @{}
    if (-not ('MacroDetector.DosDev' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace MacroDetector {
    public static class DosDev {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
    }
}
'@
    }
    foreach ($drv in [IO.DriveInfo]::GetDrives()) {
        if (-not $drv.IsReady) { continue }
        $letter = $drv.Name.TrimEnd('\')
        $sb = New-Object Text.StringBuilder 260
        if ([MacroDetector.DosDev]::QueryDosDevice($letter, $sb, $sb.Capacity) -gt 0) {
            $map[$sb.ToString()] = $letter
        }
    }
    return $map
}

function Test-IsPureMacroName([string]$Text) {
    if (-not $Text) { return $false }
    $up = $Text.ToUpperInvariant()
    foreach ($kw in $PureMacroKeywords) { if ($up.Contains($kw)) { return $true } }
    return $false
}

function Invoke-DeviceAudit {
    param([DateTime]$SinceTime, [DateTime]$BootTime)

    $rawDevs = [MacroDetector.NativeEngineV5]::EnumerateInputDevices()

    $byKey = [ordered]@{}
    foreach ($d in $rawDevs) {
        $vp  = if ($d.InstanceId -match '(VID_[0-9A-F]{4}&PID_[0-9A-F]{4})') { $Matches[1] } else { $d.InstanceId }
        $key = if ($vp -match '^VID_') { $vp } else { "$($d.Kind)|$($d.InstanceId)" }

        if (-not $byKey.Contains($key)) {
            $byKey[$key] = [PSCustomObject]@{
                HasMouse     = ($d.Kind -eq 'mouse')
                HasKeyboard  = ($d.Kind -eq 'keyboard')
                InstanceId   = $d.InstanceId
                VidPid       = $vp
                Name         = $d.Name
                BusDesc      = $d.BusDesc
                Manufacturer = $d.Manufacturer
                IsPresent    = $d.IsPresent
                LastArrival  = $d.LastArrival
                LastRemoval  = $d.LastRemoval
            }
        } else {
            $e = $byKey[$key]
            if ($d.Kind -eq 'mouse')    { $e.HasMouse = $true }
            if ($d.Kind -eq 'keyboard') { $e.HasKeyboard = $true }
            if ($d.IsPresent)           { $e.IsPresent = $true }
            if (-not $e.BusDesc -and $d.BusDesc) { $e.BusDesc = $d.BusDesc }
            if ($d.LastArrival -and (-not $e.LastArrival -or $d.LastArrival -gt $e.LastArrival)) { $e.LastArrival = $d.LastArrival }
            if ($d.LastRemoval -and (-not $e.LastRemoval -or $d.LastRemoval -gt $e.LastRemoval)) { $e.LastRemoval = $d.LastRemoval }
        }
    }

    $devRows = [Collections.Generic.List[PSCustomObject]]::new()
    $activeCount = 0; $unplugCount = 0; $hotPlugCount = 0
    $installedOem = @(Get-InstalledOemBrands)

    $sorted = $byKey.Values | Sort-Object @{Expression={$_.IsPresent};Descending=$true}, @{Expression={$_.HasMouse};Descending=$true}, @{Expression={$_.LastRemoval};Descending=$true}
    foreach ($m in $sorted) {
        $info          = Resolve-MouseBrand $m.InstanceId $m.Name $m.BusDesc $m.Manufacturer $installedOem
        $label         = if ($m.BusDesc) { $m.BusDesc } else { $m.Name }
        $sessionUnplug = (-not $m.IsPresent) -and $m.LastRemoval -and ($m.LastRemoval -ge $BootTime)
        $histUnplug    = (-not $m.IsPresent) -and $m.LastRemoval -and ($m.LastRemoval -ge $SinceTime)
        $hotPlugged    = $m.IsPresent -and $m.LastArrival -and ($m.LastArrival -gt $BootTime.AddMinutes(5))
        if (-not $m.IsPresent -and -not $histUnplug) { continue }

        if ($m.IsPresent) { $activeCount++ } else { $unplugCount++ }
        if ($hotPlugged)  { $hotPlugCount++ }
        $kindTag = if ($m.HasMouse) { 'mouse' } else { 'keyboard' }
        $sev     = if ($sessionUnplug) { 'high' } elseif ($histUnplug -or $info.IsVirtual -or $hotPlugged) { 'review' } else { 'active' }
        $tag     = if ($sessionUnplug -or $histUnplug) { 'unplugged' } elseif ($info.IsVirtual) { 'virtual' } elseif ($hotPlugged) { 'plugged' } else { $kindTag }
        $timeStr = if ($m.LastRemoval) { "removed $(Format-Age $m.LastRemoval)" }
                   elseif ($hotPlugged) { "plugged $(Format-Age $m.LastArrival)" }
                   elseif ($m.LastArrival) { 'since boot' }
                   else { '' }

        $subs = [Collections.Generic.List[hashtable]]::new()
        $idLine = if ($info.Brand -ne 'Unknown') { "$($info.Brand) $($script:GlyphDot) $($m.VidPid)" } else { $m.VidPid }
        if ($idLine) { $subs.Add(@{ Text = $idLine; Token = 'Steel' }) }

        if ($sessionUnplug) {
            $subs.Add(@{ Text = "$kindTag was unplugged since boot"; Token = 'AlertNote' })
            Add-High -Tag 'device' -Title "$label ($($info.Brand))" -Detail "$kindTag unplugged since boot ($(Format-Age $m.LastRemoval))" -Time ($m.LastRemoval.ToString('HH:mm')) -Key "DEV|$($m.VidPid)" -Priority 2
        } elseif ($histUnplug) {
            Add-Med "Earlier unplugged $kindTag ($(Format-Age $m.LastRemoval)): $label ($($info.Brand))"
        } elseif ($hotPlugged) {
            $subs.Add(@{ Text = "$kindTag hot-plugged after boot (possible device swap)"; Token = 'Sky' })
            Add-Med "Hot-plugged $kindTag after boot ($(Format-Age $m.LastArrival)): $label ($($info.Brand))"
        }
        if ($info.IsVirtual -and $m.IsPresent) {
            $subs.Add(@{ Text = 'active virtual input driver (used by LUA/software macros)'; Token = 'Sky' })
            Add-Med "Active virtual input device: $($info.Brand)"
        }

        $devRows.Add([PSCustomObject]@{
            Severity = $sev
            Tag      = $tag
            Title    = $label
            Right    = $timeStr
            SubLines = $subs.ToArray()
        })
    }

    $filterRows = [Collections.Generic.List[PSCustomObject]]::new()
    $classFilters = @(
        @{ Class = 'mouse';    Default = 'mouclass'; Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}' }
        @{ Class = 'keyboard'; Default = 'kbdclass'; Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}' }
    )
    foreach ($cf in $classFilters) {
        $filters = (Get-ItemProperty $cf.Key -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
        foreach ($flt in @($filters | Where-Object { $_ -and $_ -ne $cf.Default -and $_ -notmatch '^(klmouflt|klkbdflt|eset|mbam|avast|avg|bdmou|bdkbd)' })) {
            $isSusp = $flt -match '(?i)^(mouse|keyboard|interception|rawaccel|hidhide|rewasd|lghub|rz|razer|vjoy|vigem)'
            $note = if ($flt -in @('mouse', 'keyboard')) { "Interception $($cf.Class) kernel driver (hardware-level macros)" }
                    elseif ($isSusp)                     { "macro / input interception $($cf.Class) filter" }
                    else                                 { "non-default $($cf.Class) filter driver" }
            if ($isSusp) { Add-High -Tag 'driver' -Title "$flt ($($cf.Class) filter)" -Detail $note -Key "FLT|$flt" -Priority 3 }
            $filterRows.Add([PSCustomObject]@{
                Severity = $(if ($isSusp) { 'high' } else { 'review' })
                Tag      = 'filter'
                Title    = $flt
                Right    = "$($cf.Class) class"
                SubLines = @(@{ Text = $note; Token = $(if ($isSusp) { 'AlertNote' } else { 'CoolMist' }) })
            })
        }
    }

    $metaParts = @()
    if ($activeCount -gt 0)      { $metaParts += "$activeCount active" }
    if ($hotPlugCount -gt 0)     { $metaParts += "$hotPlugCount hot-plugged" }
    if ($unplugCount -gt 0)      { $metaParts += "$unplugCount unplugged" }
    if ($filterRows.Count -gt 0) { $metaParts += "$($filterRows.Count) filter$(if ($filterRows.Count -ne 1) {'s'})" }
    Write-Section '01' 'Devices' ($metaParts -join " $($script:GlyphDot) ")

    if ($devRows.Count -eq 0 -and $filterRows.Count -eq 0) {
        Write-Clean 'no active input devices detected'
        return
    }
    foreach ($r in $devRows)    { Write-Row -Severity $r.Severity -Tag $r.Tag -Title $r.Title -Right $r.Right -SubLines $r.SubLines }
    foreach ($r in $filterRows) { Write-Row -Severity $r.Severity -Tag $r.Tag -Title $r.Title -Right $r.Right -SubLines $r.SubLines }
}

function Invoke-SoftwareAudit {
    $swPatterns = @(
        'logitech g hub', 'lghub', 'logitech gaming software', 'logi options',
        'razer synapse', 'steelseries gg', 'steelseries engine', 'corsair icue',
        'roccat swarm', 'glorious core', 'attack shark', 'armoury crate',
        'hyperx ngenuity', 'bloody', 'a4tech', 'keydominator', 'redragon',
        'atk hub', 'vgn hub', 'vxe hub', 'lamzu', 'darmoshark', 'wlmouse', 'pulsar',
        'autohotkey', 'autoit', 'x-mouse button control', 'macrogamer', 'tinytask',
        'autoclicker', 'auto clicker', 'jitbit', 'pulover', 'murgee', 'ptfb pro',
        'fastclicker', 'ghostmouse', 'tgmacro', 'rewasd', 'ds4windows', 'antimicro',
        'joytokey', 'wootility', 'clickermann', 'interception', 'hidhide'
    )

    $installed = [Collections.Generic.List[PSCustomObject]]::new()
    $seenSw    = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($h in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($item in (Get-ItemProperty -Path $h -ErrorAction SilentlyContinue)) {
            $dn = [string]$item.DisplayName
            if (-not $dn) { continue }
            $low = $dn.ToLowerInvariant()
            foreach ($pat in $swPatterns) {
                if ($low.Contains($pat)) {
                    if ($seenSw.Add($dn)) {
                        $installed.Add([PSCustomObject]@{
                            Name        = $dn
                            Version     = [string]$item.DisplayVersion
                            InstallDate = [string]$item.InstallDate
                            IsPureMacro = (Test-IsPureMacroName $dn)
                        })
                    }
                    break
                }
            }
        }
    }

    $webhidHits = [Collections.Generic.List[PSCustomObject]]::new()
    $browserRoots = @(
        @{ Name = 'Chrome';   Path = "$env:LOCALAPPDATA\Google\Chrome\User Data" }
        @{ Name = 'Edge';     Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" }
        @{ Name = 'Brave';    Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }
        @{ Name = 'Opera';    Path = "$env:APPDATA\Opera Software\Opera Stable" }
        @{ Name = 'Opera GX'; Path = "$env:APPDATA\Opera Software\Opera GX Stable" }
        @{ Name = 'Vivaldi';  Path = "$env:LOCALAPPDATA\Vivaldi\User Data" }
        @{ Name = 'Yandex';   Path = "$env:LOCALAPPDATA\Yandex\YandexBrowser\User Data" }
    )
    foreach ($br in $browserRoots) {
        if (-not (Test-Path -LiteralPath $br.Path)) { continue }
        $prefFiles = [Collections.Generic.List[string]]::new()
        $direct = Join-Path $br.Path 'Preferences'
        if (Test-Path -LiteralPath $direct) { $prefFiles.Add($direct) }
        foreach ($sub in (Get-ChildItem -LiteralPath $br.Path -Directory -ErrorAction SilentlyContinue)) {
            if ($sub.Name -eq 'Default' -or $sub.Name -like 'Profile *') {
                $pf = Join-Path $sub.FullName 'Preferences'
                if (Test-Path -LiteralPath $pf) { $prefFiles.Add($pf) }
            }
        }
        foreach ($pf in $prefFiles) {
            $raw = Read-TextShared -Path $pf -MaxBytes 16777216
            if (-not $raw -or $raw.IndexOf('webhid_chooser_data', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            try {
                $webhid = ($raw | ConvertFrom-Json -ErrorAction Stop).profile.content_settings.exceptions.webhid_chooser_data
                if (-not $webhid) { continue }
                foreach ($originProp in $webhid.PSObject.Properties) {
                    $origin = $originProp.Name
                    $val = $originProp.Value
                    $devs = @()
                    if ($val.setting -and $val.setting.chosen_object_info) {
                        $devs = @($val.setting.chosen_object_info | ForEach-Object { if ($_.name) { $_.name } else { 'HID' } })
                    }
                    $webhidHits.Add([PSCustomObject]@{ Browser = $br.Name; Origin = $origin; Devices = $devs })
                    Add-Med "WebHID device access ($($br.Name)): $origin"
                }
            } catch {}
        }
    }

    $startupHits = [Collections.Generic.List[PSCustomObject]]::new()
    foreach ($rk in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
        $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
            $val = "$($p.Name) $($p.Value)"
            if ((Test-IsPureMacroName $val) -or $val -match '(?i)\.(ahk|au3)\b') {
                $startupHits.Add([PSCustomObject]@{ Name = $p.Name; Value = [string]$p.Value })
                Add-Med "Macro tool in startup: $($p.Name)"
            }
        }
    }

    $metaParts = @()
    if ($installed.Count -gt 0)   { $metaParts += "$($installed.Count) app$(if ($installed.Count -ne 1) {'s'})" }
    if ($webhidHits.Count -gt 0)  { $metaParts += "$($webhidHits.Count) webhid" }
    if ($startupHits.Count -gt 0) { $metaParts += "$($startupHits.Count) startup" }
    Write-Section '02' 'Installed Software' $(if ($metaParts.Count) { $metaParts -join " $($script:GlyphDot) " } else { 'clean' })

    if ($installed.Count -eq 0 -and $webhidHits.Count -eq 0 -and $startupHits.Count -eq 0) {
        Write-Clean 'no macro software, WebHID, or startup entries'
        return
    }

    foreach ($s in ($installed | Sort-Object @{Expression={$_.IsPureMacro};Descending=$true}, Name)) {
        $dispName = $s.Name
        if ($s.Version -and $dispName.EndsWith(" $($s.Version)")) {
            $dispName = $dispName.Substring(0, $dispName.Length - $s.Version.Length - 1).TrimEnd()
        }
        $meta = @()
        if ($s.Version) { $meta += "v$($s.Version)" }
        if ($s.InstallDate -and $s.InstallDate -match '^(\d{4})(\d{2})(\d{2})$') {
            $meta += "$($Matches[3]).$($Matches[2]).$($Matches[1])"
        }
        Write-Row -Severity $(if ($s.IsPureMacro) { 'review' } else { 'passive' }) `
                  -Tag      $(if ($s.IsPureMacro) { 'macro' } else { 'suite' }) `
                  -Title    $dispName `
                  -Right    ($meta -join " $($script:GlyphDot) ")
    }

    foreach ($w in $webhidHits) {
        $subs = [Collections.Generic.List[hashtable]]::new()
        if ($w.Devices.Count -gt 0) { $subs.Add(@{ Text = "devices: $($w.Devices -join ', ')"; Token = 'CoolMist' }) }
        $subs.Add(@{ Text = 'web-based device configurator (no local app needed)'; Token = 'Steel' })
        Write-Row -Severity 'review' -Tag 'webhid' -Title "$($w.Browser) -> $($w.Origin)" -SubLines $subs.ToArray()
    }

    foreach ($st in $startupHits) {
        Write-Row -Severity 'review' -Tag 'startup' -Title $st.Name -SubLines @(@{ Text = $st.Value; Token = 'CoolMist' })
    }
}

function Resolve-SuiteLabel([string]$BaseName) {
    if ($BaseName -match '(?i)^(lghub|lcore)')           { return 'Logitech G HUB' }
    if ($BaseName -match '(?i)^(razer|rz)')              { return 'Razer Synapse' }
    if ($BaseName -match '(?i)^steelseries')             { return 'SteelSeries GG' }
    if ($BaseName -match '(?i)^(icue|corsair)')          { return 'Corsair iCUE' }
    if ($BaseName -match '(?i)^glorious')                { return 'Glorious CORE' }
    if ($BaseName -match '(?i)^roccat')                  { return 'ROCCAT Swarm' }
    if ($BaseName -match '(?i)^armourycrate')            { return 'ASUS Armoury Crate' }
    if ($BaseName -match '(?i)^ngenuity')                { return 'HyperX NGENUITY' }
    if ($BaseName -match '(?i)^attackshark')             { return 'Attack Shark' }
    if ($BaseName -match '(?i)^(atk|vgn|vxe)')           { return 'ATK / VGN Hub' }
    if ($BaseName -match '(?i)^lamzu')                   { return 'LAMZU' }
    if ($BaseName -match '(?i)^redragon')                { return 'Redragon' }
    if ($BaseName -match '(?i)^wootility')               { return 'Wootility' }
    return $null
}

function Invoke-ProcessAudit {
    $procNameRegex  = '(?i)^(lghub(_agent|_system_tray|_updater)?|lcore|razer\s*synapse.*|rz.*|steelseries(gg|ggclient|engine3?)|icue|corsair.*|bloody[0-9]*|keydominator[0-9]*|autohotkey.*|autoit3.*|xmousebuttoncontrol|tinytask|speedautoclicker|opautoclicker|gsautoclicker|fastclicker|macrogamer|tgmacro|rewasd.*|macrorecorder|macrocreator|pulover.*|ghostmouse|murgee.*|clickermann|glorious.*|armourycrate.*|roccat.*|redragon.*|attackshark.*|atk.*hub|vgn.*hub|vxe.*hub|lamzu.*|wootility.*|ds4windows|antimicro.*|joytokey|ucr|inputmapper|ptfbpro)$'
    $metaRegex      = '(?i)(autohotkey|autoit|x-mouse|autoclick|macro\s*recorder|macro\s*creator|macrogamer|tinytask|tgmacro|rewasd|bloody|keydominator|clickermann|pulover|jitbit|ghostmouse)'
    $cmdScriptRegex = '(?i)(\.ahk\b|\.au3\b|\.mgn\b|\.amc\b|\.rec\b|\.mcr\b|autoclick|mouse_event|SendInput|keybd_event|pynput|pyautogui)'

    $procs       = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $macroHits   = [Collections.Generic.List[PSCustomObject]]::new()
    $suiteGroups = @{}

    foreach ($p in $procs) {
        $baseName = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
        if ($baseName -match $IgnoredShellsRegex) { continue }
        $exePath  = [string]$p.ExecutablePath
        $cmdLine  = [string]$p.CommandLine
        $reasons  = [Collections.Generic.List[string]]::new()
        $renamed  = $false

        $isKnownProc = $baseName -match $procNameRegex
        $isPureMacro = Test-IsPureMacroName $baseName
        $hasCmdHit   = $cmdLine -and ($cmdLine -match $cmdScriptRegex) -and ($cmdLine -notlike '*macro_detector*')

        if ($hasCmdHit) { $reasons.Add('running script/clicker in command line') }

        if ($exePath -and (Test-Path -LiteralPath $exePath)) {
            try {
                $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($exePath)
                $origName = [string]$vi.OriginalFilename
                $metaAll  = "$origName $($vi.ProductName) $($vi.FileDescription) $($vi.CompanyName)"
                if ($metaAll -match $metaRegex) {
                    $isPureMacro = $true
                    if ($origName -and -not $origName.Equals($p.Name, [StringComparison]::OrdinalIgnoreCase) -and
                        -not ([IO.Path]::GetFileNameWithoutExtension($origName).Equals($baseName, [StringComparison]::OrdinalIgnoreCase))) {
                        $renamed = $true
                        $reasons.Add("renamed exe - original is $origName")
                    }
                }
            } catch {}
        }

        if ($renamed -or $isPureMacro -or $hasCmdHit) {
            if ($reasons.Count -eq 0) { $reasons.Add('macro/autoclicker process active') }
            $macroHits.Add([PSCustomObject]@{
                Name    = $p.Name
                Pid     = $p.ProcessId
                Started = $p.CreationDate
                Path    = $exePath
                CmdLine = $cmdLine
                Renamed = $renamed
                Reasons = ($reasons -join ', ')
            })
        } elseif ($isKnownProc) {
            $suite = Resolve-SuiteLabel $baseName
            if (-not $suite) { $suite = $baseName }
            if (-not $suiteGroups.ContainsKey($suite)) {
                $suiteGroups[$suite] = [Collections.Generic.List[object]]::new()
            }
            $suiteGroups[$suite].Add($p)
        }
    }

    $metaParts = @()
    if ($macroHits.Count -gt 0)   { $metaParts += "$($macroHits.Count) alert$(if ($macroHits.Count -ne 1) {'s'})" }
    if ($suiteGroups.Count -gt 0) { $metaParts += "$($suiteGroups.Count) suite$(if ($suiteGroups.Count -ne 1) {'s'})" }
    Write-Section '03' 'Processes' $(if ($metaParts.Count) { $metaParts -join " $($script:GlyphDot) " } else { 'clean' })

    if ($macroHits.Count -eq 0 -and $suiteGroups.Count -eq 0) {
        Write-Clean 'no active macro or mouse suite processes'
        return
    }

    foreach ($h in $macroHits) {
        $right = if ($h.Started) { "pid $($h.Pid) $($script:GlyphDot) {0:HH:mm} ({1})" -f $h.Started, (Format-Age $h.Started) } else { "pid $($h.Pid)" }
        $subs  = [Collections.Generic.List[hashtable]]::new()
        $subs.Add(@{ Text = $h.Reasons; Token = 'AlertNote' })
        if ($h.Path) { $subs.Add(@{ Text = $h.Path; Token = 'Steel' }) }
        if ($h.CmdLine -and $h.CmdLine.Trim('"') -ne $h.Path) { $subs.Add(@{ Text = "cmd: $($h.CmdLine)"; Token = 'CoolMist' }) }

        Write-Row -Severity 'high' -Tag $(if ($h.Renamed) { 'renamed' } else { 'macro' }) -Title $h.Name -Right $right -SubLines $subs.ToArray()
        Add-High -Tag $(if ($h.Renamed) { 'renamed' } else { 'process' }) -Title $h.Name -Detail $h.Reasons -Time $(if ($h.Started) { $h.Started.ToString('HH:mm') } else { '' }) -Key "PROC|$($h.Pid)" -Priority 3
    }

    foreach ($suite in ($suiteGroups.Keys | Sort-Object)) {
        $list   = $suiteGroups[$suite]
        $newest = ($list | Where-Object { $_.CreationDate } | Sort-Object CreationDate -Descending | Select-Object -First 1).CreationDate
        $right  = '{0} proc{1}{2}' -f $list.Count, $(if ($list.Count -eq 1) { '' } else { 's' }), $(if ($newest) { " $($script:GlyphDot) since {0:HH:mm}" -f $newest } else { '' })
        Write-Row -Severity 'passive' -Tag 'suite' -Title $suite -Right $right
    }
}

function Decode-Rot13([string]$Text) {
    $chars = $Text.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int]$chars[$i]
        if ($c -ge 65 -and $c -le 90)      { $chars[$i] = [char](65 + (($c - 65 + 13) % 26)) }
        elseif ($c -ge 97 -and $c -le 122) { $chars[$i] = [char](97 + (($c - 97 + 13) % 26)) }
    }
    return (-join $chars)
}

function Get-PrefetchBypassResult {
    param([bool]$IsAdmin, [DateTime]$BootTime, [object]$PfReport)

    $issues = [Collections.Generic.List[PSCustomObject]]::new()

    $pfVal = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -Name EnablePrefetcher -ErrorAction SilentlyContinue).EnablePrefetcher
    if ($null -eq $pfVal -or $pfVal -eq 0) {
        $issues.Add([PSCustomObject]@{ Title = 'Prefetch disabled'; Detail = "EnablePrefetcher = $(if ($null -eq $pfVal) { 'missing' } else { $pfVal }) (expected 3)"; High = $true })
    } elseif ($pfVal -notin @(2, 3)) {
        $issues.Add([PSCustomObject]@{ Title = 'Prefetch modified'; Detail = "EnablePrefetcher = $pfVal (expected 3)"; High = $false })
    }

    $fiReg  = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\FileInfo' -ErrorAction SilentlyContinue
    $fiDrv  = Get-CimInstance Win32_SystemDriver -Filter "Name='FileInfo'" -ErrorAction SilentlyContinue
    $fiPath = Join-Path $env:SystemRoot 'System32\drivers\fileinfo.sys'
    $fiSig  = if (Test-Path -LiteralPath $fiPath) { Get-AuthenticodeSignature -FilePath $fiPath -ErrorAction SilentlyContinue } else { $null }
    $fiProblems = [Collections.Generic.List[string]]::new()
    if (-not $fiDrv -or $fiDrv.State -ne 'Running') { $fiProblems.Add("state=$(if ($fiDrv) { $fiDrv.State } else { 'missing' })") }
    if ($fiReg -and $fiReg.Start -ne 0)             { $fiProblems.Add("Start=$($fiReg.Start) (expected 0)") }
    if (-not $fiSig -or $fiSig.Status -ne 'Valid')  { $fiProblems.Add("signature=$(if ($fiSig) { $fiSig.Status } else { 'missing' })") }
    if ($fiProblems.Count -gt 0) {
        $issues.Add([PSCustomObject]@{ Title = 'FileInfo driver tampered/off'; Detail = ($fiProblems -join ', '); High = $true })
    }

    $sysm = Get-CimInstance Win32_Service -Filter "Name='SysMain'" -ErrorAction SilentlyContinue
    if (-not $sysm -or $sysm.State -ne 'Running') {
        $issues.Add([PSCustomObject]@{ Title = 'SysMain service stopped'; Detail = "state=$(if ($sysm) { "$($sysm.State) ($($sysm.StartMode))" } else { 'missing' }) - Prefetch not recording"; High = $true })
    } else {
        if ($sysm.ProcessId -gt 0) {
            $sp = Get-CimInstance Win32_Process -Filter "ProcessId=$($sysm.ProcessId)" -ErrorAction SilentlyContinue
            if ($sp -and $sp.CreationDate) {
                $afterBootMin = ($sp.CreationDate - $BootTime).TotalMinutes
                if ($afterBootMin -gt 5) {
                    $issues.Add([PSCustomObject]@{
                        Title  = 'SysMain restarted after boot'
                        Detail = ("started at {0:HH:mm:ss} ({1:N0}m after boot) - possible Prefetch reset" -f $sp.CreationDate, $afterBootMin)
                        High   = $true
                    })
                }
            }
            $proc = Get-Process -Id $sysm.ProcessId -ErrorAction SilentlyContinue
            if ($proc) {
                $susp = @($proc.Threads | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' })
                if ($susp.Count -gt 0) {
                    $issues.Add([PSCustomObject]@{
                        Title  = 'SysMain has suspended threads'
                        Detail = "$($susp.Count) suspended thread(s) in PID $($sysm.ProcessId) - active Prefetch bypass!"
                        High   = $true
                    })
                }
            }
        }
    }

    if ($IsAdmin -and $PfReport) {
        if ($PfReport.DirReadOnly -or $PfReport.ReadOnlyFiles.Count -gt 0) {
            $sample = ($PfReport.ReadOnlyFiles | Select-Object -First 3) -join ', '
            $extra  = if ($PfReport.ReadOnlyFiles.Count -gt 3) { " +$($PfReport.ReadOnlyFiles.Count - 3) more" } else { '' }
            $det    = if ($PfReport.DirReadOnly -and $PfReport.ReadOnlyFiles.Count -eq 0) { 'Prefetch directory has ReadOnly attribute' }
                      else { "$($PfReport.ReadOnlyFiles.Count) read-only .pf file(s): $sample$extra" }
            $issues.Add([PSCustomObject]@{ Title = 'Read-only Prefetch tampering'; Detail = $det; High = $true })
        }
        $badTotal = $PfReport.InvalidFiles.Count + $PfReport.SpoofedFiles.Count
        if ($badTotal -gt 0) {
            $allBad = @($PfReport.InvalidFiles) + @($PfReport.SpoofedFiles)
            $sample = (($allBad | Select-Object -First 3) -join ', ') -replace [string][char]0x2014, '-'
            $extra  = if ($allBad.Count -gt 3) { " +$($allBad.Count - 3) more" } else { '' }
            $issues.Add([PSCustomObject]@{ Title = 'Fake / echoed / spoofed .pf'; Detail = "$badTotal file(s): $sample$extra"; High = $true })
        }
    }

    $passed = 7 - $issues.Count - $(if ($IsAdmin) { 0 } else { 2 })
    return [PSCustomObject]@{
        Passed  = $passed
        Issues  = $issues
        HasHigh = (($issues | Where-Object { $_.High }).Count -gt 0)
    }
}

function Invoke-ExecutionsAudit {
    param([bool]$IsAdmin, [DateTime]$SinceTime, [DateTime]$BootTime, [hashtable]$VolumeMap)

    $timeline      = [Collections.Generic.List[PSCustomObject]]::new()
    $pfSeenExe     = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pfSeenScripts = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pfReport      = $null

    if ($IsAdmin) {
        $prefetchDir = Join-Path $env:SystemRoot 'Prefetch'
        if (Test-Path -LiteralPath $prefetchDir) {
            $pfReport = [MacroDetector.NativeEngineV5]::ScanPrefetchDirectory(
                $prefetchDir, $AllExecutionKeywords, $MacroScriptExtensions
            )
            $pfByExe = @{}
            foreach ($e in $pfReport.Entries) {
                if ($e.ExecutableName -match $IgnoredShellsRegex) { continue }
                if ($e.ExecutableName -match $HelperNoiseRegex -and $e.ScriptReferences.Count -eq 0) { continue }
                $lastRun = if ($e.RunTimes.Count -gt 0) { $e.RunTimes[0] } else { $e.FileLastWrite }
                if ($lastRun -lt $SinceTime) { continue }
                $isPure  = (Test-IsPureMacroName $e.ExecutableName) -or ($e.ScriptReferences.Count -gt 0)
                $key     = $e.ExecutableName.ToUpperInvariant()

                if (-not $pfByExe.ContainsKey($key)) {
                    $refList = [Collections.Generic.List[string]]::new()
                    foreach ($r in $e.ScriptReferences) { $refList.Add($r) }
                    $pfByExe[$key] = [PSCustomObject]@{
                        Source      = 'pf'
                        Time        = $lastRun
                        Title       = $e.ExecutableName
                        RunCount    = $e.RunCount
                        MatchedName = $e.MatchedByName
                        Refs        = $refList
                        Path        = ''
                        Exists      = $true
                        IsPureMacro = $isPure
                    }
                } else {
                    $cur = $pfByExe[$key]
                    if ($lastRun -gt $cur.Time) { $cur.Time = $lastRun }
                    $cur.RunCount += $e.RunCount
                    if ($e.MatchedByName) { $cur.MatchedName = $true }
                    if ($isPure)          { $cur.IsPureMacro = $true }
                    foreach ($r in $e.ScriptReferences) {
                        if (-not ($cur.Refs | Where-Object { $_.Equals($r, [StringComparison]::OrdinalIgnoreCase) })) {
                            $cur.Refs.Add($r)
                        }
                    }
                }
            }
            foreach ($entry in $pfByExe.Values) {
                [void]$pfSeenExe.Add($entry.Title)
                foreach ($r in $entry.Refs) {
                    $dos = Convert-DevicePathToDrive -DevicePath $r -VolumeMap $VolumeMap
                    [void]$pfSeenScripts.Add($dos)
                }
                $timeline.Add($entry)
            }
        }
    }

    $bypass = Get-PrefetchBypassResult -IsAdmin $IsAdmin -BootTime $BootTime -PfReport $pfReport

    $uaRoots = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\Count'
    )
    $seenUa = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($uaKey in $uaRoots) {
        $props = Get-ItemProperty -LiteralPath $uaKey -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
            if (-not ($prop.Value -is [byte[]]) -or $prop.Value.Length -lt 68) { continue }

            $decoded  = Resolve-KnownFolderPath (Decode-Rot13 $prop.Name)
            $leaf     = [IO.Path]::GetFileName($decoded)
            if (-not $leaf -or $leaf -match $IgnoredShellsRegex -or $leaf -match $HelperNoiseRegex -or $leaf -like 'macro_detector*') { continue }

            $ext = [IO.Path]::GetExtension($leaf).ToUpperInvariant()
            $isScript = $MacroScriptExtensions -contains $ext
            $isPure   = $isScript -or (Test-IsPureMacroName $decoded)
            if (-not $isPure) { continue }
            if ($pfSeenExe.Contains($leaf)) { continue }
            if (-not $seenUa.Add($decoded)) { continue }

            $runCount = [BitConverter]::ToInt32($prop.Value, 4)
            $ft       = [BitConverter]::ToInt64($prop.Value, 60)
            if ($ft -le 116444736000000000L -or $ft -ge 2650467744000000000L) { continue }
            $execTime = try { [DateTime]::FromFileTimeUtc($ft).ToLocalTime() } catch { continue }
            if ($execTime -lt $SinceTime) { continue }

            $exists = if ($decoded -match '^[A-Za-z]:\\') { Test-Path -LiteralPath $decoded } else { $true }
            $timeline.Add([PSCustomObject]@{
                Source      = 'ua'
                Time        = $execTime
                Title       = $leaf
                RunCount    = $runCount
                MatchedName = $true
                Refs        = @()
                Path        = $decoded
                Exists      = $exists
                IsPureMacro = $true
            })
        }
    }

    $recentDir = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    if (Test-Path -LiteralPath $recentDir) {
        $wsh = $null
        try { $wsh = New-Object -ComObject WScript.Shell } catch {}
        $seenLnk = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($lnk in @(Get-ChildItem -LiteralPath $recentDir -Filter '*.lnk' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $SinceTime } | Sort-Object LastWriteTime -Descending)) {
            $base = [IO.Path]::GetFileNameWithoutExtension($lnk.Name)
            if ($base -like 'macro_detector*') { continue }
            $ext = [IO.Path]::GetExtension($base).ToUpperInvariant()
            $isScript = $MacroScriptExtensions -contains $ext
            $isPure   = $isScript -or (($ext -in @('.EXE', '.ZIP', '.RAR', '.7Z')) -and (Test-IsPureMacroName $base))
            if (-not $isPure) { continue }

            $target = ''
            if ($wsh) {
                try { $target = [string]$wsh.CreateShortcut($lnk.FullName).TargetPath } catch {}
            }
            $dispPath = if ($target) { $target } else { $base }
            if ($pfSeenScripts.Contains($dispPath) -or $pfSeenExe.Contains($base) -or -not $seenLnk.Add($dispPath)) { continue }
            $exists   = if ($target) { Test-Path -LiteralPath $target } else { $true }

            $timeline.Add([PSCustomObject]@{
                Source      = 'lnk'
                Time        = $lnk.LastWriteTime
                Title       = $base
                RunCount    = 0
                MatchedName = $true
                Refs        = @()
                Path        = $dispPath
                Exists      = $exists
                IsPureMacro = $true
            })
        }
        if ($wsh) { try { [Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) | Out-Null } catch {} }
    }

    $metaParts = @("$($bypass.Passed)/7 integrity")
    if ($timeline.Count -gt 0) { $metaParts += "$($timeline.Count) launch$(if ($timeline.Count -ne 1) {'es'})" }
    Write-Section '04' 'Executions' ($metaParts -join " $($script:GlyphDot) ")

    if ($bypass.Passed -eq 7) {
        Write-Row -Severity 'clean' -Tag 'integrity' -Title '7/7 checks passed'
    } else {
        $reasonParts = @()
        if ($bypass.Issues.Count -gt 0) { $reasonParts += "$($bypass.Issues.Count) failed" }
        if (-not $IsAdmin)              { $reasonParts += '2 skipped (admin)' }
        $intSubs = @()
        if (-not $IsAdmin) {
            $intSubs = @(@{ Text = 'need Administrator for read-only & fake .pf checks'; Token = 'Steel' })
        }
        Write-Row -Severity $(if ($bypass.HasHigh) { 'high' } else { 'review' }) `
                  -Tag      'integrity' `
                  -Title    "$($bypass.Passed)/7 checks passed" `
                  -Right    ($reasonParts -join ', ') `
                  -RightToken $(if ($bypass.HasHigh) { 'AlertNote' } else { 'Sky' }) `
                  -SubLines $intSubs

        foreach ($iss in $bypass.Issues) {
            Write-Row -Severity $(if ($iss.High) { 'high' } else { 'review' }) `
                      -Tag      'bypass' `
                      -Title    $iss.Title `
                      -SubLines @(@{ Text = $iss.Detail; Token = $(if ($iss.High) { 'AlertNote' } else { 'CoolMist' }) })
            if ($iss.High) {
                Add-High -Tag 'bypass' -Title $iss.Title -Detail $iss.Detail -Key "PFBYPASS|$($iss.Title)" -Priority 3
            } else {
                Add-Med "Prefetch check: $($iss.Title) - $($iss.Detail)"
            }
        }
    }

    if (-not $IsAdmin) {
        Write-Row -Severity 'passive' -Tag 'prefetch' -Title 'run as Administrator to read Prefetch' -SpaceBefore
    }

    if ($timeline.Count -eq 0) {
        Write-Clean $(if ($IsAdmin) { 'no macro executions found' } else { 'no UserAssist / Recent hits' })
        return
    }

    $firstExec = $true
    foreach ($item in ($timeline | Sort-Object Time -Descending | Select-Object -First 30)) {
        $inSess = $item.Time -ge $BootTime
        $tsStr  = if ($item.Time -gt [DateTime]::MinValue) { '{0:dd.MM HH:mm} ({1})' -f $item.Time, (Format-Age $item.Time) } else { '-' }

        if ($item.Source -eq 'pf') {
            $unusual = (-not $item.MatchedName) -and ($item.Refs.Count -gt 0)
            $isHigh  = $unusual -or ($item.IsPureMacro -and $inSess)
            $isMed   = (-not $isHigh) -and $item.IsPureMacro
            $sev     = if ($isHigh) { 'high' } elseif ($isMed) { 'review' } else { 'passive' }
            $title   = "$($item.Title) (x$($item.RunCount))"

            $subs = [Collections.Generic.List[hashtable]]::new()
            if ($unusual) { $subs.Add(@{ Text = 'non-standard exe ran a macro script'; Token = 'AlertNote' }) }

            foreach ($rawRef in $item.Refs) {
                $dosRef = Convert-DevicePathToDrive -DevicePath $rawRef -VolumeMap $VolumeMap
                $exists = Test-Path -LiteralPath $dosRef
                $hint   = Get-FileHint -FileName ([IO.Path]::GetFileName($dosRef)) -Category 'MacroScript' -IsDeleted:(-not $exists)
                $subs.Add(@{ Text = "$dosRef ($hint)"; Token = $(if (-not $exists) { 'AlertNote' } else { 'Sky' }) })

                if (-not $exists) { Add-High -Tag 'deleted' -Title "$([IO.Path]::GetFileName($dosRef)) (via $($item.Title))" -Detail "deleted script recovered from Prefetch $($script:GlyphDot) $dosRef" -Time ($item.Time.ToString('HH:mm')) -Key $dosRef -Priority 3 }
                elseif ($inSess)  { Add-High -Tag 'script' -Title "$([IO.Path]::GetFileName($dosRef)) (via $($item.Title))" -Detail "executed this session (Prefetch) $($script:GlyphDot) $dosRef" -Time ($item.Time.ToString('HH:mm')) -Key $dosRef -Priority 2 }
                else              { Add-Med  "Earlier macro script in Prefetch ($($item.Title)): $dosRef" }
            }

            Write-Row -Severity $sev -Tag 'pf' -Title $title -Right $tsStr -SubLines $subs.ToArray() -SpaceBefore:$firstExec
            $firstExec = $false

            if ($item.IsPureMacro -and $inSess) { Add-High -Tag 'pf' -Title "$($item.Title) (x$($item.RunCount))" -Detail 'macro/clicker executed since boot (Prefetch)' -Time ($item.Time.ToString('HH:mm')) -Key "PF|$($item.Title)" -Priority 2 }
            elseif ($item.IsPureMacro)          { Add-Med  "Earlier macro tool in Prefetch: $($item.Title) ($tsStr)" }
            elseif ($inSess)                    { Add-Med  "Device suite opened since boot (Prefetch): $($item.Title) ($($item.Time.ToString('HH:mm')))" }
        }
        elseif ($item.Source -eq 'ua') {
            $isHigh = (-not $item.Exists) -or $inSess
            $subs   = @(
                @{ Text = $(if (-not $item.Exists) { 'deleted from disk (left in UserAssist)' } else { 'launched via Explorer' }); Token = $(if (-not $item.Exists) { 'AlertNote' } else { 'CoolMist' }) }
                @{ Text = $item.Path; Token = 'Steel' }
            )
            Write-Row -Severity $(if ($isHigh) { 'high' } else { 'review' }) -Tag 'userassist' -Title "$($item.Title) (x$($item.RunCount))" -Right $tsStr -SubLines $subs -SpaceBefore:$firstExec
            $firstExec = $false

            if (-not $item.Exists) { Add-High -Tag 'deleted' -Title $item.Title -Detail "deleted macro binary launched via Explorer $($script:GlyphDot) $($item.Path)" -Time ($item.Time.ToString('HH:mm')) -Key $item.Path -Priority 3 }
            elseif ($inSess)       { Add-High -Tag 'launch' -Title "$($item.Title) (x$($item.RunCount))" -Detail "launched via Explorer since boot $($script:GlyphDot) $($item.Path)" -Time ($item.Time.ToString('HH:mm')) -Key $item.Path -Priority 2 }
            else                   { Add-Med  "Earlier Explorer launch (UserAssist): $($item.Title) ($tsStr)" }
        }
        else {
            $isHigh = (-not $item.Exists) -or $inSess
            $subs   = @(
                @{ Text = $(if (-not $item.Exists) { 'deleted from disk (shortcut left in Recent)' } else { 'opened in Explorer' }); Token = $(if (-not $item.Exists) { 'AlertNote' } else { 'CoolMist' }) }
                @{ Text = $item.Path; Token = 'Steel' }
            )
            Write-Row -Severity $(if ($isHigh) { 'high' } else { 'review' }) -Tag 'recent' -Title $item.Title -Right $tsStr -SubLines $subs -SpaceBefore:$firstExec
            $firstExec = $false

            if (-not $item.Exists) { Add-High -Tag 'deleted' -Title $item.Title -Detail "deleted file left in Recent shortcuts $($script:GlyphDot) $($item.Path)" -Time ($item.Time.ToString('HH:mm')) -Key $item.Path -Priority 3 }
            elseif ($inSess)       { Add-High -Tag 'recent' -Title $item.Title -Detail "opened in Explorer since boot $($script:GlyphDot) $($item.Path)" -Time ($item.Time.ToString('HH:mm')) -Key $item.Path -Priority 2 }
            else                   { Add-Med  "Earlier Recent shortcut: $($item.Path) ($tsStr)" }
        }
    }
}

function Invoke-UsnJournalAudit {
    param([bool]$IsAdmin, [DateTime]$SinceTime, [DateTime]$BootTime, [array]$ConfigProfiles)

    if (-not $IsAdmin) {
        Write-Section '05' 'USN Journal' 'admin required'
        Write-Row -Severity 'passive' -Tag 'skipped' -Title 'run as Administrator to read the NTFS USN Journal'
        return
    }

    $watchedDirs = [Collections.Generic.List[string]]::new()
    foreach ($prof in $ConfigProfiles) {
        foreach ($p in $prof.Paths) { if (Test-Path -LiteralPath $p) { $watchedDirs.Add($p) } }
    }

    $ntfsDrives    = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' -and $_.DriveFormat -eq 'NTFS' } | Sort-Object Name)
    $allEvents     = [Collections.Generic.List[object]]::new()
    $scanNotes     = [Collections.Generic.List[string]]::new()
    $specialRows   = [Collections.Generic.List[PSCustomObject]]::new()

    foreach ($drv in $ntfsDrives) {
        $letter = $drv.Name.Substring(0, 1)

        $suiteConfigCutoff = if ($SinceTime -gt $BootTime) { $SinceTime } else { $BootTime }
        $rep = [MacroDetector.NativeEngineV5]::ScanUsnJournal(
            $letter, $SinceTime, $suiteConfigCutoff, $watchedDirs.ToArray(),
            $MacroScriptExtensions, $PureMacroKeywords, $AllExecutionKeywords, $NoiseFolders
        )
        if (-not $rep.Success) {
            $specialRows.Add([PSCustomObject]@{
                Severity = 'review'
                Tag      = $rep.Drive
                Title    = $rep.Error
                Right    = ''
                SubLines = @()
            })
            continue
        }

        $kRecs = if ($rep.TotalRecordsScanned -ge 1000) { '{0:N0}k' -f ($rep.TotalRecordsScanned / 1000) } else { [string]$rep.TotalRecordsScanned }
        $scanNotes.Add("$($rep.Drive) $kRecs recs")

        if ($rep.OldestRecordTime -and $rep.OldestRecordTime -gt $BootTime.AddMinutes(5) -and $rep.TotalRecordsScanned -lt 60000) {
            $det = ("starts at {0:HH:mm:ss} ({1:N0} recs) - possible fsutil wipe" -f $rep.OldestRecordTime, $rep.TotalRecordsScanned)
            $specialRows.Add([PSCustomObject]@{
                Severity = 'high'
                Tag      = 'wiped'
                Title    = "USN journal wiped on $($rep.Drive)"
                Right    = ('{0:dd.MM HH:mm} ({1})' -f $rep.OldestRecordTime, (Format-Age $rep.OldestRecordTime))
                SubLines = @(@{ Text = $det; Token = 'AlertNote' })
            })
            Add-High -Tag 'wiped' -Title "USN Journal ($($rep.Drive))" -Detail $det -Time ($rep.OldestRecordTime.ToString('HH:mm')) -Key "USNWIPE|$($rep.Drive)" -Priority 3
        }

        if ($rep.BulkPrefetchDeleteCount -ge 20) {
            $pfDir       = Join-Path $env:SystemRoot 'Prefetch'
            $pfFiles     = @(Get-ChildItem -LiteralPath $pfDir -Filter '*.pf' -File -ErrorAction SilentlyContinue)
            $remainCount = $pfFiles.Count
            $olderCount  = @($pfFiles | Where-Object { $_.CreationTime -lt $rep.BulkPrefetchDeleteTime.AddMinutes(-10) }).Count
            $oldestPf    = if ($pfFiles.Count -gt 0) { ($pfFiles | Sort-Object CreationTime | Select-Object -First 1).CreationTime } else { $null }
            $oldestStr   = if ($oldestPf) { ', oldest {0:dd.MM}' -f $oldestPf } else { '' }
            $tsRight     = '{0:dd.MM HH:mm:ss} ({1})' -f $rep.BulkPrefetchDeleteTime, (Format-Age $rep.BulkPrefetchDeleteTime)

            if ($remainCount -ge 500 -and $olderCount -ge 400) {

                $det = "$($rep.BulkPrefetchDeleteCount) .pf trimmed in <5s ($remainCount remain$oldestStr) - likely Windows 1024-file auto-prune"
                $specialRows.Add([PSCustomObject]@{
                    Severity = 'passive'
                    Tag      = 'pf-prune'
                    Title    = 'Prefetch auto-prune'
                    Right    = $tsRight
                    SubLines = @(@{ Text = $det; Token = 'Steel' })
                })
            } elseif ($olderCount -lt 15 -or $remainCount -lt 250) {

                $det = "$($rep.BulkPrefetchDeleteCount) .pf deleted in <5s (only $remainCount remain, $olderCount older) - manual/cleaner clear"
                $specialRows.Add([PSCustomObject]@{
                    Severity = 'high'
                    Tag      = 'pf-wipe'
                    Title    = 'Prefetch cleared'
                    Right    = $tsRight
                    SubLines = @(@{ Text = $det; Token = 'AlertNote' })
                })
                Add-High -Tag 'pf-wipe' -Title 'Prefetch cleared' -Detail $det -Time ($rep.BulkPrefetchDeleteTime.ToString('HH:mm:ss')) -Key 'PFWIPE' -Priority 3
            } else {

                $det = "$($rep.BulkPrefetchDeleteCount) .pf deleted in <5s ($remainCount remain, $olderCount older$oldestStr) - cleaner or OS cleanup"
                $specialRows.Add([PSCustomObject]@{
                    Severity = 'review'
                    Tag      = 'pf-clear'
                    Title    = 'Prefetch bulk delete'
                    Right    = $tsRight
                    SubLines = @(@{ Text = $det; Token = 'CoolMist' })
                })
                Add-Med "Prefetch bulk delete at $($rep.BulkPrefetchDeleteTime.ToString('HH:mm:ss')): $det"
            }
        }

        foreach ($ev in $rep.Events) { $allEvents.Add($ev) }
    }

    Write-Section '05' 'USN Journal' ($scanNotes -join " $($script:GlyphDot) ")

    if ($allEvents.Count -eq 0 -and $specialRows.Count -eq 0) {
        Write-Clean 'no deleted macros, script activity, or trace wipes'
        return
    }

    foreach ($sr in $specialRows) {
        Write-Row -Severity $sr.Severity -Tag $sr.Tag -Title $sr.Title -Right $sr.Right -SubLines $sr.SubLines
    }

    $dedupedEvents = [Collections.Generic.List[object]]::new()
    $dbGroups      = @{}
    foreach ($ev in ($allEvents | Sort-Object LastTime -Descending)) {
        $evDel = (($ev.CombinedReasons -band 0x00000200) -ne 0) -or (-not $ev.StillExists)
        $evWal = $ev.FileName -match '(?i)-(wal|shm)$'
        if ($ev.MatchCategory -eq 'SuiteConfig' -and -not ($evDel -and -not $evWal) -and $ev.FullPath -match '(?i)^(.+\.db)(?:-wal|-shm)?$') {
            $baseDb = $Matches[1].ToUpperInvariant()
            if (-not $dbGroups.ContainsKey($baseDb)) {
                $dbGroups[$baseDb] = $ev
                $dedupedEvents.Add($ev)
            }
            continue
        }
        $dedupedEvents.Add($ev)
    }

    foreach ($ev in ($dedupedEvents | Select-Object -First 30)) {
        $inSess          = $ev.LastTime -ge $BootTime
        $isDeleted       = (($ev.CombinedReasons -band 0x00000200) -ne 0) -or (-not $ev.StillExists)
        $isWalCompanion  = $ev.FileName -match '(?i)-(wal|shm)$'
        $isMainConfigDel = ($ev.MatchCategory -eq 'SuiteConfig') -and $isDeleted -and (-not $isWalCompanion)
        $reasons         = Format-UsnReasons $ev.CombinedReasons
        $hint            = Get-FileHint -FileName $ev.FileName -Category $ev.MatchCategory -IsDeleted:$isDeleted
        $isHigh          = $ev.IsMacroPrefetchDelete -or $isMainConfigDel -or ($ev.MatchCategory -in @('MacroScript', 'MacroBinary') -and ($isDeleted -or $inSess))

        $tag = if ($ev.IsMacroPrefetchDelete)               { 'pf-del' }
               elseif ($isMainConfigDel)                    { 'deleted' }
               elseif ($isDeleted -and -not $isWalCompanion){ 'deleted' }
               elseif ($ev.MatchCategory -eq 'SuiteConfig') { 'config' }
               elseif ($inSess)                             { 'session' }
               else                                         { 'history' }

        $tsStr    = '{0:dd.MM HH:mm} ({1})' -f $ev.LastTime, (Format-Age $ev.LastTime)
        $pathDisp = if (-not $ev.StillExists) { "$($ev.FullPath) [gone]" } else { $ev.FullPath }
        $pathTok  = if (-not $ev.StillExists) { $(if ($isHigh) { 'AlertNote' } else { 'Sky' }) } else { 'Steel' }
        $subs     = @(
            @{ Text = "$reasons $($script:GlyphDot) $hint"; Token = $(if ($isHigh) { 'AlertNote' } else { 'CoolMist' }) }
            @{ Text = $pathDisp; Token = $pathTok }
        )

        Write-Row -Severity $(if ($isHigh) { 'high' } else { 'review' }) -Tag $tag -Title $ev.FileName -Right $tsStr -SubLines $subs

        if ($ev.IsMacroPrefetchDelete)               { Add-High -Tag 'pf-del' -Title $ev.FileName -Detail 'macro prefetch file deleted (trace cleanup)' -Time ($ev.LastTime.ToString('HH:mm')) -Key $ev.FullPath -Priority 3 }
        elseif ($isMainConfigDel)                    { Add-High -Tag 'deleted' -Title $ev.FileName -Detail "$hint $($script:GlyphDot) $($ev.FullPath)" -Time ($ev.LastTime.ToString('HH:mm')) -Key "DELCFG|$($ev.FullPath)" -Priority 3 }
        elseif ($isDeleted -and $isHigh)             { Add-High -Tag 'deleted' -Title $ev.FileName -Detail "$hint $($script:GlyphDot) $($ev.FullPath)" -Time ($ev.LastTime.ToString('HH:mm')) -Key $ev.FullPath -Priority 2 }
        elseif ($ev.MatchCategory -eq 'SuiteConfig') { Add-Med  "$($ev.FileName) ($($ev.LastTime.ToString('HH:mm'))): $hint" }
        elseif ($inSess)                             { Add-High -Tag 'usn' -Title $ev.FileName -Detail "$reasons $($script:GlyphDot) $($ev.FullPath)" -Time ($ev.LastTime.ToString('HH:mm')) -Key $ev.FullPath -Priority 2 }
        else                                         { Add-Med  "Earlier macro file activity ($reasons): $($ev.FullPath)" }
    }
}

function Parse-LghubMacros([string]$Text) {
    $result = @{}
    if ([string]::IsNullOrEmpty($Text)) { return $result }
    $rx = [regex]::Matches($Text, '(?s)"type"\s*:\s*"(SEQUENCE|REPEAT_WHILE_HOLDING|TOGGLE|NO_REPEAT)"\s*\}\s*,\s*"name"\s*:\s*"([^"]{1,60})"([^}]{0,80})')
    foreach ($m in $rx) {
        if ($m.Groups[3].Value -match '"readOnly"\s*:\s*true') { continue }
        $name = $m.Groups[2].Value
        if (-not $name -or $result.ContainsKey($name)) { continue }

        $typeLabel = switch ($m.Groups[1].Value) {
            'REPEAT_WHILE_HOLDING' { 'hold-repeat' }
            'TOGGLE'               { 'toggle' }
            'NO_REPEAT'            { 'single-run' }
            default                { 'sequence' }
        }
        $ctxStart = [Math]::Max(0, $m.Index - 1800)
        $ctx = $Text.Substring($ctxStart, $m.Index - $ctxStart)
        $lastMacroStart = $ctx.LastIndexOf('"macro"')
        if ($lastMacroStart -ge 0) { $ctx = $ctx.Substring($lastMacroStart) }

        $traits = [Collections.Generic.List[string]]::new()
        $traits.Add($typeLabel)
        if ($ctx -match '"useRepeatActions"\s*:\s*true') { $traits.Add('repeat') }
        if ($ctx -match '"mouse"\s*:\s*\{|"mouseButton"|"primaryClick"|"secondaryClick"') { $traits.Add('mouse clicks') }

        $delays = @([regex]::Matches($ctx, '"durationMs"\s*:\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Select-Object -Unique)
        if ($delays.Count -gt 0) {
            $minD = ($delays | Measure-Object -Minimum).Minimum
            $traits.Add("${minD}ms delay")
        }

        $keys = @([regex]::Matches($ctx, '"displayName"\s*:\s*"([^"]{1,16})"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique -First 5)
        if ($keys.Count -gt 0) { $traits.Add('keys: ' + ($keys -join '/')) }

        $result[$name] = ($traits -join ', ')
    }
    return $result
}

function Analyze-ScriptFile([string]$Path, [string]$ProfileType) {
    $ext = [IO.Path]::GetExtension($Path).ToUpperInvariant()
    if ($ext -in @('.MGN', '.AMC', '.BWP')) { return @{ HasMacro = $true; Detail = 'Bloody mouse macro script' } }
    if ($ext -eq '.REC')                    { return @{ HasMacro = $true; Detail = 'TinyTask recorded macro' } }
    if ($ext -eq '.REWASD')                 { return @{ HasMacro = $true; Detail = 'reWASD remapping/macro config' } }
    if ($ext -in @('.MCR', '.PMC', '.TKM', '.MG', '.RMS', '.MMMAC', '.PR0', '.CUEPROFILE', '.MACRO', '.XMBCS', '.XMBS')) {
        return @{ HasMacro = $true; Detail = "dedicated macro file ($($ext.ToLower()))" }
    }

    $txt = Read-TextShared -Path $Path -MaxBytes 4194304
    if ($null -eq $txt -or $txt.Length -eq 0) { return @{ HasMacro = $false; Detail = '' } }

    if ($ext -eq '.AHK' -or $ext -eq '.AU3') {
        $hasClick  = $txt -match '(?i)\b(Click|MouseClick|MouseMove|DllCall.*mouse_event|SendInput|SendPlay|SendEvent)\b'
        $hasLoop   = $txt -match '(?i)\b(Loop|While|SetTimer)\b'
        $hasSleep  = $txt -match '(?i)\bSleep\b'
        $hasHotkey = $txt -match '(?m)^[^\r\n;]+::'
        $parts = [Collections.Generic.List[string]]::new()
        if ($hasClick)  { $parts.Add('mouse/clicks') }
        if ($hasLoop)   { $parts.Add('loop') }
        if ($hasSleep)  {
            $sm = [regex]::Match($txt, '(?i)\bSleep[,\s]+(\d+)')
            if ($sm.Success) { $parts.Add("sleep $($sm.Groups[1].Value)ms") } else { $parts.Add('sleep') }
        }
        if ($hasHotkey) { $parts.Add('hotkey') }
        if ($parts.Count -eq 0) { return @{ HasMacro = $false; Detail = '' } }
        $kind = if ($hasClick -and $hasLoop) { 'likely autoclicker/macro' } elseif ($hasClick -or $hasLoop) { 'automation script' } else { 'hotkey script' }
        return @{ HasMacro = $true; Detail = "$kind ($($parts -join ', '))" }
    }

    if ($ProfileType -eq 'ATTACKSHARK' -and $ext -eq '.DATA') {
        if ([IO.Path]::GetFileName($Path) -ieq 'macro.data') {
            $fi = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
            if ($fi -and $fi.Length -gt 0) {
                $parsed = [Collections.Generic.List[string]]::new()
                try {
                    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    try {
                        $raw = New-Object byte[] ([int][Math]::Min($fs.Length, 24000))
                        $nRead = $fs.Read($raw, 0, $raw.Length)
                    } finally { $fs.Dispose() }
                    for ($off = 0; $off + 240 -le $nRead; $off += 240) {
                        $rawName = [Text.Encoding]::Unicode.GetString($raw, $off, 52)
                        $nulIdx  = $rawName.IndexOf([char]0)
                        $mName   = if ($nulIdx -ge 0) { $rawName.Substring(0, $nulIdx).Trim() } else { $rawName.Trim() }
                        $evCount = [BitConverter]::ToInt32($raw, $off + 52)
                        if ($mName -or ($evCount -gt 0 -and $evCount -le 46)) {
                            $minDelay = $null
                            $lim = [Math]::Min($evCount, 46)
                            for ($j = 0; $j -lt $lim; $j++) {
                                $d = [BitConverter]::ToUInt16($raw, $off + 56 + ($j * 4) + 2)
                                if ($d -gt 0 -and ($null -eq $minDelay -or $d -lt $minDelay)) { $minDelay = $d }
                            }
                            $parts = @()
                            if ($evCount -gt 0) { $parts += "$evCount events" }
                            if ($null -ne $minDelay) { $parts += "${minDelay}ms delay" }
                            $lbl = if ($mName) { "`"$mName`"" } else { 'unnamed' }
                            $parsed.Add($(if ($parts.Count) { "$lbl ($($parts -join ', '))" } else { $lbl }))
                        }
                    }
                } catch {}
                $desc = if ($parsed.Count -gt 0) { 'Attack Shark macro: ' + (($parsed | Select-Object -First 6) -join ', ') }
                        else { "saved mouse macros ($($fi.Length) bytes)" }
                return @{ HasMacro = $true; Detail = $desc }
            }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'XMBC' -and $ext -eq '.XML') {
        if ($txt -match '(?i)<SimulatedKeys|<AutoRepeat|<Toggle|<Method>[1-9]') {
            return @{ HasMacro = $true; Detail = 'simulated keystrokes / auto-repeat configured' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'RAZER' -and ($ext -in @('.XML', '.JSON', '.DB'))) {
        if ($txt -match '(?i)<MacroEvents>|<MacroEvent\b|"MacroEvents"\s*:\s*\[[^\]]') {
            return @{ HasMacro = $true; Detail = 'Razer Synapse macro actions found' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'ICUE' -and ($ext -in @('.DB', '.JSON', '.CUECFG', '.XML'))) {
        if ($txt -match '(?i)"macroEvents"\s*:\s*\[[^\]]|<MacroAction|MacroRepeatMode') {
            return @{ HasMacro = $true; Detail = 'Corsair iCUE macro actions found' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'STEELSERIES' -and $ext -eq '.DB') {
        $ol = [MacroDetector.NativeEngineV5]::ReadSqliteWithWal($Path)
        if ($ol.Success -and $ol.EffectiveText -match '(?i)"macro"\s*:\s*\{[^\}]{10,}|"macro_events"') {
            return @{ HasMacro = $true; Detail = 'SteelSeries GG macro configured in database' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ext -in @('.JSON', '.XML', '.INI', '.CFG', '.LUA')) {
        if ($txt -match '(?i)"macros"\s*:\s*\[\s*\{|<Macro\b[^>]*Name=|RepeatWhileHolding|AutoClick|MacroDelay') {
            return @{ HasMacro = $true; Detail = 'macro definition in config' }
        }
    }

    return @{ HasMacro = $false; Detail = '' }
}

function Get-SqliteSnapshotTime([string]$Text, [DateTime]$Fallback) {
    if ([string]::IsNullOrEmpty($Text)) { return $Fallback }
    $ms = [regex]::Matches($Text, '20[2-9]\d-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')
    if ($ms.Count -eq 0) { return $Fallback }
    $maxStr = ''
    foreach ($m in $ms) {
        if ([string]::CompareOrdinal($m.Value, $maxStr) -gt 0) { $maxStr = $m.Value }
    }
    try {
        $utc = [DateTime]::SpecifyKind([DateTime]::ParseExact($maxStr, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc)
        return $utc.ToLocalTime()
    } catch {
        return $Fallback
    }
}

function Read-BytesShared([string]$Path, [int]$MaxBytes = 33554432) {
    $fs = $null
    try {
        $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $len = [int][Math]::Min($fs.Length, $MaxBytes)
        if ($len -le 0) { return $null }
        $buf = New-Object byte[] $len
        $off = 0
        while ($off -lt $len) {
            $r = $fs.Read($buf, $off, $len - $off)
            if ($r -le 0) { break }
            $off += $r
        }
        if ($off -lt $len) {
            $trim = New-Object byte[] $off
            [Buffer]::BlockCopy($buf, 0, $trim, 0, $off)
            return ,$trim
        }
        return ,$buf
    } catch { return $null }
    finally { if ($fs) { $fs.Dispose() } }
}

function Get-LghubWalTimeline([string]$DbPath) {
    $out = [PSCustomObject]@{
        Success = $false
        Macros  = [Collections.Generic.List[PSCustomObject]]::new()
    }
    if (-not (Test-Path -LiteralPath $DbPath)) { return $out }

    $dbBytes = Read-BytesShared $DbPath
    if (-not $dbBytes -or $dbBytes.Length -lt 100) { return $out }
    if ([Text.Encoding]::ASCII.GetString($dbBytes, 0, 15) -ne 'SQLite format 3') { return $out }

    $pageSize = ([int]$dbBytes[16] -shl 8) -bor [int]$dbBytes[17]
    if ($pageSize -eq 1) { $pageSize = 65536 }
    if ($pageSize -lt 512 -or $pageSize -gt 65536) { return $out }

    $dbMod    = (Get-Item -LiteralPath $DbPath -ErrorAction SilentlyContinue).LastWriteTime
    $pageText = @{}
    $dbPages  = [int]($dbBytes.Length / $pageSize)
    for ($i = 0; $i -lt $dbPages; $i++) {
        $pageText[$i + 1] = [Text.Encoding]::UTF8.GetString($dbBytes, $i * $pageSize, $pageSize)
    }

    $tracked = @{}

    $sb0 = [Text.StringBuilder]::new($dbBytes.Length)
    for ($i = 1; $i -le $dbPages; $i++) { [void]$sb0.Append($pageText[$i]) }
    $baseSnap = $sb0.ToString()
    $baseTime = Get-SqliteSnapshotTime $baseSnap $dbMod
    $earliestTime = $baseTime

    $baseMacros = Parse-LghubMacros $baseSnap
    foreach ($name in $baseMacros.Keys) {
        $tracked[$name] = @{
            Spec      = $baseMacros[$name]
            Active    = $true
            ChangedAt = $baseTime
            DeletedAt = $null
            ExactTime = $true
        }
    }

    $walPath = "$DbPath-wal"
    $tailOff = 0
    $walBytes = $null
    if (Test-Path -LiteralPath $walPath) {
        $walBytes = Read-BytesShared $walPath
        if ($walBytes -and $walBytes.Length -gt 32) {
            $walMod = (Get-Item -LiteralPath $walPath -ErrorAction SilentlyContinue).LastWriteTime
            $s1 = ([uint32]$walBytes[16] -shl 24) -bor ([uint32]$walBytes[17] -shl 16) -bor ([uint32]$walBytes[18] -shl 8) -bor [uint32]$walBytes[19]
            $s2 = ([uint32]$walBytes[20] -shl 24) -bor ([uint32]$walBytes[21] -shl 16) -bor ([uint32]$walBytes[22] -shl 8) -bor [uint32]$walBytes[23]

            $stride  = 24 + $pageSize
            $pos     = 32
            $pending = @{}
            $lastCommitTime = $baseTime

            while ($pos + $stride -le $walBytes.Length) {
                $pgno   = [int](([uint32]$walBytes[$pos] -shl 24) -bor ([uint32]$walBytes[$pos+1] -shl 16) -bor ([uint32]$walBytes[$pos+2] -shl 8) -bor [uint32]$walBytes[$pos+3])
                $dbSize = [int](([uint32]$walBytes[$pos+4] -shl 24) -bor ([uint32]$walBytes[$pos+5] -shl 16) -bor ([uint32]$walBytes[$pos+6] -shl 8) -bor [uint32]$walBytes[$pos+7])
                $fs1    = ([uint32]$walBytes[$pos+8] -shl 24) -bor ([uint32]$walBytes[$pos+9] -shl 16) -bor ([uint32]$walBytes[$pos+10] -shl 8) -bor [uint32]$walBytes[$pos+11]
                $fs2    = ([uint32]$walBytes[$pos+12] -shl 24) -bor ([uint32]$walBytes[$pos+13] -shl 16) -bor ([uint32]$walBytes[$pos+14] -shl 8) -bor [uint32]$walBytes[$pos+15]
                if ($fs1 -ne $s1 -or $fs2 -ne $s2 -or $pgno -le 0) { break }

                $pending[$pgno] = [Text.Encoding]::UTF8.GetString($walBytes, $pos + 24, $pageSize)
                $pos += $stride

                if ($dbSize -gt 0) {
                    foreach ($k in $pending.Keys) { $pageText[$k] = $pending[$k] }
                    $pending.Clear()

                    $sb = [Text.StringBuilder]::new($dbSize * $pageSize)
                    for ($i = 1; $i -le $dbSize; $i++) {
                        if ($pageText.ContainsKey($i)) { [void]$sb.Append($pageText[$i]) }
                    }
                    $snap = $sb.ToString()
                    $cTime = Get-SqliteSnapshotTime $snap $walMod
                    if ($cTime -lt $lastCommitTime) { $cTime = $lastCommitTime }
                    $lastCommitTime = $cTime

                    $curMacros = Parse-LghubMacros $snap
                    foreach ($name in $curMacros.Keys) {
                        if (-not $tracked.ContainsKey($name)) {
                            $tracked[$name] = @{
                                Spec      = $curMacros[$name]
                                Active    = $true
                                ChangedAt = $cTime
                                DeletedAt = $null
                                ExactTime = $true
                            }
                        } else {
                            $st = $tracked[$name]
                            if (-not $st.Active -or $st.Spec -ne $curMacros[$name]) {
                                $st.Spec      = $curMacros[$name]
                                $st.Active    = $true
                                $st.ChangedAt = $cTime
                                $st.DeletedAt = $null
                            }
                        }
                    }
                    foreach ($name in @($tracked.Keys)) {
                        if ($tracked[$name].Active -and -not $curMacros.ContainsKey($name)) {
                            $tracked[$name].Active    = $false
                            $tracked[$name].DeletedAt = $cTime
                            $tracked[$name].ExactTime = $true
                        }
                    }
                }
            }
            $tailOff = $pos
        }
    }

    if ($walBytes -and $tailOff -lt $walBytes.Length) {
        $tailText = [Text.Encoding]::UTF8.GetString($walBytes, $tailOff, $walBytes.Length - $tailOff)
        $tailMacros = Parse-LghubMacros $tailText
        foreach ($name in $tailMacros.Keys) {
            if (-not $tracked.ContainsKey($name)) {
                $tracked[$name] = @{
                    Spec      = $tailMacros[$name]
                    Active    = $false
                    ChangedAt = $earliestTime
                    DeletedAt = $earliestTime.AddSeconds(-1)
                    ExactTime = $false
                }
            }
        }
    }

    foreach ($name in $tracked.Keys) {
        $st = $tracked[$name]
        $out.Macros.Add([PSCustomObject]@{
            Name      = $name
            Spec      = $st.Spec
            Active    = $st.Active
            ChangedAt = $st.ChangedAt
            DeletedAt = $st.DeletedAt
            ExactTime = $st.ExactTime
        })
    }
    $out.Success = $true
    return $out
}

function Invoke-ConfigAndScriptAudit {
    param([DateTime]$SinceTime, [DateTime]$BootTime, [array]$ConfigProfiles)

    $findings      = [Collections.Generic.List[PSCustomObject]]::new()
    $sessionCutoff = if ($SinceTime -gt $BootTime) { $SinceTime } else { $BootTime }

    $lghubDb  = "$env:LOCALAPPDATA\LGHUB\settings.db"
    $lghubExe = 'C:\Program Files\LGHUB\lghub.exe'
    $lghubInstalled = (Test-Path -LiteralPath $lghubExe) -or ($null -ne (Get-Process -Name 'lghub*' -ErrorAction SilentlyContinue))
    if (Test-Path -LiteralPath $lghubDb) {
        $dbItem  = Get-Item -LiteralPath $lghubDb -ErrorAction SilentlyContinue
        $exeItem = if (Test-Path -LiteralPath $lghubExe) { Get-Item -LiteralPath $lghubExe -ErrorAction SilentlyContinue } else { $null }
        if ($dbItem -and $dbItem.CreationTime -ge $sessionCutoff -and (-not $exeItem -or $exeItem.CreationTime -lt $BootTime.AddHours(-1))) {
            $findings.Add([PSCustomObject]@{
                Kind     = 'cleared-macro'
                Suite    = 'Logitech G HUB'
                Title    = 'settings.db (recreated)'
                Spec     = ''
                Note     = 'settings.db was freshly created after boot while G HUB was installed earlier - possible config wipe'
                Path     = $lghubDb
                Modified = $dbItem.CreationTime
                IsRecent = $true
            })
        }
        $tl = Get-LghubWalTimeline $lghubDb
        if ($tl.Success) {
            foreach ($m in $tl.Macros) {
                if ($m.Active) {
                    $findings.Add([PSCustomObject]@{
                        Kind     = 'active-macro'
                        Suite    = 'Logitech G HUB'
                        Title    = "`"$($m.Name)`""
                        Spec     = $m.Spec
                        Note     = 'active in G HUB right now'
                        Path     = $lghubDb
                        Modified = $m.ChangedAt
                        IsRecent = ($m.ChangedAt -ge $sessionCutoff)
                    })
                } else {
                    $delAt = $m.DeletedAt

                    if ($delAt -lt $SinceTime) { continue }
                    $inSess = $m.ExactTime -and ($delAt -ge $sessionCutoff)
                    $note   = if ($inSess) { 'deleted from G HUB since boot (recovered from WAL)' }
                              elseif ($m.ExactTime) { 'deleted before boot (recovered from WAL history)' }
                              else { 'deleted earlier (recovered from older WAL pages)' }
                    $findings.Add([PSCustomObject]@{
                        Kind     = 'deleted-macro'
                        Suite    = 'Logitech G HUB'
                        Title    = "`"$($m.Name)`""
                        Spec     = $m.Spec
                        Note     = $note
                        Path     = "$lghubDb-wal"
                        Modified = $delAt
                        IsRecent = $inSess
                    })
                }
            }
        }
    } elseif ($lghubInstalled) {
        $findings.Add([PSCustomObject]@{
            Kind     = 'cleared-macro'
            Suite    = 'Logitech G HUB'
            Title    = 'settings.db (missing)'
            Spec     = ''
            Note     = 'G HUB is installed/running, but settings.db is missing - possible database deletion'
            Path     = $lghubDb
            Modified = Get-Date
            IsRecent = $true
        })
    }

    foreach ($prof in $ConfigProfiles) {
        if ($prof.Type -eq 'LGHUB') { continue }
        $existingRoots = @($prof.Paths | Where-Object { Test-Path -LiteralPath $_ })
        if ($existingRoots.Count -eq 0) { continue }

        foreach ($root in $existingRoots) {
            foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) {
                $upFull = $f.FullName.ToUpperInvariant()
                $isNoise = $false
                foreach ($nf in $NoiseFolders) { if ($upFull.Contains($nf)) { $isNoise = $true; break } }
                if ($isNoise) { continue }
                if ($f.Name -match '(?i)^(window-state|frontend-store|local state|transportsecurity|telemetry|analytics|metrics|sentry|updater|crash|version|current|next|installation|periodic_check|privacy_settings)') { continue }

                $ext = $f.Extension.ToUpperInvariant()
                if ($ext -notin @('.DB', '.JSON', '.XML', '.INI', '.CFG', '.DAT', '.DATA', '.LUA', '.CUECFG', '.CUEPROFILE', '.MGN', '.AMC', '.BWP', '.MCR', '.PMC', '.TKM', '.REWASD', '.MG', '.REC', '.RMS', '.MMMAC', '.PR0', '.XMBCS', '.XMBS', '.MACRO', '.AHK', '.AU3')) { continue }

                $inSession = $f.LastWriteTime -ge $sessionCutoff
                $check     = Analyze-ScriptFile -Path $f.FullName -ProfileType $prof.Type

                if ($prof.Type -eq 'ATTACKSHARK' -and $f.Name -ieq 'macro.data' -and $f.Length -eq 0 -and $inSession) {
                    $findings.Add([PSCustomObject]@{
                        Kind     = 'cleared-macro'
                        Suite    = 'Attack Shark'
                        Title    = 'macro.data (0 B)'
                        Spec     = ''
                        Note     = 'emptied since boot - possible macro cleanup'
                        Path     = $f.FullName
                        Modified = $f.LastWriteTime
                        IsRecent = $true
                    })
                    continue
                }

                if ($prof.Type -eq 'BLOODY' -and $upFull.Contains('\GUNLIB\') -and -not $inSession) { continue }

                if ($check.HasMacro -or $inSession) {
                    $findings.Add([PSCustomObject]@{
                        Kind     = if ($check.HasMacro) { 'active-macro' } else { 'recent-edit' }
                        Suite    = $prof.Name
                        Title    = $f.Name
                        Spec     = ''
                        Note     = if ($check.Detail) { $check.Detail } else { 'config modified since boot' }
                        Path     = $f.FullName
                        Modified = $f.LastWriteTime
                        IsRecent = $inSession
                    })
                }
            }
        }
    }

    $userScanRoots = @(
        [Environment]::GetFolderPath('Desktop'),
        (Join-Path $env:USERPROFILE 'Downloads'),
        [Environment]::GetFolderPath('MyDocuments'),
        [Environment]::GetFolderPath('Startup'),
        $env:TEMP
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique

    $seenStandalone = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in $userScanRoots) {
        $files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue)
        if ($dir -ne $env:TEMP) {
            foreach ($sub in (Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
                $files += @(Get-ChildItem -LiteralPath $sub.FullName -File -ErrorAction SilentlyContinue)
            }
        }
        foreach ($f in $files) {
            if (-not $seenStandalone.Add($f.FullName)) { continue }
            $ext    = $f.Extension.ToUpperInvariant()
            $upName = $f.Name.ToUpperInvariant()
            if ($upName.StartsWith('MACRO_DETECTOR')) { continue }
            $isMacroExt = $MacroScriptExtensions -contains $ext
            $isClickExe = ($ext -in @('.EXE', '.ZIP', '.RAR', '.7Z', '.LNK')) -and (Test-IsPureMacroName $upName)
            if ($isMacroExt -or $isClickExe) {
                $detail = if ($isMacroExt) { (Analyze-ScriptFile -Path $f.FullName -ProfileType 'GENERIC').Detail } else { 'standalone autoclicker / macro binary' }
                $findings.Add([PSCustomObject]@{
                    Kind     = 'active-macro'
                    Suite    = 'Standalone'
                    Title    = $f.Name
                    Spec     = ''
                    Note     = if ($detail) { $detail } else { 'macro script on disk' }
                    Path     = $f.FullName
                    Modified = $f.LastWriteTime
                    IsRecent = ($f.LastWriteTime -ge $sessionCutoff)
                })
            }
        }
    }

    $meta = if ($findings.Count -gt 0) { "$($findings.Count) finding$(if ($findings.Count -ne 1) {'s'})" } else { 'clean' }
    Write-Section '06' 'Configs & Scripts' $meta

    if ($findings.Count -eq 0) {
        Write-Clean 'no saved macros, deleted WAL macros, or scripts found'
        return
    }

    foreach ($h in ($findings | Sort-Object @{Expression={$_.Kind -in @('deleted-macro', 'cleared-macro')};Descending=$true}, @{Expression={$_.IsRecent};Descending=$true}, Modified -Descending | Select-Object -First 25)) {
        $isHigh = ($h.Kind -in @('deleted-macro', 'cleared-macro', 'active-macro')) -and $h.IsRecent
        $tag    = switch ($h.Kind) {
            'deleted-macro' { 'deleted' }
            'cleared-macro' { 'cleared' }
            'recent-edit'   { 'edited'  }
            default         { 'macro'   }
        }

        $headline = "$($h.Suite) $($script:GlyphDot) $($h.Title)"
        $tsStr    = '{0:dd.MM HH:mm} ({1})' -f $h.Modified, (Format-Age $h.Modified)

        $subs = [Collections.Generic.List[hashtable]]::new()
        if ($h.Spec) { $subs.Add(@{ Text = $h.Spec; Token = $(if ($isHigh) { 'AlertNote' } else { 'Sky' }) }) }
        $noteTok = if ($isHigh -and $h.Kind -in @('deleted-macro', 'cleared-macro') -and -not $h.Spec) { 'AlertNote' } else { 'CoolMist' }
        if ($h.Note) { $subs.Add(@{ Text = $h.Note; Token = $noteTok }) }
        if ($h.Path) { $subs.Add(@{ Text = $h.Path; Token = 'Steel' }) }

        Write-Row -Severity $(if ($isHigh) { 'high' } else { 'review' }) -Tag $tag -Title $headline -Right $tsStr -SubLines $subs.ToArray()

        $tStr       = $h.Modified.ToString('HH:mm')
        $cardDetail = if ($h.Spec) { "$($h.Spec) - $($h.Note)" } else { $h.Note }
        $dedupeKey  = "$($h.Path)|$($h.Title)"

        if ($h.Kind -eq 'deleted-macro' -and $h.IsRecent) {
            Add-High -Tag 'deleted' -Title $headline -Detail $cardDetail -Time $tStr -Key $dedupeKey -Priority 3
        } elseif ($h.Kind -eq 'deleted-macro') {
            Add-Med "Earlier deleted macro ($($h.Suite), $($h.Modified.ToString('dd.MM HH:mm'))): $($h.Title) - $cardDetail"
        } elseif ($h.Kind -eq 'cleared-macro') {
            Add-High -Tag 'cleared' -Title $headline -Detail $cardDetail -Time $tStr -Key $dedupeKey -Priority 3
        } elseif ($h.Kind -eq 'active-macro' -and $h.IsRecent) {
            Add-High -Tag 'macro' -Title $headline -Detail $cardDetail -Time $tStr -Key $dedupeKey -Priority 2
        } elseif ($h.Kind -eq 'recent-edit') {
            Add-Med "$headline ($tStr): $cardDetail"
        } else {
            Add-Med "Saved macro ($($h.Suite)): $($h.Title) - $cardDetail"
        }
    }
}

function Write-Summary {
    $highCount = $script:HighFindings.Count
    $medCount  = $script:MedFindings.Count

    Write-UiRaw '' -NewLine
    Write-UiRaw '' -NewLine
    Write-Divider -Bright
    Write-UiRaw '' -NewLine

    Write-Margin
    if ($highCount -gt 0) {
        $pillText = ' High Risk '
        $rightTxt = "$highCount high" + $(if ($medCount -gt 0) { "  $($script:GlyphDot)  $medCount review" } else { '' })
        $pad      = [Math]::Max(2, $script:UiWidth - $pillText.Length - $rightTxt.Length)
        Write-UiToken -Text $pillText -Token 'VerdictHi'
        Write-UiRaw (' ' * $pad)
        Write-UiToken -Text "$highCount high" -Token 'AlertNote'
        if ($medCount -gt 0) {
            Write-UiToken -Text "  $($script:GlyphDot)  " -Token 'Rail'
            Write-UiToken -Text "$medCount review" -Token 'Sky' -NewLine
        } else {
            Write-UiRaw '' -NewLine
        }
    } elseif ($medCount -gt 0) {
        $pillText = ' Review '
        $rightTxt = "$medCount item$(if ($medCount -ne 1) {'s'}) to check"
        $pad      = [Math]::Max(2, $script:UiWidth - $pillText.Length - $rightTxt.Length)
        Write-UiToken -Text $pillText -Token 'VerdictRv'
        Write-UiRaw (' ' * $pad)
        Write-UiToken -Text $rightTxt -Token 'Sky' -NewLine
    } else {
        $pillText = ' Clean '
        $rightTxt = 'no macro activity, scripts, or cleanup detected'
        $pad      = [Math]::Max(2, $script:UiWidth - $pillText.Length - $rightTxt.Length)
        Write-UiToken -Text $pillText -Token 'VerdictOk'
        Write-UiRaw (' ' * $pad)
        Write-UiToken -Text $rightTxt -Token 'CleanIce' -NewLine
    }

    if ($highCount -gt 0) {
        $ordered      = @($script:HighFindings | Sort-Object Priority -Descending | Select-Object -First 10)
        $detailIndent = ' ' * ($script:MarginLeft + $script:TagSlotWidth)

        foreach ($f in $ordered) {
            Write-UiRaw '' -NewLine
            $isCrit    = ($f.Priority -ge 2)
            $timeStr   = if ($f.Time) { Truncate-UiText $f.Time 12 } else { '' }
            $maxTitle  = $script:ContentWidth - $(if ($timeStr) { $timeStr.Length + 2 } else { 0 })
            $titleDisp = Truncate-UiText $f.Title $maxTitle

            Write-Margin
            if ($isCrit) {
                Write-TagSlot -Tag $f.Tag -Token 'PillAlert' -AsPill
                Write-UiToken -Text $titleDisp -Token 'SnowBold'
            } else {
                Write-TagSlot -Tag $f.Tag -Glyph $script:GlyphSquare -GlyphToken 'Sky' -Token 'SkyBold'
                Write-UiToken -Text $titleDisp -Token 'Snow'
            }
            if ($timeStr) {
                $pad = [Math]::Max(2, $script:ContentWidth - $titleDisp.Length - $timeStr.Length)
                Write-UiRaw (' ' * $pad)
                Write-UiToken -Text $timeStr -Token $(if ($isCrit) { 'AlertTime' } else { 'ReviewTime' }) -NewLine
            } else {
                Write-UiRaw '' -NewLine
            }

            if ($f.Detail) {
                $detTok = if ($isCrit) { 'CoolMist' } else { 'Steel' }
                foreach ($dl in @(Wrap-UiText $f.Detail $script:ContentWidth)) {
                    Write-UiRaw $detailIndent
                    Write-UiToken -Text $dl -Token $detTok -NewLine
                }
            }
        }
        if ($highCount -gt $ordered.Count) {
            Write-UiRaw '' -NewLine
            Write-Margin
            Write-UiToken -Text ("... and {0} more high-priority alert(s) above" -f ($highCount - $ordered.Count)) -Token 'Steel' -NewLine
        }
    } elseif ($medCount -gt 0) {
        $shown        = @($script:MedFindings | Select-Object -First 5)
        $detailIndent = ' ' * ($script:MarginLeft + $script:TagSlotWidth)
        foreach ($m in $shown) {
            Write-UiRaw '' -NewLine
            $lines = @(Wrap-UiText $m $script:ContentWidth)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($i -eq 0) {
                    Write-Margin
                    Write-TagSlot -Tag 'review' -Glyph $script:GlyphSquare -GlyphToken 'Sky' -Token 'SkyBold'
                    Write-UiToken -Text $lines[$i] -Token 'CoolMist' -NewLine
                } else {
                    Write-UiRaw $detailIndent
                    Write-UiToken -Text $lines[$i] -Token 'CoolMist' -NewLine
                }
            }
        }
        if ($medCount -gt $shown.Count) {
            Write-UiRaw '' -NewLine
            Write-Margin
            Write-UiToken -Text ("... and {0} more item(s) above" -f ($medCount - $shown.Count)) -Token 'Steel' -NewLine
        }
    }

    Write-UiRaw '' -NewLine
    if ($script:UseVt) { [Console]::Write(("{0}[0m" -f $script:Esc)) }
}

function Main {
    Initialize-ConsoleTheme

    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    $inInstanceOnly = Read-InstanceMode

    $bootTime = try {
        (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {
        (Get-Date).AddMilliseconds(-[Environment]::TickCount)
    }

    $sinceTime = if ($SinceMinutes -gt 0) {
        (Get-Date).AddMinutes(-$SinceMinutes)
    } elseif ($inInstanceOnly) {
        $bootTime
    } else {

        [DateTime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Local)
    }

    Write-SessionBar -IsAdmin $isAdmin -BootTime $bootTime -InInstanceOnly $inInstanceOnly

    $volumeMap      = Get-NtVolumeMap
    $configProfiles = Get-WatchedConfigProfiles

    Invoke-DeviceAudit          -SinceTime $sinceTime -BootTime $bootTime
    Invoke-SoftwareAudit
    Invoke-ProcessAudit
    Invoke-ExecutionsAudit      -IsAdmin $isAdmin -SinceTime $sinceTime -BootTime $bootTime -VolumeMap $volumeMap
    Invoke-UsnJournalAudit      -IsAdmin $isAdmin -SinceTime $sinceTime -BootTime $bootTime -ConfigProfiles $configProfiles
    Invoke-ConfigAndScriptAudit -SinceTime $sinceTime -BootTime $bootTime -ConfigProfiles $configProfiles
    Write-Summary
}

Main

