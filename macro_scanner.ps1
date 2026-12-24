<#
.SYNOPSIS
  Local macro scanner for 64-bit Windows.
.DESCRIPTION
  Dated activity is shown newest first. Current inventory and saved bindings are separate.
  -ShowPrivate reveals startup parameters, browser origins and user paths locally.
  Execution history comes only from Prefetch. USN shows file changes separately.
.EXAMPLE
  .\macro_scanner.ps1 -AllMatches
#>

[CmdletBinding()]
param(
    [ValidateSet('', 'y', 'n')]
    [string]$InInstance = '',

    [ValidateRange(0, 10080)]
    [int]$SinceMinutes = 0,

    [switch]$ShowPrivate,
    [switch]$AllMatches

)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
try { chcp 65001 | Out-Null } catch {}

if (-not ('MacroDetector.V10.NativeEngine' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace MacroDetector.V10
{
    public sealed class InputDeviceInfo
    {
        public string Kind; // "mouse" or "keyboard"
        public string InstanceId;
        public string ContainerId;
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
        public string Error;
        public bool Incomplete;
        public int TotalScanned;

    }

    public sealed class UsnEvent
    {
        public string Drive;
        public DateTime FirstTime;
        public DateTime LastTime;
        public long Sequence;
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

    public static class NativeEngine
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
                    DEVPROPKEY ck=new DEVPROPKEY {fmtid=new Guid("8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c"),pid=2};
                    byte[] guid=new byte[16]; uint typ;
                    string container="";
                    if (SetupDiGetDeviceProperty(h,ref d,ref ck,out typ,guid,16,out req,0) && typ==13 && req==16) {
                        Guid value=new Guid(guid);
                        if(value!=Guid.Empty && value.ToString()!="00000000-0000-0000-ffff-ffffffffffff") container=value.ToString();
                    }
                    output.Add(new InputDeviceInfo
                    {
                        Kind         = kind,
                        InstanceId   = id, ContainerId = container,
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
                if (status != 0 || finalSize != uncompressedSize) return null;
                return output;
            }
            return null;
        }

        public static PrefetchEntry ParsePrefetchBytes(byte[] raw, string fileName, string fullPath, DateTime fileLastWrite,
            string[] exeNamePatterns, string[] scriptExtensions)
        {
            byte[] data = DecompressPrefetchBytes(raw);
            if (data == null || data.Length < 0x90 || data[4] != 0x53 || data[5] != 0x43 || data[6] != 0x43 || data[7] != 0x41)
                throw new InvalidDataException("Cannot decode Prefetch");

            int version = BitConverter.ToInt32(data, 0);
            if (version!=17 && version!=23 && version!=26 && version!=30 && version!=31)
                throw new InvalidDataException("Unsupported Prefetch version");
            string exeName = Encoding.Unicode.GetString(data, 0x10, 60);
            int nul = exeName.IndexOf('\0');
            if (nul >= 0) exeName = exeName.Substring(0, nul);
            if (String.IsNullOrWhiteSpace(exeName)) throw new InvalidDataException("Missing executable");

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

            string upperExe = exeName.ToUpperInvariant();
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
            if (scriptExtensions != null && stringsOffset > 0 && stringsSize > 0 && stringsOffset <= data.Length - stringsSize)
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

        public static PrefetchScanReport ScanPrefetchDirectory(string prefetchDir,
            string[] exeNamePatterns, string[] scriptExtensions)
        {
            var report = new PrefetchScanReport();

            string[] files;
            try { files = Directory.GetFiles(prefetchDir, "*.pf"); }
            catch (Exception ex) { report.Error = "PF directory unavailable (" + ex.GetType().Name + ")"; return report; }

            for (int i = 0; i < files.Length; i++)
            {
                try
                {
                    string f = files[i];
                    var fi = new FileInfo(f);
                    report.TotalScanned++;
                    if ((fi.Attributes & FileAttributes.ReparsePoint)!=0 || fi.Length > 64L*1024*1024) {
                        report.Incomplete = true;
                        continue;
                    }
                    var entry = ParsePrefetchBytes(File.ReadAllBytes(f), fi.Name, f, fi.LastWriteTime, exeNamePatterns, scriptExtensions);

                    if (entry != null) report.Entries.Add(entry);
                }
                catch (Exception) { report.Incomplete = true; }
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

        // sqlite.org/fileformat2.html#walformat: rolling checksum over header, then paired frame fields and page bytes.
        static uint Word(byte[] b,int at,bool little) {
            if (little) return BitConverter.ToUInt32(b,at);
            return ((uint)b[at]<<24)|((uint)b[at+1]<<16)|((uint)b[at+2]<<8)|b[at+3];
        }
        static void Fold(byte[] b,int pos,int len,bool le,ref uint x,ref uint y) {
            unchecked {
                for (int end=pos+len;pos<end;pos+=8) {
                    x+=Word(b,pos,le)+y;
                    y+=Word(b,pos+4,le)+x;
                }
            }
        }
        public static int ValidEnd(byte[] w,int size) {
            if (w.Length<32 || size<512 || size>65536 || (size&(size-1))!=0) return 0;
            uint magic=Word(w,0,false);
            if ((magic&0xfffffffe)!=0x377f0682 || Word(w,4,false)!=3007000 || Word(w,8,false)!=size) return 0;
            bool le=(magic&1)==0;
            uint x=0,y=0;
            Fold(w,0,24,le,ref x,ref y);
            if (x!=Word(w,24,false)||y!=Word(w,28,false)) return 0;
            int pos=32;
            while (pos+24+size<=w.Length) {
                uint pg=Word(w,pos,false);
                if (pg==0 || pg>33554432/size || Word(w,pos+4,false)>33554432/size ||
                    Word(w,pos+8,false)!=Word(w,16,false)||Word(w,pos+12,false)!=Word(w,20,false)) break;
                Fold(w,pos,8,le,ref x,ref y);
                Fold(w,pos+24,size,le,ref x,ref y);
                if (x!=Word(w,pos+16,false)||y!=Word(w,pos+20,false)) break;
                pos+=size+24;
            }
            return pos;
        }
        public static SqliteOverlayResult ReadSqliteWithWal(string dbPath)
        {
            var res = new SqliteOverlayResult();
            try
            {
                if (!File.Exists(dbPath)) return res;
                var dbFi = new FileInfo(dbPath);
                res.LastModified = dbFi.LastWriteTime;
                if (dbFi.Length < 100 || dbFi.Length > 32L * 1024 * 1024) return res;
                byte[] db = ReadAllBytesShared(dbPath, 32 * 1024 * 1024);
                if (db.Length != dbFi.Length || Encoding.ASCII.GetString(db,0,16) != "SQLite format 3\0") return res;
                int pageSize = db[16]*256+db[17];
                if (pageSize == 1) pageSize = 65536;
                if (pageSize < 512 || (pageSize & (pageSize-1)) != 0 || db.Length % pageSize != 0) return res;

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
                if (walFi.Length > 32L * 1024 * 1024) return res;
                byte[] wal = ReadAllBytesShared(walPath, 32 * 1024 * 1024);
                if (wal.Length != walFi.Length || (wal.Length > 0 && wal.Length < 32)) return res;

                if (wal.Length < 32)
                {
                    res.EffectiveText = Encoding.UTF8.GetString(db);
                    res.HistoricalText = "";
                    res.Success = true;
                    return res;
                }

                int pgSz = pageSize;
                int validEnd=ValidEnd(wal,pgSz);
                if (validEnd==0) return res;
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

                    if (inLive && (pos>=validEnd || fs1 != s1 || fs2 != s2))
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
            try {
                if ((File.GetAttributes(rootPath) & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0) return;
            } catch { return; }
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
            string[] watchedDirectories,
            string[] macroExtensions,
            string[] pureMacroKeywords,
            string[] allMacroPfKeywords,
            string[] noiseFolders)
        {
            var report = new UsnVolumeReport { Drive = driveLetter + ":" };
            string volPath = @"\\.\" + driveLetter + ":";

            IntPtr hVol = CreateFile(volPath, GENERIC_READ, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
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
                if (Environment.SystemDirectory.StartsWith(drivePrefix,StringComparison.OrdinalIgnoreCase))
                    prefetchFrn = GetDirectoryFrn(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"Prefetch"));

                long cutoffFileTime = cutoffLocal.ToUniversalTime().ToFileTimeUtc();
                const int bufSize = 1024 * 1024;
                IntPtr outBuf = Marshal.AllocHGlobal(bufSize);
                int rSize = Marshal.SizeOf(typeof(READ_USN_JOURNAL_DATA_V0));
                IntPtr inBuf = Marshal.AllocHGlobal(rSize);
                byte[] managedBuf = new byte[bufSize];

                var dirMap = new Dictionary<ulong, DirNode>(4096);
                var pathCache = new Dictionary<ulong, string>(1024);
                var grouped = new Dictionary<string, UsnEvent>(StringComparer.OrdinalIgnoreCase);

                try
                {
                    var readData = new READ_USN_JOURNAL_DATA_V0
                    {
                        StartUsn = journal.FirstUsn,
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

                    while (readData.StartUsn < journal.NextUsn)
                    {
                        Marshal.StructureToPtr(readData, inBuf, false);
                        int bytesReturned;
                        if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, inBuf, rSize, outBuf, bufSize, out bytesReturned, IntPtr.Zero))
                        {
                            int err = Marshal.GetLastWin32Error();
                            if (err != 38)
                            {
                                report.Error = "FSCTL_READ_USN_JOURNAL failed (Win32 error " + err + ")";
                                return report;
                            }
                            break;
                        }

                        if (bytesReturned <= 8) break;

                        Marshal.Copy(outBuf, managedBuf, 0, bytesReturned);
                        long nextUsn = BitConverter.ToInt64(managedBuf, 0);
                        if (nextUsn <= readData.StartUsn) {
                            report.Error = "USN cursor did not advance";
                            return report;
                        }
                        readData.StartUsn = nextUsn;

                        int pos = 8;
                        while (pos + 60 <= bytesReturned)
                        {
                            int recLen = BitConverter.ToInt32(managedBuf, pos);
                            if (recLen < 60 || recLen > bytesReturned - pos) {
                                report.Error = "Malformed USN record";
                                return report;
                            }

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
                            else if (major == 3 && recLen >= 76)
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
                            string fileName = (nameLen > 0 && nameOff + nameLen <= recLen)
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
                            bool isDelete = (reason & USN_REASON_FILE_DELETE) != 0;
                            bool inWatched = watchedFrns.Contains(parentFrn);
                            bool inPrefetch = (prefetchFrn != 0 && parentFrn == prefetchFrn);

                            string category = null;
                            bool isMacroPfDel = false;

                            if (upperName.EndsWith(".MFC") || upperName.EndsWith(".MCF") || upperName.EndsWith(".MSMACRO")
                                || upperName.EndsWith(".DCT") || upperName.EndsWith(".MA32AIY") || upperName=="SEQUENCE.DAT")
                            {
                                string parent = (ResolveFrnPath(hVol,parentFrn,pathCache,dirMap,driveLetter,0) ?? "").ToUpperInvariant() + @"\";
                                if (((upperName.EndsWith(".MFC") || upperName.EndsWith(".MCF")) && parent.Contains(@"\BYCOMBO-2\MAC\"))
                                    || (upperName.EndsWith(".MSMACRO") && parent.Contains(@"\MACRODB\"))
                                    || (upperName.EndsWith(".DCT") && parent.Contains(@"\BY-COMBO\"))
                                    || (upperName.EndsWith(".MA32AIY") && parent.Contains(@"\BLACKWEB GAMING AP\CONFIG\"))
                                    || (upperName=="SEQUENCE.DAT" && parent.Contains(@"\KROM KOLT\CONFIG\")))
                                    category="VendorFile";
                                else if ((upperName.EndsWith(".MFC") || upperName.EndsWith(".MCF")) && parent==@"\")
                                    category="UnknownPath";
                            }
                            else if (inPrefetch && isDelete && upperName.EndsWith(".PF"))
                            {
                                category = "PrefetchDeleted";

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
                            else if (inWatched && (IsImportantSuiteConfigFile(upperName) || Array.Exists(macroExtensions, ext => upperName.EndsWith(ext))))
                            {
                                category = Array.Exists(macroExtensions, ext => upperName.EndsWith(ext)) ? "MacroScript" : "SuiteConfig";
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
                                    // Coalesce repeated notifications only for the same action, path and second.
                                    uint action = reason & interestingReasons;
                                    // A write can set several data flags and produce repeated close notifications.
                                    if ((action & 7) != 0) action=(action & ~7u) | 1u;
                                    string groupKey = frn.ToString("X16") + "|" + parentFrn.ToString("X16") + "|" +
                                        (ts / TimeSpan.TicksPerSecond) + "|" + action + "|" + fileName;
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
                                    ev.Sequence = report.TotalRecordsScanned;
                                }
                            }

                            pos += recLen;
                        }
                    }

                    var existence = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                    foreach (var ev in grouped.Values)
                    {
                        bool exists;
                        if (!existence.TryGetValue(ev.FullPath, out exists))
                            existence[ev.FullPath] = exists = File.Exists(ev.FullPath);
                        ev.StillExists = exists;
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
namespace MacroDetector.V10 {
    using System.Diagnostics;
    public static class SessionClock {

        [DllImport("kernel32.dll")] public static extern ulong GetTickCount64();
        [DllImport("wtsapi32.dll", CharSet=CharSet.Unicode)]
        static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr data, out int size);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr ptr);
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct Session {
            public int Level;
            public int Padding; // aligned WTSINFOEX_LEVEL1_W
            public int Id, State, Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=33)] public string Station;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=21)] public string User;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=18)] public string Domain;
            public long Logon;
        }
        public static DateTime? LogonTime() {
            IntPtr data; int size;
            int id = Process.GetCurrentProcess().SessionId;
            if (!WTSQuerySessionInformationW(IntPtr.Zero,id,25,out data,out size)) return null;
            try {
                if (size < Marshal.SizeOf(typeof(Session))) return null;
                Session s = (Session)Marshal.PtrToStructure(data,typeof(Session));
                if (s.Level!=1 || s.Id!=id || s.Logon<=0) return null;
                return DateTime.FromFileTime(s.Logon);
            } finally { WTSFreeMemory(data); }
        }

    }
}
'@ -ErrorAction Stop
}

if (-not ('MacroDetector.GHubData' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace MacroDetector {
    // Read a committed SQLite snapshot including the WAL. Never create or modify a database.
    public static class GHubData {
        const string Lib = "winsqlite3.dll";
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_open_v2(byte[] path, out IntPtr db, int flags, IntPtr vfs);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int len, out IntPtr stmt, IntPtr tail);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_step(IntPtr stmt);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_column_bytes(IntPtr stmt,int col);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern IntPtr sqlite3_column_blob(IntPtr stmt,int col);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_finalize(IntPtr stmt);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_close(IntPtr db);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_deserialize(IntPtr db, IntPtr schema, IntPtr data, long size, long cap, uint flags);
        public static string Read(string path) { return ReadData(path,null); }
        public static string ReadSnapshot(byte[] image) { return ReadData(":memory:",image); }
        static string ReadData(string path,byte[] image) {
            IntPtr db=IntPtr.Zero, stmt=IntPtr.Zero;
            GCHandle pin=new GCHandle();
            try {
                int rc=sqlite3_open_v2(Encoding.UTF8.GetBytes(path+"\0"),out db,image==null?1:6,IntPtr.Zero);
                if (rc!=0) throw new IOException("SQLite open "+rc);
                if (image!=null) {
                    if (image.Length<100 || image.Length>33554432) throw new IOException("Snapshot size");
                    byte[] copy=new byte[image.Length+32];
                    Buffer.BlockCopy(image,0,copy,0,image.Length);
                    copy[18]=copy[19]=1; // Only the private in-memory copy uses rollback mode.
                    pin=GCHandle.Alloc(copy,GCHandleType.Pinned);
                    rc=sqlite3_deserialize(db,IntPtr.Zero,pin.AddrOfPinnedObject(),image.Length,image.Length,4);
                    if (rc!=0) throw new IOException("SQLite snapshot "+rc);
                }
                byte[] query=Encoding.UTF8.GetBytes("SELECT file FROM data ORDER BY _id DESC LIMIT 1\0");
                rc=sqlite3_prepare_v2(db,query,-1,out stmt,IntPtr.Zero);
                if (rc!=0) throw new IOException("SQLite schema "+rc);
                rc=sqlite3_step(stmt);
                if (rc!=100) throw new IOException("SQLite read "+rc);
                int len=sqlite3_column_bytes(stmt,0);
                if (len<=0 || len>32*1024*1024) throw new IOException("Unexpected G HUB record size");
                IntPtr ptr=sqlite3_column_blob(stmt,0);
                if (ptr==IntPtr.Zero) throw new IOException("Empty G HUB record");
                byte[] data=new byte[len];
                Marshal.Copy(ptr,data,0,len);
                return Encoding.UTF8.GetString(data).Trim('\uFEFF','\0');
            } finally {
                if (stmt!=IntPtr.Zero) sqlite3_finalize(stmt);
                if (db!=IntPtr.Zero) sqlite3_close(db);
                if (pin.IsAllocated) pin.Free();
            }
        }
        static int ReadFrameWord(byte[] w,int p) {
            return (w[p]<<24)|(w[p+1]<<16)|(w[p+2]<<8)|w[p+3];
        }
        public static IEnumerable<byte[]> Snapshots(byte[] db,byte[] w,int size,int limit) {
            if (size<512 || size>65536 || limit>w.Length || limit<32 || (limit-32)%(size+24)!=0) throw new IOException("Invalid WAL");
            byte[] cur=db;
            yield return cur;
            int start=32, count=0;
            long total=db.Length;
            for(int p=32;p<limit;p+=size+24) {
                int n=ReadFrameWord(w,p+4);
                if(n==0) continue;
                if(n<0 || n>33554432/size) throw new IOException("Invalid snapshot");
                total+=(long)n*size;
                if(++count>512 || total>536870912) throw new IOException("Snapshot limit");
                byte[] next=new byte[n*size];
                Buffer.BlockCopy(cur,0,next,0,Math.Min(cur.Length,next.Length));
                for(int q=start;q<=p;q+=size+24) {
                    int pg=ReadFrameWord(w,q);
                    if(pg<=n) Buffer.BlockCopy(w,q+24,next,(pg-1)*size,size);
                }
                cur=next;
                start=p+size+24;
                yield return cur;
            }
        }
    }
}

'@ -ErrorAction Stop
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
    'DARMOSHARK', 'WLMOUSE', 'WOOTILITY', 'ARMOURYCRATE', 'NGENUITY', 'BYCOMBO',
    'ONIKUMA','OEMDRV','RAZERAPPENGINE','MOTOSPEED','BLACKWEB','MARVO','KROM KOLT','AWCC','ROG ARMOURY'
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
            if (!$dn -or $loc -notmatch '^[A-Za-z]:\\[^\\]' -or !(Test-Path -LiteralPath $loc -PathType Container -ErrorAction SilentlyContinue)) { continue }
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

$script:MarginLeft   = 4
$script:UiWidth      = 92
$script:TagSlotWidth = 14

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
    FieldBold  = @{ Fg = @(186, 212, 239); Bg = $null;           Bold = $true;  FgCol = 'White';      BgCol = $null        }
    DetailRail = @{ Fg = @(106, 137, 171); Bg = $null;           Bold = $false; FgCol = 'Gray';       BgCol = $null        }
    SnowBold   = @{ Fg = @(255, 255, 255); Bg = $null;           Bold = $true;  FgCol = 'White';      BgCol = $null        }
    CoolMist   = @{ Fg = @(203, 213, 225); Bg = $null;           Bold = $false; FgCol = 'Gray';       BgCol = $null        }
    Rail       = @{ Fg = @(51, 65, 85);    Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }
    RailBright = @{ Fg = @(71, 85, 105);   Bg = $null;           Bold = $false; FgCol = 'DarkGray';   BgCol = $null        }

    VerdictHi  = @{ Fg = @(255, 255, 255); Bg = @(220, 38, 38);  Bold = $true;  FgCol = 'White';      BgCol = 'DarkRed'    }
    VerdictRv  = @{ Fg = @(28, 18, 2);     Bg = @(245, 158, 11); Bold = $true;  FgCol = 'Black';      BgCol = 'DarkYellow' }
    VerdictOk  = @{ Fg = @(4, 33, 22);     Bg = @(52, 211, 153); Bold = $true;  FgCol = 'Black';      BgCol = 'DarkGreen'  }
}

function Update-UiWidth {
    $winW = 90
    try {
        if (![Console]::IsOutputRedirected -and [Console]::WindowWidth -gt 0) { $winW = [Console]::WindowWidth }
    } catch {}
    $script:MarginLeft = if ($winW -ge 98) { 4 } elseif ($winW -lt 64) { 1 } else { 2 }
    # Reserve the wider layout for sections with paths, command lines and assignments.
    $maxWidth = if ($script:Stats.Section -in '01','03','04','05','06','07') { 176 } else { 144 }
    $script:UiWidth = [Math]::Max(26,[Math]::Min($maxWidth,$winW-2*$script:MarginLeft))
    $script:TagSlotWidth = if ($winW -lt 70) { 13 } else { 14 }
}

function Initialize-ConsoleTheme {
    $script:UseVt = $false
    Update-UiWidth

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

function New-ScanStats {
    return @{
        Timer = [Diagnostics.Stopwatch]::StartNew()
        Bound = [Collections.Generic.List[string]]::new()
        GHub = 0; Files = 0; History = 0; Usn = 0; Volumes = 0
        Deleted = @{}; Modified = @{}; Possible = @{}; Config = @{}
        Rows = [Collections.Generic.List[object]]::new()
        Collect = $false


        References = 0; Assignments = @(); Checks = @(); Limits = @(); Section = ''
    }
}
$script:Stats = New-ScanStats

function Write-SummaryItem([string]$Badge, [string]$Body) {
    $Body = Protect-ScanText $Body
    $indent = $script:TagSlotWidth
    if ($script:LastSummaryLabel -and $script:LastSummaryLabel -ne $Badge) { Write-UiRaw '' -NewLine }
    $script:LastSummaryLabel = $Badge
    $kind = switch ($Badge) {
        'DELETED' { 'PillAlert' }
        'LIMITED' { 'SkyBold' }
        'BOUND' { 'VerdictRv' }
        'POSSIBLE' { 'SkyBold' }
        'REVIEW' { 'SkyBold' }
        'MODIFIED' { 'SkyBold' }
        'FOUND' { 'Device' }
        default { 'PassiveTxt' }
    }
    $mark = if ($kind -eq 'SkyBold') { $script:GlyphSquare } else { $script:GlyphDot }
    $first = $true
    if ($script:UiWidth -lt 38) {
        $indent = $Badge.Length + 4
    }
    foreach ($line in @(Wrap-UiText $Body ($script:UiWidth-$indent))) {
        Write-Margin
        if ($first) { Write-TagSlot $Badge $mark $kind $kind $indent }
        else { Write-UiRaw (' ' * $indent) }
        Write-UiToken $line $(if ($Badge -eq 'BOUND') {'SnowBold'} else {'CoolMist'}) -NewLine
        $first = $false
    }
}

function Test-ScanTime($At) {
    if ($null -eq $At) { return $false }
    return ((!$script:WindowStart -or $At -ge $script:WindowStart) -and
            (!$script:WindowEnd -or $At -le $script:WindowEnd))
}

# Order by real timestamps, not localized text. Stable keys resolve equal dates.
function Get-EventOrder {
    @{Expression={if ($_.At) { $_.At.ToUniversalTime().Ticks } else { [long]::MinValue }};Descending=$true}
    @{Expression={$_.Sequence};Descending=$true}
    @{Expression={$_.Index};Descending=$false}
}

function Write-OrderedRows {
    # Only buffer one section. Dates come first, then undated rows in their original order.
    $s = $script:Stats
    if (!$s.Rows.Count) { return }
    $collect = $s.Collect
    $s.Collect = $false
    try {
        foreach ($row in ($s.Rows | Sort-Object -Property @(Get-EventOrder))) {
            $params = $row.Params
            Write-Row @params
        }
    } finally {
        $s.Rows.Clear()
        $s.Collect = $collect
    }
}

function Save-UsnChange($EventItem) {
    if (!(Test-ScanTime $EventItem.LastTime)) { return }
    $bucket = $script:Stats
    $category = $EventItem.MatchCategory
    $mask = $EventItem.CombinedReasons
    if ($category -eq 'SuiteConfig' -and [IO.Path]::GetExtension($EventItem.FileName) -in $MacroScriptExtensions) {
        $category = 'MacroScript'
    }
    if ($mask -band 0x200) { $action = 'Deleted' }
    elseif (($mask -band 7) -and !($mask -band 0x100)) { $action = 'Modified' }
    else { return }
    $key = $EventItem.FullPath
    $kind = switch ($category) {
        'MacroScript' {
            if ($EventItem.FileName -match '\.(ahk|au3)$') { 'Script' }
            elseif ($EventItem.FileName -match '\.(cueprofile|rewasd|mg|xmbcs|xmbs|pr0)$') { 'Profile' }
            else { 'Macro file candidate' }
        }
        'VendorFile' { 'Profile' }
        'MacroPrefetchDeleted' { 'Prefetch file' }
        'SuiteConfig' { 'Config' }
        default { return }
    }
    # Preserve distinct events. Only the expanded summary groups repeated changes.
    $target = if ($kind -eq 'Config') { 'Config' } else { $action }
    $changeKey="$action|$key|$($EventItem.LastTime.Ticks)|$($EventItem.Sequence)"
    if ($bucket[$target].ContainsKey($changeKey)) { return }
    $label = if ($target -eq 'Config') { $action } else { $kind }
    $bucket[$target][$changeKey] = [pscustomobject]@{
        At = $EventItem.LastTime
        Sequence = $EventItem.Sequence
        Text = "$label · $key"
    }
}

function Save-GHubChanges($Timeline, $Names, [bool]$Resolved, [datetime]$Since) {
    if (!$Timeline.Success -or $script:Windowed) { return }
    foreach ($macro in $Timeline.Macros) {
        $key = if ($macro.Key) { $macro.Key } else { $macro.Name }
        $desc = 'G HUB macro "{0}"' -f $macro.Name
        if ($macro.Duplicate) { $desc += " · $key" }
        if ($macro.Edited -or ($macro.EditedAt -and $macro.EditedAt -ge $Since)) {
            $script:Stats.Possible["edit|$key"] = [pscustomobject]@{At=$macro.EditedAt; Text="$desc modified"}
        }
        if ($Resolved -and !$macro.Active -and !$Names.ContainsKey($key) -and
            ($macro.Removed -or ($macro.DeletedAt -and $macro.DeletedAt -ge $Since))) {
            $script:Stats.Possible["delete|$key"] = [pscustomobject]@{At=$macro.DeletedAt; Text="$desc deleted or renamed"}
        }
    }
}

function Write-ChangeSummary {
    $s = $script:Stats
    if (!$s.Volumes) {
        Write-SummaryItem 'HISTORY' 'USN unavailable · file deletions and edits not checked'
    } elseif (!$s.Deleted.Count -and !$s.Modified.Count -and !$s.Config.Count -and !($s.Limits -like 'USN*')) {
        Write-SummaryItem 'HISTORY' 'No matching script or profile deletions or edits in available USN records'
    }
    $changes=[Collections.Generic.List[object]]::new()
    $seen=@{}
    foreach ($key in 'Deleted','Modified','Possible','Config') {
        foreach ($item in $s[$key].Values) {
            $id="$key|$($item.Text)"
            if ($AllMatches -and $key -ne 'Possible' -and $seen.ContainsKey($id)) {
                $saved=$seen[$id]
                $saved.Count++
                if ($item.At -gt $saved.At -or ($item.At -eq $saved.At -and $item.Sequence -gt $saved.Sequence)) {
                    $saved.At=$item.At
                    $saved.Sequence=$item.Sequence
                }
                continue
            }
            $row=[pscustomobject]@{At=$item.At; Sequence=[long]$item.Sequence; Index=$id; Kind=$key; Text=$item.Text; Count=1}
            $seen[$id]=$row
            $changes.Add($row)
        }
    }
    $shown=@{}; $more=0
    foreach ($row in ($changes | Sort-Object -Property @(Get-EventOrder))) {
        if (!$AllMatches -and $shown[$row.Kind] -ge 3) { $more++; continue }
        $shown[$row.Kind]++
        $stamp=if ($row.At) { $row.At.ToString('dd.MM.yyyy HH:mm:ss',[cultureinfo]::InvariantCulture) } else { 'Time unknown' }
        if ($row.Count -gt 1) { $stamp += " · latest of $($row.Count) events" }
        Write-SummaryItem $row.Kind.ToUpperInvariant() "$stamp · $($row.Text)"
    }
    if ($more) { Write-SummaryItem 'MORE' "$more more · use -AllMatches" }
    if ($s.Possible.Count) { Write-UiPair 'G HUB WAL · changes cannot be dated to this session' '' 2 'Steel' }
}

function Write-ScanSummary([bool]$IsAdmin) {
    $s = $script:Stats
    $s.Timer.Stop()
    $script:Stats.Section = '07'

    Update-UiWidth
    Write-UiRaw '' -NewLine
    Write-UiRaw '' -NewLine
    Write-Divider -Bright
    Write-UiRaw '' -NewLine
    $script:LastSummaryLabel = ''
    $summaryStyle = if (!$s.Volumes -or $s.References -or $s.Usn -or $s.Checks.Count -or $s.Limits.Count -or $s.Bound.Count -or

                         $s.GHub -or $s.Files -or $s.History -or $s.Possible.Count -or $s.Modified.Count -or $s.Config.Count -or !$IsAdmin) {
        'VerdictRv'
    } else { 'VerdictOk' }
    $elapsed = '{0:0.0} s' -f $s.Timer.Elapsed.TotalSeconds
    Write-Margin
    Write-UiToken ' Summary ' $summaryStyle
    Write-UiRaw (' ' * [Math]::Max(2,($script:UiWidth-9-$elapsed.Length)))
    Write-UiToken $elapsed 'Steel' -NewLine
    Write-UiRaw '' -NewLine
    if ($s.Bound.Count) {
        $limit = if ($AllMatches) { $s.Bound.Count } else { 3 }
        foreach ($line in ($s.Bound | Select-Object -First $limit)) { Write-SummaryItem 'BOUND' $line }
        if ($s.Bound.Count -gt $limit) { Write-SummaryItem 'MORE' "$($s.Bound.Count-$limit) more saved assignments" }
    }
    $executions = if (!$IsAdmin -or $s.PrefetchUnavailable) { 'execution records unavailable' }
                  else { "execution records $($s.History)" }
    $parts = @("G HUB macros $($s.GHub)", "other items $($s.Files)", $executions)
    if ($s.References) { $parts += "references $($s.References)" }
    foreach ($assignment in $s.Assignments) { Write-SummaryItem $assignment.State $assignment.Text }
    if ($s.Bound.Count) { Write-UiPair 'Saved assignments · in-game use unknown' '' 2 'Steel' }
    Write-SummaryItem 'FOUND'  ($parts -join ' · ')
    Write-ChangeSummary

    if ($s.Checks.Count) {
        Write-SummaryItem 'REVIEW' (($s.Checks | Select-Object -Unique) -join ' · ')
    }
    if ($s.Limits.Count -or !$IsAdmin) {
        $reason = ($s.Limits | Select-Object -Unique) -join ' · '
        if ($reason) { Write-SummaryItem 'LIMITED' $reason }
        if (!$IsAdmin) {
            Write-UiRaw '' -NewLine
            Write-UiPair 'Run PowerShell as Administrator for a full scan.' '' 0 'SnowBold'
        }
    }
    Write-UiRaw '' -NewLine
}

function Write-UiToken {
    param(
        [string]$Text,
        [string]$Token = 'Snow',
        [switch]$NewLine
    )
    if ($null -eq $Text) { $Text = '' }
    $Text = $Text -replace '[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', ' '
    if ($Token -eq 'Badge') {
        $label = $Text.Trim()
        # Keep text output legible even when the file is redirected.
        if (!$script:UseVt -and [Console]::IsOutputRedirected) { $Text = "[$label]" }
        else { $Text = " $label " }
        $Token = if ($label -eq 'OK') { 'VerdictOk' } else { 'VerdictRv' }
    }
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

function Wrap-UiText([string]$Text, [int]$MaxLen) {
    $lines = [Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrEmpty($Text) -or $MaxLen -le 4) { return @() }
    $rem = ($Text -replace '[\r\n]+', ' ').Trim()
    $isPath = $rem -match '^[A-Za-z]:\\'
    while ($rem.Length -gt $MaxLen) {
        if ($isPath) {
            $sep = [Math]::Max($rem.LastIndexOf('\', $MaxLen - 1), $rem.LastIndexOf('/', $MaxLen - 1))
            if ($sep -ge 0 -and ($sep -ge [int]($MaxLen * 0.3) -or $rem.Length-$sep-1 -le $MaxLen)) {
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
        # Keep a short extension and the tail of a long filename together.
        $take = $MaxLen
        if ($isPath -and $rem.Length -lt $MaxLen+8 -and $MaxLen -ge 16) { $take = $rem.Length-8 }
        $lines.Add($rem.Substring(0, $take))
        $rem = $rem.Substring($take)
    }
    if ($rem.Length -gt 0) { $lines.Add($rem) }
    return $lines.ToArray()
}

function Write-UiPair {
    param([string]$Left,[string]$Right,[int]$Indent,[string]$LeftStyle='Snow',[string]$RightStyle='Steel')
    $available = $script:UiWidth - $Indent
    $pad = ' ' * ($script:MarginLeft + $Indent)
    $lines = @(Wrap-UiText $Left $available)
    if (!$lines.Count) { $lines = @('') }
    $inline = $Right -and $lines.Count -eq 1 -and ($Left.Length + 3 + $Right.Length -le $available)
    foreach ($line in $lines) {
        Write-UiRaw $pad
        Write-UiToken $line $LeftStyle
        if ($inline) {
            Write-UiRaw (' ' * ($available-$line.Length-$Right.Length))
            Write-UiToken $Right $RightStyle
        }
        Write-UiRaw '' -NewLine
    }
    if ($Right -and !$inline) {
        foreach ($line in @(Wrap-UiText $Right $available)) {
            Write-UiRaw $pad
            Write-UiToken $line $RightStyle -NewLine
        }
    }
}

function Write-Divider {
    param([switch]$Bright)
    Write-Margin
    Write-UiToken -Text ($script:GlyphRule * $script:UiWidth) -Token $(if ($Bright) { 'RailBright' } else { 'Rail' }) -NewLine
}

function Write-Section {
    param([string]$Num, [string]$Title, [string]$Meta = '')
    if ($script:Stats.Collect) { Write-OrderedRows }
    $script:Stats.Section = $Num
    Update-UiWidth
    $script:PrevHadSubs = $false
    $script:SecRowCount = 0

    Write-UiRaw '' -NewLine
    Write-UiRaw '' -NewLine
    $remaining = $script:UiWidth - $Num.Length - 3 - $Title.Length
    $inline = $Meta -and $remaining -ge ($Meta.Length + 8)
    $ruleLen = $remaining - 2
    if ($inline) { $ruleLen -= 2 + $Meta.Length }
    Write-Margin
    Write-UiToken $Num 'SecNum'
    Write-UiRaw '   '
    Write-UiToken $Title 'SnowBold'
    if ($ruleLen -ge 4) {
        Write-UiRaw '  '
        Write-UiToken ($script:GlyphRule * $ruleLen) 'Rail'
    }
    if ($inline) {
        Write-UiRaw '  '
        Write-UiToken $Meta 'Steel'
    }
    Write-UiRaw '' -NewLine
    if ($Meta -and !$inline) { Write-UiPair $Meta '' 5 'Steel' }
    Write-UiRaw '' -NewLine
}

function Write-TagSlot([string]$Tag, [string]$Glyph, [string]$GlyphToken, [string]$Token, [int]$Width) {
    if ($Token -in 'PillAlert','VerdictRv','VerdictOk','VerdictHi') {
        Write-UiToken " $Tag " $Token
    } else {
        Write-UiToken "$Glyph " $GlyphToken
        Write-UiToken $Tag $Token
    }
    if ($Width -gt ($Tag.Length+2)) { Write-UiRaw (' ' * ($Width-$Tag.Length-2)) }
}

function Get-UsnLabelWidth {
    if ($script:UiWidth -ge 78) { return 20 }
    return $script:TagSlotWidth
}

function Protect-ScanText([string]$Text) {
    if (!$ShowPrivate) {
        $Text = $Text -replace '(?i)[a-z]:[\\/]+Users[\\/]+[^\\/\r\n]+(?=[\\/]|$)', '%USERPROFILE%'
    }
    return $Text
}

function Write-Row {
    param(
        [ValidateSet('high','review','active','clean','passive')]
        [string]$Severity = 'active',
        [string]$Tag,
        [string]$Title,
        [string]$Right = '',
        [string]$RightToken = '',
        [array]$SubLines = @(),
        [switch]$SpaceBefore,
        [switch]$Highlight,
        [Nullable[datetime]]$At,
        [long]$Sequence=0,
        [switch]$DayOnly,
        [switch]$Undated
    )
    $s = $script:Stats
    if ($s.Collect) {

        if ($At) {
            if (!(Test-ScanTime $At)) { return }

            if ($Right) { $Title += " · $Right" }
            $fmt=if ($DayOnly) { 'dd.MM.yyyy' } else { 'dd.MM.yyyy HH:mm:ss' }
            $Right=$At.ToString($fmt,[cultureinfo]::InvariantCulture)
        } elseif ($Undated -and $script:Windowed) { return }
        $params=@{Severity=$Severity; Tag=$Tag; Title=$Title; Right=$Right; RightToken=$RightToken;
            SubLines=$SubLines; Highlight=$Highlight.IsPresent; SpaceBefore=$SpaceBefore.IsPresent}
        $s.Rows.Add([pscustomobject]@{At=$At;Sequence=$Sequence;Index=$s.Rows.Count;Params=$params})
        return
    }

    if ($Tag -in 'skipped','limited','partial') {
        $area = switch ($s.Section) {
            '01' { 'PF files' }
            '04' { 'Process details' }
            '05' { 'USN' }
            '06' { 'Config files' }

            default { $Title }
        }
        if ($area -notin $s.Limits) { $s.Limits += $area }
    }

    if ($Severity -in 'review','high' -and $s.Section -in '02','03','04') {
        $area = switch ($s.Section) { '02' {'Devices'} '03' {'Installed software'} '04' {'Processes'} }
        if ($area -notin $s.Checks) { $s.Checks += $area }
    }
    $Title = Protect-ScanText $Title
    $details = @($SubLines | Where-Object { if ($_ -is [string]) { $_.Trim() } else { $_.Text } })
    $spaced = $s.Section -in '05','06'
    if ($script:SecRowCount -gt 0 -and ($spaced -or $SpaceBefore -or $script:PrevHadSubs -or $details.Count)) {
        Write-UiRaw '' -NewLine
    }
    $script:SecRowCount++
    $script:PrevHadSubs = $details.Count -gt 0
    $label = switch ($Tag) {
        'pf' { 'Prefetch' }
        'pf-del' { 'PF deleted' }

        '—' { 'None' }
        default { if ($Tag) { $Tag.Substring(0,1).ToUpperInvariant()+$Tag.Substring(1) } else { '' } }
    }
    $rowStyle = if ($Highlight) { 'high' } else { $Severity }
    switch ($rowStyle) {
        'high'    { $glyph = '';                  $gTok = 'Sky';      $tTok = 'PillAlert'; $hTok = 'SnowBold';   $rDef = 'AlertTime'  }
        'review'  { $glyph = $script:GlyphSquare; $gTok = 'Sky';      $tTok = 'SkyBold';   $hTok = 'Snow';       $rDef = 'ReviewTime' }
        'active'  { $glyph = $script:GlyphDot;    $gTok = 'Device';   $tTok = 'Device';    $hTok = 'Snow';       $rDef = 'Steel'      }
        'clean'   { $glyph = $script:GlyphDot;    $gTok = 'CleanIce'; $tTok = 'CleanIce';  $hTok = 'CoolMist';   $rDef = 'Steel'      }
        default   { $glyph = $script:GlyphDot;    $gTok = 'Passive';  $tTok = 'Passive';   $hTok = 'PassiveTxt'; $rDef = 'Steel'      }
    }
    if (-not $RightToken) { $RightToken = $rDef }

    $nameStyle = $hTok
    $indent = [Math]::Max($script:TagSlotWidth,$label.Length+4)
    if ($spaced -and $script:UiWidth -ge 78) {
        $slot = if ($s.Section -eq '05') { Get-UsnLabelWidth } else { 17 }
        $indent = [Math]::Max($indent,$slot)
    }
    if ($s.Section -eq '06' -and $details.Count) { $nameStyle = 'SnowBold' }
    if ($s.Section -eq '05' -and $Tag -eq 'created') { $tTok = 'FieldBold' }
    $body = $script:UiWidth - $indent
    $stack = $body -lt 24
    # Keep a time or a status on the first line. Let a long path wrap under the title.
    $pathRow = $Title -match '^(?:[A-Za-z]:\\|\\\\)'
    if ($Title.Length -gt $body) { $Title = $Title -replace '  +·  +',' · ' }
    if ($RightToken -eq 'Badge') {
        # A filled final cell can color the rest of a line in legacy Console Host.
        # Put the badge before the value so ordinary text always follows it.
        $badgeWidth = $Right.Trim().Length + 4
        $narrow = $body - $badgeWidth -lt 20
        Write-Margin
        if ($narrow) {
            Write-TagSlot $label $glyph $gTok $tTok 0
            Write-UiRaw '' -NewLine
            $indent = 2
            Write-UiRaw (' ' * ($script:MarginLeft + $indent))
        } else {
            Write-TagSlot $label $glyph $gTok $tTok $indent
        }
        Write-UiToken $Right 'Badge'
        Write-UiRaw '  '
        $textColumn = $indent + $badgeWidth
        $first = $true
        foreach ($line in @(Wrap-UiText $Title ($script:UiWidth - $textColumn))) {
            if (!$first) { Write-UiRaw (' ' * ($script:MarginLeft + $textColumn)) }
            Write-UiToken $line $nameStyle -NewLine
            $first = $false
        }
        if ($first) { Write-UiToken '—' $nameStyle -NewLine }
    } elseif ($stack) {
        Write-Margin
        Write-TagSlot $label $glyph $gTok $tTok 0
        Write-UiRaw '' -NewLine
        Write-UiPair $Title $Right 2 $nameStyle $RightToken
        $indent = 2
    } else {
        $available = $body - $Right.Length - 3
        $inline = $Right -and ($Title.Length -le $available -or
            ($available -ge 28 -and ($pathRow -or $s.Section -in '01','04','05','06')))
        $headline = @(Wrap-UiText $Title $(if ($inline) { $available } else { $body }))
        if (!$headline.Count) { $headline = @('') }
        Write-Margin
        Write-TagSlot $label $glyph $gTok $tTok $indent
        for ($i=0; $i -lt $headline.Count; $i++) {
            if ($i) { Write-UiRaw (' ' * ($script:MarginLeft+$indent)) }
            Write-UiToken $headline[$i] $nameStyle
            if ($inline -and !$i) {
                Write-UiRaw (' ' * ($body-$headline[$i].Length-$Right.Length))
                Write-UiToken $Right $RightToken
            }
            Write-UiRaw '' -NewLine
        }
        if ($Right -and !$inline) {
            Write-UiPair $Right '' $indent $RightToken
        }
    }

    $isMacro = $Tag -eq 'macro' -and $Title -match 'Logitech G HUB'
    $roomy = $spaced -and $script:UiWidth -ge 64
    $railStyle = if ($spaced) { 'DetailRail' } else { 'Rail' }
    if ($spaced -and $details.Count) { Write-UiRaw '' -NewLine }
    for ($i=0; $i -lt $details.Count; $i++) {
        $detail = $details[$i]
        $last = $i -eq ($details.Count-1)
        $branch = if ($last) { "$($script:GlyphCorner)$($script:GlyphRule) " } else { "$($script:GlyphTee)$($script:GlyphRule) " }
        $cont = if ($last) { '   ' } else { "$($script:GlyphPipe)  " }
        if ($roomy) { $branch += '  '; $cont += '  ' }
        $value = if ($detail -is [string]) { $detail } else { [string]$detail.Text }
        $value = Protect-ScanText $value
        $style = if ($detail.Token) { $detail.Token } else { 'CoolMist' }
        $prefix = ''
        $col = $indent
        if ($isMacro -and $value -match '^(Trigger|Output|Profile|Mode|Actions)\s{2,}(.+)$') {
            $prefix = $Matches[1].PadRight($(if ($roomy) { 12 } else { 10 }))
            $value = $Matches[2]
            if ($prefix.Trim() -eq 'Trigger') { $style = 'SnowBold' }
        } elseif ($value -match '^(?:[A-Za-z]:\\|\\\\)') {
            $style = if ($spaced) { 'PassiveTxt' } else { 'Steel' }
            if ($value.Length -gt ($script:UiWidth-$indent-$branch.Length)) { $col = 2 }
        }
        if (($script:UiWidth-$col-$branch.Length-$prefix.Length) -lt 20) { $col=2 }
        if ($isMacro -and $i -gt 0) {
            if ($col -eq $prevCol) {
                Write-UiRaw (' ' * ($script:MarginLeft+$col))
                Write-UiToken $script:GlyphPipe $railStyle -NewLine
            } else { Write-UiRaw '' -NewLine }
        }
        $prevCol = $col
        $max = $script:UiWidth-$col-$branch.Length-$prefix.Length
        $first = $true
        foreach ($line in @(Wrap-UiText $value $max)) {
            Write-UiRaw (' ' * ($script:MarginLeft+$col))
            Write-UiToken $(if ($first) { $branch } else { $cont }) $railStyle
            if ($prefix) {
                if ($first) { Write-UiToken $prefix 'FieldBold' } else { Write-UiRaw (' ' * $prefix.Length) }
            }
            Write-UiToken $line $style -NewLine
            $first = $false
        }
    }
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
        Write-UiToken -Text 'In instance only?' -Token 'SnowBold'
        Write-UiToken -Text ' (y/n) ' -Token 'Steel'
        if ([Console]::IsInputRedirected) {
            $answer = [Console]::In.ReadLine()
            if ($null -eq $answer) { throw 'Input ended before a y/n answer. Scan cancelled.' }
            if ($answer -cin 'y','n') { Write-UiToken $answer 'CleanIce' }
            Write-UiRaw '' -NewLine
        } elseif ($Host.Name -eq 'ConsoleHost') {
            $answer = ''
            while ($true) {
                $key = [Console]::ReadKey($true)
                if ($key.Key -eq [ConsoleKey]::Enter) {
                    Write-UiRaw '' -NewLine
                    break
                }
                if ($key.Key -eq [ConsoleKey]::Backspace -and $answer) {
                    Write-UiRaw ([string][char]8 + ' ' + [char]8)
                    $answer = ''
                } elseif (!$answer -and [string]$key.KeyChar -cin 'y','n') {
                    $answer = [string]$key.KeyChar
                    Write-UiToken $answer 'CleanIce'
                }
            }
        } else {
            $answer = Read-Host
            if ($null -eq $answer) { throw 'Input ended before a y/n answer. Scan cancelled.' }
        }
        if ($answer -ceq 'y') { return $true }
        if ($answer -ceq 'n') { return $false }
        Write-Margin
        Write-UiToken '   Enter y (since boot) or n (all history).' 'Steel' -NewLine
    }
}

function Get-StartInfo {
    $power = 'HKLM:\SYSTEM\CurrentControlSet\Control'
    $setting = (Get-ItemProperty "$power\Session Manager\Power" -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
    $policy = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
    $hiber = (Get-ItemProperty "$power\Power" -Name HibernateEnabled -ErrorAction SilentlyContinue).HibernateEnabled
    $fast = if ($hiber -eq 0) { 'unavailable (hibernation off)' }
            elseif ($policy -eq 1) { 'on (policy)' }
            elseif ($setting -eq 1) { 'on' }
            elseif ($setting -eq 0) { 'off' } else { 'unknown' }
    $start = $null
    $kind = 'unknown'
    try {
        $event = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} -MaxEvents 1 -ErrorAction Stop
        $code = (([xml]$event.ToXml()).Event.EventData.Data | Where-Object Name -eq 'BootType').'#text'
        $kind = switch ($code) {
            '0' { 'full boot' }
            '1' { 'fast startup' }
            '2' { 'hibernate resume' }
            default { "unknown type ($code)" }
        }
        $start = $event.TimeCreated
    } catch {}
    $login = $null
    try { $login = [MacroDetector.V10.SessionClock]::LogonTime() } catch {}
    if ($login -gt (Get-Date)) { $login = $null }
    [pscustomobject]@{Fast=$fast; Start=$start; Kind=$kind; Login=$login}
}

function Write-SessionBar {
    param([bool]$IsAdmin, [DateTime]$BootTime, [bool]$InInstanceOnly)
    $priv = if ($IsAdmin) { 'admin' } else { 'standard user' }
    $mode = if ($SinceMinutes) { "last $SinceMinutes min" } elseif ($InInstanceOnly) { 'in instance only' } else { 'all history' }
    Write-UiRaw '' -NewLine
    Write-Divider -Bright
    $up = (Get-Date)-$BootTime
    $uptime = 'uptime {0}d {1}h {2}m' -f $up.Days,$up.Hours,$up.Minutes
    $heading = 'macro scanner'
    $chip = " $mode "
    $privToken = if ($IsAdmin) { 'CleanIce' } else { 'Sky' }
    $gap = $script:UiWidth - $heading.Length - $chip.Length - $priv.Length - 3
    Write-Margin
    Write-UiToken $heading 'SnowBold'
    if ($gap -lt 2) {
        Write-UiRaw '' -NewLine
        Write-Margin
    } else { Write-UiRaw (' ' * $gap) }
    Write-UiToken $chip 'ModeChip'
    if ($chip.Length + $priv.Length + 3 -gt $script:UiWidth) {
        Write-UiRaw '' -NewLine
        Write-Margin
    } else {
        Write-UiToken " $($script:GlyphDot) " 'Rail'
    }
    Write-UiToken $priv $privToken -NewLine
    Write-UiRaw '' -NewLine
    $session=@(
        @{Tag='Logon'; At=$script:StartInfo.Login; Note='current session'}
        @{Tag='OS start'; At=$script:StartInfo.Start; Note=$script:StartInfo.Kind}
        @{Tag='Kernel'; At=$BootTime; Note=$uptime}
    )
    if ($InInstanceOnly -or $SinceMinutes) {
        $boundary=$session | Where-Object { $_.At -eq $script:WindowStart } | Select-Object -First 1
        if ($boundary) { $boundary.Note += ' · scan start' }
        else { $session+=@{Tag='From'; At=$script:WindowStart; Note='scan start'} }
    }
    foreach ($row in ($session | Sort-Object -Property @(Get-EventOrder))) {
        $text=if ($row.At) { $row.At.ToString('dd.MM.yyyy HH:mm:ss') } else { 'unknown' }
        Write-Row passive $row.Tag $text $row.Note
    }
    Write-Row passive 'Fast Boot' $script:StartInfo.Fast 'Windows Fast Startup'

}

function Get-ReviewRules {
    $docs = @([Environment]::GetFolderPath('MyDocuments'), "$env:USERPROFILE\Documents" | Where-Object { $_ } | Sort-Object -Unique)
    $local = $env:LOCALAPPDATA
    $app = $env:APPDATA
    $x86 = ${env:ProgramFiles(x86)}
    if (!$x86) { $x86 = $env:ProgramFiles }
    $base = "$env:USERPROFILE\AppData"
    $by = @($local,$app,$base | Sort-Object -Unique)
    $models = foreach ($dir in $docs) {
        foreach ($model in (Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
            if (!($model.Attributes -band [IO.FileAttributes]::ReparsePoint)) { "$($model.FullName)\MacroDB" }
        }
        foreach ($m in 'M711','M715','M15') { "$dir\$m Gaming Mouse\MacroDB" }
    }
    @(
        @{Name='Alienware'; Roots=@("$env:ProgramData\Alienware\AlienWare Command Center\fxmetadata"); Pattern='\.json$'}
        @{Name='ASUS ROG'; Roots=@($docs | ForEach-Object {"$_\ASUS\ROG\ROG Armoury\common\Macro"}); Pattern='.'; Dirs=1}
        @{Name='Blackweb'; Roots=@("$env:SystemDrive\Blackweb Gaming AP\config"); Pattern='\.MA32AIY$'}
        @{Name='Bloody7'; Roots=@("$x86\Bloody7\Bloody7\Data\Mouse","$x86\Bloody7\Data\Mouse"); Pattern='.'; Dirs=1; Only='\\ScriptsMacros(\\|$)'}
        @{Name='Corsair'; Roots=@($by | ForEach-Object { "$_\Corsair\CUE"; "$_\Corsair\CUE4"; "$_\Corsair\CUE5" }); Pattern='^Config\.cuecfg$'}
        @{Name='Glorious'; Roots=@($by | ForEach-Object { "$_\BYCOMBO-2\mac" }); Pattern='\.(mcf|mfc)$'}
        @{Name='CORE DB'; Roots=@("$env:ProgramData\Glorious Core\userdata\guru\data"); Pattern='^(MacroDB|DevicesDb)\.db(-wal)?$'}
        @{Name='KROM KOLT'; Roots=@("$local\VirtualStore\Program Files (x86)\KROM KOLT\Config","$x86\KROM KOLT\Config"); Pattern='^sequence\.dat$'}
        @{Name='Logitech'; Roots=@("$app\LGHUB","$local\LGHUB"); Pattern='^windows?-state\.json$'}
        @{Name='Marvo'; Roots=@("$local\BY-8801-GM917-v108","$env:USERPROFILE\prankedgg\AppData\Local\BY-8801-GM917-v108"); Pattern='.'}
        @{Name='MotoSpeed'; Roots=@("$x86\MotoSpeed Gaming Mouse\V60\modules","$env:ProgramFiles\MotoSpeed Gaming Mouse\V60\modules"); Pattern='\.bin$'; Dirs=1; DirPattern='^Settings$'}
        @{Name='Razer'; Roots=@("$local\Razer\RazerAppEngine"); Pattern='background[-_]manager.*(?<!\.gz)(?<!\.zip)$'}
        @{Name='Redragon'; Roots=@($models); Pattern='\.MSMACRO$'}
        @{Name='T16 Wired'; Roots=@("$local\By-COMBO"); Pattern='\.dct$'}
    )
}

function Get-RazerFields($Object, [string]$Group='', [string]$Scope='', [int]$Depth=0) {
    if ($Depth -gt 40) { $script:Stats.Limits += 'Razer nesting'; return }
    if ($Object -is [array]) {
        foreach ($child in $Object) { Get-RazerFields $child $Group $Scope ($Depth+1) }
        return
    }
    if ($Object -isnot [pscustomobject]) { return }
    $fields = @()
    foreach ($field in 'InputID','name','enable','type','deviceId','profileId','layer') {
        $p = $Object.PSObject.Properties[$field]
        if ($p -and $null -ne $p.Value -and ($p.Value -is [string] -or $p.Value -is [ValueType])) {
            $v = [string]$p.Value
            if ($p.Value -is [bool]) { $v = $v.ToLowerInvariant() }
            if ($v.Length -gt 80) { $v=$v.Substring(0,80)+'…' }
            $fields += "$field=$v"
        }
    }
    $context = @($fields | Where-Object { $_ -match '^(deviceId|profileId|layer)=' }) -join ' '
    if ($context) { $Scope = "$Scope $context".Trim() }
    $extra = ($fields -join ' ')
    if ($Scope -and !$extra.Contains($Scope)) { $extra = "$extra $Scope".Trim() }
    if ($Group) { "$Group · $extra".TrimEnd(' ','·') }
    foreach ($prop in $Object.PSObject.Properties) {
        $v = $prop.Value
        $tag = if ($prop.Name -in 'MacroGroup','Hypershift','Turbo') { $prop.Name } else { '' }
        if ($v -is [array] -or $v -is [pscustomobject]) {
            Get-RazerFields $v $tag $Scope ($Depth+1)
        } elseif ($tag) {
            if ($tag -eq 'Turbo' -and [string]$v -in 'true','1','false','0') {
                $tag = if ([string]$v -in 'true','1') {'Turbo=true'} else {'Turbo=false'}
            } elseif ([string]$v -in 'true','false','0','1') { $tag += "=$v" }
            "$tag · $extra".TrimEnd(' ','·')
        } elseif ($v -is [string] -and $v -match '^\s*[\{\[]' -and $v -match 'Turbo|MacroGroup|Hypershift') {
            try { Get-RazerFields (ConvertFrom-Json -InputObject $v -ErrorAction Stop) '' $Scope ($Depth+1) } catch {}
        }
    }
}

function Get-LogMarkers([string]$Path, $Events=$null) {
    $stream=$reader=$null
    $found=@{}
    try {
        $stream = [IO.File]::Open($Path,'Open','Read','ReadWrite, Delete')
        if ($stream.Length -gt 8MB) {
            [void]$stream.Seek(-8MB,'End')
            $script:Stats.Limits += 'Razer log tail'
            'Last 8 MiB only'
        }
        $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true)
        while ($null -ne ($line=$reader.ReadLine())) {
            if ($line -notmatch 'turbo|MacroGroup|hypershift') { continue }
            $when=$null
            $stamp='no timestamp'
            if ($line -match '^\s*\[?(\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,7})?(?:Z|[+-]\d\d:?\d\d)?)') {
                $dt=[DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($Matches[1].Replace(',','.'),[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AllowWhiteSpaces,[ref]$dt)) {
                    $when=$dt.LocalDateTime
                    $span=if ($when -gt (Get-Date)) {'future timestamp'} elseif (!$script:StartInfo.Login) {'logon unknown'} elseif ($when -ge $script:StartInfo.Login) {'after logon'} else {'before logon'}
                    $stamp="$($when.ToString('dd.MM.yyyy HH:mm:ss')) · $span"
                }
            }
            if ($when) { if (!(Test-ScanTime $when)) { continue } }
            elseif ($script:Windowed) { continue }
            $markers=@()
            if ($line -match '(\[\s*\{.*\]|\{.*\})') {
                $json=$Matches[1]
                if ($json -match '^\[?\s*\{\s*\\"') { $json=$json.Replace('\"','"') }
                try { $markers=@(Get-RazerFields (ConvertFrom-Json -InputObject $json -ErrorAction Stop)) }
                catch { $markers=@() }
            }
            if (!$markers.Count) {
                # Unstructured messages never inherit a nearby button or profile.
                foreach ($m in [regex]::Matches($line,'(?i)\bturbo\b["'']?\s*[:=]\s*["'']?(true|false|1|0)\b|\bMacroGroup\b|\bHypershift\b')) {
                    $tag=$m.Value
                    if ($m.Groups[1].Success) { $tag=if ($m.Groups[1].Value -in 'true','1') {'Turbo=true'} else {'Turbo=false'} }
                    $markers += "$tag · unverified text"
                }
            }
            foreach ($mark in $markers) {
                $id=if ($when) { "$($when.Ticks)|$mark" } else { "unknown|$mark" }
                $found[$id]=@{Time=$when;Text="$mark · $stamp";Marker=$mark;Span=$(if ($when) {$span} else {'time unknown'})}
            }
        }
        if (!$found.Count) { 'No matching settings' }
        else {
            foreach ($hit in ($found.Values | Sort-Object @{Expression={$_.Time};Descending=$true},@{Expression={$_.Text};Descending=$true})) {
                if ($null -ne $Events) { $Events.Add([pscustomobject]@{At=$hit.Time;Text=$hit.Marker;Span=$hit.Span;Path=$Path}) }
                else { $hit.Text }
            }
        }
    } catch { $script:ConfigSkips++; 'Log read incomplete' }
    finally { if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() } }
}

function Get-ProfileFiles($Rule) {
    $queue = [Collections.Generic.Queue[string]]::new()
    $seen = @{}
    foreach ($root in ($Rule.Roots | Sort-Object -Unique)) {
        if (!$root) { continue }
        try { $item = Get-Item -LiteralPath $root -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        catch { $script:Missed++; continue }
        if (!$item.PSIsContainer -or ($item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline))) { $script:Missed++; continue }
        if ($Rule.Dirs -and !$Rule.Only -and !$Rule.DirPattern) { $item }
        $queue.Enqueue($item.FullName)
    }
    while ($queue.Count) {
        $folder = $queue.Dequeue()
        if ($seen[$folder]) { continue }
        $seen[$folder] = $true
        try {
            foreach ($item in (Get-ChildItem -LiteralPath $folder -Force -ErrorAction Stop)) {
                if ($item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) { $script:Missed++; continue }
                if ($item.PSIsContainer) {
                    $queue.Enqueue($item.FullName)
                    if (!$Rule.Dirs -or ($Rule.DirPattern -and $item.Name -notmatch $Rule.DirPattern)) { continue }
                } elseif ($item.Name -notmatch $Rule.Pattern) { continue }
                if ($Rule.Only -and $item.FullName -notmatch $Rule.Only) { continue }
                $item
            }
        } catch { $script:Missed++ }
    }
}

function Add-VendorFiles($Findings) {
    $known = @{}
    foreach ($entry in $Findings) { if ($entry.Path) { $known[$entry.Path] = $entry } }

    $razerEvents=[Collections.Generic.List[object]]::new()
    foreach ($rule in $script:ReviewRules) {
        $script:Missed = 0
        $files = @(Get-ProfileFiles $rule | Sort-Object LastWriteTime -Descending)
        if ($script:Missed) { $script:ConfigSkips += $script:Missed }
        foreach ($file in $files) {
            if ($rule.Name -ne 'Razer' -and !(Test-ScanTime $file.LastWriteTime)) { continue }

            $notes = @()
            if ($rule.Name -eq 'Razer') {
                $notes += @(Get-LogMarkers $file.FullName $razerEvents)
                if (!(Test-ScanTime $file.LastWriteTime)) { continue }
            }
            if ($rule.Name -eq 'Corsair') {
                $txt = Read-TextShared $file.FullName
                if ($null -eq $txt) { $script:ConfigSkips++; $notes += 'File unreadable' }
                elseif ($txt -match 'RecMouseClicksEnable["'']?\s*(?:[:=>]\s*["'']?)?(true|false|0|1)\b') { $notes += "RecMouseClicksEnable = $($Matches[1]) · recording setting" }
                elseif ($txt -match 'RecMouseClicksEnable') { $notes += 'RecMouseClicksEnable · value unknown' }
                else { $notes += 'RecMouseClicksEnable not found' }
                if ($file.Length -gt 8MB) { $script:Stats.Limits += 'Corsair config'; $notes += 'First 8 MiB only' }
            }
            $path = $file.FullName
            if ($known.ContainsKey($path)) {
                if ($notes) { $known[$path].Note = (@($known[$path].Note) + $notes) -join ' · ' }
                continue
            }
            $entry = [pscustomobject]@{
                Kind=$(if ($rule.Name -eq 'Logitech') {'context'} else {'candidate'}); Suite=$rule.Name; Title=$file.Name; Path=$path
                Spec=$(if ($file.PSIsContainer) {'folder'} else {''})
                Modified=$file.LastWriteTime; IsRecent=($file.LastWriteTime -ge $script:RecentFrom)
                Note=($notes -join ' · ')
            }
            $Findings.Add($entry)
            $known[$path]=$entry
        }
    }
    foreach ($row in $razerEvents) {
        $Findings.Add([pscustomobject]@{
            Kind='log';Suite='Razer';Title=$row.Text;Path=$row.Path;Modified=$row.At
            Spec='';Note=$row.Span;IsRecent=($row.At -ge $script:RecentFrom)
        })
    }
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
    if ($Mask -band 0x00001000) { $tags.Add('renamed from') }
    if ($Mask -band 0x00002000) { $tags.Add('renamed to') }
    if ($Mask -band 0x00000100) { $tags.Add('created') }
    if ($Mask -band 0x00000007) { $tags.Add('edited') }
    if ($tags.Count -eq 0) { $tags.Add(('0x{0:X}' -f $Mask)) }
    return ($tags -join '+')
}

function Get-FileHint([string]$FileName, [string]$Category, [bool]$IsDeleted) {
    $ext = [IO.Path]::GetExtension($FileName).ToUpperInvariant()
    $up  = $FileName.ToUpperInvariant()
    if ($Category -eq 'VendorFile') { return 'profile file, verify manually' }
    if ($Category -eq 'UnknownPath') { return 'extension only, unknown path / vendor' }
    if ($Category -eq 'MacroPrefetchDeleted') { return 'macro prefetch deleted (reason unknown)' }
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
    if ($up -eq 'SETTINGS.DB')     { return $(if ($IsDeleted) { 'G HUB · database deleted' } else { 'G HUB · database changed' }) }
    if ($up -eq 'SETTINGS.DB-WAL') { return $(if ($IsDeleted) { 'G HUB WAL removed (app exit checkpoint or cleanup)' } else { 'G HUB · database changed' }) }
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
        $read = 0
        while ($read -lt $len) {
            $n = $fs.Read($buf, $read, $len-$read)
            if (!$n) { return $null }
            $read += $n
        }
        if ($read -ge 3 -and $buf[0] -eq 239 -and $buf[1] -eq 187 -and $buf[2] -eq 191) { return [Text.Encoding]::UTF8.GetString($buf,3,$read-3) }
        if ($read -ge 2 -and $buf[0] -eq 254 -and $buf[1] -eq 255) { return [Text.Encoding]::BigEndianUnicode.GetString($buf,2,$read-2) }
        if ($read -ge 2 -and $buf[0] -eq 255 -and $buf[1] -eq 254) { return [Text.Encoding]::Unicode.GetString($buf,2,$read-2) }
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

function Convert-DevicePathToDrive {
    param([string]$DevicePath, [hashtable]$VolumeMap)
    if ([string]::IsNullOrEmpty($DevicePath)) { return $DevicePath }
    foreach ($prefix in $VolumeMap.Keys) {
        if ($DevicePath.StartsWith(($prefix + '\'), [StringComparison]::OrdinalIgnoreCase)) {
            return $VolumeMap[$prefix] + $DevicePath.Substring($prefix.Length)
        }
    }
    # Leave an unresolved volume identifier intact. A matching relative path on a
    # different drive is not evidence that the file came from that drive.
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

    $rawDevs = [MacroDetector.V10.NativeEngine]::EnumerateInputDevices()

    $byKey = [ordered]@{}
    foreach ($d in $rawDevs) {
        $vp  = if ($d.InstanceId -match '(VID_[0-9A-F]{4}&PID_[0-9A-F]{4})') { $Matches[1] } else { $d.InstanceId }
        $key = if ($d.ContainerId) { "$vp|$($d.ContainerId)" } else { "$($d.Kind)|$($d.InstanceId)" }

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
    $installedOem = @(Get-InstalledOemBrands)

    $sorted = $byKey.Values
    foreach ($m in $sorted) {
        $info          = Resolve-MouseBrand $m.InstanceId $m.Name $m.BusDesc $m.Manufacturer $installedOem
        $label         = if ($m.BusDesc) { $m.BusDesc } else { $m.Name }
        $sessionUnplug = (-not $m.IsPresent) -and $m.LastRemoval -and ($m.LastRemoval -ge $BootTime)
        $histUnplug    = (-not $m.IsPresent) -and $m.LastRemoval -and ($m.LastRemoval -ge $SinceTime) -and (Test-ScanTime $m.LastRemoval)
        $hotPlugged    = $m.IsPresent -and (Test-ScanTime $m.LastArrival) -and ($m.LastArrival -gt $BootTime.AddMinutes(5))
        if (-not $m.IsPresent -and -not $histUnplug) { continue }

        $kindTag = if ($m.HasMouse) { 'mouse' } else { 'keyboard' }
        $sev     = if ($sessionUnplug) { 'high' } elseif ($histUnplug -or $info.IsVirtual -or $hotPlugged) { 'review' } else { 'active' }
        $tag     = if ($sessionUnplug -or $histUnplug) { 'unplugged' } elseif ($info.IsVirtual) { 'virtual' } elseif ($hotPlugged) { 'plugged' } else { $kindTag }
        $at = if (!$m.IsPresent) { $m.LastRemoval } elseif (Test-ScanTime $m.LastArrival) { $m.LastArrival }
        $timeStr = if (!$m.IsPresent -or $hotPlugged) { $kindTag } elseif ($at) { '' } else { 'present' }

        $subs = [Collections.Generic.List[hashtable]]::new()
        $idLine = if ($info.Brand -ne 'Unknown') { "$($info.Brand) $($script:GlyphDot) $($m.VidPid)" } else { $m.VidPid }
        if ($idLine) { $subs.Add(@{ Text = $idLine; Token = 'Steel' }) }

        if ($sessionUnplug) {
            $subs.Add(@{ Text = "$kindTag was unplugged since boot"; Token = 'AlertNote' })

        } elseif ($hotPlugged) {
            $subs.Add(@{ Text = "$kindTag hot-plugged after boot"; Token = 'Sky' })

        }
        if ($info.IsVirtual -and $m.IsPresent) {
            $subs.Add(@{ Text = 'active virtual input driver (used by LUA/software macros)'; Token = 'Sky' })

        }

        $devRows.Add([PSCustomObject]@{
            Severity = $sev
            Tag      = $tag
            Title    = $label
            Right    = $timeStr
            At       = $at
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

            $filterRows.Add([PSCustomObject]@{
                Severity = $(if ($isSusp) { 'high' } else { 'review' })
                Tag      = 'filter'
                Title    = $flt
                Right    = "$($cf.Class) class"
                SubLines = @(@{ Text = $note; Token = $(if ($isSusp) { 'AlertNote' } else { 'CoolMist' }) })
            })
        }
    }

    Write-Section '02' 'Devices'

    if ($devRows.Count -eq 0 -and $filterRows.Count -eq 0) {
        Write-Clean 'no active input devices detected'
        return
    }
    foreach ($r in $devRows)    { Write-Row -Severity $r.Severity -Tag $r.Tag -Title $r.Title -Right $r.Right -SubLines $r.SubLines -At $r.At }
    foreach ($r in $filterRows) { Write-Row -Severity $r.Severity -Tag $r.Tag -Title $r.Title -Right $r.Right -SubLines $r.SubLines }
}

function Invoke-SoftwareAudit {
    $swPatterns = @(
        'onikuma', 'motospeed', 'marvo', 'blackweb', 'krom kolt', 'alienware command center', 'rog armoury', 'logitech g hub', 'lghub', 'logitech gaming software', 'logi options',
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
            if (!$raw) { $script:Stats.Limits += 'WebHID'; continue }
            if ($raw.IndexOf('webhid_chooser_data', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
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

                }
            } catch { $script:Stats.Limits += 'WebHID' }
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

            }
        }
    }

    Write-Section '03' 'Installed software'

    if ($installed.Count -eq 0 -and $webhidHits.Count -eq 0 -and $startupHits.Count -eq 0) {
        if ($script:Stats.Limits -contains 'WebHID') { Write-Row passive 'coverage' 'No matches in readable software sources' }
        else { Write-Clean 'no macro software, WebHID, or startup entries' }
        return
    }

    foreach ($s in ($installed | Sort-Object Name)) {
        $dispName = $s.Name
        if ($s.Version -and $dispName.EndsWith(" $($s.Version)")) {
            $dispName = $dispName.Substring(0, $dispName.Length - $s.Version.Length - 1).TrimEnd()
        }
        $meta = @()
        if ($s.Version) { $meta += "v$($s.Version)" }
        $at=$null
        if ($s.InstallDate -match '^\d{8}$') {
            $day=[datetime]::MinValue
            if ([datetime]::TryParseExact($s.InstallDate,'yyyyMMdd',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$day) -and (Test-ScanTime $day)) {
                $at=$day
                $meta += 'install date'
            }
        }
        Write-Row -Severity $(if ($s.IsPureMacro) { 'review' } else { 'passive' }) `
                  -Tag      $(if ($s.IsPureMacro) { 'macro' } else { 'suite' }) `
                  -Title    $dispName `
                  -At $at -DayOnly -Right ($meta -join " $($script:GlyphDot) ")
    }

    foreach ($w in $webhidHits) {
        $subs = [Collections.Generic.List[hashtable]]::new()
        if ($w.Devices.Count -gt 0) { $subs.Add(@{ Text = "devices: $($w.Devices -join ', ')"; Token = 'CoolMist' }) }
        $subs.Add(@{ Text = 'Saved device permission'; Token = 'Steel' })
        if (!$ShowPrivate) { $w.Origin='origin hidden' }
        Write-Row -Severity 'review' -Tag 'webhid' -Title "$($w.Browser) -> $($w.Origin)" -SubLines $subs.ToArray()
    }

    foreach ($st in $startupHits) {
        if (!$ShowPrivate) { $st.Value = 'Startup parameters hidden' }
        Write-Row -Severity 'review' -Tag 'startup'  -Title $st.Name -SubLines @(@{ Text = $st.Value; Token = 'CoolMist' })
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
    $procNameRegex  = '(?i)^(onikuma.*|motospeed.*|marvo.*|blackweb.*|krom kolt.*|awcc|oemdrv|razerappengine|lghub(_agent|_system_tray|_updater)?|lcore|razer\s*synapse.*|rz.*|steelseries(gg|ggclient|engine3?)|icue|corsair.*|bloody[0-9]*|keydominator[0-9]*|autohotkey.*|autoit3.*|xmousebuttoncontrol|tinytask|speedautoclicker|opautoclicker|gsautoclicker|fastclicker|macrogamer|tgmacro|rewasd.*|macrorecorder|macrocreator|pulover.*|ghostmouse|murgee.*|clickermann|glorious.*|armourycrate.*|roccat.*|redragon.*|attackshark.*|atk.*hub|vgn.*hub|vxe.*hub|lamzu.*|wootility.*|ds4windows|antimicro.*|joytokey|ucr|inputmapper|ptfbpro)$'
    $metaRegex      = '(?i)(autohotkey|autoit|x-mouse|autoclick|macro\s*recorder|macro\s*creator|macrogamer|tinytask|tgmacro|rewasd|bloody|keydominator|clickermann|pulover|jitbit|ghostmouse)'
    $cmdScriptRegex = '(?i)(\.ahk\b|\.au3\b|\.mgn\b|\.amc\b|\.rec\b|\.mcr\b|autoclick|mouse_event|SendInput|keybd_event|pynput|pyautogui)'

    $procs       = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $limited = !$procs
    if ($limited) {
        $procs = @(foreach ($proc in (Get-Process -ErrorAction SilentlyContinue)) {
            $started = $null
            try { $started = $proc.StartTime } catch {}
            [pscustomobject]@{Name=($proc.ProcessName+'.exe'); ProcessId=$proc.Id; CreationDate=$started; ExecutablePath=$null; CommandLine=$null}
        })
    }
    $macroHits   = [Collections.Generic.List[PSCustomObject]]::new()
    $suiteGroups = @{}

    foreach ($p in $procs) {
        $baseName = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
        if ($baseName -match $IgnoredShellsRegex) { continue }
        $exePath  = [string]$p.ExecutablePath
        $cmdLine  = [string]$p.CommandLine
        $reasons  = [Collections.Generic.List[string]]::new()
        $renamed  = $false
        $origName = ''

        $isKnownProc = $baseName -match $procNameRegex
        $isPureMacro = Test-IsPureMacroName $baseName
        $hasCmdHit   = $cmdLine -and ($cmdLine -match $cmdScriptRegex)

        if ($hasCmdHit) {
            $reasons.Add('command line match')
            if ($baseName -match '^AutoHotkey' -and $cmdLine -match '(?i)"([A-Z]:\\[^"]+\.ahk)"|(?:^|\s)([A-Z]:\\[^\s"]+\.ahk)\b') {
                $scriptFile = "$($Matches[1])$($Matches[2])"
                if ($scriptFile -notmatch '(^[A-Z]:\\[^:]*:|\\\.\.\\)' -and (Test-Path -LiteralPath $scriptFile -PathType Leaf)) {
                    $f = Get-Item -LiteralPath $scriptFile -ErrorAction SilentlyContinue
                    if ($f -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        $check = Analyze-ScriptFile $f.FullName 'GENERIC'
                        $reasons.Add("$scriptFile · $($check.Detail)")
                    }
                }
            }
        }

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
            if ($reasons.Count -eq 0) { $reasons.Add('automation process') }
            $macroHits.Add([PSCustomObject]@{
                Name    = $p.Name
                Pid     = $p.ProcessId
                Started = $p.CreationDate
                Path    = $exePath
                IsScript = ($baseName -match '^AutoHotkey' -or $origName -match '^AutoHotkey')
                Reference = ($hasCmdHit -and !$isPureMacro -and !$renamed -and $baseName -notmatch '^(AutoHotkey|AutoIt3)')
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

    Write-Section '04' 'Processes'
    if ($limited) { Write-Row passive 'limited' 'Process names only · command lines unavailable' }
    if (!$procs) { return }

    if ($macroHits.Count -eq 0 -and $suiteGroups.Count -eq 0) {
        if ($limited) { Write-Row passive 'unknown' 'No matching process names' }
        else { Write-Clean 'no active macro or mouse suite processes' }
        return
    }

    foreach ($h in $macroHits) {
        $at=if (Test-ScanTime $h.Started) { $h.Started }
        $right = "pid $($h.Pid)"
        $subs  = [Collections.Generic.List[hashtable]]::new()
        $subs.Add(@{ Text = $h.Reasons; Token = 'AlertNote' })
        if ($h.Path -and ($AllMatches -or $h.Kind -ne 'ghub')) { $subs.Add(@{ Text = $h.Path; Token = 'Steel' }) }
        # Do not echo command lines during screen sharing.

        if ($h.Reference) {
            Write-Row passive 'reference' $h.Name $right -At $at -SubLines @('Argument only · execution unknown')
            $script:Stats.References++
            continue
        }
        if ($h.IsScript -and !$h.Renamed) {
            Write-Row review 'AHK' $h.Name $right -At $at -SubLines $subs.ToArray()

            continue
        }
        Write-Row -Severity 'high' -Tag $(if ($h.Renamed) { 'renamed' } else { 'macro' }) -Title $h.Name -Right $right -At $at -SubLines $subs.ToArray()

    }

    foreach ($suite in ($suiteGroups.Keys | Sort-Object)) {
        $list   = $suiteGroups[$suite]
        $newest = ($list | Where-Object { $_.CreationDate } | Sort-Object CreationDate -Descending | Select-Object -First 1).CreationDate
        $at=if (Test-ScanTime $newest) { $newest }
        $right  = '{0} proc{1}' -f $list.Count, $(if ($list.Count -eq 1) { '' } else { 's' })
        if ($at -and $list.Count -gt 1) { $right += ' · latest' }
        Write-Row -Severity 'passive' -Tag 'suite' -Title $suite -Right $right -At $at
    }
}

function Write-AdminNotice {
    Write-UiRaw '' -NewLine
    Write-Margin
    Write-UiToken ' LIMITED ' 'VerdictRv'
    $msg = 'Run PowerShell as Administrator for a full scan.'
    if ($script:UiWidth -ge $msg.Length+12) {
        Write-UiRaw '   '
        Write-UiToken $msg 'AlertNote' -NewLine
    } else {
        Write-UiRaw '' -NewLine
        Write-UiPair $msg '' 0 'AlertNote'
    }
}

function Invoke-ExecutionsAudit {
    param([bool]$IsAdmin, [DateTime]$SinceTime, [DateTime]$BootTime, [hashtable]$VolumeMap)

    Write-Section '01' 'Prefetch' 'execution history'
    if (!$IsAdmin) {
        Write-Row passive 'skipped' 'Run as Administrator to read Prefetch'
        return
    }
    $report = [MacroDetector.V10.NativeEngine]::ScanPrefetchDirectory(
        (Join-Path $env:SystemRoot 'Prefetch'), $AllExecutionKeywords, $MacroScriptExtensions
    )
    $script:Stats.PrefetchUnavailable = !$report -or $report.Error -or !$report.TotalScanned
    if ($script:Stats.PrefetchUnavailable) {
        $reason = if ($report.Error) { $report.Error } else { 'No Prefetch files available' }
        Write-Row passive 'skipped' $reason
        return
    }

    $timeline      = [Collections.Generic.List[PSCustomObject]]::new()

    $asOf = if ($script:WindowEnd) { $script:WindowEnd } else { [datetime]::Now }
    $incomplete = $report.Incomplete
    foreach ($e in $report.Entries) {

        if (($e.ExecutableName -match $IgnoredShellsRegex -or $e.ExecutableName -match $HelperNoiseRegex) -and !$e.ScriptReferences.Count) { continue }
        $times = @($e.RunTimes | Where-Object { $_ -ge $SinceTime -and $_ -le $asOf } | Sort-Object -Descending -Unique)

        $hasTime = $e.RunTimes.Count -gt 0
        if (!$hasTime -and $e.FileLastWrite -ge $SinceTime -and $e.FileLastWrite -le $asOf) { $times = @($e.FileLastWrite) }
        if ($e.RunTimes -gt $asOf) { $incomplete = $true }

        foreach ($at in $times) {
            $timeline.Add([pscustomobject]@{
                TimeFromHeader=$hasTime; File=$e.FileName
                Time=$at; Title=$e.ExecutableName; RunCount=$e.RunCount
                MatchedName=$e.MatchedByName; Refs=$e.ScriptReferences
                IsPureMacro=((Test-IsPureMacroName $e.ExecutableName) -or $e.ScriptReferences.Count)
            })
        }
    }

    $script:Stats.History = @($timeline | Where-Object { $_.TimeFromHeader -and $_.MatchedName }).Count

    $references = @($timeline | Where-Object { !$_.TimeFromHeader -or !$_.MatchedName } | Select-Object -ExpandProperty File -Unique)
    $script:Stats.References += $references.Count
    if ($incomplete) { Write-Row passive 'partial' 'Some records could not be used' }
    if (!$timeline.Count) {
        if (!$incomplete) { Write-Clean 'no matching Prefetch records' }
        return
    }

    $shownRef=@{}
    $firstExec = $true
    if (!$AllMatches -and $timeline.Count -gt 30) { Write-Row passive 'limit' 'Showing 30 events · use -AllMatches for all' }
    foreach ($item in ($timeline | Sort-Object Time -Descending | Select-Object -First $(if ($AllMatches) {[int]::MaxValue} else {30}))) {
        $inSess = $item.Time -ge $BootTime

        $unusual = (-not $item.MatchedName) -and ($item.Refs.Count -gt 0)
        $sev = if ($item.IsPureMacro) { 'review' } else { 'passive' }

        $title = "$($item.Title) (total x$($item.RunCount))"

        $subs = [Collections.Generic.List[hashtable]]::new()
        if (!$item.TimeFromHeader) { $subs.Add(@{Text='File modification time only · no run timestamp';Token='Sky'}) }
        if ($unusual) {
            $sev='passive'
            $title="$($item.Title) · file references only"
        }
        $showRefs=$item.Refs.Count -and !$shownRef[$item.File]
        if ($showRefs) {
            $shownRef[$item.File]=$true
            $subs.Add(@{Text='References apply to the PF file · script execution unknown';Token='Sky'})
        }
        if ($AllMatches) { $subs.Add(@{Text=$item.File;Token='Steel'}) }

        foreach ($rawRef in $item.Refs) {
            if (!$showRefs) { break }
            $dosRef = Convert-DevicePathToDrive -DevicePath $rawRef -VolumeMap $VolumeMap
            $exists = $dosRef -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $dosRef -PathType Leaf -ErrorAction SilentlyContinue)
            $hint = if ($exists) { 'file reference' } else { 'path unavailable' }
            $subs.Add(@{Text="$dosRef ($hint)"; Token='CoolMist'})

        }

        Write-Row -Severity $sev -Tag 'pf' -Title $title -At $item.Time -SubLines $subs.ToArray() -SpaceBefore:$firstExec -Highlight:($item.TimeFromHeader -and !$unusual -and $item.IsPureMacro -and $inSess)
        $firstExec = $false

    }
}

function Invoke-UsnJournalAudit {
    param([bool]$IsAdmin, [DateTime]$SinceTime, [DateTime]$BootTime, [array]$ConfigProfiles)

    Write-Section '05' 'USN Journal'
    $ntfsDrives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' -and $_.DriveFormat -eq 'NTFS' } | Sort-Object Name)
    if (!$ntfsDrives.Count) {
        Write-Row passive 'skipped' 'No fixed NTFS volume'
        return
    }
    $allEvents = [Collections.Generic.List[object]]::new()

    if (!$IsAdmin) {

        Write-Row passive 'skipped' 'Run as Administrator to read USN file changes'
        return
    }

    $watchedDirs = [Collections.Generic.List[string]]::new()
    foreach ($prof in $ConfigProfiles) {
        foreach ($p in $prof.Paths) { if (Test-Path -LiteralPath $p) { $watchedDirs.Add($p) } }
    }

    foreach ($drv in $ntfsDrives) {
        $letter = $drv.Name.Substring(0, 1)

        $rep = [MacroDetector.V10.NativeEngine]::ScanUsnJournal(
            $letter, $SinceTime, $watchedDirs.ToArray(),
            $MacroScriptExtensions, $PureMacroKeywords, $AllExecutionKeywords, $NoiseFolders
        )
        if (-not $rep.Success) {
            $script:Stats.Limits += "USN / $($rep.Drive)"
            Write-Row passive $rep.Drive $rep.Error

            continue
        }

        $script:Stats.Volumes++
        if ($rep.OldestRecordTime) {
            if ($rep.OldestRecordTime -gt $SinceTime) {
                $script:Stats.Limits += "USN $($rep.Drive) partial history"
                Write-Row passive 'coverage' "$($rep.Drive) first retained record" -At $rep.OldestRecordTime
            }
        } else {
            $script:Stats.Limits += "USN $($rep.Drive) · coverage unknown"
            Write-Row passive 'coverage' "$($rep.Drive) no retained timestamp"
        }

        foreach ($ev in $rep.Events) { if (Test-ScanTime $ev.LastTime) { $allEvents.Add($ev) } }
    }

    if ($script:Stats.Volumes -and !$allEvents.Count) {
        if ($script:Stats.Limits -like 'USN*') { Write-Row passive 'coverage' 'No matches in retained records' }
        else { Write-Clean 'no matching file changes' }
    }
    Write-UsnTimeline -Events $allEvents -BootTime $BootTime
}

function Write-UsnTimeline {
    param($Events, [datetime]$BootTime)
    $Events=@($Events | Where-Object { Test-ScanTime $_.LastTime })
    $script:Stats.Usn = $Events.Count
    if (!$Events.Count) { return }

    $sort = @(
        @{Expression={$_.LastTime.ToUniversalTime().Ticks};Descending=$true}
        @{Expression={$_.Drive};Descending=$false}
        @{Expression={$_.Sequence};Descending=$true}
        @{Expression={$_.FullPath};Descending=$false}
    )
    $sorted = @($Events | Sort-Object -Property $sort)
    foreach ($record in $sorted) {
        if ($record.MatchCategory) { Save-UsnChange $record }

    }
    if (!$AllMatches -and $script:Stats.Usn -gt 30) {
        Write-Row passive 'limit' 'More file changes available with -AllMatches'
    }
    $shown = 0
    $usnLabel = Get-UsnLabelWidth
    foreach ($ev in $sorted) {
        if (!$AllMatches -and $shown -ge 30) { break }
        $shown++

        $stamp = $ev.LastTime.ToString('dd.MM.yyyy HH:mm:ss',[cultureinfo]::InvariantCulture)

        $deleted = ($ev.CombinedReasons -band 0x200) -ne 0
        $wal = $ev.FileName -match '-(wal|shm)$'
        $mainDelete = $ev.MatchCategory -eq 'SuiteConfig' -and $deleted -and !$wal
        $high = $ev.FileName -notmatch '\.(ahk|au3)$' -and ($ev.IsMacroPrefetchDelete -or $mainDelete -or
            ($ev.MatchCategory -eq 'MacroBinary' -and ($deleted -or $ev.LastTime -ge $BootTime)))
        $severity = if ($high) {'high'} elseif ($deleted) {'review'} else {'passive'}
        $action = (Format-UsnReasons $ev.CombinedReasons) -replace '\+', ' + '
        $hint = Get-FileHint -FileName $ev.FileName -Category $ev.MatchCategory -IsDeleted:$deleted
        if ($ev.MatchCategory -eq 'VendorFile') { $hint = 'profile file' }
        if ($ev.IsMacroPrefetchDelete) { $hint = 'Prefetch file · matching software name' }
        if ($wal -and $deleted -and $ev.FileName -eq 'settings.db-wal') { $hint = 'G HUB WAL · possible cleanup' }
        $hint = $hint -replace ' deleted$','' -replace ' changed$',''
        $location = if ($ev.FullPath) { $ev.FullPath } else { $ev.FileName }
        if (!$ev.StillExists -and !$deleted) { $location += ' [gone]' }
        $tag = if ($ev.MatchCategory -in 'MacroPrefetchDeleted','PrefetchDeleted') { 'pf-del' } else { $action }
        $extra = @()
        if ($action.Length -gt 12 -and $tag -ne 'pf-del') {
            $tag = if ($deleted) { 'deleted' } elseif ($action -match 'renamed') { 'renamed' } else { 'changed' }
            $extra += $action
        }
        if ($ev.MatchCategory -in 'UnknownPath','MacroBinary' -or $ev.IsMacroPrefetchDelete -or ($wal -and $deleted)) {
            $extra += $hint
        }
        if ($ev.FullPath -and $ev.FileName -and $location.Length + $stamp.Length + [Math]::Max($usnLabel,$tag.Length+4) + 3 -gt $script:UiWidth) {
            $extra = @(@{Text=$location;Token='CoolMist'}) + $extra
            $location = $ev.FileName
        }
        $mark = $ev.MatchCategory -eq 'MacroScript' -and ($deleted -or $ev.LastTime -ge $BootTime)
        Write-Row -Severity $severity -Tag $tag -Title $location -At $ev.LastTime -Sequence $ev.Sequence -SubLines $extra -Highlight:$mark
    }
}

function Get-GHubKeyName([int]$Code) {
    if ($Code -ge 58 -and $Code -le 69) { return "F$($Code-57)" }
    if ($Code -ge 104 -and $Code -le 115) { return "F$($Code-91)" }
    if ($Code -ge 4 -and $Code -le 29) { return [string][char]($Code+61) }
    if ($Code -ge 30 -and $Code -le 38) { return [string]($Code-29) }
    $names=@{39='0';40='Enter';41='Esc';42='Backspace';43='Tab';44='Space';79='Right';80='Left';81='Down';82='Up'}
    if ($names.ContainsKey($Code)) { return $names[$Code] }
    return "key usage $Code"
}

function Get-GHubLayouts($Settings, [string]$DepotRoot) {
    $known = @{}
    foreach ($device in $Settings.'devices/known'.knownList) {
        if ($device.modelId) { $known[$device.modelId] = $device }
        if ($device.baseModelId) { $known[$device.baseModelId] = $device }
    }
    $slots = @{}
    if (!$known.Count -or !(Test-Path -LiteralPath $DepotRoot)) { return $slots }
    $depots = Get-ChildItem -LiteralPath $DepotRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object LastWriteTime -Descending
    foreach ($depot in $depots) {
        foreach ($dir in (Get-ChildItem -LiteralPath $depot.FullName -Directory -ErrorAction SilentlyContinue)) {
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $manifestPath = Join-Path $dir.FullName 'manifest.json'
            if (![IO.File]::Exists($manifestPath)) { continue }
            try {
                $manifest = Read-TextShared $manifestPath 1MB | ConvertFrom-Json -ErrorAction Stop
                $devices = @($manifest.devices | Where-Object { $_.modelId -and $known.ContainsKey($_.modelId) } |
                    ForEach-Object { $known[$_.modelId] } | Sort-Object baseModelId,type -Unique)
                if (!$devices.Count) { continue }
                $meta = Read-TextShared (Join-Path $dir.FullName 'metadata.json') 4MB | ConvertFrom-Json -ErrorAction Stop
                $defaults = $null
                $config = Join-Path $dir.FullName 'default_configurations.json'
                if ([IO.File]::Exists($config)) {
                    try { $defaults = Read-TextShared $config 4MB | ConvertFrom-Json -ErrorAction Stop } catch {}
                }
                $inputs = @{}
                foreach ($conf in $defaults.defaultConfigurations) {
                    if ($conf.header.type -ne 'InputConfiguration') { continue }
                    $groups = $conf.settings.layerMap.LAYER_BASE.localSettings.assignments
                    foreach ($prop in $groups.PSObject.Properties) {
                        $group = $prop.Value
                        if ($group.category -notin 'G_KEY','MOUSE_BUTTON') { continue }
                        foreach ($part in $group.inputAssignments.PSObject.Properties) {
                            $inputDef = $part.Value
                            $factory = $inputDef.modifierAssignments.'0'.eventAssignments.'1'.macroId
                            if ($factory -match '^0f82f693-5b78-4cf5-867e-(01|02)([0-9a-f]{2})00000000$') {
                                $inputs["$($group.category)/$($inputDef.inputId)"] = @{Page=$Matches[1];Code=[Convert]::ToInt32($Matches[2],16)}
                            }
                        }
                    }
                }
                $models = @($devices | ForEach-Object { if ($_.baseModelId) { $_.baseModelId } else { $_.modelId } } | Sort-Object -Unique)
                $model = (($models -join '/').ToUpperInvariant() -replace '_',' ')
                $types = @($devices.type | Sort-Object -Unique)
                $kind = if ($types.Count -eq 1) { [string]$types[0] } else { 'DEVICE' }
                foreach ($image in $meta.images) {
                    foreach ($entry in $image.assignments) {
                        $slot = [string]$entry.slotId
                        if (!$slot -or $slots.ContainsKey($slot)) { continue }
                        $button = "unresolved key"
                        if ($slot -match '_g(\d+)_m\d+$') {
                            $index = $Matches[1]
                            $button = "unresolved key G$index"
                            if ($kind -eq 'KEYBOARD') {
                                $factory = $inputs["G_KEY/$index"]
                                # Cross-check the key against the keyboard layout, not the macro output.
                                $layoutCode = $null
                                foreach ($zone in $image.zones) {
                                    if ($zone.id -ne 'PERKEY_KEYBOARD' -or !$entry.marker) { continue }
                                    foreach ($key in $zone.components) {
                                        foreach ($shape in $key.renderings) {
                                            $r = $shape.rect
                                            if ($r -and $entry.marker.x -ge $r.x -and $entry.marker.x -lt ($r.x+$r.width) -and
                                                $entry.marker.y -ge ($r.y-10) -and $entry.marker.y -lt ($r.y+$r.height)) {
                                                $layoutCode = [int]$key.id
                                            }
                                        }
                                    }
                                }
                                if ($factory.Page -eq '01' -and $factory.Code -eq $layoutCode) { $button = Get-GHubKeyName $layoutCode }
                            } elseif ($kind -eq 'MOUSE') {
                                $factory = $inputs["MOUSE_BUTTON/$index"]
                                if ($factory.Page -eq '02') {
                                    $button = switch ($factory.Code) {
                                        1 {'Left button'} 2 {'Right button'} 3 {'Middle button'}
                                        4 {'Button 4 (Back)'} 5 {'Button 5 (Forward)'} default { "unresolved key G$index" }
                                    }
                                }
                            }
                        }
                        $slots[$slot] = "$kind · $model · $button"
                    }
                }
            } catch { continue }
        }
    }
    return $slots
}

function Get-GHubAssignments($Settings, [string]$DepotRoot) {
    $cards = @($Settings.cards.cards | Where-Object {
        $_.id -and !$_.readOnly -and $_.macro -and
        ($_.macro.type -in 'SEQUENCE','NO_REPEAT','TOGGLE','REPEAT_WHILE_HOLDING' -or $_.macro.sequence)
    })
    if (!$cards.Count) { return }
    $layouts = Get-GHubLayouts $Settings $DepotRoot
    $apps=@{}
    foreach ($app in $Settings.applications.applications) {
        if ($app.applicationId) { $apps[$app.applicationId] = [string]$app.name }
    }
    $bindings=@{}
    foreach ($profile in $Settings.profiles.profiles) {
        $appName = $apps[[string]$profile.applicationId]
        if ($appName -eq 'APPLICATION_NAME_DESKTOP') { $appName='Desktop' }
        $profileName = if ($profile.name -eq 'PROFILE_NAME_DEFAULT') { 'Default' } else { $profile.name }
        $context = (@($appName,$profileName) | Where-Object { $_ }) -join ' / '
        if (!$context) { $context='unnamed profile' }
        foreach ($assignment in $profile.assignments) {
            if (!$assignment.cardId) { continue }
            $slot = [string]$assignment.slotId
            $base = $slot -replace '_shifted$',''
            $target = $layouts[$base]
            $mapped = $target -and $target -notmatch 'unresolved|^DEVICE\b|key usage '
            if (!$target) {
                $target='unresolved device or key'
                foreach ($dev in $Settings.'devices/known'.knownList) {
                    if ($dev.baseModelId -and $base.StartsWith($dev.baseModelId+'_',[StringComparison]::OrdinalIgnoreCase)) {
                        $target="$($dev.type) · $($dev.baseModelId) · unresolved key"
                        break
                    }
                }
            }
            if ($slot -match '_shifted$') { $target += ' · G-Shift' }
            $disabled = ([string]$assignment.disabled -in '1','true' -or [string]$assignment.enabled -in '0','false' -or
                         [string]$profile.disabled -in '1','true' -or [string]$profile.enabled -in '0','false')
            $state = if ($disabled) {'DISABLED'} elseif (!$mapped) {'UNRESOLVED'} else {'BOUND'}
            if ($disabled) { $target += ' · disabled' }
            $saved = "$context · $slot"
            if ($null -ne $profile.activeForApplication) {
                $saved += $(if ([string]$profile.activeForApplication -in '1','true') { ' · selected for app' } else { ' · not selected for app' })
            }
            if (!$bindings.ContainsKey($assignment.cardId)) { $bindings[$assignment.cardId]=@() }
            $bindings[$assignment.cardId] += [pscustomobject]@{State=$state;Target=$target;Context=$saved}
        }
    }
    foreach ($card in $cards) {
        $actions = @()
        $steps = [Collections.Generic.List[string]]::new()
        $keys = @()
        $delays = @()
        $sequence = $card.macro.sequence
        foreach ($phase in 'pressSequence','heldSequence','releaseSequence','simpleSequence','toggleSequence') {
            foreach ($component in $sequence.$phase.components) {
                if ($component.keyboard) {
                    $keyName = if ($component.keyboard.displayName) { $component.keyboard.displayName }
                               elseif ($component.keyboard.hidUsage -match '^\d{1,4}$') { Get-GHubKeyName ([int]$component.keyboard.hidUsage) }
                               else { '?' }
                    $press = if ($null -eq $component.keyboard.isDown) { ' ?' } elseif ($component.keyboard.isDown) { ' down' } else { ' up' }
                    $steps.Add("$keyName$press")
                    $actions += 'keyboard'
                    $keys += $keyName
                }
                if ($component.mouse -or $component.mouseButton) {
                    $actions += 'mouse'
                    $button = if ($component.mouse.button) {$component.mouse.button} elseif ($component.mouseButton.button) {$component.mouseButton.button} else {'?'}
                    $steps.Add("mouse $button")
                }
                if ($null -ne $component.delay.durationMs) { $delays += $component.delay.durationMs }
            }
        }
        $output = ($actions | Select-Object -Unique) -join ' + '
        if (!$output) { $output='unresolved actions' }
        if ($keys) { $output += ' · ' + (($keys | Select-Object -Unique) -join ' / ') }
        $mode = [string]$card.macro.type
        if ($sequence.useRepeatActions) { $mode += ' · repeat' }
        if ($sequence.useDefaultDelay -and $null -ne $sequence.defaultDelay) { $mode += " · $($sequence.defaultDelay) ms default" }
        elseif ($delays) { $mode += " · $(($delays | Measure-Object -Minimum).Minimum) ms min" }
        $lines = @()
        $links = @($bindings[$card.id] | Where-Object { $_ })
        $bound = @($links | Where-Object State -eq 'BOUND')
        $state = if ($bound.Count) { 'BOUND' } elseif ($links.State -contains 'UNRESOLVED') { 'UNRESOLVED' }
                 elseif ($links.Count) { 'DISABLED' } else { 'UNASSIGNED' }
        if ($links.Count) {
            foreach ($link in $links) {
                $lines += "Trigger   $($link.Target)"
                $lines += "Profile   $($link.Context)"
            }
        }
        else { $lines += 'Trigger   No assignment found in saved profiles' }
        $lines += "Output    $output"
        $lines += "Mode      $mode"
        if ($AllMatches -and $steps.Count) {
            $lines += "Actions   $($steps -join ' / ')"
            if ($steps -match ' \?') { $lines += '? = direction or button not recorded' }
        }
        [pscustomobject]@{Name=$card.name; Id=$card.id; Lines=$lines; State=$state; Links=$links; Bound=($bound.Count -gt 0)}
    }
}

function Read-GHubAssignments([string]$Path) {
    $json = [MacroDetector.GHubData]::Read($Path)
    $settings = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    if ($null -eq $settings.cards.cards -or $null -eq $settings.profiles.profiles) { throw 'Unsupported G HUB settings layout' }
    Get-GHubAssignments $settings (Join-Path $env:ProgramData 'LGHUB\depots')
}

function Get-CanonicalValue($Value) {
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [array]) {
        $items = foreach ($v in $Value) { Get-CanonicalValue $v }
        return '['+($items -join ',')+']'
    }
    if ($Value -is [pscustomobject]) {
        $items = foreach ($p in ($Value.PSObject.Properties | Sort-Object Name)) {
            (ConvertTo-Json $p.Name -Compress)+':'+(Get-CanonicalValue $p.Value)
        }
        return '{'+($items -join ',')+'}'
    }
    return ConvertTo-Json -InputObject $Value -Compress
}

function Parse-LghubMacros([string]$Text,[switch]$Records) {
    $result=@{}
    $data=ConvertFrom-Json -InputObject $Text -ErrorAction Stop
    if ($data.cards -and $null -ne $data.cards.cards) { $cards=$data.cards.cards }
    elseif ($Records) { throw 'Unknown G HUB layout' }
    else { $cards=$data }
    foreach ($card in $cards) {
        if ($card.readOnly -or !$card.macro -or !$card.name) { continue }
        $typeLabel = switch ($card.macro.type) {
            'REPEAT_WHILE_HOLDING' { 'hold-repeat' }
            'TOGGLE' { 'toggle' }
            'NO_REPEAT' { 'single-run' }
            'SEQUENCE' { 'sequence' }
            default { if ($card.macro.sequence) { 'sequence' } }
        }
        if (!$typeLabel) { continue }
        $key = if ($card.id) { "id/$($card.id)" } else { [string]$card.name }
        $base=$key; $i=1
        while ($result.ContainsKey($key)) { $i++; $key="$base#$i" }
        $traits = [Collections.Generic.List[string]]::new()
        $ctx=ConvertTo-Json -InputObject $card.macro -Compress -Depth 80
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
        $spec = $traits -join ', '
        if ($Records) {
            $result[$key]=@{Name=[string]$card.name; Spec=$spec; Signature=(Get-CanonicalValue $card.macro); Stable=[bool]$card.id}
        } else { $result[$key]=$spec }
    }
    return $result
}

function Analyze-ScriptFile([string]$Path, [string]$ProfileType) {
    $ext = [IO.Path]::GetExtension($Path).ToUpperInvariant()
    if ($ext -in @('.MGN','.AMC','.BWP','.REC','.REWASD','.MCR','.PMC','.TKM','.MG','.RMS','.MMMAC','.PR0','.CUEPROFILE','.MACRO','.XMBCS','.XMBS')) {
        return @{ HasMacro = $false; Candidate = $true; Detail = "$ext file · extension only" }
    }

    $txt = Read-TextShared -Path $Path -MaxBytes 4194304
    if ($null -eq $txt) { return @{ HasMacro = $false; Detail = 'unreadable' } }
    try {
        if ([IO.FileInfo]::new($Path).Length -gt 4MB -and $ProfileType -ne 'STEELSERIES') {
            if ($script:Stats.Limits -notcontains 'Large configs') { $script:Stats.Limits += 'Large configs' }
        }
    } catch { $script:ConfigSkips++ }
    if ($txt.Length -eq 0) { return @{ HasMacro = $false; Detail = '' } }

    if ($ext -eq '.AHK' -or $ext -eq '.AU3') {
        # Treat quoted arguments as text except for input commands. Check loop scope, not file-wide coincidence.
        $txt = $txt -replace '(?ms)^[ \t]*/\*.*?^[ \t]*\*/','' -replace '(?ims)^[ \t]*#(?:cs|comments-start)\b.*?^[ \t]*#(?:ce|comments-end)\b',''
        $clean = [Collections.Generic.List[string]]::new()
        $depth=0; $pending=$false; $loops=@(); $linked=$false; $hasClick=$false
        $autoIt=$false
        foreach ($raw in ($txt -split '\r?\n')) {
            $line = ($raw -replace '(?i)\b(Send(?:Input|Event|Play|Raw)?|ControlSend)\b[ \t,(]*["''][^"''\r\n]*\{(?:Click|LButton|RButton)\b[^"''\r\n]*["'']',' SendMouseAction ' -replace '(?i)\bDllCall\s*\(\s*["''](?:user32\\)?mouse_event["'']',' MouseEventCall ' -replace '"(?:`.|""|[^"])*"|''(?:`.|''''|[^''])*''',' ' -replace '(?:^|\s);.*$','').Trim()
            if (!$line) { continue }
            $clean.Add($line)
            $cmd = ($line -replace '^.*?::','').Trim()
            if ($cmd -match '^\s*(WEnd|Next|Until)\b') { $autoIt=$false }
            while ($cmd.StartsWith('}')) { $depth=[math]::Max(0,$depth-1); $cmd=$cmd.Substring(1).Trim() }
            $loops=@($loops | Where-Object { $_ -le $depth })
            $repeat=($cmd -match '^(?:Loop|While|For|Do)\b')
            if ($repeat -and $ext -eq '.AU3') { $autoIt=$true }
            $timer=($cmd -match '^SetTimer\b[,\s(]+(?:Click|MouseClick|SendMouseAction)\b')
            $click=($timer -or $cmd -match '(?:^|[{=>]\s*|\bThen\s+)(?:Click|MouseClick|MouseDown|MouseEventCall|SendMouseAction)\b|\bSend(?:Input|Event|Play)?[,\s(]+\{(?:Click|LButton|RButton)\b')
            if ($click) {
                $hasClick=$true
                if ($autoIt -or $timer -or $pending -or $loops.Count -or ($repeat -and $cmd.Contains('{'))) { $linked=$true }
            }
            $scope=$pending -or $repeat
            $pending=$repeat -and !$cmd.Contains('{')
            $braces=$cmd -replace '\{(?:Click|LButton|RButton)\b[^}]*\}',''
            foreach ($brace in [regex]::Matches($braces,'[{}]')) {
                if ($brace.Value -eq '{') { $depth++; if ($scope) { $loops+=$depth; $scope=$false } }
                else { $depth=[math]::Max(0,$depth-1); $loops=@($loops | Where-Object {$_ -le $depth}) }
            }
        }
        $txt = $clean -join "`n"
        $hasLoop   = $txt -match '(?i)\b(Loop|While|SetTimer|For|Do)\b'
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
        if ($parts.Count -eq 0) { return @{ HasMacro = $false; Detail = 'no matching commands' } }
        $kind = if ($linked) { 'click and loop markers' } elseif ($hasClick -or $hasLoop) { 'automation script' } else { 'hotkey script' }
        return @{ HasMacro = $linked; Detail = "$kind ($($parts -join ', '))" }
    }

    if ($ext -in '.INI','.CFG','.LUA') {
        $txt = $txt -replace '(?ms)--\[\[.*?\]\]|/\*.*?\*/','' -replace '(?m)(?:^|[ \t]+)(?:;|#|//|--)[^\r\n]*',''
    }
    if ($ext -in '.XML','.CUECFG') { $txt = $txt -replace '(?s)<!--.*?-->','' }
    if ($ProfileType -eq 'ATTACKSHARK'  -and $ext -eq '.DATA') {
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
                        if ($evCount -gt 0 -and $evCount -le 46) {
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
                } catch { $script:ConfigSkips++ }
                $desc = if ($parsed.Count -gt 0) { 'Attack Shark macro: ' + (($parsed | Select-Object -First 6) -join ', ') }
                        else { "macro.data ($($fi.Length) bytes) · no recognized events" }
                return @{ HasMacro = ($parsed.Count -gt 0); Candidate=($parsed.Count -eq 0); Detail = $desc }
            }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'XMBC' -and $ext -eq '.XML') {
        if ($txt -match '(?i)<SimulatedKeys\b[^>]*>\s*[^<\s]|<(?:AutoRepeat|Toggle|Method)>\s*(?:true|[1-9]\d*)\s*<') {
            return @{ HasMacro = $true; Detail = 'simulated keystrokes / auto-repeat configured' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'RAZER' -and ($ext -in @('.XML', '.JSON', '.DB'))) {
        if ($txt -match '(?i)<MacroEvent\b(?!\s*/>)(?![^>]*>\s*</MacroEvent>)|"MacroEvents"\s*:\s*\[\s*[^\s\]]') {
            return @{ HasMacro = $true; Detail = 'Razer Synapse macro actions found' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'ICUE' -and ($ext -in @('.DB', '.JSON', '.CUECFG', '.XML'))) {
        if ($txt -match '(?i)"macroEvents"\s*:\s*\[\s*[^\s\]]|<MacroAction\b(?!\s*/>)(?![^>]*>\s*</MacroAction>)') {
            return @{ HasMacro = $true; Detail = 'Corsair iCUE macro actions found' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ProfileType -eq 'STEELSERIES' -and $ext -eq '.DB') {
        $ol = [MacroDetector.V10.NativeEngine]::ReadSqliteWithWal($Path)
        if (!$ol.Success) { $script:ConfigSkips++ }
        if ($ol.Success -and $ol.EffectiveText -match '(?i)"macro"\s*:\s*\{\s*"[^"]+"\s*:|"macro_events"\s*:\s*\[\s*[^\s\]]') {
            return @{ HasMacro = $false; Candidate = $true; Detail = 'SteelSeries GG macro markers in database · verify in app' }
        }
        return @{ HasMacro = $false; Detail = '' }
    }

    if ($ext -in @('.JSON', '.XML', '.INI', '.CFG', '.LUA')) {
        if ($txt -match '(?i)"macros"\s*:\s*\[\s*\{|<Macro\b[^>]*Name=|(?:RepeatWhileHolding|AutoClick)["'']?\s*[:=>]\s*["'']?(?:true|1|on)\b|MacroDelay["'']?\s*[:=>]\s*["'']?[1-9]\d*') {
            return @{ HasMacro = $true; Detail = 'macro settings in config' }
        }
    }

    return @{ HasMacro = $false; Detail = '' }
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
    $out = [pscustomobject]@{Success=$false;Macros=[Collections.Generic.List[object]]::new()}
    try {
        $walPath="$DbPath-wal"
        $fi=Get-Item -LiteralPath $DbPath -ErrorAction Stop
        if (!(Test-Path -LiteralPath $walPath)) { $out.Success=$true; return $out }
        $wf=Get-Item -LiteralPath $walPath -ErrorAction Stop
        if (!$wf.Length) { $out.Success=$true; return $out }
        if ($fi.Length -gt 32MB -or $wf.Length -gt 32MB) { throw 'Size limit' }
        $db=Read-BytesShared $DbPath
        $wal=Read-BytesShared $walPath
        if ($db.Length -ne $fi.Length -or $wal.Length -ne $wf.Length -or $db.Length -lt 100) { throw 'Incomplete file' }
        $size=256*[int]$db[16]+$db[17]
        if ($size -eq 1) { $size=65536 }
        $limit=[MacroDetector.V10.NativeEngine]::ValidEnd($wal,$size)
        if (!$limit -or $db.Length % $size) { throw 'Invalid WAL header' }
        if ($limit -lt $wal.Length) {
            $stale = $limit+16 -le $wal.Length -and
                [BitConverter]::ToInt64($wal,$limit+8) -ne [BitConverter]::ToInt64($wal,16)
            if (!$stale) { $script:Stats.Limits += 'G HUB history incomplete' }
        }
        $tracked=@{}; $previous=@{}; $snapCount=0
        foreach ($image in [MacroDetector.GHubData]::Snapshots($db,$wal,$size,$limit)) {
            $snapCount++
            try { $now=Parse-LghubMacros ([MacroDetector.GHubData]::ReadSnapshot($image)) -Records }
            catch {
                if ($snapCount -eq 1) { $script:Stats.Limits += 'G HUB base snapshot'; continue }
                throw
            }
            foreach ($key in $now.Keys) {
                $c=$now[$key]
                $edited=$false
                if ($tracked.ContainsKey($key)) { $edited=$tracked[$key].Edited }
                if ($previous.ContainsKey($key) -and $c.Stable -and
                    ($previous[$key].Signature -cne $c.Signature -or $previous[$key].Name -cne $c.Name)) { $edited=$true }
                $tracked[$key]=[pscustomobject]@{Key=$key;Name=$c.Name;Spec=$c.Spec;Edited=$edited;Removed=$false;Active=$true;Duplicate=$false}
            }
            foreach ($key in $previous.Keys) {
                if (!$now.ContainsKey($key)) {
                    $tracked[$key].Active=$false
                    $tracked[$key].Removed=$previous[$key].Stable
                }
            }
            $previous=$now
        }
        if ((Get-Item -LiteralPath $DbPath -ErrorAction Stop).LastWriteTimeUtc -ne $fi.LastWriteTimeUtc -or
            (Get-Item -LiteralPath $walPath -ErrorAction Stop).LastWriteTimeUtc -ne $wf.LastWriteTimeUtc) { throw 'Changed during read' }
        if ($snapCount -gt 1) {
            foreach ($group in ($tracked.Values | Group-Object Name)) {
                foreach ($c in $group.Group) { $c.Duplicate=($group.Count -gt 1); $out.Macros.Add($c) }
            }
        }
        $out.Success=$true
    } catch { $script:Stats.Limits += 'G HUB WAL incomplete' }
    return $out
}

function Get-ScanFiles([string]$Root,[switch]$Vendor) {
    $q=[Collections.Generic.Queue[string]]::new()
    $q.Enqueue($Root)
    while ($q.Count) {
        $dir=$q.Dequeue()
        try {
            $info=Get-Item -LiteralPath $dir -Force -ErrorAction Stop
            if ($info.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) { $script:ConfigSkips++; continue }
            foreach ($file in $info.EnumerateFileSystemInfos()) {
                if ($file.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) {
                    $script:Excluded++; continue
                }
                if ($file -is [IO.DirectoryInfo]) {
                    $q.Enqueue($file.FullName)
                } elseif ($Vendor -or $file.Extension -in $MacroScriptExtensions -or $file.Extension -in '.exe','.zip','.rar','.7z','.lnk') { $file }
            }
        } catch { $script:ConfigSkips++ }
    }
}

function Invoke-ConfigAndScriptAudit {
    param([DateTime]$SinceTime, [DateTime]$BootTime, [array]$ConfigProfiles)

    $findings      = [Collections.Generic.List[PSCustomObject]]::new()
    $sessionCutoff = if ($SinceTime -gt $BootTime) { $SinceTime } else { $BootTime }

    $script:ConfigSkips = 0
    $script:Excluded = 0
    $lghubDb  = "$env:LOCALAPPDATA\LGHUB\settings.db"
    $lghubExe = "$env:ProgramFiles\LGHUB\lghub.exe"
    $lghubInstalled = (Test-Path -LiteralPath $lghubExe) -or ($null -ne (Get-Process -Name 'lghub*' -ErrorAction SilentlyContinue))
    if (Test-Path -LiteralPath $lghubDb) {
        $dbItem  = Get-Item -LiteralPath $lghubDb -ErrorAction SilentlyContinue
        $exeItem = if (Test-Path -LiteralPath $lghubExe) { Get-Item -LiteralPath $lghubExe -ErrorAction SilentlyContinue } else { $null }
        if ($dbItem -and $dbItem.CreationTime -ge $sessionCutoff -and (-not $exeItem -or $exeItem.CreationTime -lt $BootTime.AddHours(-1))) {
            $findings.Add([PSCustomObject]@{
                Kind     = 'candidate'
                Suite    = 'Logitech G HUB'
                Title    = 'settings.db (created)'
                Spec     = ''
                Note     = 'database created during scan window · check installation time'
                Path     = $lghubDb
                Modified = $dbItem.CreationTime
                IsRecent = $true
            })
        }
        $resolved = $false
        $savedNames = @{}
        try {
            $saved = @(Read-GHubAssignments $lghubDb)
            foreach ($card in $saved) {
                $savedNames["id/$($card.Id)"] = $true
                $findings.Add([pscustomobject]@{
                    Kind = 'ghub'; Suite = 'Logitech G HUB'
                    Title = ('"' + $card.Name + '"')
                    Spec = ''; Note = ''; Details = $card.Lines
                    Bound = $card.Bound; State=$card.State; Links=$card.Links
                    Path = $lghubDb; Modified = $null; IsRecent = $false
                })
            }
            $resolved = $true
        } catch { $script:ConfigSkips++ }
        # WAL frames carry no trustworthy wall-clock time. Only compare them in all-history mode.
        if (!$script:Windowed) {
            $tl = Get-LghubWalTimeline $lghubDb
            if (!$tl.Success) { $script:ConfigSkips++ }
            Save-GHubChanges $tl $savedNames $resolved $SinceTime
            if ($tl.Success) {
                foreach ($m in $tl.Macros) {
                    if ($savedNames.ContainsKey($m.Key)) { continue }
                    if ($m.Active) {
                        $findings.Add([PSCustomObject]@{
                            Kind     = 'candidate'
                            Suite    = 'Logitech G HUB'
                            Title    = "`"$($m.Name)`""
                            Spec     = $m.Spec
                            Note     = if ($resolved) { 'Snapshot only · absent from current macro list' } else { 'Snapshot only · assignment data unavailable' }
                            Path     = $lghubDb
                            Modified = $null
                            IsRecent = $false
                        })
                    } else {
                        $note = 'Missing from later WAL snapshot · time unknown'
                        $findings.Add([PSCustomObject]@{
                            Kind     = 'candidate'
                            Suite    = 'Logitech G HUB'
                            Title    = "`"$($m.Name)`""
                            Spec     = $m.Spec
                            Note     = $note
                            Path     = "$lghubDb-wal"
                            Modified = $null
                            IsRecent = $false
                        })
                    }
                }
            }
        }
    } elseif ($lghubInstalled) {
        $findings.Add([PSCustomObject]@{
            Kind     = 'candidate'
            Suite    = 'Logitech G HUB'
            Title    = 'settings.db (missing)'
            Spec     = ''
            Note     = 'No settings.db at the expected location'
            Path     = $lghubDb
            Modified = $null
            IsRecent = $false
        })
    }

    # Keep one finding per path across overlapping roots. Prefer a vendor's
    # interpretation when a profile is also under Documents or Desktop.
    $reportedFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($prof in $ConfigProfiles) {
        if ($prof.Type -eq 'LGHUB') { continue }
        $existingRoots = @($prof.Paths | Where-Object {
            try { Test-Path -LiteralPath $_ -ErrorAction Stop } catch { $script:ConfigSkips++; $false }
        })
        if ($existingRoots.Count -eq 0) { continue }

        foreach ($root in $existingRoots) {
            foreach ($f in (Get-ScanFiles $root -Vendor)) {
                if (!(Test-ScanTime $f.LastWriteTime)) { continue }
                if ($reportedFiles.Contains($f.FullName)) { continue }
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
                    [void]$reportedFiles.Add($f.FullName)
                    $findings.Add([PSCustomObject]@{
                        Kind     = 'candidate'
                        Suite    = 'Attack Shark'
                        Title    = 'macro.data (0 B)'
                        Spec     = ''
                        Note     = 'empty file · previous content unknown'
                        Path     = $f.FullName
                        Modified = $f.LastWriteTime
                        IsRecent = $true
                    })
                    continue
                }

                if ($prof.Type -eq 'BLOODY' -and $upFull.Contains('\GUNLIB\') -and -not $inSession) { continue }

                if ($check.Detail -eq 'unreadable') { $script:ConfigSkips++ }
                if ($check.HasMacro -or $check.Candidate -or $inSession -or $ext -in @('.AHK','.AU3')) {
                    [void]$reportedFiles.Add($f.FullName)
                    $findings.Add([PSCustomObject]@{
                        Kind     = if ($check.Candidate -or (!$check.HasMacro -and $ext -in @('.AHK','.AU3'))) { 'candidate' } elseif ($check.HasMacro) { 'active-macro' } else { 'recent-edit' }
                        Suite    = $prof.Name
                        Title    = $f.Name
                        Spec     = ''
                        Note     = if ($check.Detail) { $check.Detail } elseif ($ext -in @('.AHK','.AU3')) { 'script only, inspect manually' } else { 'config modified in scan window' }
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

    foreach ($dir in $userScanRoots) {
        $files = @(Get-ScanFiles $dir)
        foreach ($f in $files) {
            if (!(Test-ScanTime $f.LastWriteTime)) { continue }
            if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$reportedFiles.Add($f.FullName)) { continue }
            $ext    = $f.Extension.ToUpperInvariant()
            $upName = $f.Name.ToUpperInvariant()
            $isMacroExt = $MacroScriptExtensions -contains $ext
            $isClickExe = ($ext -in @('.EXE', '.ZIP', '.RAR', '.7Z', '.LNK')) -and (Test-IsPureMacroName $upName)
            if ($isMacroExt -or $isClickExe) {
                $analysis = if ($isMacroExt) { Analyze-ScriptFile -Path $f.FullName -ProfileType 'GENERIC' } else { $null }
                if ($analysis.Detail -eq 'unreadable') { $script:ConfigSkips++ }
                $detail = if ($isMacroExt) { $analysis.Detail } else { 'name match only' }
                $findings.Add([PSCustomObject]@{
                    Kind     = if ($analysis.HasMacro -and $ext -in @('.AHK','.AU3')) { 'active-macro' } else { 'candidate' }
                    Suite    = 'Standalone'
                    Title    = $f.Name
                    Spec     = ''
                    Note     = if ($detail) { $detail } else { 'extension only, inspect file manually' }
                    Path     = $f.FullName
                    Modified = $f.LastWriteTime
                    IsRecent = ($f.LastWriteTime -ge $sessionCutoff)
                })
            }
        }
    }

    Add-VendorFiles $findings
    # Apply the same window before counts, summaries and display limits.
    $findings = @($findings | Where-Object {
        if ($_.Modified) { Test-ScanTime $_.Modified }
        else { !$script:Windowed -or $_.Kind -eq 'ghub' -or $_.Title -eq 'settings.db (missing)' }
    } | Sort-Object @{Expression={if ($_.Modified) {$_.Modified.ToUniversalTime().Ticks} else {[long]::MinValue}};Descending=$true},Title,Path)
    foreach ($item in $findings) {
        if ($item.Kind -eq 'ghub') {
            $script:Stats.GHub++
            if ($item.State -eq 'UNASSIGNED') {
                $script:Stats.Assignments += @{State='UNASSIGNED';Text="$($item.Title) · no saved trigger"}
            }
            foreach ($link in $item.Links) {
                $text="$($item.Title) · $($link.Target) · $($link.Context)"
                if ($link.State -eq 'BOUND') { $script:Stats.Bound.Add($text) }
                else { $script:Stats.Assignments += @{State=$link.State;Text=$text} }
            }
        } elseif ($item.Kind -ne 'context') {
            $script:Stats.Files++
            if ($item.Kind -eq 'active-macro') { $script:Stats.Checks += 'Macro settings' }
        }
    }
    Write-Section '06' 'Configs & scripts'
    if ($script:ConfigSkips) { Write-Row passive 'skipped' "$script:ConfigSkips unreadable, unsupported or linked items" }
    if ($script:Excluded) { Write-Verbose ('Linked or offline items skipped: ' + $script:Excluded) }

    $datedCount=@($findings | Where-Object Modified).Count
    if (!$AllMatches -and $datedCount -gt 25) { Write-Row passive 'limit' 'Showing 25 newest events · use -AllMatches for all' }

    if ($findings.Count -eq 0) {
        if ($script:ConfigSkips -or $script:Excluded) { Write-Row passive 'unknown' 'No matches in readable configs' }
        else { Write-Clean 'no matching saved macros or scripts' }
        return
    }

    $shown=0
    foreach ($h in $findings) {
        if ($h.Modified -and !$AllMatches -and $shown -ge 25) { continue }
        if ($h.Modified) { $shown++ }
        $historical = !$h.Modified -and $h.Kind -ne 'ghub' -and $h.Title -ne 'settings.db (missing)'
        $isHigh = ($h.Kind -in @('deleted-macro', 'cleared-macro', 'active-macro')) -and $h.IsRecent
        $tag    = switch ($h.Kind) {
            'candidate' { 'check' }
            'context' { 'window' }
            'log' { 'log' }
            'deleted-macro' { 'deleted' }
            'cleared-macro' { 'cleared' }
            'recent-edit'   { 'edited'  }
            default         { 'macro'   }
        }

        $headline = if ($h.Kind -eq 'ghub') { "$($h.Title)   ·   $($h.Suite)" } else { "$($h.Suite) · $($h.Title)" }
        $tsStr = ''

        $subs = [Collections.Generic.List[hashtable]]::new()
        foreach ($detail in $h.Details) {
            $token = if ($detail -like 'Trigger *') { 'SnowBold' } else { 'CoolMist' }
            $subs.Add(@{Text=$detail; Token=$token})
        }
        if ($h.Spec) { $subs.Add(@{ Text = $h.Spec; Token = $(if ($isHigh) { 'AlertNote' } else { 'Sky' }) }) }
        $noteTok = if ($isHigh -and $h.Kind -in @('deleted-macro', 'cleared-macro') -and -not $h.Spec) { 'AlertNote' } else { 'CoolMist' }
        if ($h.Note) { $subs.Add(@{ Text = $h.Note; Token = $noteTok }) }
        if ($h.Path -and ($AllMatches -or $h.Kind -ne 'ghub')) { $subs.Add(@{ Text = $h.Path; Token = 'Steel' }) }

        $badgeStyle = ''
        if ($h.Kind -eq 'ghub') {
            $tsStr=" $($h.State) "
            $badgeStyle='Badge'
        }
        Write-Row -Severity $(if ($h.Kind -eq 'context') { 'passive' } elseif ($isHigh) { 'high' } else { 'review' }) -At $h.Modified -Undated:$historical -Tag $tag -Title $headline -Right $tsStr -RightToken $badgeStyle -SubLines $subs.ToArray()

    }
}

function Main {
    Initialize-ConsoleTheme

    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (!$isAdmin) { Write-AdminNotice }
    $inInstanceOnly = Read-InstanceMode

    $bootTime = try {
        (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {
        (Get-Date).AddMilliseconds(-[double][MacroDetector.V10.SessionClock]::GetTickCount64())
    }

    $sinceTime = if ($SinceMinutes -gt 0) {
        (Get-Date).AddMinutes(-$SinceMinutes)
    } elseif ($inInstanceOnly) {
        $bootTime
    } else {

        [DateTime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Local)
    }

    $script:StartInfo = Get-StartInfo
    $script:Windowed = [bool]($inInstanceOnly -or $SinceMinutes)
    $script:WindowEnd = Get-Date
    $script:WindowStart = $sinceTime
    if ($inInstanceOnly -and !$SinceMinutes -and $script:StartInfo.Start -gt $bootTime) {
        $sinceTime=$script:StartInfo.Start
        $script:WindowStart=$sinceTime
    }
    $script:RecentFrom = if ($sinceTime -gt $bootTime) { $sinceTime } else { $bootTime }
    $script:ReviewRules = @(Get-ReviewRules)

    $script:Stats = New-ScanStats
    Write-SessionBar -IsAdmin $isAdmin -BootTime $bootTime -InInstanceOnly $inInstanceOnly
    $script:Stats.Collect=$true

    $volumeMap      = Get-NtVolumeMap
    $configProfiles = Get-WatchedConfigProfiles
    Invoke-ExecutionsAudit      -IsAdmin $isAdmin -SinceTime $sinceTime -BootTime $bootTime -VolumeMap $volumeMap
    Invoke-DeviceAudit          -SinceTime $sinceTime -BootTime $bootTime
    Invoke-SoftwareAudit
    Invoke-ProcessAudit

    Invoke-UsnJournalAudit      -IsAdmin $isAdmin -SinceTime $sinceTime -BootTime $bootTime -ConfigProfiles $configProfiles
    Invoke-ConfigAndScriptAudit -SinceTime $sinceTime -BootTime $bootTime -ConfigProfiles $configProfiles
    Write-OrderedRows
    $script:Stats.Collect=$false
    Write-ScanSummary -IsAdmin $isAdmin

}

Main
