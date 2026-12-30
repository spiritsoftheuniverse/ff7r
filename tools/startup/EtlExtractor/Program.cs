// RebirthStartupProbe ETL extractor.
// Offline utility: converts a WPR ETL into a compact JSONL stream of startup-relevant
// events (samples + stacks, context switches, ready-thread, process/thread lifetimes,
// image mappings, file/disk IO, hard faults, graphics presentation candidates).
// No PDB symbols are required; addresses are exported raw and resolved to RVAs by
// the Python analyzer using image mappings valid at the event timestamp.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;

namespace RebirthStartup.EtlExtractor;

internal static class Program
{
    private const long UnixEpochTicks = 621355968000000000L;

    private static long ToUnixNs(DateTime dt) =>
        (dt.ToUniversalTime().Ticks - UnixEpochTicks) * 100L;

    private static string J(string s) => JsonSerializer.Serialize(s ?? string.Empty);

    private static string Num(double v) => v.ToString("R", CultureInfo.InvariantCulture);

    private static string FieldsJson(IDictionary<string, object> fields)
    {
        if (fields == null || fields.Count == 0) return "null";
        var sb = new StringBuilder("{");
        bool first = true;
        foreach (var kv in fields)
        {
            if (!first) sb.Append(',');
            first = false;
            sb.Append(J(kv.Key)).Append(':');
            object v = kv.Value;
            switch (v)
            {
                case null: sb.Append("null"); break;
                case bool b: sb.Append(b ? "true" : "false"); break;
                case sbyte _: case byte _: case short _: case ushort _: case int _: case uint _:
                case long _: case ulong _:
                    sb.Append(Convert.ToString(v, CultureInfo.InvariantCulture)); break;
                case float f: sb.Append(float.IsFinite(f) ? f.ToString("R", CultureInfo.InvariantCulture) : "null"); break;
                case double d: sb.Append(double.IsFinite(d) ? d.ToString("R", CultureInfo.InvariantCulture) : "null"); break;
                default: sb.Append(J(v.ToString())); break;
            }
        }
        sb.Append('}');
        return sb.ToString();
    }

    private static long StackAddresses(TraceLog log, TraceEvent evt, List<ulong> frames, int maxFrames)
    {
        frames.Clear();
        try
        {
            TraceCallStack cs = log.GetCallStackForEvent(evt);
            while (cs != null && frames.Count < maxFrames)
            {
                var ca = cs.CodeAddress;
                if (ca != null && ca.Address != 0) frames.Add(ca.Address);
                cs = cs.Caller;
            }
        }
        catch
        {
            // Stack is optional; coverage is reported in meta.
        }
        return frames.Count;
    }

    private static string StackJson(List<ulong> frames)
    {
        var sb = new StringBuilder("[");
        for (int i = 0; i < frames.Count; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(frames[i]);
        }
        sb.Append(']');
        return sb.ToString();
    }

    public static int Main(string[] args)
    {
        string etl = null, outEvents = null, outMeta = null;
        int targetPid = -1;
        long sinceUtcNs = 0, untilUtcNs = long.MaxValue;
        int maxFrames = 128;
        long maxEvents = 5_000_000;
        long maxFileEvents = 500_000;
        long maxDiskEvents = 500_000;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("missing value for " + a);
            switch (a)
            {
                case "--etl": etl = Next(); break;
                case "--out": outEvents = Next(); break;
                case "--meta": outMeta = Next(); break;
                case "--pid": targetPid = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--since-utc-ns": sinceUtcNs = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--until-utc-ns": untilUtcNs = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-frames": maxFrames = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-events": maxEvents = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-file-events": maxFileEvents = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--max-disk-events": maxDiskEvents = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "-h": case "--help":
                    Console.WriteLine("EtlExtractor --etl FILE --out JSONL --meta JSON [--pid N] [--since-utc-ns N] [--until-utc-ns N]");
                    return 0;
                default: throw new ArgumentException("unknown argument: " + a);
            }
        }
        if (string.IsNullOrEmpty(etl) || string.IsNullOrEmpty(outEvents) || string.IsNullOrEmpty(outMeta))
        {
            Console.Error.WriteLine("--etl, --out and --meta are required");
            return 2;
        }
        if (!File.Exists(etl))
        {
            Console.Error.WriteLine("ETL not found: " + etl);
            return 2;
        }

        var sw = Stopwatch.StartNew();
        var meta = new Dictionary<string, object>
        {
            ["tool"] = "RebirthStartupProbe.EtlExtractor",
            ["traceevent_version"] = typeof(TraceEvent).Assembly.GetName().Version?.ToString(),
            ["etl_path"] = etl,
            ["etl_bytes"] = new FileInfo(etl).Length,
            ["target_pid"] = targetPid,
            ["counts"] = new Dictionary<string, long>(),
            ["stack_coverage"] = new Dictionary<string, object>(),
            ["truncated_classes"] = new List<string>(),
            ["errors"] = new List<string>(),
        };
        var counts = (Dictionary<string, long>)meta["counts"];

        TraceLog log = null;
        string etlx = Path.ChangeExtension(outEvents, ".etlx");
        try
        {
            var opts = new TraceLogOptions
            {
                ContinueOnError = true,
                ConversionLog = TextWriter.Null,
                MaxEventCount = 0,
            };
            etlx = TraceLog.CreateFromEventTraceLogFile(etl, etlx, opts);
            log = new TraceLog(etlx);
        }
        catch (Exception ex)
        {
            meta["errors"] = new List<string> { "TraceLog conversion failed: " + ex.Message };
            meta["elapsed_ms"] = sw.Elapsed.TotalMilliseconds;
            File.WriteAllText(outMeta, JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }));
            Console.Error.WriteLine("ETL conversion failed: " + ex);
            return 3;
        }

        meta["events_lost"] = log.EventsLost;
        meta["event_count"] = log.EventCount;
        meta["has_call_stacks"] = log.HasCallStacks;
        meta["has_pdb_info"] = log.HasPdbInfo;
        meta["truncated"] = log.Truncated;
        meta["sample_profile_interval_ms"] = log.SampleProfileInterval.TotalMilliseconds;
        meta["memory_size_mb"] = log.MemorySizeMeg;
        meta["boot_time_utc"] = log.BootTime.ToUniversalTime().ToString("o");
        meta["trace_etlx_bytes"] = log.Size;

        long written = 0;
        long droppedByWindow = 0;
        long samplesTotal = 0, samplesWithStack = 0, cswitchTotal = 0, cswitchWithStack = 0;
        long fileSeen = 0, diskSeen = 0, maxStackDepth = 0;
        long truncatedAfterLimit = 0;
        DateTime? firstEventUtc = null, lastEventUtc = null;

        try
        {
            using var w = new StreamWriter(outEvents, false, new UTF8Encoding(false), 1 << 20);
            var frames = new List<ulong>(256);

            void Emit(string cls, TraceEvent evt, string extra)
            {
                long utcNs = ToUnixNs(evt.TimeStamp);
                if (utcNs < sinceUtcNs || utcNs > untilUtcNs) { droppedByWindow++; return; }
                if (written >= maxEvents) { truncatedAfterLimit++; return; }
                counts.TryGetValue(cls, out long c);
                counts[cls] = c + 1;
                written++;
                firstEventUtc ??= evt.TimeStamp.ToUniversalTime();
                lastEventUtc = evt.TimeStamp.ToUniversalTime();
                var sb = new StringBuilder(extra.Length + 220);
                sb.Append("{\"cls\":").Append(J(cls));
                sb.Append(",\"t\":").Append(Num(evt.TimeStampRelativeMSec));
                sb.Append(",\"utc_ns\":").Append(utcNs);
                sb.Append(",\"qpc\":").Append(evt.TimeStampQPC);
                sb.Append(",\"pid\":").Append(evt.ProcessID);
                sb.Append(",\"tid\":").Append(evt.ThreadID);
                sb.Append(",\"cpu\":").Append(evt.ProcessorNumber);
                if (!string.IsNullOrEmpty(extra)) sb.Append(',').Append(extra);
                sb.Append('}');
                w.WriteLine(sb.ToString());
            }

            TraceLogEventSource source = log.Events.GetSource();

            // ---- Typed kernel events (AllEvents) --------------------------------
            source.AllEvents += (TraceEvent evt) =>
            {
                long utcNs = ToUnixNs(evt.TimeStamp);
                bool inWindow = utcNs >= sinceUtcNs && utcNs <= untilUtcNs;
                if (evt is SampledProfileTraceData sp)
                {
                    if (targetPid >= 0 && evt.ProcessID != targetPid) return;
                    samplesTotal++;
                    long n = StackAddresses(log, evt, frames, maxFrames);
                    if (n > 0) samplesWithStack++;
                    if (n > maxStackDepth) maxStackDepth = n;
                    var sb = new StringBuilder(64 + (int)n * 21);
                    sb.Append("\"ip\":").Append(sp.InstructionPointer);
                    sb.Append(",\"count\":").Append(sp.Count);
                    sb.Append(",\"stack\":").Append(StackJson(frames));
                    Emit("sample", evt, sb.ToString());
                    return;
                }
                if (evt is CSwitchTraceData cs)
                {
                    if (targetPid >= 0 && cs.OldProcessID != targetPid && cs.NewProcessID != targetPid) return;
                    cswitchTotal++;
                    long n = StackAddresses(log, evt, frames, maxFrames);
                    if (n > 0) cswitchWithStack++;
                    var sb = new StringBuilder(160 + (int)n * 21);
                    sb.Append("\"old_tid\":").Append(cs.OldThreadID);
                    sb.Append(",\"old_pid\":").Append(cs.OldProcessID);
                    sb.Append(",\"new_tid\":").Append(cs.NewThreadID);
                    sb.Append(",\"new_pid\":").Append(cs.NewProcessID);
                    sb.Append(",\"old_state\":").Append(J(cs.OldThreadState.ToString()));
                    sb.Append(",\"old_wait_reason\":").Append(J(cs.OldThreadWaitReason.ToString()));
                    sb.Append(",\"old_priority\":").Append(cs.OldThreadPriority);
                    sb.Append(",\"new_priority\":").Append(cs.NewThreadPriority);
                    sb.Append(",\"stack\":").Append(StackJson(frames));
                    Emit("cswitch", evt, sb.ToString());
                    return;
                }
                if (evt is DispatcherReadyThreadTraceData rt)
                {
                    if (targetPid >= 0 && rt.AwakenedProcessID != targetPid) return;
                    var sb = new StringBuilder(80);
                    sb.Append("\"wake_tid\":").Append(rt.AwakenedThreadID);
                    sb.Append(",\"wake_pid\":").Append(rt.AwakenedProcessID);
                    sb.Append(",\"adjust_reason\":").Append(J(rt.AdjustReason.ToString()));
                    Emit("ready", evt, sb.ToString());
                    return;
                }
                if (evt is ImageLoadTraceData il)
                {
                    if (targetPid >= 0 && evt.ProcessID != targetPid && evt.ProcessID != 0 && evt.ProcessID != 4) return;
                    var sb = new StringBuilder(160);
                    sb.Append("\"addr\":").Append(il.ImageBase);
                    sb.Append(",\"size\":").Append(il.ImageSize);
                    sb.Append(",\"name\":").Append(J(il.FileName));
                    sb.Append(",\"timestamp\":").Append(il.TimeDateStamp);
                    sb.Append(",\"default_base\":").Append(il.DefaultBase);
                    Emit("image", evt, sb.ToString());
                    return;
                }
                if (evt is ProcessTraceData pt)
                {
                    bool start = pt.Opcode == TraceEventOpcode.Start;
                    var sb = new StringBuilder(96);
                    sb.Append("\"op\":").Append(J(start ? "start" : "stop"));
                    sb.Append(",\"ppid\":").Append(pt.ParentID);
                    sb.Append(",\"name\":").Append(J(pt.ImageFileName ?? pt.KernelImageFileName ?? ""));
                    if (!start) sb.Append(",\"exit_status\":").Append(pt.ExitStatus);
                    if (start && !string.IsNullOrEmpty(pt.CommandLine)) sb.Append(",\"cmd\":").Append(J(pt.CommandLine));
                    // Process events are kept regardless of pid (children / parents).
                    Emit("process", evt, sb.ToString());
                    return;
                }
                if (evt is ThreadTraceData th)
                {
                    if (targetPid >= 0 && evt.ProcessID != targetPid) return;
                    var sb = new StringBuilder(96);
                    sb.Append("\"op\":").Append(J(th.Opcode == TraceEventOpcode.Start ? "start" : "stop"));
                    if (!string.IsNullOrEmpty(th.ThreadName)) sb.Append(",\"name\":").Append(J(th.ThreadName));
                    sb.Append(",\"win32_start\":").Append(th.Win32StartAddr);
                    Emit("thread", evt, sb.ToString());
                    return;
                }
                if (evt is FileIOCreateTraceData fc)
                {
                    if (targetPid >= 0 && fc.ProcessID != targetPid) return;
                    if (++fileSeen > maxFileEvents) { Truncate("file"); return; }
                    var sb = new StringBuilder(160);
                    sb.Append("\"path\":").Append(J(fc.FileName));
                    sb.Append(",\"file_object\":").Append(fc.FileObject);
                    sb.Append(",\"options\":").Append(J(fc.CreateOptions.ToString()));
                    sb.Append(",\"disposition\":").Append(J(fc.CreateDisposition.ToString()));
                    Emit("file_create", evt, sb.ToString());
                    return;
                }
                if (evt is FileIOReadWriteTraceData fr)
                {
                    if (targetPid >= 0 && fr.ProcessID != targetPid) return;
                    if (++fileSeen > maxFileEvents) { Truncate("file"); return; }
                    bool write = (fr.EventName ?? "").IndexOf("Write", StringComparison.OrdinalIgnoreCase) >= 0;
                    var sb = new StringBuilder(192);
                    sb.Append("\"op\":").Append(J(write ? "write" : "read"));
                    sb.Append(",\"path\":").Append(J(fr.FileName ?? ""));
                    sb.Append(",\"file_object\":").Append(fr.FileObject);
                    sb.Append(",\"file_key\":").Append(fr.FileKey);
                    sb.Append(",\"offset\":").Append(fr.Offset);
                    sb.Append(",\"size\":").Append(fr.IoSize);
                    sb.Append(",\"flags\":").Append(fr.IoFlags);
                    Emit("file_rw", evt, sb.ToString());
                    return;
                }
                if (evt is DiskIOTraceData dio)
                {
                    if (++diskSeen > maxDiskEvents) { Truncate("disk"); return; }
                    bool write = (dio.EventName ?? "").IndexOf("Write", StringComparison.OrdinalIgnoreCase) >= 0;
                    var sb = new StringBuilder(220);
                    sb.Append("\"op\":").Append(J(write ? "write" : "read"));
                    sb.Append(",\"disk\":").Append(dio.DiskNumber);
                    sb.Append(",\"path\":").Append(J(dio.FileName ?? ""));
                    sb.Append(",\"file_key\":").Append(dio.FileKey);
                    sb.Append(",\"offset\":").Append(dio.ByteOffset);
                    sb.Append(",\"size\":").Append(dio.TransferSize);
                    sb.Append(",\"elapsed_ms\":").Append(Num(dio.ElapsedTimeMSec));
                    sb.Append(",\"service_ms\":").Append(Num(dio.DiskServiceTimeMSec));
                    Emit("disk", evt, sb.ToString());
                    return;
                }
                if (evt is MemoryHardFaultTraceData hf)
                {
                    if (targetPid >= 0 && hf.ProcessID != targetPid) return;
                    var sb = new StringBuilder(200);
                    sb.Append("\"path\":").Append(J(hf.FileName ?? ""));
                    sb.Append(",\"offset\":").Append(hf.ReadOffset);
                    sb.Append(",\"bytes\":").Append(hf.ByteCount);
                    sb.Append(",\"elapsed_ms\":").Append(Num(hf.ElapsedTimeMSec));
                    sb.Append(",\"vaddr\":").Append(hf.VirtualAddress);
                    sb.Append(",\"file_key\":").Append(hf.FileKey);
                    Emit("hardfault", evt, sb.ToString());
                    return;
                }
                if (evt is MemoryPageFaultTraceData pf)
                {
                    if (targetPid >= 0 && pf.ProcessID != targetPid) return;
                    var sb = new StringBuilder(80);
                    sb.Append("\"vaddr\":").Append(pf.VirtualAddress);
                    sb.Append(",\"pc\":").Append(pf.ProgramCounter);
                    Emit("pagefault", evt, sb.ToString());
                    return;
                }
            };

            // ---- Dynamic manifest providers (DXGI / D3D / DxgKrnl / Win32k) -----
            source.Dynamic.All += (TraceEvent evt) =>
            {
                string prov = evt.ProviderName ?? "";
                bool gpu = prov.IndexOf("DXGI", StringComparison.OrdinalIgnoreCase) >= 0
                        || prov.IndexOf("D3D", StringComparison.OrdinalIgnoreCase) >= 0
                        || prov.IndexOf("DxgKrnl", StringComparison.OrdinalIgnoreCase) >= 0
                        || prov.IndexOf("Display", StringComparison.OrdinalIgnoreCase) >= 0;
                bool win = prov.IndexOf("Win32k", StringComparison.OrdinalIgnoreCase) >= 0
                        || prov.IndexOf("Windows-Win32k", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!gpu && !win) return;
                if (targetPid >= 0 && evt.ProcessID != targetPid && !win) return;
                var fields = new Dictionary<string, object>();
                string[] names = evt.PayloadNames;
                for (int i = 0; names != null && i < names.Length && i < 24; i++)
                {
                    try
                    {
                        object v = evt.PayloadValue(i);
                        if (v == null) continue;
                        if (v is string || v is bool || v.GetType().IsPrimitive) fields[names[i]] = v;
                        else fields[names[i]] = v.ToString();
                    }
                    catch { }
                }
                string extra = "\"provider\":" + J(prov) + ",\"event\":" + J(evt.EventName ?? "") +
                               ",\"fields\":" + FieldsJson(fields);
                Emit(gpu ? "gpu" : "window", evt, extra);
            };

            source.Process();
        }
        catch (Exception ex)
        {
            ((List<string>)meta["errors"]).Add("extract loop failed: " + ex.GetType().Name + ": " + ex.Message);
            Console.Error.WriteLine("extract loop failed: " + ex);
        }

        meta["counts"] = counts;
        meta["events_written"] = written;
        meta["dropped_by_time_window"] = droppedByWindow;
        meta["truncated_after_max_events"] = truncatedAfterLimit;
        meta["stack_coverage"] = new Dictionary<string, object>
        {
            ["samples_total"] = samplesTotal,
            ["samples_with_stack"] = samplesWithStack,
            ["sample_stack_fraction"] = samplesTotal > 0 ? (double)samplesWithStack / samplesTotal : 0.0,
            ["cswitch_total"] = cswitchTotal,
            ["cswitch_with_stack"] = cswitchWithStack,
            ["cswitch_stack_fraction"] = cswitchTotal > 0 ? (double)cswitchWithStack / cswitchTotal : 0.0,
            ["max_stack_depth"] = maxStackDepth,
            ["note"] = "Stacks are extracted as raw 64-bit addresses; RVA resolution happens in analyze_startup.py.",
        };
        meta["first_event_utc"] = firstEventUtc?.ToString("o");
        meta["last_event_utc"] = lastEventUtc?.ToString("o");
        meta["elapsed_ms"] = sw.Elapsed.TotalMilliseconds;
        meta["events_lost"] = log.EventsLost;
        if (truncatedAfterLimit > 0) ((List<string>)meta["truncated_classes"]).Add("global_max_events");
        File.WriteAllText(outMeta, JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"extracted {written} events in {sw.Elapsed.TotalSeconds:F1}s; samples={samplesTotal} stack_frac={(samplesTotal > 0 ? (double)samplesWithStack / samplesTotal : 0):P1}; lost={log.EventsLost}");
        return 0;

        void Truncate(string name)
        {
            var list = (List<string>)meta["truncated_classes"];
            if (!list.Contains(name)) list.Add(name);
        }
    }
}

