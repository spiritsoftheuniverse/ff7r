// Offline only. Uses the upstream frozen-object parser, not UE reflection or hardcoded offsets.
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using FF7R2.DataObject;
using FF7R2.DataObject.Properties;

using static Target;

var json = new JsonSerializerOptions { WriteIndented = true };
try
{
    if (args.Length == 4 && args[0] == "inspect")
    {
        var (_, snapshot) = Load(args[1], args[2]);
        WriteNew(args[3], JsonSerializer.Serialize(snapshot, json));
        Console.WriteLine($"Inspected {snapshot.rows.Count} rows. No asset modified.");
        foreach (var (row, fields) in snapshot.rows)
            Console.WriteLine($"{row}: {Field}={fields[Field]}");
        return 0;
    }
    if (args.Length == 8 && args[0] == "patch")
    {
        var input = Path.GetFullPath(args[1]);
        var sdk = args[2];
        var approval = JsonSerializer.Deserialize<Inspection>(File.ReadAllText(args[3]))
            ?? throw new InvalidDataException("Missing inspection");
        var row = args[4];
        var old = ParseByte(args[5]);
        var value = ParseByte(args[6]);
        var dest = Path.GetFullPath(args[7]);
        if (old == value) throw new InvalidDataException("A test must change the value.");
        if (Directory.Exists(dest) || File.Exists(dest))
            throw new IOException("Output directory must not exist.");
        var (asset, original) = Load(input, sdk);
        if (original.package != approval.package || original.parser != approval.parser ||
            original.asset_sha256 != approval.asset_sha256 || original.sdk_sha256 != approval.sdk_sha256 ||
            !SameRows(original.rows, approval.rows))
            throw new InvalidDataException("Inspection no longer matches asset/SDK; inspect again.");
        if (!original.rows.TryGetValue(row, out var rowFields) || rowFields[Field] != old)
            throw new InvalidDataException("Exact row and original byte not confirmed.");
        var entry = asset.innerAsset.frozenObject.DataTable.Single(kv => kv.Key.ToString() == row).Value;
        var prop = entry.propertyValues.Single(p => p.property.name.ToString() == Field) as ByteProperty
            ?? throw new InvalidDataException("Not a parsed ByteProperty");
        if (prop.Data != old || prop.DataAsByteProxy != old)
            throw new InvalidDataException("Parsed value and backing byte disagree.");
        var before = File.ReadAllBytes(input);
        if (Hash(before) != original.asset_sha256) throw new IOException("Original changed during inspection.");
        // Write only into a fresh private temporary directory, then publish on success.
        var temp = dest + ".tmp-" + Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(temp);
        try
        {
            var output = Path.Combine(temp, "content", "End", "Content", "DataObject", "Resident", AssetName);
            prop.DataAsByteProxy = value;
            asset.Save(output, IoStoreAsset.Mode.OG_MODIFIED_BYTES);
            var after = File.ReadAllBytes(output);
            if (before.Length != after.Length) throw new InvalidDataException("Asset length changed");
            int changed = -1;
            for (int i = 0; i < before.Length; i++)
            {
                if (before[i] == after[i]) continue;
                if (changed != -1 || before[i] != old || after[i] != value)
                    throw new InvalidDataException("Not an isolated one-byte change.");
                changed = i;
            }
            if (changed == -1) throw new InvalidDataException("No byte changed.");
            var (_, reopened) = Load(output, sdk);
            // Keep every other property and row identical on a fresh parse.
            rowFields[Field] = value;
            if (!SameRows(original.rows, reopened.rows))
                throw new InvalidDataException("Reopened asset differs in other parsed values.");
            if (Hash(File.ReadAllBytes(input)) != approval.asset_sha256)
                throw new IOException("Original changed during patching.");
            WriteNew(Path.Combine(temp, "patch.json"), JsonSerializer.Serialize(new {
                package = Package, parser = Parser, field = Field, row, old_value = old, new_value = value,
                original_sha256 = approval.asset_sha256, patched_sha256 = reopened.asset_sha256,
                sdk_sha256 = original.sdk_sha256, changed_offset = changed, changed_bytes = 1,
                original = approval, patched = reopened
            }, json));
            Directory.Move(temp, dest);
            Console.WriteLine($"Verified one-byte test asset: {dest}");
            return 0;
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, true);
        }
    }
    Console.Error.WriteLine("inspect <raw.uasset> <sdk_camera.json> <inspection.json>");
    Console.Error.WriteLine("patch <raw.uasset> <sdk_camera.json> <inspection.json> <exact-row> <old-byte> <new-byte> <new-stage-directory>");
    return 2;
}
catch (Exception e)
{
    Console.Error.WriteLine(e.Message);
    return 1;
}

static bool SameRows(SortedDictionary<string, SortedDictionary<string, byte>> a,
    SortedDictionary<string, SortedDictionary<string, byte>> b) =>
    a.Count == b.Count && a.All(kv => b.TryGetValue(kv.Key, out var fields) &&
        kv.Value.Count == fields.Count && kv.Value.All(p => fields.TryGetValue(p.Key, out var value) && value == p.Value));

static byte ParseByte(string text) => byte.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture);
static string Hash(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
static void WriteNew(string path, string text)
{
    using var writer = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write));
    writer.WriteLine(text);
}

static (IoStoreAsset, Inspection) Load(string path, string sdk)
{
    var file = new FileInfo(path);
    if (file.Name != AssetName || !file.Exists || file.Length <= 0 || file.Length > 16 * 1024 * 1024)
        throw new InvalidDataException("Expected a raw CommonSaveDataConfig.uasset (max 16 MiB).");
    var source = File.ReadAllBytes(path);
    var sdkBytes = File.ReadAllBytes(sdk);
    using var doc = JsonDocument.Parse(sdkBytes);
    var declarations = doc.RootElement.GetProperty("data_discovery").GetProperty("target_declarations")
        .GetProperty("FEndDataTableCommonSaveDataConfig").GetProperty("properties");
    var schema = new HashSet<string>(StringComparer.Ordinal);
    foreach (var p in declarations.EnumerateArray())
    {
        if (p.GetProperty("type").GetString() != "uint8" || !schema.Add(p.GetProperty("name").GetString()!))
            throw new InvalidDataException("SDK schema is not a unique all-uint8 row.");
    }
    if (!schema.IsSupersetOf(new[] { Field, "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle", "DifficultyType" }))
        throw new InvalidDataException("SDK schema lacks known CommonSaveDataConfig fields.");
    var asset = IoStoreAsset.Load(path);
    if (!asset.Names.Any(n => n.ToString() == "CommonSaveDataConfig" || n.ToString() == Package))
        throw new InvalidDataException("Package name not found in asset name map.");
    var rows = new SortedDictionary<string, SortedDictionary<string, byte>>(StringComparer.Ordinal);
    foreach (var (key, entry) in asset.innerAsset.frozenObject.DataTable)
    {
        var fields = new SortedDictionary<string, byte>(StringComparer.Ordinal);
        foreach (var property in entry.propertyValues)
        {
            if (property is not ByteProperty b || property.property.UnderlyingType.ToString() != "ByteProperty" ||
                b.Data != b.DataAsByteProxy || !fields.TryAdd(property.property.name.ToString(), b.Data))
                throw new InvalidDataException("Ambiguous or non-byte row property.");
        }
        if (!schema.SetEquals(fields.Keys)) throw new InvalidDataException("Serialized row differs from SDK schema.");
        if (!rows.TryAdd(key.ToString(), fields)) throw new InvalidDataException("Duplicate row name.");
    }
    if (rows.Count == 0 || !rows.ContainsKey("Default"))
        throw new InvalidDataException("No Default configuration row found.");
    if (Hash(File.ReadAllBytes(path)) != Hash(source)) throw new IOException("Asset changed during parse.");
    return (asset, new Inspection(Package, Parser, Hash(source), Hash(sdkBytes), rows));
}

record Inspection(string package, string parser, string asset_sha256, string sdk_sha256,
    SortedDictionary<string, SortedDictionary<string, byte>> rows);

static class Target
{
    public const string AssetName = "CommonSaveDataConfig.uasset";
    public const string Field = "CameraLeapTime";
    public const string Package = "/Game/DataObject/Resident/CommonSaveDataConfig";
    public const string Parser = "FF7R2.DataObject.API/1.2.1";
}
