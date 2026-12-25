using System;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Elysium.Installation;
using Elysium.Installation.Native;

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidDataException(message);
}

static void MustReject(string directory)
{
    try { using var package = FactoryPackage.Open(directory); }
    catch (InvalidDataException) { return; }
    throw new InvalidDataException("Accepted a damaged package: " + directory);
}

try
{
    // The writer can only create a new regular file under this run's private directory.
    if (args.Length != 6) throw new ArgumentException("Expected archive, output directory, disk bytes, system MiB, application MiB and archive SHA-256.");
    string output = Path.GetFullPath(args[1]);
    if (Directory.Exists(output) || File.Exists(output)) throw new IOException("The test output already exists.");
    Directory.CreateDirectory(output);
    long capacity = long.Parse(args[2], CultureInfo.InvariantCulture);
    long system = long.Parse(args[3], CultureInfo.InvariantCulture);
    long applications = long.Parse(args[4], CultureInfo.InvariantCulture);
    string kit = Directory.CreateDirectory(Path.Combine(output, "kit")).FullName;
    string manifest = Path.Combine(kit, "image.json");
    const string payloadName = "elysium-os-x86-64-uefi-single-development.img.gz";
    string archiveHash;
    using (var file = File.OpenRead(args[0]))
    {
        archiveHash = Convert.ToHexStringLower(SHA256.HashData(file));
        Require(archiveHash.Equals(args[5], StringComparison.OrdinalIgnoreCase), "The selected PE archive changed.");
        file.Position = 0;
        using var zip = new ZipArchive(file, ZipArchiveMode.Read);
        zip.GetEntry("image.json").ExtractToFile(manifest);
        zip.GetEntry(payloadName).ExtractToFile(Path.Combine(kit, payloadName));
    }
    byte[] originalManifest = File.ReadAllBytes(manifest);
    // Same valid JSON and same genuine payload. Only the compiled byte-level pin differs.
    using (var stream = new FileStream(manifest, FileMode.Append, FileAccess.Write, FileShare.None))
        stream.WriteByte(0x20);
    MustReject(kit);
    File.WriteAllBytes(manifest, originalManifest);
    string truncated = Directory.CreateDirectory(Path.Combine(output, "truncated")).FullName;
    File.WriteAllBytes(Path.Combine(truncated, "image.json"), originalManifest);
    File.WriteAllBytes(Path.Combine(truncated, payloadName), new byte[] { 0x1f, 0x8b, 8 });
    MustReject(truncated);

    using var verified = FactoryPackage.Open(kit);
    var plan = verified.Plan(capacity, system, applications, false);
    string target = Path.Combine(output, "installed.img");
    verified.InstallNewTestFile(target, plan);
    using var disk = File.OpenRead(target);
    Require(disk.Length == capacity, "Test disk size changed.");
    var actual = FactoryImage.ReadLayout(disk, capacity); // Checks both GPT headers, entries and CRCs at the real disk end.
    Require(actual.RootCount == 1 && actual.Sectors[1] == (ulong)plan.SystemMiB * 2048
        && actual.Sectors[2] == (ulong)plan.ApplicationMiB * 2048, "Installed partition sizes differ from the plan.");
    byte[] layoutBlock = new byte[4096];
    using var spec = JsonDocument.Parse(originalManifest.AsMemory(originalManifest.AsSpan().StartsWith(System.Text.Encoding.UTF8.Preamble) ? 3 : 0));
    long offset = spec.RootElement.GetProperty("installLayout").GetProperty("rootFileOffsets").GetProperty("system").GetInt64();
    disk.Position = checked((long)actual.Starts[1] * 512 + offset);
    disk.ReadExactly(layoutBlock);
    using var layout = JsonDocument.Parse(layoutBlock);
    var parts = layout.RootElement.GetProperty("partitions");
    foreach (var (name, index) in new[] { ("efi", 0), ("system", 1), ("data", 2) })
    {
        var partition = parts.GetProperty(name);
        Require(partition.GetProperty("startSector").GetUInt64() == actual.Starts[index]
            && partition.GetProperty("sectors").GetUInt64() == actual.Sectors[index]
            && partition.GetProperty("partuuid").GetString() == actual.PartitionGuids[index],
            "Embedded system layout differs from GPT: " + name);
    }
    using var result = File.Create(Path.Combine(output, "result.json"));
    using var json = new Utf8JsonWriter(result, new JsonWriterOptions { Indented = true });
    json.WriteStartObject();
    json.WriteString("status", "PASS");
    json.WriteString("archiveSha256", archiveHash);
    json.WriteString("manifestSha256", InstallerBuild.ManifestSha256);
    json.WriteString("imageSha256", verified.ImageSha256);
    json.WriteNumber("diskBytes", capacity);
    json.WriteNumber("systemMiB", plan.SystemMiB);
    json.WriteNumber("applicationMiB", plan.ApplicationMiB);
    json.WriteNumber("reservedMiB", plan.ReservedMiB);
    json.WriteBoolean("changedManifestRejected", true);
    json.WriteBoolean("truncatedPayloadRejected", true);
    json.WriteBoolean("diskAndEmbeddedLayoutVerified", true);
    json.WriteEndObject();
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}
