using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Elysium.Installation.Native;

public sealed class FactoryAllocation
{
    internal FactoryPackage Package { get; }
    public long TargetBytes { get; }
    public long SystemMiB { get; }
    public long ApplicationMiB { get; }
    public long ReservedMiB { get; }

    internal FactoryAllocation(FactoryPackage package, long targetBytes, long[] sizes)
    {
        Package = package;
        TargetBytes = targetBytes;
        SystemMiB = sizes[0];
        ApplicationMiB = sizes[1];
        ReservedMiB = sizes[2];
    }
}

public sealed class FactoryPackage : IDisposable
{
    private const string ImageName = "elysium-os-x86-64-uefi-single-development.img";
    private readonly string manifestPath;
    private readonly byte[] manifestHash;
    private readonly string compressedHash;
    private readonly FactoryLayout layout;
    private readonly JsonElement layoutRecord;
    private readonly long recordOffset;
    private readonly byte[] sourceRecord;
    private readonly FileStream source;

    public string Version { get; }
    public string ImageSha256 { get; }
    public long ImageBytes { get; }
    public long CompressedBytes { get; }

    public static FactoryPackage Open(string directory) => new FactoryPackage(Path.GetFullPath(directory));

    private FactoryPackage(string directory)
    {
        manifestPath = Path.Combine(directory, "image.json");
        byte[] manifest = ReadManifest(manifestPath);
        manifestHash = SHA256.HashData(manifest);
        Require(Convert.ToHexStringLower(manifestHash) == InstallerBuild.ManifestSha256, "安装清单与本安装器所对应的发布包不一致。");
        // Windows PowerShell writes UTF-8 manifests both with and without a BOM.
        int bom = manifest.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? 3 : 0;
        using JsonDocument document = JsonDocument.Parse(manifest.AsMemory(bom), new JsonDocumentOptions { MaxDepth = 32 });
        JsonElement root = document.RootElement;
        CheckKeys(root);
        Require(root.GetProperty("schemaVersion").GetInt32() == 1 && Text(root, "status") == "BUILT"
            && root.GetProperty("development").GetBoolean() && !root.TryGetProperty("fixtureAccess", out _)
            && (!root.TryGetProperty("onlineOnly", out JsonElement only) || !only.GetBoolean()),
            "安装清单不支持从 PE 安装。");
        Version = Text(root.GetProperty("package"), "version");
        string counter = Text(root, "installedReleaseCounter");
        Require(counter.Length > 0 && counter.Length <= 10 && counter.AsSpan().IndexOfAnyExceptInRange('0','9') < 0
            && Version.EndsWith("-r" + counter, StringComparison.Ordinal), "安装清单中的系统版本不一致。");
        JsonElement image = root.GetProperty("image"), compressed = root.GetProperty("compressedImage");
        Require(Text(image, "filename") == ImageName && Text(compressed, "filename") == ImageName + ".gz"
            && Text(compressed, "format") == "gzip", "安装清单中的镜像格式或文件名不正确。");
        ImageBytes = image.GetProperty("bytes").GetInt64();
        CompressedBytes = compressed.GetProperty("bytes").GetInt64();
        ImageSha256 = HashField(image, "sha256");
        compressedHash = HashField(compressed, "sha256");

        layoutRecord = root.GetProperty("layout").Clone();
        Require(layoutRecord.GetProperty("schemaVersion").GetInt32() == 1
            && Text(layoutRecord, "layout") == "elysium-single-v1-development"
            && Text(layoutRecord, "bootMetadata") == "single-root-v1"
            && layoutRecord.GetProperty("dataGrowth").GetBoolean(), "安装包缺少单系统磁盘布局。");
        JsonElement install = root.GetProperty("installLayout");
        Require(install.GetProperty("schemaVersion").GetInt32() == 1, "安装包使用了不支持的分区格式。");
        recordOffset = install.GetProperty("rootFileOffsets").GetProperty("system").GetInt64();
        sourceRecord = EncodeRecord(null);
        Require(Convert.ToHexStringLower(SHA256.HashData(sourceRecord)) == HashField(install, "sourceBlockSha256"),
            "安装清单与原始系统布局记录不一致。");
        source = OpenRead(Path.Combine(directory, ImageName + ".gz"));
        try
        {
            layout = FactoryImage.ReadCompressedLayout(source, ImageBytes, ImageSha256, CompressedBytes, compressedHash);
            VerifyLayoutAndPatchSite();
        }
        catch
        {
            source.Dispose();
            throw;
        }
    }

    private void VerifyLayoutAndPatchSite()
    {
        Require(layout.RootCount == 1 && layout.DiskGuid == Text(layoutRecord, "diskGuid"), "镜像分区表与安装清单不一致。");
        JsonElement parts = layoutRecord.GetProperty("partitions");
        string[] names = { "efi", "system", "data" };
        Require(parts.GetPropertyCount() == names.Length, "安装清单中的分区数量不正确。");
        for (int i = 0; i < names.Length; i++)
        {
            JsonElement part = parts.GetProperty(names[i]);
            Require(part.GetProperty("startSector").GetUInt64() == layout.Starts[i]
                && part.GetProperty("sectors").GetUInt64() == layout.Sectors[i]
                && Text(part, "partuuid") == layout.PartitionGuids[i], "镜像中的分区标识或边界与清单不一致。");
        }
        Require(recordOffset >= 4096 && recordOffset % 4096 == 0
            && recordOffset <= (long)layout.Sectors[1] * 512 - sourceRecord.Length, "系统布局记录的位置无效。");
        // Check the actual patch site before showing any destructive confirmation.
        source.Position = 0;
        using var gzip = new GZipStream(source, CompressionMode.Decompress, true);
        byte[] buffer = new byte[64 * 1024];
        long remaining = checked((long)layout.Starts[1] * 512 + recordOffset);
        while (remaining > 0)
        {
            int count = (int)Math.Min(remaining, buffer.Length);
            gzip.ReadExactly(buffer.AsSpan(0, count));
            remaining -= count;
        }
        gzip.ReadExactly(buffer.AsSpan(0, sourceRecord.Length));
        Require(sourceRecord.AsSpan().SequenceEqual(buffer.AsSpan(0, sourceRecord.Length)), "镜像中的系统布局记录与清单不一致。");
    }

    public FactoryAllocation Plan(long targetBytes, long systemMiB, long applicationMiB, bool fillData)
    {
        FactoryImage.ValidateCapacity(ImageBytes, targetBytes);
        long[] sizes = FactoryImage.PlanAllocation(targetBytes, (long)layout.Sectors[1] / 2048,
            (long)layout.Sectors[2] / 2048, systemMiB, applicationMiB, fillData, 1);
        return new FactoryAllocation(this, targetBytes, sizes);
    }

    // The caller owns the target handle and verifies identity, sector size and capacity immediately before opening it.
    public void Install(FileStream target, FactoryAllocation allocation) => Write(target, allocation, false);

    public void InstallNewTestFile(string path, FactoryAllocation allocation)
    {
        string fullPath = Path.GetFullPath(path);
        Require(Path.IsPathFullyQualified(path) && !fullPath.StartsWith(@"\\", StringComparison.Ordinal),
            "验证目标必须为本地普通文件。");
        CheckPlainPath(new DirectoryInfo(Path.GetDirectoryName(fullPath)));
        using var target = new FileStream(fullPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        Write(target, allocation, true);
    }

    private void Write(FileStream target, FactoryAllocation allocation, bool sparse)
    {
        Require(allocation != null && allocation.Package == this, "分区方案不属于当前安装包。");
        Require(target.CanSeek && target.CanRead && target.CanWrite, "安装目标无法读写。");
        Require(manifestHash.AsSpan().SequenceEqual(SHA256.HashData(ReadManifest(manifestPath))),
            "选择目标磁盘后，安装清单发生了变化。");
        // Retain the verified, read-shared handle from Open through installation. No source path is reopened here.
        lock (source)
            FactoryImage.InstallAllocated(source, target, layout, allocation.TargetBytes, ImageSha256, true, sparse,
                allocation.SystemMiB, allocation.ApplicationMiB, new[] { recordOffset }, sourceRecord, EncodeRecord(allocation));
    }

    public void Dispose() { lock (source) source.Dispose(); }

    private byte[] EncodeRecord(FactoryAllocation allocation)
    {
        using var bytes = new MemoryStream();
        using (var writer = new Utf8JsonWriter(bytes, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            foreach (JsonProperty field in layoutRecord.EnumerateObject())
            {
                if (allocation == null || field.Name != "partitions") { field.WriteTo(writer); continue; }
                writer.WritePropertyName(field.Name);
                writer.WriteStartObject();
                foreach (JsonProperty part in field.Value.EnumerateObject())
                {
                    writer.WritePropertyName(part.Name);
                    writer.WriteStartObject();
                    foreach (JsonProperty value in part.Value.EnumerateObject())
                    {
                        if (part.Name == "system" && value.Name == "sectors") writer.WriteNumber(value.Name, allocation.SystemMiB * 2048);
                        else if (part.Name == "data" && value.Name == "startSector") writer.WriteNumber(value.Name, (long)layout.Starts[1] + allocation.SystemMiB * 2048);
                        else if (part.Name == "data" && value.Name == "sectors") writer.WriteNumber(value.Name, allocation.ApplicationMiB * 2048);
                        else value.WriteTo(writer);
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndObject();
            }
            writer.WriteEndObject();
        }
        return FactoryImage.LayoutBlock(Encoding.UTF8.GetString(bytes.ToArray()));
    }

    private static FileStream OpenRead(string path)
    {
        CheckPlainPath(new FileInfo(path));
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private static byte[] ReadManifest(string path)
    {
        using FileStream file = OpenRead(path);
        Require(file.Length > 0 && file.Length <= 65536, "安装清单大小异常。");
        byte[] bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    private static void CheckPlainPath(FileSystemInfo item)
    {
        while (item != null)
        {
            Require((item.Attributes & FileAttributes.ReparsePoint) == 0, "安装路径不能包含重解析点。");
            item = item is DirectoryInfo dir ? dir.Parent : ((FileInfo)item).Directory;
        }
    }

    private static void CheckKeys(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty p in element.EnumerateObject())
            {
                Require(seen.Add(p.Name), "安装清单含有重复字段。");
                CheckKeys(p.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (JsonElement item in element.EnumerateArray()) CheckKeys(item);
    }

    private static string Text(JsonElement obj, string key) => obj.GetProperty(key).GetString() ?? throw new InvalidDataException("安装清单缺少文本字段。");

    private static string HashField(JsonElement obj, string key)
    {
        string value = Text(obj, key);
        Require(value.Length == 64 && value.AsSpan().IndexOfAnyExcept("0123456789abcdef".AsSpan()) < 0, "安装清单中的 SHA-256 无效。");
        return value;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }
}
