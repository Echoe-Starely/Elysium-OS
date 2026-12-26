// Shared by the PE writer and file-based installation verification. C# 5 / .NET 4 compatible.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Elysium.Installation
{
    public sealed class FactoryLayout
    {
        public string DiskGuid;
        public readonly string[] PartitionGuids;
        public readonly ulong[] Starts;
        public readonly ulong[] Sectors;
        public int DataIndex { get { return Sectors.Length - 1; } }
        public int RootCount { get { return Sectors.Length - 2; } }
        public FactoryLayout() : this(4) { }
        internal FactoryLayout(int count)
        {
            PartitionGuids = new string[count];
            Starts = new ulong[count];
            Sectors = new ulong[count];
        }
        internal byte[] Mbr;
        internal byte[] Header;
        internal byte[] Entries;
        internal long Bytes;
    }

    public static class FactoryImage
    {
        const int Sector = 512;
        const int ArrayBytes = 128 * 128;
        static readonly string[] AbNames = { "Elysium-efi", "Elysium-A", "Elysium-B", "Elysium-data" };
        static readonly string[] SingleNames = { "Elysium-efi", "Elysium-system", "Elysium-data" };
        static readonly Guid Efi = new Guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        static readonly Guid Linux = new Guid("0fc63daf-8483-4772-8e79-3d69d8477de4");
        static readonly uint[] CrcTable = MakeCrcTable();

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle device, uint control, IntPtr input, uint inputBytes,
            IntPtr output, uint outputBytes, out uint returned, IntPtr overlapped);

        static void Require(bool condition, string reason)
        {
            if (!condition) throw new InvalidDataException(reason);
        }

        static byte[] ReadAt(Stream stream, long offset, int count)
        {
            stream.Position = offset;
            byte[] bytes = new byte[count];
            int filled = 0;
            while (filled < count)
            {
                int read = stream.Read(bytes, filled, count - filled);
                Require(read > 0, "Truncated image or disk read.");
                filled += read;
            }
            return bytes;
        }

        static void WriteAt(Stream stream, long offset, byte[] bytes)
        {
            stream.Position = offset;
            stream.Write(bytes, 0, bytes.Length);
        }

        static bool Equal(byte[] left, byte[] right)
        {
            if (left.Length != right.Length) return false;
            for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
            return true;
        }

        static bool Zero(byte[] bytes, int start, int count)
        {
#if NET8_0_OR_GREATER
            return bytes.AsSpan(start, count).IndexOfAnyExcept((byte)0) < 0;
#else
            int end = start + count;
            for (; start <= end - 8; start += 8)
                if (BitConverter.ToInt64(bytes, start) != 0) return false;
            for (; start < end; start++) if (bytes[start] != 0) return false;
            return true;
#endif
        }

        static Guid GuidAt(byte[] bytes, int offset)
        {
            byte[] value = new byte[16];
            Buffer.BlockCopy(bytes, offset, value, 0, 16);
            return new Guid(value);
        }

        static uint[] MakeCrcTable()
        {
            uint[] table = new uint[8 * 256];
            for (uint i = 0; i < 256; i++)
            {
                uint crc = i;
                for (int bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ ((crc & 1) == 0 ? 0U : 0xedb88320U);
                table[i] = crc;
            }
            for (int i = 256; i < table.Length; i++) {
                uint previous = table[i - 256];
                table[i] = (previous >> 8) ^ table[previous & 255];
            }
            return table;
        }

        static uint UpdateCrc(uint crc, byte[] bytes, int count)
        {
            // Reflected IEEE CRC-32, slicing by eight. Both the gzip trailer and
            // the two GPT tables are still checked independently of SHA-256.
            int i = 0;
            if (BitConverter.IsLittleEndian) {
                for (; i <= count - 8; i += 8) {
                    uint first = crc ^ BitConverter.ToUInt32(bytes, i);
                    crc = CrcTable[1792 + (first & 255)] ^ CrcTable[1536 + ((first >> 8) & 255)]
                        ^ CrcTable[1280 + ((first >> 16) & 255)] ^ CrcTable[1024 + (first >> 24)]
                        ^ CrcTable[768 + bytes[i + 4]] ^ CrcTable[512 + bytes[i + 5]]
                        ^ CrcTable[256 + bytes[i + 6]] ^ CrcTable[bytes[i + 7]];
                }
            }
            for (; i < count; i++) crc = (crc >> 8) ^ CrcTable[(crc ^ bytes[i]) & 255];
            return crc;
        }

        static uint Crc(byte[] bytes, int count) { return ~UpdateCrc(UInt32.MaxValue, bytes, count); }

        static void Put(byte[] bytes, int offset, ulong value)
        {
            Buffer.BlockCopy(BitConverter.GetBytes(value), 0, bytes, offset, 8);
        }

        static void Put32(byte[] bytes, int offset, uint value)
        {
            Buffer.BlockCopy(BitConverter.GetBytes(value), 0, bytes, offset, 4);
        }

        static byte[] Header(Stream stream, long at, ulong current, ulong alternate, ulong entries)
        {
            byte[] h = ReadAt(stream, at, Sector);
            Require(Encoding.ASCII.GetString(h, 0, 8) == "EFI PART", "GPT header signature differs.");
            Require(BitConverter.ToUInt32(h, 8) == 0x10000 && BitConverter.ToUInt32(h, 12) == 92,
                "Unsupported GPT revision or header size.");
            uint expected = BitConverter.ToUInt32(h, 16);
            Put32(h, 16, 0);
            Require(Crc(h, 92) == expected, "GPT header checksum differs.");
            Put32(h, 16, expected);
            Require(Zero(h, 20, 4) && Zero(h, 92, Sector - 92), "GPT reserved bytes differ.");
            Require(BitConverter.ToUInt64(h, 24) == current && BitConverter.ToUInt64(h, 32) == alternate,
                "GPT header positions differ.");
            Require(BitConverter.ToUInt64(h, 72) == entries && BitConverter.ToUInt32(h, 80) == 128
                && BitConverter.ToUInt32(h, 84) == 128, "Unsupported GPT entry array.");
            return h;
        }

        public static FactoryLayout ReadLayout(Stream stream, long bytes)
        {
            Require(BitConverter.IsLittleEndian && bytes >= 706L * 1024 * 1024 && bytes % Sector == 0,
                "A 512-byte-sector Elysium factory image is required.");
            ulong last = (ulong)(bytes / Sector - 1);
            byte[] mbr = ReadAt(stream, 0, Sector);
            Require(mbr[510] == 0x55 && mbr[511] == 0xaa && mbr[446] == 0 && mbr[450] == 0xee
                && BitConverter.ToUInt32(mbr, 454) == 1 && Zero(mbr, 462, 48), "Protective MBR differs.");
            Require(BitConverter.ToUInt32(mbr, 458) == Math.Min(last, UInt32.MaxValue), "Protective MBR size differs.");
            byte[] primary = Header(stream, Sector, 1, last, 2);
            byte[] backup = Header(stream, (long)last * Sector, last, 1, last - 32);
            Require(BitConverter.ToUInt64(primary, 40) == 34 && BitConverter.ToUInt64(primary, 48) == last - 33,
                "GPT usable range differs.");
            for (int i = 40; i < 72; i++) Require(primary[i] == backup[i], "GPT copies disagree.");
            for (int i = 80; i < 92; i++) Require(primary[i] == backup[i], "GPT array descriptions disagree.");
            byte[] entries = ReadAt(stream, 2 * Sector, ArrayBytes);
            Require(Crc(entries, entries.Length) == BitConverter.ToUInt32(primary, 88), "GPT entry checksum differs.");
            Require(Equal(entries, ReadAt(stream, (long)(last - 32) * Sector, ArrayBytes)), "GPT entry copies differ.");
            string firstRoot = Encoding.Unicode.GetString(entries, 128 + 56, 72).TrimEnd('\0');
            string[] names = firstRoot == SingleNames[1] ? SingleNames : AbNames;
            int used = names.Length * 128;
            Require(Zero(entries, used, ArrayBytes - used), "Unexpected additional partition.");
            FactoryLayout layout = new FactoryLayout(names.Length);
            Guid diskGuid = GuidAt(primary, 56);
            Require(diskGuid != Guid.Empty, "Empty disk identity.");
            layout.DiskGuid = diskGuid.ToString();
            for (int i = 0; i < names.Length; i++)
            {
                int at = i * 128;
                Require(GuidAt(entries, at) == (i == 0 ? Efi : Linux), "Unexpected partition type.");
                Guid id = GuidAt(entries, at + 16);
                Require(id != Guid.Empty && id != diskGuid, "Invalid partition identity.");
                for (int j = 0; j < i; j++) Require(id.ToString() != layout.PartitionGuids[j], "Repeated partition identity.");
                ulong start = BitConverter.ToUInt64(entries, at + 32), end = BitConverter.ToUInt64(entries, at + 40);
                ulong expectedStart = i == 0 ? 2048UL : i == 1 ? 133120UL : layout.Starts[i - 1] + layout.Sectors[i - 1];
                Require(start == expectedStart && end >= start && end <= last - 33 && BitConverter.ToUInt64(entries, at + 48) == 0,
                    "Unexpected partition range or attributes.");
                ulong count = end - start + 1;
                if (i == 0)
                    Require(count == 64UL * 2048, "Unexpected EFI partition size.");
                else if (i < layout.DataIndex)
                {
                    Require(count >= 512UL * 2048 && count <= 32768UL * 2048 / (ulong)layout.RootCount && count % 2048 == 0,
                        "Unexpected system slot size.");
                    Require(i == 1 || count == layout.Sectors[1], "System slot sizes differ.");
                }
                else
                    Require(count >= 128 * 2048 && count <= 16UL * 1024 * 1024 * 2048 && count % 2048 == 0,
                        "Unexpected factory Data partition size.");
                Require(Encoding.Unicode.GetString(entries, at + 56, 72).TrimEnd('\0') == names[i], "Partition label differs.");
                layout.PartitionGuids[i] = id.ToString();
                layout.Starts[i] = start;
                layout.Sectors[i] = count;
            }
            layout.Bytes = bytes;
            layout.Mbr = mbr;
            layout.Header = primary;
            layout.Entries = entries;
            return layout;
        }

        public static string HashPrefix(Stream stream, long bytes)
        {
            stream.Position = 0;
            byte[] block = new byte[1024 * 1024];
            using (SHA256 hash = SHA256.Create())
            {
                long left = bytes;
                while (left > 0)
                {
                    int read = stream.Read(block, 0, (int)Math.Min(left, block.Length));
                    Require(read > 0, "Truncated image while hashing.");
                    hash.TransformBlock(block, 0, read, block, 0);
                    left -= read;
                }
                hash.TransformFinalBlock(new byte[0], 0, 0);
                return BitConverter.ToString(hash.Hash).Replace("-", "").ToLowerInvariant();
            }
        }

        sealed class MetadataView : Stream
        {
            readonly byte[] prefix, tail;
            readonly long length;
            long position;
            public MetadataView(byte[] prefix, byte[] tail, long length)
            { this.prefix = prefix; this.tail = tail; this.length = length; }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return true; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { return length; } }
            public override long Position { get { return position; } set { position = value; } }
            public override int Read(byte[] buffer, int offset, int count)
            {
                Require(position >= 0 && position < length, "Compressed metadata read is outside the image.");
                byte[] region;
                long index;
                if (position < prefix.Length) { region = prefix; index = position; }
                else if (position >= length - tail.Length) { region = tail; index = position - (length - tail.Length); }
                else throw new InvalidDataException("Only cached GPT metadata may be read during compressed inspection.");
                int read = (int)Math.Min(count, region.Length - index);
                Buffer.BlockCopy(region, (int)index, buffer, offset, read);
                position += read;
                return read;
            }
            public override long Seek(long offset, SeekOrigin origin)
            { Position = checked(offset + (origin == SeekOrigin.Begin ? 0 : origin == SeekOrigin.Current ? Position : Length)); return Position; }
            public override void Flush() { }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        sealed class GzipInput : Stream
        {
            readonly FileStream source;
            public GzipInput(FileStream source) { this.source = source; }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { return source.Length; } }
            public override long Position { get { return source.Position; } set { throw new NotSupportedException(); } }
            public override int Read(byte[] buffer, int offset, int count)
            {
                // Decode the single raw DEFLATE member, reserving its gzip trailer.
                // Byte reads near EOF prevent decoder buffering from concealing
                // a second member or trailing data on .NET Framework and .NET alike.
                long remaining = source.Length - 8 - source.Position;
                if (count == 0) return 0;
                // Do not let older framework decoders silently accept EOF before
                // DEFLATE's final block marker, even if the raw length matches.
                Require(remaining > 0, "Truncated gzip DEFLATE member.");
                int allowed = remaining > 65536 ? (int)Math.Min(count, remaining - 65536) : Math.Min(count, 1);
                return source.Read(buffer, offset, allowed);
            }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void Flush() { }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        static int GzipHeaderByte(FileStream source, ref uint crc, ref int count)
        {
            Require(++count <= 65536 && source.Position < source.Length - 8, "Truncated or oversized gzip header.");
            int value = source.ReadByte();
            Require(value >= 0, "Truncated gzip header.");
            crc = (crc >> 8) ^ CrcTable[(crc ^ (uint)value) & 255];
            return value;
        }

        static DeflateStream OpenGzip(FileStream source)
        {
            Require(source.Length >= 18, "Truncated gzip image.");
            source.Position = 0;
            uint crc = UInt32.MaxValue;
            int count = 0;
            Require(GzipHeaderByte(source, ref crc, ref count) == 0x1f
                && GzipHeaderByte(source, ref crc, ref count) == 0x8b
                && GzipHeaderByte(source, ref crc, ref count) == 8, "Unsupported gzip header.");
            int flags = GzipHeaderByte(source, ref crc, ref count);
            Require((flags & 0xe0) == 0, "Reserved gzip flags are set.");
            for (int i = 0; i < 6; i++) GzipHeaderByte(source, ref crc, ref count);
            if ((flags & 4) != 0)
            {
                int extra = GzipHeaderByte(source, ref crc, ref count);
                extra |= GzipHeaderByte(source, ref crc, ref count) << 8;
                for (int i = 0; i < extra; i++) GzipHeaderByte(source, ref crc, ref count);
            }
            if ((flags & 8) != 0) while (GzipHeaderByte(source, ref crc, ref count) != 0) { }
            if ((flags & 16) != 0) while (GzipHeaderByte(source, ref crc, ref count) != 0) { }
            if ((flags & 2) != 0)
            {
                uint expected = ~crc & 0xffff;
                int actual = GzipHeaderByte(source, ref crc, ref count);
                actual |= GzipHeaderByte(source, ref crc, ref count) << 8;
                Require(actual == expected, "Gzip header checksum differs.");
            }
            return new DeflateStream(new GzipInput(source), CompressionMode.Decompress, true);
        }

        static void ValidateGzipEnd(FileStream source, long rawBytes, uint crc)
        {
            Require(source.Position == source.Length - 8, "Compressed image is truncated or contains trailing data.");
            byte[] trailer = ReadAt(source, source.Length - 8, 8);
            Require(BitConverter.ToUInt32(trailer, 0) == crc, "Compressed image trailer checksum differs.");
            Require(BitConverter.ToUInt32(trailer, 4) == unchecked((uint)rawBytes), "Compressed image trailer length differs.");
        }

        public static FactoryLayout ReadCompressedLayout(FileStream source, long rawBytes, string rawSha256, long compressedBytes, string compressedSha256)
        {
            Require(rawBytes >= 706L * 1024 * 1024 && rawBytes <= 64L * 1024 * 1024 * 1024 && rawBytes % Sector == 0,
                "Compressed raw image length is outside the supported range.");
            Require(compressedBytes >= 18 && source.Length == compressedBytes, "Compressed image length differs from the manifest.");
            Require(HashPrefix(source, compressedBytes) == compressedSha256, "Compressed image hash differs from the manifest.");
            source.Position = 0;
            byte[] prefix = new byte[34 * Sector], tail = new byte[33 * Sector], block = new byte[1024 * 1024];
            long position = 0, tailStart = rawBytes - tail.Length;
            uint crc = UInt32.MaxValue;
            using (DeflateStream gzip = OpenGzip(source))
            using (SHA256 hash = SHA256.Create())
            {
                while (position < rawBytes)
                {
                    int read = gzip.Read(block, 0, (int)Math.Min(block.Length, rawBytes - position));
                    Require(read > 0, "Truncated decompressed factory image.");
                    if (position < prefix.Length)
                        Buffer.BlockCopy(block, 0, prefix, (int)position, (int)Math.Min(read, prefix.Length - position));
                    if (position + read > tailStart)
                    {
                        long first = Math.Max(position, tailStart);
                        Buffer.BlockCopy(block, (int)(first - position), tail, (int)(first - tailStart), (int)(position + read - first));
                    }
                    hash.TransformBlock(block, 0, read, block, 0);
                    crc = UpdateCrc(crc, block, read);
                    position += read;
                }
                Require(gzip.ReadByte() == -1, "Decompressed image exceeds its manifest length.");
                hash.TransformFinalBlock(new byte[0], 0, 0);
                Require(BitConverter.ToString(hash.Hash).Replace("-", "").ToLowerInvariant() == rawSha256,
                    "Decompressed image hash differs from the manifest.");
            }
            ValidateGzipEnd(source, rawBytes, ~crc);
            using (MetadataView metadata = new MetadataView(prefix, tail, rawBytes)) return ReadLayout(metadata, rawBytes);
        }

        public static void ValidateCapacity(long sourceBytes, long targetBytes)
        {
            Require(targetBytes >= sourceBytes && targetBytes <= 16L * 1024 * 1024 * 1024 * 1024
                && targetBytes % Sector == 0 && (targetBytes == sourceBytes || targetBytes - sourceBytes >= 1024 * 1024),
                "Target must fit the image and have at least 1 MiB extra space when larger.");
        }

        // All sizes are MiB. A zero input requests the default for this disk.
        public static long[] PlanAllocation(long targetBytes, long sourceSlot, long sourceData, long slot, long data, bool fillData)
        {
            return PlanAllocation(targetBytes, sourceSlot, sourceData, slot, data, fillData, 2);
        }

        public static long[] PlanAllocation(long targetBytes, long sourceSlot, long sourceData, long slot, long data, bool fillData, int rootCount)
        {
            Require(rootCount == 1 || rootCount == 2, "Unsupported system partition count.");
            Require(targetBytes > 0 && targetBytes <= (16L << 40) && targetBytes % Sector == 0,
                "Unsupported target capacity.");
            long available = (targetBytes / Sector - 33) / 2048 - 65;
            if (slot == 0)
                slot = Math.Max(sourceSlot, Math.Min(8192, Math.Min(available / 2, available - sourceData)) / rootCount);
            Require(slot >= sourceSlot && slot <= 32768 / rootCount, "System capacity must fit the source and total at most 32 GiB.");
            long remaining = available - rootCount * slot;
            Require(!fillData || data == 0, "Choose a Data size or use all remaining space.");
            if (data == 0) {
                long reserve = fillData ? 0 : Math.Min(8192, available / (12 * 1024) * 1024);
                data = Math.Max(sourceData, remaining - reserve);
            }
            Require(data >= sourceData && data <= remaining, "The requested system and Data partitions do not fit this disk.");
            return new long[] {slot, data, remaining - data};
        }

        public static byte[] LayoutBlock(string json)
        {
            byte[] bytes = new UTF8Encoding(false, true).GetBytes(json);
            Require(bytes.Length > 0 && bytes.Length < 4096, "Invalid installed-layout JSON length.");
            byte[] block = new byte[4096];
            Buffer.BlockCopy(bytes, 0, block, 0, bytes.Length);
            for (int i = bytes.Length; i < block.Length - 1; i++) block[i] = (byte)' ';
            block[block.Length - 1] = (byte)'\n';
            return block;
        }

        // Copy one extent, then hash its target bytes. A root has exactly one
        // verified 4 KiB layout record that the installer may personalize.
        static void CopyExtent(Stream input, FileStream target, long destination, long length, bool sparse,
            byte[] buffer, long editAt, byte[] oldBlock, byte[] newBlock, HashAlgorithm whole, ref uint crc, bool gzip)
        {
            long position = 0;
            target.Position = destination;
            using (SHA256 expected = SHA256.Create()) {
                while (position < length) {
                    bool patch = position == editAt;
                    int count = (int)Math.Min(buffer.Length, length - position);
                    if (position < editAt) count = (int)Math.Min(count, editAt - position);
                    if (patch) count = oldBlock.Length;
                    int filled = 0;
                    while (filled < count) {
                        int read = input.Read(buffer, filled, count - filled);
                        Require(read > 0, "Truncated installation extent.");
                        filled += read;
                    }
                    whole.TransformBlock(buffer, 0, count, buffer, 0);
                    if (gzip) crc = UpdateCrc(crc, buffer, count);
                    if (patch) {
                        for (int i = 0; i < count; i++)
                            Require(buffer[i] == oldBlock[i], "The installed-layout extent differs from its authenticated source.");
                        Buffer.BlockCopy(newBlock, 0, buffer, 0, count);
                    }
                    expected.TransformBlock(buffer, 0, count, buffer, 0);
                    if (sparse && Zero(buffer, 0, count)) target.Position += count;
                    else target.Write(buffer, 0, count);
                    position += count;
                }
                expected.TransformFinalBlock(new byte[0], 0, 0);
                target.Flush(true);
                target.Position = destination;
                using (SHA256 actual = SHA256.Create()) {
                    for (long left = length; left > 0;) {
                        int read = target.Read(buffer, 0, (int)Math.Min(left, buffer.Length));
                        Require(read > 0, "Truncated target during extent verification.");
                        actual.TransformBlock(buffer, 0, read, buffer, 0);
                        left -= read;
                    }
                    actual.TransformFinalBlock(new byte[0], 0, 0);
                    Require(Equal(expected.Hash, actual.Hash), "Installed partition readback differs.");
                }
            }
        }

        static void ReadInto(FileStream stream, long offset, byte[] buffer, int count)
        {
            stream.Position = offset;
            for (int filled = 0; filled < count; ) {
                int read = stream.Read(buffer, filled, count - filled);
                Require(read > 0, "Truncated target while checking newly allocated space.");
                filled += read;
            }
        }

        // DEVICE_MANAGE_DATA_SET_ATTRIBUTES followed by one aligned range.
        // Limit the optional discard hint to the exact unused growth extent.
        // TRIM never counts as verification, even when the driver accepts it.
        static bool TryTrim(FileStream disk, long start, long count)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT
                || start <= 0 || count <= 0 || start % 4096 != 0 || count % 4096 != 0)
                return false;
            byte[] request = new byte[48];
            Put32(request, 0, 28);
            Put32(request, 4, 1); // DeviceDsmAction_Trim
            Put32(request, 8, 0x80000000); // DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED
            Put32(request, 20, 32);
            Put32(request, 24, 16);
            Put(request, 32, (ulong)start);
            Put(request, 40, (ulong)count);
            GCHandle pinned = GCHandle.Alloc(request, GCHandleType.Pinned);
            try {
                uint returned;
                return DeviceIoControl(disk.SafeFileHandle, 0x002d9404, pinned.AddrOfPinnedObject(),
                    (uint)request.Length, IntPtr.Zero, 0, out returned, IntPtr.Zero);
            } finally { pinned.Free(); }
        }

        // The initial ext4 filesystems grow into these areas on first boot.
        // Old contents can make even logically free blocks occupy recovery
        // scratch space when the maintenance service creates its sparse copy.
        static void ClearGrowth(FileStream target, long start, long end, byte[] buffer, byte[] zeros)
        {
            // A larger batch amortizes raw-device writes and forced flushes.
            // Every changed block is still read back after the batch is durable.
            const int chunksPerFlush = 256;
            bool trim = true;
            var changedOffsets = new List<long>(chunksPerFlush);
            long batchBytes = (long)buffer.Length * chunksPerFlush;
            for (long batch = start; batch < end; batch += batchBytes) {
                changedOffsets.Clear();
                long batchEnd = Math.Min(end, batch + batchBytes);
                if (trim) trim = TryTrim(target, batch, batchEnd - batch);
                for (long offset = batch; offset < batchEnd; offset += buffer.Length) {
                    int count = (int)Math.Min(end - offset, buffer.Length);
                    ReadInto(target, offset, buffer, count);
                    if (Zero(buffer, 0, count)) continue;
                    // On partly used disks avoid turning a few dirty sectors into
                    // a full 4 MiB write. Coalesce adjacent 64 KiB spans.
                    const int span = 64 * 1024;
                    int dirty = -1;
                    for (int p = 0; p <= count; p += span) {
                        if (p < count && !Zero(buffer, p, Math.Min(span, count - p))) {
                            if (dirty < 0) dirty = p;
                        } else if (dirty >= 0) {
                            target.Position = offset + dirty;
                            target.Write(zeros, 0, p - dirty);
                            dirty = -1;
                        }
                    }
                    if (dirty >= 0) {
                        target.Position = offset + dirty;
                        target.Write(zeros, 0, count - dirty);
                    }
                    changedOffsets.Add(offset);
                }
                if (changedOffsets.Count == 0) continue;
                target.Flush(true);
                foreach (long offset in changedOffsets) {
                    int count = (int)Math.Min(end - offset, buffer.Length);
                    ReadInto(target, offset, buffer, count);
                    Require(Zero(buffer, 0, count), "Old contents remain in newly allocated partition space.");
                }
            }
        }

        public static FactoryLayout InstallAllocated(FileStream source, FileStream target, FactoryLayout original,
            long targetBytes, string sha256, bool compressed, bool sparse, long slotMiB, long dataMiB,
            long[] offsets, byte[] oldBlock, byte[] newBlock)
        {
            ValidateCapacity(original.Bytes, targetBytes);
            long[] plan = PlanAllocation(targetBytes, (long)original.Sectors[1] / 2048,
                (long)original.Sectors[original.DataIndex] / 2048, slotMiB, dataMiB, false, original.RootCount);
            Require(offsets.Length == original.RootCount && oldBlock.Length == 4096 && newBlock.Length == 4096,
                "Invalid factory layout records.");
            for (int i = 0; i < original.RootCount; i++)
                Require(offsets[i] >= 4096 && offsets[i] % 4096 == 0 &&
                    offsets[i] <= (long)original.Sectors[i + 1] * Sector - 4096, "Layout record is outside its system slot.");
            if (sparse) PrepareSparseTarget(target, original.Bytes, targetBytes);
            source.Position = 0;
            byte[] entries = (byte[])original.Entries.Clone();
            ulong start = original.Starts[1];
            for (int i = 1; i <= original.DataIndex; i++) {
                ulong size = (ulong)plan[i == original.DataIndex ? 1 : 0] * 2048;
                Put(entries, i * 128 + 32, start);
                Put(entries, i * 128 + 40, start + size - 1);
                start += size;
            }
            uint crc = UInt32.MaxValue;
            // Sequential 4 MiB transfers keep both image copy and growth cleaning
            // efficient without adding a second buffer or changing either hash.
            byte[] buffer = new byte[4 * 1024 * 1024];
            using (DeflateStream decoder = compressed ? OpenGzip(source) : null)
            using (SHA256 whole = SHA256.Create()) {
                Stream input = compressed ? (Stream)decoder : source;
                long copied = (long)original.Starts[1] * Sector;
                CopyExtent(input, target, 0, copied, sparse, buffer, -1, oldBlock, newBlock, whole, ref crc, compressed);
                for (int i = 1; i <= original.DataIndex; i++) {
                    long length = (long)original.Sectors[i] * Sector;
                    long destination = (long)BitConverter.ToUInt64(entries, i * 128 + 32) * Sector;
                    CopyExtent(input, target, destination, length, sparse, buffer, i < original.DataIndex ? offsets[i - 1] : -1,
                        oldBlock, newBlock, whole, ref crc, compressed);
                    copied += length;
                }
                // The source's padding and backup GPT are authenticated, then
                // replaced with a new backup at the real end of the target.
                while (copied < original.Bytes) {
                    int read = input.Read(buffer, 0, (int)Math.Min(buffer.Length, original.Bytes - copied));
                    Require(read > 0, "Truncated factory trailer.");
                    whole.TransformBlock(buffer, 0, read, buffer, 0);
                    if (compressed) crc = UpdateCrc(crc, buffer, read);
                    copied += read;
                }
                Require(input.ReadByte() == -1, "Installation source exceeds its manifest length.");
                whole.TransformFinalBlock(new byte[0], 0, 0);
                Require(BitConverter.ToString(whole.Hash).Replace("-", "").ToLowerInvariant() == sha256,
                    "Factory image changed during installation.");
            }
            if (compressed) ValidateGzipEnd(source, original.Bytes, ~crc);
            if (!sparse) {
                byte[] zeros = new byte[buffer.Length];
                for (int i = 1; i <= original.DataIndex; i++) {
                    long partitionStart = (long)BitConverter.ToUInt64(entries, i * 128 + 32) * Sector;
                    long writtenEnd = partitionStart + (long)original.Sectors[i] * Sector;
                    long allocatedEnd = ((long)BitConverter.ToUInt64(entries, i * 128 + 40) + 1) * Sector;
                    ClearGrowth(target, writtenEnd, allocatedEnd, buffer, zeros);
                }
            }
            return PublishGpt(target, original, targetBytes, entries, false);
        }

        public static FactoryLayout Install(FileStream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData)
        {
            Require(source.Length == original.Bytes, "Invalid installation source length.");
            source.Position = 0;
            return InstallCore(source, target, original, targetBytes, sha256, growData, false, null);
        }

        public static FactoryLayout InstallSparseFile(FileStream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData)
        {
            Require(source.Length == original.Bytes, "Invalid installation source length.");
            PrepareSparseTarget(target, original.Bytes, targetBytes);
            source.Position = 0;
            return InstallCore(source, target, original, targetBytes, sha256, growData, true, null);
        }

        static void PrepareSparseTarget(FileStream target, long sourceBytes, long targetBytes)
        {
            ValidateCapacity(sourceBytes, targetBytes);
            Require(target.Length == 0 && target.Position == 0 && target.CanWrite
                && !target.Name.StartsWith(@"\\.\", StringComparison.Ordinal),
                "Sparse installation requires a newly created empty file.");
            uint returned;
            Require(DeviceIoControl(target.SafeFileHandle, 0x900c4, IntPtr.Zero, 0, IntPtr.Zero, 0, out returned, IntPtr.Zero),
                "The file target filesystem does not support sparse installation.");
            target.SetLength(targetBytes);
        }

        public static FactoryLayout InstallCompressed(FileStream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData)
        { return InstallCompressedCore(source, target, original, targetBytes, sha256, growData, false); }

        public static FactoryLayout InstallCompressedSparseFile(FileStream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData)
        {
            PrepareSparseTarget(target, original.Bytes, targetBytes);
            return InstallCompressedCore(source, target, original, targetBytes, sha256, growData, true);
        }

        static FactoryLayout InstallCompressedCore(FileStream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData, bool sparseFile)
        {
            source.Position = 0;
            using (DeflateStream gzip = OpenGzip(source))
                return InstallCore(gzip, target, original, targetBytes, sha256, growData, sparseFile, source);
        }

        static FactoryLayout InstallCore(Stream source, FileStream target, FactoryLayout original, long targetBytes, string sha256, bool growData, bool sparseFile, FileStream compressedSource)
        {
            ValidateCapacity(original.Bytes, targetBytes);
            Require(source.CanRead && target.CanRead && target.CanWrite, "Invalid installation handles.");
            target.Position = 0;
            byte[] block = new byte[1024 * 1024];
            long left = original.Bytes;
            uint crc = UInt32.MaxValue;
            while (left > 0)
            {
                int read = source.Read(block, 0, (int)Math.Min(left, block.Length));
                Require(read > 0, "Truncated source during installation.");
                // Only the new empty sparse-file entry point may skip zeros.
                // Physical installation writes every source byte.
                if (sparseFile && Zero(block, 0, read)) target.Position += read;
                else target.Write(block, 0, read);
                if (compressedSource != null) crc = UpdateCrc(crc, block, read);
                left -= read;
            }
            Require(source.ReadByte() == -1, "Installation source exceeds its manifest length.");
            if (compressedSource != null) ValidateGzipEnd(compressedSource, original.Bytes, ~crc);
            target.Flush(true);
            Require(HashPrefix(target, original.Bytes) == sha256, "Installed image readback hash differs.");
            ulong last = (ulong)(targetBytes / Sector - 1);
            byte[] entries = (byte[])original.Entries.Clone();
            if (growData)
            {
                ulong end = (last - 32) / 2048 * 2048 - 1;
                int data = original.DataIndex;
                Require(end >= original.Starts[data] + original.Sectors[data] - 1, "Data growth cannot shrink the factory partition.");
                Put(entries, data * 128 + 40, end);
            }
            return PublishGpt(target, original, targetBytes, entries, targetBytes != original.Bytes);
        }

        static FactoryLayout PublishGpt(FileStream target, FactoryLayout original, long targetBytes, byte[] entries, bool clearSourceBackup)
        {
            ulong last = (ulong)(targetBytes / Sector - 1);
            byte[] primary = (byte[])original.Header.Clone();
            Put32(primary, 88, Crc(entries, entries.Length));
            Put(primary, 32, last);
            Put(primary, 48, last - 33);
            Put32(primary, 16, 0);
            Put32(primary, 16, Crc(primary, 92));
            byte[] backup = (byte[])primary.Clone();
            Put(backup, 24, last);
            Put(backup, 32, 1);
            Put(backup, 72, last - 32);
            Put32(backup, 16, 0);
            Put32(backup, 16, Crc(backup, 92));
            // UEFI requires writing the backup before publishing the primary.
            WriteAt(target, (long)(last - 32) * Sector, entries);
            WriteAt(target, (long)last * Sector, backup);
            target.Flush(true);
            if (clearSourceBackup) WriteAt(target, original.Bytes - 33 * Sector, new byte[33 * Sector]);
            WriteAt(target, 2 * Sector, entries);
            WriteAt(target, Sector, primary);
            byte[] mbr = (byte[])original.Mbr.Clone();
            Put32(mbr, 458, (uint)Math.Min(last, UInt32.MaxValue));
            WriteAt(target, 0, mbr);
            target.Flush(true);
            FactoryLayout actual = ReadLayout(target, targetBytes);
            Require(actual.DiskGuid == original.DiskGuid && Equal(actual.Entries, entries), "Installed layout identity changed.");
            return actual;
        }
    }
}
