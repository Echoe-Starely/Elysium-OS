using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Elysium.Installation.Native;

internal sealed record WindowsInstallDisk(int Number, string Serial, string Model, long Bytes);

internal static class WindowsDisks
{
    private const uint Read = 0x80000000, Write = 0x40000000, ShareReadWrite = 3;
    private const uint StorageProperty = 0x2D1400, DeviceNumber = 0x2D1080;
    private const uint DiskGeometry = 0x700A0, GetDiskAttributes = 0x700F0, SetDiskAttributes = 0x7C0F4;
    private const uint VolumeExtents = 0x560000;
    private const ulong Offline = 1, ReadOnly = 2;
    private const string Control = @"SYSTEM\CurrentControlSet\Control";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern unsafe int DeviceIoControl(SafeFileHandle disk, uint code, byte* input,
        int inputSize, byte* output, int outputSize, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern unsafe uint QueryDosDeviceW(string name, char* buffer, int capacity);

    public static List<WindowsInstallDisk> List(string sourceDirectory)
    {
        var protectedNumbers = ProtectedDisks(sourceDirectory);
        var disks = new List<WindowsInstallDisk>();
        foreach (string name in DosNames(null))
        {
            const string prefix = "PhysicalDrive";
            if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || !int.TryParse(name.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int number)
                || protectedNumbers.Contains(number)) continue;
            try
            {
                using var device = Open(Physical(number), Read, ShareReadWrite);
                disks.Add(Identify(device, number));
            }
            catch (Win32Exception) { /* Removed devices and inaccessible media cannot be targets. */ }
            catch (InvalidDataException) { /* Unsupported, read-only or unidentifiable media. */ }
        }
        disks.Sort((a,b) => a.Number.CompareTo(b.Number));
        return disks;
    }

    public static FileStream OpenForInstallation(string sourceDirectory, WindowsInstallDisk expected)
    {
        if (expected == null || expected.Number < 0 || ProtectedDisks(sourceDirectory).Contains(expected.Number))
            throw new InvalidDataException("所选磁盘承载安装包或当前启动系统。");
        string path = Physical(expected.Number);
        bool changed = false;
        try
        {
            using (var management = Open(path, Read | Write, ShareReadWrite))
            {
                RequireIdentity(management, expected);
                if ((Attributes(management) & Offline) == 0)
                {
                    SetOffline(management, true);
                    changed = true;
                }
                if ((Attributes(management) & Offline) == 0) throw new IOException("目标磁盘未能脱机。");
            }
            if (ProtectedDisks(sourceDirectory).Contains(expected.Number))
                throw new InvalidDataException("目标磁盘已成为受保护的源盘或启动盘。");
            var exclusive = Open(path, Read | Write, 0);
            try
            {
                RequireIdentity(exclusive, expected);
                if ((Attributes(exclusive) & Offline) == 0) throw new IOException("目标磁盘脱机状态已变化。");
                return new FileStream(exclusive, FileAccess.ReadWrite, 1, false);
            }
            catch { exclusive.Dispose(); throw; }
        }
        catch
        {
            // No payload has been written. Restore the original state only on the same disk.
            if (changed)
            {
                using var management = Open(path, Read | Write, ShareReadWrite);
                RequireIdentity(management, expected);
                SetOffline(management, false);
            }
            throw;
        }
    }

    private static string Physical(int number) => @"\\.\PhysicalDrive" + number.ToString(CultureInfo.InvariantCulture);

    private static void RequireIdentity(SafeFileHandle device, WindowsInstallDisk expected)
    {
        if (Identify(device, expected.Number) != expected)
            throw new InvalidDataException("目标磁盘的序号、序列号、型号或容量已变化，请重新选择。");
    }

    private static WindowsInstallDisk Identify(SafeFileHandle device, int number)
    {
        byte[] id = ControlIo(device, DeviceNumber, null, 12, 12);
        byte[] descriptor = Descriptor(device);
        byte[] geometry = ControlIo(device, DiskGeometry, null, 256, 32);
        return ReadIdentity(number, id, descriptor, geometry, Attributes(device));
    }

    internal static WindowsInstallDisk ReadIdentity(int number, byte[] id, byte[] descriptor, byte[] geometry, ulong attributes)
    {
        if (id.Length < 12 || descriptor.Length < 36 || geometry.Length < 32)
            throw new InvalidDataException("磁盘标识记录不完整。");
        if (U32(id, 0) != 7 || U32(id, 4) != number)
            throw new InvalidDataException("目标设备编号不匹配。");
        if (descriptor[8] != 0 || descriptor[10] != 0 || U32(descriptor, 28) is not (3 or 8 or 11 or 17))
            throw new InvalidDataException("只支持内置 ATA、RAID、SATA 或 NVMe 磁盘。");
        long bytes = BinaryPrimitives.ReadInt64LittleEndian(geometry.AsSpan(24));
        if (U32(geometry, 20) != 512 || bytes <= 0 || bytes % 512 != 0 || (attributes & ReadOnly) != 0)
            throw new InvalidDataException("目标磁盘的容量、扇区大小或写入状态不受支持。");
        string model = DescriptorText(descriptor, 16), serial = DescriptorText(descriptor, 24);
        if (serial.Length == 0 || model.Length == 0) throw new InvalidDataException("磁盘缺少可核对的型号或序列号。");
        return new WindowsInstallDisk(number, serial, model, bytes);
    }

    private static ulong Attributes(SafeFileHandle disk) =>
        BinaryPrimitives.ReadUInt64LittleEndian(ControlIo(disk, GetDiskAttributes, null, 16, 16).AsSpan(8));

    private static void SetOffline(SafeFileHandle disk, bool offline)
    {
        // SET_DISK_ATTRIBUTES, Persist=FALSE. Reboot returns to normal disk policy.
        byte[] attributes = new byte[40];
        BinaryPrimitives.WriteUInt32LittleEndian(attributes, 40);
        BinaryPrimitives.WriteUInt64LittleEndian(attributes.AsSpan(8), offline ? Offline : 0);
        BinaryPrimitives.WriteUInt64LittleEndian(attributes.AsSpan(16), Offline);
        ControlIo(disk, SetDiskAttributes, attributes, 0, 0);
    }

    private static byte[] Descriptor(SafeFileHandle device)
    {
        byte[] query = new byte[12]; // StorageDeviceProperty, PropertyStandardQuery
        uint size = U32(ControlIo(device, StorageProperty, query, 8, 8), 4);
        if (size < 36 || size > 65536) throw new InvalidDataException("存储设备标识长度异常。");
        return ControlIo(device, StorageProperty, query, (int)size, (int)size);
    }

    private static string DescriptorText(byte[] descriptor, int field)
    {
        uint offset = U32(descriptor, field);
        if (offset < 36 || offset >= descriptor.Length) return string.Empty;
        int start = (int)offset, end = Array.IndexOf(descriptor, (byte)0, start);
        if (end < 0 || end-start > 256) return string.Empty;
        for (int i=start; i<end; i++) if (descriptor[i] < 32 || descriptor[i] > 126) return string.Empty;
        return Encoding.ASCII.GetString(descriptor, start, end-start).Trim();
    }

    private static HashSet<int> ProtectedDisks(string sourceDirectory)
    {
        using var pe = Registry.LocalMachine.OpenSubKey(Control + @"\MiniNT");
        using var user = WindowsIdentity.GetCurrent();
        if (pe == null || !Environment.Is64BitProcess || !new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("请在 64 位 Windows PE 中以管理员身份运行安装器。");
        var source = new DirectoryInfo(sourceDirectory);
        if (!source.Exists) throw new DirectoryNotFoundException("安装包目录不存在。");
        for (var current = source; current != null; current = current.Parent)
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("无法核对重解析路径所在的安装盘。");
        using var update = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wpeutil.exe"), "UpdateBootInfo")
        { UseShellExecute = false, CreateNoWindow = true });
        if (update == null || !update.WaitForExit(15000) || update.ExitCode != 0)
            throw new IOException("无法读取 Windows PE 的启动来源。");
        using var control = Registry.LocalMachine.OpenSubKey(Control);
        string kind = control?.GetValue("PEBootType") as string ?? "";
        var numbers = new HashSet<int>();
        bool ram = kind.StartsWith("Ramdisk:", StringComparison.OrdinalIgnoreCase);
        if (kind.Equals("Ramdisk:SourceIdentified", StringComparison.OrdinalIgnoreCase))
        {
            string bootDrive = control.GetValue("PEBootRamdiskSourceDrive") as string;
            ProtectDrive(bootDrive, false, numbers);
        }
        else if (kind.Equals("Ramdisk:SourceUnidentified", StringComparison.OrdinalIgnoreCase))
            throw new IOException("PE 无法识别自己的启动盘。请将安装包解压到微 PE 启动 U 盘，拔出其他启动 U 盘，再从这只 U 盘启动安装。");
        else if (!kind.Equals("Ramdisk:OpticalDrive", StringComparison.OrdinalIgnoreCase)
             && !kind.Equals("Flat", StringComparison.OrdinalIgnoreCase) && !kind.Equals("Remote", StringComparison.OrdinalIgnoreCase))
            throw new IOException("无法确定 Windows PE 从哪块介质启动。");
        ProtectDrive(Path.GetPathRoot(Environment.SystemDirectory), ram || kind.Equals("Remote", StringComparison.OrdinalIgnoreCase), numbers);
        ProtectDrive(source.Root.FullName, ram || kind.Equals("Remote", StringComparison.OrdinalIgnoreCase), numbers);
        using var setup = Registry.LocalMachine.OpenSubKey(@"SYSTEM\Setup");
        if (setup?.GetValue("SystemPartition") is string system && system.Length != 0)
            ProtectNtVolume(system, ram, numbers);
        return numbers;
    }

    private static void ProtectDrive(string root, bool ramAllowed, HashSet<int> numbers)
    {
        string drive = (root ?? "").TrimEnd('\\');
        if (drive.Length == 1) drive += ":";
        if (drive.Length != 2 || !char.IsAsciiLetter(drive[0]) || drive[1] != ':')
            throw new IOException("安装介质或系统所在的驱动器无法识别。");
        string[] devices = DosNames(drive);
        if (devices.Length == 0) throw new IOException("无法取得驱动器的实际设备。");
        ProtectNtVolume(devices[0], ramAllowed, numbers);
    }

    private static void ProtectNtVolume(string ntPath, bool ramAllowed, HashSet<int> numbers)
    {
        if (!ntPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) || ntPath.Contains(".."))
            throw new IOException("无法识别启动卷设备路径。");
        if (ramAllowed && ntPath.StartsWith(@"\Device\Ramdisk", StringComparison.OrdinalIgnoreCase)) return;
        using var volume = Open(@"\\?\GLOBALROOT" + ntPath, 0, ShareReadWrite);
        if (ntPath.StartsWith(@"\Device\CdRom", StringComparison.OrdinalIgnoreCase))
        {
            byte[] d = Descriptor(volume);
            if (d[8] == 5 && U32(d,28) is 1 or 2 or 3 or 7 or 11) return;
            throw new IOException("无法核对虚拟光驱的底层安装盘。");
        }
        byte[] extents = ControlIo(volume, VolumeExtents, null, 65536, 32);
        uint n = U32(extents,0);
        if (n == 0 || n > (extents.Length-8)/24) throw new IOException("无法核对磁盘卷的物理范围。");
        for (int i=0; i<n; i++) numbers.Add(checked((int)U32(extents,8+i*24)));
    }

    private static uint U32(byte[] bytes, int at) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(at));

    private static SafeFileHandle Open(string name, uint access, uint share)
    {
        var result = CreateFileW(name, access, share, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (!result.IsInvalid) return result;
        int error = Marshal.GetLastWin32Error();
        result.Dispose();
        throw new Win32Exception(error);
    }

    private static unsafe string[] DosNames(string name)
    {
        for (int size=512; size<=1024*1024; size*=2)
        {
            char[] chars = new char[size];
            fixed (char* pointer = chars)
            {
                uint count = QueryDosDeviceW(name, pointer, size);
                if (count != 0) return new string(chars,0,(int)count).Split('\0',StringSplitOptions.RemoveEmptyEntries);
                int error=Marshal.GetLastWin32Error();
                if (error != 122) throw new Win32Exception(error);
            }
        }
        throw new IOException("本机设备列表超出可核对范围。");
    }

    private static unsafe byte[] ControlIo(SafeFileHandle handle, uint code, byte[] input, int capacity, int minimum)
    {
        var result=new byte[capacity];
        fixed (byte* src=input, dst=result)
        {
            if (DeviceIoControl(handle,code,src,input?.Length ?? 0,dst,capacity,out int used,IntPtr.Zero) == 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (used < minimum || used > capacity) throw new InvalidDataException("Windows 返回了不完整的磁盘信息。");
            Array.Resize(ref result,used);
        }
        return result;
    }
}
