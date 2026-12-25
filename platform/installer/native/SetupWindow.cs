using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace Elysium.Installation.Native;

// A standard Windows dialog works with the USER32 controls included in Windows PE.
internal static unsafe class SetupWindow
{
    private const string Title = "Elysium OS 安装";
    private const int Disk = 101, SystemSize = 102, AppSize = 103, Fill = 104, Preview = 105;
    private const int Status = 106, Install = 107, Refresh = 108, Close = 2;
    private const uint Init = 0x110, Command = 0x111, WindowClose = 0x10, Completed = 0x8001;
    private static readonly string Folder = AppContext.BaseDirectory;
    private static FactoryPackage package;
    private static List<WindowsInstallDisk> disks = new();
    private static bool checking, writing, updating, finished;
    private static Action onCompleted;
    private static nint dialog;

    [DllImport("user32", ExactSpelling = true)] private static extern nint DialogBoxIndirectParamW(nint instance, void* template, nint owner, delegate* unmanaged[Stdcall]<nint,uint,nuint,nint,nint> callback, nint param);
    [DllImport("kernel32", CharSet = CharSet.Unicode)] private static extern nint GetModuleHandleW(string name);
    [DllImport("user32")] private static extern bool EndDialog(nint window, nint result);
    [DllImport("user32")] private static extern nint GetDlgItem(nint window, int id);
    [DllImport("user32")] private static extern bool EnableWindow(nint window, bool enable);
    [DllImport("user32", CharSet = CharSet.Unicode)] private static extern bool SetDlgItemTextW(nint window, int id, string text);
    [DllImport("user32", EntryPoint = "GetDlgItemTextW", ExactSpelling = true)] private static extern int GetText(nint window, int id, char* buffer, int length);
    [DllImport("user32", ExactSpelling = true)] private static extern nint SendMessageW(nint window, uint message, nuint wparam, nint lparam);
    [DllImport("user32", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)] private static extern nint SendString(nint window, uint message, nuint wparam, string text);
    [DllImport("user32", ExactSpelling = true)] private static extern bool PostMessageW(nint window, uint message, nuint wparam, nint lparam);
    [DllImport("user32", CharSet = CharSet.Unicode)] private static extern int MessageBoxW(nint window, string text, string caption, uint flags);
    [DllImport("user32")] private static extern uint IsDlgButtonChecked(nint window, int id);
    [DllImport("user32")] private static extern bool CheckDlgButton(nint window, int id, uint state);

    private static int Main()
    {
        try {
            byte[] template = CreateTemplate();
            fixed (byte* p = template) {
                if (DialogBoxIndirectParamW(GetModuleHandleW(null), p, 0, &Handle, 0) != -1) return 0;
            }
            throw new IOException("无法创建安装窗口。");
        } catch (Exception e) {
            MessageBoxW(0, e.Message, Title, 0x10);
            return 1;
        } finally { if (!checking) package?.Dispose(); }
    }

    private static byte[] CreateTemplate()
    {
        using var data = new MemoryStream();
        using var w = new BinaryWriter(data, Encoding.Unicode, true);
        void Word(int n) => w.Write((ushort)n);
        void String(string s) { w.Write(Encoding.Unicode.GetBytes(s)); Word(0); }
        const uint child = 0x50000000, tab = 0x10000, border = 0x800000;
        const int button = 0x80, edit = 0x81, label = 0x82, combo = 0x85;
        const int Count = 13;
        w.Write(0x80C808C0u); w.Write(0u); Word(Count); Word(0); Word(0); Word(340); Word(230);
        Word(0); Word(0); String(Title); Word(9); String("Microsoft YaHei UI");
        void Item(int id, int cls, string text, int x, int y, int width, int height, uint style = 0) {
            while ((data.Position & 3) != 0) w.Write((byte)0);
            w.Write(child | style); w.Write(0u); Word(x); Word(y); Word(width); Word(height);
            Word(id); Word(0xffff); Word(cls); String(text); Word(0);
        }
        Item(-1, label, "安装目标磁盘", 12, 11, 305, 12);
        Item(Disk, combo, "", 12, 26, 316, 84, tab | 0x200003);
        Item(-1, label, "系统总计（MiB）", 12, 55, 140, 12);
        Item(-1, label, "应用与文件（MiB）", 174, 55, 150, 12);
        Item(SystemSize, edit, "", 12, 70, 146, 16, tab | border | 0x2080);
        Item(AppSize, edit, "", 174, 70, 154, 16, tab | border | 0x2080);
        Item(Fill, button, "把剩余空间全部分给应用", 12, 94, 300, 14, tab | 3);
        Item(Preview, label, "", 12, 114, 316, 24);
        Item(Status, label, "正在校验安装包…", 12, 143, 316, 41);
        Item(Refresh, button, "重新检测", 12, 201, 64, 19, tab);
        Item(Install, button, "安装到此磁盘", 165, 201, 92, 19, tab);
        Item(Close, button, "关闭", 264, 201, 64, 19, tab);
        Item(-1, label, "1 GiB = 1024 MiB", 12, 183, 170, 12);
        return data.ToArray();
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static nint Handle(nint window, uint msg, nuint wparam, nint lparam)
    {
        try {
            if (msg == Init) { dialog = window; Inspect(); return 1; }
            if (msg == Completed) { Interlocked.Exchange(ref onCompleted, null)?.Invoke(); return 1; }
            int id = (int)(wparam & 0xffff);
            if (msg == WindowClose || msg == Command && id == Close) {
                if (!writing) EndDialog(window, 0);
                return 1;
            }
            if (msg != Command || updating || checking || writing || finished) return 0;
            int notification = (int)((wparam >> 16) & 0xffff);
            if (id == Refresh) Inspect();
            else if (id == Disk && notification == 1) Defaults();
            else if (id == Fill || (id == SystemSize || id == AppSize) && notification == 0x300) UpdatePlan();
            else if (id == Install) Confirm();
            else return 0;
            return 1;
        } catch (Exception e) {
            Say(Status, e.Message); Enabled(Install, false);
            return 1;
        }
    }

    private static void Say(int id, string text) => SetDlgItemTextW(dialog, id, text);
    private static void Enabled(int id, bool enable) => EnableWindow(GetDlgItem(dialog, id), enable);
    private static WindowsInstallDisk Selected() {
        int index = (int)SendMessageW(GetDlgItem(dialog, Disk), 0x147, 0, 0);
        return index >= 0 && index < disks.Count ? disks[index] : null;
    }
    private static long Number(int id) {
        char* buffer = stackalloc char[32];
        int count = GetText(dialog, id, buffer, 32);
        if (long.TryParse(new ReadOnlySpan<char>(buffer,count), NumberStyles.None, CultureInfo.InvariantCulture, out long n) && n > 0) return n;
        throw new InvalidDataException("请填写大于零的整数容量，单位为 MiB。");
    }
    private static FactoryAllocation Plan(WindowsInstallDisk d) {
        bool fill = IsDlgButtonChecked(dialog,Fill) == 1;
        return package.Plan(d.Bytes, Number(SystemSize), fill ? 0 : Number(AppSize), fill);
    }
    private static string GiB(long mib) => (mib / 1024.0).ToString("0.##", CultureInfo.InvariantCulture);
    private static string Describe(FactoryAllocation p) => $"系统 {GiB(p.SystemMiB)} GiB，应用 {GiB(p.ApplicationMiB)} GiB，预留 {GiB(p.ReservedMiB)} GiB";
    private static string DiskName(WindowsInstallDisk d) => $"磁盘 {d.Number}    {d.Model}    {GiB(d.Bytes / 1048576)} GiB    序列号 {d.Serial}";

    private static void Run(Action work, Action ok, Action<string> fail) {
        var thread = new Thread(() => {
            Action done = ok;
            try { work(); } catch (Exception e) { string error = e.Message; done = () => fail(error); }
            Interlocked.Exchange(ref onCompleted, done);
            PostMessageW(dialog, Completed, 0, 0);
        }) { IsBackground = true };
        thread.Start();
    }
    private static void Controls(bool enable) {
        foreach (int id in new[] { Disk, SystemSize, AppSize, Fill, Install, Refresh }) Enabled(id, enable);
        Enabled(Close, !writing);
    }
    private static void Inspect() {
        checking = true; Controls(false); Say(Preview,"");
        Say(Status, package == null ? "正在校验安装包，随后会列出可安装的内置磁盘。" : "正在检测内置磁盘…");
        SendMessageW(GetDlgItem(dialog, Disk), 0x14b, 0, 0);
        disks.Clear();
        Run(() => { package ??= FactoryPackage.Open(Folder); disks = WindowsDisks.List(Folder); },
            () => {
                checking = false; Controls(true); updating = true;
                foreach (var disk in disks) SendString(GetDlgItem(dialog, Disk), 0x143, 0, DiskName(disk));
                if (disks.Count == 1) SendMessageW(GetDlgItem(dialog, Disk), 0x14e, 0, 0);
                updating = false; Defaults();
                Say(Status, disks.Count == 0 ? "未找到可安装的内置磁盘。请确认 PE 能识别 SSD，并将安装包放在微PE启动 U 盘的数据分区。" : "请核对目标磁盘。安装将清空这块盘上的系统、配置和文件。");
            },
            err => { checking = false; Enabled(Refresh,true); Say(Status,err); });
    }
    private static void Defaults() {
        var disk = Selected();
        if (disk != null) {
            var plan = package.Plan(disk.Bytes,0,0,false);
            updating = true;
            try {
                CheckDlgButton(dialog,Fill,0);
                Say(SystemSize,plan.SystemMiB.ToString(CultureInfo.InvariantCulture));
                Say(AppSize,plan.ApplicationMiB.ToString(CultureInfo.InvariantCulture));
            } finally { updating = false; }
        }
        UpdatePlan();
    }
    private static void UpdatePlan() {
        var disk = Selected();
        Enabled(AppSize,disk != null && IsDlgButtonChecked(dialog,Fill) == 0);
        Enabled(SystemSize,disk != null); Enabled(Fill,disk != null); Enabled(Install,false);
        if (disk == null) { Say(Preview,"请选择目标磁盘。"); return; }
        try { Say(Preview,Describe(Plan(disk))); Enabled(Install,true); }
        catch (Exception e) { Say(Preview,e.Message); }
    }
    private static void Confirm() {
        var target = Selected();
        if (target == null) return;
        var plan = Plan(target);
        if (MessageBoxW(dialog,"将清空以下磁盘上的全部数据。\n\n"+DiskName(target)+"\n"+Describe(plan)+"\n\n确认清空并安装？",Title,0x134) != 6) return;
        writing = true; Controls(false);
        Say(Status,"正在写入并回读校验，请保持供电，将 U 盘留在设备上。");
        Run(() => { using var stream = WindowsDisks.OpenForInstallation(Folder,target); package.Install(stream,plan); },
            () => { writing = false; finished = true; Enabled(Close,true); Say(Status,"安装完成，已回读校验。关闭窗口并关机，拔出 PE 启动盘后从内置 SSD 启动。"); },
            err => { writing = false; Enabled(Close,true); Enabled(Refresh,true); Say(Status,"安装未完成。"+err); });
    }
}
