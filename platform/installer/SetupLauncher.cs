using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

internal static class SetupLauncher
{
    [STAThread]
    private static void Main()
    {
        try
        {
            string folder = AppDomain.CurrentDomain.BaseDirectory;
            string setup = Path.Combine(folder, "Show-ElysiumSetup.ps1");
            if (!File.Exists(setup))
                throw new FileNotFoundException("请把首装包完整解压到同一个目录，再打开安装程序。");

            string powerShell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            if (!File.Exists(powerShell))
                throw new FileNotFoundException("此 PE 缺少 Windows PowerShell。请使用带 PowerShell 和 StorageWMI 的 x64 Windows PE。");

            var start = new ProcessStartInfo(powerShell)
            {
                Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -File \"" + setup + "\"",
                WorkingDirectory = folder,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (Process process = Process.Start(start))
            {
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException("安装窗口启动失败。请确认 PE 包含 .NET 和 Windows PowerShell。");
            }
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, "Elysium OS 安装", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
