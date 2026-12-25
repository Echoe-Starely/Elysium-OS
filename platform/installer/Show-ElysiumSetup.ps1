#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$installer = Join-Path $PSScriptRoot 'Install-ElysiumFactory.ps1'
$manifest = Join-Path $PSScriptRoot 'image.json'
$factoryCode = Join-Path $PSScriptRoot 'FactoryImage.cs'
$imageName = 'elysium-os-x86-64-uefi-ab-development.img'
if (Test-Path -LiteralPath $manifest -PathType Leaf) {
    try {
        $imageInfo = [IO.File]::ReadAllText($manifest) | ConvertFrom-Json
        if ($imageInfo.layout.layout -ceq 'elysium-single-v1-development') {
            $imageName = 'elysium-os-x86-64-uefi-single-development.img'
            $rootCount = 1
            $firstRoot = 'system'
        } elseif ($imageInfo.layout.layout -ceq 'elysium-ab-v1-development') {
            $rootCount = 2
            $firstRoot = 'A'
        } else { throw 'Unknown factory layout.' }
        if ($imageInfo.image.filename -cne $imageName) { throw 'Unexpected image filename.' }
        if ($imageInfo.PSObject.Properties.Name -contains 'compressedImage') {
            if ($imageInfo.compressedImage.format -cne 'gzip' -or
                $imageInfo.compressedImage.filename -cne ($imageName + '.gz')) {
                throw 'Unsupported compressed image.'
            }
            $imageName = $imageInfo.compressedImage.filename
        }
    } catch {
        [void][Windows.Forms.MessageBox]::Show('镜像清单无效，请重新解压完整安装包。', 'Elysium OS 安装', 'OK', 'Error')
        return
    }
}
$image = Join-Path $PSScriptRoot $imageName
if (@($installer, $manifest, $factoryCode, $image).Where({ !(Test-Path -LiteralPath $_ -PathType Leaf) }).Count) {
    [void][Windows.Forms.MessageBox]::Show('请把首装包完整解压到同一个目录，再打开安装程序。', 'Elysium OS 安装', 'OK', 'Error')
    return
}

$form = [Windows.Forms.Form]::new()
$form.Text = '安装 Elysium OS'
$form.StartPosition = 'CenterScreen'
$customLayout = $imageInfo.PSObject.Properties.Name -contains 'installLayout'
if ($customLayout) { Add-Type -Path $factoryCode }
$form.ClientSize = [Drawing.Size]::new(744, $(if ($customLayout) { 442 } else { 350 }))
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.TopMost = $false
$form.AutoScaleMode = 'Dpi'

$layout = [Windows.Forms.TableLayoutPanel]::new()
$layout.Dock = 'Fill'
$layout.Padding = [Windows.Forms.Padding]::new(16)
$layout.ColumnCount = 1
$layout.RowCount = 6
foreach ($height in 42, 0, $(if ($customLayout) { 92 } else { 1 }), 42, 19, 46) {
    $style = if ($height) { [Windows.Forms.RowStyle]::new('Absolute', $height) } else { [Windows.Forms.RowStyle]::new('Percent', 100) }
    [void]$layout.RowStyles.Add($style)
}
$form.Controls.Add($layout)

$heading = [Windows.Forms.Label]::new()
$heading.Text = '选择 Elysium OS 的系统盘。安装会清空所选磁盘的所有分区。'
$heading.Dock = 'Fill'
$heading.TextAlign = 'MiddleLeft'
$layout.Controls.Add($heading, 0, 0)

$disks = [Windows.Forms.ListView]::new()
$disks.Name = 'TargetDisks'
$disks.AccessibleName = '可安装的内置磁盘'
$disks.Dock = 'Fill'
$disks.View = 'Details'
$disks.FullRowSelect = $true
$disks.HideSelection = $false
$disks.MultiSelect = $false
foreach ($column in @(@('磁盘', 65), @('型号', 218), @('容量', 96), @('序列号', 193), @('盘符', 118))) {
    [void]$disks.Columns.Add([string]$column[0], [int]$column[1])
}
$layout.Controls.Add($disks, 0, 1)

$budgets = [Windows.Forms.FlowLayoutPanel]::new()
$budgets.Dock = 'Fill'
$budgets.Visible = $customLayout
$layout.Controls.Add($budgets, 0, 2)
function Add-BudgetInput([string]$Text, [int]$Maximum, [int]$Step) {
    $label = [Windows.Forms.Label]::new()
    $label.AutoSize = $true
    $label.Text = $Text
    $label.Margin = [Windows.Forms.Padding]::new(3,7,3,0)
    $budgets.Controls.Add($label)
    $input = [Windows.Forms.NumericUpDown]::new()
    $input.Maximum = $Maximum
    $input.Increment = $Step
    $input.Width = 100
    $input.AccessibleName = $Text
    $budgets.Controls.Add($input)
    return $input
}
$systemBudget = Add-BudgetInput '系统总计（MiB，0 自动）' 32768 1024
$applicationBudget = Add-BudgetInput '应用（MiB，0 自动）' 16777216 1024
$fillData = [Windows.Forms.CheckBox]::new()
$fillData.Text = '把剩余空间全部分给应用'
$fillData.AutoSize = $true
$budgets.Controls.Add($fillData)
$budgets.SetFlowBreak($fillData, $true)
$allocationInfo = [Windows.Forms.Label]::new()
$allocationInfo.AutoSize = $true
$allocationInfo.Margin = [Windows.Forms.Padding]::new(3,8,0,0)
$budgets.Controls.Add($allocationInfo)

$status = [Windows.Forms.Label]::new()
$status.Dock = 'Fill'
$status.TextAlign = 'MiddleLeft'
$layout.Controls.Add($status, 0, 3)

$progress = [Windows.Forms.ProgressBar]::new()
$progress.Dock = 'Fill'
$progress.Style = 'Marquee'
$progress.Visible = $false
$layout.Controls.Add($progress, 0, 4)

$buttons = [Windows.Forms.FlowLayoutPanel]::new()
$buttons.Dock = 'Fill'
$buttons.FlowDirection = 'RightToLeft'
$buttons.WrapContents = $false
$layout.Controls.Add($buttons, 0, 5)

$close = [Windows.Forms.Button]::new()
$close.Text = '关闭'
$install = [Windows.Forms.Button]::new()
$install.Text = '安装到此磁盘'
$install.Enabled = $false
$refresh = [Windows.Forms.Button]::new()
$refresh.Text = '刷新磁盘'
foreach ($button in $close, $install, $refresh) {
    $button.AutoSize = $true
    $button.MinimumSize = [Drawing.Size]::new(106, 30)
    $buttons.Controls.Add($button)
}

$script:operation = $null
$script:complete = $false
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 150

function Update-Buttons {
    $idle = $null -eq $script:operation
    $disks.Enabled = $idle -and !$script:complete
    $install.Enabled = $disks.Enabled -and $disks.SelectedItems.Count -eq 1
    $budgets.Enabled = $install.Enabled
    if ($customLayout -and $install.Enabled) {
        try {
            if ([long]$systemBudget.Value % $rootCount) { throw '系统总容量须为偶数 MiB，以平分给 A、B 两个槽。' }
            $allocation = [Elysium.Installation.FactoryImage]::PlanAllocation([long]$disks.SelectedItems[0].Tag.bytes,
                [long]($imageInfo.layout.partitions.$firstRoot.sectors / 2048), [long]($imageInfo.layout.partitions.data.sectors / 2048),
                [long]($systemBudget.Value / $rootCount), [long]$applicationBudget.Value, [bool]$fillData.Checked, $rootCount)
            $systemLabel = if ($rootCount -eq 1) { '系统' } else { '系统 A、B 各' }
            $allocationInfo.Text = '{0} {1:N0} MiB，应用 {2:N0} MiB，预留维护空间 {3:N0} MiB。' -f $systemLabel,$allocation[0],$allocation[1],$allocation[2]
        } catch {
            $allocationInfo.Text = '容量无效。请核对系统和应用容量是否适合此磁盘。'
            $install.Enabled = $false
        }
    } elseif ($customLayout -and !$disks.SelectedItems.Count) {
        $allocationInfo.Text = '选择磁盘后显示系统、应用和预留容量。'
    }
    $refresh.Enabled = $idle -and !$script:complete
    $close.Enabled = $idle
    $progress.Visible = !$idle
}

function Start-Operation([string]$Kind, [hashtable]$Arguments, [string]$Message) {
    $worker = [PowerShell]::Create()
    try {
        [void]$worker.AddCommand($installer).AddParameter('ImageManifest', $manifest).AddParameter('AllowDevelopment')
        foreach ($entry in $Arguments.GetEnumerator()) {
            [void]$worker.AddParameter($entry.Key, $entry.Value)
        }
        $script:operation = @{ kind = $Kind; worker = $worker; result = $worker.BeginInvoke() }
        $status.Text = $Message
        Update-Buttons
        $timer.Start()
    } catch {
        $worker.Dispose()
        $script:operation = $null
        Update-Buttons
        $status.Text = $_.Exception.Message
    }
}

function Find-Disks {
    $disks.Items.Clear()
    Start-Operation 'list' @{ ListDisks = $true } '正在校验安装镜像并查找内置磁盘…'
}

function Show-Disks($Result) {
    if ($Result.status -cne 'VERIFIED' -or !$Result.readOnly) { throw '安装镜像未通过检查。' }
    foreach ($target in $Result.disks) {
        $item = [Windows.Forms.ListViewItem]::new([string]$target.number)
        $item.Tag = $target
        $letters = if ($target.driveLetters.Count) { $target.driveLetters -join ', ' } else { '无盘符' }
        foreach ($value in @($target.model, ('{0:0.##} GB' -f ($target.bytes / 1e9)), $target.serialNumber, $letters)) {
            [void]$item.SubItems.Add([string]$value)
        }
        [void]$disks.Items.Add($item)
    }
    switch ($disks.Items.Count) {
        0 { $status.Text = '没有找到符合条件的内置磁盘。检查 PE 是否已识别 SSD，再刷新列表。' }
        1 {
            $disks.Items[0].Selected = $true
            $status.Text = '已选中唯一可安装的内置磁盘。请核对型号、容量和序列号。'
        }
        default { $status.Text = '有多块可安装的内置磁盘。请选择要作为系统盘的那一块。' }
    }
}

$timer.Add_Tick({
    $operation = $script:operation
    if (!$operation.result.IsCompleted) { return }
    $timer.Stop()
    try {
        $rows = $operation.worker.EndInvoke($operation.result)
        if ($operation.worker.Streams.Error.Count) { throw $operation.worker.Streams.Error[0] }
        if ($rows.Count -ne 1) { throw '安装脚本没有返回完整结果。' }
        $result = $rows[0]
        if ($operation.kind -eq 'list') {
            Show-Disks $result
        } else {
            if ($result.status -cne 'INSTALLED' -or !$result.imageReadbackVerified -or !$result.gptCopiesVerified) {
                throw '写盘未完成校验。'
            }
            $script:complete = $true
            $status.Text = '安装完成并通过校验。关闭窗口，拔掉 PE U 盘，从内置 SSD 启动。'
            [void][Windows.Forms.MessageBox]::Show($form, $status.Text, '安装完成', 'OK', 'Information')
        }
    } catch {
        $errorText = $_.Exception.Message
        if ($errorText -like '*requires Windows PE*') { $errorText = '请从 x64 Windows PE 启动软路由，再运行此程序。' }
        if ($errorText -like '*StorageWMI*') { $errorText = '此 PE 缺少磁盘管理组件 StorageWMI。' }
        if ($operation.kind -eq 'install') { $disks.Items.Clear() }
        $status.Text = '操作未完成。'
        [void][Windows.Forms.MessageBox]::Show($form, $errorText, 'Elysium OS 安装', 'OK', 'Error')
    } finally {
        $operation.worker.Dispose()
        $script:operation = $null
        Update-Buttons
    }
})

$form.Add_Shown({ Find-Disks })
$refresh.Add_Click({ Find-Disks })
$close.Add_Click({ $form.Close() })
$form.Add_FormClosing({ param($sender, $eventArgs) if ($null -ne $script:operation) { $eventArgs.Cancel = $true } })
$disks.Add_SelectedIndexChanged({ Update-Buttons })
$systemBudget.Add_ValueChanged({ Update-Buttons })
$applicationBudget.Add_ValueChanged({ Update-Buttons })
$fillData.Add_CheckedChanged({
    if ($fillData.Checked) { $applicationBudget.Value = 0 }
    $applicationBudget.Enabled = !$fillData.Checked
    Update-Buttons
})
$install.Add_Click({
    if ($null -ne $script:operation -or $disks.SelectedItems.Count -ne 1 -or $script:complete) { return }
    $target = $disks.SelectedItems[0].Tag
    $message = "系统将安装到磁盘 $($target.number)，并清除这块磁盘的全部分区和数据。`n`n型号 $($target.model)`n容量 $($target.bytes) 字节`n序列号 $($target.serialNumber)`n`n确认安装到这块磁盘吗？"
    if ($customLayout) { $message = $allocationInfo.Text + [Environment]::NewLine + [Environment]::NewLine + $message }
    $answer = [Windows.Forms.MessageBox]::Show($form, $message, '确认清除磁盘并安装', 'YesNo', 'Warning', 'Button2')
    if ($answer -ne 'Yes') { return }
    Start-Operation 'install' @{
        DiskNumber = $target.number
        ExpectedSerialNumber = $target.serialNumber
        ExpectedDiskBytes = $target.bytes
        SystemMiB = [int]$systemBudget.Value
        ApplicationMiB = [long]$applicationBudget.Value
        FillData = [bool]$fillData.Checked
        Install = $true
        Confirm = $false
    } '正在写入系统并校验磁盘。请保持电源连接。'
})

try { [Windows.Forms.Application]::Run($form) }
finally { $timer.Dispose(); $form.Dispose() }
