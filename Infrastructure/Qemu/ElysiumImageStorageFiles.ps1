function Test-ImageStorageFiles([string]$PreviousBoot) {
    $facts.storageFiles=[ordered]@{status='RUNNING'}
    $proof=$facts.storageFiles
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    function Login-StorageFixture {
        $login=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -WebSession $session -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
        if($login.StatusCode -ne 200){throw 'Storage fixture login failed.'}
    }
    function Read-StorageDirectory([string]$Token='') {
        $uri=if($Token){$baseUri+'?directory='+$Token}else{$baseUri}
        Invoke-WebRequest -Uri $uri -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
    }
    function Directory-Token([string]$Name){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    $proof.anonymous=[int](Invoke-WebRequest -Uri $baseUri -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
    Login-StorageFixture
    $empty=Read-StorageDirectory
    $proof.empty=$empty.Content|ConvertFrom-Json
    $proof.uncreated=Guest 'test ! -e /mnt/elysium-data/files && echo STILL_ABSENT'
    if($proof.anonymous -ne 401 -or $empty.StatusCode -ne 200 -or $proof.empty.schemaVersion -ne 1 -or @($proof.empty.entries).Count -ne 0 -or $proof.uncreated -cne 'STILL_ABSENT'){throw 'Fresh file area differs or was changed by observation.'}
    $proof.fixture=Guest @'
set -eu
umask 077
pool=/mnt/elysium-data
mkdir -p "$pool/files/照片 2026" "$pool/files/mounted" "$pool/files/limit"
printf 'hello' > "$pool/files/notes.txt"
printf '12345678' > "$pool/files/照片 2026/example.jpg"
ln -s ../system-update "$pool/files/linked"
mkfifo "$pool/files/fifo"
printf 'outside-file' > "$pool/storage-fixture-outside"
ln "$pool/storage-fixture-outside" "$pool/files/hardlinked"
mount -t tmpfs -o size=1m tmpfs "$pool/files/mounted"
printf hidden > "$pool/files/mounted/outside.txt"
for i in $(seq 1 513); do touch "$pool/files/limit/$i"; done
sync
sha256sum "$pool/files/notes.txt" "$pool/files/照片 2026/example.jpg" "$pool/storage-fixture-outside"
'@
    try{
        $root=Read-StorageDirectory
        $proof.root=$root.Content|ConvertFrom-Json
        if($root.StatusCode -ne 200 -or ($proof.root.entries.name -join ',') -cne 'limit,notes.txt,照片 2026'){throw 'Root listing returned unapproved entries or omitted visible files.'}
        $notes=$proof.root.entries|Where-Object name -ceq 'notes.txt'
        $photo=$proof.root.entries|Where-Object name -ceq '照片 2026'
        if($notes.kind -cne 'file' -or $notes.sizeBytes -ne 5 -or $notes.directory -or $photo.kind -cne 'directory' -or !$photo.directory){throw 'File and folder metadata differ.'}
        $folder=Read-StorageDirectory $photo.directory
        $proof.folder=$folder.Content|ConvertFrom-Json
        if($folder.StatusCode -ne 200 -or @($proof.folder.entries).Count -ne 1 -or $proof.folder.entries[0].name -cne 'example.jpg' -or $proof.folder.entries[0].sizeBytes -ne 8){throw 'Folder navigation did not return the expected file.'}
        $proof.traversal=[int](Read-StorageDirectory (Directory-Token '../system-update')).StatusCode
        $proof.link=[int](Read-StorageDirectory (Directory-Token 'linked')).StatusCode
        $proof.mount=[int](Read-StorageDirectory (Directory-Token 'mounted')).StatusCode
        $proof.limit=[int](Read-StorageDirectory (Directory-Token 'limit')).StatusCode
        if($proof.traversal -ne 400 -or $proof.link -ne 404 -or $proof.mount -ne 404 -or $proof.limit -ne 409){throw 'File area rejected an invalid directory with an unexpected result.'}
        if($ValidateStorageDownload){Test-ImageStorageDownload $session $proof.root $proof.folder}
    }finally{
        $null=Guest 'umount /mnt/elysium-data/files/mounted && rmdir /mnt/elysium-data/files/mounted'
    }
    $null=& ssh @sshArgs 'sync && reboot' 2>$null
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    $proof.reboot=Boot $PreviousBoot
    Login-StorageFixture
    $after=Read-StorageDirectory
    $proof.after=$after.Content|ConvertFrom-Json
    if($after.StatusCode -ne 200 -or $after.Content -cne $root.Content){throw 'User file listing changed after reboot.'}
    $proof.afterHashes=Guest 'sha256sum /mnt/elysium-data/files/notes.txt "/mnt/elysium-data/files/照片 2026/example.jpg" /mnt/elysium-data/storage-fixture-outside'
    if($proof.afterHashes -cne $proof.fixture){throw 'Stored user files changed during observation or reboot.'}
    $proof.gateway=Test-ImageGateway 'after-native-file-listing'
    $proof.status='PASS'
}
