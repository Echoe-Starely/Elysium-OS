function Test-ImageDataGrowth([string]$Stage,[switch]$First){
    $targetSectors=[UInt64]([Math]::Floor(($manifest.image.bytes/512-33)/2048)*2048-$manifest.layout.partitions.data.startSector)
    $targetBytes=$targetSectors*512
    if($targetSectors -le $manifest.layout.partitions.data.sectors){throw 'This fixture did not expand the Data partition.'}
    $proof=[ordered]@{stage=$Stage;targetBytes=$targetBytes;firstBoot=$First.IsPresent}
    $until=(Get-Date).AddSeconds(180)
    do{
        $text=Guest '/usr/sbin/tune2fs -l /dev/vda4'
        $blocks=[regex]::Match($text,'(?m)^Block count:\s+(\d+)\r?$')
        $size=[regex]::Match($text,'(?m)^Block size:\s+(\d+)\r?$')
        if(!$blocks.Success -or !$size.Success){throw 'Data filesystem geometry was not reported.'}
        $bytes=[UInt64]$blocks.Groups[1].Value*[UInt64]$size.Groups[1].Value
        if($bytes -eq $targetBytes){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $until)
    if($bytes -ne $targetBytes){throw 'Automatic Data growth did not finish.'}
    $proof.filesystem=$text
    $proof.bytes=$bytes
    $proof.partitionSectors=[UInt64](Guest 'cat /sys/class/block/vda4/size')
    if($proof.partitionSectors -ne $targetSectors){throw 'Kernel Data geometry differs from the installation target.'}
    $proof.idempotent=(Guest '/usr/sbin/elysiumd --system-grow-data')|ConvertFrom-Json
    if($proof.idempotent.status -cne 'UNCHANGED' -or $proof.idempotent.bytes -ne $targetBytes){throw 'Data growth is not idempotent.'}
    if($First){
        $logUntil=(Get-Date).AddSeconds(10)
        do{
            try{$proof.automaticLog=Guest 'logread | grep GROWN';break}catch{Start-Sleep -Milliseconds 200}
        }while((Get-Date) -lt $logUntil)
        if(!$proof.Contains('automaticLog')){throw 'The automatic growth worker did not publish its result.'}
        if($proof.automaticLog -notmatch '"status":"GROWN"'){throw 'The automatic background growth receipt was not logged.'}
        $null=Guest 'test -e /etc/rc.d/S99elysium-data-growth; printf preserved-data-growth > /mnt/elysium-data/growth-marker'
    }else{
        $proof.marker=Guest 'cat /mnt/elysium-data/growth-marker'
        if($proof.marker -cne 'preserved-data-growth'){throw 'Data growth marker did not persist.'}
    }
    $proof.status='PASS'
    if(!$facts.Contains('dataGrowth')){$facts.dataGrowth=@()}
    $facts.dataGrowth+=,$proof
}
