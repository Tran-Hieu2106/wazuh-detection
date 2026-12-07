param(
  [ValidateSet("enc-long","enc-short","enc-e","via-cmd")] [string]$Variant = "enc-long",
  [string]$Marker = "lab-test"
)
$run   = "{0}-{1}" -f $Variant, [DateTime]::UtcNow.ToString("yyyyMMddTHHmmss")
$enc   = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$Marker-$run'"))
$start = [DateTime]::UtcNow.ToString("o")
switch ($Variant) {
  "enc-long"  { powershell.exe -NoProfile -EncodedCommand $enc }
  "enc-short" { powershell.exe -NoProfile -enc $enc }
  "enc-e"     { powershell.exe -NoProfile -e $enc }
  "via-cmd"   { cmd.exe /c "powershell.exe -NoProfile -EncodedCommand $enc" }
}
$end = [DateTime]::UtcNow.ToString("o")
[pscustomobject]@{ run_id=$run; technique="T1059.001"; variant=$Variant; start_utc=$start; end_utc=$end } |
  Export-Csv -Append -NoTypeInformation C:\Tools\runs.csv