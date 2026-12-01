# Repair + append RDLINK_CONSOLE_ALLOW_SELF_REGISTER=true (pure ASCII, no secrets inline)
$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\RDLinkConsole\Parameters', $true)
$raw = $k.GetValue('AppEnvironmentExtra')
Write-Output ('RAWTYPE=' + $raw.GetType().FullName + ' RAWCOUNT=' + @($raw).Count)
for ($i = 0; $i -lt @($raw).Count; $i++) {
  Write-Output ('ITEM' + $i + '=[' + @($raw)[$i] + ']')
}
$clean = @(@($raw) | Where-Object { $null -ne $_ -and "$_".Trim().Length -gt 0 })
if (-not ($clean -contains 'RDLINK_CONSOLE_ALLOW_SELF_REGISTER=true')) {
  $clean += 'RDLINK_CONSOLE_ALLOW_SELF_REGISTER=true'
}
$k.SetValue('AppEnvironmentExtra', [string[]]$clean, [Microsoft.Win32.RegistryValueKind]::MultiString)
$k.Close()
$check = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\RDLinkConsole\Parameters').AppEnvironmentExtra
Write-Output ('AFTERCOUNT=' + @($check).Count)
Write-Output ('HASFLAG=' + ($check -contains 'RDLINK_CONSOLE_ALLOW_SELF_REGISTER=true'))
