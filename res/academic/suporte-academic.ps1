#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Cadastrar', 'PrepararAgente', 'Presenca', 'AtualizarAgente', 'RemoverAgente')]
    [string]$Acao = 'Cadastrar',
    [string]$Arquivo,
    [ValidatePattern('^https://[a-zA-Z0-9.-]+(?::[0-9]+)?/v1/?$')]
    [string]$Api,
    [ValidatePattern('^https://[a-zA-Z0-9.-]+(?::[0-9]+)?$')]
    [string]$OrigemPortal,
    [ValidatePattern('^[a-zA-Z0-9.-]+(?::[0-9]+)?$')]
    [string]$ServidorId,
    [ValidatePattern('^[a-zA-Z0-9.-]+(?::[0-9]+)?$')]
    [string]$Relay,
    [ValidatePattern('^[a-zA-Z0-9+/]{43}=$')]
    [string]$ChavePublica,
    [ValidateLength(1,120)]
    [string]$Nome = $env:COMPUTERNAME
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = 'SuporteAcademic'
$taskName = 'Suporte Academic - Presenca'
$registryPath = 'HKLM:\SOFTWARE\Academic\SuporteRemoto'
$installDirectory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Suporte Academic Agent'
$installedScript = Join-Path $installDirectory 'suporte-academic.ps1'
$windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
Add-Type -AssemblyName System.Security
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Save-Identity($value) {
    $json = $value | ConvertTo-Json -Compress
    $encrypted = [Security.Cryptography.ProtectedData]::Protect(
        [Text.Encoding]::UTF8.GetBytes($json), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine
    )
    Set-ItemProperty -LiteralPath $registryPath -Name 'Identidade' -Value $encrypted -Type Binary
}

function Read-Identity {
    if (-not (Test-Path -LiteralPath $registryPath)) { return $null }
    $encrypted = (Get-Item -LiteralPath $registryPath).GetValue('Identidade', $null)
    if (-not $encrypted) { return $null }
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        $encrypted, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine
    )
    return [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
}

function Invoke-Academic([string]$path, $body, [string]$token = '') {
    $headers = @{}
    if ($token) { $headers.Authorization = "Bearer $token" }
    $parameters = @{
        Uri = $Api.TrimEnd('/') + '/suporte-remoto/' + $path
        Method = 'Post'
        Headers = $headers
        TimeoutSec = 10
        MaximumRedirection = 0
        ErrorAction = 'Stop'
        UseBasicParsing = $true
    }
    if ($null -ne $body) {
        $parameters.ContentType = 'application/json; charset=utf-8'
        $parameters.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress))
    }
    return Invoke-RestMethod @parameters
}

function Invoke-IdentificacaoLocal($context, [string]$origem, [string]$token, [string]$exe, $identity) {
    $request = $context.Request
    $response = $context.Response
    try {
        $response.StatusCode = 403
        if (-not [Net.IPAddress]::IsLoopback($request.RemoteEndPoint.Address) -or
            $request.Headers['Host'] -cne '127.0.0.1:48291' -or
            $request.RawUrl -cne '/estacao' -or $request.Headers['Origin'] -cne $origem) { return }
        $response.Headers['Access-Control-Allow-Origin'] = $origem
        $response.Headers['Vary'] = 'Origin'
        $response.Headers['Cache-Control'] = 'no-store'
        $response.Headers['X-Content-Type-Options'] = 'nosniff'
        if ($request.HttpMethod -ceq 'OPTIONS') {
            if ($request.Headers['Access-Control-Request-Method'] -cne 'POST') { return }
            $response.Headers['Access-Control-Allow-Methods'] = 'POST'
            $response.Headers['Access-Control-Allow-Headers'] = 'X-Academic-Desafio'
            $response.StatusCode = 204
            return
        }
        if ($request.HttpMethod -cne 'POST' -or $request.HasEntityBody) { return }
        $desafio = $request.Headers['X-Academic-Desafio']
        if ($desafio -cnotmatch '^[A-Za-z0-9_-]{1,575}\.[a-f0-9]{64}$') { return }
        if ((Get-Service -Name $serviceName).Status -ne 'Running') { return }
        $rustdeskId = (& $exe --get-id | Out-String).Trim()
        if ($rustdeskId -notmatch '^\d{1,16}$') { return }
        $senhaTemporaria = ''
        try { $senhaTemporaria = (& $exe --academic-senha-temporaria 2>$null | Out-String).Trim() } catch { $senhaTemporaria = '' }
        $credenciaisChamado = @{}
        if ($senhaTemporaria -cmatch '^[A-Za-z0-9]{1,32}$') { $credenciaisChamado.senha_temporaria = $senhaTemporaria }
        if ($token) {
            $bodyEstacao = @{ desafio = $desafio; rustdesk_id = $rustdeskId } + $credenciaisChamado
            try {
                $identificacao = Invoke-Academic 'agente/estacao' $bodyEstacao $token
            } catch {
                if (-not $credenciaisChamado.ContainsKey('senha_temporaria') -or
                    $_.Exception -isnot [Net.WebException] -or -not $_.Exception.Response -or
                    [int]$_.Exception.Response.StatusCode -ne 400) { throw }
                $identificacao = Invoke-Academic 'agente/estacao' @{ desafio = $desafio; rustdesk_id = $rustdeskId } $token
            }
        } else {
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $credencialHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($identity.segredo))).Replace('-', '').ToLowerInvariant()
            } finally { $sha.Dispose() }
            $hashAssinado = $credencialHash
            if ($credenciaisChamado.ContainsKey('senha_temporaria')) {
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $texto = "academic:suporte-remoto:senha:v1`n$credencialHash`n$senhaTemporaria"
                    $hashAssinado = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($texto))).Replace('-', '').ToLowerInvariant()
                } finally { $sha.Dispose() }
            }
            $assinatura = (& $exe --academic-prova-estacao $desafio $identity.instalacao_id $hashAssinado | Out-String).Trim()
            if ($assinatura -cnotmatch '^[A-Za-z0-9_-]{86}$') { return }
            $bodyEstacao = @{
                desafio = $desafio; rustdesk_id = $rustdeskId; instalacao_id = $identity.instalacao_id
                assinatura = $assinatura; credencial_hash = $credencialHash; nome = $env:COMPUTERNAME
            } + $credenciaisChamado
            try {
                $identificacao = Invoke-Academic 'agente/primeira-estacao' $bodyEstacao
            } catch {
                if (-not $credenciaisChamado.ContainsKey('senha_temporaria') -or
                    $_.Exception -isnot [Net.WebException] -or -not $_.Exception.Response -or
                    [int]$_.Exception.Response.StatusCode -ne 400) { throw }
                $assinaturaLegada = (& $exe --academic-prova-estacao $desafio $identity.instalacao_id $credencialHash | Out-String).Trim()
                if ($assinaturaLegada -cnotmatch '^[A-Za-z0-9_-]{86}$') { return }
                $null = $bodyEstacao.Remove('senha_temporaria')
                $bodyEstacao.assinatura = $assinaturaLegada
                $identificacao = Invoke-Academic 'agente/primeira-estacao' $bodyEstacao
            }
            $escolaValidada = [guid]::Empty
            if ($identificacao.dispositivo_id -cne $identity.instalacao_id -or
                -not [guid]::TryParse([string]$identificacao.escola_id, [ref]$escolaValidada)) { return }
            $identity | Add-Member -NotePropertyName escola_pendente -NotePropertyValue $identificacao.escola_id -Force
            Save-Identity $identity
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes((@{ prova = $identificacao.prova } | ConvertTo-Json -Compress))
        $response.StatusCode = 200
        $response.ContentType = 'application/json'
        $response.ContentLength64 = $bytes.Length
        $response.OutputStream.Write($bytes, 0, $bytes.Length)
    }
    finally { $response.Close() }
}

function Get-AcademicExecutable {
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $service -or $service.PathName -notmatch '^"([^"]+)"\s+--service(?:\s|$)') {
        throw 'Instale primeiro a edição Suporte Academic com o serviço Windows.'
    }
    $exe = $Matches[1]
    $programFiles = [Environment]::GetFolderPath('ProgramFiles') + '\'
    if (-not $exe.StartsWith($programFiles, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'O executável do serviço não está em Program Files.'
    }
    $expectedExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'SuporteAcademic\SuporteAcademic.exe'
    if (-not [string]::Equals($exe, $expectedExe, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'O caminho do serviço Suporte Academic é inválido.'
    }
    return $exe
}

function Disable-AcademicAccess {
    $exe = Get-AcademicExecutable
    foreach ($direction in 'Inbound','Outbound') {
        $ruleName = "SuporteAcademic-Revogado-$direction"
        $existing = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Program $exe -Direction $direction -Profile Any -Action Block | Out-Null
        }
        $applied = Get-NetFirewallRule -PolicyStore ActiveStore -Name $ruleName
        $appliedPath = ($applied | Get-NetFirewallApplicationFilter).Program
        if ($applied.Enabled -ne 'True' -or $applied.Action -ne 'Block' -or
            $applied.Direction -ne $direction -or $appliedPath -ne $exe) {
            throw 'A regra efetiva de bloqueio do Suporte Academic não está disponível.'
        }
    }
    Set-Service -Name $serviceName -StartupType Disabled
    $service = Get-Service -Name $serviceName
    if ($service.Status -ne 'Stopped') { Stop-Service -Name $serviceName -ErrorAction Stop }
    (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
    if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled -ne 'True' }) {
        throw 'O Windows Firewall está desativado em um ou mais perfis.'
    }
}

function Install-ProtectedAgent {
    if (Test-Path -LiteralPath $installDirectory) {
        $directory = Get-Item -LiteralPath $installDirectory -Force
        if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'O diretório do agente é inválido.'
        }
    } else { New-Item -Path $installDirectory -ItemType Directory -ErrorAction Stop | Out-Null }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $account = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($account, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $installDirectory -AclObject $acl
    if (Test-Path -LiteralPath $installedScript) {
        if ((Get-Item -LiteralPath $installedScript -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'O arquivo do agente é inválido.' }
    }
    if ($PSCommandPath -ne $installedScript) {
        if (Test-Path -LiteralPath $installedScript) { Remove-Item -LiteralPath $installedScript -Force }
        Copy-Item -LiteralPath $PSCommandPath -Destination $installedScript
    }
    $fileAcl = New-Object System.Security.AccessControl.FileSecurity
    $fileAcl.SetAccessRuleProtection($true, $false)
    $fileAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow')
        $fileAcl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $installedScript -AclObject $fileAcl
}

function Initialize-ProtectedRegistry {
    if (-not (Test-Path -LiteralPath $registryPath)) { New-Item -Path $registryPath -Force | Out-Null }
    $registryKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SOFTWARE\Academic\SuporteRemoto',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        ([Security.AccessControl.RegistryRights]::ReadKey -bor [Security.AccessControl.RegistryRights]::ChangePermissions)
    )
    if (-not $registryKey) { throw 'Não foi possível abrir a chave do agente.' }
    try {
        $acl = $registryKey.GetAccessControl()
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRuleAll($rule) }
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $account = [Security.Principal.SecurityIdentifier]::new($sid)
            $rule = [Security.AccessControl.RegistryAccessRule]::new($account, 'FullControl', 'Allow')
            $acl.SetAccessRule($rule)
        }
        $registryKey.SetAccessControl($acl)
    } finally { $registryKey.Dispose() }
}

function Register-PresenceTask {
    $task = New-ScheduledTaskAction -Execute $windowsPowerShell -Argument (
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $installedScript + '" -Acao Presenca'
    )
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 3
    Register-ScheduledTask -TaskName $taskName -Action $task -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Settings $settings -User SYSTEM -RunLevel Highest -Force | Out-Null
}

if ($Acao -eq 'PrepararAgente') {
    if (-not $Api -or -not $OrigemPortal) { throw 'Configuração de cadastro automático ausente.' }
    $exe = Get-AcademicExecutable
    if ((Split-Path -Parent $PSCommandPath) -ine (Split-Path -Parent $exe)) {
        throw 'Execute o agente a partir do pacote instalado.'
    }
    Initialize-ProtectedRegistry
    $identity = Read-Identity
    if (-not $identity) {
        $random = [byte[]]::new(32)
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($random) } finally { $rng.Dispose() }
        $identity = [pscustomobject]@{
            api = $Api; instalacao_id = [guid]::NewGuid().ToString(); id = $null; escola_id = $null
            origem_portal = $OrigemPortal.ToLowerInvariant(); escola_pendente = $null
            segredo = [Convert]::ToBase64String($random).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            versao = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
            envelope_hash = $null; revogacao_pendente = $false; revogado = $false
        }
        Save-Identity $identity
    }
    if ($identity.revogado -or $identity.revogacao_pendente) { return }
    if ($identity.api.TrimEnd('/') -ieq $Api.TrimEnd('/') -and
        -not $identity.PSObject.Properties['cliente_id'] -and
        -not $identity.PSObject.Properties['origem_portal']) {
        $identity | Add-Member -NotePropertyName origem_portal -NotePropertyValue $OrigemPortal.ToLowerInvariant()
        Save-Identity $identity
    }
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $taskName }
    Install-ProtectedAgent
    Register-PresenceTask
    Start-ScheduledTask -TaskName $taskName
    return
}

if ($Acao -eq 'RemoverAgente') {
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { Disable-AcademicAccess }
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $taskName
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    if (Test-Path -LiteralPath $registryPath) { Remove-ItemProperty -LiteralPath $registryPath -Name 'Identidade' -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $installedScript) { Remove-Item -LiteralPath $installedScript }
    return
}

if ($Acao -eq 'Presenca') {
    $identity = Read-Identity
    if (-not $identity) { throw 'Identidade da estação indisponível.' }
    $Api = $identity.api
    if ($Api -notmatch '^https://[a-zA-Z0-9.-]+(?::[0-9]+)?/v1/?$') { throw 'API cadastrada inválida.' }
    if (-not $identity.revogado) {
        $exe = Get-AcademicExecutable
        $identity.versao = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    }
    $independente = $identity.PSObject.Properties['cliente_id'] -and $identity.cliente_id
    $escopo = if ($independente) { $identity.cliente_id } else { $identity.escola_id }
    $caminhoAgente = if ($independente) { 'clientes/agente' } else { 'agente' }
    $token = if ($identity.id) { "$escopo.$($identity.id).$($identity.segredo)" } else { '' }
    $failures = 0
    $listener = $null
    $pending = $null
    $origem = if ($identity.PSObject.Properties['origem_portal']) { $identity.origem_portal }
    if (-not $independente -and $origem -cmatch '^https://[a-z0-9.-]+(?::[0-9]+)?$') {
        try {
            $listener = [Net.HttpListener]::new()
            $listener.Prefixes.Add('http://127.0.0.1:48291/')
            $listener.Start()
            $pending = $listener.GetContextAsync()
        } catch {
            if ($listener) { $listener.Close() }
            $listener = $null
            Write-Warning 'A identificação local da estação não pôde ser iniciada.'
        }
    }
    try {
    while (-not $identity.revogado) {
        try {
            if ($identity.revogacao_pendente) {
                Disable-AcademicAccess
                $null = Invoke-Academic "$caminhoAgente/revogacao" $null $token
                $identity.revogacao_pendente = $false
                $identity.revogado = $true
                Save-Identity $identity
                return
            }
            $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            $presenca = @{
                versao = $identity.versao
                servico_ativo = [bool]($service -and $service.Status -eq 'Running')
            }
            $response = $null
            if ($token) { $response = Invoke-Academic "$caminhoAgente/presenca" $presenca $token }
            elseif ($identity.PSObject.Properties['escola_pendente'] -and $identity.escola_pendente) {
                $tentativa = "$($identity.escola_pendente).$($identity.instalacao_id).$($identity.segredo)"
                try { $response = Invoke-Academic 'agente/presenca' $presenca $tentativa }
                catch { $response = $null }
                if ($response) {
                    $identity.escola_id = $identity.escola_pendente
                    $identity.id = $identity.instalacao_id
                    Save-Identity $identity
                    $token = $tentativa
                }
            }
            if ($response -and $response.estado -eq 'REVOGACAO_PENDENTE') {
                $identity.revogacao_pendente = $true
                Save-Identity $identity
                continue
            }
            $failures = 0
        }
        catch {
            $failures = [Math]::Min($failures + 1, 5)
        }
        $interval = 30 * [Math]::Max(1, $failures)
        if (-not $listener) { Start-Sleep -Seconds $interval; continue }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt $interval) {
            $remaining = [Math]::Max(0, [int]($interval * 1000 - $clock.ElapsedMilliseconds))
            if (-not $pending.Wait($remaining)) { break }
            $context = $pending.GetAwaiter().GetResult()
            $pending = $listener.GetContextAsync()
            try { Invoke-IdentificacaoLocal $context $origem $token $exe $identity }
            catch { continue }
        }
    }
    } finally { if ($listener) { $listener.Close() } }
    return
}

if ($Acao -eq 'AtualizarAgente') {
    $identity = Read-Identity
    if (-not $identity -or -not $identity.id) { throw 'Cadastro indisponível.' }
    if ($identity.revogado -or $identity.revogacao_pendente) { throw 'A estação está em revogação.' }
    $currentTask = Get-ScheduledTask -TaskName $taskName
    if ($currentTask.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName }
    Install-ProtectedAgent
    if ($OrigemPortal) {
        $identity | Add-Member -NotePropertyName origem_portal -NotePropertyValue $OrigemPortal.ToLowerInvariant() -Force
        Save-Identity $identity
    }
    $action = New-ScheduledTaskAction -Execute $windowsPowerShell -Argument (
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $installedScript + '" -Acao Presenca'
    )
    Set-ScheduledTask -TaskName $taskName -Action $action | Out-Null
    Start-ScheduledTask -TaskName $taskName
    return
}
if (-not ($Api -and $ServidorId -and $ChavePublica)) {
    throw 'Informe a API HTTPS, o servidor de ID e a chave pública do RustDesk da homologação.'
}
$exe = Get-AcademicExecutable
$independente = $false
if (-not $Arquivo -and (Read-Host 'Digite 2 para usar código de suporte ou pressione Enter para selecionar arquivo escolar') -eq '2') {
    $independente = $true
    $envelope = (Read-Host 'Informe o código de cadastro').Trim()
    if ($envelope -notmatch '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$') { throw 'Código de cadastro inválido.' }
}
if (-not $independente -and -not $Arquivo) {
    Add-Type -AssemblyName System.Windows.Forms
    $picker = New-Object Windows.Forms.OpenFileDialog
    try {
        $picker.Filter = 'Cadastro Suporte Academic (*.cadastro)|*.cadastro'
        if ($picker.ShowDialog() -ne [Windows.Forms.DialogResult]::OK) { return }
        $Arquivo = $picker.FileName
    }
    finally { $picker.Dispose() }
}
if (-not $independente) {
    $file = Get-Item -LiteralPath $Arquivo
    if ($file.PSIsContainer -or $file.Length -gt 1024) { throw 'Arquivo de cadastro inválido.' }
    $cadastroHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    $envelope = [IO.File]::ReadAllText($file.FullName).Trim()
    if ($envelope -notmatch '^[A-Za-z0-9_-]{1,1024}$') { throw 'Arquivo de cadastro inválido.' }
}

if (-not (Test-Path -LiteralPath $registryPath)) { New-Item -Path $registryPath -Force | Out-Null }
$registryKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
    'SOFTWARE\Academic\SuporteRemoto',
    [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
    ([Security.AccessControl.RegistryRights]::ReadKey -bor [Security.AccessControl.RegistryRights]::ChangePermissions)
)
if (-not $registryKey) { throw 'Não foi possível abrir a chave do agente.' }
$registryAcl = $registryKey.GetAccessControl()
$registryAcl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($registryAcl.Access)) { $registryAcl.RemoveAccessRuleAll($rule) }
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $account = [Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [Security.AccessControl.RegistryAccessRule]::new($account, 'FullControl', 'Allow')
    $registryAcl.SetAccessRule($rule)
}
$registryKey.SetAccessControl($registryAcl)
$registryKey.Dispose()
$identity = Read-Identity
if ($identity -and ($identity.id -or $identity.api -ne $Api)) {
    throw 'Já existe um cadastro ou recuperação vinculada a outra API.'
}
$sha = [Security.Cryptography.SHA256]::Create()
try { $envelopeHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($envelope))) }
finally { $sha.Dispose() }
if (-not $identity -or $identity.envelope_hash -ne $envelopeHash) {
    try {
        if ($independente) { $preview = Invoke-Academic 'clientes/cadastros/consultar' @{ codigo = $envelope }; $destino = "cliente $($preview.cliente)" }
        else { $preview = Invoke-Academic 'cadastros/consultar' @{ arquivo = $envelope }; $destino = "escola $($preview.escola)" }
    }
    catch { throw 'Cadastro indisponível. Solicite um novo cadastro se o anterior expirou.' }
    if ((Read-Host "Confirma o cadastro do computador $Nome para ${destino}? Digite SIM") -cne 'SIM') { return }
}

$settings = @{
    'custom-rendezvous-server' = $ServidorId
    'relay-server' = $Relay
    'key' = $ChavePublica

}
foreach ($name in $settings.Keys) {
    if (-not $settings[$name]) { continue }
    $aplicado = (& $exe --option $name | Out-String).Trim()
    if ($aplicado -cne $settings[$name]) { throw "Configuração do cliente difere do pacote de homologação: $name" }
}
$rustdeskId = (& $exe --get-id | Out-String).Trim()
if ($rustdeskId -notmatch '^\d{1,16}$') { throw 'ID RustDesk indisponível.' }

if (-not $identity) {
    $random = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $identity = [pscustomobject]@{
        api = $Api; instalacao_id = [guid]::NewGuid().ToString(); id = $null; escola_id = $null
        segredo = [Convert]::ToBase64String($random).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        versao = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
        envelope_hash = $null; revogacao_pendente = $false; revogado = $false
    }
}
$identity.envelope_hash = $envelopeHash
if ($OrigemPortal) {
    $identity | Add-Member -NotePropertyName origem_portal -NotePropertyValue $OrigemPortal.ToLowerInvariant() -Force
}
Save-Identity $identity

Install-ProtectedAgent
$task = New-ScheduledTaskAction -Execute $windowsPowerShell -Argument (
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $installedScript + '" -Acao Presenca'
)
$startup = New-ScheduledTaskTrigger -AtStartup
$taskSettings = @{
    ExecutionTimeLimit = [TimeSpan]::Zero; MultipleInstances = 'IgnoreNew'
    RestartInterval = (New-TimeSpan -Minutes 1); RestartCount = 3
}
$registration = @{
    TaskName = $taskName; Action = $task; Trigger = $startup
    Settings = (New-ScheduledTaskSettingsSet @taskSettings)
    User = 'SYSTEM'; RunLevel = 'Highest'; Description = 'Presença e revogação do Suporte Academic'
}
Register-ScheduledTask @registration -Force | Out-Null

try {
    $dadosCadastro = @{
        instalacao_id = $identity.instalacao_id
        rustdesk_id = $rustdeskId; nome = $Nome; segredo = $identity.segredo
    }
    if ($independente) { $dadosCadastro.codigo = $envelope; $caminhoCadastro = 'clientes/cadastros/confirmar' }
    else { $dadosCadastro.arquivo = $envelope; $caminhoCadastro = 'cadastros/confirmar' }
    $result = Invoke-Academic $caminhoCadastro $dadosCadastro
}
catch { throw 'Não foi possível concluir o cadastro. A identidade local foi preservada para nova tentativa.' }
$identity.id = $result.id
if ($independente) { $identity | Add-Member -NotePropertyName cliente_id -NotePropertyValue $result.cliente_id -Force }
else {
    $identity.escola_id = $result.escola_id
    if (-not $OrigemPortal -and $result.PSObject.Properties['origem_portal']) {
        $identity | Add-Member -NotePropertyName origem_portal -NotePropertyValue $result.origem_portal -Force
    }
}
Save-Identity $identity
Start-ScheduledTask -TaskName $taskName
if (-not $independente -and [IO.Path]::GetExtension($file.FullName) -ieq '.cadastro') {
    try {
        $atual = Get-Item -LiteralPath $file.FullName -ErrorAction Stop
        if (-not ($atual.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            (Get-FileHash -LiteralPath $atual.FullName -Algorithm SHA256).Hash -eq $cadastroHash) {
            Remove-Item -LiteralPath $atual.FullName -ErrorAction Stop
        } else {
            Write-Warning 'Cadastro concluido. O arquivo foi alterado e permaneceu no disco.'
        }
    } catch {
        Write-Warning 'Cadastro concluido. Nao foi possivel excluir o arquivo local.'
    }
}
Write-Output 'Suporte Academic cadastrado. O acesso pode usar senha ou aprovação local, conforme a configuração da estação.'

