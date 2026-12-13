# Triagem de seguranca - SOMENTE LEITURA
# Nao exclui, nao move, nao altera arquivos, processos ou configuracoes.
# Unica escrita: o relatorio na Area de Trabalho.
# Executar no Windows PowerShell como Administrador.

$ErrorActionPreference = 'SilentlyContinue'
$saida = Join-Path ([Environment]::GetFolderPath('Desktop')) 'triagem_seguranca.txt'
$diasTarefas = 30
$pastasSuspeitas = @('\AppData\', '\Temp\', '\ProgramData\', '\Users\Public\', '\Downloads\')

function Secao($titulo) { "`r`n==================== $titulo ====================" }

$relatorio = @()
$relatorio += "Relatorio de triagem - $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') - $env:COMPUTERNAME"

# ---------- ETAPA 1: Antivirus ----------
$relatorio += Secao 'ETAPA 1 - STATUS DO DEFENDER'
$relatorio += Get-MpComputerStatus | Select-Object AMRunningMode, AMServiceEnabled, AntivirusEnabled,
    RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureVersion,
    AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime | Format-List | Out-String

$relatorio += Secao 'AMEACAS DETECTADAS PELO DEFENDER (Get-MpThreatDetection)'
$det = Get-MpThreatDetection
if ($det) {
    $catalogo = @{}
    Get-MpThreat | ForEach-Object { $catalogo[[string]$_.ThreatID] = $_ }
    $relatorio += $det | ForEach-Object {
        $t = $catalogo[[string]$_.ThreatID]
        [pscustomobject]@{
            ThreatID       = $_.ThreatID
            Nome           = $t.ThreatName
            Severidade     = $t.SeverityID
            Ativa          = $t.IsActive
            Recursos       = ($_.Resources -join ' | ')
            Processo       = $_.ProcessName
            Detectada      = $_.InitialDetectionTime
            AcaoConcluida  = $_.ActionSuccess
            StatusRemocao  = $_.ThreatStatusID
        }
    } | Format-List | Out-String
} else { $relatorio += 'Nenhuma deteccao registrada.' }

# ---------- ETAPA 2: Processos ----------
$relatorio += Secao 'ETAPA 2 - PROCESSOS SEM ASSINATURA VALIDA OU EM PASTAS DE USUARIO/TEMP'
$suspeitos = @()
foreach ($p in Get-CimInstance Win32_Process) {
    $caminho = $p.ExecutablePath
    if (-not $caminho) { continue }
    $assin = Get-AuthenticodeSignature -LiteralPath $caminho
    $emPastaSuspeita = $false
    foreach ($ps in $pastasSuspeitas) { if ($caminho -like "*$ps*") { $emPastaSuspeita = $true } }
    $assinValida = ($assin.Status -eq 'Valid')
    if (-not $assinValida -or $emPastaSuspeita) {
        $suspeitos += [pscustomobject]@{
            PID        = $p.ProcessId
            Nome       = $p.Name
            Caminho    = $caminho
            Assinatura = [string]$assin.Status
            Emissor    = if ($assin.SignerCertificate) { $assin.SignerCertificate.Subject } else { '' }
            PastaRisco = $emPastaSuspeita
            PaiPID     = $p.ParentProcessId
            Linha      = $p.CommandLine
        }
    }
}
if ($suspeitos) { $relatorio += $suspeitos | Sort-Object Caminho -Unique | Format-List | Out-String }
else { $relatorio += 'Nenhum processo fora do padrao.' }

$relatorio += Secao 'INICIALIZACAO AUTOMATICA (Win32_StartupCommand)'
$relatorio += Get-CimInstance Win32_StartupCommand |
    Select-Object Name, Command, Location, User | Format-List | Out-String

$relatorio += Secao "TAREFAS AGENDADAS FORA DE \Microsoft\ (registradas nos ultimos $diasTarefas dias ou sem data)"
$limite = (Get-Date).AddDays(-$diasTarefas)
$tarefas = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    $data = $null
    if ($_.Date) { try { $data = [datetime]$_.Date } catch {} }
    if (-not $data -or $data -ge $limite) {
        [pscustomobject]@{
            Tarefa   = "$($_.TaskPath)$($_.TaskName)"
            Estado   = $_.State
            Criada   = $_.Date
            Autor    = $_.Author
            Executa  = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
        }
    }
}
if ($tarefas) { $relatorio += $tarefas | Format-List | Out-String }
else { $relatorio += 'Nenhuma tarefa recente fora do padrao.' }

# ---------- ETAPA 3: Rede e hashes ----------
$relatorio += Secao 'ETAPA 3 - CONEXOES TCP ESTABELECIDAS DOS PROCESSOS SUSPEITOS'
$pids = $suspeitos.PID
$con = Get-NetTCPConnection -State Established | Where-Object { $pids -contains $_.OwningProcess }
if ($con) {
    $relatorio += $con | ForEach-Object {
        [pscustomobject]@{
            PID      = $_.OwningProcess
            Processo = (Get-Process -Id $_.OwningProcess).ProcessName
            Local    = "$($_.LocalAddress):$($_.LocalPort)"
            Remoto   = "$($_.RemoteAddress):$($_.RemotePort)"
        }
    } | Format-Table -AutoSize | Out-String -Width 300
} else { $relatorio += 'Nenhuma conexao estabelecida pelos processos suspeitos.' }

$relatorio += Secao 'HASH SHA-256 DOS BINARIOS SUSPEITOS'
$caminhos = $suspeitos.Caminho | Sort-Object -Unique
if ($caminhos) {
    $relatorio += $caminhos | ForEach-Object { Get-FileHash -LiteralPath $_ -Algorithm SHA256 } |
        Select-Object Hash, Path | Format-List | Out-String
} else { $relatorio += 'Nenhum binario para calcular.' }

$relatorio | Out-File -FilePath $saida -Encoding UTF8
Write-Host "Relatorio salvo em: $saida" -ForegroundColor Green
