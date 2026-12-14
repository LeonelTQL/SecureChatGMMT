param(
    [string]$Repository = 'LeonelTQL/SecureChatGMMT',
    [switch]$Activate,
    [switch]$NotificationOnly
)

$ErrorActionPreference = 'Stop'
$token = $env:GH_TOKEN
if (!$token) {
    $env:GIT_TERMINAL_PROMPT = '0'
    $credential = @('protocol=https', 'host=github.com', '') | git credential fill
    $line = $credential | Where-Object { $_ -like 'password=*' } | Select-Object -First 1
    if (!$line) { throw 'Configura GH_TOKEN o Git Credential Manager con acceso administrativo.' }
    $token = $line.Substring(9)
}
$headers = @{
    Authorization = "Bearer $token"
    Accept = 'application/vnd.github+json'
    'User-Agent' = 'SecureChat-DevSecOps'
    'X-GitHub-Api-Version' = '2022-11-28'
}
$api = "https://api.github.com/repos/$Repository"

function Invoke-GitHub {
    param([string]$Method, [string]$Path, $Body)
    $request = @{ Method = $Method; Uri = "$api/$Path"; Headers = $headers }
    if ($null -ne $Body) {
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Depth 15 -Compress))
    }
    Invoke-RestMethod @request
}

$stages = @('dev', 'test', 'main')
if ($Activate) {
    $requiredFiles = @(
        '.github/workflows/devsecops.yml',
        '.github/workflows/backend.yml',
        '.github/CODEOWNERS',
        'security/vulnminer/models/model.sha256',
        'security/vulnminer/models/vulnminer_model.pkl.gz'
    )
    foreach ($stage in $stages) {
        foreach ($path in $requiredFiles) {
            $null = Invoke-GitHub GET "contents/${path}?ref=$stage"
        }
    }
    $null = Invoke-GitHub GET 'contents/.github/workflows/slack.yml?ref=main'
}

$rulesets = if (!$NotificationOnly) { Invoke-GitHub GET 'rulesets?includes_parents=false&per_page=100' }
foreach ($stage in ($stages | Where-Object { !$NotificationOnly })) {
    $name = "SecureChat DevSecOps - $stage"
    $existing = $rulesets | Where-Object { $_.name -eq $name } | Select-Object -First 1
    if ($existing.enforcement -eq 'active' -and !$Activate) {
        Write-Output "$name ya está activo."
        continue
    }
    $enforcement = if ($Activate) { 'active' } else { 'disabled' }
    $policy = @{
        name = $name
        target = 'branch'
        enforcement = $enforcement
        bypass_actors = @()
        conditions = @{ ref_name = @{ include = @("refs/heads/$stage"); exclude = @() } }
        rules = @(
            @{ type = 'deletion' }
            @{ type = 'non_fast_forward' }
            @{ type = 'pull_request'; parameters = @{
                allowed_merge_methods = @('merge')
                dismiss_stale_reviews_on_push = $true
                require_code_owner_review = $true
                require_last_push_approval = $true
                required_approving_review_count = 1
                required_review_thread_resolution = $true
            } }
            @{ type = 'required_status_checks'; parameters = @{
                strict_required_status_checks_policy = $false
                required_status_checks = @(@{ context = "DevSecOps / $stage"; integration_id = 15368 })
            } }
        )
    }
    if ($existing) {
        $policy.Remove('name')
        $saved = Invoke-GitHub PUT "rulesets/$($existing.id)" $policy
    } else {
        $saved = Invoke-GitHub POST 'rulesets' $policy
    }
    $saved | Select-Object id, name, enforcement
}

$environment = 'slack-devsecops'
$null = Invoke-GitHub PUT "environments/$environment" @{
    deployment_branch_policy = @{ protected_branches = $false; custom_branch_policies = $true }
}
$policies = Invoke-GitHub GET "environments/$environment/deployment-branch-policies"
if (!($policies.branch_policies | Where-Object { $_.name -eq 'main' -and (!$_.type -or $_.type -eq 'branch') })) {
    $null = Invoke-GitHub POST "environments/$environment/deployment-branch-policies" @{ name = 'main'; type = 'branch' }
}
$policies = Invoke-GitHub GET "environments/$environment/deployment-branch-policies"
$policies.branch_policies | Select-Object name, type
$secrets = Invoke-GitHub GET "environments/$environment/secrets"
$requiredSecrets = @('SLACK_WEBHOOK_URL')
$missingSecrets = @($requiredSecrets | Where-Object { $_ -notin $secrets.secrets.name })
if ($missingSecrets.Count) {
    Write-Output "Secretos pendientes en ${environment}: $($missingSecrets -join ', ')"
}
