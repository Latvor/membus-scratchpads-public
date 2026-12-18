# Validate the stored semantic profile and baseline from the repository root.
$ErrorActionPreference = 'Stop'
foreach ($file in @('semantic-profile.json', 'semantic-baseline.json')) {
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
    Write-Error "Missing required semantic control file: $file"
    exit 1
  }
  $item = Get-Item -LiteralPath $file -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Write-Error "Refusing symlink/reparse point for $file"
    exit 1
  }
  $raw = Get-Content -LiteralPath $file -Raw
  if ($raw -match '(?i)(?<![A-Za-z0-9_])[A-Z]:[/\\]') {
    Write-Error "Host drive path found in $file"
    exit 1
  }
}

$semanticProfile = Get-Content -LiteralPath 'semantic-profile.json' -Raw | ConvertFrom-Json
$baseline = Get-Content -LiteralPath 'semantic-baseline.json' -Raw | ConvertFrom-Json

$allowedProfileKeys = @(
  'schema_version',
  'domain_vocabulary',
  'cohesive_data_globs',
  'flat_dispatcher_globs',
  'test_globs',
  'ignore_globs',
  'layers',
  'strata',
  'allowed_edges',
  'forbidden_bypasses',
  'budgets'
)
$profileKeys = @($semanticProfile.PSObject.Properties.Name)
foreach ($k in $profileKeys) {
  if ($allowedProfileKeys -notcontains $k) {
    Write-Error "Unknown top-level key '$k' in semantic-profile.json"
    exit 1
  }
}
if (($profileKeys -contains 'layers') -and ($profileKeys -contains 'strata')) {
  Write-Error "semantic-profile.json cannot declare both 'layers' and 'strata'"
  exit 1
}

if ($semanticProfile.schema_version -ne 1) {
  Write-Error "semantic-profile.json schema_version must be 1"
  exit 1
}
if ($baseline.schema_version -ne 1) {
  Write-Error "semantic-baseline.json schema_version must be 1"
  exit 1
}
if ($baseline.repo_label -ne 'membus-scratchpads') {
  Write-Error "semantic-baseline.json repo_label must be 'membus-scratchpads' (got '$($baseline.repo_label)')"
  exit 1
}
if ($baseline.profile.loaded_from -ne 'semantic-profile.json') {
  Write-Error "semantic-baseline.json was not generated with semantic-profile.json"
  exit 1
}

$declaredLayers = if ($profileKeys -contains 'layers') { @($semanticProfile.layers) } else { @($semanticProfile.strata) }
$layerNames = @{}
foreach ($layer in $declaredLayers) {
  if ($null -eq $layer) {
    Write-Error "Null layer entry in semantic-profile.json"
    exit 1
  }
  foreach ($lk in @($layer.PSObject.Properties.Name)) {
    if (@('name', 'globs') -notcontains $lk) {
      Write-Error "Unknown key '$lk' in LayerSpec of semantic-profile.json"
      exit 1
    }
  }
  if ([string]::IsNullOrWhiteSpace($layer.name) -or $null -eq $layer.globs -or $layer.globs.Count -lt 1) {
    Write-Error "Invalid layer declaration in semantic-profile.json"
    exit 1
  }
  $layerName = $layer.name.Trim()
  if ($layerNames.ContainsKey($layerName)) {
    Write-Error "Duplicate layer name '$layerName' in semantic-profile.json"
    exit 1
  }
  foreach ($glob in @($layer.globs)) {
    if ([string]::IsNullOrWhiteSpace($glob)) {
      Write-Error "Empty or whitespace glob in layer '$layerName' of semantic-profile.json"
      exit 1
    }
  }
  $layerNames[$layerName] = $true
}
if ($layerNames.Count -lt 2) {
  Write-Error "semantic-profile.json must declare at least 2 architectural layers"
  exit 1
}

$allowedPairs = @{}
foreach ($rule in @($semanticProfile.allowed_edges)) {
  if ($null -eq $rule) { continue }
  foreach ($rk in @($rule.PSObject.Properties.Name)) {
    if (@('from', 'to') -notcontains $rk) {
      Write-Error "Unknown key '$rk' in LayerEdgeRule of semantic-profile.json"
      exit 1
    }
  }
  if ([string]::IsNullOrWhiteSpace($rule.from) -or [string]::IsNullOrWhiteSpace($rule.to)) {
    Write-Error "Layer rule has empty endpoint in semantic-profile.json"
    exit 1
  }
  $from = $rule.from.Trim()
  $to = $rule.to.Trim()
  if (-not $layerNames.ContainsKey($from) -or -not $layerNames.ContainsKey($to)) {
    Write-Error "Layer rule $from -> $to references an undeclared layer"
    exit 1
  }
  $allowedPairs["$from->$to"] = $true
}
foreach ($rule in @($semanticProfile.forbidden_bypasses)) {
  if ($null -eq $rule) { continue }
  foreach ($rk in @($rule.PSObject.Properties.Name)) {
    if (@('from', 'to') -notcontains $rk) {
      Write-Error "Unknown key '$rk' in LayerEdgeRule of semantic-profile.json"
      exit 1
    }
  }
  if ([string]::IsNullOrWhiteSpace($rule.from) -or [string]::IsNullOrWhiteSpace($rule.to)) {
    Write-Error "Layer rule has empty endpoint in semantic-profile.json"
    exit 1
  }
  $from = $rule.from.Trim()
  $to = $rule.to.Trim()
  if (-not $layerNames.ContainsKey($from) -or -not $layerNames.ContainsKey($to)) {
    Write-Error "Layer rule $from -> $to references an undeclared layer"
    exit 1
  }
  if ($allowedPairs.ContainsKey("$from->$to")) {
    Write-Error "Conflicting edge declared in both allowed_edges and forbidden_bypasses: $from -> $to"
    exit 1
  }
}

$testGlobs = @($semanticProfile.test_globs)
if ($testGlobs.Count -lt 1) {
  Write-Error "semantic-profile.json must declare non-empty test_globs"
  exit 1
}
foreach ($tg in $testGlobs) {
  if ([string]::IsNullOrWhiteSpace($tg)) {
    Write-Error "Empty or whitespace entry in test_globs of semantic-profile.json"
    exit 1
  }
}

$b = $semanticProfile.budgets
if ($null -eq $b) {
  Write-Error "semantic-profile.json missing budgets"
  exit 1
}
$budgetKeys = @(
  'max_hotspot_score',
  'max_prod_fn_loc',
  'max_blanket_suppressions',
  'max_scc_count',
  'max_bypass_count',
  'max_smeared_write_count',
  'max_phantom_coupling_count'
)
$declaredBudgetKeys = @($b.PSObject.Properties.Name)
foreach ($bk in $declaredBudgetKeys) {
  if ($budgetKeys -notcontains $bk) {
    Write-Error "Unknown budget key '$bk' in semantic-profile.json"
    exit 1
  }
}
foreach ($bk in $budgetKeys) {
  if (($declaredBudgetKeys -notcontains $bk) -or ($null -eq $b.$bk)) {
    Write-Error "semantic-profile.json missing required budget '$bk'"
    exit 1
  }
}
if ($b.max_scc_count -ne 0) {
  Write-Error "budgets.max_scc_count must be 0"
  exit 1
}
if ($b.max_blanket_suppressions -ne 0) {
  Write-Error "budgets.max_blanket_suppressions must be 0"
  exit 1
}
if ($b.max_smeared_write_count -ne 0) {
  Write-Error "budgets.max_smeared_write_count must be 0"
  exit 1
}
if ([double]$b.max_hotspot_score -lt 1.0) {
  Write-Error "budgets.max_hotspot_score must be >= 1.0"
  exit 1
}
if ($b.max_prod_fn_loc -le 0) {
  Write-Error "budgets.max_prod_fn_loc must be positive"
  exit 1
}
if ($b.max_bypass_count -lt 0) {
  Write-Error "budgets.max_bypass_count must be non-negative"
  exit 1
}
if ($b.max_phantom_coupling_count -lt 0) {
  Write-Error "budgets.max_phantom_coupling_count must be non-negative"
  exit 1
}

$bb = $baseline.profile.budgets
if ($null -eq $bb) {
  Write-Error "semantic-baseline.json missing profile.budgets"
  exit 1
}
foreach ($bk in $budgetKeys) {
  if ($null -eq $bb.$bk -or ([double]$bb.$bk -ne [double]$b.$bk)) {
    Write-Error "Baseline profile.budgets.$bk ($($bb.$bk)) does not match semantic-profile.json ($($b.$bk))"
    exit 1
  }
}

$s = $baseline.summary
if ($s.scc_count -gt $b.max_scc_count) {
  Write-Error "Baseline scc_count ($($s.scc_count)) exceeds budget ($($b.max_scc_count))"
  exit 1
}
if ($s.blanket_suppressions -gt $b.max_blanket_suppressions) {
  Write-Error "Baseline blanket_suppressions ($($s.blanket_suppressions)) exceeds budget ($($b.max_blanket_suppressions))"
  exit 1
}
if ($s.smeared_write_count -gt $b.max_smeared_write_count) {
  Write-Error "Baseline smeared_write_count ($($s.smeared_write_count)) exceeds budget ($($b.max_smeared_write_count))"
  exit 1
}
if ($s.bypass_count -gt $b.max_bypass_count) {
  Write-Error "Baseline bypass_count ($($s.bypass_count)) exceeds budget ($($b.max_bypass_count))"
  exit 1
}
if ($s.phantom_coupling_count -gt $b.max_phantom_coupling_count) {
  Write-Error "Baseline phantom_coupling_count ($($s.phantom_coupling_count)) exceeds budget ($($b.max_phantom_coupling_count))"
  exit 1
}
if ($s.top_hotspot_score -gt $b.max_hotspot_score) {
  Write-Error "Baseline top_hotspot_score ($($s.top_hotspot_score)) exceeds budget ($($b.max_hotspot_score))"
  exit 1
}

$prodFiles = @($baseline.files | Where-Object { $null -ne $_ -and $_.role -eq 'production' })
if ($prodFiles.Count -lt 1) {
  Write-Error "semantic-baseline.json contains zero production files"
  exit 1
}
foreach ($f in $prodFiles) {
  if ([string]::IsNullOrWhiteSpace([string]$f.layer)) {
    Write-Error "Production file $($f.path) is unlayered in semantic-baseline.json"
    exit 1
  }
  if ($f.hotspot_score -gt $b.max_hotspot_score) {
    Write-Error "Baseline hotspot_score for $($f.path) ($($f.hotspot_score)) exceeds budget ($($b.max_hotspot_score))"
    exit 1
  }
  if ([double]$f.dampening_factor -ge 1.0 -and $f.max_fn_loc -gt $b.max_prod_fn_loc) {
    Write-Error "Baseline max_fn_loc for $($f.path) ($($f.max_fn_loc)) exceeds budget ($($b.max_prod_fn_loc))"
    exit 1
  }
}

$declaredViolations = @($baseline.topology.bypasses | Where-Object {
  $null -ne $_ -and ($_.kind -eq 'declared_stratum_violation' -or $_.kind -eq 'declared_forbidden_bypass')
})
if ($declaredViolations.Count -gt 0) {
  Write-Error "Baseline contains $($declaredViolations.Count) declared layer/bypass violation(s)"
  exit 1
}

Write-Host "Semantic profile & baseline gate passed (scc=$($s.scc_count), blanket=$($s.blanket_suppressions), smeared=$($s.smeared_write_count), bypass=$($s.bypass_count), phantom=$($s.phantom_coupling_count), top_hotspot=$($s.top_hotspot_score))"
