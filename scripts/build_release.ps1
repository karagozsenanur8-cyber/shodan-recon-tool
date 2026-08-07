$ErrorActionPreference = "Stop"

$projectRoot = Split-Path `
    -Parent `
    $PSScriptRoot

$buildDirectory = Join-Path `
    $projectRoot `
    "build"

$distDirectory = Join-Path `
    $projectRoot `
    "dist"

$releaseDirectory = Join-Path `
    $projectRoot `
    "release"

$applicationDirectory = Join-Path `
    $distDirectory `
    "shodan-recon"

$executablePath = Join-Path `
    $applicationDirectory `
    "shodan-recon.exe"

$releaseArchive = Join-Path `
    $releaseDirectory `
    "shodan-recon-windows-x64.zip"

Set-Location $projectRoot


function Assert-LastCommandSucceeded {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Operation
    )

    if ($LASTEXITCODE -ne 0) {
        throw (
            "$Operation başarısız oldu. " +
            "Çıkış kodu: $LASTEXITCODE"
        )
    }
}


Write-Host ""
Write-Host "1/8 - Python dosyaları derleniyor..."

python -m py_compile `
    .\src\fingerprint_loader.py `
    .\src\fingerprint_query_builder.py `
    .\src\fingerprint_matcher.py `
    .\src\fingerprint_discovery.py `
    .\src\reporter.py `
    .\src\html_reporter.py `
    .\src\main.py

Assert-LastCommandSucceeded `
    "Python söz dizimi kontrolü"


Write-Host ""
Write-Host "2/8 - Birim testleri çalıştırılıyor..."

python -m unittest discover `
    -s tests `
    -v

Assert-LastCommandSucceeded `
    "Birim testleri"


Write-Host ""
Write-Host "3/8 - Eski derleme dosyaları temizleniyor..."

if (Test-Path $buildDirectory) {
    Remove-Item `
        $buildDirectory `
        -Recurse `
        -Force
}

if (Test-Path $distDirectory) {
    Remove-Item `
        $distDirectory `
        -Recurse `
        -Force
}

if (Test-Path $releaseDirectory) {
    Remove-Item `
        $releaseDirectory `
        -Recurse `
        -Force
}


Write-Host ""
Write-Host "4/8 - Windows EXE oluşturuluyor..."

python -m PyInstaller `
    --clean `
    --noconfirm `
    .\shodan-recon.spec

Assert-LastCommandSucceeded `
    "PyInstaller derlemesi"

if (-not (Test-Path $executablePath)) {
    throw (
        "PyInstaller tamamlandı ancak EXE bulunamadı: " +
        $executablePath
    )
}


Write-Host ""
Write-Host "5/8 - Harici veri dosyaları kopyalanıyor..."

Copy-Item `
    .\config `
    (Join-Path $applicationDirectory "config") `
    -Recurse `
    -Force

Copy-Item `
    .\templates `
    (Join-Path $applicationDirectory "templates") `
    -Recurse `
    -Force

Copy-Item `
    .\examples `
    (Join-Path $applicationDirectory "examples") `
    -Recurse `
    -Force

Copy-Item `
    .\.env.example `
    (Join-Path $applicationDirectory ".env.example") `
    -Force
Copy-Item `
    .\README.md `
    (Join-Path $applicationDirectory "README.md") `
    -Force
New-Item `
    -ItemType Directory `
    -Path (Join-Path $applicationDirectory "output") `
    -Force |
    Out-Null


Write-Host ""
Write-Host "6/8 - EXE kabul testleri çalıştırılıyor..."

$helpOutput = & $executablePath --help 2>&1 |
    Out-String

Assert-LastCommandSucceeded `
    "EXE yardım ekranı"

if (
    $helpOutput -notmatch
    "--fingerprint-file"
) {
    throw (
        "EXE yardım ekranında " +
        "--fingerprint-file seçeneği bulunamadı."
    )
}

$fingerprintExample = Join-Path `
    $applicationDirectory `
    "examples\axis_fingerprint.real.json"

& $executablePath `
    --fingerprint-file $fingerprintExample `
    --countries TR `
    --pages 1 `
    --format all

Assert-LastCommandSucceeded `
    "Fingerprint ön izleme testi"


Write-Host ""
Write-Host "7/8 - Güvenlik ve paket içeriği doğrulanıyor..."

$realEnvironmentFile = Join-Path `
    $applicationDirectory `
    ".env"

if (Test-Path $realEnvironmentFile) {
    throw (
        "Güvenlik hatası: Gerçek .env dosyası " +
        "dağıtım klasöründe bulundu."
    )
}

$requiredFiles = @(
    "shodan-recon.exe",
    ".env.example",
    "config\fingerprints.json",
    "config\cve_database.json",
    "templates\report_template.html",
    "examples\company_cameras.example.json",
    "examples\customer_fingerprints.example.json",
    "examples\axis_fingerprint.real.json",
    "README.md"
)
    foreach ($relativePath in $requiredFiles) {
    $fullPath = Join-Path `
        $applicationDirectory `
        $relativePath

    if (-not (Test-Path $fullPath)) {
        throw (
            "Dağıtım dosyası eksik: " +
            $relativePath
        )
    }
}

$outputDirectory = Join-Path `
    $applicationDirectory `
    "output"

$outputFiles = Get-ChildItem `
    $outputDirectory `
    -File `
    -ErrorAction SilentlyContinue

if ($outputFiles) {
    throw (
        "Dağıtım output klasörü boş değil."
    )
}


Write-Host ""
Write-Host "8/8 - ZIP teslim paketi oluşturuluyor..."

New-Item `
    -ItemType Directory `
    -Path $releaseDirectory `
    -Force |
    Out-Null

$runningApplication = Get-Process `
    -Name "shodan-recon" `
    -ErrorAction SilentlyContinue

if ($runningApplication) {
    Write-Host (
        "EXE işleminin kapanması bekleniyor..."
    )

    $runningApplication |
        Wait-Process `
            -Timeout 15 `
            -ErrorAction Stop
}

$archiveCreated = $false

for (
    $attempt = 1
    $attempt -le 5
    $attempt++
) {
    try {
        if (Test-Path $releaseArchive) {
            Remove-Item `
                $releaseArchive `
                -Force
        }

        Start-Sleep -Seconds 3

        Compress-Archive `
            -Path $applicationDirectory `
            -DestinationPath $releaseArchive `
            -CompressionLevel Optimal `
            -Force `
            -ErrorAction Stop

        $archiveCreated = $true
        break
    }
    catch {
        if ($attempt -eq 5) {
            throw (
                "ZIP paketi 5 denemede oluşturulamadı. " +
                "Son hata: " +
                $_.Exception.Message
            )
        }

        Write-Host (
            "ZIP dosyası kullanımda. " +
            "Deneme $attempt/5 başarısız; " +
            "yeniden denenecek..."
        )
    }
}

if (-not $archiveCreated) {
    throw (
        "ZIP teslim paketi oluşturulamadı."
    )
}

if (-not (Test-Path $releaseArchive)) {
    throw (
        "ZIP teslim paketi oluşturulamadı."
    )
}

$archiveInfo = Get-Item $releaseArchive

Write-Host ""
Write-Host "Derleme ve paketleme başarıyla tamamlandı."
Write-Host ""
Write-Host "EXE klasörü:"
Write-Host $applicationDirectory
Write-Host ""
Write-Host "Teslim ZIP dosyası:"
Write-Host $archiveInfo.FullName
Write-Host ""
Write-Host "ZIP boyutu:"
Write-Host (
    "{0:N2} MB" -f (
        $archiveInfo.Length / 1MB
    )
)
Write-Host ""
Write-Host (
    "Gerçek API anahtarları pakete eklenmedi."
)