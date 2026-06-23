Write-Host "========================================================" -ForegroundColor Green
Write-Host "         FORTRESS PASSWORD MANAGER SETUP & START" -ForegroundColor Green
Write-Host "========================================================" -ForegroundColor Green
Write-Host ""

# Check Python installation
try {
    $pythonVersion = python --version
    Write-Host "[+] Found Python: $pythonVersion"
} catch {
    Write-Host "[!] Python is not installed or not in PATH." -ForegroundColor Red
    Read-Host "Press Enter to exit..."
    exit
}

# Create Virtual Environment if not exists
$useGlobal = $false
if (-not (Test-Path ".venv")) {
    Write-Host "[*] Creating virtual environment (.venv)..."
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] Failed to create virtual environment. Falling back to global/user environment..." -ForegroundColor Yellow
        $useGlobal = $true
        # Clean up partial venv folder if it exists
        if (Test-Path ".venv") {
            Remove-Item -Recurse -Force ".venv"
        }
    } else {
        Write-Host "[+] Virtual environment created." -ForegroundColor Green
    }
} else {
    # Check if .venv is broken (no Scripts or bin folder)
    if (-not (Test-Path ".venv\Scripts\Activate.ps1")) {
        Write-Host "[!] Found incomplete virtual environment. Cleaning and using global/user environment..." -ForegroundColor Yellow
        Remove-Item -Recurse -Force ".venv"
        $useGlobal = $true
    }
}

# Activate Virtual Environment if not using global
if (-not $useGlobal) {
    Write-Host "[*] Activating virtual environment..."
    . ".\.venv\Scripts\Activate.ps1"
}

# Install requirements
Write-Host "[*] Installing dependencies..."
if ($useGlobal) {
    python -m pip install --user -r requirements.txt
} else {
    python -m pip install --upgrade pip
    pip install -r requirements.txt
}

if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] Failed to install dependencies." -ForegroundColor Red
    Read-Host "Press Enter to exit..."
    exit
}
Write-Host "[+] Dependencies installed successfully." -ForegroundColor Green

# Run database seeding
Write-Host "[*] Seeding database with initial content..."
python seed.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] Database seeding failed." -ForegroundColor Red
    Read-Host "Press Enter to exit..."
    exit
}

# Start Flask Application
Write-Host "[*] Starting Fortress Password Manager server..." -ForegroundColor Green
Write-Host "[*] Application will be available at: http://127.0.0.1:5000/" -ForegroundColor Green
Write-Host ""
python app.py
