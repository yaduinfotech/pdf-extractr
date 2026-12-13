# PDF Info Extractor, Form Filler & DSC Signer (Java)

A Java application built with **Apache PDFBox 2.0**, **BouncyCastle**, and **Gson** to:

1. **Inspect PDFs**: extract document metadata, AcroForm/XFA fields & values, signed/unsigned signature blocks, and verify digital signatures + X.509 certificates.
2. **Fill Form Fields**: populate `TextField`, `CheckBox`, `RadioButton`, `ComboBox`, and `ListBox` fields via CLI `--field` flags or a JSON file (automatically using incremental save when preserving existing signatures).
3. **Append Digital Signatures using a DSC**: sign empty signature blocks or append new visible/invisible signatures using `.pfx`/`.p12` (PKCS#12), `.jks`, **Windows-MY** (`SunMSCAPI`), **PKCS#11** hardware USB tokens (`SunPKCS11`), or PEM files, with optional `ETSI.CAdES.detached`, `DocMDP`, and RFC 3161 TSA timestamping.

## Requirements

- Java 17+ JDK/JRE
- Gradle 8+ (or included `gradlew.bat`)

## Build & Test (100% Offline)

All third-party dependencies are vendored locally inside `libs\main` and `libs\test` (no internet or Maven Central access required):

```powershell
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
.\gradlew.bat clean build onPremiseBundle --offline
```

This runs all tests, creates `build\libs\pdf-info-extractor.jar`, and assembles a completely self-contained standalone folder at `build\onprem\pdf-info-extractor\` (including a bundled Java runtime `jre\`, `pdf-info-extractor.jar`, `start-server.bat`, and `pdf-cli.bat`).

## On-Premise Standalone Deployment (Zero Internet & Zero Java Preinstall Needed)

Copy `build\onprem\pdf-info-extractor\` to any air-gapped Windows machine and run:

```powershell
# Start the REST API + offline Web UI (http://localhost:8080/ui)
.\start-server.bat

# Or run CLI commands directly
.\pdf-cli.bat document.pdf --json
```

On Linux/macOS on-premise hosts (with Java 17+ installed):
```bash
./start-server.sh
```

> **Air-gapped guarantee**: `start-server.bat` / `start-server.sh` set `AIRGAPPED=true` by default, blocking any outbound network calls (such as external `--tsa-url` timestamp servers), and the Web UI at `/ui` uses zero external CDNs or fonts.

## Usage Examples

### 1. Inspect a PDF (default command)
```powershell
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar document.pdf
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar document.pdf --json --out report.json
```

### 2. Fill Form Fields
```powershell
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar fill form.pdf --out filled.pdf --field fullName="Jane Doe" --field termsAccepted=true --field country=India
```

Or using a JSON file (`fields.json`):
```powershell
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar fill form.pdf --out filled.pdf --fields-json fields.json
```

### 3. List Available DSC Certificates
```powershell
# From a PKCS#12 (.pfx/.p12) file
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar list-dsc --keystore cert.pfx --keystore-password secret

# From a USB DSC token (PKCS#11)
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar list-dsc --pkcs11-library "C:\Windows\System32\eTPKCS11.dll" --pin 123456

# From Windows Personal Store (requires a standard Windows JDK with SunMSCAPI)
java -jar build\libs\pdf-info-extractor.jar list-dsc --windows-my
```

### 4. Fill Form Fields & Append a Signature Using DSC
```powershell
# Fill fields and append a visible signature with a .pfx DSC
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar sign form.pdf --out signed.pdf `
  --field fullName="Jane Doe" --field termsAccepted=true `
  --keystore alice.pfx --keystore-password secret `
  --sig-field applicantSignature --sig-page 1 --sig-rect 50,420,220,60 `
  --reason "Approved" --location "Bengaluru, IN"

# 4. Append another signature onto an already-signed PDF using a USB DSC token (PKCS#11)
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar sign signed.pdf --out countersigned.pdf `
  --pkcs11-library "C:\Windows\System32\eTPKCS11.dll" --pin 123456 `
  --sig-field witnessSignature --sig-page 2 --sig-rect 50,650,220,60 `
  --reason "Witness Countersignature" --subfilter ETSI.CAdES.detached
```

## Docker Usage

Build the executable JAR first (`.\gradlew.bat fatJar --offline`), then build and run the Docker image:

```powershell
# Build image
docker build -t pdf-info-extractor:1.0.0 .

# Inspect a PDF in the current directory
docker run --rm -v "${PWD}:/data" pdf-info-extractor:1.0.0 document.pdf --json

# Fill form fields and append a signature using a .pfx DSC
docker run --rm -v "${PWD}:/data" pdf-info-extractor:1.0.0 sign input.pdf --out signed.pdf `
  --field fullName="Jane Doe" --keystore cert.pfx --keystore-password secret `
  --sig-field applicantSignature --sig-page 1 --sig-rect 50,420,220,60

# Or with Docker Compose
docker compose run --rm pdf-info-extractor document.pdf

# Or start the REST API container on port 8080
docker compose up -d
```

## REST API Server

Start the HTTP REST server:

```powershell
& "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" -jar build\libs\pdf-info-extractor.jar serve --port 8080
```

### Endpoints
- `GET /health` — Health check
- `POST /api/v1/pdf/inspect` — Upload `file` (`multipart/form-data`), raw `application/pdf`, or JSON (`pdfBase64`) to extract fields, signature blocks, and verified signatures
- `POST /api/v1/pdf/fill` — Upload `file` + `fields` JSON (or `field.<name>` parts) to receive filled PDF bytes (`responseType=pdf`, default) or JSON (`responseType=json` / `application/json`)
- `POST /api/v1/pdf/sign` (alias `/api/v1/pdf/fill-and-sign`) — Upload `file` + DSC (`keystore` + `keystorePassword` or `certPem` + `keyPem`) + optional `fields` + signature options (`sigField`, `sigPage`, `sigRect`, `reason`, `location`, `subFilter`, `certifyPermission`)
- `POST /api/v1/dsc/list` — Upload `keystore` + `keystorePassword` (or `dscMode=windows-my` / `pkcs11Library`) to list certificates

### Example (`curl`)
```bash
# Inspect PDF
curl -X POST http://localhost:8080/api/v1/pdf/inspect -F "file=@document.pdf"

# Fill form fields and download filled PDF
curl -X POST http://localhost:8080/api/v1/pdf/fill \
  -F "file=@blank.pdf" \
  -F 'fields={"fullName":"Jane Doe","termsAccepted":"true","country":"India"}' \
  -o filled.pdf

# Fill form fields and append DSC signature
curl -X POST http://localhost:8080/api/v1/pdf/sign \
  -F "file=@blank.pdf" \
  -F "keystore=@alice.pfx" \
  -F "keystorePassword=secret" \
  -F 'fields={"fullName":"Jane Doe","termsAccepted":"true"}' \
  -F "sigField=applicantSignature" \
  -F "sigPage=1" \
  -F "sigRect=50,420,220,60" \
  -F "reason=Approved" \
  -o signed.pdf
```
