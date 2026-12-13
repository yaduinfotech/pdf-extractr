@echo off
setlocal
set "APP_DIR=%~dp0"
set "JAVA_EXE=%APP_DIR%jre\bin\java.exe"
if not exist "%JAVA_EXE%" if defined JAVA_HOME set "JAVA_EXE=%JAVA_HOME%\bin\java.exe"
if not exist "%JAVA_EXE%" if exist "C:\Program Files\Android\Android Studio\jbr\bin\java.exe" set "JAVA_EXE=C:\Program Files\Android\Android Studio\jbr\bin\java.exe"
if not exist "%JAVA_EXE%" set "JAVA_EXE=java"

if "%PORT%"=="" set "PORT=8080"
if "%AIRGAPPED%"=="" set "AIRGAPPED=true"
echo Starting PDF Info Extractor On-Premise Server on http://0.0.0.0:%PORT%/ui ...
"%JAVA_EXE%" -jar "%APP_DIR%pdf-info-extractor.jar" serve --port %PORT% %*
