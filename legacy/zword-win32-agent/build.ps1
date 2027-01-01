#Requires -Version 7
<#
Builds the freestanding 32-bit Win98/XP debug agent with clang-cl and lld-link.
No C runtime is linked: the agent imports only KERNEL32.dll functions that
exist on Windows 98 and Windows XP.
#>
param(
    [switch]$SkipTest
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$build = Join-Path $root 'build'
New-Item -ItemType Directory -Force -Path $build | Out-Null

function Find-Tool {
    param([string]$Name, [string[]]$Candidates)
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return $candidate
        }
    }
    throw "cannot find $Name; put LLVM's bin directory on PATH or pass it through LLVM_HOME"
}

$llvmHome = $env:LLVM_HOME
$clangCl = Find-Tool 'clang-cl.exe' @(
    $(if ($llvmHome) { Join-Path $llvmHome 'bin\clang-cl.exe' }),
    'C:\Program Files\LLVM\bin\clang-cl.exe',
    'D:\LLVM\bin\clang-cl.exe'
)
$lldLink = Find-Tool 'lld-link.exe' @(
    $(if ($llvmHome) { Join-Path $llvmHome 'bin\lld-link.exe' }),
    'C:\Program Files\LLVM\bin\lld-link.exe',
    'D:\LLVM\bin\lld-link.exe'
)

$kitsRoot = $env:WindowsSdkDir
if (-not $kitsRoot -or -not (Test-Path -LiteralPath $kitsRoot)) {
    $kitsRoot = 'C:\Program Files (x86)\Windows Kits\10'
}
$sdkVersion = $null
$sdkInclude = $null
$sdkLib = $null
$sdkLib64 = $null
if (Test-Path -LiteralPath (Join-Path $kitsRoot 'Include')) {
    $versions = Get-ChildItem -LiteralPath (Join-Path $kitsRoot 'Include') -Directory |
        Sort-Object Name -Descending
    foreach ($version in $versions) {
        $include = $version.FullName
        $lib = Join-Path $kitsRoot "Lib\$($version.Name)\um\x86"
        $lib64 = Join-Path $kitsRoot "Lib\$($version.Name)\um\x64"
        if ((Test-Path -LiteralPath (Join-Path $include 'um\windows.h')) -and
            (Test-Path -LiteralPath (Join-Path $lib 'kernel32.lib'))) {
            $sdkVersion = $version.Name
            $sdkInclude = $include
            $sdkLib = $lib
            if (Test-Path -LiteralPath (Join-Path $lib64 'kernel32.lib')) {
                $sdkLib64 = $lib64
            }
            break
        }
    }
}
if (-not $sdkInclude) {
    throw "cannot find a Windows SDK with x86 libraries under $kitsRoot"
}

$includeDirs = @('ucrt', 'shared', 'um', 'winrt') | ForEach-Object { Join-Path $sdkInclude $_ }
function Get-CompileFlags {
    param([string]$Target)
    $flags = @(
        "--target=$Target",
        '-c', '-O1', '-GS-', '-Zl', '-fno-builtin', '-Wno-unknown-argument',
        '-D_WIN32_WINNT=0x0400', '-DWINVER=0x0400'
    )
    foreach ($dir in $includeDirs) {
        $flags += @('-imsvc', $dir)
    }
    return $flags
}
$compileFlags = Get-CompileFlags 'i686-pc-windows-msvc'

function Invoke-Compile {
    param([string]$Source, [string]$Object, [string[]]$Flags = $compileFlags)
    & $clangCl @Flags (Join-Path $root $Source) "-Fo$Object"
    if ($LASTEXITCODE -ne 0) {
        throw "clang-cl failed on $Source"
    }
}

function Invoke-Link {
    param([string]$Object, [string]$Entry, [string]$Output)
    & $lldLink '/machine:x86' '/subsystem:console,4.0' '/nodefaultlib' "/entry:$Entry" `
        $Object "/libpath:$sdkLib" 'kernel32.lib' "/out:$Output"
    if ($LASTEXITCODE -ne 0) {
        throw "lld-link failed on $Output"
    }
}

$agentObj = Join-Path $build 'agent.obj'
$agentExe = Join-Path $build 'zword-win32-agent.exe'
Invoke-Compile 'agent.c' $agentObj
Invoke-Link $agentObj 'agent_entry' $agentExe
Write-Host "built $agentExe (Windows SDK $sdkVersion)"

if (-not $SkipTest) {
    $targetObj = Join-Path $build 'target.obj'
    $targetExe = Join-Path $build 'target.exe'
    Invoke-Compile 'test\target.c' $targetObj
    Invoke-Link $targetObj 'entry' $targetExe
    Write-Host "built $targetExe"

    $spinObj = Join-Path $build 'spin.obj'
    $spinExe = Join-Path $build 'spin.exe'
    Invoke-Compile 'test\spin.c' $spinObj
    Invoke-Link $spinObj 'entry' $spinExe
    Write-Host "built $spinExe"

    if ($sdkLib64) {
        $target64Obj = Join-Path $build 'target64.obj'
        $target64Exe = Join-Path $build 'target64.exe'
        Invoke-Compile 'test\target.c' $target64Obj (Get-CompileFlags 'x86_64-pc-windows-msvc')
        & $lldLink '/machine:x64' '/subsystem:console,4.0' '/nodefaultlib' '/entry:entry' `
            $target64Obj "/libpath:$sdkLib64" 'kernel32.lib' "/out:$target64Exe"
        if ($LASTEXITCODE -ne 0) {
            throw "lld-link failed on $target64Exe"
        }
        Write-Host "built $target64Exe"

        $spin64Obj = Join-Path $build 'spin64.obj'
        $spin64Exe = Join-Path $build 'spin64.exe'
        Invoke-Compile 'test\spin.c' $spin64Obj (Get-CompileFlags 'x86_64-pc-windows-msvc')
        & $lldLink '/machine:x64' '/subsystem:console,4.0' '/nodefaultlib' '/entry:entry' `
            $spin64Obj "/libpath:$sdkLib64" 'kernel32.lib' "/out:$spin64Exe"
        if ($LASTEXITCODE -ne 0) {
            throw "lld-link failed on $spin64Exe"
        }
        Write-Host "built $spin64Exe"
    }
}
