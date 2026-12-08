# HowTo: Configuring, Switching, and Disabling Logging (`GLogger`)

This guide explains step by step how to use the shared logging module `src\GLogger.pas`, how to switch logging backends in `src\GLogger.inc` (with **`GLOGGER_BACKEND_FAST`** enabled by default), and how to completely disable logging at compile time.

---

## 1. Where Is Logging Controlled?

The entire project (`src\`, `Http3DelphiV3\`, `GTermBox\`, `DEMO\`, and the main `*.dpr` servers) uses a single shared unit:
- `src\GLogger.pas` — the facade (`GLog` and the compatible `Logger` alias) and logging engines,
- `src\GLogger.inc` — **the single configuration file** where you select the active logging library or disable logging.

---

## 2. How to Switch or Comment Out a Backend in `src\GLogger.inc`

In Pascal/Delphi, a compiler directive is disabled ("commented out") by placing a dot `.` immediately after the opening brace `{`:
- Active directive: `{$DEFINE NAME}`
- Disabled (commented-out) directive: `{.$DEFINE NAME}`

### Option A (Default): `GLOGGER_BACKEND_FAST` — Custom High-Performance Engine (Delphi + FPC)

Recommended for production and high-performance servers (double UTF-8 buffering in RAM, dedicated writer thread `TGLogWriterThread`, file rotation, ANSI colored console output, zero external dependencies, native compilation in both Delphi and FPC/Lazarus):

```pascal
{$IFNDEF GLOGGER_OVERRIDE}

  {.$DEFINE GLOGGER_DISABLED}

  {.$DEFINE GLOGGER_BACKEND_QUICKLOGGER}
  {$DEFINE GLOGGER_BACKEND_FAST}
  {.$DEFINE GLOGGER_BACKEND_LOGGERPRO}
  {.$DEFINE GLOGGER_BACKEND_CUSTOM}

{$ENDIF}
```

### Option B: Switching Back to `QuickLogger` (Delphi Only)

If you want to use `Quick.Logger` in Delphi, comment out `GLOGGER_BACKEND_FAST` and uncomment `GLOGGER_BACKEND_QUICKLOGGER`:

```pascal
{$IFNDEF GLOGGER_OVERRIDE}

  {.$DEFINE GLOGGER_DISABLED}

  {$DEFINE GLOGGER_BACKEND_QUICKLOGGER}
  {.$DEFINE GLOGGER_BACKEND_FAST}
  {.$DEFINE GLOGGER_BACKEND_LOGGERPRO}
  {.$DEFINE GLOGGER_BACKEND_CUSTOM}

{$ENDIF}
```

> **FPC/Lazarus Guard:** If you compile the same code under Free Pascal / Lazarus (`{$IFDEF FPC}` or `{$IFNDEF DCC}`), the guard in `src\GLogger.inc` automatically executes `{$UNDEF GLOGGER_BACKEND_QUICKLOGGER}` and enables `GLOGGER_BACKEND_FAST`. `Quick.Logger*` is never compiled outside Delphi.

### Option C: Completely Disabling Logging — Zero-Overhead NoOp

You can do this in two equivalent ways:
1. Uncomment `{$DEFINE GLOGGER_DISABLED}` at the top of `src\GLogger.inc`, **or**
2. Comment out all `GLOGGER_BACKEND_*` lines (each with a leading dot `{.$DEFINE ...}`).

```pascal
{$IFNDEF GLOGGER_OVERRIDE}

  {$DEFINE GLOGGER_DISABLED}

  {.$DEFINE GLOGGER_BACKEND_QUICKLOGGER}
  {.$DEFINE GLOGGER_BACKEND_FAST}
  {.$DEFINE GLOGGER_BACKEND_LOGGERPRO}
  {.$DEFINE GLOGGER_BACKEND_CUSTOM}

{$ENDIF}
```

In `GLOGGER_DISABLED` mode, logging methods are empty `inline` procedures (and `IsCompiledEnabled`, `IsEnabled`, and `IsLevelEnabled` return `False`), so in a `Release` build the optimizer eliminates logging overhead.

### Option D: Overriding the Backend from `.dproj` Project Options (Without Editing `GLogger.inc`)

For example, to build a benchmark binary without logging without touching `src\GLogger.inc`, add a pair of symbols in the project configuration (Conditional defines):
- Disabled mode: `GLOGGER_OVERRIDE;GLOGGER_DISABLED`
- Forced Fast engine: `GLOGGER_OVERRIDE;GLOGGER_BACKEND_FAST`
- Forced QuickLogger (Delphi only): `GLOGGER_OVERRIDE;GLOGGER_BACKEND_QUICKLOGGER`
- Custom `IGLogSink` receiver: `GLOGGER_OVERRIDE;GLOGGER_BACKEND_CUSTOM`

---

## 3. How to Use `GLogger` in Library Units (`.pas`)

1. In the `uses` clause, add **only `GLogger`** (never add `Quick.Logger*`).
2. Log through `GLog.*` or the compatible alias `Logger.*`.
3. On hot paths (IOCP, HTTP/3, WebSocket), use the formatting overload `(Fmt, Args)` and the `IsLevelEnabled` guard to avoid `Format(...)` allocations when a level is disabled:

```pascal
uses
  System.SysUtils,
  GLogger;

procedure HandleRequest(const AClientIP: string; ABytes: Integer);
begin
  GLog.Info('Request from %s (%d bytes)', [AClientIP, ABytes]);

  if GLog.IsLevelEnabled(llDebug) then
    GLog.Debug('Detailed buffer state for %s', [AClientIP]);
end;
```

Available logging levels (`TGLogLevel`):
- `llTrace` -> `GLog.Trace(...)`
- `llDebug` -> `GLog.Debug(...)`
- `llInfo` -> `GLog.Info(...)`
- `llWarn` -> `GLog.Warn(...)`
- `llError` -> `GLog.Error(...)`
- `llCritical` -> `GLog.Critical(...)`
- `llOff` (disables all levels)

---

## 4. How to Configure the Logger in a Program File (`.dpr`)

### Quick One-Line Configuration (`GLog.InitDefault`)

```pascal
var
  LoggingDisabled: Boolean;
begin
  LoggingDisabled := FindCmdLineSwitch('nolog', True) or
                     FindCmdLineSwitch('disable-log', True) or
                     FindCmdLineSwitch('no-log', True);

  GLog.InitDefault('.\Log\MyServer.log', not LoggingDisabled, True, True, 50, False, 60);
  try
    GLog.Info('Server started (Logger backend: %s)', [GLog.BackendName]);
  finally
    GLog.Shutdown;
  end;
end.
```

`GLog.InitDefault` parameters:
1. `ALogFileName` — path to the `.log` file (an empty string `''` disables file logging — console only),
2. `AEnabled` — global runtime enable/disable switch (e.g., `not LoggingDisabled`),
3. `AEnableConsole` — console logging (`True` / `False`),
4. `ADailyRotate` — daily log file rotation (`True` / `False`),
5. `AMaxFileSizeMB` — maximum file size in MB before rotation (default `50`),
6. `AAutoFlush` — immediately wakes the writer thread after every entry (`False` for maximum performance, `True` for diagnostics),
7. `AWaitForFlushSeconds` — maximum wait time in seconds to flush buffers on shutdown.

### Full Configuration via the `TGLogConfig` Record

```pascal
var
  Cfg: TGLogConfig;
begin
  Cfg := TGLogConfig.Default;
  Cfg.Enabled := True;
  Cfg.EnableFile := True;
  Cfg.FileName := '.\Log\CustomServer.log';
  Cfg.FileMinLevel := llTrace;
  Cfg.DailyRotate := True;
  Cfg.MaxFileSizeMB := 50;
  Cfg.BufferSizeKB := 128;
  Cfg.FlushIntervalMs := 50;
  Cfg.EnableConsole := True;
  Cfg.ConsoleMinLevel := llInfo;
  Cfg.ConsoleColors := True;
  Cfg.WaitForFlushSeconds := 10;

  GLog.Configure(Cfg);
end;
```

---

## 5. How to Attach a Custom Sink (`IGLogSink` — `GLOGGER_BACKEND_CUSTOM` Mode)

Useful in unit tests, GUI applications (VCL/FMX), or integrations with OpenTelemetry / Syslog:

```pascal
type
  TMyCustomSink = class(TInterfacedObject, IGLogSink)
  public
    procedure WriteLog(ALevel: TGLogLevel; const AMsg: string);
    procedure Flush;
  end;

procedure TMyCustomSink.WriteLog(ALevel: TGLogLevel; const AMsg: string);
begin
  WriteLn(Format('[%d] %s', [Ord(ALevel), AMsg]));
end;

procedure TMyCustomSink.Flush;
begin
end;
```

Attaching the sink in startup code:

```pascal
var
  Sink: IGLogSink;
begin
  Sink := TMyCustomSink.Create;
  GLog.SetCustomSink(Sink);
  GLog.Info('Routed to custom sink');
  GLog.Flush;
  GLog.Shutdown;
end;
```

---

## 6. Compilation and Automated Test Verification

After changing `src\GLogger.inc`, rebuild the project in **RAD Studio (Delphi IDE)** (`Project -> Build`) or via `msbuild` in **RAD Studio Command Prompt** (use a full `Build` so that `GLogger.pas` is recompiled with the new directives):

```cmd
msbuild GHttpsIOCPSvrWebTransport.dproj /t:Build /p:Config=Debug;Platform=Win64
```

### Running `GLogger` Unit and Multithreaded Tests (4 Modes + FastMM5)

The `TestGLogger.dproj` project automatically tests all 4 backends regardless of the setting in `src\GLogger.inc`:

```cmd
msbuild TestGLogger.dproj /t:Build /p:Config=FastDebug;Platform=Win64
Win64\FastDebug\TestGLogger.exe

msbuild TestGLogger.dproj /t:Build /p:Config=Debug;Platform=Win64
Win64\Debug\TestGLogger.exe

msbuild TestGLogger.dproj /t:Build /p:Config=CustomDebug;Platform=Win64
Win64\CustomDebug\TestGLogger.exe

msbuild TestGLogger.dproj /t:Build /p:Config=Release;Platform=Win64
Win64\Release\TestGLogger.exe
```
