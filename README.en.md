# FileGuard

**Language / Langue:** [Français](README.md) | English

**High-performance, secure, and 100% Native AOT-compatible uploaded file validation for ASP.NET Core (.NET 10+).**

`FileGuard` inspects the real binary and structural content of files sent to your API in tens of nanoseconds, without unnecessary memory allocations and with zero external dependencies.

## Table of Contents

1. [Why choose FileGuard?](#why-choose-fileguard)
2. [Installation](#installation)
3. [Quick Start (Beginner)](#quick-start-beginner)
4. [Advanced Usage (Expert)](#advanced-usage-expert)
   * [Global, named, and autonomous policies](#1-global-named-and-autonomous-policies)
   * [Automatic Minimal API protection (`.AddFileGuard()`)](#2-automatic-minimal-api-protection-addfileguard)
   * [Multiple file uploads (`IFormFileCollection`)](#3-multiple-file-uploads-iformfilecollection)
   * [Custom proprietary formats (`AllowCustomFormat`)](#4-custom-proprietary-formats-allowcustomformat)
   * [Pure network streaming (non-seekable `Stream` / `CanSeek == false`)](#5-pure-network-streaming-non-seekable-stream--canseek--false)
5. [Available Functions Reference](#available-functions-reference)
6. [Supported Formats](#supported-formats)
7. [Status Codes (`FileValidationStatus`)](#status-codes-filevalidationstatus)
8. [Performance & Benchmarks](#performance--benchmarks)

## Why choose FileGuard?

When a user uploads a file to your website or API, **checking only the extension (`.png`, `.pdf`) or the HTTP `Content-Type` is not enough**: an attacker can rename an executable `malware.exe` to `avatar.png` in a second.

`FileGuard` checks the real content of the file to protect you effortlessly:

* **Verifies file authenticity:** ensures an image, video, audio, or document truly matches its expected format.
* **Blocks malicious files:** detects hidden scripts (SVG, PDF), corrupted or oversized Office archives (DOCX, XLSX, PPTX), and dangerous formulas (CSV).
* **Ultra-fast and lightweight:** validates a file in nanoseconds without putting pressure on your server's memory.
* **Ready for .NET 10:** zero external dependencies and 100% Native AOT compatible.

<details>
<summary>Technical details: how FileGuard secures your files</summary>

* **Magic Bytes & Masks:** Verifies real header and trailer bytes (e.g., JPEG `FF D9` end marker to block polyglot files).
* **Anti-ZIP Bomb & OpenXML:** Inspects the inside of Word, Excel, and PowerPoint files (`.docx`, `.xlsx`, `.pptx`) without decompressing them into RAM, blocks *Path Traversal* (*Zip Slip*), and rejects decompression bombs, embedded macros (`vbaProject.bin`, ActiveX), and suspicious external relationships (`.rels`).
* **Anti-XSS (SVG) & Anti-XXE (XML):** Scans files using CPU vector instructions (SIMD) with numeric entity normalization to block `<script>`, `<animate>`, any `on*=` event attribute, `javascript:`, or `<!DOCTYPE` / `<!ENTITY` declarations.
* **Anti-JS (PDF) & Anti-Injection (CSV):** Detects embedded JavaScript in PDFs (`/JS`, `/OpenAction`, `/Launch`, including `#XX` hex escapes and `/FlateDecode` compressed streams), validates JSON syntax (`Utf8JsonReader`), and blocks malicious formulas in CSVs (`=`, `+`, `-`, `@`).
* **Zero Allocation:** Uses `ReadOnlySpan<byte>`, `stackalloc`, `ArrayPool<byte>`, and `SearchValues<byte>` to avoid triggering the Garbage Collector.
* **100% Native AOT & Trimming:** No reflection, no dynamic regular expressions, no assembly scanning. Your application compiles to a native binary with zero warnings.
* **Zero External Dependencies:** Relies solely on native `Microsoft.AspNetCore.App` primitives.

</details>

## Installation

Add the package via the .NET CLI:

```bash
dotnet add package FileGuard
```

## Quick Start (Beginner)

If you want to validate a single file in an endpoint or controller, use the direct extension methods on `IFormFile`. They simply return `true` or `false` (available in both synchronous and asynchronous `*Async` versions).

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

app.MapPost("/upload/photo", async (IFormFile file) =>
{
    // Checks that the file is a real PNG and is under 2 MB
    bool isValid = await file.IsPngAsync(maxSize: FileSize.FromMegabytes(2));

    if (!isValid)
        return Results.BadRequest("The file must be a valid PNG image up to 2 MB.");

    // Here you can safely save the file!
    return Results.Ok("Image saved.");
})
.DisableAntiforgery();
```

You can also combine multiple formats of the same family in a single line:

```csharp
// Allows only JPG, PNG, or WebP up to 5 MB
if (!await file.IsImageAsync(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp, FileSize.FromMegabytes(5)))
{
    return Results.BadRequest("Unsupported image format.");
}

// Allows only MP3 or WAV
if (!await audioFile.IsAudioAsync(AudioFormat.Mp3 | AudioFormat.Wav))
{
    return Results.BadRequest("Invalid audio format.");
}
```

## Advanced Usage (Expert)

For production applications, centralize your security rules at startup in `Program.cs` to get detailed diagnostics via the `FileValidationStatus` enum (without throwing expensive exceptions).

### 1. Global, named, and autonomous policies

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddFileGuard(options =>
{
    // Global default policy (used when no policy name is specified)
    options.AddDefaultPolicy(policy => policy
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp)
        .MaxSize(FileSize.FromMegabytes(5)));

    // Named policy with custom anti-ZIP bomb thresholds for large Excel workbooks
    options.AddPolicy("AccountingImport", policy => policy
        .AllowDocuments(DocumentFormat.Xlsx | DocumentFormat.Csv | DocumentFormat.Pdf)
        .MaxSize(FileSize.FromMegabytes(25))
        .WithArchiveLimits(
            maxEntries: 15_000,
            maxUncompressedSize: FileSize.FromMegabytes(200)));
});

var app = builder.Build();
```

In your endpoint, inspect the exact validation status:

```csharp
app.MapPost("/upload/accounting", async (IFormFile file) =>
{
    FileValidationStatus status = await file.ValidateWithPolicyAsync("AccountingImport");

    return status switch
    {
        FileValidationStatus.Valid => Results.Ok("Document validated."),
        FileValidationStatus.FileTooLarge => Results.StatusCode(StatusCodes.Status413PayloadTooLarge),
        FileValidationStatus.ZipBomb => Results.BadRequest("Suspicious archive rejected."),
        FileValidationStatus.FormulaInjectionDetected => Results.BadRequest("Forbidden formula in CSV."),
        _ => Results.BadRequest($"File rejected: {status}")
    };
})
.DisableAntiforgery();
```

You can also build an autonomous policy without global registration:

```csharp
var policy = FileValidationPolicy.Create()
    .AllowImages(ImageFormat.Webp | ImageFormat.Png)
    .MaxSize(FileSize.FromMebibytes(2))
    .Build();

FileValidationStatus status = await file.ValidateWithPolicyAsync(policy);
```

### 2. Automatic Minimal API protection (`.AddFileGuard()`)

Avoid repeating validation logic in every handler using the native endpoint filter (100% Native AOT compatible):

```csharp
// Automatically uses DefaultPolicy before entering the handler
app.MapPost("/upload/avatar", (IFormFile file) =>
{
    // If execution reaches here, the file is already guaranteed valid!
    return Results.Ok(new { file.FileName, file.Length });
})
.AddFileGuard()
.DisableAntiforgery();

// Or target a specific named policy (with optional file requirement):
app.MapPost("/upload/report", (IFormFile file) => Results.Ok())
   .AddFileGuard("AccountingImport", requireAtLeastOneFile: true)
   .DisableAntiforgery();
```

On rejection, the filter automatically returns `413 Payload Too Large` if the file exceeds `MaxSize`, or `400 Bad Request` with the JSON `BatchValidationResult` details. Pass `requireAtLeastOneFile: false` if uploading a file is optional on the route.

### 3. Multiple file uploads (`IFormFileCollection`)

Validate an entire batch of files with immediate stop on the first failure (*fail-fast*) and exact identification of the offending file:

```csharp
app.MapPost("/upload/gallery", async (IFormFileCollection files) =>
{
    // Uses the default policy (or pass a policy name / FileValidationPolicy instance)
    BatchValidationResult batch = await files.ValidateAllWithPolicyAsync();

    if (!batch.IsValid)
    {
        return Results.BadRequest(new
        {
            Error = batch.Status,
            FileIndex = batch.FailedFileIndex,
            FileName = batch.FailedFileName
        });
    }

    return Results.Ok($"{files.Count} files validated successfully.");
})
.DisableAntiforgery();
```

### 4. Custom proprietary formats (`AllowCustomFormat`)

Working with a specific business format (e.g., SQLite database, CAD file, internal binary format)? Declare its binary signature, byte offset, and optional bitmask:

```csharp
builder.Services.AddFileGuard(options =>
{
    options.AddPolicy("SqliteBackup", policy => policy
        .AllowCustomFormat(
            extension: "sqlite",
            magicBytes: "SQLite format 3\0"u8.ToArray(),
            offset: 0)
        .MaxSize(FileSize.FromMegabytes(100)));
});
```

### 5. Pure network streaming (non-seekable `Stream` / `CanSeek == false`)

If you read files directly from the HTTP network stream (e.g., via `MultipartReader` without buffering to disk), the stream is not seekable (`CanSeek == false`).

`FileGuard` inspects the header and returns a wrapped `Stream` that automatically replays the already-read bytes followed by the rest of the network stream (for formats requiring full inspection such as Office, PDF, XML, SVG, or CSV, buffering is bounded by `MaxSize`, or `100 MiB` by default):

```csharp
app.MapPost("/upload/stream", async (HttpRequest request) =>
{
    // request.Body is a non-seekable network stream (CanSeek == false)
    StreamValidationResult result = await request.Body.ValidateWithPolicyAsync("video.mp4");

    if (!result.IsValid)
        return Results.BadRequest(result.Status);

    // result.Stream contains the entire file starting from byte 0
    await using var destination = File.Create("saved_video.mp4");
    await result.Stream.CopyToAsync(destination);

    return Results.Ok();
});
```

## Available Functions Reference

All validation methods are available in both **synchronous** and **asynchronous** (`*Async`) versions.

| Target | Main Methods | Description |
| :--- | :--- | :--- |
| **`IServiceCollection`** | `AddFileGuard(options => ...)` | Registers global and named policies at startup and configures the Native AOT JSON context. |
| **`RouteHandlerBuilder`** | `AddFileGuard(requireAtLeastOneFile)`<br>`AddFileGuard(policyName, requireAtLeastOneFile)` | Automatically protects a Minimal API endpoint via a native endpoint filter. |
| **`IFormFile` (Policies)** | `ValidateWithPolicy()` / `ValidateWithPolicyAsync()`<br>`ValidateWithPolicy(policyName)` / `...Async(...)`<br>`ValidateWithPolicy(policy)` / `...Async(...)` | Returns a detailed `FileValidationStatus` using the default, named, or autonomous policy. |
| **`IFormFile` (Categories)** | `IsImage` / `IsImageAsync`<br>`IsVideo` / `IsVideoAsync`<br>`IsDocument` / `IsDocumentAsync`<br>`IsAudio` / `IsAudioAsync` | Returns `bool` for one or more `[Flags]`-combined formats and an optional max size. |
| **`IFormFile` (Single Format)** | **Images:** `IsJpg`, `IsPng`, `IsWebp`, `IsGif`, `IsBmp`, `IsSvg`, `IsIco`, `IsHeic`<br>**Videos:** `IsMp4`, `IsMov`, `IsWebm`, `IsAvi`, `IsMkv`<br>**Documents:** `IsPdf`, `IsDocx`, `IsXlsx`, `IsPptx`, `IsCsv`, `IsTxt`, `IsJson`, `IsXml`<br>**Audio:** `IsMp3`, `IsWav`, `IsOgg`, `IsFlac`, `IsM4a`<br>*(all available as `*Async`)* | Direct check for a specific format with optional `maxSize`. |
| **`IEnumerable<IFormFile>`** | `ValidateAllWithPolicy()` / `ValidateAllWithPolicyAsync()`<br>*(overloads for default, `policyName`, or `policy`)* | Validates an entire batch, stopping at the first failure, and returns a `BatchValidationResult`. |
| **`Stream`** | `ValidateWithPolicy(fileName)` / `ValidateWithPolicyAsync(fileName)`<br>*(overloads for default, `policyName`, or `policy`)* | Validates a raw stream (seekable or not) and returns a `StreamValidationResult` with the replayable stream. |
| **`FileValidationPolicy`** | `FileValidationPolicy.Create()` | Creates a fluent `FilePolicyBuilder` (`AllowImages`, `AllowVideos`, `AllowDocuments`, `AllowAudios`, `AllowCustomFormat`, `MaxSize`, `WithArchiveLimits`, `Build`). |
| **`FileSize`** | `FromBytes`, `FromKilobytes`, `FromMegabytes`, `FromGigabytes` (SI)<br>`FromKibibytes`, `FromMebibytes`, `FromGibibytes` (IEC) | Represents an immutable file size rule (supports implicit conversion from `long`). |

## Supported Formats

| Category | `[Flags]` Enum | Supported Formats | Security Checks Applied |
| :--- | :--- | :--- | :--- |
| **Images** | `ImageFormat` | `Jpg`, `Png`, `Webp`, `Gif`, `Bmp`, `Svg`, `Ico`, `Heic` | Magic bytes, RIFF/WEBP mask, JPEG `FF D9` trailer marker, anti-XSS (numeric entities, `on*=`, `<script>`, `<animate>`) & anti-XXE scan on SVG. |
| **Documents** | `DocumentFormat` | `Pdf`, `Docx`, `Xlsx`, `Pptx`, `Csv`, `Txt`, `Json`, `Xml` | OpenXML structure, anti-ZIP bomb (default: 5,000 entries, 100 MiB, 100:1 ratio), anti-Zip Slip, anti-macros/external links, PDF `%%EOF` & anti-JS (plain, `#XX`, `/FlateDecode`), XML anti-XXE, CSV anti-formula injection, JSON syntax validation. |
| **Audio** | `AudioFormat` | `Mp3`, `Wav`, `Ogg`, `Flac`, `M4a` | ID3v2 / MPEG frame headers, RIFF/WAVE mask, `ftypM4A ` atoms. |
| **Videos** | `VideoFormat` | `Mp4`, `Mov`, `Webm`, `Avi`, `Mkv` | ISO Base Media (`ftyp`) atoms, EBML, RIFF/AVI mask. |
| **Custom** | `AllowCustomFormat` | Any binary extension | Custom binary signature, offset, and bitmask. |

## Status Codes (`FileValidationStatus`)

| Code | Meaning |
| :--- | :--- |
| `Valid` | The file is authentic, safe, and complies with the policy. |
| `EmptyFile` | The file is `null` or empty (`0` bytes). |
| `FileTooLarge` | The file exceeds the maximum allowed size (`MaxSize`). |
| `ExtensionNotAllowed` | The file extension is missing or disallowed by the policy. |
| `InvalidSignature` | The actual bytes do not match the file extension (*spoofing* attempt). |
| `InvalidContentStructure` | Corrupted/fake Office archive, *Path Traversal* (`..`), missing `%%EOF` (PDF) or `FF D9` (JPEG). |
| `DangerousContentDetected` | Executable code detected (`<script>`, `onload=`, `javascript:` in SVG or `/JS`, `/OpenAction` in PDF). |
| `ExternalEntityDetected` | `<!DOCTYPE` or `<!ENTITY` declaration (XXE vulnerability) detected in XML or SVG. |
| `ZipBomb` | Archive exceeding maximum entry count, uncompressed size, or compression ratio. |
| `FormulaInjectionDetected` | CSV cell starting with `=`, `+`, `-`, or `@` (Excel macro execution risk). |
| `PolicyNotFound` | The requested policy does not exist or `AddDefaultPolicy` was not configured. |
| `UnreadableStream` | The data stream is closed or unreadable. |

## Performance & Benchmarks

Measurements below were recorded with **BenchmarkDotNet** on **.NET 10**:

* **Mean:** Time taken per validation. For reference, `100 ns` equals **10 million validations per second** on a single CPU core.
* **Allocated:** Heap memory allocated. On ASP.NET Core, calling `FormFile.OpenReadStream()` always allocates `64 B`. Any result showing **`64 B`** means **`FileGuard` itself allocates exactly `0 bytes`**.

| Benchmark | Mean | Allocated | Interpretation |
| :--- | ---: | ---: | :--- |
| `IsPng_Direct` | **61.33 ns** | **64 B** *(0 B FileGuard)* | Instant validation on the stack (`stackalloc`). |
| `ValidatePolicy_SpoofedExeAsPng_FastReject` | **64.40 ns** | **64 B** *(0 B FileGuard)* | Immediate rejection of a disguised executable from its first bytes. |
| `ValidatePolicy_Jpeg_WithTrailerCheck` | **93.56 ns** | **64 B** *(0 B FileGuard)* | Header check + `FF D9` trailer marker verification. |
| `ValidatePolicy_Svg_SimdXssScan` (4 KB) | **1,040.22 ns** | **64 B** *(0 B FileGuard)* | Full SIMD-accelerated anti-XSS (including all `on*=` attributes) and anti-XXE scan. |
| `ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck` | **1,141.65 ns** | **6,392 B** | Full ZIP central directory inspection, anti-ZIP bomb, and anti-macro/external link check. |
