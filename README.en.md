<p align="center">
  <img src="icon.png" alt="FileGuard Logo" width="180" />
</p>

# FileGuard

**Language / Langue:** [Français](README.md) | English

**High-performance, secure, and 100% Native AOT-compatible file validation and sanitization for ASP.NET Core Minimal APIs (.NET 10+).**

`FileGuard` inspects the real binary and structural content of files sent to your API in nanoseconds, without unnecessary memory allocations and with zero external dependencies.

## Table of Contents

1. [Why choose FileGuard?](#why-choose-fileguard)
2. [Installation](#installation)
3. [Quick Start (One-shot)](#quick-start-one-shot)
4. [Minimal APIs & Policies](#minimal-apis--policies)
5. [Advanced Security & Sanitization](#advanced-security--sanitization)
6. [Network Streaming & Custom Formats](#network-streaming--custom-formats)
7. [API & Format Reference](#api--format-reference)
8. [Metrics & Observability (OpenTelemetry / Grafana)](#metrics--observability-opentelemetry--grafana)
9. [Performance & Benchmarks](#performance--benchmarks)

---

## Why choose FileGuard?

Checking only the extension (`.png`, `.pdf`) or HTTP `Content-Type` is not enough: `malware.exe` renamed to `avatar.png` will slip right through. **`FileGuard` inspects the real content of every file** before it reaches your server.

| What FileGuard does | Key benefit |
| :--- | :--- |
| **Verifies real file format** | 35+ formats (images, video, audio, documents, archives) + custom binary signatures. |
| **Blocks attacks & DoS** | SVG/PDF scripts, XXE, ZIP/PDF bombs, CSV formulas, dangerous file names, and giant images (*pixel flood*). |
| **Cleans files** *(opt-in)* | Strips SVG scripts, Office macros, CSV formulas, and hidden GPS/EXIF metadata from photos. |
| **Built for Minimal API & Streaming** | One-line `.AddFileGuard()` filter, non-seekable streams (`CanSeek == false`), `appsettings.json`, and antivirus hook. |
| **Max speed & Native AOT** | Runs in nanoseconds, zero allocation on the hot path, zero external dependencies (.NET 10+). |

<details>
<summary>Technical details: how FileGuard secures your files</summary>

* **Magic Bytes & Masks:** Verifies headers and end markers (e.g., JPEG `FF D9`, including on non-seekable streams).
* **Anti-Pixel Flood:** Reads image dimensions (PNG, JPEG, GIF, BMP, WebP) with zero heap allocations.
* **Archives & Documents:** Inspects OpenXML/OpenDocument/ZIP without decompressing to RAM, blocks *Zip Slip*, macros, external `.rels`, and multi-stream ZIP/PDF bombs.
* **Scripts & Text:** SIMD-accelerated anti-XSS (SVG) and anti-XXE (XML) with depth limits, PDF anti-JS (`/FlateDecode` included), JSON validation, and CSV formula protection.
* **Sanitization (`SanitizeAndValidate*`):** Cleanly rebuilds SVG/XML, neutralizes CSV formulas, strips EXIF/GPS (JPEG/PNG), and removes Office macros.
* **100% Native AOT:** Uses `Span<byte>`, `stackalloc`, `ArrayPool<byte>`, zero reflection (including `appsettings.json`), and zero trimming warnings.

</details>

---

## Installation

```bash
dotnet add package FileGuard
```

---

## Quick Start (One-shot)

### Direct validation (`bool`)

Check a single `IFormFile` directly (available in both synchronous and `*Async` versions):

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

app.MapPost("/upload/photo", async (IFormFile file) =>
{
    if (!await file.IsPngAsync(maxSize: FileSize.FromMegabytes(2)))
        return Results.BadRequest("A valid PNG image up to 2 MB is required.");

    return Results.Ok("Image saved.");
})
.DisableAntiforgery();
```

You can also combine multiple formats with `[Flags]`:

```csharp
bool isImageOk = await file.IsImageAsync(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp, FileSize.FromMegabytes(5));
bool isAudioOk = await audioFile.IsAudioAsync(AudioFormat.Mp3 | AudioFormat.Wav);
```

### One-shot cleaning (`SanitizeAndValidate*Async` / `out Stream?`)

Validate and clean a file in a single call to get a safe stream ready to be saved:

```csharp
// Asynchronous: validates + cleans and returns a StreamValidationResult
StreamValidationResult clean = await file.SanitizeAndValidateSvgAsync(maxSize: FileSize.FromMegabytes(2));
if (!clean.IsValid)
    return Results.BadRequest(clean.Status);

await using var dest = File.Create("clean_logo.svg");
await clean.Stream.CopyToAsync(dest);

// Or synchronous with out Stream?:
if (file.IsJpg(out Stream? photoNoGps, maxSize: FileSize.FromMegabytes(5)))
{
    await using var outFile = File.Create("photo.jpg");
    photoNoGps!.CopyTo(outFile);
}
```

---

## Minimal APIs & Policies

Centralize your rules at startup in `Program.cs` (or in `appsettings.json`) to get detailed `FileValidationStatus` diagnostics without throwing exceptions.

### 1. Declare policies (Code or `appsettings.json`)

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddFileGuard(
    builder.Configuration.GetSection("FileGuard"), // Optional, 100% Native AOT with zero reflection
    options =>
    {
        options.AddDefaultPolicy(policy => policy
            .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif)
            .MaxSize(FileSize.FromMegabytes(5))
            .WithMaxImageDimensions(maxWidth: 4096, maxHeight: 4096));

        options.AddPolicy("AccountingImport", policy => policy
            .AllowDocuments(DocumentFormat.Xlsx | DocumentFormat.Csv | DocumentFormat.Pdf)
            .MaxSize(FileSize.FromMegabytes(25))
            .WithArchiveLimits(maxEntries: 15_000, maxUncompressedSize: FileSize.FromMegabytes(200)));
    });
```

### 2. Automatically protect an endpoint (`.AddFileGuard()`)

```csharp
// Uses DefaultPolicy before entering the handler (413 if too large, 400 otherwise)
app.MapPost("/upload/avatar", (IFormFile file) => Results.Ok(new { file.FileName, file.Length }))
   .AddFileGuard()
   .DisableAntiforgery();

// Or target a named policy (requireAtLeastOneFile: false if file upload is optional)
app.MapPost("/upload/report", (IFormFile file) => Results.Ok())
   .AddFileGuard("AccountingImport", requireAtLeastOneFile: true)
   .DisableAntiforgery();
```

### 3. Manual validation, autonomous policy & batch uploads

```csharp
// Named policy
FileValidationStatus status = await file.ValidateWithPolicyAsync("AccountingImport");

// Autonomous policy without global registration
var policy = FileValidationPolicy.Create()
    .AllowImages(ImageFormat.Webp | ImageFormat.Png)
    .MaxSize(FileSize.FromMebibytes(2))
    .Build();

FileValidationStatus status2 = await file.ValidateWithPolicyAsync(policy);

// Batch upload: stops on first failure by default (StopOnFirstFailure)
BatchValidationResult batch = await files.ValidateAllWithPolicyAsync();

// Or check every file and return the full list of rejected files (ValidateAll)
BatchValidationResult fullBatch = await files.ValidateAllWithPolicyAsync(BatchValidationMode.ValidateAll);
if (!fullBatch.IsValid)
    return Results.BadRequest(fullBatch.Failures); // List of (FileIndex, FileName, Status)
```

---

## Advanced Security & Sanitization

| Protection | Method / Option | Effect |
| :--- | :--- | :--- |
| **Anti-Pixel Flood** | `.WithMaxImageDimensions(w, h)` | Blocks images claiming giant pixel dimensions (PNG, JPEG, GIF, BMP, WebP, TIFF, AVIF, HEIC) before they exhaust server RAM. |
| **Anti-ZIP / GZIP / TAR Bomb** | `.WithArchiveLimits(entries, size)` | Limits archive entries and uncompressed size (default: 5,000 entries, 100 MiB, 100:1 ratio), blocks Zip/Tar Slip, dangerous symlinks, and encrypted ZIP/PDF files. |
| **Batch Limits** *(opt-in)* | `.WithBatchLimits(maxFiles, maxTotalSize)` | Rejects multi-file upload requests exceeding a max file count or combined size. |
| **Ready-to-Use Presets** | `FileGuardPresets.WebImages()`<br>`StrictAvatars()`, `OfficeDocuments()`, `Imports()`, `MediaUploads()` | Start in 1 line with balanced security defaults. |
| **File Name Check** *(opt-in)* | `.WithFileNameValidation(maxLen)`<br>`file.HasValidFileName()` | Blocks `..`, `/`, `\`, forbidden chars, and executable double extensions (`malware.exe.png`). Disabled by default. |
| **Safe Random Name** *(opt-in)* | `.WithRandomFileName(useGuidV7)`<br>`file.ToRandomFileName(useGuidV7)`<br>`result.RandomFileName` / `httpContext.GetRandomFileName()` | Generates a safe storage name (`Guid.NewGuid()` by default, or `Guid.CreateVersion7()`) keeping only the sanitized final extension. |
| **Auto Cleaning** *(opt-in)* | `.WithSanitization()`<br>`file.SanitizeAndValidateAsync(...)`<br>`httpContext.GetSanitizedFile()` | Cleans SVG (scripts/XXE), XML (XXE), CSV (formulas), JPEG/PNG/WebP (EXIF/GPS/XMP), and Office/OpenDocument (macros/`.rels`). Unsafe PDFs remain rejected. |
| **SHA-256 Fingerprint** *(opt-in)* | `.WithSha256Hash()`<br>`result.Sha256Hash` / `httpContext.GetFileSha256()` | Automatically computes the file's SHA-256 hash (with or without sanitization) for deduplication or audit logging. |
| **OpenTelemetry Metrics** | `Meter("FileGuard")`<br>Counter `fileguard.validations` | Native `.NET` counter tagged by `status` (zero overhead and zero allocation when no collector is attached). |
| **Antivirus Hook** | `.WithCustomValidator(...)` | Runs an asynchronous custom check (e.g., ClamAV) on the stream positioned at byte 0. |

```csharp
var securePolicy = FileValidationPolicy.Create()
    .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Svg)
    .AllowDocuments(DocumentFormat.Csv | DocumentFormat.Docx)
    .MaxSize(FileSize.FromMegabytes(10))
    .WithMaxImageDimensions(4096, 4096)
    .WithFileNameValidation(maxLength: 120)
    .WithRandomFileName(useGuidV7: true)
    .WithSanitization()
    .WithSha256Hash()
    .WithCustomValidator(async (stream, fileName, ct) =>
    {
        bool clean = await MyAntivirusClient.ScanAsync(stream, ct);
        return clean ? FileValidationStatus.Valid : FileValidationStatus.DangerousContentDetected;
    })
    .Build();

StreamValidationResult result = await file.SanitizeAndValidateAsync(securePolicy);
```

---

## Network Streaming & Custom Formats

### Pure network streaming (`CanSeek == false`)

On a non-seekable HTTP stream (e.g., `MultipartReader`), `FileGuard` inspects the stream and returns a wrapped `Stream` that automatically replays the already-read bytes followed by the rest of the network stream (bounded by `MaxSize` or `100 MiB` by default for full-inspection formats):

```csharp
app.MapPost("/upload/stream", async (HttpRequest request) =>
{
    StreamValidationResult result = await request.Body.ValidateWithPolicyAsync("video.mp4");
    if (!result.IsValid)
        return Results.BadRequest(result.Status);

    await using var destination = File.Create("saved_video.mp4");
    await result.Stream.CopyToAsync(destination);
    return Results.Ok();
});
```

### Custom proprietary formats (`AllowCustomFormat`)

```csharp
options.AddPolicy("SqliteBackup", policy => policy
    .AllowCustomFormat(
        extension: "sqlite",
        magicBytes: "SQLite format 3\0"u8.ToArray(),
        offset: 0)
    .MaxSize(FileSize.FromMegabytes(100)));
```

---

## API & Format Reference

### Supported Formats

| Category | `[Flags]` Enum | Supported Formats | Security Checks Applied |
| :--- | :--- | :--- | :--- |
| **Images** | `ImageFormat` | `Jpg`, `Png`, `Webp`, `Gif`, `Bmp`, `Svg`, `Ico`, `Heic`, `Avif`, `Tiff` | Magic bytes, RIFF/WEBP mask, JPEG `FF D9` trailer & PNG `IEND` anti-polyglot check, max dimensions (`WithMaxImageDimensions`), SVG anti-XSS & anti-XXE. |
| **Documents** | `DocumentFormat` | `Pdf`, `Docx`, `Xlsx`, `Pptx`, `Csv`, `Txt`, `Json`, `Xml`, `Rtf`, `Odt`, `Ods`, `Odp` | OpenXML & OpenDocument structure, anti-ZIP bomb, anti-Zip Slip, anti-macros/external links, PDF `%%EOF` & anti-JS (multi-stream capped), XML anti-XXE, CSV anti-formula, JSON syntax. |
| **Audio** | `AudioFormat` | `Mp3`, `Wav`, `Ogg`, `Flac`, `M4a`, `Aac`, `Opus` | ID3v2 / MPEG, ADTS (`AAC`), `OggS` + `OpusHead` (`Opus`), RIFF/WAVE, `ftypM4A ` atoms. |
| **Videos** | `VideoFormat` | `Mp4`, `Mov`, `Webm`, `Avi`, `Mkv` | ISO Base Media (`ftyp`) atoms, EBML, RIFF/AVI mask. |
| **Archives** | `ArchiveFormat` | `Zip`, `Gzip`, `Tar` | Magic bytes (`PK`, `1F 8B`, `ustar`), anti-ZIP/GZIP bomb, anti-Zip/Tar Slip, blocking of symlinks, executables, nested archives, and encrypted ZIPs. |
| **Custom** | `AllowCustomFormat` | Any binary extension | Custom binary signature, offset, and bitmask. |

### Main Methods (`sync` and `*Async`)

| Target | Main Methods | Description |
| :--- | :--- | :--- |
| **`IServiceCollection`** | `AddFileGuard(options => ...)`<br>`AddFileGuard(configurationSection, options => ...)` | Registers policies (code or `appsettings.json`, 100% Native AOT) and configures JSON. |
| **`RouteHandlerBuilder`** | `AddFileGuard(requireAtLeastOneFile, batchMode, useProblemDetails)`<br>`AddFileGuard(policyName, requireAtLeastOneFile, batchMode, useProblemDetails)` | Automatically protects a Minimal API endpoint (DI-isolated policies, RFC 7807 `ProblemDetails` via `options.UseProblemDetails()`, sanitization, SHA-256, and random names). |
| **`HttpContext`** | `GetSanitizedFile` / `GetSanitizedFiles`<br>`GetFileSha256` / `GetFileSha256Hashes`<br>`GetRandomFileName` / `GetRandomFileNames` | Retrieves cleaned streams, SHA-256 hashes, and random file names produced by `.AddFileGuard()`. |
| **`IFormFile` (Policies)** | `ValidateWithPolicy` / `ValidateWithPolicyAsync`<br>`HasValidFileName(maxLength)`<br>`ToRandomFileName(useGuidV7)` | Returns `FileValidationStatus`, checks whether the file name is safe, or generates a safe random storage name. |
| **`IFormFile` (Categories)** | `IsImage`, `IsVideo`, `IsDocument`, `IsAudio`, `IsArchive` *(+ `*Async`)* | Returns `bool` for one or more `[Flags]` formats and an optional max size. |
| **`IFormFile` (Single Format)** | **Images:** `IsJpg`, `IsPng`, `IsWebp`, `IsGif`, `IsBmp`, `IsSvg`, `IsIco`, `IsHeic`, `IsAvif`, `IsTiff`<br>**Videos:** `IsMp4`, `IsMov`, `IsWebm`, `IsAvi`, `IsMkv`<br>**Documents:** `IsPdf`, `IsDocx`, `IsXlsx`, `IsPptx`, `IsCsv`, `IsTxt`, `IsJson`, `IsXml`, `IsRtf`, `IsOdt`, `IsOds`, `IsOdp`<br>**Audio:** `IsMp3`, `IsWav`, `IsOgg`, `IsFlac`, `IsM4a`, `IsAac`, `IsOpus`<br>**Archives:** `IsZip`, `IsGzip`, `IsTar`<br>*(all available as `*Async`)* | Direct check for a specific format with optional `maxSize`. |
| **`IFormFile` (Sanitization)** | `SanitizeAndValidate` / `SanitizeAndValidateAsync`<br>`SanitizeAndValidateImageAsync`, `...DocumentAsync`, `...JpgAsync`, `...PngAsync`, `...SvgAsync`, `...CsvAsync`, `...XmlAsync`, `...DocxAsync`, `...XlsxAsync`, `...PptxAsync`<br>`Is*(out Stream?)` *(sync)* | Validates and automatically cleans the file (scripts, macros, formulas, EXIF/GPS) and returns a clean stream. |
| **`IEnumerable<IFormFile>`** | `ValidateAllWithPolicy` / `ValidateAllWithPolicyAsync` | Validates a batch (*fail-fast* by default, or all files with `BatchValidationMode.ValidateAll` to get `Failures`). |
| **`Stream` / `byte[]`** | `stream.ValidateWithPolicy(fileName)`<br>`bytes.ValidateWithPolicy(fileName)` / `ReadOnlyMemory<byte>`<br>`IsPngAsync`, `IsPdfAsync`, `SanitizeAndValidate*Async` | Validates (and cleans) a seekable/non-seekable stream or in-memory buffer (Base64, gRPC, RabbitMQ). |
| **`FileValidationPolicy`** | `FileValidationPolicy.Create()`<br>`FileGuardPresets.WebImages()` / `StrictAvatars()` / `OfficeDocuments()` / `Spreadsheets()` / `MediaUploads()` | Fluent builder (`Allow*`, `MaxSize`, `WithMaxImageDimensions`, `WithArchiveLimits`, `WithBatchLimits`, `WithFileNameValidation`, `WithRandomFileName`, `WithSanitization`, `WithSha256Hash`, `WithBatchValidationMode`, `WithCustomValidator`, `Build`) and ready-to-use presets. |
| **`FileSize`** | `FromBytes`, `FromKilobytes`, `FromMegabytes`, `FromGigabytes` (SI)<br>`FromKibibytes`, `FromMebibytes`, `FromGibibytes` (IEC) | Immutable file size rule (supports implicit conversion from `long`). |

### Status Codes (`FileValidationStatus`)

| Code | Meaning |
| :--- | :--- |
| `Valid` | The file is authentic, safe, and complies with the policy. |
| `EmptyFile` | The file is `null` or empty (`0` bytes). |
| `FileTooLarge` | The file exceeds the maximum allowed size (`MaxSize`). |
| `ExtensionNotAllowed` | The file extension is missing or disallowed by the policy. |
| `InvalidSignature` | The actual bytes do not match the file extension (*spoofing* attempt). |
| `InvalidContentStructure` | Corrupted/fake archive, *Path Traversal* (`..`), missing `%%EOF` (PDF) or `FF D9` (JPEG), excessive XML depth. |
| `DangerousContentDetected` | Executable code detected (SVG script, PDF `/JS` or `/OpenAction`, Office macro). |
| `ExternalEntityDetected` | `<!DOCTYPE` or `<!ENTITY` declaration (XXE vulnerability) detected in XML or SVG. |
| `ZipBomb` | Archive or PDF exceeding decompression limits (entries, size, or ratio). |
| `FormulaInjectionDetected` | CSV cell starting with `=`, `+`, `-`, or `@` (Excel macro execution risk). |
| `PolicyNotFound` | The requested policy does not exist or `AddDefaultPolicy` was not configured. |
| `UnreadableStream` | The data stream is closed or unreadable. |
| `InvalidFileName` | Dangerous file name (*Path Traversal*, forbidden chars, excessive length, executable double extension) when `WithFileNameValidation` is enabled. |
| `ImageDimensionsTooLarge` | Image width or height in pixels exceeds the limit set by `WithMaxImageDimensions`. |
| `EncryptedFileNotAllowed` | Encrypted or password-protected ZIP/PDF file that cannot be inspected. |
| `BatchLimitExceeded` | Upload batch exceeds the maximum file count or combined size (`WithBatchLimits`). |

---

## Metrics & Observability (OpenTelemetry / Grafana)

`FileGuard` natively exposes a `.NET` `System.Diagnostics.Metrics.Meter` with zero external dependencies and **zero overhead / zero allocation** when no collector is listening:

| Item | Value |
| :--- | :--- |
| **Meter** | `FileGuard` |
| **Counter** | `fileguard.validations` *(exported as `fileguard_validations_total` in Prometheus)* |
| **Histogram** | `fileguard.validation.duration` *(duration in milliseconds for P95/P99 in Grafana)* |
| **Tag** | `status` (`Valid`, `InvalidSignature`, `ZipBomb`, `DangerousContentDetected`, `EncryptedFileNotAllowed`, etc.) |

### Connect to OpenTelemetry (Prometheus / Grafana / OTLP / Aspire)

In `Program.cs`, simply add `.AddMeter("FileGuard")` to your OpenTelemetry metrics pipeline:

```csharp
using OpenTelemetry.Metrics;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter("FileGuard")
        .AddPrometheusExporter() // or .AddOtlpExporter() for Grafana Alloy / OTel Collector / Aspire
    );

var app = builder.Build();
app.MapPrometheusScrapingEndpoint(); // exposes /metrics for Prometheus & Grafana
```

### Example PromQL queries for Grafana

```promql
# Validations per second grouped by status
sum by (status) (rate(fileguard_validations_total[5m]))

# Rejected files / suspicious upload rate (Grafana alert)
sum(rate(fileguard_validations_total{status!="Valid"}[5m]))
```

---

## Performance & Benchmarks

Measurements recorded with **BenchmarkDotNet** on **.NET 10**:

* **`Mean`:** `100 ns` = **10 million validations per second** on a single CPU core.
* **`Allocated`:** `FormFile.OpenReadStream()` always allocates `64 B` on ASP.NET Core. Any result showing **`64 B`** means **`0 bytes` allocated by `FileGuard`**.

| Benchmark | Mean | Allocated | Interpretation |
| :--- | ---: | ---: | :--- |
| `HasValidFileName_Simd` | **22.29 ns** | **0 B** | SIMD-accelerated file name validation (zero allocation). |
| `IsPng_Direct` | **63.00 ns** | **64 B** *(0 B FileGuard)* | Instant validation on the stack (`stackalloc`). |
| `Reject_SpoofedExeAsPng_FastReject` | **67.80 ns** | **64 B** *(0 B FileGuard)* | Immediate rejection of a disguised executable from its first bytes. |
| `ValidatePolicy_Png_PixelFloodAndFileName` | **81.97 ns** | **64 B** *(0 B FileGuard)* | Combined max dimensions (`WithMaxImageDimensions`) + file name check. |
| `ValidatePolicy_CustomFormat_Precompiled` | **83.47 ns** | **64 B** *(0 B FileGuard)* | Precompiled custom format (`FrozenDictionary` + `Span<char>`). |
| `ValidatePolicy_Jpeg_WithTrailerCheck` | **90.37 ns** | **64 B** *(0 B FileGuard)* | Header check + `FF D9` trailer marker verification. |
| `ToRandomFileName_GuidV7_Stackalloc` | **104.49 ns** | **96 B** | Safe random name (`Guid.CreateVersion7` + extension) in a single `string` allocation. |
| `Sanitize_DirtyCsv_BulkCopy` | **357.45 ns** | **256 B** | Full neutralization of dangerous CSV formulas via bulk slice copies. |
| `ValidatePolicy_Svg_SimdXssScan` (4 KB) | **1,075.89 ns** | **64 B** *(0 B FileGuard)* | Full SIMD-accelerated anti-XSS (`on*=`) and anti-XXE scan. |
| `Reject_Docx_HiddenVbaMacro` | **1,158.12 ns** | **6,400 B** | Detects and rejects a hidden VBA macro (`vbaProject.bin`) inside a `.docx`. |
| `Reject_Pdf_FlateCompressedJs` | **1,225.65 ns** | **752 B** | Decompresses `/FlateDecode` stream and rejects obfuscated PDF JavaScript. |
| `ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck` | **1,320.72 ns** | **6,392 B** | Full ZIP central directory inspection, anti-ZIP bomb, and anti-macro/external link check. |
| `Sanitize_Jpeg_StripExifGps_ZeroReencode` (16 KB) | **1,719.48 ns** | **16,592 B** | Strips EXIF/GPS metadata without re-encoding pixels (output stream included). |
| `Sanitize_DirtySvg_FullXmlRebuild` | **2,834.69 ns** | **19,696 B** | Full XML reconstruction stripping `<script>`, `on*=`, and XXE. |
| `Validate_Png_WithSha256AndRandomName` (8 KB) | **5,692.19 ns** | **8,376 B** | Validation + full SHA-256 hashing + `Guid v7` random name generation. |

### How to read these numbers simply

* **Imperceptible to your users:** 1 millisecond equals 1,000,000 nanoseconds. Even the heaviest operation (validating an 8 KB PNG, computing its SHA-256 hash, and generating its random name in `5,692 ns`) takes **less than 0.006 milliseconds** — over **15,000 times faster** than the blink of an eye.
* **Zero pressure on server memory:** whenever you see **`0 B`** (or `64 B`, which comes solely from ASP.NET Core), `FileGuard` leaves zero garbage behind in RAM. Even under thousands of uploads per second, your server stays fast and responsive.
* **Bad files are stopped immediately:** a fake `.png` hiding an executable (`.exe`) is rejected in **`67.80 ns`**, and a PDF with compressed JavaScript (`/FlateDecode`) is blocked in **`1.2 µs`**.

### Conclusion

`FileGuard` gives you production-grade protection (anti-spoofing, anti-scripts, anti-macros, anti-image/ZIP bombs, and automatic cleaning) at virtually zero cost to your API. Your users and your server stay safe **without giving up speed**.
