<p align="center">
  <img src="icon.png" alt="Logo FileGuard" width="180" />
</p>

# FileGuard

**Langue / Language :** Français | [English](README.en.md)

**Validation et nettoyage haute performance, sécurisés et 100 % Native AOT des fichiers uploadés pour ASP.NET Core Minimal APIs (.NET 10+).**

`FileGuard` inspecte le contenu binaire et structurel réel des fichiers envoyés à votre API en quelques nanosecondes, sans allouer de mémoire inutile et sans aucune dépendance externe.

## Sommaire

1. [Pourquoi choisir FileGuard ?](#pourquoi-choisir-fileguard-)
2. [Installation](#installation)
3. [Démarrage rapide (One-shot)](#démarrage-rapide-one-shot)
4. [Minimal APIs & Politiques](#minimal-apis--politiques)
5. [Sécurité avancée & Nettoyage](#sécurité-avancée--nettoyage)
6. [Streaming réseau & Formats personnalisés](#streaming-réseau--formats-personnalisés)
7. [Référence API & Formats](#référence-api--formats)
8. [Métriques & Observabilité (OpenTelemetry / Grafana)](#métriques--observabilité-opentelemetry--grafana)
9. [Performances & Benchmarks](#performances--benchmarks)

---

## Pourquoi choisir FileGuard ?

Vérifier uniquement l'extension (`.png`, `.pdf`) ou le `Content-Type` ne suffit pas : un fichier `malware.exe` renommé en `avatar.png` passe sans problème. **`FileGuard` inspecte le contenu réel du fichier** avant qu'il n'atteigne votre serveur.

| Ce que fait FileGuard | Bénéfice concret |
| :--- | :--- |
| **Vérifie le vrai format** | 35+ formats (images, vidéos, audio, documents, archives) + formats personnalisés. |
| **Bloque les attaques** | Scripts SVG/PDF, failles XXE, bombes ZIP/PDF, formules CSV, noms dangereux et images géantes (*pixel flood*). |
| **Nettoie vos fichiers** *(en option)* | Retire scripts SVG, macros Office, formules CSV et données GPS/EXIF des photos. |
| **Taillé pour Minimal API & Streaming** | Filtre `.AddFileGuard()`, flux réseau direct (`CanSeek == false`), `appsettings.json` et hook antivirus. |
| **Vitesse maximale & Native AOT** | Quelques nanosecondes, zéro allocation sur le *hot path*, zéro dépendance externe (.NET 10+). |

<details>
<summary>Détails techniques : comment FileGuard sécurise vos fichiers</summary>

* **Magic Bytes & Masques :** En-têtes et marqueurs de fin (ex. `FF D9` JPEG, y compris sur flux non-navigable).
* **Anti-Pixel Flood :** Lecture des dimensions (PNG, JPEG, GIF, BMP, WebP) sans allouer de mémoire.
* **Archives & Documents :** Inspection OpenXML/OpenDocument/ZIP sans décompression en RAM, anti-Zip Slip, anti-macros, anti-`.rels` externes et anti-bombe ZIP/PDF multi-flux.
* **Scripts & Texte :** Scan vectoriel SIMD anti-XSS (SVG) et anti-XXE (XML) avec limite de profondeur, anti-JS PDF (`/FlateDecode` inclus), validation JSON et anti-formules CSV.
* **Nettoyage (`SanitizeAndValidate*`) :** Reconstruction SVG/XML sûre, neutralisation CSV, suppression EXIF/GPS (JPEG/PNG) et retrait des macros Office.
* **100 % Native AOT :** `Span<byte>`, `stackalloc`, `ArrayPool<byte>`, zéro réflexion (y compris `appsettings.json`) et zéro avertissement de trimming.

</details>

---

## Installation

```bash
dotnet add package FileGuard
```

---

## Démarrage rapide (One-shot)

### Validation directe (`bool`)

Pour vérifier un fichier ponctuellement sur `IFormFile` (disponible en synchrone et `*Async`) :

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

app.MapPost("/upload/photo", async (IFormFile file) =>
{
    if (!await file.IsPngAsync(maxSize: FileSize.FromMegabytes(2)))
        return Results.BadRequest("Image PNG valide de 2 Mo maximum requise.");

    return Results.Ok("Image enregistrée.");
})
.DisableAntiforgery();
```

Vous pouvez aussi combiner plusieurs formats avec `[Flags]` :

```csharp
bool isImageOk = await file.IsImageAsync(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp, FileSize.FromMegabytes(5));
bool isAudioOk = await audioFile.IsAudioAsync(AudioFormat.Mp3 | AudioFormat.Wav);
```

### Nettoyage one-shot (`SanitizeAndValidate*Async` / `out Stream?`)

Validez et nettoyez un fichier en un seul appel pour récupérer un flux propre prêt à être sauvegardé :

```csharp
// Asynchrone : valide + nettoie et retourne un StreamValidationResult
StreamValidationResult clean = await file.SanitizeAndValidateSvgAsync(maxSize: FileSize.FromMegabytes(2));
if (!clean.IsValid)
    return Results.BadRequest(clean.Status);

await using var dest = File.Create("logo_propre.svg");
await clean.Stream.CopyToAsync(dest);

// Ou en synchrone avec out Stream? :
if (file.IsJpg(out Stream? photoSansGps, maxSize: FileSize.FromMegabytes(5)))
{
    await using var outFile = File.Create("photo.jpg");
    photoSansGps!.CopyTo(outFile);
}
```

---

## Minimal APIs & Politiques

Centralisez vos règles au démarrage dans `Program.cs` (ou dans `appsettings.json`) pour obtenir des codes de statut précis (`FileValidationStatus`) sans lever d'exception.

### 1. Déclarer les politiques (Code ou `appsettings.json`)

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddFileGuard(
    builder.Configuration.GetSection("FileGuard"), // Optionnel, 100 % Native AOT sans réflexion
    options =>
    {
        options.AddDefaultPolicy(policy => policy
            .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif)
            .MaxSize(FileSize.FromMegabytes(5))
            .WithMaxImageDimensions(maxWidth: 4096, maxHeight: 4096));

        options.AddPolicy("ImportComptable", policy => policy
            .AllowDocuments(DocumentFormat.Xlsx | DocumentFormat.Csv | DocumentFormat.Pdf)
            .MaxSize(FileSize.FromMegabytes(25))
            .WithArchiveLimits(maxEntries: 15_000, maxUncompressedSize: FileSize.FromMegabytes(200)));
    });
```

### 2. Protéger automatiquement un endpoint (`.AddFileGuard()`)

```csharp
// Utilise DefaultPolicy avant d'entrer dans le handler (413 si trop gros, 400 sinon)
app.MapPost("/upload/avatar", (IFormFile file) => Results.Ok(new { file.FileName, file.Length }))
   .AddFileGuard()
   .DisableAntiforgery();

// Ou avec une politique nommée (requireAtLeastOneFile: false si le fichier est optionnel)
app.MapPost("/upload/bilan", (IFormFile file) => Results.Ok())
   .AddFileGuard("ImportComptable", requireAtLeastOneFile: true)
   .DisableAntiforgery();
```

### 3. Validation manuelle, politique autonome & upload multiple

```csharp
// Politique nommée
FileValidationStatus status = await file.ValidateWithPolicyAsync("ImportComptable");

// Politique autonome sans enregistrement global
var policy = FileValidationPolicy.Create()
    .AllowImages(ImageFormat.Webp | ImageFormat.Png)
    .MaxSize(FileSize.FromMebibytes(2))
    .Build();

FileValidationStatus status2 = await file.ValidateWithPolicyAsync(policy);

// Upload multiple : arrêt au premier échec par défaut (StopOnFirstFailure)
BatchValidationResult batch = await files.ValidateAllWithPolicyAsync();

// Ou tout vérifier et récupérer la liste complète des fichiers rejetés (ValidateAll)
BatchValidationResult fullBatch = await files.ValidateAllWithPolicyAsync(BatchValidationMode.ValidateAll);
if (!fullBatch.IsValid)
    return Results.BadRequest(fullBatch.Failures); // Liste de (FileIndex, FileName, Status)
```

---

## Sécurité avancée & Nettoyage

| Protection | Méthode / Option | Effet |
| :--- | :--- | :--- |
| **Anti-Pixel Flood** | `.WithMaxImageDimensions(w, h)` | Bloque les images déclarant une résolution géante (PNG, JPEG, GIF, BMP, WebP, TIFF, AVIF, HEIC) avant qu'elles ne saturent la RAM. |
| **Anti-ZIP / GZIP / TAR Bomb** | `.WithArchiveLimits(entries, size)` | Limite les entrées, la taille décompressée (défaut : 5 000 entrées, 100 Mio, ratio 100:1), bloque le *Zip Slip* / *Tar Slip*, les symlinks dangereux et les archives/PDF chiffrés. |
| **Limites par lot** *(opt-in)* | `.WithBatchLimits(maxFiles, maxTotalSize)` | Bloque les requêtes multi-upload dépassant un nombre de fichiers ou une taille totale cumulée. |
| **Politiques prêtes à l'emploi** | `FileGuardPresets.WebImages()`<br>`StrictAvatars()`, `OfficeDocuments()`, `Imports()`, `MediaUploads()` | Démarre en 1 ligne avec des réglages de sécurité déjà équilibrés. |
| **Nom de fichier** *(opt-in)* | `.WithFileNameValidation(maxLen)`<br>`file.HasValidFileName()` | Bloque `..`, `/`, `\`, caractères interdits et doubles extensions exécutables (`malware.exe.png`). Désactivé par défaut. |
| **Nom aléatoire sûr** *(opt-in)* | `.WithRandomFileName(useGuidV7)`<br>`file.ToRandomFileName(useGuidV7)`<br>`result.RandomFileName` / `httpContext.GetRandomFileName()` | Génère un nom de stockage sûr (`Guid.NewGuid()` par défaut, ou `Guid.CreateVersion7()`) en ne gardant que la dernière extension nettoyée. |
| **Nettoyage auto** *(opt-in)* | `.WithSanitization()`<br>`file.SanitizeAndValidateAsync(...)`<br>`httpContext.GetSanitizedFile()` | Nettoie SVG (scripts/XXE), XML (XXE), CSV (formules), JPEG/PNG/WebP (EXIF/GPS/XMP) et Office/OpenDocument (macros/`.rels`). Les PDF piégés restent rejetés. |
| **Empreinte SHA-256** *(opt-in)* | `.WithSha256Hash()`<br>`result.Sha256Hash` / `httpContext.GetFileSha256()` | Calcule automatiquement le SHA-256 du fichier (avec ou sans nettoyage) pour la déduplication ou l'audit. |
| **Métriques OpenTelemetry** | `Meter("FileGuard")`<br>Compteur `fileguard.validations` | Compteur natif `.NET` ventilé par `status` (0 surcoût et 0 allocation lorsqu'aucun collecteur n'est branché). |
| **Hook Antivirus** | `.WithCustomValidator(...)` | Exécute un scan asynchrone personnalisé (ex. ClamAV) sur le flux positionné à l'octet 0. |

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

## Streaming réseau & Formats personnalisés

### Streaming réseau pur (`CanSeek == false`)

Sur un flux HTTP non-navigable (ex. `MultipartReader`), `FileGuard` inspecte le flux et renvoie un `Stream` encapsulé qui rejoue automatiquement les octets déjà lus suivis du reste du flux réseau (borné à `MaxSize` ou `100 Mio` par défaut pour les formats inspectés intégralement) :

```csharp
app.MapPost("/upload/stream", async (HttpRequest request) =>
{
    StreamValidationResult result = await request.Body.ValidateWithPolicyAsync("video.mp4");
    if (!result.IsValid)
        return Results.BadRequest(result.Status);

    await using var destination = File.Create("video_sauvegardee.mp4");
    await result.Stream.CopyToAsync(destination);
    return Results.Ok();
});
```

### Formats propriétaires personnalisés (`AllowCustomFormat`)

```csharp
options.AddPolicy("BackupSqlite", policy => policy
    .AllowCustomFormat(
        extension: "sqlite",
        magicBytes: "SQLite format 3\0"u8.ToArray(),
        offset: 0)
    .MaxSize(FileSize.FromMegabytes(100)));
```

---

## Référence API & Formats

### Formats pris en charge

| Catégorie | Enum `[Flags]` | Formats supportés | Contrôles de sécurité appliqués |
| :--- | :--- | :--- | :--- |
| **Images** | `ImageFormat` | `Jpg`, `Png`, `Webp`, `Gif`, `Bmp`, `Svg`, `Ico`, `Heic`, `Avif`, `Tiff` | Magic bytes, masque RIFF/WEBP, marqueurs `FF D9` (JPEG) et anti-polyglotte `IEND` (PNG), dimensions max (`WithMaxImageDimensions`), anti-XSS & anti-XXE sur SVG. |
| **Documents** | `DocumentFormat` | `Pdf`, `Docx`, `Xlsx`, `Pptx`, `Csv`, `Txt`, `Json`, `Xml`, `Rtf`, `Odt`, `Ods`, `Odp` | OpenXML & OpenDocument, anti-ZIP bomb, anti-Zip Slip, anti-macros/liens externes, `%%EOF` & anti-JS PDF (multi-flux plafonné), anti-XXE XML, anti-formules CSV, syntaxe JSON. |
| **Audio** | `AudioFormat` | `Mp3`, `Wav`, `Ogg`, `Flac`, `M4a`, `Aac`, `Opus` | ID3v2 / MPEG, ADTS (`AAC`), `OggS` + `OpusHead` (`Opus`), RIFF/WAVE, atomes `ftypM4A `. |
| **Vidéos** | `VideoFormat` | `Mp4`, `Mov`, `Webm`, `Avi`, `Mkv` | Atomes ISO Base Media (`ftyp`), EBML, masque RIFF/AVI. |
| **Archives** | `ArchiveFormat` | `Zip`, `Gzip`, `Tar` | Magic bytes (`PK`, `1F 8B`, `ustar`), anti-ZIP/GZIP bomb, anti-Zip/Tar Slip, blocage symlinks, exécutables, archives imbriquées et ZIP chiffrés. |
| **Personnalisés** | `AllowCustomFormat` | Toute extension binaire | Signature binaire personnalisée, offset et masque bit-à-bit. |

### Méthodes principales (`sync` et `*Async`)

| Cible | Méthodes principales | Description |
| :--- | :--- | :--- |
| **`IServiceCollection`** | `AddFileGuard(options => ...)`<br>`AddFileGuard(configurationSection, options => ...)` | Enregistre les politiques (code ou `appsettings.json`, 100 % Native AOT) et configure JSON. |
| **`RouteHandlerBuilder`** | `AddFileGuard(requireAtLeastOneFile, batchMode, useProblemDetails)`<br>`AddFileGuard(policyName, requireAtLeastOneFile, batchMode, useProblemDetails)` | Protège automatiquement un endpoint Minimal API (isolation DI, format RFC 7807 `ProblemDetails` via `options.UseProblemDetails()`, nettoyage, SHA-256 et noms aléatoires). |
| **`HttpContext`** | `GetSanitizedFile` / `GetSanitizedFiles`<br>`GetFileSha256` / `GetFileSha256Hashes`<br>`GetRandomFileName` / `GetRandomFileNames` | Récupère les flux nettoyés, empreintes SHA-256 et noms aléatoires produits par `.AddFileGuard()`. |
| **`IFormFile` (Politiques)** | `ValidateWithPolicy` / `ValidateWithPolicyAsync`<br>`HasValidFileName(maxLength)`<br>`ToRandomFileName(useGuidV7)` | Retourne `FileValidationStatus`, vérifie le nom de fichier ou génère un nom aléatoire sûr prêt pour le stockage. |
| **`IFormFile` (Catégories)** | `IsImage`, `IsVideo`, `IsDocument`, `IsAudio`, `IsArchive` *(+ `*Async`)* | Retourne `bool` pour un ou plusieurs formats `[Flags]` et une taille max optionnelle. |
| **`IFormFile` (Unitaires)** | **Images :** `IsJpg`, `IsPng`, `IsWebp`, `IsGif`, `IsBmp`, `IsSvg`, `IsIco`, `IsHeic`, `IsAvif`, `IsTiff`<br>**Vidéos :** `IsMp4`, `IsMov`, `IsWebm`, `IsAvi`, `IsMkv`<br>**Documents :** `IsPdf`, `IsDocx`, `IsXlsx`, `IsPptx`, `IsCsv`, `IsTxt`, `IsJson`, `IsXml`, `IsRtf`, `IsOdt`, `IsOds`, `IsOdp`<br>**Audio :** `IsMp3`, `IsWav`, `IsOgg`, `IsFlac`, `IsM4a`, `IsAac`, `IsOpus`<br>**Archives :** `IsZip`, `IsGzip`, `IsTar`<br>*(toutes disponibles en `*Async`)* | Vérification directe d'un format précis avec `maxSize` optionnel. |
| **`IFormFile` (Nettoyage)** | `SanitizeAndValidate` / `SanitizeAndValidateAsync`<br>`SanitizeAndValidateImageAsync`, `...DocumentAsync`, `...JpgAsync`, `...PngAsync`, `...SvgAsync`, `...CsvAsync`, `...XmlAsync`, `...DocxAsync`, `...XlsxAsync`, `...PptxAsync`<br>`Is*(out Stream?)` *(sync)* | Valide et nettoie automatiquement le fichier (scripts, macros, formules, EXIF/GPS) puis renvoie un flux propre. |
| **`IEnumerable<IFormFile>`** | `ValidateAllWithPolicy` / `ValidateAllWithPolicyAsync` | Valide un lot (*fail-fast* par défaut, ou tous les fichiers avec `BatchValidationMode.ValidateAll` pour obtenir `Failures`). |
| **`Stream` / `byte[]`** | `stream.ValidateWithPolicy(fileName)`<br>`bytes.ValidateWithPolicy(fileName)` / `ReadOnlyMemory<byte>`<br>`IsPngAsync`, `IsPdfAsync`, `SanitizeAndValidate*Async` | Valide (et nettoie) un flux navigable/non-navigable ou un tampon mémoire (Base64, gRPC, RabbitMQ). |
| **`FileValidationPolicy`** | `FileValidationPolicy.Create()`<br>`FileGuardPresets.WebImages()` / `StrictAvatars()` / `OfficeDocuments()` / `Spreadsheets()` / `MediaUploads()` | Builder fluide (`Allow*`, `MaxSize`, `WithMaxImageDimensions`, `WithArchiveLimits`, `WithBatchLimits`, `WithFileNameValidation`, `WithRandomFileName`, `WithSanitization`, `WithSha256Hash`, `WithBatchValidationMode`, `WithCustomValidator`, `Build`) et presets prêts à l'emploi. |
| **`FileSize`** | `FromBytes`, `FromKilobytes`, `FromMegabytes`, `FromGigabytes` (SI)<br>`FromKibibytes`, `FromMebibytes`, `FromGibibytes` (IEC) | Taille de fichier immuable (conversion implicite depuis `long`). |

### Codes de statut (`FileValidationStatus`)

| Code | Signification |
| :--- | :--- |
| `Valid` | Le fichier est authentique, sûr et conforme à la politique. |
| `EmptyFile` | Le fichier est `null` ou vide (`0` octet). |
| `FileTooLarge` | Le fichier dépasse la taille maximale autorisée (`MaxSize`). |
| `ExtensionNotAllowed` | L'extension est absente ou interdite par la politique. |
| `InvalidSignature` | Les octets réels du fichier ne correspondent pas à son extension (tentative de *spoofing*). |
| `InvalidContentStructure` | Archive corrompue/fausse, *Path Traversal* (`..`), absence de `%%EOF` (PDF) ou `FF D9` (JPEG), imbrication XML excessive. |
| `DangerousContentDetected` | Code exécutable détecté (script SVG, `/JS` ou `/OpenAction` PDF, macro Office). |
| `ExternalEntityDetected` | Déclaration `<!DOCTYPE` ou `<!ENTITY` (faille XXE) détectée dans un XML ou SVG. |
| `ZipBomb` | Archive ou PDF dépassant les limites de décompression (entrées, taille ou ratio). |
| `FormulaInjectionDetected` | Cellule CSV commençant par `=`, `+`, `-` ou `@` (risque d'exécution de macro Excel). |
| `PolicyNotFound` | La politique demandée n'existe pas ou `AddDefaultPolicy` n'a pas été configuré. |
| `UnreadableStream` | Le flux de données est fermé ou illisible. |
| `InvalidFileName` | Nom de fichier dangereux (*Path Traversal*, caractères interdits, longueur excessive, double extension exécutable) lorsque `WithFileNameValidation` est activé. |
| `ImageDimensionsTooLarge` | Largeur ou hauteur en pixels dépassant la limite fixée par `WithMaxImageDimensions`. |
| `EncryptedFileNotAllowed` | Fichier ZIP ou PDF chiffré / protégé par mot de passe, impossible à inspecter. |
| `BatchLimitExceeded` | Le lot d'upload dépasse le nombre maximal de fichiers ou la taille totale cumulée (`WithBatchLimits`). |

---

## Métriques & Observabilité (OpenTelemetry / Grafana)

`FileGuard` expose nativement un compteur `.NET` (`System.Diagnostics.Metrics.Meter`) sans aucune dépendance externe et avec **0 surcoût / 0 allocation** tant qu'aucun collecteur n'est branché :

| Élément | Valeur |
| :--- | :--- |
| **Meter** | `FileGuard` |
| **Compteur** | `fileguard.validations` *(exporté en `fileguard_validations_total` dans Prometheus)* |
| **Histogramme** | `fileguard.validation.duration` *(durée en millisecondes pour P95/P99 dans Grafana)* |
| **Tag** | `status` (`Valid`, `InvalidSignature`, `ZipBomb`, `DangerousContentDetected`, `EncryptedFileNotAllowed`, etc.) |

### Brancher sur OpenTelemetry (Prometheus / Grafana / OTLP / Aspire)

Dans `Program.cs`, ajoutez simplement `.AddMeter("FileGuard")` à votre configuration OpenTelemetry :

```csharp
using OpenTelemetry.Metrics;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter("FileGuard")
        .AddPrometheusExporter() // ou .AddOtlpExporter() vers Grafana Alloy / OTel Collector / Aspire
    );

var app = builder.Build();
app.MapPrometheusScrapingEndpoint(); // expose /metrics pour Prometheus & Grafana
```

### Exemples de requêtes PromQL pour Grafana

```promql
# Nombre de validations par seconde ventilées par statut
sum by (status) (rate(fileguard_validations_total[5m]))

# Taux de fichiers rejetés / tentatives suspectes (alerte Grafana)
sum(rate(fileguard_validations_total{status!="Valid"}[5m]))
```

---

## Performances & Benchmarks

Mesures réalisées avec **BenchmarkDotNet** sur **.NET 10** :

* **`Mean` :** `100 ns` = **10 millions de validations par seconde** sur un seul cœur.
* **`Allocated` :** `FormFile.OpenReadStream()` alloue `64 B` sur ASP.NET Core. Un résultat à **`64 B`** signifie donc **`0 octet` alloué par `FileGuard`**.

| Scénario testé | Temps moyen | Mémoire allouée | Interprétation |
| :--- | ---: | ---: | :--- |
| `HasValidFileName_Simd` | **22,29 ns** | **0 B** | Validation vectorielle SIMD du nom de fichier (zéro allocation). |
| `IsPng_Direct` | **63,00 ns** | **64 B** *(0 B FileGuard)* | Validation instantanée sur la pile (`stackalloc`). |
| `Reject_SpoofedExeAsPng_FastReject` | **67,80 ns** | **64 B** *(0 B FileGuard)* | Rejet immédiat d'un exécutable déguisé dès les premiers octets. |
| `ValidatePolicy_Png_PixelFloodAndFileName` | **81,97 ns** | **64 B** *(0 B FileGuard)* | Contrôle combiné dimensions max (`WithMaxImageDimensions`) + nom de fichier. |
| `ValidatePolicy_CustomFormat_Precompiled` | **83,47 ns** | **64 B** *(0 B FileGuard)* | Format personnalisé pré-compilé (`FrozenDictionary` + `Span<char>`). |
| `ValidatePolicy_Jpeg_WithTrailerCheck` | **90,37 ns** | **64 B** *(0 B FileGuard)* | Contrôle de l'en-tête + vérification du marqueur de fin `FF D9`. |
| `ToRandomFileName_GuidV7_Stackalloc` | **104,49 ns** | **96 B** | Nom aléatoire sûr (`Guid.CreateVersion7` + extension) en 1 seule allocation `string`. |
| `Sanitize_DirtyCsv_BulkCopy` | **357,45 ns** | **256 B** | Neutralisation complète des formules CSV dangereuses par copie de blocs. |
| `ValidatePolicy_Svg_SimdXssScan` (4 Ko) | **1 075,89 ns** | **64 B** *(0 B FileGuard)* | Analyse complète anti-XSS (`on*=`) et anti-XXE par instructions SIMD. |
| `Reject_Docx_HiddenVbaMacro` | **1 158,12 ns** | **6 400 B** | Détection et rejet d'une macro VBA cachée (`vbaProject.bin`) dans un `.docx`. |
| `Reject_Pdf_FlateCompressedJs` | **1 225,65 ns** | **752 B** | Décompression `/FlateDecode` et rejet d'un JavaScript obfusqué dans un PDF. |
| `ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck` | **1 320,72 ns** | **6 392 B** | Inspection complète du répertoire central ZIP, anti-ZIP bomb et anti-macros/liens externes. |
| `Sanitize_Jpeg_StripExifGps_ZeroReencode` (16 Ko) | **1 719,48 ns** | **16 592 B** | Retrait des métadonnées EXIF/GPS sans réencoder les pixels (flux de sortie inclus). |
| `Sanitize_DirtySvg_FullXmlRebuild` | **2 834,69 ns** | **19 696 B** | Reconstruction XML complète sans `<script>`, `on*=` ni XXE. |
| `Validate_Png_WithSha256AndRandomName` (8 Ko) | **5 692,19 ns** | **8 376 B** | Validation + calcul SHA-256 complet + génération de nom aléatoire `Guid v7`. |

### Comment lire ces résultats simplement ?

* **Des temps invisibles pour vos utilisateurs :** 1 milliseconde vaut 1 000 000 de nanosecondes. Même le scénario le plus complet (valider un PNG de 8 Ko, calculer son SHA-256 et générer son nom aléatoire en `5 692 ns`) prend **moins de 0,006 milliseconde**, soit **plus de 15 000 fois plus vite** qu'un clignement d'œil.
* **Aucune pression sur la mémoire du serveur :** lorsque `FileGuard` affiche **`0 B`** (ou `64 B` qui viennent uniquement d'ASP.NET Core), cela veut dire qu'il n'encombre pas la mémoire vive. Même avec des milliers d'envois par seconde, le serveur reste fluide et ne ralentit pas.
* **Les fichiers suspects sont stoppés tout de suite :** un faux fichier `.png` qui cache un programme (`.exe`) est rejeté en **`67,80 ns`**, et un PDF contenant du JavaScript compressé (`/FlateDecode`) est bloqué en **`1,2 µs`**.

### En conclusion

`FileGuard` vous offre une sécurité de niveau production (anti-spoofing, anti-scripts, anti-macros, anti-bombes d'image/ZIP et nettoyage automatique) pour un coût pratiquement nul sur les performances de votre API. Vous protégez vos utilisateurs et votre serveur **sans sacrifier la vitesse**.
