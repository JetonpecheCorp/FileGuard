# FileGuard

**Langue / Language :** Français | [English](README.en.md)

**Validation haute performance, sécurisée et 100 % compatible Native AOT des fichiers uploadés pour ASP.NET Core (.NET 10+).**

`FileGuard` inspecte le contenu binaire et structurel réel des fichiers envoyés à votre API en quelques dizaines de nanosecondes, sans allouer de mémoire inutile et sans aucune dépendance externe.

## Sommaire

1. [Pourquoi choisir FileGuard ?](#pourquoi-choisir-fileguard-)
2. [Installation](#installation)
3. [Démarrage rapide (Niveau Débutant)](#démarrage-rapide-niveau-débutant)
4. [Utilisation avancée (Niveau Expert)](#utilisation-avancée-niveau-expert)
   * [Politiques globales, nommées et autonomes](#1-politiques-globales-nommées-et-autonomes)
   * [Protection automatique des Minimal APIs (`.AddFileGuard()`)](#2-protection-automatique-des-minimal-apis-addfileguard)
   * [Upload multiple (`IFormFileCollection`)](#3-upload-multiple-iformfilecollection)
   * [Formats propriétaires personnalisés (`AllowCustomFormat`)](#4-formats-propriétaires-personnalisés-allowcustomformat)
   * [Streaming réseau pur (`Stream` non-navigable / `CanSeek == false`)](#5-streaming-réseau-pur-stream-non-navigable--canseek--false)
5. [Référence des fonctions disponibles](#référence-des-fonctions-disponibles)
6. [Formats pris en charge](#formats-pris-en-charge)
7. [Codes de statut (`FileValidationStatus`)](#codes-de-statut-filevalidationstatus)
8. [Performances & Benchmarks](#performances--benchmarks)

## Pourquoi choisir FileGuard ?

Lorsqu'un utilisateur envoie un fichier sur votre site ou votre API, **vérifier uniquement l'extension (`.png`, `.pdf`) ou le `Content-Type` HTTP ne suffit pas** : un attaquant peut renommer un exécutable `malware.exe` en `avatar.png` en une seconde.

`FileGuard` vérifie le contenu réel du fichier pour vous protéger simplement :

* **Vérifie l'authenticité des fichiers :** s'assure qu'une image, une vidéo, un audio ou un document correspond bien à son format réel.
* **Bloque les fichiers piégés :** détecte les scripts cachés (SVG, PDF), les archives Office corrompues ou surdimensionnées (DOCX, XLSX, PPTX) et les formules dangereuses (CSV).
* **Ultra-rapide et léger :** valide un fichier en quelques nanosecondes sans alourdir la mémoire de votre serveur.
* **Prêt pour .NET 10 :** aucune dépendance externe et 100 % compatible Native AOT.

<details>
<summary>Détails techniques : comment FileGuard sécurise vos fichiers</summary>

* **Magic Bytes & Masques :** Vérifie les vrais octets d'en-tête et de fin de fichier (ex. marqueur `FF D9` des JPEG pour bloquer les fichiers polyglottes).
* **Anti-ZIP Bomb & OpenXML :** Inspecte l'intérieur des fichiers Word, Excel et PowerPoint (`.docx`, `.xlsx`, `.pptx`) sans les décompresser en RAM, bloque le *Path Traversal* (*Zip Slip*), rejette les bombes de décompression, les macros (`vbaProject.bin`, ActiveX) et les relations externes suspectes (`.rels`).
* **Anti-XSS (SVG) & Anti-XXE (XML) :** Scanne le fichier grâce aux instructions vectorielles du processeur (SIMD) avec décodage des entités numériques pour bloquer les balises `<script>`, `<animate>`, tout attribut d'événement `on*=`, `javascript:` ou les déclarations `<!DOCTYPE` / `<!ENTITY`.
* **Anti-JS (PDF) & Anti-Injection (CSV) :** Détecte le JavaScript embarqué dans les PDF (`/JS`, `/OpenAction`, `/Launch`, y compris avec échappement hexadécimal `#XX` et dans les flux `/FlateDecode`), valide la syntaxe JSON (`Utf8JsonReader`) et bloque les formules malveillantes dans les CSV (`=`, `+`, `-`, `@`).
* **Zéro Allocation :** Utilise `ReadOnlySpan<byte>`, `stackalloc`, `ArrayPool<byte>` et `SearchValues<byte>` pour ne pas solliciter le *Garbage Collector*.
* **100 % Native AOT & Trimming :** Aucune réflexion, aucune expression régulière dynamique, aucun scan d'assemblée. Votre application compile en binaire natif sans avertissement.
* **Zéro dépendance externe :** S'appuie uniquement sur les primitives natives de `Microsoft.AspNetCore.App`.

</details>

## Installation

Ajoutez le package via la CLI .NET :

```bash
dotnet add package FileGuard
```

## Démarrage rapide (Niveau Débutant)

Si vous souhaitez vérifier un fichier ponctuellement dans un endpoint ou un contrôleur, utilisez les méthodes d'extension directes sur `IFormFile`. Elles retournent simplement `true` ou `false` (en version synchrone ou asynchrone `*Async`).

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

app.MapPost("/upload/photo", async (IFormFile file) =>
{
    // Vérifie que le fichier est un vrai PNG et pèse moins de 2 Mo
    bool isValid = await file.IsPngAsync(maxSize: FileSize.FromMegabytes(2));

    if (!isValid)
        return Results.BadRequest("Le fichier doit être une image PNG valide de 2 Mo maximum.");

    // Ici, vous pouvez sauvegarder le fichier en toute sécurité !
    return Results.Ok("Image enregistrée.");
})
.DisableAntiforgery();
```

Vous pouvez également combiner plusieurs formats d'une même famille en une seule ligne :

```csharp
// Autorise uniquement JPG, PNG ou WebP jusqu'à 5 Mo
if (!await file.IsImageAsync(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp, FileSize.FromMegabytes(5)))
{
    return Results.BadRequest("Format d'image non supporté.");
}

// Autorise uniquement MP3 ou WAV
if (!await audioFile.IsAudioAsync(AudioFormat.Mp3 | AudioFormat.Wav))
{
    return Results.BadRequest("Format audio invalide.");
}
```

## Utilisation avancée (Niveau Expert)

Pour les applications en production, centralisez vos règles de sécurité au démarrage dans `Program.cs` afin d'obtenir des diagnostics précis via l'énumération `FileValidationStatus` (sans lever d'exceptions coûteuses).

### 1. Politiques globales, nommées et autonomes

```csharp
using FileGuard.Abstractions;
using FileGuard.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddFileGuard(options =>
{
    // Politique globale par défaut (utilisée quand aucun nom n'est précisé)
    options.AddDefaultPolicy(policy => policy
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp)
        .MaxSize(FileSize.FromMegabytes(5)));

    // Politique nommée avec seuils anti-ZIP bomb personnalisés pour les gros classeurs Excel
    options.AddPolicy("ImportComptable", policy => policy
        .AllowDocuments(DocumentFormat.Xlsx | DocumentFormat.Csv | DocumentFormat.Pdf)
        .MaxSize(FileSize.FromMegabytes(25))
        .WithArchiveLimits(
            maxEntries: 15_000,
            maxUncompressedSize: FileSize.FromMegabytes(200)));
});

var app = builder.Build();
```

Dans votre endpoint, récupérez le diagnostic exact :

```csharp
app.MapPost("/upload/comptabilite", async (IFormFile file) =>
{
    FileValidationStatus status = await file.ValidateWithPolicyAsync("ImportComptable");

    return status switch
    {
        FileValidationStatus.Valid => Results.Ok("Document validé."),
        FileValidationStatus.FileTooLarge => Results.StatusCode(StatusCodes.Status413PayloadTooLarge),
        FileValidationStatus.ZipBomb => Results.BadRequest("Archive suspecte rejetée."),
        FileValidationStatus.FormulaInjectionDetected => Results.BadRequest("Formule interdite dans le CSV."),
        _ => Results.BadRequest($"Fichier rejeté : {status}")
    };
})
.DisableAntiforgery();
```

Vous pouvez aussi créer une politique autonome sans enregistrement global :

```csharp
var policy = FileValidationPolicy.Create()
    .AllowImages(ImageFormat.Webp | ImageFormat.Png)
    .MaxSize(FileSize.FromMebibytes(2))
    .Build();

FileValidationStatus status = await file.ValidateWithPolicyAsync(policy);
```

### 2. Protection automatique des Minimal APIs (`.AddFileGuard()`)

Évitez de répéter la logique de validation dans chaque handler grâce au filtre d'endpoint natif (100 % compatible Native AOT) :

```csharp
// Utilise automatiquement DefaultPolicy avant d'entrer dans le handler
app.MapPost("/upload/avatar", (IFormFile file) =>
{
    // Si le code arrive ici, le fichier est déjà garanti valide !
    return Results.Ok(new { file.FileName, file.Length });
})
.AddFileGuard()
.DisableAntiforgery();

// Ou en ciblant une politique nommée spécifique (avec fichier optionnel si besoin) :
app.MapPost("/upload/bilan", (IFormFile file) => Results.Ok())
   .AddFileGuard("ImportComptable", requireAtLeastOneFile: true)
   .DisableAntiforgery();
```

En cas de rejet, le filtre renvoie automatiquement `413 Payload Too Large` si le fichier dépasse `MaxSize`, ou `400 Bad Request` avec le détail JSON (`BatchValidationResult`). Passez `requireAtLeastOneFile: false` si l'envoi de fichier est facultatif sur la route.

### 3. Upload multiple (`IFormFileCollection`)

Validez un lot complet de fichiers avec arrêt immédiat dès la première anomalie (*fail-fast*) et identification précise du fichier fautif :

```csharp
app.MapPost("/upload/galerie", async (IFormFileCollection files) =>
{
    // Utilise la politique par défaut (ou passez un nom de politique / une instance FileValidationPolicy)
    BatchValidationResult batch = await files.ValidateAllWithPolicyAsync();

    if (!batch.IsValid)
    {
        return Results.BadRequest(new
        {
            Erreur = batch.Status,
            IndexFichier = batch.FailedFileIndex,
            NomFichier = batch.FailedFileName
        });
    }

    return Results.Ok($"{files.Count} fichiers validés avec succès.");
})
.DisableAntiforgery();
```

### 4. Formats propriétaires personnalisés (`AllowCustomFormat`)

Vous travaillez avec un format métier spécifique (ex. base SQLite, fichier CAO, format interne) ? Déclarez sa signature binaire, son décalage (*offset*) et un masque optionnel :

```csharp
builder.Services.AddFileGuard(options =>
{
    options.AddPolicy("BackupSqlite", policy => policy
        .AllowCustomFormat(
            extension: "sqlite",
            magicBytes: "SQLite format 3\0"u8.ToArray(),
            offset: 0)
        .MaxSize(FileSize.FromMegabytes(100)));
});
```

### 5. Streaming réseau pur (`Stream` non-navigable / `CanSeek == false`)

Si vous lisez des fichiers directement depuis le flux réseau HTTP (ex. via `MultipartReader` sans mise en mémoire tampon sur disque), le flux n'est pas navigable (`CanSeek == false`).

`FileGuard` inspecte l'en-tête et vous renvoie un `Stream` encapsulé qui rejoue automatiquement les octets déjà lus suivis du reste du flux réseau (pour les formats nécessitant une analyse complète comme Office, PDF, XML, SVG ou CSV, la lecture est bornée à `MaxSize`, ou `100 Mio` par défaut).

```csharp
app.MapPost("/upload/stream", async (HttpRequest request) =>
{
    // request.Body est un flux réseau non-navigable (CanSeek == false)
    StreamValidationResult result = await request.Body.ValidateWithPolicyAsync("video.mp4");

    if (!result.IsValid)
        return Results.BadRequest(result.Status);

    // result.Stream contient l'intégralité du fichier depuis l'octet 0
    await using var destination = File.Create("video_sauvegardee.mp4");
    await result.Stream.CopyToAsync(destination);

    return Results.Ok();
});
```

## Référence des fonctions disponibles

Toutes les méthodes de validation existent en version **synchrone** et **asynchrone** (`*Async`).

| Cible | Méthodes principales | Description |
| :--- | :--- | :--- |
| **`IServiceCollection`** | `AddFileGuard(options => ...)` | Enregistre les politiques globale et nommées au démarrage et configure le contexte JSON Native AOT. |
| **`RouteHandlerBuilder`** | `AddFileGuard(requireAtLeastOneFile)`<br>`AddFileGuard(policyName, requireAtLeastOneFile)` | Protège automatiquement un endpoint Minimal API via un filtre natif. |
| **`IFormFile` (Politiques)** | `ValidateWithPolicy()` / `ValidateWithPolicyAsync()`<br>`ValidateWithPolicy(policyName)` / `...Async(...)`<br>`ValidateWithPolicy(policy)` / `...Async(...)` | Retourne un `FileValidationStatus` détaillé selon la politique par défaut, nommée ou autonome. |
| **`IFormFile` (Catégories)** | `IsImage` / `IsImageAsync`<br>`IsVideo` / `IsVideoAsync`<br>`IsDocument` / `IsDocumentAsync`<br>`IsAudio` / `IsAudioAsync` | Retourne `bool` pour un ou plusieurs formats combinés via `[Flags]` et une taille maximale optionnelle. |
| **`IFormFile` (Unitaires)** | **Images :** `IsJpg`, `IsPng`, `IsWebp`, `IsGif`, `IsBmp`, `IsSvg`, `IsIco`, `IsHeic`<br>**Vidéos :** `IsMp4`, `IsMov`, `IsWebm`, `IsAvi`, `IsMkv`<br>**Documents :** `IsPdf`, `IsDocx`, `IsXlsx`, `IsPptx`, `IsCsv`, `IsTxt`, `IsJson`, `IsXml`<br>**Audio :** `IsMp3`, `IsWav`, `IsOgg`, `IsFlac`, `IsM4a`<br>*(toutes disponibles en version `*Async`)* | Vérification directe d'un format précis avec `maxSize` optionnel. |
| **`IEnumerable<IFormFile>`** | `ValidateAllWithPolicy()` / `ValidateAllWithPolicyAsync()`<br>*(surcharges sans paramètre, `policyName`, ou `policy`)* | Valide un lot complet avec arrêt au premier échec et retourne un `BatchValidationResult`. |
| **`Stream`** | `ValidateWithPolicy(fileName)` / `ValidateWithPolicyAsync(fileName)`<br>*(surcharges sans politique, `policyName`, ou `policy`)* | Valide un flux brut (navigable ou non) et retourne un `StreamValidationResult` avec le flux rejouable. |
| **`FileValidationPolicy`** | `FileValidationPolicy.Create()` | Crée un `FilePolicyBuilder` fluide (`AllowImages`, `AllowVideos`, `AllowDocuments`, `AllowAudios`, `AllowCustomFormat`, `MaxSize`, `WithArchiveLimits`, `Build`). |
| **`FileSize`** | `FromBytes`, `FromKilobytes`, `FromMegabytes`, `FromGigabytes` (SI)<br>`FromKibibytes`, `FromMebibytes`, `FromGibibytes` (IEC) | Représente une taille de fichier immuable (conversion implicite depuis `long` supportée). |

## Formats pris en charge

| Catégorie | Enum `[Flags]` | Formats supportés | Contrôles de sécurité appliqués |
| :--- | :--- | :--- | :--- |
| **Images** | `ImageFormat` | `Jpg`, `Png`, `Webp`, `Gif`, `Bmp`, `Svg`, `Ico`, `Heic` | Magic bytes, masque RIFF/WEBP, marqueur de fin JPEG `FF D9`, scan anti-XSS (entités numériques, `on*=`, `<script>`, `<animate>`) & anti-XXE sur SVG. |
| **Documents** | `DocumentFormat` | `Pdf`, `Docx`, `Xlsx`, `Pptx`, `Csv`, `Txt`, `Json`, `Xml` | Structure OpenXML, anti-ZIP bomb (défaut : 5 000 entrées, 100 Mio, ratio 100:1), anti-Zip Slip, anti-macros/liens externes Office, `%%EOF` & anti-JS PDF (clair, `#XX`, `/FlateDecode`), anti-XXE XML, anti-formules CSV, validation syntaxique JSON. |
| **Audio** | `AudioFormat` | `Mp3`, `Wav`, `Ogg`, `Flac`, `M4a` | En-têtes ID3v2 / frames MPEG, masque RIFF/WAVE, atomes `ftypM4A `. |
| **Vidéos** | `VideoFormat` | `Mp4`, `Mov`, `Webm`, `Avi`, `Mkv` | Atomes ISO Base Media (`ftyp`), EBML, masque RIFF/AVI. |
| **Personnalisés** | `AllowCustomFormat` | Toute extension binaire | Signature binaire personnalisée, offset et masque bit-à-bit. |

## Codes de statut (`FileValidationStatus`)

| Code | Signification |
| :--- | :--- |
| `Valid` | Le fichier est authentique, sûr et conforme à la politique. |
| `EmptyFile` | Le fichier est `null` ou vide (`0` octet). |
| `FileTooLarge` | Le fichier dépasse la taille maximale autorisée (`MaxSize`). |
| `ExtensionNotAllowed` | L'extension est absente ou interdite par la politique. |
| `InvalidSignature` | Les octets réels du fichier ne correspondent pas à son extension (tentative de *spoofing*). |
| `InvalidContentStructure` | Archive Office corrompue/fausse, *Path Traversal* (`..`), absence de `%%EOF` (PDF) ou `FF D9` (JPEG). |
| `DangerousContentDetected` | Code exécutable détecté (`<script>`, `onload=`, `javascript:` dans un SVG ou `/JS`, `/OpenAction` dans un PDF). |
| `ExternalEntityDetected` | Déclaration `<!DOCTYPE` ou `<!ENTITY` (faille XXE) détectée dans un XML ou SVG. |
| `ZipBomb` | Archive dépassant le nombre maximal d'entrées, la taille décompressée ou le ratio de compression. |
| `FormulaInjectionDetected` | Cellule CSV commençant par `=`, `+`, `-` ou `@` (risque d'exécution de macro Excel). |
| `PolicyNotFound` | La politique demandée n'existe pas ou `AddDefaultPolicy` n'a pas été configuré. |
| `UnreadableStream` | Le flux de données est fermé ou illisible. |

## Performances & Benchmarks

Les mesures ci-dessous ont été réalisées avec **BenchmarkDotNet** sur **.NET 10** :

* **Temps moyen (`Mean`) :** Indique combien de temps prend une validation. À titre de comparaison, `100 ns` (nanosecondes) équivaut à **10 millions de validations par seconde** sur un seul cœur processeur.
* **Alloué (`Allocated`) :** Indique la mémoire réservée sur le tas (*Heap*). Sur ASP.NET Core, l'appel interne à `FormFile.OpenReadStream()` alloue systématiquement `64 B`. Tout résultat affichant **`64 B`** signifie donc que **`FileGuard` lui-même alloue exactement `0 octet`**.

| Scénario testé | Temps moyen | Mémoire allouée | Interprétation |
| :--- | ---: | ---: | :--- |
| `IsPng_Direct` | **61,33 ns** | **64 B** *(0 B FileGuard)* | Validation instantanée sur la pile (`stackalloc`). |
| `ValidatePolicy_SpoofedExeAsPng_FastReject` | **64,40 ns** | **64 B** *(0 B FileGuard)* | Rejet immédiat d'un exécutable déguisé dès les premiers octets. |
| `ValidatePolicy_Jpeg_WithTrailerCheck` | **93,56 ns** | **64 B** *(0 B FileGuard)* | Contrôle de l'en-tête + vérification du marqueur de fin `FF D9`. |
| `ValidatePolicy_Svg_SimdXssScan` (4 Ko) | **1 040,22 ns** | **64 B** *(0 B FileGuard)* | Analyse complète anti-XSS (y compris tout attribut `on*=`) et anti-XXE par instructions SIMD. |
| `ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck` | **1 141,65 ns** | **6 392 B** | Inspection complète du répertoire central ZIP, anti-ZIP bomb et anti-macros/liens externes. |
