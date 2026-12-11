# FileGuard

**Validation haute performance, sécurisée et 100 % compatible Native AOT des fichiers uploadés pour ASP.NET Core (.NET 10+).**

`FileGuard` inspecte le contenu binaire et structurel réel des fichiers envoyés à votre API en quelques dizaines de nanosecondes, sans allouer de mémoire inutile et sans aucune dépendance externe.

## Sommaire

1. [Pourquoi choisir FileGuard ?](#-pourquoi-choisir-fileguard-)
2. [Installation](#-installation)
3. [Démarrage rapide (Niveau Débutant)](#-d%C3%A9marrage-rapide-niveau-d%C3%A9butant)
4. [Utilisation avancée (Niveau Expert)](#-utilisation-avanc%C3%A9e-niveau-expert)
   * [Politiques globales et nommées (`AddFileGuard`)](#1-politiques-globales-et-nomm%C3%A9es-addfileguard)
   * [Protection automatique des Minimal APIs (`.AddFileGuard()`)](#2-protection-automatique-des-minimal-apis-addfileguard)
   * [Upload multiple (`IFormFileCollection`)](#3-upload-multiple-iformfilecollection)
   * [Formats propriétaires personnalisés (`AllowCustomFormat`)](#4-formats-propri%C3%A9taires-personnalis%C3%A9s-allowcustomformat)
   * [Streaming réseau pur (`Stream` non-navigable / `CanSeek == false`)](#5-streaming-r%C3%A9seau-pur-stream-non-navigable--canseek--false)
5. [Formats pris en charge](#-formats-pris-en-charge)
6. [Codes de statut (`FileValidationStatus`)](#-codes-de-statut-filevalidationstatus)
7. [Performances & Benchmarks](#-performances--benchmarks)

## Pourquoi choisir FileGuard ?

Lorsqu'un utilisateur envoie un fichier sur votre site ou votre API, **vérifier uniquement l'extension (`.png`, `.pdf`) ou le `Content-Type` HTTP ne suffit pas** : un attaquant peut renommer un virus `malware.exe` en `avatar.png` en une seconde.

`FileGuard` résout ce problème avec une approche moderne pensée pour .NET 10 :

* **Sécurité en profondeur (Defense-in-Depth) :**
  * **Magic Bytes & Masques :** Vérifie les vrais octets d'en-tête et de fin de fichier (ex: marqueur `FF D9` des JPEG pour bloquer les fichiers polyglottes).
  * **Anti-ZIP Bomb & OpenXML :** Inspecte l'intérieur des fichiers Word/Excel/PowerPoint (`.docx`, `.xlsx`, `.pptx`) sans les décompresser en RAM, bloque le *Path Traversal* (*Zip Slip*) et rejette les bombes de décompression.
  * **Anti-XSS (SVG) & Anti-XXE (XML) :** Scanne l'intégralité du fichier grâce aux instructions vectorielles du processeur (SIMD) pour bloquer les balises `<script>`, `onload=` ou `<!ENTITY`.
  * **Anti-JS (PDF) & Anti-Injection (CSV) :** Détecte le JavaScript embarqué dans les PDF (`/JS`, `/OpenAction`) ainsi que les formules malveillantes dans les CSV (`=`, `+`, `-`, `@`).
* **Ultra-rapide & Zéro Allocation :** Utilise `ReadOnlySpan<byte>`, `stackalloc`, `ArrayPool<byte>` et `SearchValues<byte>` pour ne pas solliciter le *Garbage Collector*.
* **100 % Native AOT & Trimming :** Aucune réflexion, aucune expression régulière dynamique, aucun scan d'assemblée. Votre application compile en binaire natif sans aucun avertissement.
* **Zéro dépendance externe :** S'appuie uniquement sur les primitives natives de `Microsoft.AspNetCore.App`.

## Installation

Ajoutez le package via la CLI .NET :

```bash
dotnet add package FileGuard
```

## Démarrage rapide (Niveau Débutant)

Si vous souhaitez simplement vérifier un fichier ponctuellement dans un endpoint ou un contrôleur, utilisez les méthodes d'extension directes sur `IFormFile`. Elles retournent simplement `true` ou `false`.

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

### 1. Politiques globales et nommées (`AddFileGuard`)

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

// Ou en ciblant une politique nommée spécifique :
app.MapPost("/upload/bilan", (IFormFile file) => Results.Ok())
   .AddFileGuard("ImportComptable")
   .DisableAntiforgery();
```

### 3. Upload multiple (`IFormFileCollection`)

Validez un lot complet de fichiers avec arrêt immédiat dès la première anomalie (*fail-fast*) et identification précise du fichier fautif :

```csharp
app.MapPost("/upload/galerie", async (IFormFileCollection files) =>
{
    BatchValidationResult batch = await files.ValidateAllWithPolicyAsync("Default");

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

Vous travaillez avec un format métier spécifique (ex : base SQLite, fichier CAO, format interne) ? Déclarez sa signature binaire, son décalage (*offset*) et un masque optionnel :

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

Si vous lisez des fichiers directement depuis le flux réseau HTTP (ex : via `MultipartReader` sans mise en mémoire tampon sur disque), le flux n'est pas navigable (`CanSeek == false`).

`FileGuard` inspecte l'en-tête et vous renvoie un `Stream` encapsulé qui rejoue automatiquement les premiers octets déjà lus suivis du reste du flux réseau :

```csharp
app.MapPost("/upload/stream", async (HttpRequest request) =>
{
    // request.Body est un flux réseau non-navigable (CanSeek == false)
    StreamValidationResult result = await request.Body.ValidateWithPolicyAsync("video.mp4", "Default");

    if (!result.IsValid)
        return Results.BadRequest(result.Status);

    // result.Stream contient l'intégralité du fichier depuis l'octet 0
    await using var destination = File.Create("video_sauvegardee.mp4");
    await result.Stream.CopyToAsync(destination);

    return Results.Ok();
});
```

## Formats pris en charge

| Catégorie | Enum `[Flags]` | Formats supportés | Contrôles de sécurité appliqués |
| :--- | :--- | :--- | :--- |
| **Images** | `ImageFormat` | `Jpg`, `Png`, `Webp`, `Gif`, `Bmp`, `Svg`, `Ico`, `Heic` | Magic bytes, masque RIFF/WEBP, marqueur de fin JPEG `FF D9`, scan anti-XSS & anti-XXE sur SVG. |
| **Documents** | `DocumentFormat` | `Pdf`, `Docx`, `Xlsx`, `Pptx`, `Csv`, `Txt`, `Json`, `Xml` | Structure OpenXML, anti-ZIP bomb, anti-Zip Slip, `%%EOF` & anti-JS PDF, anti-XXE XML, anti-formules CSV. |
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
| `IsPng_Direct` | **63,16 ns** | **64 B** *(0 B FileGuard)* | Validation instantanée sur la pile (`stackalloc`). |
| `ValidatePolicy_SpoofedExeAsPng_FastReject` | **64,58 ns** | **64 B** *(0 B FileGuard)* | Rejet immédiat d'un exécutable déguisé dès les premiers octets. |
| `ValidatePolicy_Jpeg_WithTrailerCheck` | **109,10 ns** | **64 B** *(0 B FileGuard)* | Contrôle de l'en-tête + vérification du marqueur de fin `FF D9`. |
| `ValidatePolicy_Svg_SimdXssScan` (4 Ko) | **796,17 ns** | **64 B** *(0 B FileGuard)* | Analyse complète anti-XSS et anti-XXE par instructions SIMD. |
| `ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck` | **1 196,07 ns** | **6 392 B** | Inspection complète du répertoire central ZIP et contrôle anti-ZIP bomb. |