using System.Buffers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using FileGuard.Abstractions;
using FileGuard.Policies;
using Microsoft.AspNetCore.Http;

namespace FileGuard.Internal;

internal static class FileValidationEngine
{
    private const int DefaultHeaderBufferSize = 64;
    private const int PlainTextSampleSize = 8192; // 8 Ko suffisent pour vérifier qu'un TXT est du texte pur
    private const long MaxFullInspectionBytes = 256 * 1_048_576L; // Plafond de sécurité 256 Mio contre dépassement d'int / OOM

    public static FileValidationStatus Validate(IFormFile? file, FileValidationPolicy policy)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        return FileGuardMetrics.Record(ValidateCore(file, policy), startTs);
    }

    private static FileValidationStatus ValidateCore(IFormFile? file, FileValidationPolicy policy)
    {
        if (!TryPreValidate(file, policy, out var definition, out var preStatus))
            return preStatus;

        Stream? stream = null;
        long originalPosition = 0;
        try
        {
            stream = file!.OpenReadStream();
            if (!stream.CanRead)
                return FileValidationStatus.UnreadableStream;

            if (stream.CanSeek)
                originalPosition = stream.Position;

            var status = InspectStreamSync(stream, file.Length, definition!, policy);
            if (status != FileValidationStatus.Valid)
                return status;

            return InvokeCustomValidatorSync(policy.CustomValidator, stream, file.FileName);
        }
        catch
        {
            return FileValidationStatus.UnreadableStream;
        }
        finally
        {
            if (stream is { CanSeek: true })
                stream.Position = originalPosition;
        }
    }

    public static ValueTask<FileValidationStatus> ValidateAsync(
        IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        var task = ValidateCoreAsync(file, policy, cancellationToken);
        return FileGuardMetrics.IsEnabled ? AwaitAndRecordStatusAsync(task, startTs) : task;
    }

    private static async ValueTask<FileValidationStatus> AwaitAndRecordStatusAsync(ValueTask<FileValidationStatus> task, long startTs)
        => FileGuardMetrics.Record(await task, startTs);

    private static async ValueTask<FileValidationStatus> ValidateCoreAsync(
        IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        if (!TryPreValidate(file, policy, out var definition, out var preStatus))
            return preStatus;

        Stream? stream = null;
        long originalPosition = 0;
        try
        {
            stream = file!.OpenReadStream();
            if (!stream.CanRead)
                return FileValidationStatus.UnreadableStream;

            if (stream.CanSeek)
                originalPosition = stream.Position;

            var status = await InspectStreamAsync(stream, file.Length, definition!, policy, cancellationToken);
            if (status != FileValidationStatus.Valid)
                return status;

            return await InvokeCustomValidatorAsync(policy.CustomValidator, stream, file.FileName, cancellationToken);
        }
        catch
        {
            return FileValidationStatus.UnreadableStream;
        }
        finally
        {
            if (stream is { CanSeek: true })
                stream.Position = originalPosition;
        }
    }

    // =========================================================================
    // VALIDATION DE FLUX BRUTS (CANSEEK == TRUE OU FALSE)
    // =========================================================================

    public static StreamValidationResult ValidateStream(
        Stream? stream,
        string fileName,
        FileValidationPolicy policy)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        var result = ValidateStreamCore(stream, fileName, policy);
        if (result.IsValid && policy.GenerateRandomFileName && result.RandomFileName is null)
            result = result with { RandomFileName = GenerateRandomFileName(fileName, policy.UseGuidV7) };

        return FileGuardMetrics.Record(result, startTs);
    }

    private static StreamValidationResult ValidateStreamCore(
        Stream? stream,
        string fileName,
        FileValidationPolicy policy)
    {
        if (stream is null || !stream.CanRead)
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream ?? Stream.Null);

        if (policy.ValidateFileName && !SecurityScanner.IsValidFileName(fileName.AsSpan(), policy.MaxFileNameLength))
            return new StreamValidationResult(FileValidationStatus.InvalidFileName, stream);

        // Si le flux est navigable, on connaît sa taille et on peut remettre Position = 0 sans wrapper
        if (stream.CanSeek)
        {
            long originalPos = stream.Position;
            try
            {
                long length = stream.Length;
                if (length == 0)
                    return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

                if (policy.MaxFileSize.HasValue && length > policy.MaxFileSize.Value.Bytes)
                    return new StreamValidationResult(FileValidationStatus.FileTooLarge, stream);

                ReadOnlySpan<char> ext = Path.GetExtension(fileName.AsSpan()).TrimStart('.');
                var definition = SignatureDatabase.ResolveAllowedFormat(ext, policy);
                if (definition is null)
                    return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

                if (policy.SanitizeContent)
                    return InspectAndSanitizeSync(stream, length, fileName, definition, policy);

                var status = InspectStreamSync(stream, length, definition, policy);
                if (status == FileValidationStatus.Valid)
                    status = InvokeCustomValidatorSync(policy.CustomValidator, stream, fileName);

                stream.Position = 0;
                string? hash = status == FileValidationStatus.Valid && policy.ComputeSha256
                    ? ComputeSha256HexSync(stream)
                    : null;
                stream.Position = 0;
                return new StreamValidationResult(status, stream, hash);
            }
            catch
            {
                stream.Position = originalPos;
                return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream);
            }
        }

        // Flux non-navigable (CanSeek == false, ex: réseau / MultipartReader)
        return ValidateNonSeekableStreamSync(stream, fileName, policy);
    }

    public static ValueTask<StreamValidationResult> ValidateStreamAsync(
        Stream? stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        var task = ValidateStreamCoreAsync(stream, fileName, policy, cancellationToken);
        return (FileGuardMetrics.IsEnabled || policy.GenerateRandomFileName)
            ? AwaitAndFinalizeStreamAsync(task, fileName, policy, startTs)
            : task;
    }

    private static async ValueTask<StreamValidationResult> AwaitAndFinalizeStreamAsync(
        ValueTask<StreamValidationResult> task,
        string? fileName,
        FileValidationPolicy policy,
        long startTs)
    {
        var result = await task;
        if (result.IsValid && policy.GenerateRandomFileName && result.RandomFileName is null)
            result = result with { RandomFileName = GenerateRandomFileName(fileName, policy.UseGuidV7) };

        return FileGuardMetrics.Record(result, startTs);
    }

    private static async ValueTask<StreamValidationResult> ValidateStreamCoreAsync(
        Stream? stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        if (stream is null || !stream.CanRead)
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream ?? Stream.Null);

        if (policy.ValidateFileName && !SecurityScanner.IsValidFileName(fileName.AsSpan(), policy.MaxFileNameLength))
            return new StreamValidationResult(FileValidationStatus.InvalidFileName, stream);

        if (stream.CanSeek)
        {
            long originalPos = stream.Position;
            try
            {
                long length = stream.Length;
                if (length == 0)
                    return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

                if (policy.MaxFileSize.HasValue && length > policy.MaxFileSize.Value.Bytes)
                    return new StreamValidationResult(FileValidationStatus.FileTooLarge, stream);

                ReadOnlySpan<char> ext = Path.GetExtension(fileName.AsSpan()).TrimStart('.');
                var definition = SignatureDatabase.ResolveAllowedFormat(ext, policy);
                if (definition is null)
                    return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

                if (policy.SanitizeContent)
                    return await InspectAndSanitizeAsync(stream, length, fileName, definition, policy, cancellationToken);

                var status = await InspectStreamAsync(stream, length, definition, policy, cancellationToken);
                if (status == FileValidationStatus.Valid)
                    status = await InvokeCustomValidatorAsync(policy.CustomValidator, stream, fileName, cancellationToken);

                stream.Position = 0;
                string? hash = status == FileValidationStatus.Valid && policy.ComputeSha256
                    ? await ComputeSha256HexAsync(stream, cancellationToken)
                    : null;
                stream.Position = 0;
                return new StreamValidationResult(status, stream, hash);
            }
            catch
            {
                stream.Position = originalPos;
                return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream);
            }
        }

        return await ValidateNonSeekableStreamAsync(stream, fileName, policy, cancellationToken);
    }

    // =========================================================================
    // VALIDATION + NETTOYAGE (SANITIZATION) POUR IFORMFILE
    // =========================================================================

    public static StreamValidationResult ValidateAndSanitize(IFormFile? file, FileValidationPolicy policy)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        var result = ValidateAndSanitizeCore(file, policy);
        if (result.IsValid && policy.GenerateRandomFileName && result.RandomFileName is null)
            result = result with { RandomFileName = GenerateRandomFileName(file?.FileName, policy.UseGuidV7) };

        return FileGuardMetrics.Record(result, startTs);
    }

    private static StreamValidationResult ValidateAndSanitizeCore(IFormFile? file, FileValidationPolicy policy)
    {
        if (!TryPreValidate(file, policy, out var definition, out var preStatus))
            return new StreamValidationResult(preStatus, Stream.Null);

        try
        {
            using var sourceStream = file!.OpenReadStream();
            if (!sourceStream.CanRead)
                return new StreamValidationResult(FileValidationStatus.UnreadableStream, Stream.Null);

            return InspectAndSanitizeSync(sourceStream, file.Length, file.FileName, definition!, policy);
        }
        catch
        {
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, Stream.Null);
        }
    }

    public static ValueTask<StreamValidationResult> ValidateAndSanitizeAsync(
        IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        long startTs = FileGuardMetrics.StartTimestamp();
        var task = ValidateAndSanitizeCoreAsync(file, policy, cancellationToken);
        return (FileGuardMetrics.IsEnabled || policy.GenerateRandomFileName)
            ? AwaitAndFinalizeStreamAsync(task, file?.FileName, policy, startTs)
            : task;
    }

    private static async ValueTask<StreamValidationResult> ValidateAndSanitizeCoreAsync(
        IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        if (!TryPreValidate(file, policy, out var definition, out var preStatus))
            return new StreamValidationResult(preStatus, Stream.Null);

        try
        {
            await using var sourceStream = file!.OpenReadStream();
            if (!sourceStream.CanRead)
                return new StreamValidationResult(FileValidationStatus.UnreadableStream, Stream.Null);

            return await InspectAndSanitizeAsync(sourceStream, file.Length, file.FileName, definition!, policy, cancellationToken);
        }
        catch
        {
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, Stream.Null);
        }
    }

    private static StreamValidationResult ValidateNonSeekableStreamSync(
        Stream stream,
        string fileName,
        FileValidationPolicy policy)
    {
        ReadOnlySpan<char> extension = Path.GetExtension(fileName.AsSpan()).TrimStart('.');
        if (extension.IsEmpty)
            return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

        var definition = SignatureDatabase.ResolveAllowedFormat(extension, policy);
        if (definition is null)
            return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

        bool needsFullBuffer = NeedsFullInspection(definition.Kind)
            || policy.CustomValidator is not null
            || policy.ComputeSha256
            || (policy.SanitizeContent && IsSanitizableKind(definition.Kind));

        int maxAllowedBytes = policy.MaxFileSize.HasValue
            ? (int)Math.Min(policy.MaxFileSize.Value.Bytes, int.MaxValue - 1)
            : 100 * 1_048_576; // Plafond de sécurité par défaut à 100 Mio si aucune taille max n'est définie

        if (!needsFullBuffer)
        {
            int sampleTarget = definition.Signatures.Length == 0 ? PlainTextSampleSize : definition.RequiredHeaderSize;
            int toRead = Math.Min(sampleTarget, maxAllowedBytes);
            byte[] prefixBuffer = new byte[toRead];
            int read = ReadExactAtMost(stream, prefixBuffer);

            if (read == 0)
                return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

            // Vérifier si le flux dépasse maxAllowedBytes (s'il reste encore au moins 1 octet)
            if (policy.MaxFileSize.HasValue && read == policy.MaxFileSize.Value.Bytes)
            {
                byte[] probe = new byte[1];
                if (stream.Read(probe, 0, 1) > 0)
                {
                    byte[] extended = [.. prefixBuffer, probe[0]];
                    return new StreamValidationResult(FileValidationStatus.FileTooLarge, new PrefixedStream(extended, extended.Length, stream));
                }
            }

            var replayStream = new PrefixedStream(prefixBuffer, read, stream);
            FileValidationStatus status = definition.Signatures.Length == 0
                ? SecurityScanner.ValidateTextBasedContent(prefixBuffer.AsSpan(0, read), definition.Kind)
                : (MatchesAnySignature(prefixBuffer.AsSpan(0, read), definition.Signatures)
                    ? CheckImageDimensions(prefixBuffer.AsSpan(0, read), policy)
                    : FileValidationStatus.InvalidSignature);

            return new StreamValidationResult(status, replayStream);
        }

        // Lecture bornée pour les formats nécessitant une inspection complète (Office, OpenDocument, ZIP, JPEG, PDF, XML, SVG, CSV, JSON ou validateur personnalisé)
        using var bufferMs = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int bytesRead;
            while ((bytesRead = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (bufferMs.Length + bytesRead > maxAllowedBytes)
                {
                    bufferMs.Write(chunk, 0, bytesRead);
                    byte[] oversized = bufferMs.ToArray();
                    return new StreamValidationResult(
                        FileValidationStatus.FileTooLarge,
                        new PrefixedStream(oversized, oversized.Length, stream));
                }
                bufferMs.Write(chunk, 0, bytesRead);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }

        if (bufferMs.Length == 0)
            return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

        int fullLength = (int)bufferMs.Length;
        byte[] fullBytes = bufferMs.TryGetBuffer(out var seg) && seg.Offset == 0 && seg.Array is not null
            ? seg.Array
            : bufferMs.ToArray();
        bufferMs.Position = 0;

        if (policy.SanitizeContent)
            return InspectAndSanitizeSync(bufferMs, fullLength, fileName, definition, policy);

        FileValidationStatus fullStatus = InspectStreamSync(bufferMs, fullLength, definition, policy);
        if (fullStatus == FileValidationStatus.Valid)
            fullStatus = InvokeCustomValidatorSync(policy.CustomValidator, bufferMs, fileName);

        string? hash = fullStatus == FileValidationStatus.Valid && policy.ComputeSha256
            ? ComputeSha256Hex(fullBytes.AsSpan(0, fullLength))
            : null;

        return new StreamValidationResult(fullStatus, new PrefixedStream(fullBytes, fullLength, stream), hash);
    }

    private static async ValueTask<StreamValidationResult> ValidateNonSeekableStreamAsync(
        Stream stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        ReadOnlySpan<char> extension = Path.GetExtension(fileName.AsSpan()).TrimStart('.');
        if (extension.IsEmpty)
            return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

        var definition = SignatureDatabase.ResolveAllowedFormat(extension, policy);
        if (definition is null)
            return new StreamValidationResult(FileValidationStatus.ExtensionNotAllowed, stream);

        bool needsFullBuffer = NeedsFullInspection(definition.Kind)
            || policy.CustomValidator is not null
            || policy.ComputeSha256
            || (policy.SanitizeContent && IsSanitizableKind(definition.Kind));

        int maxAllowedBytes = policy.MaxFileSize.HasValue
            ? (int)Math.Min(policy.MaxFileSize.Value.Bytes, int.MaxValue - 1)
            : 100 * 1_048_576;

        if (!needsFullBuffer)
        {
            int sampleTarget = definition.Signatures.Length == 0 ? PlainTextSampleSize : definition.RequiredHeaderSize;
            int toRead = Math.Min(sampleTarget, maxAllowedBytes);
            byte[] prefixBuffer = new byte[toRead];
            int read = await ReadExactAtMostAsync(stream, prefixBuffer.AsMemory(0, toRead), cancellationToken);

            if (read == 0)
                return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

            if (policy.MaxFileSize.HasValue && read == policy.MaxFileSize.Value.Bytes)
            {
                byte[] probe = new byte[1];
                if (await stream.ReadAsync(probe.AsMemory(0, 1), cancellationToken) > 0)
                {
                    byte[] extended = [.. prefixBuffer, probe[0]];
                    return new StreamValidationResult(FileValidationStatus.FileTooLarge, new PrefixedStream(extended, extended.Length, stream));
                }
            }

            var replayStream = new PrefixedStream(prefixBuffer, read, stream);
            FileValidationStatus status = definition.Signatures.Length == 0
                ? SecurityScanner.ValidateTextBasedContent(prefixBuffer.AsSpan(0, read), definition.Kind)
                : (MatchesAnySignature(prefixBuffer.AsSpan(0, read), definition.Signatures)
                    ? CheckImageDimensions(prefixBuffer.AsSpan(0, read), policy)
                    : FileValidationStatus.InvalidSignature);

            return new StreamValidationResult(status, replayStream);
        }

        using var bufferMs = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int bytesRead;
            while ((bytesRead = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), cancellationToken)) > 0)
            {
                if (bufferMs.Length + bytesRead > maxAllowedBytes)
                {
                    bufferMs.Write(chunk, 0, bytesRead);
                    byte[] oversized = bufferMs.ToArray();
                    return new StreamValidationResult(
                        FileValidationStatus.FileTooLarge,
                        new PrefixedStream(oversized, oversized.Length, stream));
                }
                bufferMs.Write(chunk, 0, bytesRead);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }

        if (bufferMs.Length == 0)
            return new StreamValidationResult(FileValidationStatus.EmptyFile, stream);

        int fullLength = (int)bufferMs.Length;
        byte[] fullBytes = bufferMs.TryGetBuffer(out var seg) && seg.Offset == 0 && seg.Array is not null
            ? seg.Array
            : bufferMs.ToArray();
        bufferMs.Position = 0;

        if (policy.SanitizeContent)
            return await InspectAndSanitizeAsync(bufferMs, fullLength, fileName, definition, policy, cancellationToken);

        FileValidationStatus fullStatus = await InspectStreamAsync(bufferMs, fullLength, definition, policy, cancellationToken);
        if (fullStatus == FileValidationStatus.Valid)
            fullStatus = await InvokeCustomValidatorAsync(policy.CustomValidator, bufferMs, fileName, cancellationToken);

        string? hash = fullStatus == FileValidationStatus.Valid && policy.ComputeSha256
            ? ComputeSha256Hex(fullBytes.AsSpan(0, fullLength))
            : null;

        return new StreamValidationResult(fullStatus, new PrefixedStream(fullBytes, fullLength, stream), hash);
    }

    private static bool NeedsFullInspection(InspectionKind kind) => kind is
        InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv
        or InspectionKind.Json or InspectionKind.Pdf or InspectionKind.Jpeg
        or InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx
        or InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp
        or InspectionKind.ArchiveZip or InspectionKind.ArchiveGzip or InspectionKind.ArchiveTar;

    private static bool IsArchiveContainer(InspectionKind kind) => kind is
        InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx
        or InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp
        or InspectionKind.ArchiveZip or InspectionKind.ArchiveGzip or InspectionKind.ArchiveTar;

    private static bool IsSanitizableKind(InspectionKind kind) => kind is
        InspectionKind.Csv or InspectionKind.Svg or InspectionKind.Xml
        or InspectionKind.Jpeg or InspectionKind.Png or InspectionKind.Webp
        or InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx
        or InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp;

    private static StreamValidationResult InspectAndSanitizeSync(
        Stream stream,
        long fileLength,
        string fileName,
        FormatDefinition definition,
        FileValidationPolicy policy)
    {
        if (fileLength > MaxFullInspectionBytes)
            return new StreamValidationResult(FileValidationStatus.FileTooLarge, Stream.Null);

        if (stream.CanSeek)
            stream.Position = 0;

        int length = (int)fileLength;
        byte[] raw = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            int read = ReadExactAtMost(stream, raw.AsSpan(0, length));
            return ProcessSanitizationSync(raw, read, fileName, definition, policy);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(raw);
        }
    }

    private static async ValueTask<StreamValidationResult> InspectAndSanitizeAsync(
        Stream stream,
        long fileLength,
        string fileName,
        FormatDefinition definition,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        if (fileLength > MaxFullInspectionBytes)
            return new StreamValidationResult(FileValidationStatus.FileTooLarge, Stream.Null);

        if (stream.CanSeek)
            stream.Position = 0;

        int length = (int)fileLength;
        byte[] raw = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            int read = await ReadExactAtMostAsync(stream, raw.AsMemory(0, length), cancellationToken);
            var result = ProcessSanitizationCore(raw, read, definition, policy);
            if (!result.IsValid)
                return result;

            var customStatus = await InvokeCustomValidatorAsync(policy.CustomValidator, result.Stream, fileName, cancellationToken);
            if (result.Stream.CanSeek)
                result.Stream.Position = 0;

            if (customStatus != FileValidationStatus.Valid)
            {
                await result.Stream.DisposeAsync();
                return new StreamValidationResult(customStatus, Stream.Null);
            }

            if (policy.ComputeSha256)
            {
                string hash = await ComputeSha256HexAsync(result.Stream, cancellationToken);
                if (result.Stream.CanSeek)
                    result.Stream.Position = 0;
                return result with { Sha256Hash = hash };
            }

            return result;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(raw);
        }
    }

    private static StreamValidationResult ProcessSanitizationSync(
        byte[] rawArray,
        int rawLength,
        string fileName,
        FormatDefinition definition,
        FileValidationPolicy policy)
    {
        var result = ProcessSanitizationCore(rawArray, rawLength, definition, policy);
        if (!result.IsValid)
            return result;

        var customStatus = InvokeCustomValidatorSync(policy.CustomValidator, result.Stream, fileName);
        if (result.Stream.CanSeek)
            result.Stream.Position = 0;

        if (customStatus != FileValidationStatus.Valid)
        {
            result.Stream.Dispose();
            return new StreamValidationResult(customStatus, Stream.Null);
        }

        if (policy.ComputeSha256)
        {
            string hash = ComputeSha256HexSync(result.Stream);
            if (result.Stream.CanSeek)
                result.Stream.Position = 0;
            return result with { Sha256Hash = hash };
        }

        return result;
    }

    private static StreamValidationResult ProcessSanitizationCore(
        byte[] rawArray,
        int rawLength,
        FormatDefinition definition,
        FileValidationPolicy policy)
    {
        ReadOnlySpan<byte> rawBytes = rawArray.AsSpan(0, rawLength);
        // 1. Vérifier les magic bytes pour tout format binaire
        if (definition.Signatures.Length > 0 && !MatchesAnySignature(rawBytes, definition.Signatures))
            return new StreamValidationResult(FileValidationStatus.InvalidSignature, Stream.Null);

        // 2. CSV : neutraliser les formules dangereuses
        if (definition.Kind == InspectionKind.Csv)
        {
            var initial = SecurityScanner.ValidateTextBasedContent(rawBytes, InspectionKind.Csv);
            if (initial is not (FileValidationStatus.Valid or FileValidationStatus.FormulaInjectionDetected))
                return new StreamValidationResult(initial, Stream.Null);

            var cleaned = FileSanitizer.SanitizeCsv(rawBytes);
            var recheck = SecurityScanner.ValidateTextBasedContent(cleaned.GetBuffer().AsSpan(0, (int)cleaned.Length), InspectionKind.Csv);
            if (recheck != FileValidationStatus.Valid)
            {
                cleaned.Dispose();
                return new StreamValidationResult(recheck, Stream.Null);
            }
            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 3. SVG / XML : reconstruire proprement sans scripts ni entités externes (XXE)
        if (definition.Kind is InspectionKind.Svg or InspectionKind.Xml)
        {
            if (rawBytes.IsEmpty)
                return new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null);

            if (rawBytes.Contains((byte)0x00))
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            var cleaned = definition.Kind == InspectionKind.Svg
                ? FileSanitizer.SanitizeSvg(rawBytes)
                : FileSanitizer.SanitizeXml(rawBytes);

            if (cleaned is null)
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            var recheck = SecurityScanner.ValidateTextBasedContent(cleaned.GetBuffer().AsSpan(0, (int)cleaned.Length), definition.Kind);
            if (recheck != FileValidationStatus.Valid)
            {
                cleaned.Dispose();
                return new StreamValidationResult(recheck, Stream.Null);
            }
            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 4. JPEG : retirer les métadonnées cachées (EXIF/GPS/commentaires) et octets après FF D9
        if (definition.Kind == InspectionKind.Jpeg)
        {
            var dimStatus = CheckImageDimensions(rawBytes, policy);
            if (dimStatus != FileValidationStatus.Valid)
                return new StreamValidationResult(dimStatus, Stream.Null);

            var cleaned = FileSanitizer.SanitizeJpeg(rawBytes);
            if (cleaned is null)
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 5. PNG : retirer les métadonnées (tEXt/zTXt/iTXt/eXIf/tIME) et octets après IEND
        if (definition.Kind == InspectionKind.Png)
        {
            var dimStatus = CheckImageDimensions(rawBytes, policy);
            if (dimStatus != FileValidationStatus.Valid)
                return new StreamValidationResult(dimStatus, Stream.Null);

            var cleaned = FileSanitizer.SanitizePng(rawBytes);
            if (cleaned is null)
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 5b. WebP : retirer les métadonnées EXIF / XMP sans toucher aux pixels
        if (definition.Kind == InspectionKind.Webp)
        {
            var dimStatus = CheckImageDimensions(rawBytes, policy);
            if (dimStatus != FileValidationStatus.Valid)
                return new StreamValidationResult(dimStatus, Stream.Null);

            var cleaned = FileSanitizer.SanitizeWebp(rawBytes);
            if (cleaned is null)
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 6. Office (DOCX, XLSX, PPTX) & OpenDocument (ODT, ODS, ODP) : rejeter ZIP bombs / Zip Slip, retirer macros
        if (definition.Kind is InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx
            or InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp)
        {
            using var rawMs = new MemoryStream(rawArray, 0, rawLength, writable: false);
            var initial = ContainerInspector.ValidateArchiveContainer(
                rawMs,
                definition.Kind,
                policy.MaxArchiveEntries,
                policy.MaxArchiveUncompressedSize?.Bytes);

            if (initial is not (FileValidationStatus.Valid or FileValidationStatus.DangerousContentDetected))
                return new StreamValidationResult(initial, Stream.Null);

            bool isOdf = definition.Kind is InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp;
            var cleaned = isOdf
                ? FileSanitizer.SanitizeOpenDocumentArchive(rawMs, policy.MaxArchiveUncompressedSize?.Bytes)
                : FileSanitizer.SanitizeOfficeArchive(rawMs, policy.MaxArchiveUncompressedSize?.Bytes);
            if (cleaned is null)
                return new StreamValidationResult(FileValidationStatus.InvalidContentStructure, Stream.Null);

            var recheck = ContainerInspector.ValidateArchiveContainer(
                cleaned,
                definition.Kind,
                policy.MaxArchiveEntries,
                policy.MaxArchiveUncompressedSize?.Bytes);

            cleaned.Position = 0;
            if (recheck != FileValidationStatus.Valid)
            {
                cleaned.Dispose();
                return new StreamValidationResult(recheck, Stream.Null);
            }

            return new StreamValidationResult(FileValidationStatus.Valid, cleaned);
        }

        // 7. Tous les autres formats (PDF, OpenDocument, ZIP, JSON, TXT, vidéos, audios...) : validation stricte sans modification
        var passthroughMs = new MemoryStream(rawBytes.ToArray(), writable: false);
        var status = InspectStreamSync(passthroughMs, rawBytes.Length, definition, policy);
        passthroughMs.Position = 0;
        if (status != FileValidationStatus.Valid)
        {
            passthroughMs.Dispose();
            return new StreamValidationResult(status, Stream.Null);
        }

        return new StreamValidationResult(FileValidationStatus.Valid, passthroughMs);
    }

    private static bool TryPreValidate(
        IFormFile? file,
        FileValidationPolicy policy,
        out FormatDefinition? definition,
        out FileValidationStatus status)
    {
        definition = null;

        if (file is null || file.Length == 0)
        {
            status = FileValidationStatus.EmptyFile;
            return false;
        }

        if (policy.MaxFileSize.HasValue && file.Length > policy.MaxFileSize.Value.Bytes)
        {
            status = FileValidationStatus.FileTooLarge;
            return false;
        }

        if (policy.ValidateFileName && !SecurityScanner.IsValidFileName(file.FileName.AsSpan(), policy.MaxFileNameLength))
        {
            status = FileValidationStatus.InvalidFileName;
            return false;
        }

        ReadOnlySpan<char> extension = Path.GetExtension(file.FileName.AsSpan()).TrimStart('.');
        if (extension.IsEmpty)
        {
            status = FileValidationStatus.ExtensionNotAllowed;
            return false;
        }

        definition = SignatureDatabase.ResolveAllowedFormat(extension, policy);
        if (definition is null)
        {
            status = FileValidationStatus.ExtensionNotAllowed;
            return false;
        }

        status = FileValidationStatus.Valid;
        return true;
    }

    private static FileValidationStatus InspectStreamSync(
        Stream stream,
        long fileLength,
        FormatDefinition definition,
        FileValidationPolicy policy)
    {
        if (stream.CanSeek)
            stream.Position = 0;

        // Cas 1 : Formats texte / structurés (CSV, TXT, JSON, XML, SVG)
        if (definition.Signatures.Length == 0)
        {
            bool needsFullText = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv or InspectionKind.Json;
            if (needsFullText && fileLength > MaxFullInspectionBytes)
                return FileValidationStatus.FileTooLarge;

            int bytesToRead = needsFullText
                ? (int)fileLength
                : (int)Math.Min(fileLength, PlainTextSampleSize);

            byte[] rented = ArrayPool<byte>.Shared.Rent(bytesToRead);
            try
            {
                int totalRead = ReadExactAtMost(stream, rented.AsSpan(0, bytesToRead));
                return SecurityScanner.ValidateTextBasedContent(rented.AsSpan(0, totalRead), definition.Kind);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        // Cas 2 : Formats binaires avec Magic Bytes (fast-path stackalloc 64 octets, ou buffer plus grand pour TAR / custom)
        int headerSize = definition.RequiredHeaderSize;
        byte[]? headerRented = null;
        Span<byte> headerBuffer = headerSize <= 512
            ? stackalloc byte[headerSize]
            : (headerRented = ArrayPool<byte>.Shared.Rent(headerSize)).AsSpan(0, headerSize);

        try
        {
            int headerRead = ReadExactAtMost(stream, headerBuffer);
            if (!MatchesAnySignature(headerBuffer[..headerRead], definition.Signatures))
                return FileValidationStatus.InvalidSignature;

            if (definition.Kind != InspectionKind.Jpeg)
            {
                var dimStatus = CheckImageDimensions(headerBuffer[..headerRead], policy);
                if (dimStatus != FileValidationStatus.Valid)
                    return dimStatus;

                // TIFF / AVIF / HEIC peuvent stocker leurs dimensions au-delà des 64 premiers octets
                if ((policy.MaxImageWidth.HasValue || policy.MaxImageHeight.HasValue)
                    && stream.CanSeek && headerRead < fileLength
                    && IsExtendedDimensionHeader(headerBuffer[..headerRead]))
                {
                    int scanLen = (int)Math.Min(65536, fileLength);
                    stream.Position = 0;
                    byte[] scanRented = ArrayPool<byte>.Shared.Rent(scanLen);
                    try
                    {
                        int scanRead = ReadExactAtMost(stream, scanRented.AsSpan(0, scanLen));
                        var extDimStatus = CheckImageDimensions(scanRented.AsSpan(0, scanRead), policy);
                        if (extDimStatus != FileValidationStatus.Valid)
                            return extDimStatus;
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(scanRented);
                    }
                }
            }
        }
        finally
        {
            if (headerRented is not null)
                ArrayPool<byte>.Shared.Return(headerRented);
        }

        // Cas 3 : Inspection approfondie des conteneurs ZIP (Office, OpenDocument, ZIP générique)
        if (IsArchiveContainer(definition.Kind))
        {
            return ContainerInspector.ValidateArchiveContainer(
                stream,
                definition.Kind,
                policy.MaxArchiveEntries,
                policy.MaxArchiveUncompressedSize?.Bytes);
        }

        // Cas 4 : Vérification du trailer JPEG (FF D9) et dimensions éventuelles
        if (definition.Kind == InspectionKind.Jpeg && stream.CanSeek && fileLength >= 4)
        {
            if (policy.MaxImageWidth.HasValue || policy.MaxImageHeight.HasValue)
            {
                int scanLen = (int)Math.Min(65536, fileLength);
                stream.Position = 0;
                byte[] scanRented = ArrayPool<byte>.Shared.Rent(scanLen);
                try
                {
                    int scanRead = ReadExactAtMost(stream, scanRented.AsSpan(0, scanLen));
                    var dimStatus = CheckImageDimensions(scanRented.AsSpan(0, scanRead), policy);
                    if (dimStatus != FileValidationStatus.Valid)
                        return dimStatus;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(scanRented);
                }
            }

            int tailSize = (int)Math.Min(16, fileLength);
            stream.Position = fileLength - tailSize;
            Span<byte> tailBuffer = stackalloc byte[tailSize];
            int tailRead = ReadExactAtMost(stream, tailBuffer);
            return SecurityScanner.ValidateJpegTrailer(tailBuffer[..tailRead]);
        }

        // Cas 4 bis : Vérification anti-polyglotte PNG (données cachées après IEND)
        if (definition.Kind == InspectionKind.Png && stream.CanSeek && fileLength >= 20)
        {
            int tailSize = (int)Math.Min(256, fileLength);
            stream.Position = fileLength - tailSize;
            Span<byte> tailBuffer = stackalloc byte[tailSize];
            int tailRead = ReadExactAtMost(stream, tailBuffer);
            return SecurityScanner.ValidatePngTrailer(tailBuffer[..tailRead]);
        }

        // Cas 5 : Vérification structurelle (%%EOF) et anti-JS pour les PDF
        if (definition.Kind == InspectionKind.Pdf)
        {
            if (fileLength > MaxFullInspectionBytes)
                return FileValidationStatus.FileTooLarge;

            if (stream.CanSeek)
                stream.Position = 0;

            int pdfLength = (int)fileLength;
            byte[] pdfRented = ArrayPool<byte>.Shared.Rent(pdfLength);
            try
            {
                int totalRead = ReadExactAtMost(stream, pdfRented.AsSpan(0, pdfLength));
                return SecurityScanner.ValidatePdfContent(pdfRented.AsSpan(0, totalRead));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(pdfRented);
            }
        }

        return FileValidationStatus.Valid;
    }

    private static async ValueTask<FileValidationStatus> InspectStreamAsync(
        Stream stream,
        long fileLength,
        FormatDefinition definition,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
    {
        if (stream.CanSeek)
            stream.Position = 0;

        if (definition.Signatures.Length == 0)
        {
            bool needsFullText = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv or InspectionKind.Json;
            if (needsFullText && fileLength > MaxFullInspectionBytes)
                return FileValidationStatus.FileTooLarge;

            int bytesToRead = needsFullText
                ? (int)fileLength
                : (int)Math.Min(fileLength, PlainTextSampleSize);

            byte[] rented = ArrayPool<byte>.Shared.Rent(bytesToRead);
            try
            {
                int totalRead = await ReadExactAtMostAsync(stream, rented.AsMemory(0, bytesToRead), cancellationToken);
                return SecurityScanner.ValidateTextBasedContent(rented.AsSpan(0, totalRead), definition.Kind);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        int headerSize = definition.RequiredHeaderSize > 0 ? definition.RequiredHeaderSize : DefaultHeaderBufferSize;
        byte[] headerRented = ArrayPool<byte>.Shared.Rent(headerSize);
        try
        {
            int headerRead = await ReadExactAtMostAsync(stream, headerRented.AsMemory(0, headerSize), cancellationToken);
            if (!MatchesAnySignature(headerRented.AsSpan(0, headerRead), definition.Signatures))
                return FileValidationStatus.InvalidSignature;

            if (definition.Kind != InspectionKind.Jpeg)
            {
                var dimStatus = CheckImageDimensions(headerRented.AsSpan(0, headerRead), policy);
                if (dimStatus != FileValidationStatus.Valid)
                    return dimStatus;

                if ((policy.MaxImageWidth.HasValue || policy.MaxImageHeight.HasValue)
                    && stream.CanSeek && headerRead < fileLength
                    && IsExtendedDimensionHeader(headerRented.AsSpan(0, headerRead)))
                {
                    int scanLen = (int)Math.Min(65536, fileLength);
                    stream.Position = 0;
                    byte[] scanRented = ArrayPool<byte>.Shared.Rent(scanLen);
                    try
                    {
                        int scanRead = await ReadExactAtMostAsync(stream, scanRented.AsMemory(0, scanLen), cancellationToken);
                        var extDimStatus = CheckImageDimensions(scanRented.AsSpan(0, scanRead), policy);
                        if (extDimStatus != FileValidationStatus.Valid)
                            return extDimStatus;
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(scanRented);
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(headerRented);
        }

        // Cas 3 : Inspection asynchrone des conteneurs ZIP (lecture async en mémoire si le flux n'est pas déjà un MemoryStream)
        if (IsArchiveContainer(definition.Kind))
        {
            if (stream is MemoryStream)
            {
                return ContainerInspector.ValidateArchiveContainer(
                    stream,
                    definition.Kind,
                    policy.MaxArchiveEntries,
                    policy.MaxArchiveUncompressedSize?.Bytes);
            }

            if (fileLength > MaxFullInspectionBytes)
                return FileValidationStatus.FileTooLarge;

            if (stream.CanSeek)
                stream.Position = 0;

            int archiveLength = (int)fileLength;
            byte[] archiveRented = ArrayPool<byte>.Shared.Rent(archiveLength);
            try
            {
                int totalRead = await ReadExactAtMostAsync(stream, archiveRented.AsMemory(0, archiveLength), cancellationToken);
                using var ms = new MemoryStream(archiveRented, 0, totalRead, writable: false);
                return ContainerInspector.ValidateArchiveContainer(
                    ms,
                    definition.Kind,
                    policy.MaxArchiveEntries,
                    policy.MaxArchiveUncompressedSize?.Bytes);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(archiveRented);
            }
        }

        // Cas 4 : Vérification asynchrone du trailer JPEG (FF D9) et dimensions éventuelles
        if (definition.Kind == InspectionKind.Jpeg && stream.CanSeek && fileLength >= 4)
        {
            if (policy.MaxImageWidth.HasValue || policy.MaxImageHeight.HasValue)
            {
                int scanLen = (int)Math.Min(65536, fileLength);
                stream.Position = 0;
                byte[] scanRented = ArrayPool<byte>.Shared.Rent(scanLen);
                try
                {
                    int scanRead = await ReadExactAtMostAsync(stream, scanRented.AsMemory(0, scanLen), cancellationToken);
                    var dimStatus = CheckImageDimensions(scanRented.AsSpan(0, scanRead), policy);
                    if (dimStatus != FileValidationStatus.Valid)
                        return dimStatus;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(scanRented);
                }
            }

            int tailSize = (int)Math.Min(16, fileLength);
            stream.Position = fileLength - tailSize;
            byte[] tailRented = ArrayPool<byte>.Shared.Rent(tailSize);
            try
            {
                int tailRead = await ReadExactAtMostAsync(stream, tailRented.AsMemory(0, tailSize), cancellationToken);
                return SecurityScanner.ValidateJpegTrailer(tailRented.AsSpan(0, tailRead));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(tailRented);
            }
        }

        // Cas 4 bis : Vérification asynchrone anti-polyglotte PNG (données cachées après IEND)
        if (definition.Kind == InspectionKind.Png && stream.CanSeek && fileLength >= 20)
        {
            int tailSize = (int)Math.Min(256, fileLength);
            stream.Position = fileLength - tailSize;
            byte[] tailRented = ArrayPool<byte>.Shared.Rent(tailSize);
            try
            {
                int tailRead = await ReadExactAtMostAsync(stream, tailRented.AsMemory(0, tailSize), cancellationToken);
                return SecurityScanner.ValidatePngTrailer(tailRented.AsSpan(0, tailRead));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(tailRented);
            }
        }

        // Cas 5 : Vérification asynchrone structurelle (%%EOF) et anti-JS pour les PDF
        if (definition.Kind == InspectionKind.Pdf)
        {
            if (fileLength > MaxFullInspectionBytes)
                return FileValidationStatus.FileTooLarge;

            if (stream.CanSeek)
                stream.Position = 0;

            int pdfLength = (int)fileLength;
            byte[] pdfRented = ArrayPool<byte>.Shared.Rent(pdfLength);
            try
            {
                int totalRead = await ReadExactAtMostAsync(stream, pdfRented.AsMemory(0, pdfLength), cancellationToken);
                return SecurityScanner.ValidatePdfContent(pdfRented.AsSpan(0, totalRead));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(pdfRented);
            }
        }

        return FileValidationStatus.Valid;
    }

    private static FileValidationStatus InvokeCustomValidatorSync(
        CustomFileValidator? validator,
        Stream stream,
        string fileName)
    {
        if (validator is null)
            return FileValidationStatus.Valid;

        if (stream.CanSeek)
            stream.Position = 0;

        var vt = validator(stream, fileName, CancellationToken.None);
        return vt.IsCompletedSuccessfully
            ? vt.Result
            : vt.AsTask().GetAwaiter().GetResult();
    }

    private static async ValueTask<FileValidationStatus> InvokeCustomValidatorAsync(
        CustomFileValidator? validator,
        Stream stream,
        string fileName,
        CancellationToken cancellationToken)
    {
        if (validator is null)
            return FileValidationStatus.Valid;

        if (stream.CanSeek)
            stream.Position = 0;

        return await validator(stream, fileName, cancellationToken);
    }

    internal static string GenerateRandomFileName(string? originalFileName, bool useGuidV7)
    {
        Guid guid = useGuidV7 ? Guid.CreateVersion7() : Guid.NewGuid();
        Span<char> buffer = stackalloc char[49]; // 32 (Guid "N") + 1 ('.') + 16 (extension max)
        guid.TryFormat(buffer, out _, "N");

        if (string.IsNullOrWhiteSpace(originalFileName))
            return new string(buffer[..32]);

        ReadOnlySpan<char> rawExt = Path.GetExtension(originalFileName.AsSpan()).TrimStart('.');
        if (rawExt.IsEmpty || rawExt.Length > 16)
            return new string(buffer[..32]);

        buffer[32] = '.';
        for (int i = 0; i < rawExt.Length; i++)
        {
            char c = rawExt[i];
            if (!char.IsAsciiLetterOrDigit(c))
                return new string(buffer[..32]);

            buffer[33 + i] = char.ToLowerInvariant(c);
        }

        return new string(buffer[..(33 + rawExt.Length)]);
    }

    internal static async ValueTask<string?> ComputeFormFileSha256Async(IFormFile? file, CancellationToken cancellationToken)
    {
        if (file is null || file.Length == 0)
            return null;

        try
        {
            await using var stream = file.OpenReadStream();
            if (!stream.CanRead)
                return null;

            long originalPos = stream.CanSeek ? stream.Position : 0;
            if (stream.CanSeek)
                stream.Position = 0;

            string hash = await ComputeSha256HexAsync(stream, cancellationToken);

            if (stream.CanSeek)
                stream.Position = originalPos;

            return hash;
        }
        catch
        {
            return null;
        }
    }

    private static string ComputeSha256Hex(ReadOnlySpan<byte> bytes)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(bytes, hash);
        return Convert.ToHexStringLower(hash);
    }

    private static string ComputeSha256HexSync(Stream stream)
    {
        if (stream is MemoryStream ms && ms.TryGetBuffer(out var seg) && seg.Array is not null)
            return ComputeSha256Hex(seg.Array.AsSpan(seg.Offset, seg.Count));

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(stream, hash);
        return Convert.ToHexStringLower(hash);
    }

    private static async ValueTask<string> ComputeSha256HexAsync(Stream stream, CancellationToken cancellationToken)
    {
        if (stream is MemoryStream ms && ms.TryGetBuffer(out var seg) && seg.Array is not null)
            return ComputeSha256Hex(seg.Array.AsSpan(seg.Offset, seg.Count));

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexStringLower(hash);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static FileValidationStatus CheckImageDimensions(ReadOnlySpan<byte> data, FileValidationPolicy policy)
    {
        if (!policy.MaxImageWidth.HasValue && !policy.MaxImageHeight.HasValue)
            return FileValidationStatus.Valid;

        if (!SecurityScanner.TryReadImageDimensions(data, out int width, out int height))
            return FileValidationStatus.Valid;

        if ((policy.MaxImageWidth.HasValue && width > policy.MaxImageWidth.Value)
            || (policy.MaxImageHeight.HasValue && height > policy.MaxImageHeight.Value))
        {
            return FileValidationStatus.ImageDimensionsTooLarge;
        }

        return FileValidationStatus.Valid;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsExtendedDimensionHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length < 8)
            return false;

        // TIFF (II*\0 ou MM\0*) ou ISO Base Media (AVIF / HEIC : ftyp à l'offset 4)
        return (header[0] == 0x49 && header[1] == 0x49 && header[2] == 0x2A && header[3] == 0x00)
            || (header[0] == 0x4D && header[1] == 0x4D && header[2] == 0x00 && header[3] == 0x2A)
            || header.Slice(4, 4).SequenceEqual("ftyp"u8);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool MatchesAnySignature(ReadOnlySpan<byte> header, MagicSignature[] signatures)
    {
        foreach (var sig in signatures)
        {
            if (sig.Matches(header))
                return true;
        }
        return false;
    }

    private static int ReadExactAtMost(Stream stream, Span<byte> buffer)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = stream.Read(buffer[totalRead..]);
            if (read == 0)
                break;
            totalRead += read;
        }
        return totalRead;
    }

    private static async ValueTask<int> ReadExactAtMostAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[totalRead..], cancellationToken);
            if (read == 0)
                break;
            totalRead += read;
        }
        return totalRead;
    }
}
