using System.Buffers;
using FileGuard.Abstractions;
using FileGuard.Policies;
using Microsoft.AspNetCore.Http;

namespace FileGuard.Internal;

internal static class FileValidationEngine
{
    private const int HeaderBufferSize = 64;
    private const int PlainTextSampleSize = 8192; // 8 Ko suffisent pour vérifier qu'un CSV/TXT est du texte pur

    public static FileValidationStatus Validate(IFormFile? file, FileValidationPolicy policy)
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

            return InspectStreamSync(stream, file.Length, definition!, policy);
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

    public static async ValueTask<FileValidationStatus> ValidateAsync(
        IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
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

            return await InspectStreamAsync(stream, file.Length, definition!, policy, cancellationToken);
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
        if (stream is null || !stream.CanRead)
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream ?? Stream.Null);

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

                var status = InspectStreamSync(stream, length, definition, policy);
                stream.Position = 0;
                return new StreamValidationResult(status, stream);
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

    public static async ValueTask<StreamValidationResult> ValidateStreamAsync(
        Stream? stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        if (stream is null || !stream.CanRead)
            return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream ?? Stream.Null);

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

                var status = await InspectStreamAsync(stream, length, definition, policy, cancellationToken);
                stream.Position = 0;
                return new StreamValidationResult(status, stream);
            }
            catch
            {
                stream.Position = originalPos;
                return new StreamValidationResult(FileValidationStatus.UnreadableStream, stream);
            }
        }

        return await ValidateNonSeekableStreamAsync(stream, fileName, policy, cancellationToken);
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

        // Déterminer combien d'octets doivent être mis en cache pour l'inspection
        bool needsFullBuffer = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv
            or InspectionKind.Json or InspectionKind.Pdf or InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx
            or InspectionKind.OfficePptx;

        int maxAllowedBytes = policy.MaxFileSize.HasValue
            ? (int)Math.Min(policy.MaxFileSize.Value.Bytes, int.MaxValue - 1)
            : 100 * 1_048_576; // Plafond de sécurité par défaut à 100 Mio si aucune taille max n'est définie

        if (!needsFullBuffer)
        {
            int sampleTarget = definition.Signatures.Length == 0 ? PlainTextSampleSize : HeaderBufferSize;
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
                    ? FileValidationStatus.Valid
                    : FileValidationStatus.InvalidSignature);

            return new StreamValidationResult(status, replayStream);
        }

        // Lecture bornée pour les formats nécessitant une inspection complète (Office, PDF, XML, SVG, CSV)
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

        byte[] fullBytes = bufferMs.ToArray();
        bufferMs.Position = 0;

        FileValidationStatus fullStatus = InspectStreamSync(bufferMs, fullBytes.Length, definition, policy);
        return new StreamValidationResult(fullStatus, new PrefixedStream(fullBytes, fullBytes.Length, stream));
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

        bool needsFullBuffer = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv
            or InspectionKind.Json or InspectionKind.Pdf or InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx
            or InspectionKind.OfficePptx;

        int maxAllowedBytes = policy.MaxFileSize.HasValue
            ? (int)Math.Min(policy.MaxFileSize.Value.Bytes, int.MaxValue - 1)
            : 100 * 1_048_576;

        if (!needsFullBuffer)
        {
            int sampleTarget = definition.Signatures.Length == 0 ? PlainTextSampleSize : HeaderBufferSize;
            int toRead = Math.Min(sampleTarget, maxAllowedBytes);
            byte[] prefixBuffer = new byte[toRead];
            int read = await ReadExactAtMostAsync(stream, prefixBuffer, cancellationToken);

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
                    ? FileValidationStatus.Valid
                    : FileValidationStatus.InvalidSignature);

            return new StreamValidationResult(status, replayStream);
        }

        using var bufferMs = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int bytesRead;
            while ((bytesRead = await stream.ReadAsync(chunk, cancellationToken)) > 0)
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

        byte[] fullBytes = bufferMs.ToArray();
        bufferMs.Position = 0;

        FileValidationStatus fullStatus = await InspectStreamAsync(bufferMs, fullBytes.Length, definition, policy, cancellationToken);
        return new StreamValidationResult(fullStatus, new PrefixedStream(fullBytes, fullBytes.Length, stream));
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
            int bytesToRead = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv or InspectionKind.Json
                ? (int)fileLength // Scan complet pour bloquer les scripts/XXE/formules ou valider le JSON intégralement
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

        // Cas 2 : Formats binaires avec Magic Bytes
        Span<byte> headerBuffer = stackalloc byte[HeaderBufferSize];
        int headerRead = ReadExactAtMost(stream, headerBuffer);
        if (!MatchesAnySignature(headerBuffer[..headerRead], definition.Signatures))
            return FileValidationStatus.InvalidSignature;

        // Cas 3 : Inspection approfondie des conteneurs Office (DOCX, XLSX, PPTX)
        if (definition.Kind is InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx)
        {
            return ContainerInspector.ValidateOfficeContainer(
                stream,
                definition.Kind,
                policy.MaxArchiveEntries,
                policy.MaxArchiveUncompressedSize?.Bytes);
        }

        // Cas 4 : Vérification du trailer JPEG (FF D9)
        if (definition.Kind == InspectionKind.Jpeg && stream.CanSeek && fileLength >= 4)
        {
            int tailSize = (int)Math.Min(16, fileLength);
            stream.Position = fileLength - tailSize;
            Span<byte> tailBuffer = stackalloc byte[tailSize];
            int tailRead = ReadExactAtMost(stream, tailBuffer);
            return SecurityScanner.ValidateJpegTrailer(tailBuffer[..tailRead]);
        }

        // Cas 5 : Vérification structurelle (%%EOF) et anti-JS pour les PDF
        if (definition.Kind == InspectionKind.Pdf)
        {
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
            int bytesToRead = definition.Kind is InspectionKind.Xml or InspectionKind.Svg or InspectionKind.Csv or InspectionKind.Json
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

        byte[] headerRented = ArrayPool<byte>.Shared.Rent(HeaderBufferSize);
        try
        {
            int headerRead = await ReadExactAtMostAsync(stream, headerRented.AsMemory(0, HeaderBufferSize), cancellationToken);
            if (!MatchesAnySignature(headerRented.AsSpan(0, headerRead), definition.Signatures))
                return FileValidationStatus.InvalidSignature;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(headerRented);
        }

        if (definition.Kind is InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx)
        {
            return ContainerInspector.ValidateOfficeContainer(
                stream,
                definition.Kind,
                policy.MaxArchiveEntries,
                policy.MaxArchiveUncompressedSize?.Bytes);
        }

        // Cas 4 : Vérification du trailer JPEG (FF D9)
        if (definition.Kind == InspectionKind.Jpeg && stream.CanSeek && fileLength >= 4)
        {
            int tailSize = (int)Math.Min(16, fileLength);
            stream.Position = fileLength - tailSize;
            Span<byte> tailBuffer = stackalloc byte[tailSize];
            int tailRead = ReadExactAtMost(stream, tailBuffer);
            return SecurityScanner.ValidateJpegTrailer(tailBuffer[..tailRead]);
        }

        // Cas 5 : Vérification structurelle (%%EOF) et anti-JS pour les PDF
        if (definition.Kind == InspectionKind.Pdf)
        {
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
