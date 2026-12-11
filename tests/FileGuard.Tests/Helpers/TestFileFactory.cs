using System.IO.Compression;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace FileGuard.Tests.Helpers;

internal static class TestFileFactory
{
    public static IFormFile CreateFromBytes(string fileName, byte[] content, long initialPosition = 0)
    {
        var stream = new MemoryStream(content);
        if (initialPosition > 0 && initialPosition <= stream.Length)
            stream.Position = initialPosition;

        return new FormFile(stream, 0, content.Length, "file", fileName);
    }

    public static IFormFile CreateFromText(string fileName, string text, bool includeUtf8Bom = false)
    {
        byte[] textBytes = Encoding.UTF8.GetBytes(text);
        if (!includeUtf8Bom)
            return CreateFromBytes(fileName, textBytes);

        byte[] bom = [0xEF, 0xBB, 0xBF];
        byte[] combined = [.. bom, .. textBytes];
        return CreateFromBytes(fileName, combined);
    }

    public static IFormFile CreateValidPng(string fileName = "image.png", int extraPaddingBytes = 32)
    {
        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] content = [.. pngHeader, .. new byte[extraPaddingBytes]];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidWebp(string fileName = "image.webp")
    {
        // RIFF + 4 octets taille quelconque + WEBP
        byte[] header = [0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x01, 0x02];
        return CreateFromBytes(fileName, header);
    }

    public static IFormFile CreateZipArchive(
        string fileName,
        params (string EntryPath, byte[] Content)[] entries)
    {
        var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (path, data) in entries)
            {
                var entry = archive.CreateEntry(path, CompressionLevel.Optimal);
                using var entryStream = entry.Open();
                entryStream.Write(data);
            }
        }

        byte[] zipBytes = ms.ToArray();
        return CreateFromBytes(fileName, zipBytes);
    }

        public static IFormFile CreateValidMp3WithId3(string fileName = "track.mp3")
    {
        // "ID3" + version + padding
        byte[] content = [.. "ID3"u8, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01, 0x02];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidMp3RawFrame(string fileName = "raw.mp3")
    {
        // Frame MPEG-1 Layer 3 (FF FB)
        byte[] content = [0xFF, 0xFB, 0x90, 0x64, 0x00, 0x00, 0x00, 0x00];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidWav(string fileName = "sound.wav")
    {
        // RIFF + 4 octets taille quelconque + WAVE
        byte[] content = [0x52, 0x49, 0x46, 0x46, 0x88, 0x13, 0x00, 0x00, 0x57, 0x41, 0x56, 0x45, 0x66, 0x6D, 0x74, 0x20];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidOgg(string fileName = "voice.ogg")
    {
        byte[] content = [.. "OggS"u8, 0x00, 0x02, 0x00, 0x00];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidFlac(string fileName = "lossless.flac")
    {
        byte[] content = [.. "fLaC"u8, 0x00, 0x00, 0x00, 0x22];
        return CreateFromBytes(fileName, content);
    }

    public static IFormFile CreateValidM4a(string fileName = "podcast.m4a")
    {
        // 4 octets taille d'atome + "ftypM4A " à l'offset 4
        byte[] content = [0x00, 0x00, 0x00, 0x20, .. "ftypM4A "u8, 0x00, 0x00, 0x00, 0x00];
        return CreateFromBytes(fileName, content);
    }
}
