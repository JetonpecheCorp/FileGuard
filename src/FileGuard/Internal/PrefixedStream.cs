namespace FileGuard.Internal;

/// <summary>
/// Enveloppe un flux non-navigable en rejouant un tampon initial d'octets déjà consommés
/// avant de lire la suite du flux sous-jacent.
/// </summary>
internal sealed class PrefixedStream : Stream
{
    private readonly byte[] _prefix;
    private readonly int _prefixLength;
    private readonly Stream _innerStream;
    private int _prefixOffset;

    public PrefixedStream(byte[] prefix, int prefixLength, Stream innerStream)
    {
        _prefix = prefix;
        _prefixLength = prefixLength;
        _innerStream = innerStream;
    }

    public override bool CanRead => _innerStream.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
        => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
            return 0;

        int totalCopied = 0;

        if (_prefixOffset < _prefixLength)
        {
            int available = _prefixLength - _prefixOffset;
            int toCopy = Math.Min(available, buffer.Length);

            _prefix.AsSpan(_prefixOffset, toCopy).CopyTo(buffer);
            _prefixOffset += toCopy;
            totalCopied += toCopy;

            if (totalCopied == buffer.Length)
                return totalCopied;
        }

        int innerRead = _innerStream.Read(buffer[totalCopied..]);
        return totalCopied + innerRead;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
            return ValueTask.FromResult(0);

        if (_prefixOffset < _prefixLength)
        {
            int available = _prefixLength - _prefixOffset;
            int toCopy = Math.Min(available, buffer.Length);

            _prefix.AsMemory(_prefixOffset, toCopy).CopyTo(buffer);
            _prefixOffset += toCopy;

            if (toCopy == buffer.Length)
                return ValueTask.FromResult(toCopy);

            return ReadRemainderAsync(buffer, toCopy, cancellationToken);
        }

        return _innerStream.ReadAsync(buffer, cancellationToken);
    }

    private async ValueTask<int> ReadRemainderAsync(Memory<byte> buffer, int alreadyCopied, CancellationToken cancellationToken)
    {
        int innerRead = await _innerStream.ReadAsync(buffer[alreadyCopied..], cancellationToken);
        return alreadyCopied + innerRead;
    }

    public override void Flush() => _innerStream.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _innerStream.FlushAsync(cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _innerStream.Dispose();

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await _innerStream.DisposeAsync();
        await base.DisposeAsync();
    }
}
