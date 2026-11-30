using System;
using System.Collections.Generic;
using System.IO;
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
using System.Runtime.CompilerServices;
#endif
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
using System.Runtime.InteropServices;
#endif
#if NETCOREAPP1_0_OR_GREATER || NET45_OR_GREATER || NETSTANDARD1_0_OR_GREATER
using System.Threading;
using System.Threading.Tasks;
#endif

namespace Org.BouncyCastle.Utilities.IO
{
    /// <summary>
    /// Minimal adapter over a source of bytes (e.g. a <see cref="Stream"/> or a <see cref="BinaryReader"/>) for
    /// generic reading helpers. Implement on a struct so that the helpers can be JIT-specialized per source.
    /// </summary>
    internal interface IReadSource
    {
        /// <summary>
        /// Read up to <paramref name="count"/> bytes into <paramref name="buffer"/> at <paramref name="offset"/>,
        /// returning the number of bytes read, or zero at end of data. Same contract as
        /// <see cref="Stream.Read(byte[], int, int)"/>.
        /// </summary>
        int Read(byte[] buffer, int offset, int count);
    }

    /// <summary>Utility methods for working with streams.</summary>
    public static class Streams
    {
        private static readonly int MaxStackAlloc = Platform.Is64BitProcess ? 4096 : 1024;

        /// <summary>Gets the default buffer size.</summary>
        public static int DefaultBufferSize => MaxStackAlloc;

        /// <summary>Copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        public static void CopyTo(Stream source, Stream destination) => CopyTo(source, destination, DefaultBufferSize);

        /// <summary>Copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        /// <param name="bufferSize">The size of the buffer used for reading.</param>
        public static void CopyTo(Stream source, Stream destination, int bufferSize)
        {
            int bytesRead;
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<byte> buffer = bufferSize <= MaxStackAlloc
                ? stackalloc byte[bufferSize]
                : new byte[bufferSize];
            while ((bytesRead = source.Read(buffer)) != 0)
            {
                destination.Write(buffer[..bytesRead]);
            }
#else
            byte[] buffer = new byte[bufferSize];
            while ((bytesRead = source.Read(buffer, 0, buffer.Length)) != 0)
            {
                destination.Write(buffer, 0, bytesRead);
            }
#endif
        }

#if NETCOREAPP1_0_OR_GREATER || NET45_OR_GREATER || NETSTANDARD1_0_OR_GREATER
        /// <summary>Asynchronously copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        /// <returns>A task representing the copy operation.</returns>
        public static Task CopyToAsync(Stream source, Stream destination) =>
            CopyToAsync(source, destination, DefaultBufferSize);

        /// <summary>Asynchronously copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        /// <param name="bufferSize">The size of the copy buffer.</param>
        /// <returns>A task representing the copy operation.</returns>
        public static Task CopyToAsync(Stream source, Stream destination, int bufferSize) =>
            CopyToAsync(source, destination, bufferSize, CancellationToken.None);

        /// <summary>Asynchronously copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        /// <param name="cancellationToken">A token that can be used to cancel the operation.</param>
        /// <returns>A task representing the copy operation.</returns>
        public static Task CopyToAsync(Stream source, Stream destination, CancellationToken cancellationToken) =>
            CopyToAsync(source, destination, DefaultBufferSize, cancellationToken);

        /// <summary>Asynchronously copy all the data from one stream to another.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="destination">The stream to write to.</param>
        /// <param name="bufferSize">The size of the copy buffer.</param>
        /// <param name="cancellationToken">A token that can be used to cancel the operation.</param>
        /// <returns>A task representing the copy operation.</returns>
        public static async Task CopyToAsync(Stream source, Stream destination, int bufferSize,
            CancellationToken cancellationToken)
        {
            int bytesRead;
            byte[] buffer = new byte[bufferSize];
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            while ((bytesRead = await ReadAsync(source, new Memory<byte>(buffer), cancellationToken)
                .ConfigureAwait(false)) != 0)
            {
                await WriteAsync(destination, new ReadOnlyMemory<byte>(buffer, 0, bytesRead), cancellationToken)
                    .ConfigureAwait(false);
            }
#else
            while ((bytesRead = await source.ReadAsync(buffer, 0, buffer.Length, cancellationToken)
                .ConfigureAwait(false)) != 0)
            {
                await destination.WriteAsync(buffer, 0, bytesRead, cancellationToken).ConfigureAwait(false);
            }
#endif
        }
#endif

        /// <summary>Read a stream to its end, discarding the data.</summary>
        /// <param name="inStr">The stream to drain.</param>
        public static void Drain(Stream inStr) => Drain(inStr, DefaultBufferSize);

        /// <summary>Read a stream to its end, discarding the data.</summary>
        /// <param name="inStr">The stream to drain.</param>
        /// <param name="bufferSize">The size of the buffer used for reading.</param>
        public static void Drain(Stream inStr, int bufferSize) => CopyTo(inStr, Stream.Null, bufferSize);

        /// <summary>Write the full contents of inStr to the destination stream outStr.</summary>
        /// <param name="inStr">Source stream.</param>
        /// <param name="outStr">Destination stream.</param>
        /// <exception cref="IOException">In case of IO failure.</exception>
        public static void PipeAll(Stream inStr, Stream outStr) => PipeAll(inStr, outStr, DefaultBufferSize);

        /// <summary>Write the full contents of inStr to the destination stream outStr.</summary>
        /// <param name="inStr">Source stream.</param>
        /// <param name="outStr">Destination stream.</param>
        /// <param name="bufferSize">The size of temporary buffer to use.</param>
        /// <exception cref="IOException">In case of IO failure.</exception>
        public static void PipeAll(Stream inStr, Stream outStr, int bufferSize) => CopyTo(inStr, outStr, bufferSize);

        /// <summary>
        /// Pipe all bytes from <paramref name="inStr"/> to <paramref name="outStr"/>, throwing
        /// <see cref="StreamOverflowException"/> if <paramref name="inStr"/> holds more than <paramref name="limit"/>
        /// bytes.
        /// </summary>
        /// <param name="inStr">
        /// A <see cref="Stream"/>
        /// </param>
        /// <param name="limit">
        /// A <see cref="System.Int64"/>
        /// </param>
        /// <param name="outStr">
        /// A <see cref="Stream"/>
        /// </param>
        /// <returns>The number of bytes actually transferred, if not greater than <c>limit</c></returns>
        /// <exception cref="StreamOverflowException">
        /// <paramref name="inStr"/> holds more than <paramref name="limit"/> bytes; data up to the limit may already
        /// have been written to <paramref name="outStr"/>.
        /// </exception>
        /// <exception cref="IOException">An I/O error occurs.</exception>
        public static long PipeAllLimited(Stream inStr, long limit, Stream outStr) =>
            PipeAllLimited(inStr, limit, outStr, DefaultBufferSize);

        /// <summary>
        /// Pipe all bytes from <paramref name="inStr"/> to <paramref name="outStr"/>, throwing
        /// <see cref="StreamOverflowException"/> if <paramref name="inStr"/> holds more than <paramref name="limit"/>
        /// bytes.
        /// </summary>
        /// <param name="inStr"> A <see cref="Stream"/> </param>
        /// <param name="limit"> A <see cref="System.Int64"/> </param>
        /// <param name="outStr"> A <see cref="Stream"/> </param>
        /// <param name="bufferSize">The buffer size.</param>
        /// <returns>The number of bytes actually transferred, if not greater than <c>limit</c></returns>
        /// <exception cref="StreamOverflowException">
        /// <paramref name="inStr"/> holds more than <paramref name="limit"/> bytes; data up to the limit may already
        /// have been written to <paramref name="outStr"/>.
        /// </exception>
        /// <exception cref="IOException">An I/O error occurs.</exception>
        public static long PipeAllLimited(Stream inStr, long limit, Stream outStr, int bufferSize)
        {
            using (var limited = new LimitedInputStream(limit, inStr, leaveOpen: true))
            {
                CopyTo(limited, outStr, bufferSize);
                return limit - limited.CurrentLimit;
            }
        }

        /// <summary>Read a stream to its end and return the data.</summary>
        /// <param name="inStr">The stream to read.</param>
        /// <returns>The data read.</returns>
        public static byte[] ReadAll(Stream inStr) => ReadAll(inStr, DefaultBufferSize);

        /// <summary>Read a stream to its end and return the data.</summary>
        /// <param name="inStr">The stream to read.</param>
        /// <param name="bufferSize">The size of the buffer used for reading.</param>
        /// <returns>The data read.</returns>
        public static byte[] ReadAll(Stream inStr, int bufferSize)
        {
            MemoryStream buf = new MemoryStream();
            using (buf)
            {
                CopyTo(inStr, buf, bufferSize);
            }
            return buf.ToArray();
        }

        /// <summary>Read a stream to its end and return the data.</summary>
        /// <param name="inStr">The stream to read.</param>
        /// <returns>The data read.</returns>
        [Obsolete("Will be removed")]
        public static byte[] ReadAll(MemoryStream inStr) => inStr.ToArray();

        /// <summary>
        /// Read a stream to its end and return the data, failing if more than a limited amount is available.
        /// </summary>
        /// <param name="inStr">The stream to read.</param>
        /// <param name="limit">The maximum number of bytes to accept.</param>
        /// <returns>The data read.</returns>
        /// <exception cref="StreamOverflowException">
        /// The stream holds more than <paramref name="limit"/> bytes.
        /// </exception>
        public static byte[] ReadAllLimited(Stream inStr, int limit) => ReadAllLimited(inStr, limit, DefaultBufferSize);

        /// <summary>
        /// Read a stream to its end and return the data, failing if more than a limited amount is available.
        /// </summary>
        /// <param name="inStr">The stream to read.</param>
        /// <param name="limit">The maximum number of bytes to accept.</param>
        /// <param name="bufferSize">The size of the buffer used for reading.</param>
        /// <returns>The data read.</returns>
        /// <exception cref="StreamOverflowException">
        /// The stream holds more than <paramref name="limit"/> bytes.
        /// </exception>
        public static byte[] ReadAllLimited(Stream inStr, int limit, int bufferSize)
        {
            MemoryStream buf = new MemoryStream();
            using (buf)
            {
                PipeAllLimited(inStr, limit, buf, bufferSize);
            }
            return buf.ToArray();
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Asynchronously read bytes from a stream into a memory region.</summary>
        /// <param name="source">The stream to read from.</param>
        /// <param name="buffer">The region of memory to read into.</param>
        /// <param name="cancellationToken">A token that can be used to cancel the operation.</param>
        /// <returns>The number of bytes read, or zero if the end of the stream has been reached.</returns>
        public static ValueTask<int> ReadAsync(Stream source, Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> array))
            {
                return new ValueTask<int>(
                    source.ReadAsync(array.Array!, array.Offset, array.Count, cancellationToken));
            }

            byte[] sharedBuffer = new byte[buffer.Length];
            var readTask = source.ReadAsync(sharedBuffer, 0, buffer.Length, cancellationToken);
            return ReadAsyncCompletion(readTask, sharedBuffer, buffer);
        }

        /*
         * NOTE: The static members of ValueTask arrived in .NET 5, so are unavailable to .NET Standard targets. The
         * fallbacks are the expressions that ValueTask.CompletedTask and ValueTask.FromCanceled are defined as.
         */
        internal static ValueTask CompletedValueTask =>
#if NET5_0_OR_GREATER
            ValueTask.CompletedTask;
#else
            default;
#endif

        internal static ValueTask CanceledValueTask(CancellationToken cancellationToken) =>
#if NET5_0_OR_GREATER
            ValueTask.FromCanceled(cancellationToken);
#else
            new ValueTask(Task.FromCanceled(cancellationToken));
#endif

        internal static async ValueTask<int> ReadAsyncCompletion(Task<int> readTask, byte[] localBuffer,
            Memory<byte> localDestination)
        {
            try
            {
                int result = await readTask.ConfigureAwait(false);
                new ReadOnlySpan<byte>(localBuffer, 0, result).CopyTo(localDestination.Span);
                return result;
            }
            finally
            {
                Arrays.ZeroMemory(localBuffer);
            }
        }
#endif

        /// <summary>
        /// Read from a stream until the buffer (or the given range of it) is full or the end of the stream is reached.
        /// </summary>
        /// <param name="inStr">The stream to read from.</param>
        /// <param name="buf">The buffer to fill.</param>
        /// <returns>
        /// The number of bytes read, which is less than requested only if the end of the stream was reached.
        /// </returns>
        public static int ReadFully(Stream inStr, byte[] buf) => ReadFully(inStr, buf, 0, buf.Length);

        /// <summary>
        /// Read from a stream until the buffer (or the given range of it) is full or the end of the stream is reached.
        /// </summary>
        /// <param name="inStr">The stream to read from.</param>
        /// <param name="buf">The buffer to fill.</param>
        /// <param name="off">The offset into <paramref name="buf"/> at which to start writing.</param>
        /// <param name="len">The maximum number of bytes to read.</param>
        /// <returns>
        /// The number of bytes read, which is less than requested only if the end of the stream was reached.
        /// </returns>
        public static int ReadFully(Stream inStr, byte[] buf, int off, int len)
        {
            int totalRead = 0;
            while (totalRead < len)
            {
                int numRead = inStr.Read(buf, off + totalRead, len - totalRead);
                if (numRead < 1)
                    break;
                totalRead += numRead;
            }
            return totalRead;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Read from a stream until the buffer (or the given range of it) is full or the end of the stream is reached.
        /// </summary>
        /// <param name="inStr">The stream to read from.</param>
        /// <param name="buffer">The buffer to fill.</param>
        /// <returns>
        /// The number of bytes read, which is less than requested only if the end of the stream was reached.
        /// </returns>
        public static int ReadFully(Stream inStr, Span<byte> buffer)
        {
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int numRead = inStr.Read(buffer[totalRead..]);
                if (numRead < 1)
                    break;
                totalRead += numRead;
            }
            return totalRead;
        }

        /// <summary>
        /// Implement <see cref="Stream.Read(Span{byte})"/> for a stream whose real work happens in
        /// <see cref="Stream.Read(byte[], int, int)"/>, by reading into <paramref name="transferBuffer"/> and copying
        /// out, a block at a time.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Intended for <c>Read(Span)</c> overrides of our own stream classes, where the base implementation would
        /// otherwise fall back to a byte-at-a-time <see cref="Stream.ReadByte"/> loop. Because
        /// <paramref name="transferBuffer"/> is reused, it must only ever be filled by code we control: pass
        /// <c>this</c> as <paramref name="inStr"/>. Handing a reused buffer to a caller-supplied stream would let
        /// that stream retain it and observe later reads.
        /// </para>
        /// <para>
        /// Reading continues only while the stream keeps satisfying a block in full; the first short read ends it,
        /// that being the stream's signal that nothing more is ready. The result may therefore be short of
        /// <paramref name="buffer"/>, as the contract allows, but a stream with data to hand still fills it in one
        /// call. This never blocks for more than the byte-at-a-time base implementation would, which stops only when
        /// <paramref name="buffer"/> is full or the data ends.
        /// </para>
        /// </remarks>
        internal static int ReadSpanViaArray(Stream inStr, Span<byte> buffer, byte[] transferBuffer)
        {
            if (transferBuffer.Length < 1)
                throw new ArgumentException("must not be empty", nameof(transferBuffer));

            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int count = System.Math.Min(buffer.Length - totalRead, transferBuffer.Length);
                int numRead = inStr.Read(transferBuffer, 0, count);
                if (numRead < 1)
                    break;

                new ReadOnlySpan<byte>(transferBuffer, 0, numRead).CopyTo(buffer[totalRead..]);
                totalRead += numRead;

                if (numRead < count)
                    break;
            }
            return totalRead;
        }

        /// <summary>
        /// As <see cref="ReadSpanViaArray(Stream, Span{byte}, byte[])"/>, allocating a single-use transfer buffer of
        /// at most <see cref="DefaultBufferSize"/> bytes (which caps the block size, not the result). Prefer the
        /// overload taking a buffer when the caller can hold one for the lifetime of the stream.
        /// </summary>
        internal static int ReadSpanViaArray(Stream inStr, Span<byte> buffer)
        {
            int count = System.Math.Min(buffer.Length, DefaultBufferSize);
            if (count < 1)
                return 0;

            byte[] transferBuffer = new byte[count];
            try
            {
                return ReadSpanViaArray(inStr, buffer, transferBuffer);
            }
            finally
            {
                Arrays.ZeroMemory(transferBuffer);
            }
        }
#endif

        /// <summary>Best-effort query of the data remaining before the end of a seekable stream.</summary>
        /// <remarks>
        /// Fails (rather than clamping) unless the stream reports a non-negative length and position. A position
        /// beyond the end is a legal seek target and reports zero available.
        /// The result is only meaningful when nothing sits between the caller and the stream: a buffering reader
        /// (e.g. <see cref="BinaryReader"/> makes no promise about read-ahead) can leave the stream position past
        /// the caller's logical position, and such callers should rely on <see cref="TryGetLength"/> instead.
        /// </remarks>
        public static bool TryGetAvailable(Stream stream, out long available)
        {
            try
            {
                if (stream.CanSeek)
                {
                    long length = stream.Length, position = stream.Position;
                    if (length >= 0L && position >= 0L)
                    {
                        available = System.Math.Max(0L, length - position);
                        return true;
                    }
                }
            }
            catch (Exception)
            {
                // Ignore; this method is best-effort only
            }

            available = default;
            return false;
        }

        /// <summary>Best-effort query of the total length of a seekable stream.</summary>
        /// <remarks>Fails (rather than clamping) unless the stream reports a non-negative length.</remarks>
        public static bool TryGetLength(Stream stream, out long length)
        {
            try
            {
                if (stream.CanSeek)
                {
                    length = stream.Length;
                    if (length >= 0L)
                        return true;
                }
            }
            catch (Exception)
            {
                // Ignore; this method is best-effort only
            }

            length = default;
            return false;
        }

        /// <summary>
        /// Read exactly <paramref name="exactLength"/> bytes from <paramref name="stream"/>, allocated incrementally.
        /// </summary>
        /// <remarks>
        /// Lengths up to 128 KiB are allocated up front. Above that, the first quarter of the data is read into
        /// 64 KiB chunks and the full-length array is allocated only once that much has actually arrived, so a caller
        /// passing an untrusted (possibly hostile) length cannot drive an extremely large allocation from a short
        /// input: the bytes allocated never exceed five times the bytes delivered plus 128 KiB.
        /// </remarks>
        internal static bool TryReadExactIncremental(Stream stream, int exactLength, out byte[] bytes) =>
            TryReadExactIncremental(new StreamReadSource(stream), exactLength, out bytes);

        /// <summary>
        /// Read exactly <paramref name="exactLength"/> bytes from <paramref name="source"/>, allocated incrementally.
        /// </summary>
        /// <remarks>
        /// <typeparamref name="TSource"/> is constrained to a struct so that the JIT specializes this method per
        /// adapter and the <see cref="IReadSource.Read"/> calls are direct rather than interface dispatch.
        /// </remarks>
        internal static bool TryReadExactIncremental<TSource>(TSource source, int exactLength, out byte[] bytes)
            where TSource : struct, IReadSource
        {
            return TryReadExactIncremental(source, exactLength, DefaultRopeShift, out bytes);
        }

        /// <summary>
        /// Chunk size for the incremental reader: 64 KiB, comfortably under the 85,000-byte large object heap
        /// threshold, and a power of two.
        /// </summary>
        private const int RopeChunkSize = 1 << 16;

        /// <summary>
        /// Default safety fraction for the incremental reader, as a shift: a quarter of the data must arrive before
        /// the full-length allocation, which bounds the bytes allocated at five times the bytes delivered.
        /// </summary>
        private const int DefaultRopeShift = 2;

        /// <summary>
        /// Read exactly <paramref name="exactLength"/> bytes from <paramref name="source"/>: the first
        /// <c>exactLength >> ropeShift</c> bytes as a rope of <see cref="RopeChunkSize"/> chunks, then allocate the
        /// result, copy the chunks into it and read the remainder directly into it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Lengths up to two chunks are allocated up front and read directly. Above that, the full allocation happens
        /// only after 1/2^<paramref name="ropeShift"/> of the claimed data has arrived, and each chunk is allocated
        /// just ahead of its own fill, so at any point the bytes allocated are at most
        /// (2^<paramref name="ropeShift"/> + 1) times the bytes delivered plus 2 * <see cref="RopeChunkSize"/>. The
        /// only intermediate arrays are small-object-heap chunks, so a read leaves no large object heap garbage.
        /// Memory traffic above the cutoff is 3N + 3N/2^ropeShift (3N below it), less than a geometrically grown
        /// single buffer with the same bound.
        /// </para>
        /// <para>
        /// Chunks are fresh zeroed arrays that are never reused, and the result is zeroed rather than uninitialized:
        /// the source is handed a reference to each of them, so neither pooling nor uninitialized allocation would
        /// be hygienic.
        /// </para>
        /// </remarks>
        private static bool TryReadExactIncremental<TSource>(TSource source, int exactLength, int ropeShift,
            out byte[] bytes)
            where TSource : struct, IReadSource
        {
            ValidateExactLength(exactLength);
            if (ropeShift < 0 || ropeShift > 30)
                throw new ArgumentOutOfRangeException(nameof(ropeShift));

            // Small lengths are read directly: the up-front allocation is bounded by the cutoff, and a rope phase
            // would cost an extra allocation and copy to defer at most that much.
            if (exactLength <= 2 * RopeChunkSize)
                return TryReadExactDirect(source, exactLength, out bytes);

            int threshold = exactLength >> ropeShift;
            var chunks = new List<byte[]>();
            int received = 0;
            while (received < threshold)
            {
                // The last rope chunk is capped so that the rope phase ends exactly at the threshold; the total
                // allocation is then (1 + 1/2^ropeShift) N for every length above the cutoff.
                int chunkSize = System.Math.Min(RopeChunkSize, threshold - received);
                byte[] chunk = new byte[chunkSize];
                if (!TryReadFully(source, chunk, 0, chunkSize))
                {
                    bytes = default;
                    return false;
                }

                chunks.Add(chunk);
                received += chunkSize;
            }

            // Zeroed, not uninitialized: the source is handed a reference to the whole array for the remainder.
            byte[] result = new byte[exactLength];

            // Copy the chunks in first, while they are still cache-warm and before the remainder read can stall.
            int pos = 0;
            foreach (byte[] chunk in chunks)
            {
                Array.Copy(chunk, 0, result, pos, chunk.Length);
                pos += chunk.Length;
            }

            if (!TryReadFully(source, result, received, exactLength - received))
            {
                bytes = default;
                return false;
            }

            bytes = result;
            return true;
        }

        private static void ValidateExactLength(int exactLength)
        {
            if (exactLength < 0)
                throw new ArgumentOutOfRangeException(nameof(exactLength), "cannot be negative");
            if (exactLength > Arrays.MaxLength)
                throw new ArgumentOutOfRangeException(nameof(exactLength), "exceeds maximum length for an array");
        }

        private static bool TryReadExactDirect<TSource>(TSource source, int exactLength, out byte[] bytes)
            where TSource : struct, IReadSource
        {
            byte[] result = new byte[exactLength];
            if (!TryReadFully(source, result, 0, exactLength))
            {
                bytes = default;
                return false;
            }

            bytes = result;
            return true;
        }

        private static bool TryReadFully<TSource>(TSource source, byte[] buffer, int offset, int count)
            where TSource : struct, IReadSource
        {
            while (count > 0)
            {
                int numRead = source.Read(buffer, offset, count);
                if (numRead < 1)
                    return false;

                offset += numRead;
                count -= numRead;
            }
            return true;
        }

        /// <summary>Validate the buffer arguments of a read or write operation.</summary>
        /// <param name="buffer">The buffer.</param>
        /// <param name="offset">The offset into the buffer.</param>
        /// <param name="count">The number of bytes.</param>
        /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="offset"/> or <paramref name="count"/> is out of range.
        /// </exception>
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
#endif
        public static void ValidateBufferArguments(byte[] buffer, int offset, int count)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));
            if (offset < 0)
                throw new ArgumentOutOfRangeException(nameof(offset));
            if ((uint)count > buffer.Length - offset)
                throw new ArgumentOutOfRangeException(nameof(count));
        }

        internal static void Write(Stream stream, byte[] buffer) => stream.Write(buffer, 0, buffer.Length);

#if NETCOREAPP1_0_OR_GREATER || NET45_OR_GREATER || NETSTANDARD1_0_OR_GREATER
        internal static async Task WriteAsyncCompletion(Task writeTask, byte[] localBuffer)
        {
            try
            {
                await writeTask.ConfigureAwait(false);
            }
            finally
            {
                Arrays.ZeroMemory(localBuffer);
            }
        }

        internal static Task WriteAsyncDirect(Stream destination, byte[] buffer, int offset, int count,
            CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
                return Task.FromCanceled(cancellationToken);

            destination.Write(buffer, offset, count);
            return Task.CompletedTask;
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Asynchronously write a region of memory to a stream.</summary>
        /// <param name="destination">The stream to write to.</param>
        /// <param name="buffer">The region of memory to write.</param>
        /// <param name="cancellationToken">A token that can be used to cancel the operation.</param>
        /// <returns>A task representing the write operation.</returns>
        public static ValueTask WriteAsync(Stream destination, ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> array))
            {
                return new ValueTask(
                    destination.WriteAsync(array.Array!, array.Offset, array.Count, cancellationToken));
            }

            byte[] sharedBuffer = buffer.ToArray();
            var writeTask = destination.WriteAsync(sharedBuffer, 0, buffer.Length, cancellationToken);
            return new ValueTask(WriteAsyncCompletion(writeTask, sharedBuffer));
        }

        internal static async ValueTask WriteAsyncCompletion(ValueTask writeTask, byte[] localBuffer)
        {
            try
            {
                await writeTask.ConfigureAwait(false);
            }
            finally
            {
                Arrays.ZeroMemory(localBuffer);
            }
        }

        internal static ValueTask WriteAsyncDirect(Stream destination, ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
                return CanceledValueTask(cancellationToken);

            destination.Write(buffer.Span);
            return CompletedValueTask;
        }

        /// <summary>
        /// Implement <see cref="Stream.Write(ReadOnlySpan{byte})"/> for a stream whose real work happens in
        /// <see cref="Stream.Write(byte[], int, int)"/>, by copying into <paramref name="transferBuffer"/> a block at
        /// a time. All of <paramref name="buffer"/> is written, as the contract requires.
        /// </summary>
        /// <remarks>
        /// Intended for <c>Write(ReadOnlySpan)</c> overrides of our own stream classes, where the base implementation
        /// would otherwise fall back to a byte-at-a-time <see cref="Stream.WriteByte"/> loop. Because
        /// <paramref name="transferBuffer"/> is reused, it must only ever be read by code we control: pass
        /// <c>this</c> as <paramref name="outStr"/>. Handing a reused buffer to a caller-supplied stream would let
        /// that stream retain it and observe later writes.
        /// </remarks>
        internal static void WriteSpanViaArray(Stream outStr, ReadOnlySpan<byte> buffer, byte[] transferBuffer)
        {
            // Guards against an infinite loop: a zero-length transfer buffer would consume nothing each pass.
            if (transferBuffer.Length < 1)
                throw new ArgumentException("must not be empty", nameof(transferBuffer));

            while (!buffer.IsEmpty)
            {
                int count = System.Math.Min(buffer.Length, transferBuffer.Length);
                buffer[..count].CopyTo(transferBuffer);
                outStr.Write(transferBuffer, 0, count);
                buffer = buffer[count..];
            }
        }

        /// <summary>
        /// As <see cref="WriteSpanViaArray(Stream, ReadOnlySpan{byte}, byte[])"/>, allocating a single-use transfer
        /// buffer of at most <see cref="DefaultBufferSize"/> bytes. Prefer the overload taking a buffer when the
        /// caller can hold one for the lifetime of the stream.
        /// </summary>
        internal static void WriteSpanViaArray(Stream outStr, ReadOnlySpan<byte> buffer)
        {
            int count = System.Math.Min(buffer.Length, DefaultBufferSize);
            if (count < 1)
                return;

            byte[] transferBuffer = new byte[count];
            try
            {
                WriteSpanViaArray(outStr, buffer, transferBuffer);
            }
            finally
            {
                Arrays.ZeroMemory(transferBuffer);
            }
        }
#endif

        /// <exception cref="IOException"></exception>
        public static int WriteBufTo(MemoryStream buf, byte[] output, int offset)
        {
#if NETCOREAPP2_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            if (buf.TryGetBuffer(out var buffer))
            {
                buffer.CopyTo(output, offset);
                return buffer.Count;
            }
#endif

            int size = Convert.ToInt32(buf.Length);
            using (var segment = new MemoryStream(output, offset, size))
            {
                buf.WriteTo(segment);
            }
            return size;
        }

        private readonly struct StreamReadSource
            : IReadSource
        {
            private readonly Stream m_stream;

            internal StreamReadSource(Stream stream)
            {
                m_stream = stream ?? throw new ArgumentNullException(nameof(stream));
            }

            public int Read(byte[] buffer, int offset, int count) => m_stream.Read(buffer, offset, count);
        }
    }
}
