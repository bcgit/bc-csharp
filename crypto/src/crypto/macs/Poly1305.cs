using System;
using System.Diagnostics;
#if NETCOREAPP3_0_OR_GREATER
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Macs
{

    /// <summary>
    /// Poly1305 message authentication code, designed by D. J. Bernstein.
    /// </summary>
    /// <remarks>
    /// Poly1305 computes a 128-bit (16 bytes) authenticator, using a 128 bit nonce and a 256 bit key
    /// consisting of a 128 bit key applied to an underlying cipher, and a 128 bit key (with 106
    /// effective key bits) used in the authenticator.
    ///
    /// The polynomial calculation in this implementation is adapted from the public domain <a
    /// href="https://github.com/floodyberry/poly1305-donna">poly1305-donna-unrolled</a> C implementation
    /// by Andrew M (@floodyberry). The x64 SIMD paths are adapted from the public-domain SIMD
    /// implementation by the same author, as vendored in BoringSSL's poly1305_vec.cc.
    /// </remarks>
    /// <seealso cref="Poly1305KeyGenerator"/>
    public class Poly1305
        : IMac
    {
        private const int BlockSize = 16;

        private readonly IBlockCipher cipher;

        // Initialised state

        /** Polynomial key */
        private uint r0, r1, r2, r3, r4;

        /** Precomputed 5 * r[1..4] */
        private uint s1, s2, s3, s4;

        /** Encrypted nonce */
        private uint k0, k1, k2, k3;

        // Accumulating state

        /** Current block of buffered input */
        private byte[] currentBlock = new byte[BlockSize];

        /** Current offset in input buffer */
        private int currentBlockOffset = 0;

        /** Polynomial accumulator */
        private uint h0, h1, h2, h3, h4;

#if NETCOREAPP3_0_OR_GREATER
        /** SIMD regime: two 26-bit-limb accumulator lanes, one lane per 64-bit element */
        private Vector128<ulong> simdH0, simdH1, simdH2, simdH3, simdH4;

        /** SIMD regime: combined accumulator, 3 x 44-bit limbs */
        private ulong simdHH0, simdHH1, simdHH2;

        /** SIMD regime: r^2 and r^4 as 26-bit limbs, at the q index used by MultiplyInto.
         *  Allocated lazily (with simdBuffer) only when the SIMD regime is used. */
        private uint[] simdP2, simdP4;

        /** SIMD regime: block buffer */
        private byte[] simdBuffer;

        /** SIMD regime: clamped r, 3 x 44-bit limbs */
        private ulong simdR0, simdR1, simdR2;

        /** SIMD regime: pad, 2 x 64 bits */
        private ulong simdPad0, simdPad1;

        private int simdLeftover;
        private bool simdStarted;

        /** Whether the SIMD regime is available. Folds to a compile-time constant, so the SIMD
         *  paths are dead-code-eliminated on non-SSE2 / big-endian platforms. */
        private static bool UseSimd
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian;
        }
#endif

        /**
         * Constructs a Poly1305 MAC, where the key passed to init() will be used directly.
         */
        public Poly1305()
        {
            this.cipher = null;
        }

        /**
         * Constructs a Poly1305 MAC, using a 128 bit block cipher.
         */
        public Poly1305(IBlockCipher cipher)
        {
            if (cipher.GetBlockSize() != BlockSize)
            {
                throw new ArgumentException("Poly1305 requires a 128 bit block cipher.");
            }
            this.cipher = cipher;
        }

        /// <summary>
        /// Initialises the Poly1305 MAC.
        /// </summary>
        /// <param name="parameters">a {@link ParametersWithIV} containing a 128 bit nonce and a {@link KeyParameter} with
        ///          a 256 bit key complying to the {@link Poly1305KeyGenerator Poly1305 key format}.</param>
        public void Init(ICipherParameters parameters)
        {
            byte[] nonce = null;

            if (cipher != null)
            {
                if (!(parameters is ParametersWithIV ivParams))
                    throw new ArgumentException("Poly1305 requires an IV when used with a block cipher.", nameof(parameters));

                nonce = ivParams.GetIV();
                parameters = ivParams.Parameters;
            }

            if (!(parameters is KeyParameter keyParameter))
                throw new ArgumentException("Poly1305 requires a key.");

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            SetKey(keyParameter.InternalKey, nonce);
#else
            SetKey(keyParameter.GetKey(), nonce);
#endif

            Reset();
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Initialises the raw Poly1305 MAC (no underlying cipher) with a 256 bit key, without
        /// allocating a <see cref="KeyParameter"/>.
        /// </summary>
        /// <param name="key">a 256 bit key complying to the Poly1305 key format.</param>
        public void Init(ReadOnlySpan<byte> key)
        {
            if (cipher != null)
                throw new InvalidOperationException("Poly1305 with a cipher requires an IV; use Init(ICipherParameters).");

            SetKey(key, nonce: null);

            Reset();
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private void SetKey(ReadOnlySpan<byte> key, byte[] nonce)
#else
        private void SetKey(byte[] key, byte[] nonce)
#endif
        {
            if (key.Length != 32)
                throw new ArgumentException("Poly1305 key must be 256 bits.");

            if (cipher != null && (nonce == null || nonce.Length != BlockSize))
                throw new ArgumentException("Poly1305 requires a 128 bit IV.");

            // Extract r portion of key (and "clamp" the values)
            uint t0 = Pack.LE_To_UInt32(key, 0);
            uint t1 = Pack.LE_To_UInt32(key, 4);
            uint t2 = Pack.LE_To_UInt32(key, 8);
            uint t3 = Pack.LE_To_UInt32(key, 12);

            // NOTE: The masks perform the key "clamping" implicitly
            r0 =   t0                      & 0x03FFFFFFU;
            r1 = ((t0 >> 26) | (t1 <<  6)) & 0x03FFFF03U;
            r2 = ((t1 >> 20) | (t2 << 12)) & 0x03FFC0FFU;
            r3 = ((t2 >> 14) | (t3 << 18)) & 0x03F03FFFU;
            r4 =  (t3 >>  8)               & 0x000FFFFFU;

            // Precompute multipliers
            s1 = r1 * 5;
            s2 = r2 * 5;
            s3 = r3 * 5;
            s4 = r4 * 5;

            if (cipher == null)
            {
                k0 = Pack.LE_To_UInt32(key, BlockSize + 0);
                k1 = Pack.LE_To_UInt32(key, BlockSize + 4);
                k2 = Pack.LE_To_UInt32(key, BlockSize + 8);
                k3 = Pack.LE_To_UInt32(key, BlockSize + 12);
            }
            else
            {
                // Compute encrypted nonce

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                Span<byte> kBytes = stackalloc byte[BlockSize];
                cipher.Init(true, new KeyParameter(key.Slice(BlockSize, BlockSize)));
                cipher.ProcessBlock(nonce, kBytes);
#else
                byte[] kBytes = new byte[BlockSize];
                cipher.Init(true, new KeyParameter(key, BlockSize, BlockSize));
                cipher.ProcessBlock(nonce, 0, kBytes, 0);
#endif

                k0 = Pack.LE_To_UInt32(kBytes, 0);
                k1 = Pack.LE_To_UInt32(kBytes, 4);
                k2 = Pack.LE_To_UInt32(kBytes, 8);
                k3 = Pack.LE_To_UInt32(kBytes, 12);
            }

#if NETCOREAPP3_0_OR_GREATER
            if (UseSimd && simdBuffer == null)
            {
                simdBuffer = new byte[64];
                simdP2 = new uint[9];
                simdP4 = new uint[9];
            }
#endif
        }

        /// <inheritdoc/>
        public string AlgorithmName
        {
            get { return cipher == null ? "Poly1305" : "Poly1305-" + cipher.AlgorithmName; }
        }

        /// <inheritdoc/>
        public int GetMacSize()
        {
            return BlockSize;
        }

        /// <inheritdoc/>
        public void Update(byte input)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (UseSimd)
            {
                SimdUpdate(input);
                return;
            }
#endif

            currentBlock[currentBlockOffset++] = input;
            if (currentBlockOffset == BlockSize)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                ProcessBlock(currentBlock);
#else
                ProcessBlock(currentBlock, 0);
#endif
                currentBlockOffset = 0;
            }
        }

        /// <inheritdoc/>
        public void BlockUpdate(byte[] input, int inOff, int len)
        {
            Check.DataLength(input, inOff, len, "input buffer too short");

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            BlockUpdate(input.AsSpan(inOff, len));
#else
            int available = BlockSize - currentBlockOffset;
            if (len < available)
            {
                Array.Copy(input, inOff, currentBlock, currentBlockOffset, len);
                currentBlockOffset += len;
                return;
            }

            int pos = 0;
            if (currentBlockOffset > 0)
            {
                Array.Copy(input, inOff, currentBlock, currentBlockOffset, available);
                pos = available;
                ProcessBlock(currentBlock, 0);
            }

            int remaining;
            while ((remaining = len - pos) >= BlockSize)
            {
                ProcessBlock(input, inOff + pos);
                pos += BlockSize;
            }

            Array.Copy(input, inOff + pos, currentBlock, 0, remaining);
            currentBlockOffset = remaining;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (UseSimd)
            {
                if (!simdStarted && simdLeftover + input.Length <= 64)
                {
                    input.CopyTo(simdBuffer.AsSpan(simdLeftover));
                    simdLeftover += input.Length;
                    return;
                }

                SimdBlockUpdate(input);
                return;
            }
#endif

            int available = BlockSize - currentBlockOffset;
            if (input.Length < available)
            {
                input.CopyTo(currentBlock.AsSpan(currentBlockOffset));
                currentBlockOffset += input.Length;
                return;
            }

            int pos = 0;
            if (currentBlockOffset > 0)
            {
                input[..available].CopyTo(currentBlock.AsSpan(currentBlockOffset));
                pos = available;
                ProcessBlock(currentBlock);
            }

            int remaining;
            while ((remaining = input.Length - pos) >= BlockSize)
            {
                ProcessBlockInner(input[pos..]);
                pos += BlockSize;
            }

            input[pos..].CopyTo(currentBlock);
            currentBlockOffset = remaining;
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        [MethodImpl(MethodImplOptions.NoInlining)]
        private void ProcessBlock(ReadOnlySpan<byte> block) => ProcessBlockInner(block);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void ProcessBlockInner(ReadOnlySpan<byte> block)
        {
            uint t0 = Pack.LE_To_UInt32(block);
            uint t1 = Pack.LE_To_UInt32(block[4..]);
            uint t2 = Pack.LE_To_UInt32(block[8..]);
            uint t3 = Pack.LE_To_UInt32(block[12..]);
#else
        private void ProcessBlock(byte[] buf, int off)
        {
            uint t0 = Pack.LE_To_UInt32(buf, off +  0);
            uint t1 = Pack.LE_To_UInt32(buf, off +  4);
            uint t2 = Pack.LE_To_UInt32(buf, off +  8);
            uint t3 = Pack.LE_To_UInt32(buf, off + 12);
#endif

            h0 +=   t0                      & 0x3ffffffU;
            h1 += ((t1 <<  6) | (t0 >> 26)) & 0x3ffffffU;
            h2 += ((t2 << 12) | (t1 >> 20)) & 0x3ffffffU;
            h3 += ((t3 << 18) | (t2 >> 14)) & 0x3ffffffU;
            h4 +=  ( 1 << 24) | (t3 >>  8);

            ulong tp0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
            ulong tp1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
            ulong tp2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
            ulong tp3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
            ulong tp4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;

            h0 = (uint)tp0 & 0x3ffffff; tp1 += (tp0 >> 26);
            h1 = (uint)tp1 & 0x3ffffff; tp2 += (tp1 >> 26);
            h2 = (uint)tp2 & 0x3ffffff; tp3 += (tp2 >> 26);
            h3 = (uint)tp3 & 0x3ffffff; tp4 += (tp3 >> 26);
            h4 = (uint)tp4 & 0x3ffffff;
            h0 += (uint)(tp4 >> 26) * 5;
            h1 += h0 >> 26; h0 &= 0x3ffffff;
        }

        /// <inheritdoc/>
        public int DoFinal(byte[] output, int outOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return DoFinal(output.AsSpan(outOff));
#else
            Check.OutputLength(output, outOff, BlockSize, "output buffer too short");

            if (currentBlockOffset > 0)
            {
                // Process padded block
                if (currentBlockOffset < BlockSize)
                {
                    currentBlock[currentBlockOffset++] = 1;
                    while (currentBlockOffset < BlockSize)
                    {
                        currentBlock[currentBlockOffset++] = 0;
                    }

                    h4 -= (1 << 24);
                }

                ProcessBlock(currentBlock, 0);
            }

            Debug.Assert(h4 >> 26 == 0);

            //h0 += (h4 >> 26) * 5U + 5U; h4 &= 0x3ffffff;
            h0 += 5U;
            h1 += h0 >> 26; h0 &= 0x3ffffff;
            h2 += h1 >> 26; h1 &= 0x3ffffff;
            h3 += h2 >> 26; h2 &= 0x3ffffff;
            h4 += h3 >> 26; h3 &= 0x3ffffff;

            long c = ((int)(h4 >> 26) - 1) * 5;
            c += (long)k0 + ((h0      ) | (h1 << 26));
            Pack.UInt32_To_LE((uint)c, output, outOff     ); c >>= 32;
            c += (long)k1 + ((h1 >>  6) | (h2 << 20));
            Pack.UInt32_To_LE((uint)c, output, outOff +  4); c >>= 32;
            c += (long)k2 + ((h2 >> 12) | (h3 << 14));
            Pack.UInt32_To_LE((uint)c, output, outOff +  8); c >>= 32;
            c += (long)k3 + ((h3 >> 18) | (h4 << 8));
            Pack.UInt32_To_LE((uint)c, output, outOff + 12);

            Reset();
            return BlockSize;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (UseSimd)
            {
                if (!simdStarted)
                    return DoFinalBlocks(output, simdBuffer, simdLeftover);

                return SimdDoFinal(output);
            }
#endif

            return DoFinalBlocks(output, currentBlock, currentBlockOffset);
        }

        private int DoFinalBlocks(Span<byte> output, Span<byte> buffer, int length)
        {
            Check.OutputLength(output, BlockSize, "output buffer too short.");

            while (length >= BlockSize)
            {
                ProcessBlockInner(buffer[..BlockSize]);
                buffer = buffer[BlockSize..];
                length -= BlockSize;
            }

            if (length > 0)
            {
                buffer[length] = 1;
                length++;
                while (length < BlockSize)
                {
                    buffer[length] = 0;
                    length++;
                }

                h4 -= (1 << 24);
                ProcessBlockInner(buffer[..BlockSize]);
            }

            Debug.Assert(h4 >> 26 == 0);

            //h0 += (h4 >> 26) * 5U + 5U; h4 &= 0x3ffffff;
            h0 += 5U;
            h1 += h0 >> 26; h0 &= 0x3ffffff;
            h2 += h1 >> 26; h1 &= 0x3ffffff;
            h3 += h2 >> 26; h2 &= 0x3ffffff;
            h4 += h3 >> 26; h3 &= 0x3ffffff;

            long c = ((int)(h4 >> 26) - 1) * 5;
            c += (long)k0 + ((h0) | (h1 << 26));
            Pack.UInt32_To_LE((uint)c, output); c >>= 32;
            c += (long)k1 + ((h1 >> 6) | (h2 << 20));
            Pack.UInt32_To_LE((uint)c, output[4..]); c >>= 32;
            c += (long)k2 + ((h2 >> 12) | (h3 << 14));
            Pack.UInt32_To_LE((uint)c, output[8..]); c >>= 32;
            c += (long)k3 + ((h3 >> 18) | (h4 << 8));
            Pack.UInt32_To_LE((uint)c, output[12..]);

            Reset();
            return BlockSize;
        }
#endif

        /// <inheritdoc/>
        public void Reset()
        {
            currentBlockOffset = 0;

            h0 = h1 = h2 = h3 = h4 = 0;

#if NETCOREAPP3_0_OR_GREATER
            simdLeftover = 0;
            simdStarted = false;
            simdHH0 = simdHH1 = simdHH2 = 0;
            simdH0 = simdH1 = simdH2 = simdH3 = simdH4 = Vector128<ulong>.Zero;
#endif
        }

#if NETCOREAPP3_0_OR_GREATER
        // The SIMD implementation below is derived from the public-domain poly1305-donna SIMD
        // implementation by Andrew Moon (floodyberry), as vendored in BoringSSL's
        // crypto/poly1305/poly1305_vec.cc, then reimplemented in C#.

        private static readonly Vector128<ulong> SimdMmask = Vector128.Create(0x3ffffffUL, 0x3ffffffUL);
        private static readonly Vector128<ulong> SimdHibit = Vector128.Create(1UL << 24, 1UL << 24);
        private static readonly Vector128<uint> SimdFive = Vector128.Create(5U, 0U, 5U, 0U);

        private void SimdUpdate(byte input)
        {
            if (!simdStarted)
            {
                if (simdLeftover == 64)
                {
                    SimdFirstBlock(simdBuffer);
                    simdStarted = true;
                    simdBuffer.AsSpan(32).CopyTo(simdBuffer.AsSpan(0, 32));
                    simdLeftover = 32;
                }
                else
                {
                    simdBuffer[simdLeftover++] = input;
                    return;
                }
            }

            simdBuffer[simdLeftover++] = input;

            if (simdLeftover == 64)
            {
                SimdBlocks(simdBuffer);
                simdLeftover = 0;
            }
        }

        private void SimdBlockUpdate(ReadOnlySpan<byte> input)
        {
            if (input.IsEmpty)
                return;

            if (!simdStarted)
            {
                // Messages of at most 64 bytes are finished by the scalar path; the SIMD paths start
                // once more than 64 bytes are in flight.
                if (simdLeftover == 0 && input.Length > 64)
                {
                    SimdFirstBlock(input);
                    input = input[32..];
                }
                else
                {
                    int want = System.Math.Min(64 - simdLeftover, input.Length);
                    input[..want].CopyTo(simdBuffer.AsSpan(simdLeftover));
                    input = input[want..];
                    simdLeftover += want;
                    if (simdLeftover < 64 || input.IsEmpty)
                        return;

                    SimdFirstBlock(simdBuffer);
                    simdBuffer.AsSpan(32).CopyTo(simdBuffer.AsSpan(0, 32));
                    simdLeftover = 32;
                }
                simdStarted = true;
            }

            if (simdLeftover > 0)
            {
                int want = System.Math.Min(64 - simdLeftover, input.Length);
                input[..want].CopyTo(simdBuffer.AsSpan(simdLeftover));
                input = input[want..];
                simdLeftover += want;
                if (simdLeftover < 64)
                    return;

                SimdBlocks(simdBuffer);
                simdLeftover = 0;
            }

            if (input.Length >= 64)
            {
                int want = input.Length & ~63;
                SimdBlocks(input[..want]);
                input = input[want..];
            }

            if (!input.IsEmpty)
            {
                input.CopyTo(simdBuffer.AsSpan(simdLeftover));
                simdLeftover += input.Length;
            }
        }

        private void SimdFirstBlock(ReadOnlySpan<byte> m)
        {
            // Derive the clamped r in 3 x 44-bit limbs (and the pad) from the 26-bit limbs SetKey
            // computed, so that messages which never start the SIMD paths pay nothing for them.
            simdR0 = r0 | ((ulong)(r1 & 0x3ffffU) << 26);
            simdR1 = (r1 >> 18) | ((ulong)r2 << 8) | ((ulong)(r3 & 0x3ffU) << 34);
            simdR2 = (r3 >> 10) | ((ulong)r4 << 16);
            simdPad0 = (ulong)k0 | ((ulong)k1 << 32);
            simdPad1 = (ulong)k2 | ((ulong)k3 << 32);

            ulong r20 = simdR0, r21 = simdR1, r22 = simdR2;
            uint[] p = simdP2;
            for (int i = 0; i < 2; i++)
            {
                ulong s22 = r22 * (5UL << 2);

                Mul64(r20, r20, out ulong d0lo, out ulong d0hi);
                Mul64(r21 * 2, s22, out ulong lo, out ulong hi);
                Add128(ref d0lo, ref d0hi, lo, hi);

                Mul64(r22, s22, out ulong d1lo, out ulong d1hi);
                Mul64(r20 * 2, r21, out lo, out hi);
                Add128(ref d1lo, ref d1hi, lo, hi);

                Mul64(r21, r21, out ulong d2lo, out ulong d2hi);
                Mul64(r22 * 2, r20, out lo, out hi);
                Add128(ref d2lo, ref d2hi, lo, hi);

                r20 = d0lo & 0xfffffffffffUL;
                ulong c = Shr128(d0lo, d0hi, 44);
                Add128(ref d1lo, ref d1hi, c, 0);
                r21 = d1lo & 0xfffffffffffUL;
                c = Shr128(d1lo, d1hi, 44);
                Add128(ref d2lo, ref d2hi, c, 0);
                r22 = d2lo & 0x3ffffffffffUL;
                c = Shr128(d2lo, d2hi, 42);
                // Reduce to 130 bits; r20 may then exceed 44 bits, so carry again, all the way up.
                r20 += c * 5;
                c = r20 >> 44;
                r20 &= 0xfffffffffffUL;
                r21 += c;
                c = r21 >> 44;
                r21 &= 0xfffffffffffUL;
                r22 += c;

                // r22 may now exceed 42 bits; reduce once more so that the limbs are tight, as the
                // conversion to 26-bit limbs below requires.
                c = r22 >> 42;
                r22 &= 0x3ffffffffffUL;
                r20 += c * 5;
                c = r20 >> 44;
                r20 &= 0xfffffffffffUL;
                r21 += c;
                // If c is non-zero here, r21 overflowed in the previous chain and so is small.
                Debug.Assert(r21 <= 0xfffffffffffUL);

                p[4] = (uint)(r20 & 0x3ffffff);
                p[5] = (uint)((r20 >> 26) | (r21 << 18)) & 0x3ffffff;
                p[6] = (uint)(r21 >> 8) & 0x3ffffff;
                p[7] = (uint)((r21 >> 34) | (r22 << 10)) & 0x3ffffff;
                p[8] = (uint)(r22 >> 16);
                p[0] = p[5] * 5;
                p[1] = p[6] * 5;
                p[2] = p[7] * 5;
                p[3] = p[8] * 5;

                p = simdP4;
            }

            LoadMessage(m, out var h0, out var h1, out var h2, out var h3, out var h4);
            SimdStoreH(h0, h1, h2, h3, h4);
        }

        private void SimdBlocks(ReadOnlySpan<byte> input)
        {
            SimdLoadH(out var h0, out var h1, out var h2, out var h3, out var h4);

            var a0 = LoadPower(simdP4, 0);
            var a1 = LoadPower(simdP4, 1);
            var a2 = LoadPower(simdP4, 2);
            var a3 = LoadPower(simdP4, 3);
            var a4 = LoadPower(simdP4, 4);
            var a5 = LoadPower(simdP4, 5);
            var a6 = LoadPower(simdP4, 6);
            var a7 = LoadPower(simdP4, 7);
            var a8 = LoadPower(simdP4, 8);
            var b0 = LoadPower(simdP2, 0);
            var b1 = LoadPower(simdP2, 1);
            var b2 = LoadPower(simdP2, 2);
            var b3 = LoadPower(simdP2, 3);
            var b4 = LoadPower(simdP2, 4);
            var b5 = LoadPower(simdP2, 5);
            var b6 = LoadPower(simdP2, 6);
            var b7 = LoadPower(simdP2, 7);
            var b8 = LoadPower(simdP2, 8);

            while (input.Length >= 64)
            {
                var t0 = Vector128<ulong>.Zero;
                var t1 = Vector128<ulong>.Zero;
                var t2 = Vector128<ulong>.Zero;
                var t3 = Vector128<ulong>.Zero;
                var t4 = Vector128<ulong>.Zero;

                MultiplyInto(ref t0, ref t1, ref t2, ref t3, ref t4, h0, h1, h2, h3, h4,
                    a0, a1, a2, a3, a4, a5, a6, a7, a8);

                LoadMessage(input, out var m0, out var m1, out var m2, out var m3, out var m4);
                MultiplyInto(ref t0, ref t1, ref t2, ref t3, ref t4, m0, m1, m2, m3, m4,
                    b0, b1, b2, b3, b4, b5, b6, b7, b8);

                LoadMessage(input[32..], out m0, out m1, out m2, out m3, out m4);
                t0 = Sse2.Add(t0, m0);
                t1 = Sse2.Add(t1, m1);
                t2 = Sse2.Add(t2, m2);
                t3 = Sse2.Add(t3, m3);
                t4 = Sse2.Add(t4, m4);

                Reduce(ref t0, ref t1, ref t2, ref t3, ref t4);

                h0 = t0;
                h1 = t1;
                h2 = t2;
                h3 = t3;
                h4 = t4;

                input = input[64..];
            }

            SimdStoreH(h0, h1, h2, h3, h4);
        }

        private int SimdCombine(ReadOnlySpan<byte> m)
        {
            SimdLoadH(out var h0, out var h1, out var h2, out var h3, out var h4);

            var b0 = LoadPower(simdP2, 0);
            var b1 = LoadPower(simdP2, 1);
            var b2 = LoadPower(simdP2, 2);
            var b3 = LoadPower(simdP2, 3);
            var b4 = LoadPower(simdP2, 4);
            var b5 = LoadPower(simdP2, 5);
            var b6 = LoadPower(simdP2, 6);
            var b7 = LoadPower(simdP2, 7);
            var b8 = LoadPower(simdP2, 8);

            int consumed = 0;
            if (m.Length >= 32)
            {
                var t0 = Vector128<ulong>.Zero;
                var t1 = Vector128<ulong>.Zero;
                var t2 = Vector128<ulong>.Zero;
                var t3 = Vector128<ulong>.Zero;
                var t4 = Vector128<ulong>.Zero;

                MultiplyInto(ref t0, ref t1, ref t2, ref t3, ref t4, h0, h1, h2, h3, h4,
                    b0, b1, b2, b3, b4, b5, b6, b7, b8);

                LoadMessage(m, out var m0, out var m1, out var m2, out var m3, out var m4);
                t0 = Sse2.Add(t0, m0);
                t1 = Sse2.Add(t1, m1);
                t2 = Sse2.Add(t2, m2);
                t3 = Sse2.Add(t3, m3);
                t4 = Sse2.Add(t4, m4);

                Reduce(ref t0, ref t1, ref t2, ref t3, ref t4);

                h0 = t0;
                h1 = t1;
                h2 = t2;
                h3 = t3;
                h4 = t4;
                consumed = 32;
            }

            // H *= [r^2, r]: lane 0 is multiplied by r^2, lane 1 by r, so both lanes end at the same
            // power and can be folded together.
            uint s0 = (uint)(simdR0 & 0x3ffffff);
            uint s1 = (uint)((simdR0 >> 26) | (simdR1 << 18)) & 0x3ffffff;
            uint s2 = (uint)(simdR1 >> 8) & 0x3ffffff;
            uint s3 = (uint)((simdR1 >> 34) | (simdR2 << 10)) & 0x3ffffff;
            uint s4 = (uint)(simdR2 >> 16);
            var c0 = Vector128.Create(simdP2[0], 0U, s1 * 5, 0U);
            var c1 = Vector128.Create(simdP2[1], 0U, s2 * 5, 0U);
            var c2 = Vector128.Create(simdP2[2], 0U, s3 * 5, 0U);
            var c3 = Vector128.Create(simdP2[3], 0U, s4 * 5, 0U);
            var c4 = Vector128.Create(simdP2[4], 0U, s0, 0U);
            var c5 = Vector128.Create(simdP2[5], 0U, s1, 0U);
            var c6 = Vector128.Create(simdP2[6], 0U, s2, 0U);
            var c7 = Vector128.Create(simdP2[7], 0U, s3, 0U);
            var c8 = Vector128.Create(simdP2[8], 0U, s4, 0U);

            var u0 = Vector128<ulong>.Zero;
            var u1 = Vector128<ulong>.Zero;
            var u2 = Vector128<ulong>.Zero;
            var u3 = Vector128<ulong>.Zero;
            var u4 = Vector128<ulong>.Zero;

            MultiplyInto(ref u0, ref u1, ref u2, ref u3, ref u4, h0, h1, h2, h3, h4,
                c0, c1, c2, c3, c4, c5, c6, c7, c8);
            Reduce(ref u0, ref u1, ref u2, ref u3, ref u4);

            ulong v0 = u0.AsUInt64().GetElement(0) + u0.AsUInt64().GetElement(1);
            ulong v1 = u1.AsUInt64().GetElement(0) + u1.AsUInt64().GetElement(1);
            ulong v2 = u2.AsUInt64().GetElement(0) + u2.AsUInt64().GetElement(1);
            ulong v3 = u3.AsUInt64().GetElement(0) + u3.AsUInt64().GetElement(1);
            ulong v4 = u4.AsUInt64().GetElement(0) + u4.AsUInt64().GetElement(1);
            ulong c = v0 >> 26;
            v0 &= 0x3ffffffUL;
            v1 += c; c = v1 >> 26; v1 &= 0x3ffffffUL;
            v2 += c; c = v2 >> 26; v2 &= 0x3ffffffUL;
            v3 += c; c = v3 >> 26; v3 &= 0x3ffffffUL;
            v4 += c; c = v4 >> 26; v4 &= 0x3ffffffUL;
            // Reduce the final carry into v0; v0 may then exceed 26 bits, so carry again, all the way up.
            v0 += c * 5; c = v0 >> 26; v0 &= 0x3ffffffUL;
            v1 += c; c = v1 >> 26; v1 &= 0x3ffffffUL;
            v2 += c; c = v2 >> 26; v2 &= 0x3ffffffUL;
            v3 += c; c = v3 >> 26; v3 &= 0x3ffffffUL;
            v4 += c; c = v4 >> 26; v4 &= 0x3ffffffUL;
            // If c is non-zero here, v0 overflowed above and so is small: this cannot overflow it again. The
            // limbs must be tight for the conversion to 44-bit limbs below.
            v0 += c * 5;
            Debug.Assert(v0 <= 0x3ffffffUL);

            simdHH0 = (v0 | (v1 << 26)) & 0xfffffffffffUL;
            simdHH1 = ((v1 >> 18) | (v2 << 8) | (v3 << 34)) & 0xfffffffffffUL;
            simdHH2 = ((v3 >> 10) | (v4 << 16)) & 0x3ffffffffffUL;

            return consumed;
        }

        private int SimdDoFinal(Span<byte> output)
        {
            Check.OutputLength(output, BlockSize, "output buffer too short.");

            var m = simdBuffer.AsSpan(0, simdLeftover);
            int consumed = SimdCombine(m);
            m = m[consumed..];

            ulong h0 = simdHH0, h1 = simdHH1, h2 = simdHH2;
            ulong r0 = simdR0, r1 = simdR1, r2 = simdR2;
            ulong s1 = r1 * (5UL << 2), s2 = r2 * (5UL << 2);

            while (m.Length >= 16)
            {
                ulong t0 = BinaryPrimitives.ReadUInt64LittleEndian(m);
                ulong t1 = BinaryPrimitives.ReadUInt64LittleEndian(m[8..]);
                h0 += t0 & 0xfffffffffffUL;
                h1 += ((t1 << 20) | (t0 >> 44)) & 0xfffffffffffUL;
                h2 += (t1 >> 24) | (1UL << 40);

                MulReduce(ref h0, ref h1, ref h2, r0, r1, r2, s1, s2);

                m = m[16..];
            }

            if (!m.IsEmpty)
            {
                Span<byte> block = stackalloc byte[16];
                m.CopyTo(block);
                block[m.Length] = 1;

                ulong t0 = BinaryPrimitives.ReadUInt64LittleEndian(block);
                ulong t1 = BinaryPrimitives.ReadUInt64LittleEndian(block[8..]);
                h0 += t0 & 0xfffffffffffUL;
                h1 += ((t1 << 20) | (t0 >> 44)) & 0xfffffffffffUL;
                h2 += t1 >> 24;

                MulReduce(ref h0, ref h1, ref h2, r0, r1, r2, s1, s2);
            }

            ulong c = h0 >> 44; h0 &= 0xfffffffffffUL; h1 += c;
            c = h1 >> 44; h1 &= 0xfffffffffffUL; h2 += c;
            c = h2 >> 42; h2 &= 0x3ffffffffffUL; h0 += c * 5;

            ulong g0 = h0 + 5; c = g0 >> 44; g0 &= 0xfffffffffffUL;
            ulong g1 = h1 + c; c = g1 >> 44; g1 &= 0xfffffffffffUL;
            ulong g2 = h2 + c - (1UL << 42);

            c = (g2 >> 63) - 1;
            ulong nc = ~c;
            h0 = (h0 & nc) | (g0 & c);
            h1 = (h1 & nc) | (g1 & c);
            h2 = (h2 & nc) | (g2 & c);

            ulong p0 = simdPad0, p1 = simdPad1;
            h0 += p0 & 0xfffffffffffUL;
            c = h0 >> 44; h0 &= 0xfffffffffffUL;
            h1 += (((p1 << 20) | (p0 >> 44)) & 0xfffffffffffUL) + c;
            c = h1 >> 44; h1 &= 0xfffffffffffUL;
            h2 += (p1 >> 24) + c;

            BinaryPrimitives.WriteUInt64LittleEndian(output, h0 | (h1 << 44));
            BinaryPrimitives.WriteUInt64LittleEndian(output[8..], (h1 >> 20) | (h2 << 24));

            Reset();
            return BlockSize;
        }

        private static void MulReduce(ref ulong h0, ref ulong h1, ref ulong h2,
            ulong r0, ulong r1, ulong r2, ulong s1, ulong s2)
        {
            Mul64(h0, r0, out ulong d0lo, out ulong d0hi);
            Mul64(h1, s2, out ulong lo, out ulong hi);
            Add128(ref d0lo, ref d0hi, lo, hi);
            Mul64(h2, s1, out lo, out hi);
            Add128(ref d0lo, ref d0hi, lo, hi);

            Mul64(h0, r1, out ulong d1lo, out ulong d1hi);
            Mul64(h1, r0, out lo, out hi);
            Add128(ref d1lo, ref d1hi, lo, hi);
            Mul64(h2, s2, out lo, out hi);
            Add128(ref d1lo, ref d1hi, lo, hi);

            Mul64(h0, r2, out ulong d2lo, out ulong d2hi);
            Mul64(h1, r1, out lo, out hi);
            Add128(ref d2lo, ref d2hi, lo, hi);
            Mul64(h2, r0, out lo, out hi);
            Add128(ref d2lo, ref d2hi, lo, hi);

            h0 = d0lo & 0xfffffffffffUL;
            ulong c = Shr128(d0lo, d0hi, 44);
            Add128(ref d1lo, ref d1hi, c, 0);
            h1 = d1lo & 0xfffffffffffUL;
            c = Shr128(d1lo, d1hi, 44);
            Add128(ref d2lo, ref d2hi, c, 0);
            h2 = d2lo & 0x3ffffffffffUL;
            c = Shr128(d2lo, d2hi, 42);
            h0 += c * 5;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void LoadMessage(ReadOnlySpan<byte> m, out Vector128<ulong> m0,
            out Vector128<ulong> m1, out Vector128<ulong> m2, out Vector128<ulong> m3,
            out Vector128<ulong> m4)
        {
            var t5 = Sse2.UnpackLow(
                Vector128.CreateScalar(BinaryPrimitives.ReadUInt64LittleEndian(m)),
                Vector128.CreateScalar(BinaryPrimitives.ReadUInt64LittleEndian(m[16..])));
            var t6 = Sse2.UnpackLow(
                Vector128.CreateScalar(BinaryPrimitives.ReadUInt64LittleEndian(m[8..])),
                Vector128.CreateScalar(BinaryPrimitives.ReadUInt64LittleEndian(m[24..])));

            m0 = Sse2.And(t5, SimdMmask);
            m1 = Sse2.And(Sse2.ShiftRightLogical(t5, 26), SimdMmask);
            t5 = Sse2.Or(Sse2.ShiftRightLogical(t5, 52), Sse2.ShiftLeftLogical(t6, 12));
            m2 = Sse2.And(t5, SimdMmask);
            m3 = Sse2.And(Sse2.ShiftRightLogical(t5, 26), SimdMmask);
            m4 = Sse2.Or(Sse2.ShiftRightLogical(t6, 40), SimdHibit);
        }

        // The powers are stored at index q, where q = 4 + j - i combines accumulator limb i into output
        // limb j: R[j-i] where that is non-negative, else 5*R[j-i+5].
        private static Vector128<uint> LoadPower(uint[] p, int q)
        {
            return Vector128.Create(p[q], 0U, p[q], 0U);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void MultiplyInto(ref Vector128<ulong> t0, ref Vector128<ulong> t1,
            ref Vector128<ulong> t2, ref Vector128<ulong> t3, ref Vector128<ulong> t4,
            Vector128<ulong> x0, Vector128<ulong> x1, Vector128<ulong> x2, Vector128<ulong> x3,
            Vector128<ulong> x4,
            Vector128<uint> q0, Vector128<uint> q1, Vector128<uint> q2, Vector128<uint> q3,
            Vector128<uint> q4, Vector128<uint> q5, Vector128<uint> q6, Vector128<uint> q7,
            Vector128<uint> q8)
        {
            t0 = Sse2.Add(t0, Sse2.Multiply(x0.AsUInt32(), q4));
            t1 = Sse2.Add(t1, Sse2.Multiply(x0.AsUInt32(), q5));
            t0 = Sse2.Add(t0, Sse2.Multiply(x1.AsUInt32(), q3));
            t1 = Sse2.Add(t1, Sse2.Multiply(x1.AsUInt32(), q4));
            t0 = Sse2.Add(t0, Sse2.Multiply(x2.AsUInt32(), q2));
            t1 = Sse2.Add(t1, Sse2.Multiply(x2.AsUInt32(), q3));
            t0 = Sse2.Add(t0, Sse2.Multiply(x3.AsUInt32(), q1));
            t1 = Sse2.Add(t1, Sse2.Multiply(x3.AsUInt32(), q2));
            t0 = Sse2.Add(t0, Sse2.Multiply(x4.AsUInt32(), q0));
            t1 = Sse2.Add(t1, Sse2.Multiply(x4.AsUInt32(), q1));

            t2 = Sse2.Add(t2, Sse2.Multiply(x0.AsUInt32(), q6));
            t3 = Sse2.Add(t3, Sse2.Multiply(x0.AsUInt32(), q7));
            t2 = Sse2.Add(t2, Sse2.Multiply(x1.AsUInt32(), q5));
            t3 = Sse2.Add(t3, Sse2.Multiply(x1.AsUInt32(), q6));
            t2 = Sse2.Add(t2, Sse2.Multiply(x2.AsUInt32(), q4));
            t3 = Sse2.Add(t3, Sse2.Multiply(x2.AsUInt32(), q5));
            t2 = Sse2.Add(t2, Sse2.Multiply(x3.AsUInt32(), q3));
            t3 = Sse2.Add(t3, Sse2.Multiply(x3.AsUInt32(), q4));
            t2 = Sse2.Add(t2, Sse2.Multiply(x4.AsUInt32(), q2));
            t3 = Sse2.Add(t3, Sse2.Multiply(x4.AsUInt32(), q3));

            t4 = Sse2.Add(t4, Sse2.Multiply(x0.AsUInt32(), q8));
            t4 = Sse2.Add(t4, Sse2.Multiply(x1.AsUInt32(), q7));
            t4 = Sse2.Add(t4, Sse2.Multiply(x2.AsUInt32(), q6));
            t4 = Sse2.Add(t4, Sse2.Multiply(x3.AsUInt32(), q5));
            t4 = Sse2.Add(t4, Sse2.Multiply(x4.AsUInt32(), q4));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Reduce(ref Vector128<ulong> t0, ref Vector128<ulong> t1,
            ref Vector128<ulong> t2, ref Vector128<ulong> t3, ref Vector128<ulong> t4)
        {
            var c1 = Sse2.ShiftRightLogical(t0, 26);
            var c2 = Sse2.ShiftRightLogical(t3, 26);
            t0 = Sse2.And(t0, SimdMmask);
            t3 = Sse2.And(t3, SimdMmask);
            t1 = Sse2.Add(t1, c1);
            t4 = Sse2.Add(t4, c2);
            c1 = Sse2.ShiftRightLogical(t1, 26);
            c2 = Sse2.ShiftRightLogical(t4, 26);
            t1 = Sse2.And(t1, SimdMmask);
            t4 = Sse2.And(t4, SimdMmask);
            t2 = Sse2.Add(t2, c1);
            t0 = Sse2.Add(t0, Sse2.Multiply(c2.AsUInt32(), SimdFive));
            c1 = Sse2.ShiftRightLogical(t2, 26);
            c2 = Sse2.ShiftRightLogical(t0, 26);
            t2 = Sse2.And(t2, SimdMmask);
            t0 = Sse2.And(t0, SimdMmask);
            t3 = Sse2.Add(t3, c1);
            t1 = Sse2.Add(t1, c2);
            c1 = Sse2.ShiftRightLogical(t3, 26);
            t3 = Sse2.And(t3, SimdMmask);
            t4 = Sse2.Add(t4, c1);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void SimdLoadH(out Vector128<ulong> h0, out Vector128<ulong> h1, out Vector128<ulong> h2,
            out Vector128<ulong> h3, out Vector128<ulong> h4)
        {
            h0 = simdH0;
            h1 = simdH1;
            h2 = simdH2;
            h3 = simdH3;
            h4 = simdH4;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void SimdStoreH(Vector128<ulong> h0, Vector128<ulong> h1, Vector128<ulong> h2,
            Vector128<ulong> h3, Vector128<ulong> h4)
        {
            simdH0 = h0;
            simdH1 = h1;
            simdH2 = h2;
            simdH3 = h3;
            simdH4 = h4;
        }

        private static void Mul64(ulong a, ulong b, out ulong lo, out ulong hi)
        {
            ulong al = a & 0xffffffffUL, ah = a >> 32;
            ulong bl = b & 0xffffffffUL, bh = b >> 32;
            ulong ll = al * bl;
            ulong lh = al * bh;
            ulong hl = ah * bl;
            ulong hh = ah * bh;
            ulong carry = (ll >> 32) + (lh & 0xffffffffUL) + (hl & 0xffffffffUL);
            lo = (ll & 0xffffffffUL) | (carry << 32);
            hi = hh + (lh >> 32) + (hl >> 32) + (carry >> 32);
        }

        private static void Add128(ref ulong lo, ref ulong hi, ulong addLo, ulong addHi)
        {
            // Branchless carry
            ulong sum = lo + addLo;
            ulong carry = ((lo & addLo) | ((lo | addLo) & ~sum)) >> 63;
            lo = sum;
            hi += addHi + carry;
        }

        private static ulong Shr128(ulong lo, ulong hi, int shift) => (hi << (64 - shift)) | (lo >> shift);
#endif
    }
}
