using System;
using System.Diagnostics;
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
using System.Runtime.CompilerServices;
#endif
#if NETCOREAPP3_0_OR_GREATER
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    /// <summary>
    /// Implementation of Daniel J. Bernstein's ChaCha stream cipher.
    /// </summary>
    // TODO[api] Make sealed, and don't derive from Salsa20Engine (its 2^70 limit doesn't fit a 32-bit block counter);
    // own a single exact counter limit, so the SIMD paths and ChaCha20Poly1305 needn't duplicate it
    public class ChaCha7539Engine
        : Salsa20Engine
    {
        // Set once the block for counter 0xFFFFFFFF (the last one RFC 8439 allows) has been generated, and cleared only
        // by ResetCounter (via Init, Reset and DoFinal). While set, no further keystream block is produced: the counter
        // has wrapped to 0, so another block would repeat earlier keystream.
        private bool m_counterExhausted;

        /// <summary>
        /// Creates a 20 rounds ChaCha engine.
        /// </summary>
        public ChaCha7539Engine()
            : base()
        {
        }

        /// <inheritdoc/>
        public override string AlgorithmName => "ChaCha7539";

        /// <inheritdoc/>
        protected override int NonceSize => 12;

        /// <inheritdoc/>
        protected override void AdvanceCounter()
        {
            // The counter is advanced as soon as a block's keystream is generated, before that keystream is used, so
            // wrapping here only means no further block may be generated. Refusing here once the counter is exhausted
            // covers every path through AdvanceCounter (ProcessBytes, ReturnByte, DoFinal, ImplProcessBlock), even for
            // a subclass that overrides GenerateKeyStream. GenerateKeyStream and ProcessBlock also test the flag, and
            // ProcessBytes, ProcessBlocks and DoFinal compare their length with what is left before writing anything.
            CheckCounterNotExhausted();

            if (++engineState[12] == 0)
            {
                m_counterExhausted = true;
            }
        }

        /// <inheritdoc/>
        protected override void ResetCounter()
        {
            engineState[12] = 0;
            m_counterExhausted = false;
        }

        /// <inheritdoc/>
        protected override void SetKey(byte[] keyBytes, byte[] ivBytes)
        {
            if (keyBytes != null)
            {
                if (keyBytes.Length != 32)
                    throw new ArgumentException(AlgorithmName + " requires 256 bit key");

                PackTauOrSigma(32, engineState);

                // Key
                Pack.LE_To_UInt32(keyBytes, 0, engineState, 4, 8);
            }

            // IV
            Pack.LE_To_UInt32(ivBytes, 0, engineState, 13, 3);
        }

        /// <inheritdoc/>
        protected override void GenerateKeyStream(byte[] output)
        {
            CheckCounterNotExhausted();
            ChaChaEngine.ChaChaCore(rounds, engineState, output);
        }

        private void CheckCounterNotExhausted()
        {
            if (m_counterExhausted)
                throw new InvalidOperationException("attempt to increase counter past 2^32.");
        }

        /// <summary>The number of keystream blocks that can still be generated.</summary>
        private ulong RemainingBlocks => m_counterExhausted ? 0UL : (1UL << 32) - engineState[12];

        /// <summary>
        /// The number of keystream bytes that can still be used: the rest of the current block, then the blocks that
        /// can still be generated.
        /// </summary>
        private ulong RemainingBytes => RemainingBlocks * 64UL + (uint)((64 - index) & 63);

        /// <inheritdoc/>
        public override void ProcessBytes(byte[] inBytes, int inOff, int len, byte[] outBytes, int outOff)
        {
            CheckKeyStreamAvailable(len);
            base.ProcessBytes(inBytes, inOff, len, outBytes, outOff);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public override void ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            CheckKeyStreamAvailable(input.Length);

            if (input.Length >= 64)
            {
                if (!initialised)
                    throw new InvalidOperationException(AlgorithmName + " not initialised");
                Check.OutputLength(output, input.Length, "output buffer too short");

                if (index != 0)
                {
                    int partial = 64 - index;
                    base.ProcessBytes(input[..partial], output[..partial]);
                    input = input[partial..];
                    output = output[partial..];
                }

                int processed = ProcessBlocks(input, output);
                input = input[processed..];
                output = output[processed..];

                if (input.IsEmpty)
                    return;
            }

            base.ProcessBytes(input, output);
        }
#endif

        // Refuse before any output is written, rather than part-way through, so that a caller (in-place buffers in
        // particular) isn't left with a partly processed buffer.
        private void CheckKeyStreamAvailable(int len)
        {
            if (len > 0 && (ulong)len > RemainingBytes)
                throw new InvalidOperationException("attempt to increase counter past 2^32.");
        }

        internal void DoFinal(byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");
            if (index != 0)
                throw new InvalidOperationException(AlgorithmName + " not in block-aligned state");

            Check.DataLength(inBuf, inOff, inLen, "input buffer too short");
            Check.OutputLength(outBuf, outOff, inLen, "output buffer too short");

            // ProcessBlocks checks only the full blocks; refuse here, before anything is written, if the trailing
            // partial block won't fit either.
            if (inLen > 0 && (ulong)inLen > RemainingBytes)
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            int processed = ProcessBlocks(inBuf.AsSpan(inOff, inLen), outBuf.AsSpan(outOff));
#else
            int processed = ProcessBlocks(inBuf, inOff, inLen, outBuf, outOff);
#endif
            inOff += processed;
            inLen -= processed;
            outOff += processed;

            if (inLen > 0)
            {
                GenerateKeyStream(keyStream);
                AdvanceCounter();
                Bytes.Xor(inLen, inBuf, inOff, keyStream, 0, outBuf, outOff);
            }

            ResetCounter();

            // TODO Prevent re-use if encrypting
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        internal void ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");
            if (m_counterExhausted)
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");
            if (LimitExceeded(64U))
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");

            Debug.Assert(index == 0);

            ImplProcessBlock(input, output);
        }

        /// <summary>Process all complete blocks of the input.</summary>
        /// <returns>The number of bytes processed (a multiple of the block size).</returns>
        internal int ProcessBlocks(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            int len = input.Length & -64;
            if (((uint)len >> 6) > RemainingBlocks)
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");
            if (LimitExceeded((uint)len))
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");

            Debug.Assert(index == 0);

#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled)
            {
                while (input.Length >= 512)
                {
                    ImplProcessBlocks8_X86_Avx2(rounds, engineState, input, output);
                    input = input[512..];
                    output = output[512..];
                }
            }
#endif

            while (input.Length >= 128)
            {
                ImplProcessBlocks2(input, output);
                input = input[128..];
                output = output[128..];
            }

            if (input.Length >= 64)
            {
                ImplProcessBlock(input, output);
            }

            // The SIMD paths advance engineState[12] directly, bypassing AdvanceCounter. The check above allows the
            // counter to reach 2^32 only on the last block, so ending at 0 after processing anything means it wrapped.
            if (len > 0 && engineState[12] == 0)
            {
                m_counterExhausted = true;
            }

            return len;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void ImplProcessBlocks2(ReadOnlySpan<byte> input, Span<byte> output)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled)
            {
                ImplProcessBlocks2_X86_Avx2(rounds, engineState, input, output);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled)
            {
                ImplProcessBlocks2_X86_Sse2(rounds, engineState, input, output);
                return;
            }
#endif

            {
                ImplProcessBlock(input, output);
                ImplProcessBlock(input[64..], output[64..]);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void ImplProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ChaChaEngine.ChaChaCore(rounds, engineState, keyStream);
            AdvanceCounter();
            Bytes.Xor(64, input, keyStream, output);
        }
#else
        internal void ProcessBlock(byte[] inBytes, int inOff, byte[] outBytes, int outOff)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");
            if (m_counterExhausted)
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");
            if (LimitExceeded(64U))
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");

            Debug.Assert(index == 0);

            ImplProcessBlock(inBytes, inOff, outBytes, outOff);
        }

        /// <summary>Process all complete blocks of the input.</summary>
        /// <returns>The number of bytes processed (a multiple of the block size).</returns>
        internal int ProcessBlocks(byte[] inBytes, int inOff, int len, byte[] outBytes, int outOff)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            len &= -64;
            if (((uint)len >> 6) > RemainingBlocks)
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");
            if (LimitExceeded((uint)len))
                throw new MaxBytesExceededException("2^38 byte limit per IV would be exceeded; Change IV");

            Debug.Assert(index == 0);

            for (int pos = 0; pos < len; pos += 64)
            {
                ImplProcessBlock(inBytes, inOff + pos, outBytes, outOff + pos);
            }

            return len;
        }

#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
#endif
        private void ImplProcessBlock(byte[] inBuf, int inOff, byte[] outBuf, int outOff)
        {
            ChaChaEngine.ChaChaCore(rounds, engineState, keyStream);
            AdvanceCounter();
            Bytes.Xor(64, inBuf, inOff, keyStream, 0, outBuf, outOff);
        }
#endif

#if NETCOREAPP3_0_OR_GREATER
        // PSHUFB masks for rotate-left-16 and rotate-left-8 on each uint32 lane.
        // rot16: bytes [b0 b1 b2 b3] -> [b2 b3 b0 b1]; rot8: -> [b3 b0 b1 b2].
        private static readonly Vector128<byte> Rot16Mask128 = Vector128.Create(
            (byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        private static readonly Vector128<byte> Rot8Mask128 = Vector128.Create(
            (byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
        // AVX2 VPSHUFB operates per 128-bit lane, so the 256-bit mask is the 128-bit one duplicated.
        private static readonly Vector256<byte> Rot16Mask256 = Vector256.Create(Rot16Mask128, Rot16Mask128);
        private static readonly Vector256<byte> Rot8Mask256 = Vector256.Create(Rot8Mask128, Rot8Mask128);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<uint> Sse2_Rot16(Vector128<uint> v)
        {
            return Org.BouncyCastle.Runtime.Intrinsics.X86.Ssse3.IsEnabled
                ? Ssse3.Shuffle(v.AsByte(), Rot16Mask128).AsUInt32()
                : Sse2.Xor(Sse2.ShiftLeftLogical(v, 16), Sse2.ShiftRightLogical(v, 16));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<uint> Sse2_Rot8(Vector128<uint> v)
        {
            return Org.BouncyCastle.Runtime.Intrinsics.X86.Ssse3.IsEnabled
                ? Ssse3.Shuffle(v.AsByte(), Rot8Mask128).AsUInt32()
                : Sse2.Xor(Sse2.ShiftLeftLogical(v, 8), Sse2.ShiftRightLogical(v, 24));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<uint> Avx2_Rot16(Vector256<uint> v)
        {
            return Avx2.Shuffle(v.AsByte(), Rot16Mask256).AsUInt32();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<uint> Avx2_Rot8(Vector256<uint> v)
        {
            return Avx2.Shuffle(v.AsByte(), Rot8Mask256).AsUInt32();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ImplProcessBlocks2_X86_Avx2(int rounds, uint[] state, ReadOnlySpan<byte> input,
            Span<byte> output)
        {
            if (!Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled)
                throw new PlatformNotSupportedException();

            Debug.Assert(rounds % 2 == 0);
            Debug.Assert(state.Length >= 16);
            Debug.Assert(input.Length >= 128);
            Debug.Assert(output.Length >= 128);

            var t0 = Load128_UInt32(state.AsSpan());
            var t1 = Load128_UInt32(state.AsSpan(4));
            var t2 = Load128_UInt32(state.AsSpan(8));
            var t3 = Load128_UInt32(state.AsSpan(12));
            state[12] += 2;

            var x0 = Vector256.Create(t0, t0);
            var x1 = Vector256.Create(t1, t1);
            var x2 = Vector256.Create(t2, t2);
            var x3 = Vector256.Create(t3, Sse2.Add(t3, Vector128.Create(1U, 0U, 0U, 0U)));

            var v0 = x0;
            var v1 = x1;
            var v2 = x2;
            var v3 = x3;

            for (int i = rounds; i > 0; i -= 2)
            {
                v0 = Avx2.Add(v0, v1);
                v3 = Avx2.Xor(v3, v0);
                v3 = Avx2_Rot16(v3);
                v2 = Avx2.Add(v2, v3);
                v1 = Avx2.Xor(v1, v2);
                v1 = Avx2.Xor(Avx2.ShiftLeftLogical(v1, 12), Avx2.ShiftRightLogical(v1, 20));
                v0 = Avx2.Add(v0, v1);
                v3 = Avx2.Xor(v3, v0);
                v3 = Avx2_Rot8(v3);
                v2 = Avx2.Add(v2, v3);
                v1 = Avx2.Xor(v1, v2);
                v1 = Avx2.Xor(Avx2.ShiftLeftLogical(v1, 7), Avx2.ShiftRightLogical(v1, 25));

                v1 = Avx2.Shuffle(v1, 0x39);
                v2 = Avx2.Shuffle(v2, 0x4E);
                v3 = Avx2.Shuffle(v3, 0x93);

                v0 = Avx2.Add(v0, v1);
                v3 = Avx2.Xor(v3, v0);
                v3 = Avx2_Rot16(v3);
                v2 = Avx2.Add(v2, v3);
                v1 = Avx2.Xor(v1, v2);
                v1 = Avx2.Xor(Avx2.ShiftLeftLogical(v1, 12), Avx2.ShiftRightLogical(v1, 20));
                v0 = Avx2.Add(v0, v1);
                v3 = Avx2.Xor(v3, v0);
                v3 = Avx2_Rot8(v3);
                v2 = Avx2.Add(v2, v3);
                v1 = Avx2.Xor(v1, v2);
                v1 = Avx2.Xor(Avx2.ShiftLeftLogical(v1, 7), Avx2.ShiftRightLogical(v1, 25));

                v1 = Avx2.Shuffle(v1, 0x93);
                v2 = Avx2.Shuffle(v2, 0x4E);
                v3 = Avx2.Shuffle(v3, 0x39);
            }

            v0 = Avx2.Add(v0, x0);
            v1 = Avx2.Add(v1, x1);
            v2 = Avx2.Add(v2, x2);
            v3 = Avx2.Add(v3, x3);

            StoreBlocks2_Avx2(v0, v1, v2, v3, input, output);
        }

        // License from the AVX2 kernels by Dolbeau for ChaCha20 in libsodium at
        // https://github.com/jedisct1/libsodium (the 8-block kernel below was derived from
        // them, then reimplemented in C# to match the existing 2-block paths):
        //
        // ISC License
        //
        // Copyright (c) 2013-2026
        // Frank Denis <j at pureftpd dot org>
        //
        // Permission to use, copy, modify, and/or distribute this software for any
        // purpose with or without fee is hereby granted, provided that the above
        // copyright notice and this permission notice appear in all copies.
        //
        // THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
        // WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
        // MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
        // ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
        // WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
        // ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR
        // IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ImplProcessBlocks8_X86_Avx2(int rounds, uint[] state, ReadOnlySpan<byte> input,
            Span<byte> output)
        {
            if (!Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled)
                throw new PlatformNotSupportedException();

            Debug.Assert(rounds % 2 == 0);
            Debug.Assert(state.Length >= 16);
            Debug.Assert(input.Length >= 512);
            Debug.Assert(output.Length >= 512);

            var t0 = Load128_UInt32(state.AsSpan());
            var t1 = Load128_UInt32(state.AsSpan(4));
            var t2 = Load128_UInt32(state.AsSpan(8));
            var t3 = Load128_UInt32(state.AsSpan(12));
            state[12] += 8;

            var one = Vector128.Create(1U, 0U, 0U, 0U);
            var t3b = Sse2.Add(t3, one);
            var t3c = Sse2.Add(t3b, one);
            var t3d = Sse2.Add(t3c, one);
            var t3e = Sse2.Add(t3d, one);
            var t3f = Sse2.Add(t3e, one);
            var t3g = Sse2.Add(t3f, one);
            var t3h = Sse2.Add(t3g, one);

            var x0 = Vector256.Create(t0, t0);
            var x1 = Vector256.Create(t1, t1);
            var x2 = Vector256.Create(t2, t2);
            var x3a = Vector256.Create(t3, t3b);
            var x3b = Vector256.Create(t3c, t3d);
            var x3c = Vector256.Create(t3e, t3f);
            var x3d = Vector256.Create(t3g, t3h);

            var a0 = x0;
            var a1 = x1;
            var a2 = x2;
            var a3 = x3a;
            var b0 = x0;
            var b1 = x1;
            var b2 = x2;
            var b3 = x3b;
            var c0 = x0;
            var c1 = x1;
            var c2 = x2;
            var c3 = x3c;
            var d0 = x0;
            var d1 = x1;
            var d2 = x2;
            var d3 = x3d;

            for (int i = rounds; i > 0; i -= 2)
            {
                DoubleRound2_Avx2(ref a0, ref a1, ref a2, ref a3, ref b0, ref b1, ref b2, ref b3);
                DoubleRound2_Avx2(ref c0, ref c1, ref c2, ref c3, ref d0, ref d1, ref d2, ref d3);
            }

            a0 = Avx2.Add(a0, x0);
            b0 = Avx2.Add(b0, x0);
            c0 = Avx2.Add(c0, x0);
            d0 = Avx2.Add(d0, x0);
            a1 = Avx2.Add(a1, x1);
            b1 = Avx2.Add(b1, x1);
            c1 = Avx2.Add(c1, x1);
            d1 = Avx2.Add(d1, x1);
            a2 = Avx2.Add(a2, x2);
            b2 = Avx2.Add(b2, x2);
            c2 = Avx2.Add(c2, x2);
            d2 = Avx2.Add(d2, x2);
            a3 = Avx2.Add(a3, x3a);
            b3 = Avx2.Add(b3, x3b);
            c3 = Avx2.Add(c3, x3c);
            d3 = Avx2.Add(d3, x3d);

            StoreBlocks2_Avx2(a0, a1, a2, a3, input, output);
            StoreBlocks2_Avx2(b0, b1, b2, b3, input[0x80..], output[0x80..]);
            StoreBlocks2_Avx2(c0, c1, c2, c3, input[0x100..], output[0x100..]);
            StoreBlocks2_Avx2(d0, d1, d2, d3, input[0x180..], output[0x180..]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void DoubleRound2_Avx2(ref Vector256<uint> a0, ref Vector256<uint> a1,
            ref Vector256<uint> a2, ref Vector256<uint> a3, ref Vector256<uint> b0, ref Vector256<uint> b1,
            ref Vector256<uint> b2, ref Vector256<uint> b3)
        {
            a0 = Avx2.Add(a0, a1);
            b0 = Avx2.Add(b0, b1);
            a3 = Avx2.Xor(a3, a0);
            b3 = Avx2.Xor(b3, b0);
            a3 = Avx2_Rot16(a3);
            b3 = Avx2_Rot16(b3);
            a2 = Avx2.Add(a2, a3);
            b2 = Avx2.Add(b2, b3);
            a1 = Avx2.Xor(a1, a2);
            b1 = Avx2.Xor(b1, b2);
            a1 = Avx2.Xor(Avx2.ShiftLeftLogical(a1, 12), Avx2.ShiftRightLogical(a1, 20));
            b1 = Avx2.Xor(Avx2.ShiftLeftLogical(b1, 12), Avx2.ShiftRightLogical(b1, 20));
            a0 = Avx2.Add(a0, a1);
            b0 = Avx2.Add(b0, b1);
            a3 = Avx2.Xor(a3, a0);
            b3 = Avx2.Xor(b3, b0);
            a3 = Avx2_Rot8(a3);
            b3 = Avx2_Rot8(b3);
            a2 = Avx2.Add(a2, a3);
            b2 = Avx2.Add(b2, b3);
            a1 = Avx2.Xor(a1, a2);
            b1 = Avx2.Xor(b1, b2);
            a1 = Avx2.Xor(Avx2.ShiftLeftLogical(a1, 7), Avx2.ShiftRightLogical(a1, 25));
            b1 = Avx2.Xor(Avx2.ShiftLeftLogical(b1, 7), Avx2.ShiftRightLogical(b1, 25));

            a1 = Avx2.Shuffle(a1, 0x39);
            b1 = Avx2.Shuffle(b1, 0x39);
            a2 = Avx2.Shuffle(a2, 0x4E);
            b2 = Avx2.Shuffle(b2, 0x4E);
            a3 = Avx2.Shuffle(a3, 0x93);
            b3 = Avx2.Shuffle(b3, 0x93);

            a0 = Avx2.Add(a0, a1);
            b0 = Avx2.Add(b0, b1);
            a3 = Avx2.Xor(a3, a0);
            b3 = Avx2.Xor(b3, b0);
            a3 = Avx2_Rot16(a3);
            b3 = Avx2_Rot16(b3);
            a2 = Avx2.Add(a2, a3);
            b2 = Avx2.Add(b2, b3);
            a1 = Avx2.Xor(a1, a2);
            b1 = Avx2.Xor(b1, b2);
            a1 = Avx2.Xor(Avx2.ShiftLeftLogical(a1, 12), Avx2.ShiftRightLogical(a1, 20));
            b1 = Avx2.Xor(Avx2.ShiftLeftLogical(b1, 12), Avx2.ShiftRightLogical(b1, 20));
            a0 = Avx2.Add(a0, a1);
            b0 = Avx2.Add(b0, b1);
            a3 = Avx2.Xor(a3, a0);
            b3 = Avx2.Xor(b3, b0);
            a3 = Avx2_Rot8(a3);
            b3 = Avx2_Rot8(b3);
            a2 = Avx2.Add(a2, a3);
            b2 = Avx2.Add(b2, b3);
            a1 = Avx2.Xor(a1, a2);
            b1 = Avx2.Xor(b1, b2);
            a1 = Avx2.Xor(Avx2.ShiftLeftLogical(a1, 7), Avx2.ShiftRightLogical(a1, 25));
            b1 = Avx2.Xor(Avx2.ShiftLeftLogical(b1, 7), Avx2.ShiftRightLogical(b1, 25));

            a1 = Avx2.Shuffle(a1, 0x93);
            b1 = Avx2.Shuffle(b1, 0x93);
            a2 = Avx2.Shuffle(a2, 0x4E);
            b2 = Avx2.Shuffle(b2, 0x4E);
            a3 = Avx2.Shuffle(a3, 0x39);
            b3 = Avx2.Shuffle(b3, 0x39);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void StoreBlocks2_Avx2(Vector256<uint> v0, Vector256<uint> v1, Vector256<uint> v2,
            Vector256<uint> v3, ReadOnlySpan<byte> input, Span<byte> output)
        {
            var n0 = Avx2.Permute2x128(v0, v1, 0x20).AsByte();
            var n1 = Avx2.Permute2x128(v2, v3, 0x20).AsByte();
            var n2 = Avx2.Permute2x128(v0, v1, 0x31).AsByte();
            var n3 = Avx2.Permute2x128(v2, v3, 0x31).AsByte();

            n0 = Avx2.Xor(n0, Load256_Byte(input));
            n1 = Avx2.Xor(n1, Load256_Byte(input[0x20..]));
            n2 = Avx2.Xor(n2, Load256_Byte(input[0x40..]));
            n3 = Avx2.Xor(n3, Load256_Byte(input[0x60..]));

            Store256_Byte(n0, output);
            Store256_Byte(n1, output[0x20..]);
            Store256_Byte(n2, output[0x40..]);
            Store256_Byte(n3, output[0x60..]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ImplProcessBlocks2_X86_Sse2(int rounds, uint[] state, ReadOnlySpan<byte> input,
            Span<byte> output)
        {
            if (!Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled)
                throw new PlatformNotSupportedException();

            Debug.Assert(rounds % 2 == 0);
            Debug.Assert(state.Length >= 16);
            Debug.Assert(input.Length >= 128);
            Debug.Assert(output.Length >= 128);

            var x0 = Load128_UInt32(state.AsSpan());
            var x1 = Load128_UInt32(state.AsSpan(4));
            var x2 = Load128_UInt32(state.AsSpan(8));
            var x3 = Load128_UInt32(state.AsSpan(12));
            state[12] += 2;

            var v0 = x0;
            var v1 = x1;
            var v2 = x2;
            var v3 = x3;

            for (int i = rounds; i > 0; i -= 2)
            {
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot16(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 12), Sse2.ShiftRightLogical(v1, 20));
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot8(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 7), Sse2.ShiftRightLogical(v1, 25));

                v1 = Sse2.Shuffle(v1, 0x39);
                v2 = Sse2.Shuffle(v2, 0x4E);
                v3 = Sse2.Shuffle(v3, 0x93);

                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot16(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 12), Sse2.ShiftRightLogical(v1, 20));
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot8(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 7), Sse2.ShiftRightLogical(v1, 25));

                v1 = Sse2.Shuffle(v1, 0x93);
                v2 = Sse2.Shuffle(v2, 0x4E);
                v3 = Sse2.Shuffle(v3, 0x39);
            }

            v0 = Sse2.Add(v0, x0);
            v1 = Sse2.Add(v1, x1);
            v2 = Sse2.Add(v2, x2);
            v3 = Sse2.Add(v3, x3);

            var n0 = Load128_Byte(input);
            var n1 = Load128_Byte(input[0x10..]);
            var n2 = Load128_Byte(input[0x20..]);
            var n3 = Load128_Byte(input[0x30..]);

            n0 = Sse2.Xor(n0, v0.AsByte());
            n1 = Sse2.Xor(n1, v1.AsByte());
            n2 = Sse2.Xor(n2, v2.AsByte());
            n3 = Sse2.Xor(n3, v3.AsByte());

            Store128_Byte(n0, output);
            Store128_Byte(n1, output[0x10..]);
            Store128_Byte(n2, output[0x20..]);
            Store128_Byte(n3, output[0x30..]);

            x3 = Sse2.Add(x3, Vector128.Create(1U, 0U, 0U, 0U));

            v0 = x0;
            v1 = x1;
            v2 = x2;
            v3 = x3;

            for (int i = rounds; i > 0; i -= 2)
            {
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot16(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 12), Sse2.ShiftRightLogical(v1, 20));
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot8(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 7), Sse2.ShiftRightLogical(v1, 25));

                v1 = Sse2.Shuffle(v1, 0x39);
                v2 = Sse2.Shuffle(v2, 0x4E);
                v3 = Sse2.Shuffle(v3, 0x93);

                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot16(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 12), Sse2.ShiftRightLogical(v1, 20));
                v0 = Sse2.Add(v0, v1);
                v3 = Sse2.Xor(v3, v0);
                v3 = Sse2_Rot8(v3);
                v2 = Sse2.Add(v2, v3);
                v1 = Sse2.Xor(v1, v2);
                v1 = Sse2.Xor(Sse2.ShiftLeftLogical(v1, 7), Sse2.ShiftRightLogical(v1, 25));

                v1 = Sse2.Shuffle(v1, 0x93);
                v2 = Sse2.Shuffle(v2, 0x4E);
                v3 = Sse2.Shuffle(v3, 0x39);
            }

            v0 = Sse2.Add(v0, x0);
            v1 = Sse2.Add(v1, x1);
            v2 = Sse2.Add(v2, x2);
            v3 = Sse2.Add(v3, x3);

            n0 = Load128_Byte(input[0x40..]);
            n1 = Load128_Byte(input[0x50..]);
            n2 = Load128_Byte(input[0x60..]);
            n3 = Load128_Byte(input[0x70..]);

            n0 = Sse2.Xor(n0, v0.AsByte());
            n1 = Sse2.Xor(n1, v1.AsByte());
            n2 = Sse2.Xor(n2, v2.AsByte());
            n3 = Sse2.Xor(n3, v3.AsByte());

            Store128_Byte(n0, output[0x40..]);
            Store128_Byte(n1, output[0x50..]);
            Store128_Byte(n2, output[0x60..]);
            Store128_Byte(n3, output[0x70..]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<byte> Load128_Byte(ReadOnlySpan<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
                return MemoryMarshal.Read<Vector128<byte>>(t);

            return Vector128.Create(
                BinaryPrimitives.ReadUInt64LittleEndian(t[..8]),
                BinaryPrimitives.ReadUInt64LittleEndian(t[8..])
            ).AsByte();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<uint> Load128_UInt32(ReadOnlySpan<uint> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
                return MemoryMarshal.Read<Vector128<uint>>(MemoryMarshal.AsBytes(t));

            return Vector128.Create(t[0], t[1], t[2], t[3]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<byte> Load256_Byte(ReadOnlySpan<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
                return MemoryMarshal.Read<Vector256<byte>>(t);

            return Vector256.Create(
                BinaryPrimitives.ReadUInt64LittleEndian(t[0..8]),
                BinaryPrimitives.ReadUInt64LittleEndian(t[8..16]),
                BinaryPrimitives.ReadUInt64LittleEndian(t[16..24]),
                BinaryPrimitives.ReadUInt64LittleEndian(t[24..32])
            ).AsByte();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Store128_Byte(Vector128<byte> s, Span<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
#if NET8_0_OR_GREATER
                MemoryMarshal.Write(t, in s);
#else
                MemoryMarshal.Write(t, ref s);
#endif
                return;
            }

            var u = s.AsUInt64();
            BinaryPrimitives.WriteUInt64LittleEndian(t[..8], u.GetElement(0));
            BinaryPrimitives.WriteUInt64LittleEndian(t[8..], u.GetElement(1));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Store256_Byte(Vector256<byte> s, Span<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
#if NET8_0_OR_GREATER
                MemoryMarshal.Write(t, in s);
#else
                MemoryMarshal.Write(t, ref s);
#endif
                return;
            }

            var u = s.AsUInt64();
            BinaryPrimitives.WriteUInt64LittleEndian(t[0..8], u.GetElement(0));
            BinaryPrimitives.WriteUInt64LittleEndian(t[8..16], u.GetElement(1));
            BinaryPrimitives.WriteUInt64LittleEndian(t[16..24], u.GetElement(2));
            BinaryPrimitives.WriteUInt64LittleEndian(t[24..32], u.GetElement(3));
        }
#endif
    }
}
