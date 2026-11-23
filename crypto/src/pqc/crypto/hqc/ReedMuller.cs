using System;

// The decoder's hot loops index a Span where there is one: an arena slice adds its offset to every index.
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
using IntBuffer = System.Span<int>;
#else
using IntBuffer = Org.BouncyCastle.Pqc.Crypto.Hqc.ArenaSlice<int>;
#endif

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    internal static class ReedMuller
    {
        /**
         * The scratch of <see cref="Decode"/>, carved from the caller's <see cref="HqcArena"/>, which wipes it: the
         * noisy codeword v - u.y as 32-bit words, and the bit sums and Hadamard coefficients of each block, all derived
         * from the secret error. Every slot is fully rewritten before it is read, block by block.
         */
        internal sealed class Workspace
        {
            internal readonly ArenaSlice<int> ByteCodeWords, ExpandedCodeword, Tmp;

            internal Workspace(HqcArena arena, int codewordLimbs)
            {
                ByteCodeWords = arena.Ints(codewordLimbs * 2);
                ExpandedCodeword = arena.Ints(128);
                Tmp = arena.Ints(128);
            }
        }

        /**
         * RM.Encode of the HQC specification (2026-10-12, Section 3.5.3): the 128-bit RM(1,7) codeword is the message
         * bits times rm_generator_matrix, held here as four 32-bit words. Message bit 7 selects the all-ones row, bits
         * 0-4 the rows 0x55.., 0x33.., 0x0f.., 0xff00.., 0xffff0000 and bits 5 and 6 the word-selecting rows, with bit
         * i of a codeword byte read as ByteToBit(byte, 7 - i) - so, relative to the 2025-08-22 specification, the bits
         * of every codeword byte are in the reverse order.
         */
        internal static void EncodeSub(ArenaSlice<int> output, int m)
        {
            int w0 = Bit0Mask(m >> 7);
            w0 ^= (int)(Bit0Mask(m >> 0) & 0x55555555);
            w0 ^= (int)(Bit0Mask(m >> 1) & 0x33333333);
            w0 ^= (int)(Bit0Mask(m >> 2) & 0x0F0F0F0F);
            w0 ^= (int)(Bit0Mask(m >> 3) & 0xFF00FF00);
            w0 ^= (int)(Bit0Mask(m >> 4) & 0xFFFF0000);

            int w1 = w0 ^ Bit0Mask(m >> 5);

            int bit0Mask6 = Bit0Mask(m >> 6);
            int w2 = w0 ^ bit0Mask6;
            int w3 = w1 ^ bit0Mask6;

            output[0] = w0;
            output[1] = w1;
            output[2] = w2;
            output[3] = w3;
        }

        private static void HadamardTransform(IntBuffer src, IntBuffer dst)
        {
            for (int i = 0; i < 7; i++)
            {
                for (int j = 0; j < 64; j++)
                {
                    int u = src[2 * j], v = src[2 * j + 1];
                    dst[j     ] = u + v;
                    dst[j + 64] = u - v;
                }

                // Swap
                IntBuffer tmp = src; src = dst; dst = tmp;
            }
        }

        /**
         * dRM.Decode.ExpandAndSum: bit_sums[8j + k] counts, over the rm_multiplicity copies, ByteToBit(byte j, 7 - k),
         * hence the {@code ^ 7} on the bit index within each byte of the 32-bit words.
         */
        private static void ExpandThenSum(IntBuffer dst, IntBuffer src, int off, int mulParam)
        {
            int srcOff = off * 4;
            {
                for (int j = 0; j < 4; j++)
                {
                    int t = src[srcOff + j];
                    int dstOff = j * 32;
                    for (int k = 0; k < 32; k++)
                    {
                        dst[dstOff + k] = (t >> (k ^ 7)) & 1;
                    }
                }
            }

            for (int i = 1; i < mulParam; i++)
            {
                srcOff += 4;
                for (int j = 0; j < 4; j++)
                {
                    int t = src[srcOff + j];
                    int dstOff = j * 32;
                    for (int k = 0; k < 32; k++)
                    {
                        dst[dstOff + k] += (t >> (k ^ 7)) & 1;
                    }
                }
            }
        }

        /**
         * dRM.Decode.FindPeaks: the position of the Hadamard coefficient of largest magnitude, the smallest such
         * position on a tie, with the most significant bit set when that coefficient is positive.
         * <p>
         * NOTE: the coefficients are derived from the decrypted codeword and the secret error, so every comparison
         * here is a mask computed with arithmetic shifts and every update a masked select; there are no ternaries,
         * which the JIT may compile to branches. The magnitudes are small (at most 128 * rm_multiplicity), so none of
         * the subtractions can overflow.
         * </p>
         */
        private static int FindPeaks(IntBuffer input)
        {
            int peakAbsVal = 0;
            int peakVal = 0;
            int peakPos = 0;

            for (int i = 0; i < 128; i++)
            {
                int t = input[i];
                int posMask = -t >> 31; // t > 0
                int abs = (posMask & t) | (~posMask & -t);

                int gtMask = (peakAbsVal - abs) >> 31; // abs > peakAbsVal
                peakVal ^= gtMask & (t ^ peakVal);
                peakPos ^= gtMask & (i ^ peakPos);
                peakAbsVal ^= gtMask & (abs ^ peakAbsVal);
            }
            int tmp = (-peakVal >> 31) & 1; // peakVal > 0
            peakPos |= 128 * tmp;
            return peakPos;
        }

        private static int Bit0Mask(int b) => -(b & 1);

        /**
         * Encode the n1 bytes of <paramref name="m"/> into <paramref name="codeword"/>, using
         * <paramref name="word32"/> (4 ints) for the encoding of one byte; word32 is left holding the encoding of the
         * last byte, for the caller's workspace wipe.
         */
        public static void Encode(ArenaSlice<ulong> codeword, ArenaSlice<byte> m, int n1, int mulParam,
            ArenaSlice<int> word32)
        {
            int outOff = 0;
            for (int i = 0; i < n1; i++)
            {
                EncodeSub(word32, m[i]);
                long lo = (word32[0] & 0xFFFFFFFFL) | ((long)word32[1] << 32);
                long hi = (word32[2] & 0xFFFFFFFFL) | ((long)word32[3] << 32);
                for (int j = 0; j < mulParam; j++)
                {
                    codeword[outOff    ] = (ulong)lo;
                    codeword[outOff + 1] = (ulong)hi;
                    outOff += 2;
                }
            }
        }

        public static void Decode(ArenaSlice<byte> m, ArenaSlice<ulong> codeword, int n1, int mulParam, Workspace ws)
        {
            Utils.FromUInt64ArrayToByte32Array(ws.ByteCodeWords, codeword);

            IntBuffer byteCodeWords = Buffer(ws.ByteCodeWords);
            IntBuffer expandedCodeword = Buffer(ws.ExpandedCodeword);
            IntBuffer tmp = Buffer(ws.Tmp);

            for (int i = 0; i < n1; i++)
            {
                ExpandThenSum(expandedCodeword, byteCodeWords, i * mulParam, mulParam);
                HadamardTransform(expandedCodeword, tmp);
                tmp[0] -= 64 * mulParam;
                m[i] = (byte)FindPeaks(tmp);
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static IntBuffer Buffer(ArenaSlice<int> slice) => slice.AsSpan();
#else
        private static IntBuffer Buffer(ArenaSlice<int> slice) => slice;
#endif
    }
}
