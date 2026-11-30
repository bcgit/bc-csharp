using System;
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
using System.Buffers.Binary;
#endif
using System.Diagnostics;
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
using System.Runtime.CompilerServices;
#endif
#if NETCOREAPP3_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Math.EC.Rfc7748
{
    /// <summary>
    /// Arithmetic in the field used by X25519 (RFC 7748); elements are represented as arrays of limbs.
    /// </summary>
    public static class X25519Field
    {
        /// <summary>The <c>Size</c> constant, with the value <c>10</c>.</summary>
        public const int Size = 10;

        private const int M24 = 0x00FFFFFF;
        private const int M25 = 0x01FFFFFF;
        private const int M26 = 0x03FFFFFF;

        private static readonly uint[] P32 = { 0xFFFFFFEDU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
            0xFFFFFFFFU, 0xFFFFFFFFU, 0x7FFFFFFFU };
        private static readonly int[] RootNegOne = { -0x01F15F50, -0x0079362D, 0x00478C4F, 0x0035697F, 0x005E8630,
            0x01FBD7A7, -0x00BFD9B1, -0x000F4D4B, 0x00027E0F, 0x00570649 };

        /// <summary>Calculate z = x + y.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="z">The result.</param>
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
#endif
        public static void Add(int[] x, int[] y, int[] z)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var Z = MemoryMarshal.AsBytes(z.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector256<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector256<int>>(Y);

                var R0 = Avx2.Add(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z, in R0);
#else
                MemoryMarshal.Write(Z, ref R0);
#endif

                z[8] = x[8] + y[8];
                z[9] = x[9] + y[9];

                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var Z = MemoryMarshal.AsBytes(z.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector128<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector128<int>>(Y);

                var R0 = Sse2.Add(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z, in R0);
#else
                MemoryMarshal.Write(Z, ref R0);
#endif

                var X1 = MemoryMarshal.Read<Vector128<int>>(X[0x10..]);
                var Y1 = MemoryMarshal.Read<Vector128<int>>(Y[0x10..]);

                var R1 = Sse2.Add(X1, Y1);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z[0x10..], in R1);
#else
                MemoryMarshal.Write(Z[0x10..], ref R1);
#endif

                z[8] = x[8] + y[8];
                z[9] = x[9] + y[9];

                return;
            }
#endif

            {
                for (int i = 0; i < Size; ++i)
                {
                    z[i] = x[i] + y[i];
                }
            }
        }

        /// <summary>Add one to the value, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void AddOne(int[] z)
        {
            z[0] += 1;
        }

        /// <summary>Add one to the value, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        public static void AddOne(int[] z, int zOff)
        {
            z[zOff] += 1;
        }

        /// <summary>Calculate both the sum and the difference of two values.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="zp">The result x + y.</param>
        /// <param name="zm">The result x - y.</param>
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
#endif
        public static void Apm(int[] x, int[] y, int[] zp, int[] zm)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var ZP = MemoryMarshal.AsBytes(zp.AsSpan(0, 8));
                var ZM = MemoryMarshal.AsBytes(zm.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector256<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector256<int>>(Y);

                var RP0 = Avx2.Add(X0, Y0);
                var RM0 = Avx2.Subtract(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(ZP, in RP0);
                MemoryMarshal.Write(ZM, in RM0);
#else
                MemoryMarshal.Write(ZP, ref RP0);
                MemoryMarshal.Write(ZM, ref RM0);
#endif

                int x8 = x[8], y8 = y[8];
                zp[8] = x8 + y8;
                zm[8] = x8 - y8;

                int x9 = x[9], y9 = y[9];
                zp[9] = x9 + y9;
                zm[9] = x9 - y9;

                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var ZP = MemoryMarshal.AsBytes(zp.AsSpan(0, 8));
                var ZM = MemoryMarshal.AsBytes(zm.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector128<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector128<int>>(Y);

                var RP0 = Sse2.Add(X0, Y0);
                var RM0 = Sse2.Subtract(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(ZP, in RP0);
                MemoryMarshal.Write(ZM, in RM0);
#else
                MemoryMarshal.Write(ZP, ref RP0);
                MemoryMarshal.Write(ZM, ref RM0);
#endif

                var X1 = MemoryMarshal.Read<Vector128<int>>(X[0x10..]);
                var Y1 = MemoryMarshal.Read<Vector128<int>>(Y[0x10..]);

                var RP1 = Sse2.Add(X1, Y1);
                var RM1 = Sse2.Subtract(X1, Y1);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(ZP[0x10..], in RP1);
                MemoryMarshal.Write(ZM[0x10..], in RM1);
#else
                MemoryMarshal.Write(ZP[0x10..], ref RP1);
                MemoryMarshal.Write(ZM[0x10..], ref RM1);
#endif

                int x8 = x[8], y8 = y[8];
                zp[8] = x8 + y8;
                zm[8] = x8 - y8;

                int x9 = x[9], y9 = y[9];
                zp[9] = x9 + y9;
                zm[9] = x9 - y9;

                return;
            }
#endif

            {
                for (int i = 0; i < Size; ++i)
                {
                    int xi = x[i], yi = y[i];
                    zp[i] = xi + yi;
                    zm[i] = xi - yi;
                }
            }
        }

        /// <summary>Compare two values, in constant time.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <returns>Non-zero (all bits set) if they are equal, zero otherwise.</returns>
        public static int AreEqual(int[] x, int[] y)
        {
            int d = 0;
            for (int i = 0; i < Size; ++i)
            {
                d |= x[i] ^ y[i];
            }
            return ((d - 1) & ~d) >> 31;
        }

        /// <summary>Compare two values, in variable time.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <returns>true if they are equal, false otherwise.</returns>
        public static bool AreEqualVar(int[] x, int[] y)
        {
            return 0 != AreEqual(x, y);
        }

        /// <summary>Propagate the carries, bringing the limbs into range.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void Carry(int[] z)
        {
            int z0 = z[0], z1 = z[1], z2 = z[2], z3 = z[3], z4 = z[4];
            int z5 = z[5], z6 = z[6], z7 = z[7], z8 = z[8], z9 = z[9];

            z2 += (z1 >> 26); z1 &= M26;
            z4 += (z3 >> 26); z3 &= M26;
            z7 += (z6 >> 26); z6 &= M26;
            z9 += (z8 >> 26); z8 &= M26;

            z3 += (z2 >> 25); z2 &= M25;
            z5 += (z4 >> 25); z4 &= M25;
            z8 += (z7 >> 25); z7 &= M25;
            //z0 += (z9 >> 24) * 19; z9 &= M24;
            z0 += (z9 >> 25) * 38; z9 &= M25;

            z1 += (z0 >> 26); z0 &= M26;
            z6 += (z5 >> 26); z5 &= M26;

            z2 += (z1 >> 26); z1 &= M26;
            z4 += (z3 >> 26); z3 &= M26;
            z7 += (z6 >> 26); z6 &= M26;
            z9 += (z8 >> 26); z8 &= M26;

            z[0] = z0; z[1] = z1; z[2] = z2; z[3] = z3; z[4] = z4;
            z[5] = z5; z[6] = z6; z[7] = z7; z[8] = z8; z[9] = z9;
        }

        /// <summary>
        /// Conditionally copy a value: copy x to z if the condition is -1 (all bits set), leave z unchanged if 0.
        /// </summary>
        /// <param name="cond">-1 (all bits set) to copy, or 0 to leave z unchanged. No other value is valid.</param>
        /// <param name="x">The source.</param>
        /// <param name="xOff">The offset into the source.</param>
        /// <param name="z">The destination.</param>
        /// <param name="zOff">The offset into the destination.</param>
        public static void CMov(int cond, int[] x, int xOff, int[] z, int zOff)
        {
            Debug.Assert(0 == cond || -1 == cond);

            for (int i = 0; i < Size; ++i)
            {
                int z_i = z[zOff + i], diff = z_i ^ x[xOff + i];
                z_i ^= (diff & cond);
                z[zOff + i] = z_i;
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Conditionally copy a value: copy x to z if the condition is -1 (all bits set), leave z unchanged if 0.
        /// </summary>
        /// <param name="cond">-1 (all bits set) to copy, or 0 to leave z unchanged. No other value is valid.</param>
        /// <param name="x">The source.</param>
        /// <param name="z">The destination.</param>
        public static void CMov(int cond, ReadOnlySpan<int> x, Span<int> z)
        {
            Debug.Assert(0 == cond || -1 == cond);

            for (int i = 0; i < Size; ++i)
            {
                int z_i = z[i], diff = z_i ^ x[i];
                z_i ^= (diff & cond);
                z[i] = z_i;
            }
        }
#endif

        /// <summary>Conditionally negate a value, in place.</summary>
        /// <param name="negate">1 to negate the value, or 0 to leave it unchanged. No other value is valid.</param>
        /// <param name="z">The value, which is updated.</param>
        public static void CNegate(int negate, int[] z)
        {
            Debug.Assert(negate >> 1 == 0);

            int mask = 0 - negate;
            for (int i = 0; i < Size; ++i)
            {
                z[i] = (z[i] ^ mask) - mask;
            }
        }

        /// <summary>Copy a value.</summary>
        /// <param name="x">The source.</param>
        /// <param name="xOff">The offset into the source.</param>
        /// <param name="z">The destination.</param>
        /// <param name="zOff">The offset into the destination.</param>
        public static void Copy(int[] x, int xOff, int[] z, int zOff)
        {
            for (int i = 0; i < Size; ++i)
            {
                z[zOff + i] = x[xOff + i];
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Copy a value.</summary>
        /// <param name="x">The source.</param>
        /// <param name="z">The destination.</param>
        public static void Copy(ReadOnlySpan<int> x, Span<int> z)
        {
            x[..Size].CopyTo(z);
        }
#endif

        /// <summary>Create a new field element, set to zero.</summary>
        /// <returns>The new element.</returns>
        public static int[] Create()
        {
            return new int[Size];
        }

        /// <summary>Create a table of field elements.</summary>
        /// <param name="n">The number of elements.</param>
        /// <returns>The table.</returns>
        public static int[] CreateTable(int n)
        {
            return new int[Size * n];
        }

        /// <summary>Conditionally swap two values.</summary>
        /// <param name="swap">1 to swap the values, or 0 to leave them unchanged. No other value is valid.</param>
        /// <param name="a">The first value.</param>
        /// <param name="b">The second value.</param>
        public static void CSwap(int swap, int[] a, int[] b)
        {
            Debug.Assert(swap >> 1 == 0);
            Debug.Assert(a != b);

            int mask = 0 - swap;
            for (int i = 0; i < Size; ++i)
            {
                int ai = a[i], bi = b[i];
                int dummy = mask & (ai ^ bi);
                a[i] = ai ^ dummy;
                b[i] = bi ^ dummy;
            }
        }

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(byte[] x, int[] z) => Decode255(x, 0, z, 0);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The field element.</param>
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(byte[] x, int xOff, int[] z) => Decode255(x, xOff, z, 0);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The field element.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(byte[] x, int xOff, int[] z, int zOff) => Decode255(x, xOff, z, zOff);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The field element.</param>
        [CLSCompliant(false)]
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(uint[] x, int xOff, int[] z) => Decode255(x, xOff, z, 0);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(ReadOnlySpan<byte> x, Span<int> z) => Decode255(x, z);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [CLSCompliant(false)]
        [Obsolete("Use 'Decode255' instead")]
        public static void Decode(ReadOnlySpan<uint> x, Span<int> z) => Decode255(x, z);
#endif

        private static void Decode128(uint[] x, int xOff, int[] z, int zOff)
        {
            uint t0 = x[xOff + 0], t1 = x[xOff + 1], t2 = x[xOff + 2], t3 = x[xOff + 3];

            z[zOff + 0] = (int)t0 & M26;
            z[zOff + 1] = (int)((t1 <<  6) | (t0 >> 26)) & M26;
            z[zOff + 2] = (int)((t2 << 12) | (t1 >> 20)) & M25;
            z[zOff + 3] = (int)((t3 << 19) | (t2 >> 13)) & M26;
            z[zOff + 4] = (int)(t3 >> 7);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Decode128(ReadOnlySpan<uint> x, Span<int> z)
        {
            uint t0 = x[0], t1 = x[1], t2 = x[2], t3 = x[3];

            z[0] = (int)t0 & M26;
            z[1] = (int)((t1 <<  6) | (t0 >> 26)) & M26;
            z[2] = (int)((t2 << 12) | (t1 >> 20)) & M25;
            z[3] = (int)((t3 << 19) | (t2 >> 13)) & M26;
            z[4] = (int)(t3 >> 7);
        }
#endif

        private static void Decode128(byte[] bs, int off, int[] z, int zOff)
        {
            uint t0 = Decode32(bs, off + 0);
            uint t1 = Decode32(bs, off + 4);
            uint t2 = Decode32(bs, off + 8);
            uint t3 = Decode32(bs, off + 12);

            z[zOff + 0] = (int)t0 & M26;
            z[zOff + 1] = (int)((t1 <<  6) | (t0 >> 26)) & M26;
            z[zOff + 2] = (int)((t2 << 12) | (t1 >> 20)) & M25;
            z[zOff + 3] = (int)((t3 << 19) | (t2 >> 13)) & M26;
            z[zOff + 4] = (int)(t3 >> 7);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Decode128(ReadOnlySpan<byte> bs, Span<int> z)
        {
            uint t0 = Decode32(bs);
            uint t1 = Decode32(bs[4..]);
            uint t2 = Decode32(bs[8..]);
            uint t3 = Decode32(bs[12..]);

            z[0] = (int)t0 & M26;
            z[1] = (int)((t1 <<  6) | (t0 >> 26)) & M26;
            z[2] = (int)((t2 << 12) | (t1 >> 20)) & M25;
            z[3] = (int)((t3 << 19) | (t2 >> 13)) & M26;
            z[4] = (int)(t3 >> 7);
        }
#endif

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        public static void Decode255(byte[] x, int[] z) => Decode255(x, 0, z, 0);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The field element.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        public static void Decode255(byte[] x, int xOff, int[] z, int zOff)
        {
            Decode128(x, xOff, z, zOff);
            Decode128(x, xOff + 16, z, zOff + 5);
            z[zOff + 9] &= M24;
        }

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [CLSCompliant(false)]
        public static void Decode255(uint[] x, int[] z) => Decode255(x, 0, z, 0);

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The field element.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        [CLSCompliant(false)]
        public static void Decode255(uint[] x, int xOff, int[] z, int zOff)
        {
            Decode128(x, xOff, z, zOff);
            Decode128(x, xOff + 4, z, zOff + 5);
            z[zOff + 9] &= M24;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        public static void Decode255(ReadOnlySpan<byte> x, Span<int> z)
        {
            Decode128(x, z);
            Decode128(x[16..], z[5..]);
            z[9] &= M24;
        }

        /// <summary>Decode a field element from its encoding, ignoring the top bit.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [CLSCompliant(false)]
        public static void Decode255(ReadOnlySpan<uint> x, Span<int> z)
        {
            Decode128(x, z);
            Decode128(x[4..], z[5..]);
            z[9] &= M24;
        }
#endif

        internal static uint Decode32(byte[] bs, int off)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return Decode32(bs.AsSpan(off));
#else
            uint n = bs[off];
            n |= (uint)bs[++off] << 8;
            n |= (uint)bs[++off] << 16;
            n |= (uint)bs[++off] << 24;
            return n;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        internal static uint Decode32(ReadOnlySpan<byte> bs) => BinaryPrimitives.ReadUInt32LittleEndian(bs);
#endif

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        [CLSCompliant(false)]
        public static void Encode(int[] x, uint[] z, int zOff)
        {
            Encode128(x, 0, z, zOff);
            Encode128(x, 5, z, zOff + 4);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        [CLSCompliant(false)]
        public static void Encode(ReadOnlySpan<int> x, Span<uint> z)
        {
            Encode128(x, z);
            Encode128(x[5..], z[4..]);
        }
#endif

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        public static void Encode(int[] x, byte[] z)
        {
            Encode128(x, 0, z, 0);
            Encode128(x, 5, z, 16);
        }

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        public static void Encode(int[] x, byte[] z, int zOff)
        {
            Encode128(x, 0, z, zOff);
            Encode128(x, 5, z, zOff + 16);
        }

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="xOff">The offset into <paramref name="x"/> at which the value starts.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        /// <param name="zOff">The offset into <paramref name="z"/> at which the result starts.</param>
        public static void Encode(int[] x, int xOff, byte[] z, int zOff)
        {
            Encode128(x, xOff, z, zOff);
            Encode128(x, xOff + 5, z, zOff + 16);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        public static void Encode(ReadOnlySpan<int> x, Span<byte> z)
        {
            Encode128(x, z);
            Encode128(x[5..], z[16..]);
        }
#endif

        private static void Encode128(int[] x, int xOff, uint[] z, int zOff)
        {
            uint x0 = (uint)x[xOff + 0], x1 = (uint)x[xOff + 1], x2 = (uint)x[xOff + 2], x3 = (uint)x[xOff + 3],
                x4 = (uint)x[xOff + 4];

            z[zOff + 0] =  x0        | (x1 << 26);
            z[zOff + 1] = (x1 >>  6) | (x2 << 20);
            z[zOff + 2] = (x2 >> 12) | (x3 << 13);
            z[zOff + 3] = (x3 >> 19) | (x4 <<  7);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Encode128(ReadOnlySpan<int> x, Span<uint> z)
        {
            uint x0 = (uint)x[0], x1 = (uint)x[1], x2 = (uint)x[2], x3 = (uint)x[3], x4 = (uint)x[4];

            z[0] =  x0        | (x1 << 26);
            z[1] = (x1 >>  6) | (x2 << 20);
            z[2] = (x2 >> 12) | (x3 << 13);
            z[3] = (x3 >> 19) | (x4 <<  7);
        }
#endif

        private static void Encode128(int[] x, int xOff, byte[] bs, int off)
        {
            uint x0 = (uint)x[xOff + 0], x1 = (uint)x[xOff + 1], x2 = (uint)x[xOff + 2];
            uint x3 = (uint)x[xOff + 3], x4 = (uint)x[xOff + 4];

            uint t0 =  x0        | (x1 << 26);  Encode32(t0, bs, off + 0);
            uint t1 = (x1 >>  6) | (x2 << 20);  Encode32(t1, bs, off + 4);
            uint t2 = (x2 >> 12) | (x3 << 13);  Encode32(t2, bs, off + 8);
            uint t3 = (x3 >> 19) | (x4 <<  7);  Encode32(t3, bs, off + 12);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Encode128(ReadOnlySpan<int> x, Span<byte> bs)
        {
            uint x0 = (uint)x[0], x1 = (uint)x[1], x2 = (uint)x[2];
            uint x3 = (uint)x[3], x4 = (uint)x[4];

            uint t0 =  x0        | (x1 << 26);  Encode32(t0, bs);
            uint t1 = (x1 >>  6) | (x2 << 20);  Encode32(t1, bs[4..]);
            uint t2 = (x2 >> 12) | (x3 << 13);  Encode32(t2, bs[8..]);
            uint t3 = (x3 >> 19) | (x4 <<  7);  Encode32(t3, bs[12..]);
        }
#endif

        private static void Encode32(uint n, byte[] bs, int off)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            BinaryPrimitives.WriteUInt32LittleEndian(bs.AsSpan(off), n);
#else
            bs[  off] = (byte)(n      );
            bs[++off] = (byte)(n >>  8);
            bs[++off] = (byte)(n >> 16);
            bs[++off] = (byte)(n >> 24);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Encode32(uint n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bs, n);
        }
#endif

        /// <summary>Calculate the multiplicative inverse, in constant time.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The inverse.</param>
        public static void Inv(int[] x, int[] z)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Inv(x.AsSpan(), z.AsSpan());
#else
            //int[] x2 = Create();
            //int[] t = Create();
            //PowPm5d8(x, x2, t);
            //Sqr(t, 3, t);
            //Mul(t, x2, z);

            int[] t = Create();
            uint[] u = new uint[8];

            Copy(x, 0, t, 0);
            Normalize(t);
            Encode(t, u, 0);

            Mod.ModOddInverse(P32, u, u);

            Decode255(u, z);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Calculate the multiplicative inverse, in constant time.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The inverse.</param>
        public static void Inv(ReadOnlySpan<int> x, Span<int> z)
        {
            Span<int> t = stackalloc int[Size];
            Span<uint> u = stackalloc uint[8];

            Copy(x, t);
            Normalize(t);
            Encode(t, u);

            Mod.ModOddInverse(P32, u, u);

            Decode255(u, z);
        }
#endif

        /// <summary>Calculate the multiplicative inverse, in variable time.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The inverse.</param>
        public static void InvVar(int[] x, int[] z)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            InvVar(x.AsSpan(), z.AsSpan());
#else
            int[] t = Create();
            uint[] u = new uint[8];

            Copy(x, 0, t, 0);
            Normalize(t);
            Encode(t, u, 0);

            Mod.ModOddInverseVar(P32, u, u);

            Decode255(u, z);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Calculate the multiplicative inverse, in variable time.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The inverse.</param>
        public static void InvVar(ReadOnlySpan<int> x, Span<int> z)
        {
            Span<int> t = stackalloc int[Size];
            Span<uint> u = stackalloc uint[8];

            Copy(x, t);
            Normalize(t);
            Encode(t, u);

            Mod.ModOddInverseVar(P32, u, u);

            Decode255(u, z);
        }
#endif

        /// <summary>Determine whether a value is one, in constant time.</summary>
        /// <param name="x">The value.</param>
        /// <returns>Non-zero (all bits set) if the value is one, zero otherwise.</returns>
        public static int IsOne(int[] x)
        {
            int d = x[0] ^ 1;
            for (int i = 1; i < Size; ++i)
            {
                d |= x[i];
            }
            return ((d - 1) & ~d) >> 31;
        }

        /// <summary>Determine whether a value is one, in variable time.</summary>
        /// <param name="x">The value.</param>
        /// <returns>true if the value is one, false otherwise.</returns>
        public static bool IsOneVar(int[] x)
        {
            return 0 != IsOne(x);
        }

        /// <summary>Determine whether a value is zero, in constant time.</summary>
        /// <param name="x">The value.</param>
        /// <returns>Non-zero (all bits set) if the value is zero, zero otherwise.</returns>
        public static int IsZero(int[] x)
        {
            int d = 0;
            for (int i = 0; i < Size; ++i)
            {
                d |= x[i];
            }
            return ((d - 1) & ~d) >> 31;
        }

        /// <summary>Determine whether a value is zero, in variable time.</summary>
        /// <param name="x">The value.</param>
        /// <returns>true if the value is zero, false otherwise.</returns>
        public static bool IsZeroVar(int[] x)
        {
            return 0 != IsZero(x);
        }

        /// <summary>Multiply two values, or a value by a small constant.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="z">The product.</param>
        public static void Mul(int[] x, int y, int[] z)
        {
            int x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4];
            int x5 = x[5], x6 = x[6], x7 = x[7], x8 = x[8], x9 = x[9];
            long c0, c1, c2, c3;

            // Four carry chains, starting at limbs 1, 3, 6, 8 and each ending in the next one's first limb
            c0  = (long)x1 * y; x1 = (int)c0 & M26; c0 >>= 26;
            c1  = (long)x3 * y; x3 = (int)c1 & M26; c1 >>= 26;
            c2  = (long)x6 * y; x6 = (int)c2 & M26; c2 >>= 26;
            c3  = (long)x8 * y; x8 = (int)c3 & M26; c3 >>= 26;

            c0 += (long)x2 * y; x2 = (int)c0 & M25; c0 >>= 25;
            c1 += (long)x4 * y; x4 = (int)c1 & M25; c1 >>= 25;
            c2 += (long)x7 * y; x7 = (int)c2 & M25; c2 >>= 25;
            //c3 += (long)x9 * y; x9 = (int)c3 & M24; c3 >>= 24;
            //c3 *= 19;
            c3 += (long)x9 * y; x9 = (int)c3 & M25; c3 >>= 25;
            c3 *= 38;

            c1 += (long)x5 * y; z[5] = (int)c1 & M26; c1 >>= 26;
            c3 += (long)x0 * y; z[0] = (int)c3 & M26; c3 >>= 26;

            x1 += (int)c3;
            x3 += (int)c0;
            x6 += (int)c1;
            x8 += (int)c2;

            // One more step (as at the end of Carry), so that the result is no further out of range than that
            z[1] = x1 & M26; z[2] = x2 + (x1 >> 26);
            z[3] = x3 & M26; z[4] = x4 + (x3 >> 26);
            z[6] = x6 & M26; z[7] = x7 + (x6 >> 26);
            z[8] = x8 & M26; z[9] = x9 + (x8 >> 26);
        }

        /// <summary>Multiply two values, or a value by a small constant.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="z">The product.</param>
        public static void Mul(int[] x, int[] y, int[] z)
        {
            int x0 = x[0], y0 = y[0];
            int x1 = x[1], y1 = y[1];
            int x2 = x[2], y2 = y[2];
            int x3 = x[3], y3 = y[3];
            int x4 = x[4], y4 = y[4];

            int u0 = x[5], v0 = y[5];
            int u1 = x[6], v1 = y[6];
            int u2 = x[7], v2 = y[7];
            int u3 = x[8], v3 = y[8];
            int u4 = x[9], v4 = y[9];

            long a0  = (long)x0 * y0;
            long a1  = (long)x0 * y1
                     + (long)x1 * y0;
            long a2  = (long)x0 * y2
                     + (long)x1 * y1
                     + (long)x2 * y0;
            long a3  = (long)x1 * y2
                     + (long)x2 * y1;
            a3     <<= 1;
            a3      += (long)x0 * y3
                     + (long)x3 * y0;
            long a4  = (long)x2 * y2;
            a4     <<= 1;
            a4      += (long)x0 * y4
                     + (long)x1 * y3
                     + (long)x3 * y1
                     + (long)x4 * y0;
            long a5  = (long)x1 * y4
                     + (long)x2 * y3
                     + (long)x3 * y2
                     + (long)x4 * y1;
            a5     <<= 1;
            long a6  = (long)x2 * y4
                     + (long)x4 * y2;
            a6     <<= 1;
            a6      += (long)x3 * y3;
            long a7  = (long)x3 * y4
                     + (long)x4 * y3;
            long a8  = (long)x4 * y4;
            a8     <<= 1;

            long b0  = (long)u0 * v0;
            long b1  = (long)u0 * v1
                     + (long)u1 * v0;
            long b2  = (long)u0 * v2
                     + (long)u1 * v1
                     + (long)u2 * v0;
            long b3  = (long)u1 * v2
                     + (long)u2 * v1;
            b3     <<= 1;
            b3      += (long)u0 * v3
                     + (long)u3 * v0;
            long b4  = (long)u2 * v2;
            b4     <<= 1;
            b4      += (long)u0 * v4
                     + (long)u1 * v3
                     + (long)u3 * v1
                     + (long)u4 * v0;
            long b5  = (long)u1 * v4
                     + (long)u2 * v3
                     + (long)u3 * v2
                     + (long)u4 * v1;
            //b5     <<= 1;
            long b6  = (long)u2 * v4
                     + (long)u4 * v2;
            b6     <<= 1;
            b6      += (long)u3 * v3;
            long b7  = (long)u3 * v4
                     + (long)u4 * v3;
            long b8  = (long)u4 * v4;
            //b8     <<= 1;

            a0 -= b5 * 76;
            a1 -= b6 * 38;
            a2 -= b7 * 38;
            a3 -= b8 * 76;

            a5 -= b0;
            a6 -= b1;
            a7 -= b2;
            a8 -= b3;
            //long a9 = -b4;

            x0 += u0; y0 += v0;
            x1 += u1; y1 += v1;
            x2 += u2; y2 += v2;
            x3 += u3; y3 += v3;
            x4 += u4; y4 += v4;

            long c0  = (long)x0 * y0;
            long c1  = (long)x0 * y1
                     + (long)x1 * y0;
            long c2  = (long)x0 * y2
                     + (long)x1 * y1
                     + (long)x2 * y0;
            long c3  = (long)x1 * y2
                     + (long)x2 * y1;
            c3     <<= 1;
            c3      += (long)x0 * y3
                     + (long)x3 * y0;
            long c4  = (long)x2 * y2;
            c4     <<= 1;
            c4      += (long)x0 * y4
                     + (long)x1 * y3
                     + (long)x3 * y1
                     + (long)x4 * y0;
            long c5  = (long)x1 * y4
                     + (long)x2 * y3
                     + (long)x3 * y2
                     + (long)x4 * y1;
            c5     <<= 1;
            long c6  = (long)x2 * y4
                     + (long)x4 * y2;
            c6     <<= 1;
            c6      += (long)x3 * y3;
            long c7  = (long)x3 * y4
                     + (long)x4 * y3;
            long c8  = (long)x4 * y4;
            c8     <<= 1;

            int z8, z9;
            long t;

            t        = a8 + (c3 - a3);
            z8       = (int)t & M26; t >>= 26;
            //t       += a9 + (c4 - a4);
            t       +=      (c4 - a4) - b4;
            //z9       = (int)t & M24; t >>= 24;
            //t        = a0 + (t + ((c5 - a5) << 1)) * 19;
            z9       = (int)t & M25; t >>= 25;
            t        = a0 + (t + c5 - a5) * 38;
            z[0]     = (int)t & M26; t >>= 26;
            t       += a1 + (c6 - a6) * 38;
            z[1]     = (int)t & M26; t >>= 26;
            t       += a2 + (c7 - a7) * 38;
            z[2]     = (int)t & M25; t >>= 25;
            t       += a3 + (c8 - a8) * 38;
            z[3]     = (int)t & M26; t >>= 26;
            //t       += a4 - a9 * 38;
            t       += a4 + b4 * 38;
            z[4]     = (int)t & M25; t >>= 25;
            t       += a5 + (c0 - a0);
            z[5]     = (int)t & M26; t >>= 26;
            t       += a6 + (c1 - a1);
            z[6]     = (int)t & M26; t >>= 26;
            t       += a7 + (c2 - a2);
            z[7]     = (int)t & M25; t >>= 25;
            t       += z8;
            z[8]     = (int)t & M26; t >>= 26;
            z[9]     = z9 + (int)t;
        }

        /// <summary>Negate a value.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The negated value.</param>
        public static void Negate(int[] x, int[] z)
        {
            for (int i = 0; i < Size; ++i)
            {
                z[i] = -x[i];
            }
        }

        /// <summary>Reduce a value to its canonical form, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void Normalize(int[] z)
        {
            int x = (z[9] >> (24 - 1)) & 1;
            Reduce(z, x);
            Reduce(z, -x);
            Debug.Assert(z[9] >> 24 == 0);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Reduce a value to its canonical form, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void Normalize(Span<int> z)
        {
            int x = (z[9] >> (24 - 1)) & 1;
            Reduce(z, x);
            Reduce(z, -x);
            Debug.Assert(z[9] >> 24 == 0);
        }
#endif

        /// <summary>Set a value to one.</summary>
        /// <param name="z">The value to set.</param>
        public static void One(int[] z)
        {
            z[0] = 1;
            for (int i = 1; i < Size; ++i)
            {
                z[i] = 0;
            }
        }

        private static void PowPm5d8(int[] x, int[] rx2, int[] rz)
        {
            // z = x^((p-5)/8) = x^FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD
            // (250 1s) (1 0s) (1 1s)
            // Addition chain: [1] 2 3 5 10 15 25 50 75 125 [250]

            int[] x2 = rx2;         Sqr(x, x2);             Mul(x, x2, x2);
            int[] x3 = Create();    Sqr(x2, x3);            Mul(x, x3, x3);
            int[] x5 = x3;          Sqr(x3, 2, x5);         Mul(x2, x5, x5);
            int[] x10 = Create();   Sqr(x5, 5, x10);        Mul(x5, x10, x10);
            int[] x15 = Create();   Sqr(x10, 5, x15);       Mul(x5, x15, x15);
            int[] x25 = x5;         Sqr(x15, 10, x25);      Mul(x10, x25, x25);
            int[] x50 = x10;        Sqr(x25, 25, x50);      Mul(x25, x50, x50);
            int[] x75 = x15;        Sqr(x50, 25, x75);      Mul(x25, x75, x75);
            int[] x125 = x25;       Sqr(x75, 50, x125);     Mul(x50, x125, x125);
            int[] x250 = x50;       Sqr(x125, 125, x250);   Mul(x125, x250, x250);

            int[] t = x125;
            Sqr(x250, 2, t);
            Mul(t, x, rz);
        }

        private static void Reduce(int[] z, int x)
        {
            int t = z[9], z9 = t & M24;
            t = (t >> 24) + x;

            long cc = t * 19;
            cc += z[0]; z[0] = (int)cc & M26; cc >>= 26;
            cc += z[1]; z[1] = (int)cc & M26; cc >>= 26;
            cc += z[2]; z[2] = (int)cc & M25; cc >>= 25;
            cc += z[3]; z[3] = (int)cc & M26; cc >>= 26;
            cc += z[4]; z[4] = (int)cc & M25; cc >>= 25;
            cc += z[5]; z[5] = (int)cc & M26; cc >>= 26;
            cc += z[6]; z[6] = (int)cc & M26; cc >>= 26;
            cc += z[7]; z[7] = (int)cc & M25; cc >>= 25;
            cc += z[8]; z[8] = (int)cc & M26; cc >>= 26;
            z[9] = z9 + (int)cc;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void Reduce(Span<int> z, int x)
        {
            int t = z[9], z9 = t & M24;
            t = (t >> 24) + x;

            long cc = t * 19;
            cc += z[0]; z[0] = (int)cc & M26; cc >>= 26;
            cc += z[1]; z[1] = (int)cc & M26; cc >>= 26;
            cc += z[2]; z[2] = (int)cc & M25; cc >>= 25;
            cc += z[3]; z[3] = (int)cc & M26; cc >>= 26;
            cc += z[4]; z[4] = (int)cc & M25; cc >>= 25;
            cc += z[5]; z[5] = (int)cc & M26; cc >>= 26;
            cc += z[6]; z[6] = (int)cc & M26; cc >>= 26;
            cc += z[7]; z[7] = (int)cc & M25; cc >>= 25;
            cc += z[8]; z[8] = (int)cc & M26; cc >>= 26;
            z[9] = z9 + (int)cc;
        }
#endif

        /// <summary>Square a value, or raise it to the power 2^n.</summary>
        /// <param name="x">The value.</param>
        /// <param name="z">The result.</param>
        public static void Sqr(int[] x, int[] z)
        {
            int x0 = x[0];
            int x1 = x[1];
            int x2 = x[2];
            int x3 = x[3];
            int x4 = x[4];

            int u0 = x[5];
            int u1 = x[6];
            int u2 = x[7];
            int u3 = x[8];
            int u4 = x[9];

            int x1_2 = x1 * 2;
            int x2_2 = x2 * 2;
            int x3_2 = x3 * 2;
            int x4_2 = x4 * 2;

            long a0  = (long)x0 * x0;
            long a1  = (long)x0 * x1_2;
            long a2  = (long)x0 * x2_2
                     + (long)x1 * x1;
            long a3  = (long)x1_2 * x2_2
                     + (long)x0 * x3_2;
            long a4  = (long)x2 * x2_2
                     + (long)x0 * x4_2
                     + (long)x1 * x3_2;
            long a5  = (long)x1_2 * x4_2
                     + (long)x2_2 * x3_2;
            long a6  = (long)x2_2 * x4_2
                     + (long)x3 * x3;
            long a7  = (long)x3 * x4_2;
            long a8  = (long)x4 * x4_2;

            int u1_2 = u1 * 2;
            int u2_2 = u2 * 2;
            int u3_2 = u3 * 2;
            int u4_2 = u4 * 2;

            long b0  = (long)u0 * u0;
            long b1  = (long)u0 * u1_2;
            long b2  = (long)u0 * u2_2
                     + (long)u1 * u1;
            long b3  = (long)u1_2 * u2_2
                     + (long)u0 * u3_2;
            long b4  = (long)u2 * u2_2
                     + (long)u0 * u4_2
                     + (long)u1 * u3_2;
            long b5  = (long)u1_2 * u4_2
                     + (long)u2_2 * u3_2;
            long b6  = (long)u2_2 * u4_2
                     + (long)u3 * u3;
            long b7  = (long)u3 * u4_2;
            long b8  = (long)u4 * u4_2;

            a0 -= b5 * 38;
            a1 -= b6 * 38;
            a2 -= b7 * 38;
            a3 -= b8 * 38;

            a5 -= b0;
            a6 -= b1;
            a7 -= b2;
            a8 -= b3;
            //long a9 = -b4;

            x0 += u0;
            x1 += u1;
            x2 += u2;
            x3 += u3;
            x4 += u4;

            x1_2 = x1 * 2;
            x2_2 = x2 * 2;
            x3_2 = x3 * 2;
            x4_2 = x4 * 2;

            long c0  = (long)x0 * x0;
            long c1  = (long)x0 * x1_2;
            long c2  = (long)x0 * x2_2
                     + (long)x1 * x1;
            long c3  = (long)x1_2 * x2_2
                     + (long)x0 * x3_2;
            long c4  = (long)x2 * x2_2
                     + (long)x0 * x4_2
                     + (long)x1 * x3_2;
            long c5  = (long)x1_2 * x4_2
                     + (long)x2_2 * x3_2;
            long c6  = (long)x2_2 * x4_2
                     + (long)x3 * x3;
            long c7  = (long)x3 * x4_2;
            long c8  = (long)x4 * x4_2;

            int z8, z9;
            long t;

            t        = a8 + (c3 - a3);
            z8       = (int)t & M26; t >>= 26;
            //t       += a9 + (c4 - a4);
            t       +=      (c4 - a4) - b4;
            //z9       = (int)t & M24; t >>= 24;
            //t        = a0 + (t + ((c5 - a5) << 1)) * 19;
            z9       = (int)t & M25; t >>= 25;
            t        = a0 + (t + c5 - a5) * 38;
            z[0]     = (int)t & M26; t >>= 26;
            t       += a1 + (c6 - a6) * 38;
            z[1]     = (int)t & M26; t >>= 26;
            t       += a2 + (c7 - a7) * 38;
            z[2]     = (int)t & M25; t >>= 25;
            t       += a3 + (c8 - a8) * 38;
            z[3]     = (int)t & M26; t >>= 26;
            //t       += a4 - a9 * 38;
            t       += a4 + b4 * 38;
            z[4]     = (int)t & M25; t >>= 25;
            t       += a5 + (c0 - a0);
            z[5]     = (int)t & M26; t >>= 26;
            t       += a6 + (c1 - a1);
            z[6]     = (int)t & M26; t >>= 26;
            t       += a7 + (c2 - a2);
            z[7]     = (int)t & M25; t >>= 25;
            t       += z8;
            z[8]     = (int)t & M26; t >>= 26;
            z[9]     = z9 + (int)t;
        }

        /// <summary>Square a value, or raise it to the power 2^n.</summary>
        /// <param name="x">The value.</param>
        /// <param name="n">The number of squarings.</param>
        /// <param name="z">The result.</param>
        public static void Sqr(int[] x, int n, int[] z)
        {
            Debug.Assert(n > 0);

            Sqr(x, z);

            while (--n > 0)
            {
                Sqr(z, z);
            }
        }

        /// <summary>
        /// Calculate a square root of u/v if one exists, otherwise a square root of i.u/v, in constant time.
        /// </summary>
        /// <remarks>
        /// Here i is the square root of -1 given by 2^((p - 1)/4). If v is zero the result is zero, and u/v is reported
        /// as a square only if u is also zero.
        /// </remarks>
        /// <param name="u">The numerator.</param>
        /// <param name="v">The denominator.</param>
        /// <param name="z">The result.</param>
        /// <returns>Non-zero (all bits set) if u/v is a square, zero otherwise.</returns>
        public static int SqrtRatio(int[] u, int[] v, int[] z)
        {
            int[] uv3 = Create();
            int[] uv7 = Create();

            Mul(u, v, uv3);
            Sqr(v, uv7);
            Mul(uv3, uv7, uv3);
            Sqr(uv7, uv7);
            Mul(uv7, uv3, uv7);

            int[] t = Create();
            int[] x = Create();
            PowPm5d8(uv7, t, x);
            Mul(x, uv3, x);

            // v.x^2 is one of { u, -u, i.u, -i.u }
            int[] vx2 = Create();
            Sqr(x, vx2);
            Mul(vx2, v, vx2);

            Sub(vx2, u, t);
            Normalize(t);
            int isPos = IsZero(t);

            Add(vx2, u, t);
            Normalize(t);
            int isNeg = IsZero(t);

            Mul(u, RootNegOne, t);
            Add(vx2, t, t);
            Normalize(t);
            int isNegRoot = IsZero(t);

            // Multiplying x by i negates v.x^2, leaving it as either u or i.u
            Mul(x, RootNegOne, t);
            CMov(isNeg | isNegRoot, t, 0, x, 0);
            Copy(x, 0, z, 0);

            return isPos | isNeg;
        }

        /// <summary>Calculate the square root of u/v, if it exists, in variable time.</summary>
        /// <param name="u">The numerator.</param>
        /// <param name="v">The denominator.</param>
        /// <param name="z">The result.</param>
        /// <returns>true if the square root exists, false otherwise.</returns>
        public static bool SqrtRatioVar(int[] u, int[] v, int[] z)
        {
            int[] uv3 = Create();
            int[] uv7 = Create();

            Mul(u, v, uv3);
            Sqr(v, uv7);
            Mul(uv3, uv7, uv3);
            Sqr(uv7, uv7);
            Mul(uv7, uv3, uv7);

            int[] t = Create();
            int[] x = Create();
            PowPm5d8(uv7, t, x);
            Mul(x, uv3, x);

            int[] vx2 = Create();
            Sqr(x, vx2);
            Mul(vx2, v, vx2);

            Sub(vx2, u, t);
            Normalize(t);
            if (IsZeroVar(t))
            {
                Copy(x, 0, z, 0);
                return true;
            }

            Add(vx2, u, t);
            Normalize(t);
            if (IsZeroVar(t))
            {
                Mul(x, RootNegOne, z);
                return true;
            }

            return false;
        }

        /// <summary>Calculate z = x - y.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="z">The difference.</param>
#if NETSTANDARD1_0_OR_GREATER || NETCOREAPP1_0_OR_GREATER
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
#endif
        public static void Sub(int[] x, int[] y, int[] z)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var Z = MemoryMarshal.AsBytes(z.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector256<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector256<int>>(Y);

                var R0 = Avx2.Subtract(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z, in R0);
#else
                MemoryMarshal.Write(Z, ref R0);
#endif

                z[8] = x[8] - y[8];
                z[9] = x[9] - y[9];

                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
                var X = MemoryMarshal.AsBytes(x.AsSpan(0, 8));
                var Y = MemoryMarshal.AsBytes(y.AsSpan(0, 8));
                var Z = MemoryMarshal.AsBytes(z.AsSpan(0, 8));

                var X0 = MemoryMarshal.Read<Vector128<int>>(X);
                var Y0 = MemoryMarshal.Read<Vector128<int>>(Y);

                var R0 = Sse2.Subtract(X0, Y0);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z, in R0);
#else
                MemoryMarshal.Write(Z, ref R0);
#endif

                var X1 = MemoryMarshal.Read<Vector128<int>>(X[0x10..]);
                var Y1 = MemoryMarshal.Read<Vector128<int>>(Y[0x10..]);

                var R1 = Sse2.Subtract(X1, Y1);

#if NET8_0_OR_GREATER
                MemoryMarshal.Write(Z[0x10..], in R1);
#else
                MemoryMarshal.Write(Z[0x10..], ref R1);
#endif

                z[8] = x[8] - y[8];
                z[9] = x[9] - y[9];

                return;
            }
#endif

            {
                for (int i = 0; i < Size; ++i)
                {
                    z[i] = x[i] - y[i];
                }
            }
        }

        /// <summary>Subtract one from the value, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void SubOne(int[] z)
        {
            z[0] -= 1;
        }

        /// <summary>Set a value to zero.</summary>
        /// <param name="z">The value to set.</param>
        public static void Zero(int[] z)
        {
            for (int i = 0; i < Size; ++i)
            {
                z[i] = 0;
            }
        }
    }
}
