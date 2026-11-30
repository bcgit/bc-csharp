using System;
using System.Diagnostics;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc7748
{
    using F = X25519Field;

    /// <summary>Implementation of the X25519 function (RFC 7748).</summary>
    public static class X25519
    {
        /// <summary>The <c>PointSize</c> constant, with the value <c>32</c>.</summary>
        public const int PointSize = 32;
        /// <summary>The <c>ScalarSize</c> constant, with the value <c>32</c>.</summary>
        public const int ScalarSize = 32;

        private const int C_A = 486662;
        private const int C_A24 = (C_A + 2)/4;

        //private static readonly int[] SqrtNeg486664 = { 0x03457E06, 0x03812ABF, 0x01A82CC6, 0x028A5BE8, 0x018B43A7,
        //    0x03FC4F7E, 0x02C23700, 0x006BBD27, 0x03A30500, 0x001E4DDB };

        /// <summary>Calculate the shared secret from a private key and the public value of the other party.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="u">The u-coordinate of the input point.</param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which the coordinate starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        /// <returns>true if the result is not the all-zero value, false otherwise.</returns>
        public static bool CalculateAgreement(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff)
        {
            ScalarMult(k, kOff, u, uOff, r, rOff);
            return !Arrays.AreAllZeroes(r, rOff, PointSize);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Calculate the shared secret from a private key and the public value of the other party.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="u">The u-coordinate of the input point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <returns>true if the result is not the all-zero value, false otherwise.</returns>
        public static bool CalculateAgreement(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            r = r[..PointSize];
            ScalarMult(k, u, r);
            return !Arrays.AreAllZeroes(r);
        }
#endif

        /// <summary>Clamp a private key in place, as required by the algorithm.</summary>
        /// <param name="k">The private key to clamp.</param>
        public static void ClampPrivateKey(byte[] k)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ClampPrivateKey(k.AsSpan(0, ScalarSize));
#else
            if (k == null)
                throw new ArgumentNullException(nameof(k));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            k[0             ] &= 0xF8;
            k[ScalarSize - 1] &= 0x7F;
            k[ScalarSize - 1] |= 0x40;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Clamp a private key in place, as required by the algorithm.</summary>
        /// <param name="k">The private key to clamp.</param>
        public static void ClampPrivateKey(Span<byte> k)
        {
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            k[0             ] &= 0xF8;
            k[ScalarSize - 1] &= 0x7F;
            k[ScalarSize - 1] |= 0x40;
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void DecodeScalar(ReadOnlySpan<byte> k, Span<uint> n)
        {
            for (int i = 0; i < 8; ++i)
            {
                n[i] = F.Decode32(k[(i * 4)..]);
            }

            n[0] &= 0xFFFFFFF8U;
            n[7] &= 0x7FFFFFFFU;
            n[7] |= 0x40000000U;
        }
#else
        private static void DecodeScalar(byte[] k, int kOff, uint[] n)
        {
            for (int i = 0; i < 8; ++i)
            {
                n[i] = F.Decode32(k, kOff + i * 4);
            }

            n[0] &= 0xFFFFFFF8U;
            n[7] &= 0x7FFFFFFFU;
            n[7] |= 0x40000000U;
        }
#endif

        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key.</param>
        public static void GeneratePrivateKey(SecureRandom random, byte[] k)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            GeneratePrivateKey(random, k.AsSpan(0, ScalarSize));
#else
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k == null)
                throw new ArgumentNullException(nameof(k));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);

            ClampPrivateKey(k);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key.</param>
        public static void GeneratePrivateKey(SecureRandom random, Span<byte> k)
        {
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);

            ClampPrivateKey(k);
        }
#endif

        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="r">The buffer to receive the public key.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void GeneratePublicKey(byte[] k, int kOff, byte[] r, int rOff) =>
            ScalarMultBase(k, kOff, r, rOff);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="r">The buffer to receive the public key.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> k, Span<byte> r) => ScalarMultBase(k, r);
#endif

        private static void PointDouble(int[] x, int[] z)
        {
            int[] a = F.Create();
            int[] b = F.Create();

            F.Apm(x, z, a, b);
            F.Sqr(a, a);
            F.Sqr(b, b);
            F.Mul(a, b, x);
            F.Sub(a, b, a);
            F.Mul(a, C_A24, z);
            F.Add(z, b, z);
            F.Mul(z, a, z);
        }

        /// <summary>
        /// Perform the precomputation needed for fast scalar multiplication of the base point, which is otherwise done
        /// on first use.
        /// </summary>
        public static void Precompute() => Ed25519.Precompute();

        /// <summary>Multiply a point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="u">The u-coordinate of the point.</param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which the coordinate starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void ScalarMult(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMult(k.AsSpan(kOff, ScalarSize), u.AsSpan(uOff, PointSize), r.AsSpan(rOff, PointSize));
#else
            Arrays.ValidateSegment(k, kOff, ScalarSize);
            Arrays.ValidateSegment(u, uOff, PointSize);
            Arrays.ValidateSegment(r, rOff, PointSize);

            uint[] n = new uint[8];     DecodeScalar(k, kOff, n);

            int[] x1 = F.Create();      F.Decode255(u, uOff, x1, 0);
            int[] x2 = F.Create();      F.Copy(x1, 0, x2, 0);
            int[] z2 = F.Create();      z2[0] = 1;
            int[] x3 = F.Create();      x3[0] = 1;
            int[] z3 = F.Create();

            int[] t1 = F.Create();
            int[] t2 = F.Create();

            Debug.Assert(n[7] >> 30 == 1U);

            int bit = 254, swap = 1;
            do
            {
                F.Apm(x3, z3, t1, x3);
                F.Apm(x2, z2, z3, x2);
                F.Mul(t1, x2, t1);
                F.Mul(x3, z3, x3);
                F.Sqr(z3, z3);
                F.Sqr(x2, x2);

                F.Sub(z3, x2, t2);
                F.Mul(t2, C_A24, z2);
                F.Add(z2, x2, z2);
                F.Mul(z2, t2, z2);
                F.Mul(x2, z3, x2);

                F.Apm(t1, x3, x3, z3);
                F.Sqr(x3, x3);
                F.Sqr(z3, z3);
                F.Mul(z3, x1, z3);

                --bit;

                int word = bit >> 5, shift = bit & 0x1F;
                int kt = (int)(n[word] >> shift) & 1;
                swap ^= kt;
                F.CSwap(swap, x2, x3);
                F.CSwap(swap, z2, z3);
                swap = kt;
            }
            while (bit >= 3);

            Debug.Assert(swap == 0);

            for (int i = 0; i < 3; ++i)
            {
                PointDouble(x2, z2);
            }

            F.Inv(z2, z2);
            F.Mul(x2, z2, x2);

            F.Normalize(x2);
            F.Encode(x2, r, rOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Multiply a point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="u">The u-coordinate of the point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        public static void ScalarMult(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            // TODO[api] Exact length check
            if (k.Length < ScalarSize)
                throw new ArgumentException(nameof(k));
            // TODO[api] Exact length check
            if (u.Length < PointSize)
                throw new ArgumentException(nameof(u));
            // TODO[api] Exact length check
            if (r.Length < PointSize)
                throw new ArgumentException(nameof(r));

            uint[] n = new uint[8];     DecodeScalar(k, n);

            int[] x1 = F.Create();      F.Decode255(u, x1);
            int[] x2 = F.Create();      F.Copy(x1, 0, x2, 0);
            int[] z2 = F.Create();      z2[0] = 1;
            int[] x3 = F.Create();      x3[0] = 1;
            int[] z3 = F.Create();

            int[] t1 = F.Create();
            int[] t2 = F.Create();

            Debug.Assert(n[7] >> 30 == 1U);

            int bit = 254, swap = 1;
            do
            {
                F.Apm(x3, z3, t1, x3);
                F.Apm(x2, z2, z3, x2);
                F.Mul(t1, x2, t1);
                F.Mul(x3, z3, x3);
                F.Sqr(z3, z3);
                F.Sqr(x2, x2);

                F.Sub(z3, x2, t2);
                F.Mul(t2, C_A24, z2);
                F.Add(z2, x2, z2);
                F.Mul(z2, t2, z2);
                F.Mul(x2, z3, x2);

                F.Apm(t1, x3, x3, z3);
                F.Sqr(x3, x3);
                F.Sqr(z3, z3);
                F.Mul(z3, x1, z3);

                --bit;

                int word = bit >> 5, shift = bit & 0x1F;
                int kt = (int)(n[word] >> shift) & 1;
                swap ^= kt;
                F.CSwap(swap, x2, x3);
                F.CSwap(swap, z2, z3);
                swap = kt;
            }
            while (bit >= 3);

            Debug.Assert(swap == 0);

            for (int i = 0; i < 3; ++i)
            {
                PointDouble(x2, z2);
            }

            F.Inv(z2, z2);
            F.Mul(x2, z2, x2);

            F.Normalize(x2);
            F.Encode(x2, r);
        }
#endif

        /// <summary>Multiply the base point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void ScalarMultBase(byte[] k, int kOff, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMultBase(k.AsSpan(kOff, ScalarSize), r.AsSpan(rOff, PointSize));
#else
            // Equivalent (but much slower)
            //byte[] u = new byte[PointSize];
            //u[0] = 9;

            //ScalarMult(k, kOff, u, 0, r, rOff);

            Arrays.ValidateSegment(k, kOff, ScalarSize);
            Arrays.ValidateSegment(r, rOff, PointSize);

            int[] y = F.Create();
            int[] z = F.Create();

            Ed25519.ScalarMultBaseYZ(k, kOff, y, z);

            F.Apm(z, y, y, z);

            F.Inv(z, z);
            F.Mul(y, z, y);

            F.Normalize(y);
            F.Encode(y, r, rOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Multiply the base point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="r">The buffer to receive the result.</param>
        public static void ScalarMultBase(ReadOnlySpan<byte> k, Span<byte> r)
        {
            // Equivalent (but much slower)
            //Span<byte> u = stackalloc byte[PointSize];
            //u[0] = 9;

            //ScalarMult(k, u, r);

            // TODO[api] Exact length check
            if (k.Length < ScalarSize)
                throw new ArgumentException(nameof(k));
            // TODO[api] Exact length check
            if (r.Length < PointSize)
                throw new ArgumentException(nameof(r));

            int[] y = F.Create();
            int[] z = F.Create();

            Ed25519.ScalarMultBaseYZ(k, y.AsSpan(), z.AsSpan());

            F.Apm(z, y, y, z);

            F.Inv(z, z);
            F.Mul(y, z, y);

            F.Normalize(y);
            F.Encode(y, r);
        }
#endif

        /// <summary>
        /// The Elligator 2 map to this curve, as specified in
        /// <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 6.7.1, with Z == 2).
        /// </summary>
        /// <remarks>
        /// A field element is given as <see cref="PointSize"/> bytes and decoded as a u-coordinate is: little-endian,
        /// ignoring the top bit and accepting values that are not fully reduced, so that every input is valid. Points
        /// are output as the u-coordinate only, with zero for the neutral element. The calculations are constant
        /// time.
        /// </remarks>
        public static class Elligator2
        {
            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">
            /// The two field elements, one after the other (2 * <see cref="PointSize"/> bytes).
            /// </param>
            /// <param name="fesOff">The offset into <paramref name="fes"/> at which the first one starts.</param>
            /// <param name="r">The buffer to receive the result (<see cref="PointSize"/> bytes).</param>
            /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
            public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] r, int rOff)
            {
                Arrays.ValidateSegment(fes, fesOff, PointSize * 2);
                Arrays.ValidateSegment(r, rOff, PointSize);

                int[] fe0 = F.Create();
                int[] fe1 = F.Create();
                F.Decode255(fes, fesOff, fe0, 0);
                F.Decode255(fes, fesOff + PointSize, fe1, 0);

                int[] u = F.Create();
                int[] z = F.Create();
                Ed25519.Elligator2.MapSumToSubgroupYZ(fe0, fe1, u, z);
                ConvertToU(u, z);

                F.Encode(u, r, rOff);
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">
            /// The two field elements, one after the other (exactly 2 * <see cref="PointSize"/> bytes).
            /// </param>
            /// <param name="r">The buffer to receive the result (exactly <see cref="PointSize"/> bytes).</param>
            public static void MapSumToSubgroup(ReadOnlySpan<byte> fes, Span<byte> r)
            {
                if (fes.Length != PointSize * 2)
                    throw new ArgumentException("invalid length", nameof(fes));
                if (r.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(r));

                int[] fe0 = F.Create();
                int[] fe1 = F.Create();
                F.Decode255(fes, fe0);
                F.Decode255(fes[PointSize..], fe1);

                int[] u = F.Create();
                int[] z = F.Create();
                Ed25519.Elligator2.MapSumToSubgroupYZ(fe0, fe1, u, z);
                ConvertToU(u, z);

                F.Encode(u, r);
            }
#endif

            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (<see cref="PointSize"/> bytes).</param>
            /// <param name="feOff">The offset into <paramref name="fe"/> at which it starts.</param>
            /// <param name="r">The buffer to receive the result (<see cref="PointSize"/> bytes).</param>
            /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
            public static void MapToSubgroup(byte[] fe, int feOff, byte[] r, int rOff)
            {
                Arrays.ValidateSegment(fe, feOff, PointSize);
                Arrays.ValidateSegment(r, rOff, PointSize);

                int[] fe0 = F.Create();
                F.Decode255(fe, feOff, fe0, 0);

                int[] u = F.Create();
                int[] z = F.Create();
                Ed25519.Elligator2.MapToSubgroupYZ(fe0, u, z);
                ConvertToU(u, z);

                F.Encode(u, r, rOff);
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (exactly <see cref="PointSize"/> bytes).</param>
            /// <param name="r">The buffer to receive the result (exactly <see cref="PointSize"/> bytes).</param>
            public static void MapToSubgroup(ReadOnlySpan<byte> fe, Span<byte> r)
            {
                if (fe.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(fe));
                if (r.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(r));

                int[] fe0 = F.Create();
                F.Decode255(fe, fe0);

                int[] u = F.Create();
                int[] z = F.Create();
                Ed25519.Elligator2.MapToSubgroupYZ(fe0, u, z);
                ConvertToU(u, z);

                F.Encode(u, r);
            }
#endif

            private static void ConvertToU(int[] u, int[] z)
            {
                /*
                 * The rational map between this curve and edwards25519 is a group isomorphism, and RFC 9380 defines
                 * the Elligator 2 map to edwards25519 as the map to this curve followed by that rational map. So we
                 * take the edwards25519 result (y / z, with y held in u on entry) and calculate
                 * u = (1 + y) / (1 - y) = (z + y) / (z - y), as for ScalarMultBase. For the neutral element z - y is
                 * zero, as is its "inverse", giving u = 0.
                 */
                F.Apm(z, u, u, z);

                F.Inv(z, z);
                F.Mul(u, z, u);

                F.Normalize(u);
            }
        }
    }
}
