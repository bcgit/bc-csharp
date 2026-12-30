#if NET5_0_OR_GREATER
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using AdvSimd = System.Runtime.Intrinsics.Arm.AdvSimd;

namespace Org.BouncyCastle.Crypto.Macs
{
    /// <summary>Bulk block processing for <see cref="Poly1305"/> using AdvSimd.</summary>
    /// <remarks>
    /// The blocks are split across two lanes (the odd blocks in one, the even blocks in the other), each evaluated
    /// by Horner's rule in r^2 and then combined, as in the public domain SIMD implementations by Andrew M
    /// (@floodyberry). All state is in the radix 2^26 representation of <see cref="Poly1305"/>: the accumulator is
    /// taken from, and returned to, the scalar code on every call, and nothing is kept between calls.
    /// <para/>
    /// The multiplies are restructured around AdvSimd's widening multiply-accumulate, which takes adjacent 32-bit
    /// lanes: the two limbs of each accumulator vector are compacted together once per multiply, and each of the 25
    /// products per block is a single widening multiply-add where the SSE2 code uses one pmuludq.
    /// </remarks>
    internal static class Poly1305_Arm64
    {
        internal static bool IsSupported =>
            Org.BouncyCastle.Runtime.Intrinsics.Arm.AdvSimd.Arm64.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian;

        /// <summary>The shortest input worth passing to <see cref="ProcessBlocks"/>; each call has a fixed cost
        /// (the powers of r, and combining the lanes), so shorter runs are better left to the scalar code. The
        /// x64 code measured the two as about equal at this length; on an AWS Graviton2 (Neoverse-N1) the SIMD
        /// path was about 1.7x faster than the scalar one at this length.</summary>
        internal const int MinLength = 128;

        private const uint M26 = 0x03FFFFFFU;

        /// <summary>Process pairs of whole blocks from the start of the input (at least 32 bytes), updating the
        /// accumulator exactly as processing them one at a time would.</summary>
        /// <remarks>
        /// Limb bounds: r0..r4 &lt; 2^26 (as clamped); h0..h4 &lt; 2^26 + 2^6 on entry; on exit h1 &lt;= 2^26 and the
        /// other limbs of h are below 2^26.
        /// </remarks>
        /// <returns>The number of bytes processed: the largest multiple of 32 not exceeding the input length.
        /// </returns>
        internal static int ProcessBlocks(ReadOnlySpan<byte> input, uint r0, uint r1, uint r2, uint r3, uint r4,
            ref uint h0, ref uint h1, ref uint h2, ref uint h3, ref uint h4)
        {
            Debug.Assert(input.Length >= 32);

            int length = input.Length & -32;
            input = input[..length];

            // r^2 and r^4; limbs <= 2^26, so 5 times a limb fits easily in 32 bits.
            Square(r0, r1, r2, r3, r4, out uint u0, out uint u1, out uint u2, out uint u3, out uint u4);
            Square(u0, u1, u2, u3, u4, out uint w0, out uint w1, out uint w2, out uint w3, out uint w4);

            var mask = Vector128.Create((ulong)M26);
            var hiBit = Vector128.Create(1UL << 24);

            // Lane 0 takes the odd blocks (starting from the accumulator plus the first block), lane 1 the even ones.
            // Limbs of x are below 2^27 + 2^6 here, and below 2^26 + 2^10 after each Reduce.
            LoadBlocks(input, mask, hiBit, out var x0, out var x1, out var x2, out var x3, out var x4);
            x0 = AdvSimd.Add(x0, Vector128.CreateScalar(h0).AsUInt64());
            x1 = AdvSimd.Add(x1, Vector128.CreateScalar(h1).AsUInt64());
            x2 = AdvSimd.Add(x2, Vector128.CreateScalar(h2).AsUInt64());
            x3 = AdvSimd.Add(x3, Vector128.CreateScalar(h3).AsUInt64());
            x4 = AdvSimd.Add(x4, Vector128.CreateScalar(h4).AsUInt64());
            input = input[32..];

            // Multipliers are 9 values: the limbs y0..y4, then 5 * y1..y4 (for the terms that wrap around 2^130).
            var p0 = Broadcast(u0);
            var p1 = Broadcast(u1);
            var p2 = Broadcast(u2);
            var p3 = Broadcast(u3);
            var p4 = Broadcast(u4);
            var p5 = Broadcast(u1 * 5);
            var p6 = Broadcast(u2 * 5);
            var p7 = Broadcast(u3 * 5);
            var p8 = Broadcast(u4 * 5);

            Vector128<ulong> t0, t1, t2, t3, t4;

            if (input.Length >= 64)
            {
                var q0 = Broadcast(w0);
                var q1 = Broadcast(w1);
                var q2 = Broadcast(w2);
                var q3 = Broadcast(w3);
                var q4 = Broadcast(w4);
                var q5 = Broadcast(w1 * 5);
                var q6 = Broadcast(w2 * 5);
                var q7 = Broadcast(w3 * 5);
                var q8 = Broadcast(w4 * 5);

                // x = x * r^4 + m * r^2 + m', for the next two pairs of blocks m, m'. Two Horner steps in r^2, with
                // only the multiplication by r^4 on the critical path, and a single reduction.
                do
                {
                    // Each sum of products is below 21 * (2^27 + 2^6) * 2^26 < 2^57.5 (for x), or 21 * 2^52 (for m).
                    LoadBlocks(input[32..], mask, hiBit, out t0, out t1, out t2, out t3, out t4);
                    MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                        q0, q1, q2, q3, q4, q5, q6, q7, q8);

                    LoadBlocks(input, mask, hiBit, out var m0, out var m1, out var m2, out var m3, out var m4);
                    MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, m0, m1, m2, m3, m4,
                        p0, p1, p2, p3, p4, p5, p6, p7, p8);

                    Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

                    x0 = t0;
                    x1 = t1;
                    x2 = t2;
                    x3 = t3;
                    x4 = t4;

                    input = input[64..];
                }
                while (input.Length >= 64);
            }

            if (input.Length >= 32)
            {
                // x = x * r^2 + m, for the last pair of blocks m.
                LoadBlocks(input, mask, hiBit, out t0, out t1, out t2, out t3, out t4);
                MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                    p0, p1, p2, p3, p4, p5, p6, p7, p8);
                Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

                x0 = t0;
                x1 = t1;
                x2 = t2;
                x3 = t3;
                x4 = t4;
            }

            // x *= [r^2, r], which brings both lanes to the same power of r.
            p0 = Pair(u0, r0);
            p1 = Pair(u1, r1);
            p2 = Pair(u2, r2);
            p3 = Pair(u3, r3);
            p4 = Pair(u4, r4);
            p5 = Pair(u1 * 5, r1 * 5);
            p6 = Pair(u2 * 5, r2 * 5);
            p7 = Pair(u3 * 5, r3 * 5);
            p8 = Pair(u4 * 5, r4 * 5);

            t0 = Vector128<ulong>.Zero;
            t1 = Vector128<ulong>.Zero;
            t2 = Vector128<ulong>.Zero;
            t3 = Vector128<ulong>.Zero;
            t4 = Vector128<ulong>.Zero;

            MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                p0, p1, p2, p3, p4, p5, p6, p7, p8);
            Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

            // Add the lanes; each sum is below 2^27 + 2^11.
            uint z0 = AddLanes(t0);
            uint z1 = AddLanes(t1);
            uint z2 = AddLanes(t2);
            uint z3 = AddLanes(t3);
            uint z4 = AddLanes(t4);

            // Carry back to the scalar code's bounds. These are all additions, so a limb that ends up at (or above)
            // 2^26 is still counted correctly.
            z1 += z0 >> 26; z0 &= M26;
            z2 += z1 >> 26; z1 &= M26;
            z3 += z2 >> 26; z2 &= M26;
            z4 += z3 >> 26; z3 &= M26;
            z0 += (z4 >> 26) * 5; z4 &= M26;
            z1 += z0 >> 26; z0 &= M26;

            h0 = z0;
            h1 = z1;
            h2 = z2;
            h3 = z3;
            h4 = z4;

            return length;
        }

        /// <summary>Square a value with limbs &lt;= 2^26; all limbs of the result are &lt;= 2^26.</summary>
        private static void Square(uint x0, uint x1, uint x2, uint x3, uint x4, out uint z0, out uint z1, out uint z2,
            out uint z3, out uint z4)
        {
            uint d0 = x0 << 1, d1 = x1 << 1, d2 = x2 << 1, d3 = x3 << 1;
            uint v3 = x3 * 5, v4 = x4 * 5;

            // Each product is below 2^27 * 5 * 2^26 < 2^55.4, each sum below 2^57.
            ulong t0 = (ulong)x0 * x0 + (ulong)d1 * v4 + (ulong)d2 * v3;
            ulong t1 = (ulong)d0 * x1 + (ulong)d2 * v4 + (ulong)x3 * v3;
            ulong t2 = (ulong)d0 * x2 + (ulong)x1 * x1 + (ulong)d3 * v4;
            ulong t3 = (ulong)d0 * x3 + (ulong)d1 * x2 + (ulong)x4 * v4;
            ulong t4 = (ulong)d0 * x4 + (ulong)d1 * x3 + (ulong)x2 * x2;

            t1 += t0 >> 26; z0 = (uint)t0 & M26;
            t2 += t1 >> 26; z1 = (uint)t1 & M26;
            t3 += t2 >> 26; z2 = (uint)t2 & M26;
            t4 += t3 >> 26; z3 = (uint)t3 & M26;
            z4 = (uint)t4 & M26;

            // The carry out of the top limb is below 2^31, so t0 < 2^34 and the carries from here on are small.
            t0 = z0 + (t4 >> 26) * 5;
            z0 = (uint)t0 & M26;
            z1 += (uint)(t0 >> 26);
            z2 += z1 >> 26; z1 &= M26;
            z3 += z2 >> 26; z2 &= M26;
            z4 += z3 >> 26; z3 &= M26;
        }

        /// <summary>Load 2 blocks, one per lane, as limbs below 2^26 (including the 2^128 bit of each block).
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void LoadBlocks(ReadOnlySpan<byte> input, Vector128<ulong> mask, Vector128<ulong> hiBit,
            out Vector128<ulong> m0, out Vector128<ulong> m1, out Vector128<ulong> m2, out Vector128<ulong> m3,
            out Vector128<ulong> m4)
        {
            var b0 = MemoryMarshal.Read<Vector128<ulong>>(input);
            var b1 = MemoryMarshal.Read<Vector128<ulong>>(input[16..]);

            var lo = AdvSimd.Arm64.ZipLow(b0, b1);
            var hi = AdvSimd.Arm64.ZipHigh(b0, b1);
            var mid = AdvSimd.Or(AdvSimd.ShiftRightLogical(lo, 52), AdvSimd.ShiftLeftLogical(hi, 12));

            m0 = AdvSimd.And(lo, mask);
            m1 = AdvSimd.And(AdvSimd.ShiftRightLogical(lo, 26), mask);
            m2 = AdvSimd.And(mid, mask);
            m3 = AdvSimd.And(AdvSimd.ShiftRightLogical(mid, 26), mask);
            m4 = AdvSimd.Or(AdvSimd.ShiftRightLogical(hi, 40), hiBit);
        }

        /// <summary>Two copies of the value, one per lane, for the widening multiplies, which read adjacent 32-bit
        /// lanes (the SSE2 code instead strides the value across the 64-bit lanes for pmuludq).</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector64<uint> Broadcast(uint y) => Vector64.Create(y, y);

        /// <summary>One multiplier per lane for the widening multiplies (the final combine brings the lanes to
        /// the same power of r with different multipliers in each).</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector64<uint> Pair(uint lane0, uint lane1) => Vector64.Create(lane0, lane1);

        /// <summary>t += x * y (mod 2^130 - 5) in each lane, where y0..y4 are the limbs of y and y5..y8 are 5 times
        /// y1..y4. Limbs of x and y must be below 2^32.</summary>
        /// <remarks>
        /// Each of the 25 products is a single widening multiply-accumulate; one product is added per statement,
        /// so the JIT needs only a single temporary, as in the SSE2 code.
        /// </remarks>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void MultiplyAdd(ref Vector128<ulong> t0, ref Vector128<ulong> t1, ref Vector128<ulong> t2,
            ref Vector128<ulong> t3, ref Vector128<ulong> t4, Vector128<ulong> x0, Vector128<ulong> x1,
            Vector128<ulong> x2, Vector128<ulong> x3, Vector128<ulong> x4, Vector64<uint> y0, Vector64<uint> y1,
            Vector64<uint> y2, Vector64<uint> y3, Vector64<uint> y4, Vector64<uint> y5, Vector64<uint> y6,
            Vector64<uint> y7, Vector64<uint> y8)
        {
            // Each limb sits in the low half of a 64-bit lane, while the widening multiplies read adjacent 32-bit
            // lanes, so compact the two limbs of each vector together once; every product below is then a single
            // widening multiply-accumulate.
            var z0 = AdvSimd.Arm64.ZipLow(x0.AsUInt32().GetLower(), x0.AsUInt32().GetUpper());
            var z1 = AdvSimd.Arm64.ZipLow(x1.AsUInt32().GetLower(), x1.AsUInt32().GetUpper());
            var z2 = AdvSimd.Arm64.ZipLow(x2.AsUInt32().GetLower(), x2.AsUInt32().GetUpper());
            var z3 = AdvSimd.Arm64.ZipLow(x3.AsUInt32().GetLower(), x3.AsUInt32().GetUpper());
            var z4 = AdvSimd.Arm64.ZipLow(x4.AsUInt32().GetLower(), x4.AsUInt32().GetUpper());

            t0 = AdvSimd.MultiplyWideningLowerAndAdd(t0, z0, y0);
            t1 = AdvSimd.MultiplyWideningLowerAndAdd(t1, z0, y1);
            t0 = AdvSimd.MultiplyWideningLowerAndAdd(t0, z1, y8);
            t1 = AdvSimd.MultiplyWideningLowerAndAdd(t1, z1, y0);
            t0 = AdvSimd.MultiplyWideningLowerAndAdd(t0, z2, y7);
            t1 = AdvSimd.MultiplyWideningLowerAndAdd(t1, z2, y8);
            t0 = AdvSimd.MultiplyWideningLowerAndAdd(t0, z3, y6);
            t1 = AdvSimd.MultiplyWideningLowerAndAdd(t1, z3, y7);
            t0 = AdvSimd.MultiplyWideningLowerAndAdd(t0, z4, y5);
            t1 = AdvSimd.MultiplyWideningLowerAndAdd(t1, z4, y6);

            t2 = AdvSimd.MultiplyWideningLowerAndAdd(t2, z0, y2);
            t3 = AdvSimd.MultiplyWideningLowerAndAdd(t3, z0, y3);
            t2 = AdvSimd.MultiplyWideningLowerAndAdd(t2, z1, y1);
            t3 = AdvSimd.MultiplyWideningLowerAndAdd(t3, z1, y2);
            t2 = AdvSimd.MultiplyWideningLowerAndAdd(t2, z2, y0);
            t3 = AdvSimd.MultiplyWideningLowerAndAdd(t3, z2, y1);
            t2 = AdvSimd.MultiplyWideningLowerAndAdd(t2, z3, y8);
            t3 = AdvSimd.MultiplyWideningLowerAndAdd(t3, z3, y0);
            t2 = AdvSimd.MultiplyWideningLowerAndAdd(t2, z4, y7);
            t3 = AdvSimd.MultiplyWideningLowerAndAdd(t3, z4, y8);

            t4 = AdvSimd.MultiplyWideningLowerAndAdd(t4, z0, y4);
            t4 = AdvSimd.MultiplyWideningLowerAndAdd(t4, z1, y3);
            t4 = AdvSimd.MultiplyWideningLowerAndAdd(t4, z2, y2);
            t4 = AdvSimd.MultiplyWideningLowerAndAdd(t4, z3, y1);
            t4 = AdvSimd.MultiplyWideningLowerAndAdd(t4, z4, y0);
        }

        /// <summary>Partially reduce limbs that are below 2^59: on return t0, t2, t3 are below 2^26, t1 is below
        /// 2^26 + 2^10 and t4 is below 2^26 + 2^8.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Reduce(ref Vector128<ulong> t0, ref Vector128<ulong> t1, ref Vector128<ulong> t2,
            ref Vector128<ulong> t3, ref Vector128<ulong> t4, Vector128<ulong> mask)
        {
            // Two interleaved carry chains: 0 -> 1 -> 2 -> 3 -> 4 and 3 -> 4 -> 0 -> 1.
            var c0 = AdvSimd.ShiftRightLogical(t0, 26);
            var c3 = AdvSimd.ShiftRightLogical(t3, 26);
            t0 = AdvSimd.And(t0, mask);
            t3 = AdvSimd.And(t3, mask);
            t1 = AdvSimd.Add(t1, c0);
            t4 = AdvSimd.Add(t4, c3);

            // c4 < 2^33 + 2^7; multiplied by 5 as c4 + 4 * c4.
            var c1 = AdvSimd.ShiftRightLogical(t1, 26);
            var c4 = AdvSimd.ShiftRightLogical(t4, 26);
            t1 = AdvSimd.And(t1, mask);
            t4 = AdvSimd.And(t4, mask);
            t2 = AdvSimd.Add(t2, c1);
            t0 = AdvSimd.Add(t0, AdvSimd.Add(c4, AdvSimd.ShiftLeftLogical(c4, 2)));

            // c0 < 2^10
            var c2 = AdvSimd.ShiftRightLogical(t2, 26);
            c0 = AdvSimd.ShiftRightLogical(t0, 26);
            t2 = AdvSimd.And(t2, mask);
            t0 = AdvSimd.And(t0, mask);
            t3 = AdvSimd.Add(t3, c2);
            t1 = AdvSimd.Add(t1, c0);

            // c3 < 2^8
            c3 = AdvSimd.ShiftRightLogical(t3, 26);
            t3 = AdvSimd.And(t3, mask);
            t4 = AdvSimd.Add(t4, c3);
        }

        /// <summary>Add the lanes of a reduced accumulator limb; each lane is below 2^26 + 2^11, so the sum is
        /// below 2^27 + 2^12 (UADDV has no 64-bit form, so the lanes are read and added as scalars).</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint AddLanes(Vector128<ulong> x) => (uint)(x.GetElement(0) + x.GetElement(1));
    }
}
#endif
