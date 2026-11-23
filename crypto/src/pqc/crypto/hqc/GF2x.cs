using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.BinPoly;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    internal sealed class GF2x
    {
        private readonly IBinPolyMul m_binPolyMul;
        private readonly int m_bits;
        private readonly int m_size;

        internal GF2x(int n)
        {
            if ((n & 0xFFFF0001) != 1)
                throw new ArgumentException();

            m_binPolyMul = BinPolys.Mul.Binomial(n);
            m_bits = n;
            m_size = BinPolys.Size(n);
        }

        /** The number of 64-bit limbs of a ring element. */
        internal int Size => m_size;

        internal void AddTo(ulong[] x, ulong[] z) => BinPolys.AddTo(m_size, x, 0, z, 0);

        internal void Clear(ArenaSlice<ulong> z)
        {
            Debug.Assert(z.Length == m_size);
            BinPolys.Clear(m_size, z.Array, z.Offset);
        }

        internal ulong EqualTo(ArenaSlice<ulong> x, ArenaSlice<ulong> y)
        {
            Debug.Assert(x.Length == m_size && y.Length == m_size);
            return BinPolys.EqualTo(m_size, x.Array, x.Offset, y.Array, y.Offset);
        }

        // The multiplier works on m_size limbs at each offset and reduces into z only after reading x and y, so
        // distinct ring elements of one arena array may be passed together; x may also be z itself.
        internal void Mul(ArenaSlice<ulong> x, ArenaSlice<ulong> y, ArenaSlice<ulong> z)
        {
            Debug.Assert(x.Length == m_size && y.Length == m_size && z.Length == m_size);
            m_binPolyMul.Multiply(x.Array, x.Offset, y.Array, y.Offset, z.Array, z.Offset);
        }

        /** Squeeze a uniformly random ring element into z, using tmp (m_size * 8 bytes) for the XOF output. */
        internal void Random(Shake256RandomGenerator generator, ArenaSlice<byte> tmp, ArenaSlice<ulong> z)
        {
            Debug.Assert(tmp.Length == m_size << 3 && z.Length == m_size);

            // the bytes of tmp beyond n bits are not written, and the last limb is masked to n bits anyway
            generator.XofGetBytes(tmp.Sub(0, Utils.GetByteSizeFromBitSize(m_bits)));
            Pack.LE_To_UInt64(tmp.Array, tmp.Offset, z.Array, z.Offset, m_size);
            z[m_size - 1] &= (1UL << (m_bits & 63)) - 1UL;
        }
    }
}
