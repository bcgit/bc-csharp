using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;

namespace Org.BouncyCastle.Asn1.UA
{
    /**
     * DSTU4145 encodes points somewhat differently than X9.62
     * It compresses the point to the size of the field element
     */
    public static class Dstu4145PointEncoder
    {
        /// <summary>Encode a point in the compressed form defined by DSTU 4145.</summary>
        /// <param name="q">The point.</param>
        /// <returns>The encoded point.</returns>
        public static byte[] EncodePoint(ECPoint q)
        {
            if (q == null)
                throw new ArgumentNullException(nameof(q));
            if (!(q.Curve is AbstractF2mCurve))
                throw new ArgumentException("DSTU 4145 requires a curve over a binary field", nameof(q));
            // TODO Restrict to curves of odd degree? DecodePoint rejects encodings for other curves.
            if (q.IsInfinity)
                throw new ArgumentException("point at infinity has no DSTU 4145 encoding", nameof(q));

            q = q.Normalize();

            ECFieldElement x = q.AffineXCoord;

            byte[] bytes = x.GetEncoded();

            if (!x.IsZero)
            {
                ECFieldElement z = q.AffineYCoord.Divide(x);
                if (((AbstractF2mFieldElement)z).Trace() != 0)
                {
                    bytes[bytes.Length - 1] |= 0x01;
                }
                else
                {
                    bytes[bytes.Length - 1] &= 0xFE;
                }
            }

            return bytes;
        }

        /// <summary>Decode a point that was encoded in the compressed form defined by DSTU 4145.</summary>
        /// <param name="curve">The curve.</param>
        /// <param name="bytes">The encoding.</param>
        /// <returns>The point.</returns>
        public static ECPoint DecodePoint(ECCurve curve, byte[] bytes) =>
            DecodePoint(curve, bytes, bigEndian: true);

        /// <summary>Decode a point that was encoded in the compressed form defined by DSTU 4145.</summary>
        /// <param name="curve">The curve.</param>
        /// <param name="bytes">The encoding.</param>
        /// <param name="bigEndian">Whether the encoding is big-endian (otherwise little-endian).</param>
        /// <returns>The point.</returns>
        public static ECPoint DecodePoint(ECCurve curve, byte[] bytes, bool bigEndian)
        {
            if (curve == null)
                throw new ArgumentNullException(nameof(curve));
            if (!(curve is AbstractF2mCurve f2mCurve))
                throw new ArgumentException("DSTU 4145 requires a curve over a binary field", nameof(curve));
            if (bytes == null)
                throw new ArgumentNullException(nameof(bytes));
            if (bytes.Length != curve.FieldElementEncodingLength)
                throw new ArgumentException("invalid length for DSTU 4145 point encoding", nameof(bytes));

            return f2mCurve.DecodeDstu4145Point(new BigInteger(1, bytes, bigEndian));
        }
    }
}
