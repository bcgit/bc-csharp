using System;
using System.Diagnostics;
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
using System.Runtime.InteropServices;
#endif
#if NET9_0_OR_GREATER
using System.Threading;
#endif

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc8032
{
    using F = Rfc7748.X25519Field;

    /// <summary>
    /// A low-level implementation of the Ed25519, Ed25519ctx, and Ed25519ph instantiations of the Edwards-Curve Digital
    /// Signature Algorithm specified in <a href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</a>.
    /// </summary>
    /// <remarks>
    /// The implementation strategy is mostly drawn from <a href="https://ia.cr/2012/309">
    /// Mike Hamburg, "Fast and compact elliptic-curve cryptography"</a>, notably the "signed multi-comb" algorithm (for
    /// scalar multiplication by a fixed point), the "half Niels coordinates" (for precomputed points), and the
    /// "extensible coordinates" (for accumulators). Standard
    /// <a href="https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html">extended coordinates</a> are used during
    /// precomputations, needing only a single extra point addition formula.
    /// </remarks>
    public static class Ed25519
    {
        // -x^2 + y^2 == 1 + 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3 * x^2 * y^2

        /// <summary>
        /// The variants of the signature algorithm: the pure algorithm, the context-aware variant and the pre-hashed
        /// variant.
        /// </summary>
        public enum Algorithm
        {
            /// <summary>Pure Ed25519.</summary>
            Ed25519 = 0,
            /// <summary>Ed25519 with a context (Ed25519ctx).</summary>
            Ed25519ctx = 1,
            /// <summary>Pre-hashed Ed25519 (Ed25519ph).</summary>
            Ed25519ph = 2,
        }

        /// <summary>
        /// A public key held as a decoded point, which allows repeated verification without decoding the key again.
        /// </summary>
        /// <remarks>
        /// More generally this is an opaque point, which need not be a public key. The "Public" in the name contrasts
        /// it with the point representations that are internal to this class. It does not mean that the point is not
        /// secret, nor that operations taking one are variable time (as verification happens to be).
        /// </remarks>
        public sealed class PublicPoint
        {
            internal readonly int[] m_data;

            internal PublicPoint(int[] data)
            {
                m_data = data;
            }
        }

        private const int CoordUints = 8;
        private const int PointBytes = CoordUints * 4;
        private const int ScalarUints = 8;
        private const int ScalarBytes = ScalarUints * 4;

        private const int DigestSize = 64;
        /// <summary>The size in bytes of a pre-hashed message.</summary>
        public static readonly int PrehashSize = DigestSize;
        /// <summary>The size in bytes of a public key.</summary>
        public static readonly int PublicKeySize = PointBytes;
        /// <summary>The size in bytes of a private key.</summary>
        public static readonly int SecretKeySize = 32;
        /// <summary>The size in bytes of a signature.</summary>
        public static readonly int SignatureSize = PointBytes + ScalarBytes;

        // "SigEd25519 no Ed25519 collisions"
        private static readonly byte[] Dom2Prefix = { 0x53, 0x69, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
            0x6e, 0x6f, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x63, 0x6f, 0x6c, 0x6c, 0x69, 0x73, 0x69,
            0x6f, 0x6e, 0x73 };

        private static readonly uint[] P = { 0xFFFFFFEDU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
            0xFFFFFFFFU, 0xFFFFFFFFU, 0x7FFFFFFFU };

        private static readonly uint[] Order8_y1 = { 0x706A17C7U, 0x4FD84D3DU, 0x760B3CBAU, 0x0F67100DU, 0xFA53202AU,
            0xC6CC392CU, 0x77FDC74EU, 0x7A03AC92U };
        private static readonly uint[] Order8_y2 = { 0x8F95E826U, 0xB027B2C2U, 0x89F4C345U, 0xF098EFF2U, 0x05ACDFD5U,
            0x3933C6D3U, 0x880238B1U, 0x05FC536DU };

        private static readonly int[] B_x = { 0x0325D51A, 0x018B5823, 0x007B2C95, 0x0304A92D, 0x00D2598E, 0x01D6DC5C,
            0x01388C7F, 0x013FEC0A, 0x029E6B72, 0x0042D26D };
        private static readonly int[] B_y = { 0x02666658, 0x01999999, 0x00666666, 0x03333333, 0x00CCCCCC, 0x02666666,
            0x01999999, 0x00666666, 0x03333333, 0x00CCCCCC, };

        // 2^128 * B
        private static readonly int[] B128_x = { 0x00B7E824, 0x0011EB98, 0x003E5FC8, 0x024E1739, 0x0131CD0B, 0x014E29A0,
            0x034E6138, 0x0132C952, 0x03F9E22F, 0x00984F5F };
        private static readonly int[] B128_y = { 0x03F5A66B, 0x02AF4452, 0x0049E5BB, 0x00F28D26, 0x0121A17C, 0x02C29C3A,
            0x0047AD89, 0x0087D95F, 0x0332936E, 0x00BE5933 };

        // Note that d == -121665/121666
        private static readonly int[] C_d = { 0x035978A3, 0x02D37284, 0x018AB75E, 0x026A0A0E, 0x0000E014, 0x0379E898,
            0x01D01E5D, 0x01E738CC, 0x03715B7F, 0x00A406D9 };
        private static readonly int[] C_d2 = { 0x02B2F159, 0x01A6E509, 0x01156EBD, 0x00D4141D, 0x0001C029, 0x02F3D130,
            0x03A03CBB, 0x01CE7198, 0x02E2B6FF, 0x00480DB3 };
        private static readonly int[] C_d4 = { 0x0165E2B2, 0x034DCA13, 0x002ADD7A, 0x01A8283B, 0x00038052, 0x01E7A260,
            0x03407977, 0x019CE331, 0x01C56DFF, 0x00901B67 };

        //private const int WnafWidth = 5;
        private const int WnafWidth128 = 4;
        private const int WnafWidthBase = 6;

        // ScalarMultBase is hard-coded for these values of blocks, teeth, spacing so they can't be freely changed
        private const int PrecompBlocks = 8;
        private const int PrecompTeeth = 4;
        private const int PrecompSpacing = 8;
        private const int PrecompRange = PrecompBlocks * PrecompTeeth * PrecompSpacing; // range == 256
        private const int PrecompPoints = 1 << (PrecompTeeth - 1);
        private const int PrecompMask = PrecompPoints - 1;

#if NET9_0_OR_GREATER
        private static readonly Lock PrecompLock = new();
#else
        private static readonly object PrecompLock = new object();
#endif
        private static PointPrecomp[] PrecompBaseWnaf = null;
        private static PointPrecomp[] PrecompBase128Wnaf = null;
        private static int[] PrecompBaseComb = null;

        private struct PointAccum
        {
            internal int[] x, y, z, u, v;
        }

        private struct PointAffine
        {
            internal int[] x, y;
        }

        private struct PointExtended
        {
            internal int[] x, y, z, t;
        }

        private struct PointPrecomp
        {
            internal int[] ymx_h;       // (y - x)/2
            internal int[] ypx_h;       // (y + x)/2
            internal int[] xyd;         // x.y.d
        }

        private struct PointPrecompZ
        {
            internal int[] ymx_h;       // (y - x)/2
            internal int[] ypx_h;       // (y + x)/2
            internal int[] xyd;         // x.y.d
            internal int[] z;
        }

        // Temp space to avoid allocations in point formulae.
        private struct PointTemp
        {
            internal int[] r0, r1;
        }

        private static byte[] CalculateS(byte[] r, byte[] k, byte[] s)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            byte[] S = new byte[ScalarBytes];
            CalculateS(r, k, s, S);
            return S;
#else
            uint[] t = new uint[ScalarUints * 2];   Scalar25519.Decode(r, t);
            uint[] u = new uint[ScalarUints];       Scalar25519.Decode(k, u);
            uint[] v = new uint[ScalarUints];       Scalar25519.Decode(s, v);

            Nat256.MulAddTo(u, v, t);

            byte[] result = new byte[ScalarBytes * 2];
            Codec.Encode32(t, 0, t.Length, result, 0);
            return Scalar25519.Reduce512(result);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void CalculateS(ReadOnlySpan<byte> r, ReadOnlySpan<byte> k, ReadOnlySpan<byte> s, Span<byte> S)
        {
            Span<uint> t = stackalloc uint[ScalarUints * 2];    Scalar25519.Decode(r, t);
            Span<uint> u = stackalloc uint[ScalarUints];        Scalar25519.Decode(k, u);
            Span<uint> v = stackalloc uint[ScalarUints];        Scalar25519.Decode(s, v);

            Nat256.MulAddTo(u, v, t);

            if (BitConverter.IsLittleEndian)
            {
                Scalar25519.Reduce512(MemoryMarshal.AsBytes(t), S);
            }
            else
            {
                Span<byte> result = stackalloc byte[ScalarBytes * 2];
                Codec.Encode32(t, result);
                Scalar25519.Reduce512(result, S);
            }
        }
#endif

        private static bool CheckContextVar(byte[] ctx, byte phflag)
        {
            return ctx == null && phflag == 0x00
                || ctx != null && ctx.Length < 256;
        }

        private static int CheckPoint(ref PointAffine p)
        {
            int[] t = F.Create();
            int[] u = F.Create();
            int[] v = F.Create();

            F.Sqr(p.x, u);
            F.Sqr(p.y, v);
            F.Mul(u, v, t);
            F.Sub(u, v, u);
            F.Mul(t, C_d, t);
            F.AddOne(t);
            F.Add(t, u, t);
            F.Normalize(t);
            F.Normalize(v);

            return F.IsZero(t) & ~F.IsZero(v);
        }

        private static int CheckPoint(PointAccum p)
        {
            int[] t = F.Create();
            int[] u = F.Create();
            int[] v = F.Create();
            int[] w = F.Create();

            F.Sqr(p.x, u);
            F.Sqr(p.y, v);
            F.Sqr(p.z, w);
            F.Mul(u, v, t);
            F.Sub(u, v, u);
            F.Mul(u, w, u);
            F.Sqr(w, w);
            F.Mul(t, C_d, t);
            F.Add(t, w, t);
            F.Add(t, u, t);
            F.Normalize(t);
            F.Normalize(v);
            F.Normalize(w);

            return F.IsZero(t) & ~F.IsZero(v) & ~F.IsZero(w);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static bool CheckPointFullVar(ReadOnlySpan<byte> p)
        {
            uint y7 = Codec.Decode32(p[28..]) & 0x7FFFFFFFU;

            uint t0 = y7;
            uint t1 = y7 ^ P[7];
            uint t2 = y7 ^ Order8_y1[7];
            uint t3 = y7 ^ Order8_y2[7];

            for (int i = CoordUints - 2; i > 0; --i)
            {
                uint yi = Codec.Decode32(p[(i * 4)..]);

                t0 |= yi;
                t1 |= yi ^ P[i];
                t2 |= yi ^ Order8_y1[i];
                t3 |= yi ^ Order8_y2[i];
            }

            uint y0 = Codec.Decode32(p);

            // Reject 0 and 1
            if (t0 == 0 && y0 <= 1U)
                return false;

            // Reject P - 1 and non-canonical encodings (i.e. >= P)
            if (t1 == 0 && y0 >= (P[0] - 1U))
                return false;

            t2 |= y0 ^ Order8_y1[0];
            t3 |= y0 ^ Order8_y2[0];

            // Reject order 8 points
            return (t2 != 0) & (t3 != 0);
        }
#else
        private static bool CheckPointFullVar(byte[] p)
        {
            uint y7 = Codec.Decode32(p, 28) & 0x7FFFFFFFU;

            uint t0 = y7;
            uint t1 = y7 ^ P[7];
            uint t2 = y7 ^ Order8_y1[7];
            uint t3 = y7 ^ Order8_y2[7];

            for (int i = CoordUints - 2; i > 0; --i)
            {
                uint yi = Codec.Decode32(p, i * 4);

                t0 |= yi;
                t1 |= yi ^ P[i];
                t2 |= yi ^ Order8_y1[i];
                t3 |= yi ^ Order8_y2[i];
            }

            uint y0 = Codec.Decode32(p, 0);

            // Reject 0 and 1
            if (t0 == 0 && y0 <= 1U)
                return false;

            // Reject P - 1 and non-canonical encodings (i.e. >= P)
            if (t1 == 0 && y0 >= (P[0] - 1U))
                return false;

            t2 |= y0 ^ Order8_y1[0];
            t3 |= y0 ^ Order8_y2[0];

            // Reject order 8 points
            return (t2 != 0) & (t3 != 0);
        }
#endif

        private static bool CheckPointOrderVar(ref PointAffine p)
        {
            Init(out PointAccum r);
            ScalarMultOrderVar(ref p, ref r);
            return NormalizeToNeutralElementVar(ref r);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static bool CheckPointVar(ReadOnlySpan<byte> p)
        {
            if ((Codec.Decode32(p[28..]) & 0x7FFFFFFFU) < P[7])
                return true;
            for (int i = CoordUints - 2; i >= 0; --i)
            {
                if (Codec.Decode32(p[(i * 4)..]) < P[i])
                    return true;
            }
            return false;
        }
#else
        private static bool CheckPointVar(byte[] p)
        {
            if ((Codec.Decode32(p, 28) & 0x7FFFFFFFU) < P[7])
                return true;
            for (int i = CoordUints - 2; i >= 0; --i)
            {
                if (Codec.Decode32(p, i * 4) < P[i])
                    return true;
            }
            return false;
        }
#endif

        private static byte[] Copy(byte[] buf, int off, int len)
        {
            byte[] result = new byte[len];
            Array.Copy(buf, off, result, 0, len);
            return result;
        }

        private static IDigest CreateDigest()
        {
            var d = new Sha512Digest();
            if (d.GetDigestSize() != DigestSize)
                throw new InvalidOperationException();
            return d;
        }

        /// <summary>Create a digest for pre-hashing a message.</summary>
        /// <returns>A new digest.</returns>
        public static IDigest CreatePrehash() => CreateDigest();

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static bool DecodePointVar(ReadOnlySpan<byte> p, bool negate, ref PointAffine r)
#else
        private static bool DecodePointVar(byte[] p, bool negate, ref PointAffine r)
#endif
        {
            int x_0 = (p[PointBytes - 1] & 0x80) >> 7;

            F.Decode255(p, r.y);
            F.Normalize(r.y); // Defensive for current usage, kept for clarity

            int[] u = F.Create();
            int[] v = F.Create();

            F.Sqr(r.y, u);
            F.Mul(C_d, u, v);
            F.SubOne(u);
            F.AddOne(v);

            if (!F.SqrtRatioVar(u, v, r.x))
                return false;

            F.Normalize(r.x);
            if (x_0 == 1 && F.IsZeroVar(r.x))
                return false;

            if (negate ^ (x_0 != (r.x[0] & 1)))
            {
                F.Negate(r.x, r.x);
                F.Normalize(r.x);
            }

            return true;
        }

        private static void Dom2(IDigest d, byte phflag, byte[] ctx)
        {
            Debug.Assert(ctx != null);

            int n = Dom2Prefix.Length;

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<byte> t = stackalloc byte[n + 2 + ctx.Length];
            Dom2Prefix.CopyTo(t);
            t[n] = phflag;
            t[n + 1] = (byte)ctx.Length;
            ctx.CopyTo(t.Slice(n + 2));

            d.BlockUpdate(t);
#else
            byte[] t = new byte[n + 2 + ctx.Length];
            Dom2Prefix.CopyTo(t, 0);
            t[n] = phflag;
            t[n + 1] = (byte)ctx.Length;
            ctx.CopyTo(t, n + 2);

            d.BlockUpdate(t, 0, t.Length);
#endif
        }

        private static void EncodePoint(ref PointAffine p, byte[] r, int rOff)
        {
            F.Encode(p.y, r, rOff);
            r[rOff + PointBytes - 1] |= (byte)((p.x[0] & 1) << 7);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void EncodePoint(ref PointAffine p, Span<byte> r)
        {
            F.Encode(p.y, r);
            r[PointBytes - 1] |= (byte)((p.x[0] & 1) << 7);
        }
#endif

        /// <summary>Encode a public point as a public key.</summary>
        /// <param name="publicPoint">The public point.</param>
        /// <param name="pk">The buffer to receive the public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which to start writing.</param>
        public static void EncodePublicPoint(PublicPoint publicPoint, byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            EncodePublicPoint(publicPoint, pk.AsSpan(pkOff, PublicKeySize));
#else
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            F.Encode(publicPoint.m_data, F.Size, pk, pkOff);
            pk[pkOff + PointBytes - 1] |= (byte)((publicPoint.m_data[0] & 1) << 7);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Encode a public point as a public key.</summary>
        /// <param name="publicPoint">The public point.</param>
        /// <param name="pk">The buffer to receive the public key.</param>
        public static void EncodePublicPoint(PublicPoint publicPoint, Span<byte> pk)
        {
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            F.Encode(publicPoint.m_data.AsSpan(F.Size), pk);
            pk[PointBytes - 1] |= (byte)((publicPoint.m_data[0] & 1) << 7);
        }
#endif

        private static int EncodeResult(ref PointAccum p, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return EncodeResult(ref p, r.AsSpan(rOff));
#else
            Init(out PointAffine q);
            NormalizeToAffine(ref p, ref q);

            int result = CheckPoint(ref q);

            EncodePoint(ref q, r, rOff);

            return result;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static int EncodeResult(ref PointAccum p, Span<byte> r)
        {
            Init(out PointAffine q);
            NormalizeToAffine(ref p, ref q);

            int result = CheckPoint(ref q);

            EncodePoint(ref q, r);

            return result;
        }
#endif

        private static void ExpandPrivateKey(IDigest d, byte[] sk, int skOff, byte[] h, int hOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ExpandPrivateKey(d, sk.AsSpan(skOff), h.AsSpan(hOff));
#else
            d.BlockUpdate(sk, skOff, SecretKeySize);
            d.DoFinal(h, hOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ExpandPrivateKey(IDigest d, ReadOnlySpan<byte> sk, Span<byte> h)
        {
            d.BlockUpdate(sk[..SecretKeySize]);
            d.DoFinal(h);
        }
#endif

        private static PublicPoint ExportPoint(ref PointAffine p)
        {
            int[] data = new int[F.Size * 2];
            F.Copy(p.x, 0, data, 0);
            F.Copy(p.y, 0, data, F.Size);

            return new PublicPoint(data);
        }

        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key (seed).</param>
        // TODO[api] Rename k to sk
        public static void GeneratePrivateKey(SecureRandom random, byte[] k)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            GeneratePrivateKey(random, k.AsSpan());
#else
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k == null)
                throw new ArgumentNullException(nameof(k));
            if (k.Length != SecretKeySize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key (seed).</param>
        // TODO[api] Rename k to sk
        public static void GeneratePrivateKey(SecureRandom random, Span<byte> k)
        {
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k.Length != SecretKeySize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);
        }
#endif

        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        public static void GeneratePublicKey(byte[] sk, int skOff, byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            GeneratePublicKey(sk.AsSpan(skOff, SecretKeySize), pk.AsSpan(pkOff, PublicKeySize));
#else
            Arrays.ValidateSegment(sk, skOff, SecretKeySize);
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            byte[] h = new byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, skOff, h, 0);

            byte[] s = new byte[ScalarBytes];
            PruneScalar(h, 0, s);

            ScalarMultBaseEncoded(s, pk, pkOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> sk, Span<byte> pk)
        {
            // TODO[api] Exact length check
            if (sk.Length < SecretKeySize)
                throw new ArgumentException(nameof(sk));
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            ScalarMultBaseEncoded(s, pk);
        }
#endif

        /// <summary>Generate the public point for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <returns>The public point.</returns>
        public static PublicPoint GeneratePublicKey(byte[] sk, int skOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return GeneratePublicKey(sk.AsSpan(skOff, SecretKeySize));
#else
            Arrays.ValidateSegment(sk, skOff, SecretKeySize);

            byte[] h = new byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, skOff, h, 0);

            return GeneratePublicPoint(h, 0);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate the public point for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <returns>The public point.</returns>
        public static PublicPoint GeneratePublicKey(ReadOnlySpan<byte> sk)
        {
            // TODO[api] Exact length check
            if (sk.Length < SecretKeySize)
                throw new ArgumentException(nameof(sk));

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, h);

            return GeneratePublicPoint(h);
        }
#endif

        private static PublicPoint GeneratePublicPoint(byte[] h, int hOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return GeneratePublicPoint(h.AsSpan(hOff));
#else
            byte[] s = new byte[ScalarBytes];
            PruneScalar(h, hOff, s);

            Init(out PointAccum p);
            ScalarMultBase(s, ref p);

            Init(out PointAffine q);
            NormalizeToAffine(ref p, ref q);

            if (0 == CheckPoint(ref q))
                throw new InvalidOperationException();

            return ExportPoint(ref q);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static PublicPoint GeneratePublicPoint(ReadOnlySpan<byte> h)
        {
            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            Init(out PointAccum p);
            ScalarMultBase(s, ref p);

            Init(out PointAffine q);
            NormalizeToAffine(ref p, ref q);

            if (0 == CheckPoint(ref q))
                throw new InvalidOperationException();

            return ExportPoint(ref q);
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static uint GetWindow4(ReadOnlySpan<uint> x, int n)
#else
        private static uint GetWindow4(uint[] x, int n)
#endif
        {
            int w = (int)((uint)n >> 3), b = (n & 7) << 2;
            return (x[w] >> b) & 15U;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void GroupCombBits(Span<uint> n)
#else
        private static void GroupCombBits(uint[] n)
#endif
        {
            /*
             * Because we are using 4 teeth and 8 spacing, each limb of n corresponds to one of the 8 blocks.
             * Therefore we can efficiently group the bits for each comb position using a (double) shuffle.
             */
            for (int i = 0; i < n.Length; ++i)
            {
                n[i] = Interleave.Shuffle2(n[i]);
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ImplSign(IDigest d, Span<byte> h, ReadOnlySpan<byte> s, ReadOnlySpan<byte> pk, byte[] ctx,
            byte phflag, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(h.Slice(ScalarBytes, ScalarBytes));
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> r = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, r);

            Span<byte> R = sig[..PointBytes];
            ScalarMultBaseEncoded(r, R);

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R);
            d.BlockUpdate(pk);
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> k = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, k);

            Span<byte> S = sig[PointBytes..];
            CalculateS(r, k, s, S);
        }
#else
        private static void ImplSign(IDigest d, byte[] h, byte[] s, byte[] pk, int pkOff, byte[] ctx, byte phflag,
            byte[] m, int mOff, int mLen, byte[] sig, int sigOff)
        {
            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(h, ScalarBytes, ScalarBytes);
            d.BlockUpdate(m, mOff, mLen);
            d.DoFinal(h, 0);

            byte[] r = Scalar25519.Reduce512(h);
            byte[] R = new byte[PointBytes];
            ScalarMultBaseEncoded(r, R, 0);

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R, 0, PointBytes);
            d.BlockUpdate(pk, pkOff, PointBytes);
            d.BlockUpdate(m, mOff, mLen);
            d.DoFinal(h, 0);

            byte[] k = Scalar25519.Reduce512(h);
            byte[] S = CalculateS(r, k, s);

            Array.Copy(R, 0, sig, sigOff, PointBytes);
            Array.Copy(S, 0, sig, sigOff + PointBytes, ScalarBytes);
        }
#endif

        private static void ImplSign(byte[] sk, int skOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen,
            byte[] sig, int sigOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ImplSign(sk.AsSpan(skOff, SecretKeySize), ctx, phflag, m.AsSpan(mOff, mLen),
                sig.AsSpan(sigOff, SignatureSize));
#else
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            byte[] h = new byte[DigestSize];
            ExpandPrivateKey(d, sk, skOff, h, 0);

            byte[] s = new byte[ScalarBytes];
            PruneScalar(h, 0, s);

            byte[] pk = new byte[PointBytes];
            ScalarMultBaseEncoded(s, pk, 0);

            ImplSign(d, h, s, pk, 0, ctx, phflag, m, mOff, mLen, sig, sigOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ImplSign(ReadOnlySpan<byte> sk, byte[] ctx, byte phflag, ReadOnlySpan<byte> m,
            Span<byte> sig)
        {
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(d, sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            Span<byte> pk = stackalloc byte[PointBytes];
            ScalarMultBaseEncoded(s, pk);

            ImplSign(d, h, s, pk, ctx, phflag, m, sig);
        }
#endif

        private static void ImplSign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m,
            int mOff, int mLen, byte[] sig, int sigOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ImplSign(sk.AsSpan(skOff, SecretKeySize), pk.AsSpan(pkOff, PublicKeySize), ctx, phflag,
                m.AsSpan(mOff, mLen), sig.AsSpan(sigOff, SignatureSize));
#else
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            byte[] h = new byte[DigestSize];
            ExpandPrivateKey(d, sk, skOff, h, 0);

            byte[] s = new byte[ScalarBytes];
            PruneScalar(h, 0, s);

            ImplSign(d, h, s, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ImplSign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, byte phflag,
            ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(d, sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            ImplSign(d, h, s, pk, ctx, phflag, m, sig);
        }
#endif

        private static bool ImplVerify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m,
            int mOff, int mLen)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ImplVerify(sig.AsSpan(sigOff, SignatureSize), pk.AsSpan(pkOff, PublicKeySize), ctx, phflag,
                m.AsSpan(mOff, mLen));
#else
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            byte[] R = Copy(sig, sigOff, PointBytes);
            byte[] S = Copy(sig, sigOff + PointBytes, ScalarBytes);
            byte[] A = Copy(pk, pkOff, PublicKeySize);

            if (!CheckPointVar(R))
                return false;

            uint[] nS = new uint[ScalarUints];
            if (!Scalar25519.CheckVar(S, nS))
                return false;

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pR);
            if (!DecodePointVar(R, true, ref pR))
                return false;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, true, ref pA))
                return false;

            IDigest d = CreateDigest();
            byte[] h = new byte[DigestSize];

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R, 0, PointBytes);
            d.BlockUpdate(A, 0, PointBytes);
            d.BlockUpdate(m, mOff, mLen);
            d.DoFinal(h, 0);

            byte[] k = Scalar25519.Reduce512(h);

            uint[] nA = new uint[ScalarUints];
            Scalar25519.Decode(k, nA);

            uint[] v0 = new uint[4];
            uint[] v1 = new uint[4];

            if (!Scalar25519.ReduceBasisVar(nA, v0, v1))
                throw new InvalidOperationException();

            Scalar25519.Multiply128Var(nS, v1, nS);

            Init(out PointAccum pZ);
            ScalarMultStraus128Var(nS, v0, ref pA, v1, ref pR, ref pZ);
            return NormalizeToNeutralElementVar(ref pZ);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static bool ImplVerify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, byte phflag,
            ReadOnlySpan<byte> m)
        {
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            var R = sig[..PointBytes];
            var S = sig[PointBytes..];

            ReadOnlySpan<byte> A = pk;

            if (!CheckPointVar(R))
                return false;

            Span<uint> nS = stackalloc uint[ScalarUints];
            if (!Scalar25519.CheckVar(S, nS))
                return false;

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pR);
            if (!DecodePointVar(R, true, ref pR))
                return false;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, true, ref pA))
                return false;

            IDigest d = CreateDigest();
            Span<byte> h = stackalloc byte[DigestSize];

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R);
            d.BlockUpdate(A);
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> k = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, k);

            Span<uint> nA = stackalloc uint[ScalarUints];
            Scalar25519.Decode(k, nA);

            Span<uint> v0 = stackalloc uint[4];
            Span<uint> v1 = stackalloc uint[4];

            if (!Scalar25519.ReduceBasisVar(nA, v0, v1))
                throw new InvalidOperationException();

            Scalar25519.Multiply128Var(nS, v1, nS);

            Init(out PointAccum pZ);
            ScalarMultStraus128Var(nS, v0, ref pA, v1, ref pR, ref pZ);
            return NormalizeToNeutralElementVar(ref pZ);
        }
#endif

        private static bool ImplVerify(byte[] sig, int sigOff, PublicPoint publicPoint, byte[] ctx, byte phflag,
            byte[] m, int mOff, int mLen)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ImplVerify(sig.AsSpan(sigOff, SignatureSize), publicPoint, ctx, phflag, m.AsSpan(mOff, mLen));
#else
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            byte[] R = Copy(sig, sigOff, PointBytes);
            byte[] S = Copy(sig, sigOff + PointBytes, ScalarBytes);

            if (!CheckPointVar(R))
                return false;

            uint[] nS = new uint[ScalarUints];
            if (!Scalar25519.CheckVar(S, nS))
                return false;

            Init(out PointAffine pR);
            if (!DecodePointVar(R, true, ref pR))
                return false;

            Init(out PointAffine pA);
            F.Negate(publicPoint.m_data, pA.x);
            F.Copy(publicPoint.m_data, F.Size, pA.y, 0);

            byte[] A = new byte[PublicKeySize];
            EncodePublicPoint(publicPoint, A, 0);

            IDigest d = CreateDigest();
            byte[] h = new byte[DigestSize];

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R, 0, PointBytes);
            d.BlockUpdate(A, 0, PointBytes);
            d.BlockUpdate(m, mOff, mLen);
            d.DoFinal(h, 0);

            byte[] k = Scalar25519.Reduce512(h);

            uint[] nA = new uint[ScalarUints];
            Scalar25519.Decode(k, nA);

            uint[] v0 = new uint[4];
            uint[] v1 = new uint[4];

            if (!Scalar25519.ReduceBasisVar(nA, v0, v1))
                throw new InvalidOperationException();

            Scalar25519.Multiply128Var(nS, v1, nS);

            Init(out PointAccum pZ);
            ScalarMultStraus128Var(nS, v0, ref pA, v1, ref pR, ref pZ);
            return NormalizeToNeutralElementVar(ref pZ);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static bool ImplVerify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, byte phflag,
            ReadOnlySpan<byte> m)
        {
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            var R = sig[..PointBytes];
            var S = sig[PointBytes..];

            if (!CheckPointVar(R))
                return false;

            Span<uint> nS = stackalloc uint[ScalarUints];
            if (!Scalar25519.CheckVar(S, nS))
                return false;

            Init(out PointAffine pR);
            if (!DecodePointVar(R, true, ref pR))
                return false;

            Init(out PointAffine pA);
            F.Negate(publicPoint.m_data, pA.x);
            F.Copy(publicPoint.m_data.AsSpan(F.Size), pA.y);

            Span<byte> A = stackalloc byte[PublicKeySize];
            EncodePublicPoint(publicPoint, A);

            IDigest d = CreateDigest();
            Span<byte> h = stackalloc byte[DigestSize];

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R);
            d.BlockUpdate(A);
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> k = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, k);

            Span<uint> nA = stackalloc uint[ScalarUints];
            Scalar25519.Decode(k, nA);

            Span<uint> v0 = stackalloc uint[4];
            Span<uint> v1 = stackalloc uint[4];

            if (!Scalar25519.ReduceBasisVar(nA, v0, v1))
                throw new InvalidOperationException();

            Scalar25519.Multiply128Var(nS, v1, nS);

            Init(out PointAccum pZ);
            ScalarMultStraus128Var(nS, v0, ref pA, v1, ref pR, ref pZ);
            return NormalizeToNeutralElementVar(ref pZ);
        }
#endif

        private static void Init(out PointAccum r)
        {
            r.x = F.Create();
            r.y = F.Create();
            r.z = F.Create();
            r.u = F.Create();
            r.v = F.Create();
        }

        private static void Init(out PointAffine r)
        {
            r.x = F.Create();
            r.y = F.Create();
        }

        private static void Init(out PointExtended r)
        {
            r.x = F.Create();
            r.y = F.Create();
            r.z = F.Create();
            r.t = F.Create();
        }

        private static void Init(out PointPrecomp r)
        {
            r.ymx_h = F.Create();
            r.ypx_h = F.Create();
            r.xyd = F.Create();
        }

        private static void Init(out PointPrecompZ r)
        {
            r.ymx_h = F.Create();
            r.ypx_h = F.Create();
            r.xyd = F.Create();
            r.z = F.Create();
        }

        private static void Init(out PointTemp r)
        {
            r.r0 = F.Create();
            r.r1 = F.Create();
        }

        private static void InvertDoubleZs(PointExtended[] points)
        {
            int count = points.Length;
            int[] cs = F.CreateTable(count);

            int[] u = F.Create();
            F.Copy(points[0].z, 0, u, 0);
            F.Copy(u, 0, cs, 0);

            int i = 0;
            while (++i < count)
            {
                F.Mul(u, points[i].z, u);
                F.Copy(u, 0, cs, i * F.Size);
            }

            F.Add(u, u, u);
            F.InvVar(u, u);
            --i;

            int[] t = F.Create();

            while (i > 0)
            {
                int j = i--;
                F.Copy(cs, i * F.Size, t, 0);
                F.Mul(t, u, t);
                F.Mul(u, points[j].z, u);
                F.Copy(t, 0, points[j].z, 0);
            }

            F.Copy(u, 0, points[0].z, 0);
        }

        private static void NormalizeToAffine(ref PointAccum p, ref PointAffine r)
        {
            F.Inv(p.z, r.y);
            F.Mul(r.y, p.x, r.x);
            F.Mul(r.y, p.y, r.y);
            F.Normalize(r.x);
            F.Normalize(r.y);
        }

        private static bool NormalizeToNeutralElementVar(ref PointAccum p)
        {
            F.Normalize(p.x);
            F.Normalize(p.y);
            F.Normalize(p.z);

            return F.IsZeroVar(p.x) && !F.IsZeroVar(p.y) && F.AreEqualVar(p.y, p.z);
        }

        private static void PointAdd(ref PointExtended p, ref PointExtended q, ref PointExtended r, ref PointTemp t)
        {
            // p may ref the same point as r (or q), but q may not ref the same point as r.
            Debug.Assert(q.x != r.x & q.y != r.y && q.z != r.z && q.t != r.t);

            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = t.r1;
            int[] e = a;
            int[] f = c;
            int[] g = d;
            int[] h = b;

            F.Apm(p.y, p.x, b, a);
            F.Apm(q.y, q.x, d, c);
            F.Mul(a, c, a);
            F.Mul(b, d, b);
            F.Mul(p.t, q.t, c);
            F.Mul(c, C_d2, c);
            F.Add(p.z, p.z, d);
            F.Mul(d, q.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, g, f);
            F.Mul(e, h, r.t);
            F.Mul(f, g, r.z);
            F.Mul(e, f, r.x);
            F.Mul(h, g, r.y);
        }

        private static void PointAdd(ref PointPrecomp p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Apm(r.y, r.x, b, a);
            F.Mul(a, p.ymx_h, a);
            F.Mul(b, p.ypx_h, b);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Apm(b, a, h, e);
            F.Apm(r.z, c, g, f);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAdd(ref PointPrecompZ p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Apm(r.y, r.x, b, a);
            F.Mul(a, p.ymx_h, a);
            F.Mul(b, p.ypx_h, b);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Mul(r.z, p.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, g, f);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAddVar(bool negate, ref PointPrecomp p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            int[] na, nb;
            if (negate)
            {
                na = b; nb = a;
            }
            else
            {
                na = a; nb = b;
            }
            int[] nf = na, ng = nb;

            F.Apm(r.y, r.x, b, a);
            F.Mul(na, p.ymx_h, na);
            F.Mul(nb, p.ypx_h, nb);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Apm(b, a, h, e);
            F.Apm(r.z, c, ng, nf);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAddVar(bool negate, ref PointPrecompZ p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            int[] na, nb;
            if (negate)
            {
                na = b; nb = a;
            }
            else
            {
                na = a; nb = b;
            }
            int[] nf = na, ng = nb;

            F.Apm(r.y, r.x, b, a);
            F.Mul(na, p.ymx_h, na);
            F.Mul(nb, p.ypx_h, nb);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Mul(r.z, p.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, ng, nf);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointCopy(ref PointAccum p, ref PointExtended r)
        {
            F.Copy(p.x, 0, r.x, 0);
            F.Copy(p.y, 0, r.y, 0);
            F.Copy(p.z, 0, r.z, 0);
            F.Mul(p.u, p.v, r.t);
        }

        private static void PointCopy(ref PointAffine p, ref PointExtended r)
        {
            F.Copy(p.x, 0, r.x, 0);
            F.Copy(p.y, 0, r.y, 0);
            F.One(r.z);
            F.Mul(p.x, p.y, r.t);
        }

        private static void PointCopy(ref PointExtended p, ref PointPrecompZ r)
        {
            // To avoid halving x and y, we double t and z instead.
            F.Apm(p.y, p.x, r.ypx_h, r.ymx_h);
            F.Mul(p.t, C_d2, r.xyd);
            F.Add(p.z, p.z, r.z);
        }

        private static void PointDouble(ref PointAccum r)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Add(r.x, r.y, e);
            F.Sqr(r.x, a);
            F.Sqr(r.y, b);
            F.Sqr(r.z, c);
            F.Add(c, c, c);
            F.Apm(a, b, h, g);
            F.Sqr(e, e);
            F.Sub(h, e, e);
            F.Add(c, g, f);
            F.Carry(f); // Probably unnecessary, but keep until better bounds analysis available
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointLookup(int block, int index, ref PointPrecomp p)
        {
            Debug.Assert(0 <= block && block < PrecompBlocks);
            Debug.Assert(0 <= index && index < PrecompPoints);

            int off = block * PrecompPoints * 3 * F.Size;

            for (int i = 0; i < PrecompPoints; ++i)
            {
                int cond = ((i ^ index) - 1) >> 31;
                F.CMov(cond, PrecompBaseComb, off, p.ymx_h, 0);     off += F.Size;
                F.CMov(cond, PrecompBaseComb, off, p.ypx_h, 0);     off += F.Size;
                F.CMov(cond, PrecompBaseComb, off, p.xyd  , 0);     off += F.Size;
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void PointLookupZ(ReadOnlySpan<uint> x, int n, ReadOnlySpan<int> table, ref PointPrecompZ r)
        {
            // TODO This method is currently hard-coded to 4-bit windows and 8 precomputed points

            uint w = GetWindow4(x, n);

            int sign = (int)(w >> (4 - 1)) ^ 1;
            int abs = ((int)w ^ -sign) & 7;

            Debug.Assert(sign == 0 || sign == 1);
            Debug.Assert(0 <= abs && abs < 8);

            for (int i = 0; i < 8; ++i)
            {
                int cond = ((i ^ abs) - 1) >> 31;
                F.CMov(cond, table, r.ymx_h);       table = table[F.Size..];
                F.CMov(cond, table, r.ypx_h);       table = table[F.Size..];
                F.CMov(cond, table, r.xyd);         table = table[F.Size..];
                F.CMov(cond, table, r.z);           table = table[F.Size..];
            }

            F.CSwap(sign, r.ymx_h, r.ypx_h);
            F.CNegate(sign, r.xyd);
        }
#else
        private static void PointLookupZ(uint[] x, int n, int[] table, ref PointPrecompZ r)
        {
            // TODO This method is currently hard-coded to 4-bit windows and 8 precomputed points

            uint w = GetWindow4(x, n);

            int sign = (int)(w >> (4 - 1)) ^ 1;
            int abs = ((int)w ^ -sign) & 7;

            Debug.Assert(sign == 0 || sign == 1);
            Debug.Assert(0 <= abs && abs < 8);

            for (int i = 0, off = 0; i < 8; ++i)
            {
                int cond = ((i ^ abs) - 1) >> 31;
                F.CMov(cond, table, off, r.ymx_h, 0);       off += F.Size;
                F.CMov(cond, table, off, r.ypx_h, 0);       off += F.Size;
                F.CMov(cond, table, off, r.xyd  , 0);       off += F.Size;
                F.CMov(cond, table, off, r.z    , 0);       off += F.Size;
            }

            F.CSwap(sign, r.ymx_h, r.ypx_h);
            F.CNegate(sign, r.xyd);
        }
#endif

        private static void PointPrecompute(ref PointAffine p, PointExtended[] points, int pointsOff, int pointsLen,
            ref PointTemp t)
        {
            Debug.Assert(pointsLen > 0);

            Init(out points[pointsOff]);
            PointCopy(ref p, ref points[pointsOff]);

            Init(out PointExtended d);
            PointAdd(ref points[pointsOff], ref points[pointsOff], ref d, ref t);

            for (int i = 1; i < pointsLen; ++i)
            {
                Init(out points[pointsOff + i]);
                PointAdd(ref points[pointsOff + i - 1], ref d, ref points[pointsOff + i], ref t);
            }
        }

        private static int[] PointPrecomputeZ(ref PointAffine p, int count, ref PointTemp t)
        {
            Debug.Assert(count > 0);

            Init(out PointExtended q);
            PointCopy(ref p, ref q);

            Init(out PointExtended d);
            PointAdd(ref q, ref q, ref d, ref t);

            Init(out PointPrecompZ r);
            int[] table = F.CreateTable(count * 4);
            int off = 0;

            int i = 0;
            for (;;)
            {
                PointCopy(ref q, ref r);

                F.Copy(r.ymx_h, 0, table, off);     off += F.Size;
                F.Copy(r.ypx_h, 0, table, off);     off += F.Size;
                F.Copy(r.xyd  , 0, table, off);     off += F.Size;
                F.Copy(r.z    , 0, table, off);     off += F.Size;

                if (++i == count)
                    break;

                PointAdd(ref q, ref d, ref q, ref t);
            }

            return table;
        }

        private static void PointPrecomputeZ(ref PointAffine p, PointPrecompZ[] points, int count, ref PointTemp t)
        {
            Debug.Assert(count > 0);

            Init(out PointExtended q);
            PointCopy(ref p, ref q);

            Init(out PointExtended d);
            PointAdd(ref q, ref q, ref d, ref t);

            int i = 0;
            for (;;)
            {
                ref PointPrecompZ r = ref points[i];
                Init(out r);
                PointCopy(ref q, ref r);

                if (++i == count)
                    break;

                PointAdd(ref q, ref d, ref q, ref t);
            }
        }

        private static void PointSetNeutral(ref PointAccum p)
        {
            F.Zero(p.x);
            F.One(p.y);
            F.One(p.z);
            F.Zero(p.u);
            F.One(p.v);
        }

        /// <summary>
        /// Perform the precomputation needed for fast signing and verification, which is otherwise done on first use.
        /// </summary>
        public static void Precompute()
        {
            lock (PrecompLock)
            {
                if (PrecompBaseComb != null)
                    return;

                int wnafPoints = 1 << (WnafWidthBase - 2);
                int combPoints = PrecompBlocks * PrecompPoints;
                int totalPoints = wnafPoints * 2 + combPoints;

                PointExtended[] points = new PointExtended[totalPoints];
                Init(out PointTemp t);

                Init(out PointAffine B);
                F.Copy(B_x, 0, B.x, 0);
                F.Copy(B_y, 0, B.y, 0);

                PointPrecompute(ref B, points, 0, wnafPoints, ref t);

                Init(out PointAffine B128);
                F.Copy(B128_x, 0, B128.x, 0);
                F.Copy(B128_y, 0, B128.y, 0);

                PointPrecompute(ref B128, points, wnafPoints, wnafPoints, ref t);

                Init(out PointAccum p);
                F.Copy(B_x, 0, p.x, 0);
                F.Copy(B_y, 0, p.y, 0);
                F.One(p.z);
                F.Copy(B_x, 0, p.u, 0);
                F.Copy(B_y, 0, p.v, 0);

                int pointsIndex = wnafPoints * 2;
                PointExtended[] toothPowers = new PointExtended[PrecompTeeth];
                for (int tooth = 0; tooth < PrecompTeeth; ++tooth)
                {
                    Init(out toothPowers[tooth]);
                }

                Init(out PointExtended u);
                for (int block = 0; block < PrecompBlocks; ++block)
                {
                    ref PointExtended sum = ref points[pointsIndex++];
                    Init(out sum);

                    for (int tooth = 0; tooth < PrecompTeeth; ++tooth)
                    {
                        if (tooth == 0)
                        {
                            PointCopy(ref p, ref sum);
                        }
                        else
                        {
                            PointCopy(ref p, ref u);
                            PointAdd(ref sum, ref u, ref sum, ref t);
                        }

                        PointDouble(ref p);
                        PointCopy(ref p, ref toothPowers[tooth]);

                        if (block + tooth != PrecompBlocks + PrecompTeeth - 2)
                        {
                            for (int spacing = 1; spacing < PrecompSpacing; ++spacing)
                            {
                                PointDouble(ref p);
                            }
                        }
                    }

                    F.Negate(sum.x, sum.x);
                    F.Negate(sum.t, sum.t);

                    for (int tooth = 0; tooth < (PrecompTeeth - 1); ++tooth)
                    {
                        int size = 1 << tooth;
                        for (int j = 0; j < size; ++j, ++pointsIndex)
                        {
                            Init(out points[pointsIndex]);
                            PointAdd(ref points[pointsIndex - size], ref toothPowers[tooth], ref points[pointsIndex],
                                ref t);
                        }
                    }
                }
                Debug.Assert(pointsIndex == totalPoints);

                // Set each z coordinate to 1/(2.z) to avoid calculating halves of x, y in the following code
                InvertDoubleZs(points);

                PrecompBaseWnaf = new PointPrecomp[wnafPoints];
                for (int i = 0; i < wnafPoints; ++i)
                {
                    ref PointExtended q = ref points[i];
                    ref PointPrecomp r = ref PrecompBaseWnaf[i];
                    Init(out r);

                    // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                    F.Mul(q.x, q.z, q.x);
                    F.Mul(q.y, q.z, q.y);

                    // y/2 +/- x/2
                    F.Apm(q.y, q.x, r.ypx_h, r.ymx_h);

                    // x/2 * y/2 * (4.d) == x.y.d
                    F.Mul(q.x, q.y, r.xyd);
                    F.Mul(r.xyd, C_d4, r.xyd);

                    F.Normalize(r.ymx_h);
                    F.Normalize(r.ypx_h);
                    F.Normalize(r.xyd);
                }

                PrecompBase128Wnaf = new PointPrecomp[wnafPoints];
                for (int i = 0; i < wnafPoints; ++i)
                {
                    ref PointExtended q = ref points[wnafPoints + i];
                    ref PointPrecomp r = ref PrecompBase128Wnaf[i];
                    Init(out r);

                    // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                    F.Mul(q.x, q.z, q.x);
                    F.Mul(q.y, q.z, q.y);

                    // y/2 +/- x/2
                    F.Apm(q.y, q.x, r.ypx_h, r.ymx_h);

                    // x/2 * y/2 * (4.d) == x.y.d
                    F.Mul(q.x, q.y, r.xyd);
                    F.Mul(r.xyd, C_d4, r.xyd);

                    F.Normalize(r.ymx_h);
                    F.Normalize(r.ypx_h);
                    F.Normalize(r.xyd);
                }

                PrecompBaseComb = F.CreateTable(combPoints * 3);
                Init(out PointPrecomp s);
                int off = 0;
                for (int i = wnafPoints * 2; i < totalPoints; ++i)
                {
                    ref PointExtended q = ref points[i];

                    // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                    F.Mul(q.x, q.z, q.x);
                    F.Mul(q.y, q.z, q.y);

                    // y/2 +/- x/2
                    F.Apm(q.y, q.x, s.ypx_h, s.ymx_h);

                    // x/2 * y/2 * (4.d) == x.y.d
                    F.Mul(q.x, q.y, s.xyd);
                    F.Mul(s.xyd, C_d4, s.xyd);

                    F.Normalize(s.ymx_h);
                    F.Normalize(s.ypx_h);
                    F.Normalize(s.xyd);

                    F.Copy(s.ymx_h, 0, PrecompBaseComb, off);       off += F.Size;
                    F.Copy(s.ypx_h, 0, PrecompBaseComb, off);       off += F.Size;
                    F.Copy(s.xyd  , 0, PrecompBaseComb, off);       off += F.Size;
                }
                Debug.Assert(off == PrecompBaseComb.Length);
            }
        }

        private static void PruneScalar(byte[] s, int sOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            PruneScalar(s.AsSpan(sOff));
#else
            s[sOff                  ] &= 0xF8;
            s[sOff + ScalarBytes - 1] &= 0x7F;
            s[sOff + ScalarBytes - 1] |= 0x40;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void PruneScalar(Span<byte> s)
        {
            s[0              ] &= 0xF8;
            s[ScalarBytes - 1] &= 0x7F;
            s[ScalarBytes - 1] |= 0x40;
        }
#endif

        private static void PruneScalar(byte[] n, int nOff, byte[] s)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            PruneScalar(n.AsSpan(nOff), s.AsSpan());
#else
            Array.Copy(n, nOff, s, 0, ScalarBytes);
            PruneScalar(s, 0);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void PruneScalar(ReadOnlySpan<byte> n, Span<byte> s)
        {
            n[..ScalarBytes].CopyTo(s);
            PruneScalar(s);
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ScalarMult(ReadOnlySpan<byte> k, ref PointAffine p, ref PointAccum r)
#else
        private static void ScalarMult(byte[] k, ref PointAffine p, ref PointAccum r)
#endif
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<uint> n = stackalloc uint[ScalarUints];
#else
            uint[] n = new uint[ScalarUints];
#endif

            Scalar25519.Decode(k, n);
            Scalar25519.ToSignedDigits(256, n);

            Init(out PointPrecompZ q);
            Init(out PointTemp t);
            int[] table = PointPrecomputeZ(ref p, 8, ref t);

            PointSetNeutral(ref r);

            int w = 63;
            for (;;)
            {
                PointLookupZ(n, w, table, ref q);
                PointAdd(ref q, ref r, ref t);

                if (--w < 0)
                    break;

                for (int i = 0; i < 4; ++i)
                {
                    PointDouble(ref r);
                }
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ScalarMultBase(ReadOnlySpan<byte> k, ref PointAccum r)
#else
        private static void ScalarMultBase(byte[] k, ref PointAccum r)
#endif
        {
            // Equivalent (but much slower)
            //Init(out PointAffine p);
            //F.Copy(B_x, 0, p.x, 0);
            //F.Copy(B_y, 0, p.y, 0);
            //ScalarMult(k, ref p, ref r);

            Precompute();

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<uint> n = stackalloc uint[ScalarUints];
#else
            uint[] n = new uint[ScalarUints];
#endif

            Scalar25519.Decode(k, n);
            Scalar25519.ToSignedDigits(PrecompRange, n);
            GroupCombBits(n);

            Init(out PointPrecomp p);
            Init(out PointTemp t);

            PointSetNeutral(ref r);
            int resultSign = 0;

            int cOff = (PrecompSpacing - 1) * PrecompTeeth;
            for (;;)
            {
                for (int block = 0; block < PrecompBlocks; ++block)
                {
                    uint w = n[block] >> cOff;
                    int sign = (int)(w >> (PrecompTeeth - 1)) & 1;
                    int abs = ((int)w ^ -sign) & PrecompMask;

                    Debug.Assert(sign == 0 || sign == 1);
                    Debug.Assert(0 <= abs && abs < PrecompPoints);

                    PointLookup(block, abs, ref p);

                    F.CNegate(resultSign ^ sign, r.x);
                    F.CNegate(resultSign ^ sign, r.u);
                    resultSign = sign;

                    PointAdd(ref p, ref r, ref t);
                }

                if ((cOff -= PrecompTeeth) < 0)
                    break;

                PointDouble(ref r);
            }

            F.CNegate(resultSign, r.x);
            F.CNegate(resultSign, r.u);
        }

        private static void ScalarMultBaseEncoded(byte[] k, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMultBaseEncoded(k.AsSpan(), r.AsSpan(rOff));
#else
            Init(out PointAccum p);
            ScalarMultBase(k, ref p);
            if (0 == EncodeResult(ref p, r, rOff))
                throw new InvalidOperationException();
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ScalarMultBaseEncoded(ReadOnlySpan<byte> k, Span<byte> r)
        {
            Init(out PointAccum p);
            ScalarMultBase(k, ref p);
            if (0 == EncodeResult(ref p, r))
                throw new InvalidOperationException();
        }
#endif

        internal static void ScalarMultBaseYZ(byte[] k, int kOff, int[] y, int[] z)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMultBaseYZ(k.AsSpan(kOff, X25519.ScalarSize), y.AsSpan(), z.AsSpan());
#else
            Arrays.ValidateSegment(k, kOff, ScalarBytes);
            if (y == null)
                throw new ArgumentNullException(nameof(y));
            if (y.Length != F.Size)
                throw new ArgumentException(nameof(y));
            if (z == null)
                throw new ArgumentNullException(nameof(z));
            if (z.Length != F.Size)
                throw new ArgumentException(nameof(z));

            byte[] s = new byte[ScalarBytes];
            PruneScalar(k, kOff, s);

            Init(out PointAccum p);
            ScalarMultBase(s, ref p);

            if (0 == CheckPoint(p))
                throw new InvalidOperationException();

            F.Copy(p.y, 0, y, 0);
            F.Copy(p.z, 0, z, 0);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        internal static void ScalarMultBaseYZ(ReadOnlySpan<byte> k, Span<int> y, Span<int> z)
        {
            if (k.Length != X25519.ScalarSize)
                throw new ArgumentException(nameof(k));
            if (y.Length != F.Size)
                throw new ArgumentException(nameof(y));
            if (z.Length != F.Size)
                throw new ArgumentException(nameof(z));

            Span<byte> n = stackalloc byte[ScalarBytes];
            PruneScalar(k, n);

            Init(out PointAccum p);
            ScalarMultBase(n, ref p);

            if (0 == CheckPoint(p))
                throw new InvalidOperationException();

            F.Copy(p.y, y);
            F.Copy(p.z, z);
        }
#endif

        private static void ScalarMultOrderVar(ref PointAffine p, ref PointAccum r)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<sbyte> ws_p = stackalloc sbyte[253];
#else
            sbyte[] ws_p = new sbyte[253];
#endif

            // NOTE: WnafWidth128 because of the special structure of the order
            Scalar25519.GetOrderWnafVar(WnafWidth128, ws_p);

            int count = 1 << (WnafWidth128 - 2);
            PointPrecompZ[] tp = new PointPrecompZ[count];
            Init(out PointTemp t);
            PointPrecomputeZ(ref p, tp, count, ref t);

            PointSetNeutral(ref r);

            for (int bit = 252;;)
            {
                int wp = ws_p[bit];
                if (wp != 0)
                {
                    int index = (wp >> 1) ^ (wp >> 31);
                    PointAddVar(wp < 0, ref tp[index], ref r, ref t);
                }

                if (--bit < 0)
                    break;

                PointDouble(ref r);
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void ScalarMultStraus128Var(ReadOnlySpan<uint> nb, ReadOnlySpan<uint> np, ref PointAffine p,
            ReadOnlySpan<uint> nq, ref PointAffine q, ref PointAccum r)
#else
        private static void ScalarMultStraus128Var(uint[] nb, uint[] np, ref PointAffine p, uint[] nq,
            ref PointAffine q, ref PointAccum r)
#endif
        {
            Debug.Assert(nb.Length == ScalarUints);
            Debug.Assert(nb[ScalarUints - 1] >> 29 == 0U);
            Debug.Assert(np.Length == 4);
            Debug.Assert(nq.Length == 4);

            Precompute();

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<sbyte> ws_b = stackalloc sbyte[256];
            Span<sbyte> ws_p = stackalloc sbyte[128];
            Span<sbyte> ws_q = stackalloc sbyte[128];
#else
            sbyte[] ws_b = new sbyte[256];
            sbyte[] ws_p = new sbyte[128];
            sbyte[] ws_q = new sbyte[128];
#endif

            Wnaf.GetSignedVar(nb, WnafWidthBase, ws_b);
            Wnaf.GetSignedVar(np, WnafWidth128, ws_p);
            Wnaf.GetSignedVar(nq, WnafWidth128, ws_q);

            int count = 1 << (WnafWidth128 - 2);
            PointPrecompZ[] tp = new PointPrecompZ[count];
            PointPrecompZ[] tq = new PointPrecompZ[count];
            Init(out PointTemp t);
            PointPrecomputeZ(ref p, tp, count, ref t);
            PointPrecomputeZ(ref q, tq, count, ref t);

            PointSetNeutral(ref r);

            int bit = 128;
            while (--bit >= 0)
            {
                if (((int)ws_b[bit] | (int)ws_b[128 + bit] | (int)ws_p[bit] | (int)ws_q[bit]) != 0)
                    break;
            }

            for (; bit >= 0; --bit)
            {
                int wb = ws_b[bit];
                if (wb != 0)
                {
                    int index = (wb >> 1) ^ (wb >> 31);
                    PointAddVar(wb < 0, ref PrecompBaseWnaf[index], ref r, ref t);
                }

                int wb128 = ws_b[128 + bit];
                if (wb128 != 0)
                {
                    int index = (wb128 >> 1) ^ (wb128 >> 31);
                    PointAddVar(wb128 < 0, ref PrecompBase128Wnaf[index], ref r, ref t);
                }

                int wp = ws_p[bit];
                if (wp != 0)
                {
                    int index = (wp >> 1) ^ (wp >> 31);
                    PointAddVar(wp < 0, ref tp[index], ref r, ref t);
                }

                int wq = ws_q[bit];
                if (wq != 0)
                {
                    int index = (wq >> 1) ^ (wq >> 31);
                    PointAddVar(wq < 0, ref tq[index], ref r, ref t);
                }

                PointDouble(ref r);
            }

            // NOTE: Together with the final PointDouble of the loop, this clears the cofactor of 8
            PointDouble(ref r);
            PointDouble(ref r);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        public static void Sign(byte[] sk, int skOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff)
        {
            byte[] ctx = null;
            byte phflag = 0x00;

            ImplSign(sk, skOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        public static void Sign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen, byte[] sig,
            int sigOff)
        {
            byte[] ctx = null;
            byte phflag = 0x00;

            ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(byte[] sk, int skOff, byte[] ctx, byte[] m, int mOff, int mLen, byte[] sig, int sigOff)
        {
            byte phflag = 0x00;

            ImplSign(sk, skOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte[] m, int mOff, int mLen,
            byte[] sig, int sigOff)
        {
            byte phflag = 0x00;

            ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx: null, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx: null, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(ReadOnlySpan<byte> sk, byte[] ctx, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> m,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx, phflag: 0x00, m, sig);
        }
#endif

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="phOff">The offset into <paramref name="ph"/> at which the pre-hashed message starts.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(byte[] sk, int skOff, byte[] ctx, byte[] ph, int phOff, byte[] sig, int sigOff)
        {
            byte phflag = 0x01;

            ImplSign(sk, skOff, ctx, phflag, ph, phOff, PrehashSize, sig, sigOff);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="phOff">The offset into <paramref name="ph"/> at which the pre-hashed message starts.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte[] ph, int phOff,
            byte[] sig, int sigOff)
        {
            byte phflag = 0x01;

            ImplSign(sk, skOff, pk, pkOff, ctx, phflag, ph, phOff, PrehashSize, sig, sigOff);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(byte[] sk, int skOff, byte[] ctx, IDigest ph, byte[] sig, int sigOff)
        {
            byte[] m = new byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m, 0))
                throw new ArgumentException(nameof(ph));

            byte phflag = 0x01;

            ImplSign(sk, skOff, ctx, phflag, m, 0, m.Length, sig, sigOff);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, IDigest ph, byte[] sig,
            int sigOff)
        {
            byte[] m = new byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m, 0))
                throw new ArgumentException(nameof(ph));

            byte phflag = 0x01;

            ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, 0, m.Length, sig, sigOff);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, byte[] ctx, ReadOnlySpan<byte> ph, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx, phflag: 0x01, m: ph, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> ph,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx, phflag: 0x01, m: ph, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, byte[] ctx, IDigest ph, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            ImplSign(sk, ctx, phflag: 0x01, m, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, IDigest ph,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            ImplSign(sk, pk, ctx, phflag: 0x01, m, sig);
        }
#endif

        /// <summary>
        /// Fully validate a public key: that it is a valid encoding of a point on the curve in the correct subgroup.
        /// </summary>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <returns>true if the public key is valid, false otherwise.</returns>
        public static bool ValidatePublicKeyFull(byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ValidatePublicKeyFull(pk.AsSpan(pkOff, PublicKeySize));
#else
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            byte[] A = Copy(pk, pkOff, PublicKeySize);

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return false;

            return CheckPointOrderVar(ref pA);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Fully validate a public key: that it is a valid encoding of a point on the curve in the correct subgroup.
        /// </summary>
        /// <param name="pk">The public key.</param>
        /// <returns>true if the public key is valid, false otherwise.</returns>
        public static bool ValidatePublicKeyFull(ReadOnlySpan<byte> pk)
        {
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> A = stackalloc byte[PublicKeySize];
            A.CopyFrom(pk);

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return false;

            return CheckPointOrderVar(ref pA);
        }
#endif

        /// <summary>Fully validate a public key, returning the decoded point if it is valid.</summary>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <returns>The decoded point, or null if the public key is not valid.</returns>
        public static PublicPoint ValidatePublicKeyFullExport(byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ValidatePublicKeyFullExport(pk.AsSpan(pkOff, PublicKeySize));
#else
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            byte[] A = Copy(pk, pkOff, PublicKeySize);

            if (!CheckPointFullVar(A))
                return null;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return null;

            if (!CheckPointOrderVar(ref pA))
                return null;

            return ExportPoint(ref pA);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Fully validate a public key, returning the decoded point if it is valid.</summary>
        /// <param name="pk">The public key.</param>
        /// <returns>The decoded point, or null if the public key is not valid.</returns>
        public static PublicPoint ValidatePublicKeyFullExport(ReadOnlySpan<byte> pk)
        {
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> A = stackalloc byte[PublicKeySize];
            A.CopyFrom(pk);

            if (!CheckPointFullVar(A))
                return null;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return null;

            if (!CheckPointOrderVar(ref pA))
                return null;

            return ExportPoint(ref pA);
        }
#endif

        /// <summary>
        /// Partially validate a public key: that it is a valid encoding of a point on the curve, without checking the
        /// subgroup.
        /// </summary>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <returns>true if the public key is valid, false otherwise.</returns>
        public static bool ValidatePublicKeyPartial(byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ValidatePublicKeyPartial(pk.AsSpan(pkOff, PublicKeySize));
#else
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            byte[] A = Copy(pk, pkOff, PublicKeySize);

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pA);
            return DecodePointVar(A, false, ref pA);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Partially validate a public key: that it is a valid encoding of a point on the curve, without checking the
        /// subgroup.
        /// </summary>
        /// <param name="pk">The public key.</param>
        /// <returns>true if the public key is valid, false otherwise.</returns>
        public static bool ValidatePublicKeyPartial(ReadOnlySpan<byte> pk)
        {
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> A = stackalloc byte[PublicKeySize];
            A.CopyFrom(pk);

            if (!CheckPointFullVar(A))
                return false;

            Init(out PointAffine pA);
            return DecodePointVar(A, false, ref pA);
        }
#endif

        /// <summary>Partially validate a public key, returning the decoded point if it is valid.</summary>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <returns>The decoded point, or null if the public key is not valid.</returns>
        public static PublicPoint ValidatePublicKeyPartialExport(byte[] pk, int pkOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ValidatePublicKeyPartialExport(pk.AsSpan(pkOff, PublicKeySize));
#else
            Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

            byte[] A = Copy(pk, pkOff, PublicKeySize);

            if (!CheckPointFullVar(A))
                return null;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return null;

            return ExportPoint(ref pA);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Partially validate a public key, returning the decoded point if it is valid.</summary>
        /// <param name="pk">The public key.</param>
        /// <returns>The decoded point, or null if the public key is not valid.</returns>
        public static PublicPoint ValidatePublicKeyPartialExport(ReadOnlySpan<byte> pk)
        {
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> A = stackalloc byte[PublicKeySize];
            A.CopyFrom(pk);

            if (!CheckPointFullVar(A))
                return null;

            Init(out PointAffine pA);
            if (!DecodePointVar(A, false, ref pA))
                return null;

            return ExportPoint(ref pA);
        }
#endif

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen)
        {
            byte[] ctx = null;
            byte phflag = 0x00;

            return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(byte[] sig, int sigOff, PublicPoint publicPoint, byte[] m, int mOff, int mLen)
        {
            byte[] ctx = null;
            byte phflag = 0x00;

            return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, mOff, mLen);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] m, int mOff,
            int mLen)
        {
            byte phflag = 0x00;

            return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(byte[] sig, int sigOff, PublicPoint publicPoint, byte[] ctx, byte[] m, int mOff,
            int mLen)
        {
            byte phflag = 0x00;

            return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, mOff, mLen);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            return ImplVerify(sig, pk, ctx: null, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            return ImplVerify(sig, publicPoint, ctx: null, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            return ImplVerify(sig, pk, ctx, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x00, m);
        }
#endif

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="phOff">The offset into <paramref name="ph"/> at which the pre-hashed message starts.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] ph, int phOff)
        {
            byte phflag = 0x01;

            return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, ph, phOff, PrehashSize);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="phOff">The offset into <paramref name="ph"/> at which the pre-hashed message starts.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(byte[] sig, int sigOff, PublicPoint publicPoint, byte[] ctx, byte[] ph,
            int phOff)
        {
            byte phflag = 0x01;

            return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, ph, phOff, PrehashSize);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, IDigest ph)
        {
            byte[] m = new byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m, 0))
                throw new ArgumentException(nameof(ph));

            byte phflag = 0x01;

            return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, 0, m.Length);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(byte[] sig, int sigOff, PublicPoint publicPoint, byte[] ctx, IDigest ph)
        {
            byte[] m = new byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m, 0))
                throw new ArgumentException(nameof(ph));

            byte phflag = 0x01;

            return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, 0, m.Length);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx,
            ReadOnlySpan<byte> ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, pk, ctx, phflag: 0x01, m: ph);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx,
            ReadOnlySpan<byte> ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x01, m: ph);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, IDigest ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, pk, ctx, phflag: 0x01, m);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, IDigest ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x01, m);
        }
#endif

        /// <summary>Methods that work with expanded format for private keys (xk/xkOff) i.e. SHA-512(seed).</summary>
        public static class ExpandedKey
        {
            /// <summary>The size in bytes of an expanded private key.</summary>
            public static readonly int ExpandedKeySize = Ed25519.DigestSize;

            /// <summary>Expand a private key (seed) into the expanded form.</summary>
            /// <param name="sk">The private key (seed).</param>
            /// <param name="skOff">The offset into <paramref name="sk"/> at which the private key starts.</param>
            /// <param name="xk">The buffer to receive the expanded private key.</param>
            /// <param name="xkOff">The offset into <paramref name="xk"/> at which to start writing.</param>
            public static void ExpandPrivateKey(byte[] sk, int skOff, byte[] xk, int xkOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                ExpandPrivateKey(sk.AsSpan(skOff, SecretKeySize), xk.AsSpan(xkOff, ExpandedKeySize));
#else
                Arrays.ValidateSegment(sk, skOff, SecretKeySize);
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);

                Ed25519.ExpandPrivateKey(CreateDigest(), sk, skOff, xk, xkOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Expand a private key (seed) into the expanded form.</summary>
            /// <param name="sk">The private key (seed).</param>
            /// <param name="xk">The buffer to receive the expanded private key.</param>
            public static void ExpandPrivateKey(ReadOnlySpan<byte> sk, Span<byte> xk)
            {
                if (sk.Length != SecretKeySize)
                    throw new ArgumentException(nameof(sk));
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Ed25519.ExpandPrivateKey(CreateDigest(), sk, xk);
            }
#endif

            /// <summary>Generate a random private key.</summary>
            /// <param name="random">The source of randomness.</param>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            public static void GeneratePrivateKey(SecureRandom random, byte[] xk, int xkOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                GeneratePrivateKey(random, xk.AsSpan(xkOff, ExpandedKeySize));
#else
                if (random == null)
                    throw new ArgumentNullException(nameof(random));
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);

                byte[] sk = new byte[SecretKeySize];
                Ed25519.GeneratePrivateKey(random, sk);
                Ed25519.ExpandPrivateKey(CreateDigest(), sk, 0, xk, xkOff);
                Arrays.ZeroMemory(sk);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Generate a random private key.</summary>
            /// <param name="random">The source of randomness.</param>
            /// <param name="xk">The expanded private key.</param>
            public static void GeneratePrivateKey(SecureRandom random, Span<byte> xk)
            {
                if (random == null)
                    throw new ArgumentNullException(nameof(random));
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Span<byte> sk = stackalloc byte[SecretKeySize];
                Ed25519.GeneratePrivateKey(random, sk);
                Ed25519.ExpandPrivateKey(CreateDigest(), sk, xk);
                Arrays.ZeroMemory(sk);
            }
#endif

            /// <summary>Generate the public key for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            /// <param name="pk">The public key.</param>
            /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
            public static void GeneratePublicKey(byte[] xk, int xkOff, byte[] pk, int pkOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                GeneratePublicKey(xk.AsSpan(xkOff, ExpandedKeySize), pk.AsSpan(pkOff, PublicKeySize));
#else
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
                Arrays.ValidateSegment(pk, pkOff, PublicKeySize);

                byte[] s = new byte[ScalarBytes];
                Ed25519.PruneScalar(xk, xkOff, s);
                Ed25519.ScalarMultBaseEncoded(s, pk, pkOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Generate the public key for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="pk">The public key.</param>
            public static void GeneratePublicKey(ReadOnlySpan<byte> xk, Span<byte> pk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (pk.Length != PublicKeySize)
                    throw new ArgumentException(nameof(pk));

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(xk, s);
                Ed25519.ScalarMultBaseEncoded(s, pk);
            }
#endif

            /// <summary>Generate the public point for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            /// <returns>The public point.</returns>
            public static PublicPoint GeneratePublicKey(byte[] xk, int xkOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                return GeneratePublicKey(xk.AsSpan(xkOff, ExpandedKeySize));
#else
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);

                return Ed25519.GeneratePublicPoint(xk, xkOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Generate the public point for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <returns>The public point.</returns>
            public static PublicPoint GeneratePublicKey(ReadOnlySpan<byte> xk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                return Ed25519.GeneratePublicPoint(xk);
            }
#endif

            /// <summary>Prune the scalar part of an expanded private key, in place.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            public static void Prune(byte[] xk, int xkOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                Prune(xk.AsSpan(xkOff, ExpandedKeySize));
#else
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);

                Ed25519.PruneScalar(xk, xkOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Prune the scalar part of an expanded private key, in place.</summary>
            /// <param name="xk">The expanded private key.</param>
            public static void Prune(Span<byte> xk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Ed25519.PruneScalar(xk);
            }
#endif

            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            /// <param name="m">The message.</param>
            /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
            /// <param name="mLen">The length of the message.</param>
            /// <param name="sig">The signature.</param>
            /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
            public static void Sign(byte[] xk, int xkOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                Sign(xk.AsSpan(xkOff, ExpandedKeySize), m.AsSpan(mOff, mLen), sig.AsSpan(sigOff, SignatureSize));
#else
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
                Arrays.ValidateSegment(m, mOff, mLen);
                Arrays.ValidateSegment(sig, sigOff, SignatureSize);

                byte[] h = new byte[DigestSize];
                Array.Copy(xk, xkOff, h, 0, DigestSize);

                byte[] s = new byte[ScalarBytes];
                Ed25519.PruneScalar(h, 0, s);

                byte[] pk = new byte[PointBytes];
                Ed25519.ScalarMultBaseEncoded(s, pk, 0);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, 0, ctx: null, phflag: 0x00, m, mOff, mLen, sig, sigOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="m">The message.</param>
            /// <param name="sig">The signature.</param>
            public static void Sign(ReadOnlySpan<byte> xk, ReadOnlySpan<byte> m, Span<byte> sig)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (sig.Length != SignatureSize)
                    throw new ArgumentException(nameof(sig));

                Span<byte> h = stackalloc byte[DigestSize];
                xk.CopyTo(h);

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(h, s);

                Span<byte> pk = stackalloc byte[PointBytes];
                Ed25519.ScalarMultBaseEncoded(s, pk);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, ctx: null, phflag: 0x00, m, sig);
            }
#endif

            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="xkOff">
            /// The offset into <paramref name="xk"/> at which the expanded private key starts.
            /// </param>
            /// <param name="pk">The public key.</param>
            /// <param name="pkOff">The offset into <paramref name="pk"/> at which the public key starts.</param>
            /// <param name="m">The message.</param>
            /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
            /// <param name="mLen">The length of the message.</param>
            /// <param name="sig">The signature.</param>
            /// <param name="sigOff">The offset into <paramref name="sig"/> at which the signature starts.</param>
            public static void Sign(byte[] xk, int xkOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen,
                byte[] sig, int sigOff)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                Sign(xk.AsSpan(xkOff, ExpandedKeySize), pk.AsSpan(pkOff, PublicKeySize),
                    m.AsSpan(mOff, mLen), sig.AsSpan(sigOff, SignatureSize));
#else
                Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
                Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
                Arrays.ValidateSegment(m, mOff, mLen);
                Arrays.ValidateSegment(sig, sigOff, SignatureSize);

                byte[] h = new byte[DigestSize];
                Array.Copy(xk, xkOff, h, 0, DigestSize);

                byte[] s = new byte[ScalarBytes];
                Ed25519.PruneScalar(h, 0, s);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, pkOff, ctx: null, phflag: 0x00, m, mOff, mLen, sig, sigOff);
#endif
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="pk">The public key.</param>
            /// <param name="m">The message.</param>
            /// <param name="sig">The signature.</param>
            public static void Sign(ReadOnlySpan<byte> xk, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m, Span<byte> sig)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (pk.Length != PublicKeySize)
                    throw new ArgumentException(nameof(pk));
                if (sig.Length != SignatureSize)
                    throw new ArgumentException(nameof(sig));

                Span<byte> h = stackalloc byte[DigestSize];
                xk.CopyTo(h);

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(h, s);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, ctx: null, phflag: 0x00, m, sig);
            }
#endif
        }

        /// <summary>
        /// The Elligator 2 map to this curve, as specified in
        /// <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 6.8.2, with Z == 2).
        /// </summary>
        /// <remarks>
        /// A field element is given as 32 bytes and decoded as an X25519 u-coordinate is
        /// (<a href="https://www.rfc-editor.org/rfc/rfc7748">RFC 7748</a>): little-endian, ignoring the top bit and
        /// accepting values that are not fully reduced, so that every input is valid. Points are output in the same
        /// encoding as public keys. The calculations are constant time.
        /// </remarks>
        public static class Elligator2
        {
            // The birationally equivalent Montgomery curve is v^2 == u^3 + A * u^2 + u
            private const int C_A = 486662;

            // sqrt(-(A + 2)), the even root
            private static readonly int[] C_SqrtNegAp2 = { 0x03457E06, 0x03812ABF, 0x01A82CC6, 0x028A5BE8, 0x018B43A7,
                0x03FC4F7E, 0x02C23700, 0x006BBD27, 0x03A30500, 0x001E4DDB };

            // 1 - i, a square root of 2 / i, where i is the square root of -1 used by F.SqrtRatio
            private static readonly int[] C_OneSubRootNegOne = { 0x01F15F3E, 0x0079362D, 0x01B873B1, 0x03CA9680,
                0x01A179CF, 0x02042858, 0x00BFD9B0, 0x000F4D4B, 0x03FD81F1, 0x00A8F9B6 };

            private const int FieldBytes = 32;

            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">The two field elements, one after the other (64 bytes).</param>
            /// <param name="fesOff">The offset into <paramref name="fes"/> at which the first one starts.</param>
            /// <param name="p">The buffer to receive the encoded point (<see cref="PublicKeySize"/> bytes).</param>
            /// <param name="pOff">The offset into <paramref name="p"/> at which to start writing.</param>
            public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] p, int pOff)
            {
                Arrays.ValidateSegment(fes, fesOff, FieldBytes * 2);
                Arrays.ValidateSegment(p, pOff, PointBytes);

                int[] u0 = F.Create();
                int[] u1 = F.Create();
                F.Decode255(fes, fesOff, u0, 0);
                F.Decode255(fes, fesOff + FieldBytes, u1, 0);

                SumInit(u0, out PointAccum r);
                SumAdd(u1, ref r);
                SumFinish(ref r);

                if (0 == EncodeResult(ref r, p, pOff))
                    throw new InvalidOperationException();
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">The two field elements, one after the other (exactly 64 bytes).</param>
            /// <param name="p">
            /// The buffer to receive the encoded point (exactly <see cref="PublicKeySize"/> bytes).
            /// </param>
            public static void MapSumToSubgroup(ReadOnlySpan<byte> fes, Span<byte> p)
            {
                if (fes.Length != FieldBytes * 2)
                    throw new ArgumentException("invalid length", nameof(fes));
                if (p.Length != PointBytes)
                    throw new ArgumentException("invalid length", nameof(p));

                int[] u0 = F.Create();
                int[] u1 = F.Create();
                F.Decode255(fes, u0);
                F.Decode255(fes[FieldBytes..], u1);

                SumInit(u0, out PointAccum r);
                SumAdd(u1, ref r);
                SumFinish(ref r);

                if (0 == EncodeResult(ref r, p))
                    throw new InvalidOperationException();
            }
#endif

            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (32 bytes).</param>
            /// <param name="feOff">The offset into <paramref name="fe"/> at which it starts.</param>
            /// <param name="p">The buffer to receive the encoded point (<see cref="PublicKeySize"/> bytes).</param>
            /// <param name="pOff">The offset into <paramref name="p"/> at which to start writing.</param>
            public static void MapToSubgroup(byte[] fe, int feOff, byte[] p, int pOff)
            {
                Arrays.ValidateSegment(fe, feOff, FieldBytes);
                Arrays.ValidateSegment(p, pOff, PointBytes);

                int[] u = F.Create();
                F.Decode255(fe, feOff, u, 0);

                SumInit(u, out PointAccum r);
                SumFinish(ref r);

                if (0 == EncodeResult(ref r, p, pOff))
                    throw new InvalidOperationException();
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (exactly 32 bytes).</param>
            /// <param name="p">
            /// The buffer to receive the encoded point (exactly <see cref="PublicKeySize"/> bytes).
            /// </param>
            public static void MapToSubgroup(ReadOnlySpan<byte> fe, Span<byte> p)
            {
                if (fe.Length != FieldBytes)
                    throw new ArgumentException("invalid length", nameof(fe));
                if (p.Length != PointBytes)
                    throw new ArgumentException("invalid length", nameof(p));

                int[] u = F.Create();
                F.Decode255(fe, u);

                SumInit(u, out PointAccum r);
                SumFinish(ref r);

                if (0 == EncodeResult(ref r, p))
                    throw new InvalidOperationException();
            }
#endif

            /*
             * For X25519.Elligator2: as MapSumToSubgroup, but giving the result as projective coordinates (y, z).
             * The field elements are decoded ones (as from F.Decode255).
             */
            internal static void MapSumToSubgroupYZ(int[] u0, int[] u1, int[] y, int[] z)
            {
                SumInit(u0, out PointAccum r);
                SumAdd(u1, ref r);
                SumFinish(ref r);

                CopyResultYZ(ref r, y, z);
            }

            /*
             * For X25519.Elligator2: as MapToSubgroup, but giving the result as projective coordinates (y, z). The
             * field element is a decoded one (as from F.Decode255).
             */
            internal static void MapToSubgroupYZ(int[] u, int[] y, int[] z)
            {
                SumInit(u, out PointAccum r);
                SumFinish(ref r);

                CopyResultYZ(ref r, y, z);
            }

            private static void CopyResultYZ(ref PointAccum r, int[] y, int[] z)
            {
                if (0 == CheckPoint(r))
                    throw new InvalidOperationException();

                F.Copy(r.y, 0, y, 0);
                F.Copy(r.z, 0, z, 0);
            }

            private static void Map(int[] u, ref PointExtended r)
            {
                /*
                 * The Elligator 2 map to the Montgomery curve (RFC 9380 6.7.1, with Z == 2), then the rational map to
                 * this curve (RFC 9380 6.8.2), in constant time. This follows the straight-line methods of RFC 9380
                 * G.2, rearranged to take the square root via F.SqrtRatio.
                 */

                int[] gx1 = F.Create();
                int[] gxd = F.Create();
                int[] t = F.Create();
                int[] tv1 = F.Create();
                int[] xd = F.Create();
                int[] xn = F.Create();
                int[] y = F.Create();

                // x1 = -A / xd, where xd = 1 + 2 * u^2 cannot be zero
                F.Sqr(u, tv1);
                F.Add(tv1, tv1, tv1);
                F.Carry(tv1);
                F.Copy(tv1, 0, xd, 0);
                F.AddOne(xd);

                // g(x1) = x1^3 + A * x1^2 + x1 = gx1 / gxd, where gx1 = A * (A^2 * tv1 - xd^2), gxd = xd^3
                F.Sqr(xd, gxd);
                F.Mul(tv1, C_A, gx1);
                F.Mul(gx1, C_A, gx1);
                F.Sub(gx1, gxd, gx1);
                F.Mul(gx1, C_A, gx1);
                F.Mul(gxd, xd, gxd);

                // y = sqrt(g(x1)) if g(x1) is square, otherwise y = sqrt(i * g(x1))
                int isSquare = F.SqrtRatio(gx1, gxd, y);

                // If not, x2 = tv1 * x1 and g(x2) = tv1 * g(x1), so that sqrt(g(x2)) = u * y * sqrt(2 / i)
                F.Mul(y, u, t);
                F.Mul(t, C_OneSubRootNegOne, t);
                F.CMov(~isSquare, t, 0, y, 0);

                F.One(xn);
                F.CMov(~isSquare, tv1, 0, xn, 0);
                F.Mul(xn, C_A, xn);
                F.Negate(xn, xn);

                // Fix the sign of y: sgn0(y) == 1 for x1, sgn0(y) == 0 for x2
                F.Normalize(y);
                F.CNegate((y[0] ^ isSquare) & 1, y);

                // (xM, yM) -> (sqrt(-(A + 2)) * xM / yM, (xM - 1) / (xM + 1)), as fractions (exn / exd, eyn / eyd)
                int[] exn = gx1;
                int[] exd = gxd;
                int[] eyn = tv1;
                int[] eyd = t;

                F.Mul(xn, C_SqrtNegAp2, exn);
                F.Mul(xd, y, exd);
                F.Apm(xn, xd, eyd, eyn);

                F.Mul(exn, eyd, r.x);
                F.Mul(eyn, exd, r.y);
                F.Mul(exd, eyd, r.z);
                F.Mul(exn, eyn, r.t);

                // Where either denominator is zero (only possible for u == 0), the result is the neutral element
                F.Normalize(r.z);
                int isExceptional = F.IsZero(r.z);

                int[] zero = xn;
                int[] one = xd;
                F.Zero(zero);
                F.One(one);
                F.CMov(isExceptional, zero, 0, r.x, 0);
                F.CMov(isExceptional, one, 0, r.y, 0);
                F.CMov(isExceptional, one, 0, r.z, 0);
                F.CMov(isExceptional, zero, 0, r.t, 0);
            }

            /*
             * A sum of maps is accumulated in a PointAccum r by SumInit (for the first, or only, field element),
             * then SumAdd for each further one, then SumFinish to clear the cofactor. Until SumFinish, r is used as
             * a PointExtended whose t is held in r.u (and r.v is unused), so it is not a valid PointAccum.
             */
            private static void SumAdd(int[] u, ref PointAccum r)
            {
                PointExtended q = SumPoint(ref r);

                Init(out PointExtended q1);
                Init(out PointTemp t);

                Map(u, ref q1);
                PointAdd(ref q, ref q1, ref q, ref t);
            }

            private static void SumFinish(ref PointAccum r)
            {
                // Clear the cofactor. PointDouble reads only x, y, z and sets u, v, so r becomes a valid PointAccum.
                PointDouble(ref r);
                PointDouble(ref r);
                PointDouble(ref r);
            }

            private static void SumInit(int[] u, out PointAccum r)
            {
                Init(out r);

                PointExtended q = SumPoint(ref r);

                Map(u, ref q);
            }

            private static PointExtended SumPoint(ref PointAccum r)
            {
                // Shares the coordinates of r, with r.u holding t
                PointExtended q;
                q.x = r.x;
                q.y = r.y;
                q.z = r.z;
                q.t = r.u;
                return q;
            }
        }
    }
}
