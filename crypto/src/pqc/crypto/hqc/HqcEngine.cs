using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    /**
     * HQC-PKE and HQC-KEM of HQC specification version 5.1 (2026-10-12, reissued 2026-11-09; Sections 3.6 and 3.7).
     * <p>
     * The decapsulation key dkKEM is the 32-byte seedKEM alone. Everything decapsulation needs is re-derived from it -
     * ctxKEM = XOF.Absorb(XOF.Init(), seedKEM || k/8), seedPKE = GetBytes(32), sigma = GetBytes(k/8), (ekPKE, dkPKE)
     * = HQC-PKE.Keygen(seedPKE) - and that derivation costs a key generation, so
     * <see cref="ExpandSecretKey(byte[])"/> performs it once into the "expanded key" ekPKE || seedPKE.dk || sigma,
     * which <see cref="HqcPrivateKeyParameters"/> caches and <see cref="Decaps(byte[], byte[], byte[])"/> consumes.
     * </p>
     * <p>
     * NOTE: k/8 (16, 24 or 32) is absorbed after seedKEM as a single byte (Section 3.7, Keygen step 4 and Decaps step
     * 3), so a seed reused across parameter sets yields unrelated keys. The 2026-10-12 issue of the specification left
     * that byte out of the text, although its reference implementation and known-answer tests already included it;
     * the 2026-11-09 reissue corrected the text.
     * </p>
     */
    internal class HqcEngine
    {
        internal const int SharedSecretBytes = 32;
        internal const int SeedBytes = 32;
        private const int SaltBytes = 16;

        private readonly int m_n;
        private readonly int m_n1;
        private readonly int m_k;
        private readonly int m_delta;
        private readonly int m_w;
        private readonly int m_wr;
        private readonly int m_fft;
        private readonly int m_mulParam;
        private readonly int N_BYTE;
        private readonly int N1N2_BYTE_64;
        private readonly int N1N2_BYTE;
        private readonly int[] m_generatorPoly;
        private readonly int m_nMu;
        private readonly int m_pkSize;
        private readonly GF2x m_gf2x;
        private readonly int m_rejectionThreshold;
        private readonly int m_cipherTextBytes;
        private readonly ArenaSizes m_encapsSizes, m_decapsSizes, m_expandSizes;

        internal HqcEngine(int n, int n1, int n2, int k, int delta, int w, int wr, int fft, int nMu, int pkSize,
            int[] generatorPoly)
        {
            m_n = n;
            m_k = k;
            m_delta = delta;
            m_w = w;
            m_wr = wr;
            m_n1 = n1;
            m_generatorPoly = generatorPoly;
            m_fft = fft;
            m_nMu = nMu;
            m_pkSize = pkSize;
            m_mulParam = n2 >> 7;
            this.N_BYTE = Utils.GetByteSizeFromBitSize(n);
            this.N1N2_BYTE_64 = Utils.GetByte64SizeFromBitSize(n1 * n2);
            this.N1N2_BYTE = Utils.GetByteSizeFromBitSize(n1 * n2);
            m_gf2x = new GF2x(n);
            m_rejectionThreshold = ((1 << 24) / n) * n;
            m_cipherTextBytes = N_BYTE + N1N2_BYTE + 16;

            // after every field the workspace layout depends on
            m_encapsSizes = KemWorkspace.Measure(this, WorkspaceUse.Encaps);
            m_decapsSizes = KemWorkspace.Measure(this, WorkspaceUse.Decaps);
            m_expandSizes = KemWorkspace.Measure(this, WorkspaceUse.ExpandSecretKey);
        }

        internal int CipherTextBytes => m_cipherTextBytes;

        /** Size of the expanded decapsulation key ekPKE || seedPKE.dk || sigma. */
        internal int ExpandedKeyBytes => m_pkSize + SeedBytes + m_k;

        // The Reed-Solomon code with this parameter set's n1, k, delta, FFT size and generator polynomial, for tests
        // against the reference implementation's Reed-Solomon vectors: how symbol errors are corrected cannot be
        // observed through the KEM, since a ciphertext tampered with enough to cause them is rejected.
        internal void ReedSolomonEncode(byte[] codeword, byte[] message) =>
            ReedSolomon.Encode(codeword, message, m_n1, m_k, m_generatorPoly);

        internal void ReedSolomonDecode(byte[] message, byte[] codeword)
        {
            var measure = new HqcArena();
            _ = new ReedSolomon.Workspace(measure, m_n1, m_fft, m_delta, m_k);

            var arena = new HqcArena(measure.Sizes);
            var ws = new ReedSolomon.Workspace(arena, m_n1, m_fft, m_delta, m_k);
            arena.AssertFullyCarved();
            try
            {
                ReedSolomon.Decode(message, codeword, m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length, ws);
            }
            finally
            {
                arena.Clear();
            }
        }

        /**
         * HQC-KEM.Keygen: sample seedKEM, which is the decapsulation key, and expand it. If this does not complete,
         * seedKEM is wiped.
         *
         * @param pk      output ekKEM = ekPKE = (seedPKE.ek || s)
         * @param seedKem output dkKEM = seedKEM
         * @return the expanded key ekPKE || seedPKE.dk || sigma, for {@link #Decaps}
         **/
        internal byte[] GenKeyPair(byte[] pk, byte[] seedKem, SecureRandom secureRandom)
        {
            try
            {
                secureRandom.NextBytes(seedKem);

                byte[] expanded = ExpandSecretKey(seedKem);
                Array.Copy(expanded, 0, pk, 0, m_pkSize);
                return expanded;
            }
            catch
            {
                // seedKem is the whole decapsulation key
                Arrays.ZeroMemory(seedKem);
                throw;
            }
        }

        /**
         * Derive from dkKEM = seedKEM everything HQC-KEM.Decaps needs: seedPKE and sigma from
         * ctxKEM = XOF.Absorb(XOF.Init(), seedKEM || k/8), then (ekPKE, dkPKE) = HQC-PKE.Keygen(seedPKE) with
         * dkPKE = seedPKE.dk, (seedPKE.dk, seedPKE.ek) = I(seedPKE), y then x sampled from XOF(seedPKE.dk) by
         * SampleFixedWeightVect$, h from XOF(seedPKE.ek) and s = x + h.y.
         *
         * The workspace and the XOF are wiped before this returns, whether or not it completes, and so is the partly
         * built expanded key if it does not.
         *
         * @param seedKem the 32-byte seedKEM
         * @return ekPKE || seedPKE.dk || sigma
         **/
        internal byte[] ExpandSecretKey(byte[] seedKem)
        {
            byte[] expanded = new byte[ExpandedKeyBytes];
            var ws = KemWorkspace.Create(this, WorkspaceUse.ExpandSecretKey);

            // ctxKEM = XOF.Absorb(XOF.Init(), seedKEM || k/8), m_k being k/8; see the class comment
            var ctxKem = new Shake256RandomGenerator(seedKem, 0, SeedBytes, (byte)m_k);
            try
            {
                ExpandSecretKey(expanded, ctxKem, ws);
                return expanded;
            }
            catch
            {
                Arrays.ZeroMemory(expanded);
                throw;
            }
            finally
            {
                ctxKem.Clear();
                ws.Clear();
            }
        }

        private void ExpandSecretKey(byte[] expanded, Shake256RandomGenerator ctxKem, KemWorkspace ws)
        {
            ArenaSlice<byte> seedPke = ws.SeedPke;
            ArenaSlice<byte> keyPairSeed = ws.KeyPairSeed;
            ArenaSlice<ulong> y = ws.Y;
            ArenaSlice<ulong> h = ws.H; // becomes s

            ctxKem.NextBytes(seedPke);
            ctxKem.NextBytes(expanded, m_pkSize + SeedBytes, m_k); // sigma

            HashHI(keyPairSeed, 512, seedPke, 0x02); // (seedPKE.dk, seedPKE.ek) = I(seedPKE)
            ctxKem.Init(keyPairSeed.Sub(0, SeedBytes)); // XOF(seedPKE.dk)

            ArenaSlice<uint> ySupport = ws.YSupport;
            ArenaSlice<uint> xSupport = ws.XSupport;
            GenerateRandomSupport(ySupport, m_w, ctxKem, ws.CandidateBytes);
            GenerateRandomSupport(xSupport, m_w, ctxKem, ws.CandidateBytes);
            WriteSupportToVector(y, ySupport, m_w, ws);

            ctxKem.Init(keyPairSeed.Sub(SeedBytes, SeedBytes)); // XOF(seedPKE.ek)
            m_gf2x.Random(ctxKem, ws.RandomBytes, h);
            m_gf2x.Mul(h, y, h); // s = h.y
            AddSupportTo(h, xSupport, m_w, ws); // s ^= x

            ArenaSlice<byte>.Copy(keyPairSeed, SeedBytes, expanded, 0, SeedBytes); // ekPKE = seedPKE.ek || s
            Utils.FromUInt64ArrayToByteArray(expanded, SeedBytes, m_pkSize - SeedBytes, h);
            ArenaSlice<byte>.Copy(keyPairSeed, 0, expanded, m_pkSize, SeedBytes); // dkPKE = seedPKE.dk
        }

        /**
         * HQC-KEM.Encaps: sample m and the salt, derive (K, theta) = G(H(ekKEM) || m || salt) and encrypt m under
         * theta. The engine's own scratch is wiped before this returns, whether or not it completes; the caller must
         * wipe kTheta, which holds the secret theta as well as K.
         *
         * @param u            output u, the first part of the ciphertext
         * @param v            output v, the second part of the ciphertext
         * @param kTheta       output K || theta (64 bytes): the shared secret, then the encryption seed
         * @param pk           the encapsulation key ekKEM
         * @param salt         output salt, the last part of the ciphertext
         * @param secureRandom the source of m and the salt
         **/
        internal void Encaps(byte[] u, byte[] v, byte[] kTheta, byte[] pk, byte[] salt, SecureRandom secureRandom)
        {
            var ws = KemWorkspace.Create(this, WorkspaceUse.Encaps);
            try
            {
                Encaps(u, v, kTheta, pk, salt, secureRandom, ws);
            }
            finally
            {
                // every workspace array, whether or not the encapsulation completed
                ws.Clear();
            }
        }

        private void Encaps(byte[] u, byte[] v, byte[] kTheta, byte[] pk, byte[] salt, SecureRandom secureRandom,
            KemWorkspace ws)
        {
            // 1. Randomly generate m
            ArenaSlice<byte> m = ws.Message;
            ArenaSlice<byte> hashEkKem = ws.HashEkKem;
            ArenaSlice<ulong> u64 = ws.U64;
            ArenaSlice<ulong> v64 = ws.V64;

            secureRandom.NextBytes(m.Array, m.Offset, m.Length);
            secureRandom.NextBytes(salt);

            HashHI(hashEkKem, 256, pk, 0x01);
            HashGJ(kTheta, 512, hashEkKem, m, new ArenaSlice<byte>(salt, 0, SaltBytes), 0x00);
            PkeEncrypt(u64, v64, pk, m, new ArenaSlice<byte>(kTheta, SeedBytes, SeedBytes), ws);
            Utils.FromUInt64ArrayToByteArray(u, 0, u.Length, u64);
            Utils.FromUInt64ArrayToByteArray(v, 0, v.Length, v64);
        }

        /**
         * HQC Decapsulation - Input: ct, expanded sk - Output: ss
         *
         * @param ss session key
         * @param ct ciphertext
         * @param sk the expanded decapsulation key ekPKE || seedPKE.dk || sigma from {@link #ExpandSecretKey}
         * @return 0 if decapsulation is successful, -1 otherwise
         **/
        internal int Decaps(byte[] ss, byte[] ct, byte[] sk)
        {
            // Recompute y from seedPKE.dk; ekPKE and sigma are read from sk in place
            var ws = KemWorkspace.Create(this, WorkspaceUse.Decaps);
            var generator = new Shake256RandomGenerator(sk, m_pkSize, SeedBytes);
            try
            {
                return Decaps(ss, ct, sk, ws, generator);
            }
            finally
            {
                // the XOF state and every workspace array, whether or not the decapsulation completed
                generator.Clear();
                ws.Clear();
            }
        }

        private int Decaps(byte[] ss, byte[] ct, byte[] sk, KemWorkspace ws, Shake256RandomGenerator generator)
        {
            ArenaSlice<ulong> u64 = ws.U64;
            ArenaSlice<ulong> v64 = ws.V64; // ciphertext v: an n1*n2-bit codeword, not a ring element
            ArenaSlice<ulong> cKemPrimeU64 = ws.CKemPrimeU64; // tmpLong
            ArenaSlice<ulong> cKemPrimeV64 = ws.CKemPrimeV64; // re-encryption v scratch
            ArenaSlice<byte> hashEkKem = ws.HashEkKem;
            ArenaSlice<byte> kThetaPrime = ws.KThetaPrime;
            ArenaSlice<byte> mPrime = ws.Message;
            ArenaSlice<byte> kBar = ws.KBar;
            ArenaSlice<byte> tmp = ws.Decoded;

            ArenaSlice<uint> ySupport = ws.YSupport;
            GenerateRandomSupport(ySupport, m_w, generator, ws.CandidateBytes);
            WriteSupportToVector(cKemPrimeV64, ySupport, m_w, ws); // cKemPrimeV64 holds dense y for the multiply

            // Extract u, v, d from ciphertext
            Utils.FromByteArrayToUInt64Array(u64, ct, 0, N_BYTE);
            Utils.FromByteArrayToUInt64Array(v64, ct, N_BYTE, N1N2_BYTE);

            // cKemPrimeU64 is tmpLong. The secret y goes second, matching bc-java, whose GF(2)[X] multiply is
            // constant-time only in its second operand. Here it is constant-time in both (see IBinPolyMul.Multiply), so
            // the order does not currently matter.
            m_gf2x.Mul(u64, cKemPrimeV64, cKemPrimeU64);
            VectTruncate(cKemPrimeU64);
            // cKemPrimeU64 ^= v over the codeword limbs
            Nat.XorTo64(N1N2_BYTE_64, v64.Array, v64.Offset, cKemPrimeU64.Array, cKemPrimeU64.Offset);

            ReedMuller.Decode(tmp, cKemPrimeU64, m_n1, m_mulParam, ws.RM);
            ReedSolomon.Decode(mPrime, tmp, m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length, ws.RS);

            // Compute shared key K_prime and ciphertext cKemPrime
            HashHI(hashEkKem, 256, new ArenaSlice<byte>(sk, 0, m_pkSize), 0x01);
            HashGJ(kThetaPrime, 512, hashEkKem, mPrime, new ArenaSlice<byte>(ct, N_BYTE + N1N2_BYTE, SaltBytes), 0x00);
            ArenaSlice<byte>.Copy(kThetaPrime, 0, ss, 0, 32);
            m_gf2x.Clear(cKemPrimeV64); // clear y before reusing cKemPrimeV64 for the re-encryption v
            PkeEncrypt(cKemPrimeU64, cKemPrimeV64, sk, mPrime, kThetaPrime.Sub(32, SeedBytes), ws);
            HashGJ(kBar, 256, hashEkKem, new ArenaSlice<byte>(sk, m_pkSize + SeedBytes, m_k), ct, 0x03);

            // u is a full ring element; v is an n1*n2-bit codeword, so compare it over just the codeword
            // limbs (cKemPrimeV64's higher limbs are unused re-encryption scratch).
            int result = (int)(m_gf2x.EqualTo(u64, cKemPrimeU64)
                & Nat.EqualTo64(N1N2_BYTE_64, v64.Array, v64.Offset, cKemPrimeV64.Array, cKemPrimeV64.Offset));

            // On re-encryption failure the implicit-rejection secret kBar must replace the *entire*
            // shared secret. Bounding this by m_k would leave ss[m_k..] holding K' = G(H(pk)||m'||salt),
            // which depends on the decrypted m' - an FO/IND-CCA break for the parameter sets with
            // m_k < SharedSecretBytes (HQC-128: 16, HQC-192: 24).
            for (int i = 0; i < SharedSecretBytes; i++)
            {
                ss[i] = (byte)((ss[i] & result) ^ (kBar[i] & ~result));
            }

            return -result;
        }

        /** The operation a <see cref="KemWorkspace"/> is created for, which decides the arrays it holds. */
        private enum WorkspaceUse
        {
            Encaps,
            Decaps,
            ExpandSecretKey,
        }

        /**
         * The scratch of one <see cref="Encaps(byte[], byte[], byte[], byte[], byte[], SecureRandom)"/>,
         * <see cref="Decaps(byte[], byte[], byte[])"/> or <see cref="ExpandSecretKey(byte[])"/> call: slots of one
         * <see cref="HqcArena"/>, in groups. The groups are those Encaps and Decaps share, those of
         * <see cref="PkeEncrypt"/> (which Encaps calls for the encryption and Decaps for the re-encryption), those of
         * the decapsulation itself and of the Reed-Muller and Reed-Solomon decoders and the FFT inside the latter,
         * those of the key expansion, the y support (which Decaps and the key expansion both sample) and the scratch
         * of the support and sampling helpers. A workspace carves only the groups its <see cref="WorkspaceUse"/>
         * needs; the slices of the others stay empty. This constructor is the only description of the layout: the
         * engine runs it once per use against a measuring arena to size the arena, and each call then carves the same
         * slots from a new arena of its own, because the engine is shared between threads, and wipes it in a finally
         * block.
         * Outside it, the multiplier rents and clears its own scratch, PkeEncrypt clears its XOF in its own finally
         * block, and the SHA3 digests behind HashGJ and HashHI, which absorb m or m', sigma and seedPKE, reset
         * themselves in DoFinal.
         */
        private sealed class KemWorkspace
        {
            // Encaps and Decaps; Message is m in Encaps and the decrypted m' in Decaps
            internal readonly ArenaSlice<ulong> U64, V64;
            internal readonly ArenaSlice<byte> HashEkKem, Message;

            // PkeEncrypt (Encaps and Decaps): the encoded message, r2 densely, h then s then s.r2 + e, the r2, e and
            // r1 supports, the XOF bytes each support is sampled from, and the Reed-Muller encoding of one byte
            internal readonly ArenaSlice<ulong> R2Dense, PkeTmp;
            internal readonly ArenaSlice<byte> Codeword, SupportBytes;
            internal readonly ArenaSlice<uint> R2Support, ESupport, R1Support;
            internal readonly ArenaSlice<int> RmWord32;

            // Decaps only
            internal readonly ArenaSlice<ulong> CKemPrimeU64, CKemPrimeV64;
            internal readonly ArenaSlice<byte> KThetaPrime, KBar, Decoded;
            internal readonly ReedMuller.Workspace RM;
            internal readonly ReedSolomon.Workspace RS;

            // Decaps and ExpandSecretKey: the y support, and the 3-byte candidates GenerateRandomSupport samples from
            internal readonly ArenaSlice<uint> YSupport;
            internal readonly ArenaSlice<byte> CandidateBytes;

            // ExpandSecretKey only: seedPKE, (seedPKE.dk, seedPKE.ek), y densely, h and then s, and the x support
            internal readonly ArenaSlice<byte> SeedPke, KeyPairSeed;
            internal readonly ArenaSlice<ulong> Y, H;
            internal readonly ArenaSlice<uint> XSupport;

            // Every use: the XOF bytes GF2x.Random squeezes h from, and the word indices and bit masks of the support
            // positions in WriteSupportToVector and AddSupportTo
            internal readonly ArenaSlice<byte> RandomBytes;
            internal readonly ArenaSlice<int> IndexTab;
            internal readonly ArenaSlice<ulong> BitTab;

            private readonly HqcArena m_arena;

            /** The arena sizes a workspace for <paramref name="use"/> needs. */
            internal static ArenaSizes Measure(HqcEngine engine, WorkspaceUse use)
            {
                var arena = new HqcArena();
                _ = new KemWorkspace(engine, use, arena);
                return arena.Sizes;
            }

            /** A workspace for <paramref name="use"/> on a new arena; the caller must <see cref="Clear"/> it. */
            internal static KemWorkspace Create(HqcEngine engine, WorkspaceUse use)
            {
                var arena = new HqcArena(engine.SizesFor(use));
                var ws = new KemWorkspace(engine, use, arena);
                arena.AssertFullyCarved();
                return ws;
            }

            private KemWorkspace(HqcEngine engine, WorkspaceUse use, HqcArena arena)
            {
                m_arena = arena;

                int size = engine.m_gf2x.Size;
                int wr = engine.m_wr;

                if (use == WorkspaceUse.Encaps || use == WorkspaceUse.Decaps)
                {
                    U64 = arena.ULongs(size);
                    V64 = arena.ULongs(engine.N1N2_BYTE_64);
                    HashEkKem = arena.Bytes(SeedBytes);
                    Message = arena.Bytes(engine.m_k);

                    R2Dense = arena.ULongs(size);
                    PkeTmp = arena.ULongs(size);
                    Codeword = arena.Bytes(engine.m_n1);
                    SupportBytes = arena.Bytes(wr << 2);
                    R2Support = arena.UInts(wr);
                    ESupport = arena.UInts(wr);
                    R1Support = arena.UInts(wr);
                    RmWord32 = arena.Ints(4);
                }

                if (use == WorkspaceUse.Decaps)
                {
                    CKemPrimeU64 = arena.ULongs(size);
                    CKemPrimeV64 = arena.ULongs(size);
                    KThetaPrime = arena.Bytes(32 + SeedBytes);
                    KBar = arena.Bytes(32);
                    Decoded = arena.Bytes(engine.m_n1);
                    RM = new ReedMuller.Workspace(arena, size);
                    RS = new ReedSolomon.Workspace(arena, engine.m_n1, engine.m_fft, engine.m_delta, engine.m_k);
                }

                if (use == WorkspaceUse.Decaps || use == WorkspaceUse.ExpandSecretKey)
                {
                    YSupport = arena.UInts(wr);
                    CandidateBytes = arena.Bytes(3);
                }

                if (use == WorkspaceUse.ExpandSecretKey)
                {
                    SeedPke = arena.Bytes(SeedBytes);
                    KeyPairSeed = arena.Bytes(SeedBytes << 1);
                    Y = arena.ULongs(size);
                    H = arena.ULongs(size);
                    XSupport = arena.UInts(wr);
                }

                RandomBytes = arena.Bytes(size << 3);
                IndexTab = arena.Ints(wr);
                BitTab = arena.ULongs(wr);
            }

            /** Wipe every slot, the Reed-Muller, Reed-Solomon and FFT ones included. */
            internal void Clear() => m_arena.Clear();
        }

        private ArenaSizes SizesFor(WorkspaceUse use)
        {
            switch (use)
            {
            case WorkspaceUse.Encaps:
                return m_encapsSizes;
            case WorkspaceUse.Decaps:
                return m_decapsSizes;
            default:
                return m_expandSizes;
            }
        }

        private void PkeEncrypt(ArenaSlice<ulong> u, ArenaSlice<ulong> v, byte[] ekPke, ArenaSlice<byte> m,
            ArenaSlice<byte> theta, KemWorkspace ws)
        {
            ArenaSlice<ulong> r2Dense = ws.R2Dense;
            ArenaSlice<ulong> tmp = ws.PkeTmp; // h, then s, then s.r2 + e
            ArenaSlice<byte> res = ws.Codeword;
            ArenaSlice<uint> r2Support = ws.R2Support, eSupport = ws.ESupport, r1Support = ws.R1Support;

            var randomGenerator = new Shake256RandomGenerator(ekPke, 0, SeedBytes);
            try
            {
                ReedSolomon.Encode(res, m, m_n1, m_k, m_generatorPoly);
                ReedMuller.Encode(v, res, m_n1, m_mulParam, ws.RmWord32);

                m_gf2x.Random(randomGenerator, ws.RandomBytes, tmp);

                randomGenerator.Init(theta);
                SampleSupport2(randomGenerator, r2Support, ws.SupportBytes, m_wr);
                WriteSupportToVector(r2Dense, r2Support, m_wr, ws);
                m_gf2x.Mul(tmp, r2Dense, u);
                Utils.FromByteArrayToUInt64Array(tmp, ekPke, SeedBytes, m_pkSize - SeedBytes);
                m_gf2x.Mul(tmp, r2Dense, tmp);
                SampleSupport2(randomGenerator, eSupport, ws.SupportBytes, m_wr);
                AddSupportTo(tmp, eSupport, m_wr, ws); // tmp ^= e
                VectTruncate(tmp);
                Nat.XorTo64(N1N2_BYTE_64, tmp.Array, tmp.Offset, v.Array, v.Offset);

                SampleSupport2(randomGenerator, r1Support, ws.SupportBytes, m_wr);
                AddSupportTo(u, r1Support, m_wr, ws); // u ^= r1
            }
            finally
            {
                // the XOF state is a function of theta, the encryption seed; the caller wipes the workspace
                randomGenerator.Clear();
            }
        }

        private int BarrettReduce(int x)
        {
            int q = (int)((ulong)((long)x * m_nMu) >> 32);
            int r = x - m_n - q * m_n;
            return r + ((r >> 31) & m_n);
        }

        /**
         * SampleSupport1 of the specification: rejection-sample <paramref name="weight"/> distinct positions in
         * [0, n) into <paramref name="support"/>, squeezing one 3-byte little-endian candidate at a time from the XOF
         * and keeping it when it lies below rejection_threshold_n (so that reduction modulo n is unbiased) and is not
         * already in the support.
         * <p>
         * NOTE: this runs on secret data at all of its call sites - it samples the secret key supports y and x in
         * {@link #ExpandSecretKey}, and Decaps re-samples y from seedPKE.dk on every decapsulation, whether or not the
         * key's expansion is cached, where the same seed produces the same draw sequence every time and so any timing
         * variation is a fixed, repeatedly measurable function of the private key. The work done on each candidate is
         * therefore branch-free and fixed-count: the duplicate scan visits every slot with no early exit, and an
         * accepted candidate is written by masking across all slots rather than by indexing with the secret running
         * count. Do not "optimise" any of that back into a break, a continue, or a {@code support[count]} store.
         * </p>
         * <p>
         * The number of candidates drawn before <paramref name="weight"/> are accepted is data-dependent, which is
         * inherent to the specified sampler (the reference implementation's loop is the same shape) and cannot be
         * removed without changing the bytes consumed from the XOF, and therefore the key.
         * </p>
         * <p>
         * Each candidate is squeezed into <paramref name="randBytes"/> (3 bytes), which, like the support itself, is
         * left for the caller's workspace wipe.
         * </p>
         */
        private void GenerateRandomSupport(ArenaSlice<uint> support, int weight, Shake256RandomGenerator random,
            ArenaSlice<byte> randBytes)
        {
            int count = 0;
            while (count < weight)
            {
                random.NextBytes(randBytes);

                int candidate = randBytes[0] | (randBytes[1] << 8) | (randBytes[2] << 16);

                // in range for an unbiased reduction
                int accept = (candidate - m_rejectionThreshold) >> 31;
                int reduced = BarrettReduce(candidate);

                // drop a repeat: every slot is compared, the not-yet-filled ones counting as non-matching, so
                // neither the trip count nor the exit depends on the values
                for (int t = 0; t < weight; ++t)
                {
                    int live = (t - count) >> 31;
                    accept &= CDiff(reduced, (int)support[t]) | ~live;
                }

                // store at index count without using count as an index
                for (int t = 0; t < weight; ++t)
                {
                    int hit = accept & ~CDiff(t, count);
                    support[t] = (support[t] & ~(uint)hit) | ((uint)reduced & (uint)hit);
                }

                count -= accept; // accept is 0 or -1
            }
        }

        /**
         * Constant-time materialisation of a fixed-weight sparse vector (given as its support
         * indices) into a dense ulong[] target, every word of which is overwritten. Branchless mask-OR
         * over every (i, j) pair, so neither timing nor cache-access patterns leak the secret support.
         * The support positions are kept in the workspace's IndexTab and BitTab, which its wipe clears.
         */
        private static void WriteSupportToVector(ArenaSlice<ulong> v, ArenaSlice<uint> support, int weight,
            KemWorkspace ws)
        {
            ArenaSlice<int> indexTab = ws.IndexTab;
            ArenaSlice<ulong> bitTab = ws.BitTab;
            for (int i = 0; i < weight; i++)
            {
                indexTab[i] = (int)(support[i] >> 6);
                bitTab[i] = 1UL << ((int)support[i] & 0x3F);
            }
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            // the hot loop of every operation: Spans index from zero, which the arena slices cannot
            Span<ulong> vs = v.AsSpan();
            ReadOnlySpan<int> idx = indexTab.AsSpan().Slice(0, weight);
            ReadOnlySpan<ulong> bits = bitTab.AsSpan().Slice(0, weight);
            for (int i = 0; i < vs.Length; i++)
            {
                ulong val = 0;
                for (int j = 0; j < idx.Length; j++)
                {
                    int tmp = i - idx[j];
                    long mask = ~((tmp | -tmp) >> 31);
                    val |= bits[j] & (ulong)mask;
                }
                vs[i] = val;
            }
#else
            for (int i = 0; i < v.Length; i++)
            {
                ulong val = 0;
                for (int j = 0; j < weight; j++)
                {
                    int tmp = i - indexTab[j];
                    long mask = ~((tmp | -tmp) >> 31);
                    val |= bitTab[j] & (ulong)mask;
                }
                v[i] = val;
            }
#endif
        }

        /**
         * Constant-time XOR of a fixed-weight sparse vector (given as its support indices) into a
         * dense ulong[] target. Equivalent to materialising the sparse vector to a dense ulong[] and
         * then XORing it into <paramref name="v"/>, but in a single pass without the dense intermediate.
         * The (i, j) iteration pattern matches <see cref="WriteSupportToVector"/>'s constant-time
         * branchless mask-OR, so timing and cache-access do not leak the secret support indices.
         * Like it, this keeps the support positions in the workspace's IndexTab and BitTab.
         */
        private static void AddSupportTo(ArenaSlice<ulong> v, ArenaSlice<uint> support, int weight, KemWorkspace ws)
        {
            ArenaSlice<int> indexTab = ws.IndexTab;
            ArenaSlice<ulong> bitTab = ws.BitTab;
            for (int i = 0; i < weight; i++)
            {
                indexTab[i] = (int)(support[i] >> 6);
                bitTab[i] = 1UL << ((int)support[i] & 0x3F);
            }
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            // the hot loop of every operation: Spans index from zero, which the arena slices cannot
            Span<ulong> vs = v.AsSpan();
            ReadOnlySpan<int> idx = indexTab.AsSpan().Slice(0, weight);
            ReadOnlySpan<ulong> bits = bitTab.AsSpan().Slice(0, weight);
            for (int i = 0; i < vs.Length; i++)
            {
                ulong val = vs[i];
                for (int j = 0; j < idx.Length; j++)
                {
                    int tmp = i - idx[j];
                    long mask = ~((tmp | -tmp) >> 31);
                    val ^= bits[j] & (ulong)mask;
                }
                vs[i] = val;
            }
#else
            for (int i = 0; i < v.Length; i++)
            {
                ulong val = v[i];
                for (int j = 0; j < weight; j++)
                {
                    int tmp = i - indexTab[j];
                    long mask = ~((tmp | -tmp) >> 31);
                    val ^= bitTab[j] & (ulong)mask;
                }
                v[i] = val;
            }
#endif
        }

        // Overwrites all m_wr entries of support, sampled from the 4 * m_wr bytes of rand, which is left for the
        // caller's workspace wipe
        private void SampleSupport2(Shake256RandomGenerator generator, ArenaSlice<uint> support, ArenaSlice<byte> rand,
            int weight)
        {
            Debug.Assert(rand.Length == support.Length << 2);

            generator.XofGetBytes(rand);

            Pack.LE_To_UInt32(rand.Array, rand.Offset, support.Array, support.Offset, support.Length);

            int i = weight;
            while (--i >= 0)
            {
                int support_i = i + (int)(((long)support[i] * (m_n - i)) >> 32);
                int notFound = -1;
                for (int j = i + 1; j < weight; ++j)
                {
                    notFound &= CDiff(support_i, (int)support[j]);
                }
                support[i] = (uint)((~notFound & i) ^ (notFound & support_i));
            }
        }

        private void VectTruncate(ArenaSlice<ulong> v)
        {
            Debug.Assert(v.Length == m_gf2x.Size);
            Arrays.Fill(v.Array, v.Offset + N1N2_BYTE_64, v.Offset + v.Length, 0UL);
        }

        private static int CDiff(int v1, int v2) => ((v1 - v2) | (v2 - v1)) >> 31;

        private static void HashGJ(ArenaSlice<byte> output, int bitLength, ArenaSlice<byte> hashEkKem,
            ArenaSlice<byte> mOrSigma, ArenaSlice<byte> saltOrCt, byte domain)
        {
            Debug.Assert(output.Length >= bitLength >> 3);

            Sha3Digest digest = new Sha3Digest(bitLength);
            digest.BlockUpdate(hashEkKem.Array, hashEkKem.Offset, hashEkKem.Length);
            digest.BlockUpdate(mOrSigma.Array, mOrSigma.Offset, mOrSigma.Length);
            digest.BlockUpdate(saltOrCt.Array, saltOrCt.Offset, saltOrCt.Length);
            digest.Update(domain);
            digest.DoFinal(output.Array, output.Offset);
        }

        private static void HashHI(ArenaSlice<byte> output, int bitLength, ArenaSlice<byte> input, byte domain)
        {
            Debug.Assert(output.Length >= bitLength >> 3);

            Sha3Digest digest = new Sha3Digest(bitLength);
            digest.BlockUpdate(input.Array, input.Offset, input.Length);
            digest.Update(domain);
            digest.DoFinal(output.Array, output.Offset);
        }
    }
}
