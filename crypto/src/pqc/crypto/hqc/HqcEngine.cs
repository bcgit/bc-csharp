using System;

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
            var ws = new ReedSolomon.Workspace(m_n1, m_fft, m_delta, m_k);
            try
            {
                ReedSolomon.Decode(message, codeword, m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length, ws);
            }
            finally
            {
                ws.Clear();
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
            var ws = new KemWorkspace(this, WorkspaceUse.ExpandSecretKey);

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
            byte[] seedPke = ws.SeedPke;
            byte[] keyPairSeed = ws.KeyPairSeed;
            ulong[] y = ws.Y;
            ulong[] h = ws.H; // becomes s

            ctxKem.NextBytes(seedPke);
            ctxKem.NextBytes(expanded, m_pkSize + SeedBytes, m_k); // sigma

            HashHI(keyPairSeed, 512, seedPke, SeedBytes, 0x02); // (seedPKE.dk, seedPKE.ek) = I(seedPKE)
            ctxKem.Init(keyPairSeed, 0, SeedBytes); // XOF(seedPKE.dk)

            uint[] ySupport = ws.YSupport;
            uint[] xSupport = ws.XSupport;
            GenerateRandomSupport(ySupport, m_w, ctxKem);
            GenerateRandomSupport(xSupport, m_w, ctxKem);
            WriteSupportToVector(y, ySupport, m_w);

            ctxKem.Init(keyPairSeed, SeedBytes, SeedBytes); // XOF(seedPKE.ek)
            m_gf2x.Random(ctxKem, h);
            m_gf2x.Mul(h, y, h); // s = h.y
            AddSupportTo(h, xSupport, m_w); // s ^= x

            Array.Copy(keyPairSeed, SeedBytes, expanded, 0, SeedBytes); // ekPKE = seedPKE.ek || s
            Utils.FromUInt64ArrayToByteArray(expanded, SeedBytes, m_pkSize - SeedBytes, h);
            Array.Copy(keyPairSeed, 0, expanded, m_pkSize, SeedBytes); // dkPKE = seedPKE.dk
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
            var ws = new KemWorkspace(this, WorkspaceUse.Encaps);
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
            byte[] m = ws.Message;
            byte[] hashEkKem = ws.HashEkKem;
            ulong[] u64 = ws.U64;
            ulong[] v64 = ws.V64;

            secureRandom.NextBytes(m);
            secureRandom.NextBytes(salt);

            HashHI(hashEkKem, 256, pk, pk.Length, 0x01);
            HashGJ(kTheta, 512, hashEkKem, m, 0, m.Length, salt, 0, SaltBytes, 0x00);
            PkeEncrypt(u64, v64, pk, m, kTheta, SeedBytes, ws);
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
            var ws = new KemWorkspace(this, WorkspaceUse.Decaps);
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
            ulong[] u64 = ws.U64;
            ulong[] v64 = ws.V64; // ciphertext v: an n1*n2-bit codeword, not a ring element
            ulong[] cKemPrimeU64 = ws.CKemPrimeU64; // tmpLong
            ulong[] cKemPrimeV64 = ws.CKemPrimeV64; // re-encryption v scratch
            byte[] hashEkKem = ws.HashEkKem;
            byte[] kThetaPrime = ws.KThetaPrime;
            byte[] mPrime = ws.Message;
            byte[] kBar = ws.KBar;
            byte[] tmp = ws.Decoded;

            uint[] ySupport = ws.YSupport;
            GenerateRandomSupport(ySupport, m_w, generator);
            WriteSupportToVector(cKemPrimeV64, ySupport, m_w); // cKemPrimeV64 holds dense y for the multiply

            // Extract u, v, d from ciphertext
            Utils.FromByteArrayToUInt64Array(u64, ct, 0, N_BYTE);
            Utils.FromByteArrayToUInt64Array(v64, ct, N_BYTE, N1N2_BYTE);

            // cKemPrimeU64 is tmpLong
            m_gf2x.Mul(cKemPrimeV64, u64, cKemPrimeU64);
            VectTruncate(cKemPrimeU64);
            Nat.XorTo64(N1N2_BYTE_64, v64, cKemPrimeU64); // cKemPrimeU64 ^= v over the codeword limbs

            ReedMuller.Decode(tmp, cKemPrimeU64, m_n1, m_mulParam, ws.RM);
            ReedSolomon.Decode(mPrime, tmp, m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length, ws.RS);

            // Compute shared key K_prime and ciphertext cKemPrime
            HashHI(hashEkKem, 256, sk, m_pkSize, 0x01);
            HashGJ(kThetaPrime, 512, hashEkKem, mPrime, 0, mPrime.Length, ct, N_BYTE + N1N2_BYTE, SaltBytes, 0x00);
            Array.Copy(kThetaPrime, 0, ss, 0, 32);
            m_gf2x.Clear(cKemPrimeV64); // clear y before reusing cKemPrimeV64 for the re-encryption v
            PkeEncrypt(cKemPrimeU64, cKemPrimeV64, sk, mPrime, kThetaPrime, 32, ws);
            HashGJ(kBar, 256, hashEkKem, sk, m_pkSize + SeedBytes, m_k, ct, 0, ct.Length, 0x03);

            // u is a full ring element; v is an n1*n2-bit codeword, so compare it over just the codeword
            // limbs (cKemPrimeV64's higher limbs are unused re-encryption scratch).
            int result = (int)(m_gf2x.EqualTo(u64, cKemPrimeU64) & Nat.EqualTo64(N1N2_BYTE_64, v64, cKemPrimeV64));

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
         * The scratch arrays of one <see cref="Encaps(byte[], byte[], byte[], byte[], byte[], SecureRandom)"/>,
         * <see cref="Decaps(byte[], byte[], byte[])"/> or <see cref="ExpandSecretKey(byte[])"/> call, in groups: those
         * Encaps and Decaps share, those of <see cref="PkeEncrypt"/>, which Encaps calls for the encryption and Decaps
         * for the re-encryption, those of the decapsulation itself and of the Reed-Muller and Reed-Solomon decoders and
         * the FFT inside the latter, those of the key expansion, and the y support, which Decaps and the key expansion
         * both sample. A workspace allocates only the groups its <see cref="WorkspaceUse"/> needs; the others stay
         * null. Their sizes depend only on the parameter set; each call creates its own, because the engine is shared
         * between threads, and wipes it in a finally block.
         * Outside it, the support helpers, the Reed-Muller encoder and the multiplier still allocate and wipe their own
         * scratch (the helpers and the encoder not in a finally block), PkeEncrypt clears its XOF in its own finally
         * block, and the SHA3 digests behind HashGJ and HashHI, which absorb m or m', sigma and seedPKE, reset
         * themselves in DoFinal.
         * <p>
         * TODO Consider collapsing the workspace into three typed arenas (one ulong[], one int[] and one byte[] at
         * constant offsets), which would make the wipe exactly three ZeroMemory calls and a call three allocations, at
         * the cost of threading offsets through Reed-Muller, Reed-Solomon and the FFT.
         * </p>
         */
        private sealed class KemWorkspace
        {
            // Encaps and Decaps; Message is m in Encaps and the decrypted m' in Decaps
            internal readonly ulong[] U64, V64;
            internal readonly byte[] HashEkKem, Message;

            // PkeEncrypt (Encaps and Decaps): the encoded message, r2 densely, h then s then s.r2 + e, the r2, e and r1
            // supports, and the XOF bytes each support is sampled from
            internal readonly ulong[] R2Dense, PkeTmp;
            internal readonly byte[] Codeword, SupportBytes;
            internal readonly uint[] R2Support, ESupport, R1Support;

            // Decaps only
            internal readonly ulong[] CKemPrimeU64, CKemPrimeV64;
            internal readonly byte[] KThetaPrime, KBar, Decoded;
            internal readonly ReedMuller.Workspace RM;
            internal readonly ReedSolomon.Workspace RS;

            // Decaps and ExpandSecretKey
            internal readonly uint[] YSupport;

            // ExpandSecretKey only: seedPKE, (seedPKE.dk, seedPKE.ek), y densely, h and then s, and the x support
            internal readonly byte[] SeedPke, KeyPairSeed;
            internal readonly ulong[] Y, H;
            internal readonly uint[] XSupport;

            private readonly WorkspaceUse m_use;

            internal KemWorkspace(HqcEngine engine, WorkspaceUse use)
            {
                m_use = use;

                if (use == WorkspaceUse.Encaps || use == WorkspaceUse.Decaps)
                {
                    U64 = engine.m_gf2x.Create();
                    V64 = new ulong[engine.N1N2_BYTE_64];
                    HashEkKem = new byte[SeedBytes];
                    Message = new byte[engine.m_k];

                    R2Dense = engine.m_gf2x.Create();
                    PkeTmp = engine.m_gf2x.Create();
                    Codeword = new byte[engine.m_n1];
                    SupportBytes = new byte[engine.m_wr << 2];
                    R2Support = new uint[engine.m_wr];
                    ESupport = new uint[engine.m_wr];
                    R1Support = new uint[engine.m_wr];
                }

                if (use == WorkspaceUse.Decaps)
                {
                    CKemPrimeU64 = engine.m_gf2x.Create();
                    CKemPrimeV64 = engine.m_gf2x.Create();
                    KThetaPrime = new byte[32 + SeedBytes];
                    KBar = new byte[32];
                    Decoded = new byte[engine.m_n1];
                    RM = new ReedMuller.Workspace(CKemPrimeU64.Length);
                    RS = new ReedSolomon.Workspace(engine.m_n1, engine.m_fft, engine.m_delta, engine.m_k);
                }

                if (use == WorkspaceUse.Decaps || use == WorkspaceUse.ExpandSecretKey)
                {
                    YSupport = new uint[engine.m_wr];
                }

                if (use == WorkspaceUse.ExpandSecretKey)
                {
                    SeedPke = new byte[SeedBytes];
                    KeyPairSeed = new byte[SeedBytes << 1];
                    Y = engine.m_gf2x.Create();
                    H = engine.m_gf2x.Create();
                    XSupport = new uint[engine.m_wr];
                }
            }

            internal void Clear()
            {
                if (m_use == WorkspaceUse.Encaps || m_use == WorkspaceUse.Decaps)
                {
                    Arrays.ZeroMemory(U64);
                    Arrays.ZeroMemory(V64);
                    Arrays.ZeroMemory(HashEkKem);
                    Arrays.ZeroMemory(Message);

                    Arrays.ZeroMemory(R2Dense);
                    Arrays.ZeroMemory(PkeTmp);
                    Arrays.ZeroMemory(Codeword);
                    Arrays.ZeroMemory(SupportBytes);
                    Arrays.ZeroMemory(R2Support);
                    Arrays.ZeroMemory(ESupport);
                    Arrays.ZeroMemory(R1Support);
                }

                if (m_use == WorkspaceUse.Decaps)
                {
                    Arrays.ZeroMemory(CKemPrimeU64);
                    Arrays.ZeroMemory(CKemPrimeV64);
                    Arrays.ZeroMemory(KThetaPrime);
                    Arrays.ZeroMemory(KBar);
                    Arrays.ZeroMemory(Decoded);
                    RM.Clear();
                    RS.Clear();
                }

                if (m_use == WorkspaceUse.Decaps || m_use == WorkspaceUse.ExpandSecretKey)
                {
                    Arrays.ZeroMemory(YSupport);
                }

                if (m_use == WorkspaceUse.ExpandSecretKey)
                {
                    Arrays.ZeroMemory(SeedPke);
                    Arrays.ZeroMemory(KeyPairSeed);
                    Arrays.ZeroMemory(Y);
                    Arrays.ZeroMemory(H);
                    Arrays.ZeroMemory(XSupport);
                }
            }
        }

        private void PkeEncrypt(ulong[] u, ulong[] v, byte[] ekPke, byte[] m, byte[] theta, int thetaOff,
            KemWorkspace ws)
        {
            ulong[] r2Dense = ws.R2Dense;
            ulong[] tmp = ws.PkeTmp; // h, then s, then s.r2 + e
            byte[] res = ws.Codeword;
            uint[] r2Support = ws.R2Support, eSupport = ws.ESupport, r1Support = ws.R1Support;

            var randomGenerator = new Shake256RandomGenerator(ekPke, 0, SeedBytes);
            try
            {
                ReedSolomon.Encode(res, m, m_n1, m_k, m_generatorPoly);
                ReedMuller.Encode(v, res, m_n1, m_mulParam);

                m_gf2x.Random(randomGenerator, tmp);

                randomGenerator.Init(theta, thetaOff, SeedBytes);
                SampleSupport2(randomGenerator, r2Support, ws.SupportBytes, m_wr);
                WriteSupportToVector(r2Dense, r2Support, m_wr);
                m_gf2x.Mul(tmp, r2Dense, u);
                Utils.FromByteArrayToUInt64Array(tmp, ekPke, SeedBytes, m_pkSize - SeedBytes);
                m_gf2x.Mul(tmp, r2Dense, tmp);
                SampleSupport2(randomGenerator, eSupport, ws.SupportBytes, m_wr);
                AddSupportTo(tmp, eSupport, m_wr); // tmp ^= e
                VectTruncate(tmp);
                Nat.XorTo64(N1N2_BYTE_64, tmp, v);

                SampleSupport2(randomGenerator, r1Support, ws.SupportBytes, m_wr);
                AddSupportTo(u, r1Support, m_wr); // u ^= r1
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
         */
        private void GenerateRandomSupport(uint[] support, int weight, Shake256RandomGenerator random)
        {
            byte[] randBytes = new byte[3];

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

            Arrays.ZeroMemory(randBytes);
        }

        /**
         * Constant-time materialisation of a fixed-weight sparse vector (given as its support
         * indices) into a dense ulong[] target, every word of which is overwritten. Branchless mask-OR
         * over every (i, j) pair, so neither timing nor cache-access patterns leak the secret support.
         */
        private void WriteSupportToVector(ulong[] v, uint[] support, int weight)
        {
            int[] indexTab = new int[m_wr];
            ulong[] bitTab = new ulong[m_wr];
            for (int i = 0; i < weight; i++)
            {
                indexTab[i] = (int)(support[i] >> 6);
                bitTab[i] = 1UL << ((int)support[i] & 0x3F);
            }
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

            // indexTab and bitTab are the secret support positions
            Arrays.ZeroMemory(indexTab);
            Arrays.ZeroMemory(bitTab);
        }

        /**
         * Constant-time XOR of a fixed-weight sparse vector (given as its support indices) into a
         * dense ulong[] target. Equivalent to materialising the sparse vector to a dense ulong[] and
         * then XORing it into <paramref name="v"/>, but in a single pass without the dense intermediate.
         * The (i, j) iteration pattern matches <see cref="WriteSupportToVector"/>'s constant-time
         * branchless mask-OR, so timing and cache-access do not leak the secret support indices.
         */
        private void AddSupportTo(ulong[] v, uint[] support, int weight)
        {
            int[] indexTab = new int[m_wr];
            ulong[] bitTab = new ulong[m_wr];
            for (int i = 0; i < weight; i++)
            {
                indexTab[i] = (int)(support[i] >> 6);
                bitTab[i] = 1UL << ((int)support[i] & 0x3F);
            }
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

            // indexTab and bitTab are the secret support positions
            Arrays.ZeroMemory(indexTab);
            Arrays.ZeroMemory(bitTab);
        }

        // Overwrites all m_wr entries of support, sampled from the 4 * m_wr bytes of rand, which it wipes afterwards
        private void SampleSupport2(Shake256RandomGenerator generator, uint[] support, byte[] rand, int weight)
        {
            generator.XofGetBytes(rand, rand.Length);

            Pack.LE_To_UInt32(rand, 0, support);
            Arrays.ZeroMemory(rand);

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

        private void VectTruncate(ulong[] v) => Arrays.Fill(v, N1N2_BYTE_64, (m_n + 63) >> 6, 0UL);

        private static int CDiff(int v1, int v2) => ((v1 - v2) | (v2 - v1)) >> 31;

        private static void HashGJ(byte[] output, int bitLength, byte[] hashEkKem, byte[] mOrSigma, int mOrSigmaOff,
            int mOrSigmaLen, byte[] saltOrCt, int saltOrCtOff, int saltOrCtOffLen, byte domain)
        {
            Sha3Digest digest = new Sha3Digest(bitLength);
            digest.BlockUpdate(hashEkKem, 0, hashEkKem.Length);
            digest.BlockUpdate(mOrSigma, mOrSigmaOff, mOrSigmaLen);
            digest.BlockUpdate(saltOrCt, saltOrCtOff, saltOrCtOffLen);
            digest.Update(domain);
            digest.DoFinal(output, 0);
        }

        private static void HashHI(byte[] output, int bitLength, byte[] input, int inLen, byte domain)
        {
            Sha3Digest digest = new Sha3Digest(bitLength);
            digest.BlockUpdate(input, 0, inLen);
            digest.Update(domain);
            digest.DoFinal(output, 0);
        }
    }
}
