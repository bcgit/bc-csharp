using System;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa
{
    internal sealed class WotsPlus
    {
        private readonly SlhDsaEngine m_engine;

        internal WotsPlus(SlhDsaEngine engine)
        {
            m_engine = engine;
        }

        internal void PKGen(byte[] skSeed, byte[] pkSeed, Adrs paramAdrs, byte[] output, int outputOff)
        {
            int n = m_engine.N;
            int wotsLen = m_engine.WotsLen;
            uint w = (uint)m_engine.WotsW;

            Adrs wotspkAdrs = new Adrs(paramAdrs); // copy address to create OTS public key address

            byte[] tmpConcat = new byte[wotsLen * n];

            for (int i = 0; i < wotsLen; i++)
            {
                Adrs adrs = new Adrs(paramAdrs);
                adrs.SetTypeAndClear(Adrs.WotsPrf);
                adrs.SetKeyPairAddress(paramAdrs.GetKeyPairAddress());
                adrs.SetChainAddress((uint)i);
                adrs.SetHashAddress(0U);

                m_engine.Prf(adrs, skSeed, tmpConcat, n * i);

                adrs.SetTypeAndClear(Adrs.WotsHash);
                adrs.SetKeyPairAddress(paramAdrs.GetKeyPairAddress());
                adrs.SetChainAddress((uint)i);
                adrs.SetHashAddress(0U);

                Chain(0U, w - 1U, pkSeed, adrs, tmpConcat, n * i);
            }

            wotspkAdrs.SetTypeAndClear(Adrs.WotsPK);
            wotspkAdrs.SetKeyPairAddress(paramAdrs.GetKeyPairAddress());

            m_engine.T_l(wotspkAdrs, tmpConcat, output, outputOff);
        }

        private void Chain(uint i, uint s, byte[] pkSeed, Adrs adrs, byte[] X, int XOff)
        {
            // TODO Check this since the highest we use is i + s - 1
            if ((i + s) > (m_engine.WotsW - 1))
                throw new InvalidOperationException();

            for (uint j = 0; j < s; ++j)
            {
                adrs.SetHashAddress(i + j);
                m_engine.F(adrs, X, XOff);
            }
        }

        internal void Sign(byte[] M, byte[] skSeed, byte[] pkSeed, Adrs paramAdrs, byte[] output, int outputOff)
        {
            int n = m_engine.N;
            int wotsLen = m_engine.WotsLen;

            Adrs adrs = new Adrs(paramAdrs);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<uint> msg = stackalloc uint[wotsLen];
#else
            uint[] msg = new uint[wotsLen];
#endif

            ChainLengths(M, m_engine.WotsLogW, m_engine.WotsLen1, msg);

            for (int i = 0; i < wotsLen; i++)
            {
                adrs.SetTypeAndClear(Adrs.WotsPrf);
                adrs.SetKeyPairAddress(paramAdrs.GetKeyPairAddress());
                adrs.SetChainAddress((uint)i);
                adrs.SetHashAddress(0);

                m_engine.Prf(adrs, skSeed, output, outputOff + n * i);

                adrs.SetTypeAndClear(Adrs.WotsHash);
                adrs.SetKeyPairAddress(paramAdrs.GetKeyPairAddress());
                adrs.SetChainAddress((uint)i);
                adrs.SetHashAddress(0);

                Chain(0U, msg[i], pkSeed, adrs, output, outputOff + n * i);
            }
        }

        /// <summary>
        /// The chain lengths for message M: M in base w = 2^lgW (len1 digits), followed by its checksum in base w
        /// (the remaining len2 digits). FIPS 205 Algorithms 7 and 8 (lines 1 to 7), which must agree on these.
        /// </summary>
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        internal static void ChainLengths(ReadOnlySpan<byte> M, int lgW, int len1, Span<uint> lengths)
#else
        internal static void ChainLengths(byte[] M, int lgW, int len1, uint[] lengths)
#endif
        {
            int len2 = lengths.Length - len1;
            uint mask = (1U << lgW) - 1U;

            // The 'bits' loop reads bytes as needed, so lgW need not divide 8 (FIPS 205 Algorithm 4, base_2b).
            uint total = 0U, csum = 0U;
            int bits = 0, pos = 0;
            for (int i = 0; i < len1; ++i)
            {
                while (bits < lgW)
                {
                    total = (total << 8) | M[pos++];
                    bits += 8;
                }

                bits -= lgW;
                uint digit = (total >> bits) & mask;
                lengths[i] = digit;
                csum += mask - digit;
            }

            /*
             * FIPS 205 left-aligns csum in ceil(len2 * lgW / 8) bytes (a shift by (8 - ((len2 * lgW) mod 8)) mod 8)
             * and takes the first len2 base-w digits of those bytes. csum < w^len2, so they are just the len2
             * base-w digits of csum, most significant first.
             */
            for (int i = 0; i < len2; ++i)
            {
                lengths[len1 + i] = (csum >> (lgW * (len2 - 1 - i))) & mask;
            }
        }

        internal void PKFromSig(byte[] sig, int sigOff, byte[] M, byte[] pkSeed, Adrs adrs, byte[] output, int outputOff)
        {
            int n = m_engine.N;
            int wotsLen = m_engine.WotsLen;
            uint w = (uint)m_engine.WotsW;

            Adrs wotspkAdrs = new Adrs(adrs);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Span<uint> msg = stackalloc uint[wotsLen];
#else
            uint[] msg = new uint[wotsLen];
#endif

            ChainLengths(M, m_engine.WotsLogW, m_engine.WotsLen1, msg);

            byte[] tmpConcat = new byte[wotsLen * n];

            for (int i = 0; i < wotsLen; i++)
            {
                adrs.SetChainAddress((uint)i);

                int sigPos = n * i;
                Array.Copy(sig, sigOff + sigPos, tmpConcat, sigPos, n);
                Chain(msg[i], w - 1U - msg[i], pkSeed, adrs, tmpConcat, sigPos);
            }

            wotspkAdrs.SetTypeAndClear(Adrs.WotsPK);
            wotspkAdrs.SetKeyPairAddress(adrs.GetKeyPairAddress());

            m_engine.T_l(wotspkAdrs, tmpConcat, output, outputOff);
        }
    }
}
