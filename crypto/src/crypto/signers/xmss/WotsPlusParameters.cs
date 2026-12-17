using System;

using Org.BouncyCastle.Asn1;

namespace Org.BouncyCastle.Crypto.Signers.Xmss
{
    /// <summary>WOTS+ Parameters.</summary>
    internal sealed class WotsPlusParameters
    {
        /// <summary>
        /// The Winternitz parameter, fixed at 16 by RFC 8391 sec. 5. No parameter set varies it.
        /// </summary>
        internal const int WinternitzParameter = 16;

        /// <summary>
        /// The n of the two SP 800-208 parameter set families, SHA-256/192 and SHAKE256/192, whose keyed hash
        /// functions are prefixed with a 4-byte toByte(x, 4) rather than the toByte(x, n) of every other parameter set
        /// (SP 800-208 sec. 5.2 and 5.4 against RFC 8391 sec. 5.1 and SP 800-208 sec. 5.1 and 5.3).
        /// </summary>
        internal const int ShortPrefixDigestSize = 24;

        /// <summary>The length of that shorter prefix.</summary>
        private const int ShortPrefixSize = 4;

        /// <summary>The message digest size.</summary>
        private readonly int m_digestSize;
        /// <summary>The number of n-byte string elements in a WOTS+ secret key, public key, and signature.</summary>
        private readonly int m_len;
        private readonly int m_len1;
        private readonly int m_len2;
        private readonly DerObjectIdentifier m_treeDigest;
        /// <summary>
        /// Whether these are the WOTS+ parameters of a key bc-java 1.87 and earlier generated, which differs from one
        /// generated since in two ways: its WOTS+ private keys are PRF(PRF(SK_SEED, ADRS), toByte(i, 32)) rather than
        /// the PRF_keygen(SK_SEED, SEED || ADRS) of SP 800-208 sec. 6.2, for every n; and at n = 24 its keyed hash
        /// functions take a toByte(x, 24) prefix rather than the toByte(x, 4) of SP 800-208 sec. 5.2 and 5.4. Only
        /// the second affects verification.
        /// </summary>
        private readonly bool m_legacy;

        /// <param name="treeDigest">The digest used for WOTS+.</param>
        internal WotsPlusParameters(DerObjectIdentifier treeDigest)
            : this(treeDigest, XmssDigestUtilities.GetDigestSize(treeDigest))
        {
        }

        /// <summary>Constructor with explicit digest size (security parameter n).</summary>
        /// <param name="treeDigest">The digest used for WOTS+.</param>
        /// <param name="digestSize">The security parameter n in bytes.</param>
        internal WotsPlusParameters(DerObjectIdentifier treeDigest, int digestSize)
            : this(treeDigest, digestSize, false)
        {
        }

        /// <summary>
        /// Constructor with explicit digest size, and the choice between these parameters as bc-java 1.87 and earlier
        /// implemented them and as SP 800-208 specifies them.
        /// </summary>
        /// <param name="treeDigest">The digest used for WOTS+.</param>
        /// <param name="digestSize">The security parameter n in bytes.</param>
        /// <param name="legacy">whether these are the WOTS+ parameters of a key bc-java 1.87 and earlier generated:
        /// see <see cref="HasLegacyKeyDerivation"/> and <see cref="HasShortHashPrefix"/>.</param>
        internal WotsPlusParameters(DerObjectIdentifier treeDigest, int digestSize, bool legacy)
        {
            m_treeDigest = treeDigest;
            m_digestSize = digestSize;
            m_legacy = legacy;
            m_len1 = (int)System.Math.Ceiling((double)(8 * digestSize) / XmssUtilities.Log2(WinternitzParameter));
            m_len2 = (int)System.Math.Floor((double)(XmssUtilities.Log2(m_len1 * (WinternitzParameter - 1)) /
                XmssUtilities.Log2(WinternitzParameter))) + 1;
            m_len = m_len1 + m_len2;
            string algName = XmssDigestUtilities.GetDigestName(treeDigest);
            // The identifier this answers with is not kept, but whether there is one at all is the only thing that
            // rejects a security parameter no XMSS parameter set defines: len1, len2 and len above are computed
            // from whatever n is, so a SHA-256 asked for at n = 17, or truncated to 64, is stopped here.
            if (WotsPlusOid.Lookup(algName, digestSize, WinternitzParameter, m_len) == null)
                throw new ArgumentException("cannot find OID for digest algorithm: " + algName);
        }

        internal int TreeDigestSize => m_digestSize;

        internal int Len => m_len;

        internal int Len1 => m_len1;

        internal int Len2 => m_len2;

        internal DerObjectIdentifier TreeDigest => m_treeDigest;

        /// <summary>
        /// The length of the toByte(x, len) prefix the keyed hash functions put ahead of their key: 4 for the
        /// SP 800-208 n = 24 parameter sets, n for every other one - and n for an n = 24 one taking the legacy prefix.
        /// </summary>
        internal int HashPrefixSize => HasShortHashPrefix ? ShortPrefixSize : m_digestSize;

        /// <summary>
        /// Whether the keyed hash functions take the 4-byte SP 800-208 n = 24 prefix: an n = 24 parameter set other
        /// than a legacy one.
        /// </summary>
        internal bool HasShortHashPrefix => m_digestSize == ShortPrefixDigestSize && !m_legacy;

        /// <summary>
        /// Whether a WOTS+ private key is derived as bc-java 1.87 and earlier derived it, PRF(PRF(SK_SEED, ADRS),
        /// toByte(i, 32)), rather than as PRF_keygen(SK_SEED, SEED || ADRS) per SP 800-208 sec. 6.2. That is what a
        /// traversal state records, as its version, of the key it belongs to: the derivation is the one thing about a
        /// key that nothing in its public key or signatures says.
        /// </summary>
        internal bool HasLegacyKeyDerivation => m_legacy;
    }
}
