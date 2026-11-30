using System;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>
    /// Class to hold an unlocked PGP key pair.
    /// </summary>
    /// <remarks>
    /// Note: the private key might be null, e.g. for PGP keys with external/removed private key material.
    /// <para>
    /// A word for the unwary, the KeyId for an OpenPGP public key is calculated from
    /// a hash that includes the time of creation, if you pass a different date to the
    /// constructor below with the same public private key pair the KeyIs will not be the
    /// same as for previous generations of the key, so ideally you only want to do
    /// this once.
    /// </para>
    /// </remarks>
    public class PgpKeyPair
    {
        private readonly PgpPublicKey m_publicKey;
        private readonly PgpPrivateKey m_privateKey;

        /// <summary>Create a new <see cref="PgpKeyPair"/>.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="keyPair">The key pair.</param>
        /// <param name="time">The time.</param>
        public PgpKeyPair(PublicKeyAlgorithmTag algorithm, AsymmetricCipherKeyPair keyPair, DateTime time)
            : this(algorithm, keyPair.Public, keyPair.Private, time)
        {
        }

        /// <summary>Create a new <see cref="PgpKeyPair"/>.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="pubKey">The public key.</param>
        /// <param name="privKey">The private key.</param>
        /// <param name="time">The time.</param>
        public PgpKeyPair(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey,
            AsymmetricKeyParameter privKey, DateTime time)
        {
            m_publicKey = new PgpPublicKey(algorithm, pubKey, time);
            m_privateKey = new PgpPrivateKey(m_publicKey.KeyId, m_publicKey.PublicKeyPacket, privKey);
        }

        /// <summary>Create a key pair from a PgpPrivateKey and a PgpPublicKey.</summary>
        /// <param name="pub">The public key.</param>
        /// <param name="priv">The private key.</param>
        public PgpKeyPair(PgpPublicKey pub, PgpPrivateKey priv)
        {
            m_publicKey = pub ?? throw new ArgumentNullException(nameof(pub));
            m_privateKey = priv;
        }

        /// <summary>The Key ID associated with this key pair.</summary>
        /// <remarks>
        /// A Key ID is an 8-octet scalar. We convert it (big-endian) to an Int64 (UInt64 is not CLS compliant).
        /// </remarks>
        public long KeyId => m_publicKey.KeyId;

        /// <summary>Gets the public key.</summary>
        public PgpPublicKey PublicKey => m_publicKey;

        /// <summary>Gets the private key.</summary>
        public PgpPrivateKey PrivateKey => m_privateKey;

        /// <summary>Return this PGP key pair as a subkey pair.</summary>
        /// <remarks>
        /// The public and private key packets get reconstructed into subkey packets.
        /// </remarks>
        /// <returns>Subkey pair.</returns>
        /// <exception cref="PgpException">If a subkey packet cannot be constructed properly.</exception>
        public PgpKeyPair AsSubkey()
        {
            if (m_publicKey.PublicKeyPacket is PublicSubkeyPacket)
                return this; // is already subkey

            // form subkey packet
            PublicSubkeyPacket pubSubPkt = new PublicSubkeyPacket(
                (byte)m_publicKey.Version,
                m_publicKey.Algorithm,
                m_publicKey.CreationTime,
                m_publicKey.PublicKeyPacket.Key);

            PgpPrivateKey privateKey = null;
            if (m_privateKey != null)
            {
                // reconstruct private key using public subkey packet
                privateKey = new PgpPrivateKey(m_publicKey.KeyId, pubSubPkt, m_privateKey.Key);
            }

            return new PgpKeyPair(new PgpPublicKey(pubSubPkt), privateKey);
        }
    }
}
