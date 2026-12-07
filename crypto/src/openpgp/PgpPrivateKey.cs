using System;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <remarks>General class to contain a private key for use with other OpenPGP objects.</remarks>
    public class PgpPrivateKey
    {
        private readonly ulong m_keyID;
        private readonly PublicKeyPacket m_publicKeyPacket;
        private readonly BcpgKeyObject m_privateKeyPacket;
        private readonly AsymmetricKeyParameter m_privateKey;

        /// <summary>
        /// Create a <see cref="PgpPrivateKey"/> from a keyID, the associated public data packet, and a regular private
        /// key.
        /// </summary>
        /// <param name="keyID">ID of the corresponding public key.</param>
        /// <param name="publicKeyPacket">The public key packet to be associated with this private key.</param>
        /// <param name="privateKey">The private key object to be associated with this private key.</param>
        public PgpPrivateKey(long keyID, PublicKeyPacket publicKeyPacket, AsymmetricKeyParameter privateKey)
        {
            if (publicKeyPacket == null)
                throw new ArgumentNullException(nameof(publicKeyPacket));
            if (privateKey == null)
                throw new ArgumentNullException(nameof(privateKey));
            if (!privateKey.IsPrivate)
                throw new ArgumentException("Expected a private key", nameof(privateKey));

            m_keyID = (ulong)keyID;
            m_publicKeyPacket = publicKeyPacket;
            m_privateKeyPacket = PgpKeyConverter.GetPrivateBcpgKey(publicKeyPacket, privateKey);
            m_privateKey = privateKey;
        }

        /// <summary>
        /// Create a <see cref="PgpPrivateKey"/> from a keyID and the associated public/private data packets needed to
        /// fully describe it.
        /// </summary>
        /// <param name="keyID">ID of the corresponding public key.</param>
        /// <param name="publicKeyPacket">The public key packet to be associated with this private key.</param>
        /// <param name="privateKeyPacket">The private key packet to be associated with this private key.</param>
        public PgpPrivateKey(long keyID, PublicKeyPacket publicKeyPacket, BcpgKeyObject privateKeyPacket)
        {
            if (publicKeyPacket == null)
                throw new ArgumentNullException(nameof(publicKeyPacket));
            if (privateKeyPacket == null)
                throw new ArgumentNullException(nameof(privateKeyPacket));

            m_keyID = (ulong)keyID;
            m_publicKeyPacket = publicKeyPacket;
            m_privateKeyPacket = privateKeyPacket;
            m_privateKey = PgpKeyConverter.GetPrivateKey(publicKeyPacket, privateKeyPacket);
        }

        private PgpPrivateKey(ulong keyID, PublicKeyPacket publicKeyPacket, BcpgKeyObject privateKeyPacket,
            AsymmetricKeyParameter privateKey)
        {
            m_keyID = keyID;
            m_publicKeyPacket = publicKeyPacket;
            m_privateKeyPacket = privateKeyPacket;
            m_privateKey = privateKey;
        }

        /// <summary>The contained private key.</summary>
        public AsymmetricKeyParameter Key => m_privateKey;

        /// <summary>The Key ID associated with the contained private key.</summary>
        /// <remarks>
        /// A Key ID is an 8-octet scalar. We convert it (big-endian) to an Int64 (UInt64 is not CLS compliant).
        /// </remarks>
        public long KeyId => (long)m_keyID;

        /// <summary>The private key packet associated with this private key, if available.</summary>
        public BcpgKeyObject PrivateKeyPacket => m_privateKeyPacket;

        /// <summary>The public key packet associated with this private key, if available.</summary>
        public PublicKeyPacket PublicKeyPacket => m_publicKeyPacket;

        public PgpPrivateKey WithPublicKey(long keyID, PublicKeyPacket publicKeyPacket) =>
            new PgpPrivateKey((ulong)keyID, publicKeyPacket, m_privateKeyPacket, m_privateKey);
    }
}
