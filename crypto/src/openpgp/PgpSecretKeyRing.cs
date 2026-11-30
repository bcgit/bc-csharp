using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <remarks>
    /// Class to hold a single master secret key and its subkeys.
    /// <p>
    /// Often PGP keyring files consist of multiple master keys, if you are trying to process
    /// or construct one of these you should use the <c>PgpSecretKeyRingBundle</c> class.
    /// </p>
    /// </remarks>
    public class PgpSecretKeyRing
        : PgpKeyRing
    {
        private readonly IList<PgpSecretKey> m_keys;
        private readonly IList<PgpPublicKey> m_extraPubKeys;

        internal PgpSecretKeyRing(IList<PgpSecretKey> keys)
            : this(keys, new List<PgpPublicKey>())
        {
        }

        private PgpSecretKeyRing(IList<PgpSecretKey> keys, IList<PgpPublicKey> extraPubKeys)
        {
            m_keys = keys;
            m_extraPubKeys = extraPubKeys;
        }

        /// <summary>Create a new <see cref="PgpSecretKeyRing"/>.</summary>
        /// <param name="encoding">The encoding.</param>
        public PgpSecretKeyRing(byte[] encoding)
            : this(new MemoryStream(encoding, writable: false))
        {
        }

        /// <summary>Create a new <see cref="PgpSecretKeyRing"/>.</summary>
        /// <param name="inputStream">The input stream.</param>
        public PgpSecretKeyRing(Stream inputStream)
        {
            m_keys = new List<PgpSecretKey>();
            m_extraPubKeys = new List<PgpPublicKey>();

            BcpgInputStream bcpgInput = BcpgInputStream.Wrap(inputStream);

            PacketTag initialTag = bcpgInput.SkipMarkerPackets();
            if (initialTag != PacketTag.SecretKey && initialTag != PacketTag.SecretSubkey)
            {
                throw new IOException("secret key ring doesn't start with secret key tag: "
                    + "tag 0x" + ((int)initialTag).ToString("X"));
            }

            SecretKeyPacket secret = (SecretKeyPacket)bcpgInput.ReadPacket();

            //
            // ignore GPG comment packets if found.
            //
            while (bcpgInput.NextPacketTag() == PacketTag.Experimental2)
            {
                bcpgInput.ReadPacket();
            }

            TrustPacket trust = ReadOptionalTrustPacket(bcpgInput);

            // revocation and direct signatures
            var keySigs = ReadSignaturesAndTrust(bcpgInput);

            ReadUserIDs(bcpgInput, out var ids, out var idTrusts, out var idSigs);

            m_keys.Add(new PgpSecretKey(secret,
                new PgpPublicKey(secret.PublicKeyPacket, trust, keySigs, ids, idTrusts, idSigs)));

            // Read subkeys
            while (bcpgInput.NextPacketTag() == PacketTag.SecretSubkey
                || bcpgInput.NextPacketTag() == PacketTag.PublicSubkey)
            {
                if (bcpgInput.NextPacketTag() == PacketTag.SecretSubkey)
                {
                    SecretSubkeyPacket sub = (SecretSubkeyPacket)bcpgInput.ReadPacket();

                    //
                    // ignore GPG comment packets if found.
                    //
                    while (bcpgInput.NextPacketTag() == PacketTag.Experimental2)
                    {
                        bcpgInput.ReadPacket();
                    }

                    TrustPacket subTrust = ReadOptionalTrustPacket(bcpgInput);
                    var sigList = ReadSignaturesAndTrust(bcpgInput);

                    m_keys.Add(new PgpSecretKey(sub, new PgpPublicKey(sub.PublicKeyPacket, subTrust, sigList)));
                }
                else
                {
                    PublicSubkeyPacket sub = (PublicSubkeyPacket)bcpgInput.ReadPacket();

                    TrustPacket subTrust = ReadOptionalTrustPacket(bcpgInput);
                    var sigList = ReadSignaturesAndTrust(bcpgInput);

                    m_extraPubKeys.Add(new PgpPublicKey(sub, subTrust, sigList));
                }
            }
        }

        /// <summary>Return the public key for the master key.</summary>
        public PgpPublicKey GetPublicKey() => m_keys[0].PublicKey;

        /// <summary>Return the public key referred to by the passed in keyID if it is present.</summary>
        public PgpPublicKey GetPublicKey(long keyID)
        {
            PgpSecretKey key = GetSecretKey(keyID);
            if (key != null)
                return key.PublicKey;

            foreach (PgpPublicKey k in m_extraPubKeys)
            {
                if (keyID == k.KeyId)
                    return k;
            }

            return null;
        }

        /// <summary>Return the public key with the passed in fingerprint if it is present.</summary>
        public PgpPublicKey GetPublicKey(byte[] fingerprint)
        {
            PgpSecretKey key = GetSecretKey(fingerprint);
            if (key != null)
                return key.PublicKey;

            foreach (PgpPublicKey k in m_extraPubKeys)
            {
                if (k.HasFingerprint(fingerprint))
                    return k;
            }

            return null;
        }

        /// <summary>
        /// Return any keys carrying a signature issued by the key represented by keyID.
        /// </summary>
        /// <param name="keyID">The key ID to be matched against.</param>
        /// <returns>
        /// An <see cref="IEnumerable{T}"/> (possibly empty) of <see cref="PgpPublicKey"/> objects carrying signatures
        /// from keyID.
        /// </returns>
        public IEnumerable<PgpPublicKey> GetKeysWithSignaturesBy(long keyID)
        {
            var keysWithSigs = new List<PgpPublicKey>();

            foreach (var k in GetPublicKeys())
            {
                var sigIt = k.GetSignaturesForKeyID(keyID).GetEnumerator();

                if (sigIt.MoveNext())
                {
                    keysWithSigs.Add(k);
                }
            }

            return CollectionUtilities.Proxy(keysWithSigs);
        }

        /// <summary>Return the public keys.</summary>
        public IEnumerable<PgpPublicKey> GetPublicKeys()
        {
            var pubKeys = new List<PgpPublicKey>();

            foreach (var secretKey in m_keys)
            {
                pubKeys.Add(secretKey.PublicKey);
            }

            pubKeys.AddRange(m_extraPubKeys);

            return CollectionUtilities.Proxy(pubKeys);
        }

        /// <summary>Return the master private key.</summary>
        public PgpSecretKey GetSecretKey() => m_keys[0];

        /// <summary>Allows enumeration of the secret keys.</summary>
        /// <returns>An <see cref="IEnumerable{T}"/> of <see cref="PgpSecretKey"/> objects.</returns>
        public IEnumerable<PgpSecretKey> GetSecretKeys() => CollectionUtilities.Proxy(m_keys);

        /// <summary>Return the secret key referred to by the passed in keyID if it is present.</summary>
        public PgpSecretKey GetSecretKey(long keyId)
        {
            foreach (PgpSecretKey k in m_keys)
            {
                if (keyId == k.KeyId)
                    return k;
            }

            return null;
        }

        /// <summary>Return the secret key associated with the passed in fingerprint if it is present.</summary>
        public PgpSecretKey GetSecretKey(byte[] fingerprint)
        {
            foreach (PgpSecretKey k in m_keys)
            {
                if (k.PublicKey.HasFingerprint(fingerprint))
                    return k;
            }

            return null;
        }

        /// <summary>
        /// Return an iterator of the public keys in the secret key ring that
        /// have no matching private key. At the moment only personal certificate data
        /// appears in this fashion.
        /// </summary>
        /// <returns>An <c>IEnumerable</c> of unattached, or extra, public keys.</returns>
        public IEnumerable<PgpPublicKey> GetExtraPublicKeys() => CollectionUtilities.Proxy(m_extraPubKeys);

        /// <summary>Return the number of keys in the key ring.</summary>
        /// <returns>Number of keys (master key + subkey).</returns>
        public int Count => m_keys.Count;

        /// <summary>Return the OpenPGP certificate (Transferable Public Key) of this key.</summary>
        public PgpPublicKeyRing ToCertificate() => new PgpPublicKeyRing(new List<PgpPublicKey>(GetPublicKeys()));

        /// <summary>Return the encoded.</summary>
        public byte[] GetEncoded() => GetEncoded(PacketFormat.Roundtrip);

        public byte[] GetEncoded(PacketFormat format)
        {
            var bOut = new MemoryStream();
            using (var pOut = new BcpgOutputStream(bOut, format))
            {
                Encode(pOut);
            }
            return bOut.ToArray();
        }

        /// <summary>Write the encoding of this object.</summary>
        /// <param name="outStr">The stream to write to.</param>
        public void Encode(Stream outStr)
        {
            if (outStr == null)
                throw new ArgumentNullException(nameof(outStr));

            foreach (PgpSecretKey key in m_keys)
            {
                key.Encode(outStr);
            }
            foreach (PgpPublicKey extraPubKey in m_extraPubKeys)
            {
                extraPubKey.Encode(outStr);
            }
        }

        /// <summary>
        /// Replace the public key set on the secret ring with the corresponding key off the public ring.
        /// </summary>
        /// <param name="secretRing">Secret ring to be changed.</param>
        /// <param name="publicRing">Public ring containing the new public key set.</param>
        public static PgpSecretKeyRing ReplacePublicKeys(PgpSecretKeyRing secretRing, PgpPublicKeyRing publicRing)
        {
            var newList = new List<PgpSecretKey>(secretRing.m_keys.Count);

            foreach (PgpSecretKey sk in secretRing.m_keys)
            {
                PgpPublicKey pk = publicRing.GetPublicKey(sk.KeyId);

                newList.Add(PgpSecretKey.ReplacePublicKey(sk, pk));
            }

            var extras = new List<PgpPublicKey>(secretRing.m_extraPubKeys.Count);

            foreach (PgpPublicKey extra in secretRing.m_extraPubKeys)
            {
                PgpPublicKey pk = publicRing.GetPublicKey(extra.KeyId);

                extras.Add(pk ?? extra);
            }

            return new PgpSecretKeyRing(newList, extras);
        }

        /// <summary>
        /// Either replace the public key on the corresponding secret key in the key ring if present, or insert the
        /// public key as an extra public key in case that the secret ring does not contain the corresponding secret
        /// key.
        /// </summary>
        /// <param name="secretRing">Secret key ring.</param>
        /// <param name="publicKey">Public key to insert or replace.</param>
        /// <returns>Secret key ring.</returns>
        public static PgpSecretKeyRing InsertOrReplacePublicKey(PgpSecretKeyRing secretRing, PgpPublicKey publicKey)
        {
            PgpSecretKey secretKey = secretRing.GetSecretKey(publicKey.KeyId);

            if (secretKey != null)
            {
                List<PgpSecretKey> newList = new List<PgpSecretKey>(secretRing.m_keys.Count);
                foreach (PgpSecretKey sk in secretRing.GetSecretKeys())
                {
                    var toAdd = sk;
                    if (sk.KeyId == publicKey.KeyId)
                    {
                        toAdd = PgpSecretKey.ReplacePublicKey(secretKey, publicKey);
                    }
                    newList.Add(toAdd);
                }

                return new PgpSecretKeyRing(newList, new List<PgpPublicKey>(secretRing.m_extraPubKeys));
            }
            else
            {
                List<PgpPublicKey> extras = new List<PgpPublicKey>(secretRing.m_extraPubKeys.Count);
                bool found = false;

                foreach (PgpPublicKey pk in secretRing.GetExtraPublicKeys())
                {
                    if (pk.KeyId == publicKey.KeyId)
                    {
                        extras.Add(publicKey);
                        found = true;
                    }
                    else
                    {
                        extras.Add(pk);
                    }
                }

                if (!found)
                {
                    extras.Add(publicKey);
                }

                return new PgpSecretKeyRing(new List<PgpSecretKey>(secretRing.m_keys), extras);
            }
        }

        /// <summary>
        /// Return a copy of the passed in secret key ring, with the master key and sub keys encrypted
        /// using a new password and the passed in algorithm.
        /// </summary>
        /// <param name="ring">The <c>PgpSecretKeyRing</c> to be copied.</param>
        /// <param name="oldPassPhrase">The current password for key.</param>
        /// <param name="newPassPhrase">The new password for the key.</param>
        /// <param name="newEncAlgorithm">The algorithm to be used for the encryption.</param>
        /// <param name="rand">Source of randomness.</param>
        public static PgpSecretKeyRing CopyWithNewPassword(PgpSecretKeyRing ring, char[] oldPassPhrase,
            char[] newPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand)
        {
            var newKeys = new List<PgpSecretKey>(ring.m_keys.Count);

            foreach (PgpSecretKey secretKey in ring.m_keys)
            {
                if (secretKey.IsPrivateKeyEmpty)
                {
                    newKeys.Add(secretKey);
                }
                else
                {
                    newKeys.Add(PgpSecretKey.CopyWithNewPassword(secretKey, oldPassPhrase, newPassPhrase,
                        newEncAlgorithm, rand));
                }
            }

            return new PgpSecretKeyRing(newKeys, ring.m_extraPubKeys);
        }

        /// <summary>
        /// Returns a new key ring with the secret key passed in either added or
        /// replacing an existing one with the same key ID.
        /// </summary>
        /// <param name="secRing">The secret key ring to be modified.</param>
        /// <param name="secKey">The secret key to be inserted.</param>
        /// <returns>A new <c>PgpSecretKeyRing</c></returns>
        public static PgpSecretKeyRing InsertSecretKey(PgpSecretKeyRing secRing, PgpSecretKey secKey)
        {
            var keys = new List<PgpSecretKey>(secRing.m_keys);
            bool found = false;
            bool masterFound = false;

            for (int i = 0; i != keys.Count; i++)
            {
                PgpSecretKey key = keys[i];

                if (key.KeyId == secKey.KeyId)
                {
                    found = true;
                    keys[i] = secKey;
                }
                if (key.IsMasterKey)
                {
                    masterFound = true;
                }
            }

            if (!found)
            {
                if (secKey.IsMasterKey)
                {
                    if (masterFound)
                        throw new ArgumentException("cannot add a master key to a ring that already has one");

                    keys.Insert(0, secKey);
                }
                else
                {
                    keys.Add(secKey);
                }
            }

            return new PgpSecretKeyRing(keys, secRing.m_extraPubKeys);
        }

        /// <summary>Returns a new key ring with the secret key passed in removed from the key ring.</summary>
        /// <param name="secRing">The secret key ring to be modified.</param>
        /// <param name="secKey">The secret key to be removed.</param>
        /// <returns>A new <c>PgpSecretKeyRing</c>, or null if secKey is not found.</returns>
        public static PgpSecretKeyRing RemoveSecretKey(PgpSecretKeyRing secRing, PgpSecretKey secKey)
        {
            int count = secRing.m_keys.Count;
            long keyID = secKey.KeyId;

            List<PgpSecretKey> result = new List<PgpSecretKey>(count);
            bool found = false;

            for (int i = 0; i < count; ++i)
            {
                PgpSecretKey key = secRing.m_keys[i];

                if (key.KeyId == keyID)
                {
                    found = true;
                    continue;
                }

                result.Add(key);
            }

            return found ? new PgpSecretKeyRing(result, secRing.m_extraPubKeys) : null;
        }
    }
}
