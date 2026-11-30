using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Cms
{
    /// <summary>
    /// CMS recipient information for key-encryption-key (KEK) recipients that share a symmetric wrapping key.
    /// </summary>
    public class KekRecipientInformation
        : RecipientInformation
    {
        private readonly KekRecipientInfo m_info;

        internal KekRecipientInformation(KekRecipientInfo info, CmsSecureReadable secureReadable)
            : base(info.KeyEncryptionAlgorithm, secureReadable)
        {
            m_info = info;
            this.rid = new RecipientID();

            KekIdentifier kekId = info.KekID;

            rid.KeyIdentifier = kekId.KeyIdentifier.GetOctets();
        }

        /// <summary>Decrypts the content using the recipient's shared key-encryption key.</summary>
        /// <param name="key">The shared key-encryption key.</param>
        /// <returns>A typed stream over the decrypted content.</returns>
        /// <exception cref="CmsException">Thrown if the content-encryption key cannot be recovered.</exception>
        public override CmsTypedStream GetContentStream(ICipherParameters key)
        {
            try
            {
                IWrapper unwrapper = WrapperUtilities.GetWrapper(keyEncAlg.Algorithm);
                unwrapper.Init(forWrapping: false, key);

                byte[] sessionKeyBytes = WrapperUtilities.Unwrap(unwrapper, m_info.EncryptedKey.GetOctets());

                KeyParameter sessionKey = ParameterUtilities.CreateKeyParameter(GetContentAlgorithmName(),
                    sessionKeyBytes);

                return GetContentFromSessionKey(sessionKey);
            }
            catch (SecurityUtilityException e)
            {
                throw new CmsException("couldn't create cipher.", e);
            }
            catch (InvalidKeyException e)
            {
                throw new CmsException("key invalid in message.", e);
            }
        }
    }
}
