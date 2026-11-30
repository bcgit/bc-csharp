using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Cms
{
    /// <summary>CMS recipient information for a recipient that recovers content using a password-derived key.</summary>
    public class PasswordRecipientInformation
        : RecipientInformation
    {
        private readonly PasswordRecipientInfo m_info;

        internal PasswordRecipientInformation(PasswordRecipientInfo info, CmsSecureReadable secureReadable)
            : base(info.KeyEncryptionAlgorithm, secureReadable)
        {
            m_info = info ?? throw new ArgumentNullException(nameof(info));
            this.rid = new RecipientID();
        }

        /// <summary>Gets the key-derivation algorithm, or <c>null</c> when the message does not include one.</summary>
        public virtual AlgorithmIdentifier KeyDerivationAlgorithm => m_info.KeyDerivationAlgorithm;

        /// <summary>Decrypts the content using a password-based recipient key.</summary>
        /// <param name="key">The password-based recipient key.</param>
        /// <returns>A typed stream over the decrypted content.</returns>
        /// <exception cref="CmsException">Thrown if the content-encryption key cannot be recovered.</exception>
        public override CmsTypedStream GetContentStream(ICipherParameters key)
        {
            try
            {
                AlgorithmIdentifier kekAlg = m_info.KeyEncryptionAlgorithm;
                Asn1Sequence kekAlgParams = (Asn1Sequence)kekAlg.Parameters;
                var kekAlgOid = DerObjectIdentifier.GetInstance(kekAlgParams[0]);
                string cName = CmsEnvelopedHelper.GetRfc3211WrapperName(kekAlgOid.GetID());
                IWrapper unwrapper = WrapperUtilities.GetWrapper(cName);

                var iv = Asn1OctetString.GetInstance(kekAlgParams[1]);

                ICipherParameters parameters = ((CmsPbeKey)key).GetEncoded(kekAlgOid);
                parameters = new ParametersWithIV(parameters, iv.GetOctets());

                unwrapper.Init(forWrapping: false, parameters);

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
