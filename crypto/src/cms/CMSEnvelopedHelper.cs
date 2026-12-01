using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Kisa;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Ntt;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Cms
{
    internal class CmsEnvelopedHelper
    {
        private static readonly Dictionary<DerObjectIdentifier, int> FixedKeySizes =
            new Dictionary<DerObjectIdentifier, int>();
        private static readonly Dictionary<string, string> Rfc3211WrapperNames = new Dictionary<string, string>();

        static CmsEnvelopedHelper()
        {
            FixedKeySizes.Add(MiscObjectIdentifiers.cast5CBC, 128);
            FixedKeySizes.Add(MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC, 128);

            FixedKeySizes.Add(PkcsObjectIdentifiers.DesEde3Cbc, 192);
            FixedKeySizes.Add(PkcsObjectIdentifiers.IdAlgCms3DesWrap, 192);

            FixedKeySizes.Add(PkcsObjectIdentifiers.PbeWithSha1AndDesCbc, 64);
            FixedKeySizes.Add(PkcsObjectIdentifiers.PbeWithMD5AndDesCbc, 64);

            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128Cbc, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192Cbc, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256Cbc, 256);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128Gcm, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192Gcm, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256Gcm, 256);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128Ccm, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192Ccm, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256Ccm, 256);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128GMac, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192GMac, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256GMac, 256);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128Wrap, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192Wrap, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256Wrap, 256);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes128WrapPad, 128);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes192WrapPad, 192);
            FixedKeySizes.Add(NistObjectIdentifiers.IdAes256WrapPad, 256);

            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia128Cbc, 128);
            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia192Cbc, 192);
            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia256Cbc, 256);
            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia128Wrap, 128);
            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia192Wrap, 192);
            FixedKeySizes.Add(NttObjectIdentifiers.IdCamellia256Wrap, 256);

            FixedKeySizes.Add(KisaObjectIdentifiers.IdSeedCbc, 128);

            FixedKeySizes.Add(OiwObjectIdentifiers.DesCbc, 64);

            FixedKeySizes.Add(CryptoProObjectIdentifiers.GostR28147Gcfb, 256);

            FixedKeySizes.Add(GMObjectIdentifiers.sms4_cbc, 128);

            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes128Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes192Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes256Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia128Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia192Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia256Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.DesCbc, "DESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.DesEde3Cbc, "DESEDERFC3211WRAP");
        }

        internal static RecipientInformationStore BuildRecipientInformationStore(Asn1Set recipientInfos,
            CmsSecureReadable secureReadable)
        {
            var infos = new List<RecipientInformation>();
            for (int i = 0; i != recipientInfos.Count; i++)
            {
                RecipientInfo info = RecipientInfo.GetInstance(recipientInfos[i]);

                ReadRecipientInfo(infos, info, secureReadable);
            }
            return new RecipientInformationStore(infos);
        }

        internal static int GetKeySize(DerObjectIdentifier oid)
        {
            if (oid == null)
                throw new ArgumentNullException(nameof(oid));

            if (!FixedKeySizes.TryGetValue(oid, out var keySize))
                throw new ArgumentException("no key size for " + oid, nameof(oid));

            return keySize;
        }

        internal static string GetRfc3211WrapperName(string oid)
        {
            if (oid == null)
                throw new ArgumentNullException(nameof(oid));

            if (!Rfc3211WrapperNames.TryGetValue(oid, out var name))
                throw new ArgumentException("no name for " + oid, nameof(oid));

            return name;
        }

        private static void ReadRecipientInfo(List<RecipientInformation> infos, RecipientInfo info,
            CmsSecureReadable secureReadable)
        {
            Asn1Encodable recipInfo = info.Info;
            if (recipInfo is KeyTransRecipientInfo keyTransRecipientInfo)
            {
                infos.Add(new KeyTransRecipientInformation(keyTransRecipientInfo, secureReadable));
            }
            else if (recipInfo is KekRecipientInfo kekRecipientInfo)
            {
                infos.Add(new KekRecipientInformation(kekRecipientInfo, secureReadable));
            }
            else if (recipInfo is KeyAgreeRecipientInfo keyAgreeRecipientInfo)
            {
                KeyAgreeRecipientInformation.ReadRecipientInfo(infos, keyAgreeRecipientInfo, secureReadable);
            }
            else if (recipInfo is PasswordRecipientInfo passwordRecipientInfo)
            {
                infos.Add(new PasswordRecipientInformation(passwordRecipientInfo, secureReadable));
            }
            else if (recipInfo is OtherRecipientInfo otherRecipientInfo)
            {
                if (CmsObjectIdentifiers.id_ori_kem.Equals(otherRecipientInfo.OriType))
                {
                    //var kemRecipientInfo =
                    KemRecipientInfo.GetInstance(otherRecipientInfo.OriValue);

                    // TODO[cms] Add support
                    //infos.Add(new KemRecipientInformation(kemRecipientInfo, secureReadable));
                }
            }
        }

        internal abstract class CmsDefaultSecureReadable
            : CmsSecureReadable
        {
            protected readonly DerObjectIdentifier m_contentType;
            protected readonly CmsReadable m_readable;
            protected Asn1Set m_authAttrSet;

            protected CmsDefaultSecureReadable(DerObjectIdentifier contentType, CmsReadable readable)
            {
                m_contentType = contentType ?? throw new ArgumentNullException(nameof(contentType));
                m_readable = readable ?? throw new ArgumentNullException(nameof(readable));
            }

            public abstract AlgorithmIdentifier Algorithm { get; }

            public Asn1Set AuthAttrSet
            {
                get { return m_authAttrSet; }
                set { m_authAttrSet = value; }
            }

            public DerObjectIdentifier ContentType => m_contentType;

		    public abstract object CryptoObject { get; }

            public abstract CmsReadable GetReadable(KeyParameter key);
        }

        internal class CmsAuthenticatedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_algorithm;
            private IMac m_mac;

            internal CmsAuthenticatedSecureReadable(AlgorithmIdentifier algorithm, DerObjectIdentifier contentType,
                CmsReadable readable)
                : base(contentType, readable)
            {
                m_algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
            }

            public override AlgorithmIdentifier Algorithm => m_algorithm;

            public override object CryptoObject => m_mac;

            public override CmsReadable GetReadable(KeyParameter sKey)
            {
                string macAlg = m_algorithm.Algorithm.Id;
                //Asn1Object sParams = this.algorithm.Parameters.ToAsn1Object();

                try
                {
                    m_mac = MacUtilities.GetMac(macAlg);

                    // FIXME Support for MAC algorithm parameters similar to cipher parameters
                    //ASN1Object sParams = (ASN1Object)macAlg.getParameters();

                    //if (X509Utilities.IsAbsentParameters(sParams))
                    {
                        m_mac.Init(sKey);
                    }
                    //else
                    //{
                    //    AlgorithmParameters params = CMSEnvelopedHelper.INSTANCE.createAlgorithmParameters(macAlg.getObjectId().getId(), provider);
                    //        params.init(sParams.getEncoded(), "ASN.1");
                    //    mac.init(sKey, params.getParameterSpec(IvParameterSpec.class));
                    //}

                    //Asn1Object asn1Params = asn1Enc?.ToAsn1Object();

                    //ICipherParameters cipherParameters = sKey;

                    //if (X509Utilities.IsAbsentParameters(asn1Params))
                    //{
                    //    var algOid = macAlg.Algorithm;

                    //    if (PkcsObjectIdentifiers.DesEde3Cbc.Equals(algOid) ||
                    //        MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC.Equals(algOid) ||
                    //        MiscObjectIdentifiers.cast5CBC.Equals(algOid))
                    //    {
                    //        cipherParameters = new ParametersWithIV(cipherParameters, new byte[8]);
                    //    }
                    //}
                    //else
                    //{
                    //    cipherParameters = ParameterUtilities.GetCipherParameters(macAlg.Algorithm, cipherParameters,
                    //        asn1Params);
                    //}

                    //mac.Init(cipherParameters);
                }
                catch (SecurityUtilityException e)
                {
                    throw new CmsException("couldn't create cipher.", e);
                }
                catch (InvalidKeyException e)
                {
                    throw new CmsException("key invalid in message.", e);
                }
                catch (IOException e)
                {
                    throw new CmsException("error decoding algorithm parameters.", e);
                }

                try
                {
                    return new CmsProcessableInputStream(
                        new TeeInputStream(
                            m_readable.GetInputStream(),
                            new MacSink(m_mac)));
                }
                catch (IOException e)
                {
                    throw new CmsException("error reading content.", e);
                }
            }
        }

        internal class CmsDigestAuthenticatedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_digestAlgorithm;
            private readonly IDigest m_digest;

            internal CmsDigestAuthenticatedSecureReadable(AlgorithmIdentifier digestAlgorithm,
                DerObjectIdentifier contentType, CmsReadable readable)
                : base(contentType, readable)
            {
                m_digestAlgorithm = digestAlgorithm ?? throw new ArgumentNullException(nameof(digestAlgorithm));
                m_digest = DigestUtilities.GetDigest(m_digestAlgorithm);
            }

            public override AlgorithmIdentifier Algorithm => m_digestAlgorithm;

            public override object CryptoObject => m_digest;

            public override CmsReadable GetReadable(KeyParameter sKey)
            {
                throw new NotImplementedException();
            }
        }

        internal class CmsEnvelopedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_algorithm;

            private IBufferedCipher m_cipher;

            internal CmsEnvelopedSecureReadable(AlgorithmIdentifier algorithm, DerObjectIdentifier contentType,
                CmsReadable readable)
                : base(contentType, readable)
            {
                m_algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
            }

            public override AlgorithmIdentifier Algorithm => m_algorithm;

            public override object CryptoObject => m_cipher;

            public override CmsReadable GetReadable(KeyParameter sKey)
            {
                try
                {
                    m_cipher = CipherUtilities.GetCipher(m_algorithm.Algorithm);

                    Asn1Object asn1Params = m_algorithm.Parameters?.ToAsn1Object();

                    ICipherParameters cipherParameters = sKey;

                    if (X509Utilities.IsAbsentParameters(asn1Params))
                    {
                        var algOid = m_algorithm.Algorithm;

                        if (PkcsObjectIdentifiers.DesEde3Cbc.Equals(algOid) ||
                            MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC.Equals(algOid) ||
                            MiscObjectIdentifiers.cast5CBC.Equals(algOid))
                        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                            cipherParameters = ParametersWithIV.Create<byte>(cipherParameters, 8, 0,
                                (bytes, state) => bytes.Fill(state));
#else
                            cipherParameters = new ParametersWithIV(cipherParameters, new byte[8]);
#endif
                        }
                    }
                    else
                    {
                        cipherParameters = ParameterUtilities.GetCipherParameters(m_algorithm.Algorithm,
                            cipherParameters, asn1Params);
                    }

                    m_cipher.Init(forEncryption: false, cipherParameters);
                }
                catch (SecurityUtilityException e)
                {
                    throw new CmsException("couldn't create cipher.", e);
                }
                catch (InvalidKeyException e)
                {
                    throw new CmsException("key invalid in message.", e);
                }
                catch (IOException e)
                {
                    throw new CmsException("error decoding algorithm parameters.", e);
                }

                try
                {
                    return new CmsProcessableInputStream(
                        new CipherStream(m_readable.GetInputStream(), m_cipher, null));
                }
                catch (IOException e)
                {
                    throw new CmsException("error reading content.", e);
                }
            }
        }
    }
}
