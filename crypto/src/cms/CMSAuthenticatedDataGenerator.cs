using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Operators.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Cms
{
    /// <summary>General class for generating a CMS authenticated-data message.</summary>
    /// <example>
    /// <code>
    /// CmsAuthenticatedDataGenerator fact = new CmsAuthenticatedDataGenerator();
    ///
    /// fact.AddKeyTransRecipient(cert);
    ///
    /// CmsAuthenticatedData data = fact.Generate(content, macOid);
    /// </code>
    /// </example>
    public class CmsAuthenticatedDataGenerator
        : CmsAuthenticatedGenerator
    {
        /// <summary>Create a generator using the default source of randomness.</summary>
        public CmsAuthenticatedDataGenerator()
        {
        }

        /// <summary>Constructor allowing specific source of randomness</summary>
        /// <param name="random">Instance of <c>SecureRandom</c> to use.</param>
        public CmsAuthenticatedDataGenerator(SecureRandom random)
            : base(random)
        {
        }

        /// <summary>Generate an authenticated object that contains an CMS Authenticated Data object.</summary>
        [Obsolete("Use 'Generate(CmsTypedData, DerObjectIdentifier)' instead")]
        public CmsAuthenticatedData Generate(CmsProcessable content, string encryptionOid) =>
            Generate(CmsUtilities.GetTypedData(content), new DerObjectIdentifier(encryptionOid));

        /// <summary>Generate an authenticated object that contains an CMS Authenticated Data object.</summary>
        public CmsAuthenticatedData Generate(CmsTypedData content, DerObjectIdentifier macOid) =>
            Generate(content, macOid, digestOid: null);

        // TODO[cms] Make public once the authenticated attributes path works
        internal CmsAuthenticatedData Generate(CmsTypedData content, DerObjectIdentifier macOid,
            DerObjectIdentifier digestOid)
        {
            try
            {
                // FIXME Will this work for macs?
                CipherKeyGenerator keyGen = GeneratorUtilities.GetKeyGenerator(macOid);

                keyGen.Init(new KeyGenerationParameters(m_random, keyGen.DefaultStrength));

                return Generate(content, macOid, digestOid, keyGen);
            }
            catch (SecurityUtilityException e)
            {
                throw new CmsException("can't find key generation algorithm.", e);
            }
        }

        /**
         * generate an enveloped object that contains an CMS Enveloped Data
         * object using the given provider and the passed in key generator.
         */
        private CmsAuthenticatedData Generate(CmsTypedData content, DerObjectIdentifier macOid,
            DerObjectIdentifier digestOid, CipherKeyGenerator keyGen)
        {
            // TODO[cms] Review exception handling

            // FIXME Will this work for macs?
            byte[] encKeyBytes = keyGen.GenerateKey();
            KeyParameter encKey = ParameterUtilities.CreateKeyParameter(macOid, encKeyBytes);

#pragma warning disable CS0618 // Type or member is obsolete
            Asn1Encodable asn1Params = GenerateAsn1Parameters(macOid.GetID(), encKeyBytes);

            AlgorithmIdentifier macAlgID = GetAlgorithmIdentifier(macOid.GetID(), encKey, asn1Params, out var cipherParameters);
#pragma warning restore CS0618 // Type or member is obsolete

            IMac mac = MacUtilities.GetMac(macOid);
            // TODO Confirm no ParametersWithRandom needed
            // FIXME Only passing key at the moment
            //mac.Init(cipherParameters);
            mac.Init(encKey);

            DerSet recipientInfos = DerSet.Map(recipientInfoGenerators, rig => rig.Generate(encKey, m_random));

            Asn1Set authAttrs = null;
            AlgorithmIdentifier digestAlgID = null;
            Dictionary<CmsAttributeTableParameter, object> parameters;

            var bOut = new MemoryStream();

            if (digestOid != null)
            {
                // TODO[cms] Possibly a configurable IDigestAlgorithmFinder, but prefer to take AlgorithmIdentifier
                digestAlgID = DefaultDigestAlgorithmFinder.Instance.Find(digestOid);

                IDigest digest = DigestUtilities.GetDigest(digestAlgID);

                using (var dOut = new TeeOutputStream(bOut, new DigestSink(digest)))
                {
                    content.Write(dOut);
                }

                parameters = GetBaseParameters(content.ContentType, digestAlgID, macAlgID,
                    DigestUtilities.DoFinal(digest));

                var authAttrGen = m_authAttrGen ?? new DefaultAuthenticatedAttributeTableGenerator();
                authAttrs = DerSet.FromCollection(authAttrGen.GetAttributes(parameters));

                using (var mOut = new MacSink(mac))
                {
                    authAttrs.EncodeTo(mOut, Asn1Encodable.Der);
                }
            }
            else
            {
                // TODO[cms]
                //CmsUtilities.CheckUnauthenticatedMacIV(macAlgID);

                using (var mOut = new TeeOutputStream(bOut, new MacSink(mac)))
                {
                    content.Write(mOut);
                }

                parameters = CmsUtilities.GetEmptyParameters();
            }

            Asn1OctetString encContent = Encapsulate(bOut.ToArray());

            byte[] macOctets = MacUtilities.DoFinal(mac);
            Asn1OctetString macResult = new DerOctetString(macOctets);

            var unauthedAttrs = GetUnauthedAttrSet(parameters);

            var eci = new ContentInfo(content.ContentType, encContent);

            var originatorInfo = m_originatorInformation?.ToAsn1Structure();

            var authenticatedData = new AuthenticatedData(originatorInfo, recipientInfos, macAlgID, digestAlgID, eci,
                authAttrs, macResult, unauthedAttrs);

            var contentInfo = new ContentInfo(CmsObjectIdentifiers.AuthenticatedData, authenticatedData);

            return new CmsAuthenticatedData(contentInfo);
        }

        private Asn1OctetString Encapsulate(byte[] content)
        {
            // TODO[cms] Configurable on CmsEnvelopedGenerator (but needs support in more places than here)
            string encoding = Asn1Encodable.Ber;

            return Asn1Encodable.Ber.Equals(encoding) ? new BerOctetString(content)
                :                                       new DerOctetString(content);
        }

        private Asn1Set GetUnauthedAttrSet(Dictionary<CmsAttributeTableParameter, object> parameters)
        {
            if (m_unauthAttrGen == null)
                return null;

            var attrs = m_unauthAttrGen.GetAttributes(parameters);

            // TODO[cms] Configurable on CmsEnvelopedGenerator (but needs support in more places than here)
            string encoding = Asn1Encodable.Ber;

            return Asn1Encodable.Ber.Equals(encoding) ? BerSet.FromCollection(attrs)
                :  Asn1Encodable.Der.Equals(encoding) ? DerSet.FromCollection(attrs)
                :                                       DLSet.FromCollection(attrs);
        }
    }
}
