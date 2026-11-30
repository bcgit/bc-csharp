using System;
using System.Collections.Generic;
using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;

using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using AttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;

namespace Org.BouncyCastle.Cms.Tests
{
    [TestFixture]
    [Parallelizable(ParallelScope.All)]
    public class AuthenticatedDataTest
    {
        private const string SignDN = "O=Bouncy Castle, C=AU";

        private static AsymmetricCipherKeyPair signKP;
        private static X509Certificate signCert;

        private const string OrigDN = "CN=Bob, OU=Sales, O=Bouncy Castle, C=AU";

        private static AsymmetricCipherKeyPair origKP;
        private static X509Certificate origCert;

        private const string ReciDN = "CN=Doug, OU=Sales, O=Bouncy Castle, C=AU";

        private static AsymmetricCipherKeyPair reciKP;
        private static X509Certificate reciCert;

        private static AsymmetricCipherKeyPair origECKP;
        private static AsymmetricCipherKeyPair reciECKP;
        private static X509Certificate reciECCert;

        private static AsymmetricCipherKeyPair OrigECKP =>
            CmsTestUtil.InitKP(ref origECKP, CmsTestUtil.MakeECDsaKeyPair);

        private static AsymmetricCipherKeyPair OrigKP =>
            CmsTestUtil.InitKP(ref origKP, CmsTestUtil.MakeKeyPair);

        private static AsymmetricCipherKeyPair ReciECKP =>
            CmsTestUtil.InitKP(ref reciECKP, CmsTestUtil.MakeECDsaKeyPair);

        private static AsymmetricCipherKeyPair ReciKP =>
            CmsTestUtil.InitKP(ref reciKP, CmsTestUtil.MakeKeyPair);

        private static AsymmetricCipherKeyPair SignKP =>
            CmsTestUtil.InitKP(ref signKP, CmsTestUtil.MakeKeyPair);

        private static X509Certificate OrigCert => CmsTestUtil.InitCertificate(ref origCert,
            () => CmsTestUtil.MakeCertificate(OrigKP, OrigDN, SignKP, SignDN));

        private static X509Certificate ReciCert => CmsTestUtil.InitCertificate(ref reciCert,
            () => CmsTestUtil.MakeCertificate(ReciKP, ReciDN, SignKP, SignDN));

        private static X509Certificate ReciECCert => CmsTestUtil.InitCertificate(ref reciECCert,
            () => CmsTestUtil.MakeCertificate(ReciECKP, ReciDN, SignKP, SignDN));

        private static X509Certificate SignCert => CmsTestUtil.InitCertificate(ref signCert,
            () => CmsTestUtil.MakeCertificate(SignKP, SignDN, SignKP, SignDN));

        [Test]
        public void TestKeyTransDESede()
        {
            TryKeyTrans(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc);
            TryKeyTransWithOaepOverride(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc);
        }

        /// <summary>
        /// The unauthenticated attribute generator sees the same parameters as the authenticated one: the base
        /// parameters when a digest is used, as the stream generator has always passed them, and none without one.
        /// </summary>
        [Test]
        public void UnauthAttrGeneratorParameters()
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");
            string[] encodings = new string[]{ null, Asn1Encodable.Der, Asn1Encodable.DL };

            // TODO[cms] Support encodings in CmsAuthenticatedDataGenerator
            //for (int i = 0; i != encodings.Length; i++)
            int i = 0;
            {
                // TODO[cms] Support digest/authAttrs in CmsAuthenticatedData
                //for (int d = 0; d != 2; d++)
                int d = 0;
                {
                    bool withDigest = d == 1;
                    CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();
                    if (encodings[i] != null)
                    {
                        // TODO[cms] Support encodings in CmsAuthenticatedDataGenerator
                        //adGen.SetEncoding(encodings[i]);
                        throw new NotImplementedException();
                    }
                    adGen.AddKeyTransRecipient(ReciCert);

                    RecordingAttributeTableGenerator unauthGen = new RecordingAttributeTableGenerator();
                    adGen.UnauthenticatedAttributeGenerator = unauthGen;

                    CmsAuthenticatedData ad;
                    if (withDigest)
                    {
                        // TODO[cms] Support digest/authAttrs in CmsAuthenticatedData
                        //ad = adGen.Generate(new CmsProcessableByteArray(data),
                        //    Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc, OiwObjectIdentifiers.IdSha1);
                        throw new NotImplementedException();
                    }
                    else
                    {
                        ad = adGen.Generate(new CmsProcessableByteArray(data), Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc);
                    }

                    string label = (encodings[i] == null ? "default" : encodings[i]) +
                        (withDigest ? " with digest" : " without digest");
                    CheckUnauthParameters(label, unauthGen.Parameters, withDigest, data,
                        Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc);

                    ad = new CmsAuthenticatedData(ad.GetEncoded());
                    Assert.NotNull(ad.UnauthAttributes[RecordingAttributeTableGenerator.AttrType], label);
                }
            }
        }

        internal static void CheckUnauthParameters(string label,
            IDictionary<CmsAttributeTableParameter, object> parameters, bool withDigest, byte[] data,
            DerObjectIdentifier macAlgOid)
        {
            Assert.NotNull(parameters, label);
            if (!withDigest)
            {
                Assert.AreEqual(0, parameters.Count, label);
                return;
            }

            Assert.AreEqual(4, parameters.Count, label);
            Assert.AreEqual(CmsObjectIdentifiers.Data, parameters[CmsAttributeTableParameter.ContentType], label);
            Assert.AreEqual(OiwObjectIdentifiers.IdSha1,
                ((AlgorithmIdentifier)parameters[CmsAttributeTableParameter.DigestAlgorithmIdentifier]).Algorithm,
                label);
            Assert.AreEqual(macAlgOid,
                ((AlgorithmIdentifier)parameters[CmsAttributeTableParameter.MacAlgorithmIdentifier]).Algorithm, label);
            Assert.That(
                Arrays.AreEqual(
                    DigestUtilities.CalculateDigest("SHA-1", data),
                    (byte[])parameters[CmsAttributeTableParameter.Digest]),
                label);
        }

        [Test]
        public void TestKekDesEde()
        {
            TryKekAlgorithm(CmsTestUtil.MakeDesEde192Key(), new DerObjectIdentifier("1.2.840.113549.1.9.16.3.6"));
        }

        [Test]
        public void TestPasswordAES256()
        {
            PasswordTest(CmsAuthenticatedDataGenerator.Aes256Cbc);
        }

        [Test]
        public void TestECKeyAgree()
        {
            byte[] data = Hex.Decode("504b492d4320434d5320456e76656c6f706564446174612053616d706c65");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.AddKeyAgreementRecipient(CmsAuthenticatedDataGenerator.ECDHSha1Kdf, OrigECKP.Private, OrigECKP.Public,
                ReciECCert, CmsAuthenticatedDataGenerator.Aes128Wrap);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                CmsAuthenticatedDataGenerator.DesEde3Cbc);

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc, ad.MacAlgorithmID.Algorithm);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.True(recipient.RecipientID.Match(ReciECCert));

                byte[] recData = recipient.GetContent(ReciECKP.Private);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        [Test]
        public void TestEncoding()
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.AddKeyTransRecipient(ReciCert);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                CmsAuthenticatedDataGenerator.DesEde3Cbc);

            ad = new CmsAuthenticatedData(ad.GetEncoded());

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc, ad.MacAlgorithmID.Algorithm);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.AreEqual(recipient.KeyEncryptionAlgOid, Asn1.Pkcs.PkcsObjectIdentifiers.RsaEncryption.GetID());
                Assert.True(recipient.RecipientID.Match(ReciCert));

                byte[] recData = recipient.GetContent(ReciKP.Private);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        [Test]
        public void OriginatorInfo()
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.OriginatorInformation = new OriginatorInformation(new OriginatorInfoGenerator(OrigCert).Generate());

            adGen.AddKeyTransRecipient(ReciCert);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                CmsAuthenticatedDataGenerator.DesEde3Cbc);

            var originatorCerts = new List<X509Certificate>(
                ad.OriginatorInformation.GetCertificates().EnumerateMatches(null));
            Assert.True(originatorCerts.Contains(OrigCert));

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc, ad.MacAlgorithmID.Algorithm);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.AreEqual(recipient.KeyEncryptionAlgOid, Asn1.Pkcs.PkcsObjectIdentifiers.RsaEncryption.GetID());
                Assert.True(recipient.RecipientID.Match(ReciCert));

                byte[] recData = recipient.GetContent(ReciKP.Private);

                Assert.That(Arrays.AreEqual(data, recData));
                Assert.That(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        // TODO[cms] Enable once the authenticated attributes path works
        [Test, Ignore("incomplete")]
        public void SuppliedAlgorithmProtectionReplaced()
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            // a stale attribute, as copied from a message that used another MAC
            Asn1EncodableVector v = new Asn1EncodableVector()
            {
                new Attribute(CmsAttributes.CmsAlgorithmProtect, new DerSet(new CmsAlgorithmProtection(
                    new AlgorithmIdentifier(OiwObjectIdentifiers.IdSha1), CmsAlgorithmProtection.Mac,
                    new AlgorithmIdentifier(NistObjectIdentifiers.IdAes128Cbc)))),
            };

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            byte[] kekId = new byte[]{ 1, 2, 3, 4, 5 };
            KeyParameter kek = CmsTestUtil.MakeDesEde192Key();
            string keyAlgorithm = ParameterUtilities.GetCanonicalAlgorithmName("1.2.840.113549.1.9.16.3.6");

            adGen.AddKekRecipient(keyAlgorithm, kek, kekId);
            adGen.AuthenticatedAttributeGenerator = new DefaultAuthenticatedAttributeTableGenerator(new AttributeTable(v));

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc,
                OiwObjectIdentifiers.IdSha1);

            Attribute attr = ad.AuthAttributes[CmsAttributes.CmsAlgorithmProtect];

            Assert.AreEqual(1, attr.AttrValues.Count);
            Assert.AreEqual(Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc,
                CmsAlgorithmProtection.GetInstance(attr.AttrValues[0]).MacAlgorithm.Algorithm);

            // the receiver's RFC 6211 check runs on parsing
            CheckData(data, kek, new CmsAuthenticatedData(ad.GetEncoded()));
        }

        private void CheckData(byte[] data, KeyParameter kek, CmsAuthenticatedData ad)
        {
            RecipientInformationStore recipients = ad.GetRecipientInfos();

            var recipient = CollectionUtilities.GetFirstOrNull(recipients.GetRecipients());
            Assert.NotNull(recipient, "no recipient found");

            byte[] recData = recipient.GetContent(kek);

            Assert.That(Arrays.AreEqual(data, recData));
            Assert.That(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            // TODO[cms] RecipientInformation.GetContentDigest
            //Assert.That(Arrays.AreEqual(ad.GetContentDigest(), recipient.GetContentDigest()));
        }

        private void TryKeyTrans(DerObjectIdentifier macAlgOid)
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.AddKeyTransRecipient(ReciCert);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                macAlgOid);

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(ad.MacAlgorithmID.Algorithm, macAlgOid);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.AreEqual(recipient.KeyEncryptionAlgOid, Asn1.Pkcs.PkcsObjectIdentifiers.RsaEncryption.GetID());
                Assert.True(recipient.RecipientID.Match(ReciCert));

                byte[] recData = recipient.GetContent(ReciKP.Private);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        private void TryKeyTransWithOaepOverride(DerObjectIdentifier macAlgOid)
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.AddKeyTransRecipient("RSA/NONE/OAEPWITHSHA256ANDMGF1PADDING", ReciCert);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                macAlgOid);

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(ad.MacAlgorithmID.Algorithm, macAlgOid);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.AreEqual(recipient.KeyEncryptionAlgOid, Asn1.Pkcs.PkcsObjectIdentifiers.IdRsaesOaep.GetID());
                Assert.True(recipient.RecipientID.Match(ReciCert));

                byte[] recData = recipient.GetContent(ReciKP.Private);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        private void TryKekAlgorithm(KeyParameter kek, DerObjectIdentifier algOid)
        {
            byte[] data = Encoding.ASCII.GetBytes("Eric H. Echidna");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            byte[] kekId = new byte[]{ 1, 2, 3, 4, 5 };

            // FIXME Will this work for macs?
            string keyAlgorithm = ParameterUtilities.GetCanonicalAlgorithmName(algOid.GetID());

            adGen.AddKekRecipient(keyAlgorithm, kek, kekId);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                Asn1.Pkcs.PkcsObjectIdentifiers.DesEde3Cbc);

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(CmsAuthenticatedDataGenerator.DesEde3Cbc, ad.MacAlgOid);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (RecipientInformation recipient in c)
            {
                Assert.AreEqual(recipient.KeyEncryptionAlgOid, algOid.GetID());
                Assert.True(Arrays.AreEqual(recipient.RecipientID.KeyIdentifier, kekId));

                byte[] recData = recipient.GetContent(kek);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }

        private void PasswordTest(string algorithm)
        {
            byte[] data = Hex.Decode("504b492d4320434d5320456e76656c6f706564446174612053616d706c65");

            CmsAuthenticatedDataGenerator adGen = new CmsAuthenticatedDataGenerator();

            adGen.AddPasswordRecipient(new Pkcs5Scheme2PbeKey("password".ToCharArray(), new byte[20], 5), algorithm);

            CmsAuthenticatedData ad = adGen.Generate(
                new CmsProcessableByteArray(data),
                CmsAuthenticatedDataGenerator.DesEde3Cbc);

            RecipientInformationStore recipients = ad.GetRecipientInfos();

            Assert.AreEqual(CmsAuthenticatedDataGenerator.DesEde3Cbc, ad.MacAlgOid);

            var c = recipients.GetRecipients();

            Assert.AreEqual(1, c.Count);

            foreach (PasswordRecipientInformation recipient in c)
            {
                CmsPbeKey key = new Pkcs5Scheme2PbeKey("password".ToCharArray(), recipient.KeyDerivationAlgorithm);

                byte[] recData = recipient.GetContent(key);

                Assert.IsTrue(Arrays.AreEqual(data, recData));
                Assert.IsTrue(Arrays.AreEqual(ad.GetMac(), recipient.GetMac()));
            }
        }
    }
}
