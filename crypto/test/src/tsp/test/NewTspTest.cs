using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Date;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;
using Org.BouncyCastle.X509;

using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using AttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using SignedData = Org.BouncyCastle.Asn1.Cms.SignedData;
using SignerInfo = Org.BouncyCastle.Asn1.Cms.SignerInfo;
using Time = Org.BouncyCastle.Asn1.Cms.Time;

namespace Org.BouncyCastle.Tsp.Tests
{
    public class NewTspTest
    {
        private static readonly DateTime UnixEpoch = SimpleTest.MakeUtcDateTime(1970, 1, 1, 0, 0, 0);

        [Test]
        public void General()
        {
            string signDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair signKP = TspTestUtil.MakeKeyPair();
            X509Certificate signCert = TspTestUtil.MakeCACertificate(signKP, signDN, signKP, signDN);

            string origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair origKP = TspTestUtil.MakeKeyPair();

            X509Certificate cert = TspTestUtil.MakeCertificate(origKP, origDN, signKP, signDN);

            var certList = new List<X509Certificate>() { cert, signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            BasicTest(origKP.Private, cert, certs);

            TimeStampRequest tReq = new TimeStampRequest(
                Base64.Decode("MDcCAQEwLzALBglghkgBZQMEAgEEIJg0h23PsFyxZ6XCSVPrpYxKyJsa31fyjy+dCa8QfujwAQH/"));

            Assert.True(tReq.CertReq);

            ResolutionTest(origKP.Private, cert, certs, Resolution.R_SECONDS, "19700101000009Z");
            ResolutionTest(origKP.Private, cert, certs, Resolution.R_TENTHS_OF_SECONDS, "19700101000009.9Z");
            ResolutionTest(origKP.Private, cert, certs, Resolution.R_HUNDREDTHS_OF_SECONDS, "19700101000009.99Z");
            ResolutionTest(origKP.Private, cert, certs, Resolution.R_MILLISECONDS, "19700101000009.999Z");
            BasicSha256Test(origKP.Private, cert, certs);
            BasicTestWithTsa(origKP.Private, cert, certs);
            OverrideAttrsTest(origKP.Private, cert, certs);
            ResponseValidationTest(origKP.Private, cert, certs);
            IncorrectHashTest(origKP.Private, cert, certs);
            BadAlgorithmTest(origKP.Private, cert, certs);
            TimeNotAvailableTest(origKP.Private, cert, certs);
            BadPolicyTest(origKP.Private, cert, certs);
            TokenEncodingTest(origKP.Private, cert, certs);
            CertReqTest(origKP.Private, cert, certs);
            TestAccuracyZeroCerts(origKP.Private, cert, certs);
            TestAccuracyWithCertsAndOrdering(origKP.Private, cert, certs);
            TestNoNonce(origKP.Private, cert, certs);
            ExtensionTest(origKP.Private, cert, certs);
            AdditionalExtensionTest(origKP.Private, cert, certs);
        }

        [Test]
        public void CertOrdering()
        {
            string _origDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair _origKP = TspTestUtil.MakeKeyPair();
            X509Certificate _origCert = TspTestUtil.MakeCertificate(_origKP, _origDN, _origKP, _origDN);

            string _signDN = "CN=Bob, OU=Sales, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair _signKP = TspTestUtil.MakeKeyPair();
            X509Certificate _signCert = TspTestUtil.MakeCertificate(_signKP, _signDN, _origKP, _origDN);

            AsymmetricCipherKeyPair _signDsaKP = TspTestUtil.MakeDsaKeyPair();
            X509Certificate _signDsaCert = TspTestUtil.MakeCertificate(_signDsaKP, _signDN, _origKP, _origDN);

            var certList = new List<X509Certificate>() { _origCert, _signDsaCert, _signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            var tsTokenGen = new TimeStampTokenGenerator(_signKP.Private, _signCert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            reqGen.SetCertReq(true);

            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse initResp = tsRespGen.GenerateGrantedResponse(request, BigInteger.ValueOf(23),
                DateTime.UtcNow, null, null);

            // original CMS SignedData object
            CmsSignedData sd = initResp.TimeStampToken.ToCmsSignedData();

            certs = sd.GetCertificates();
            var matches = new List<X509Certificate>(certs.EnumerateMatches(null));
            Assert.AreEqual(3, matches.Count);
            Assert.AreEqual(matches[0], _origCert);
            Assert.AreEqual(matches[1], _signDsaCert);
            Assert.AreEqual(matches[2], _signCert);

            // definite-length
            TimeStampResponse dlResp = new TimeStampResponse(initResp.GetEncoded(Asn1Encodable.DL));

            sd = dlResp.TimeStampToken.ToCmsSignedData();

            certs = sd.GetCertificates();
            matches = new List<X509Certificate>(certs.EnumerateMatches(null));

            Assert.AreEqual(3, matches.Count);
            Assert.AreEqual(matches[0], _origCert);
            Assert.AreEqual(matches[1], _signDsaCert);
            Assert.AreEqual(matches[2], _signCert);

            // convert to DER - the default encoding
            TimeStampResponse derResp = new TimeStampResponse(initResp.GetEncoded());

            sd = derResp.TimeStampToken.ToCmsSignedData();

            certs = sd.GetCertificates();
            matches = new List<X509Certificate>(certs.EnumerateMatches(null));

            Assert.AreEqual(3, matches.Count);
            Assert.AreEqual(matches[0], _origCert);
            Assert.AreEqual(matches[1], _signCert);
            Assert.AreEqual(matches[2], _signDsaCert);
        }

        private static void AdditionalExtensionTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);
            tsTokenGen.SetTsa(new GeneralName(new X509Name("CN=Test")));

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            X509ExtensionsGenerator extensionsGenerator = new X509ExtensionsGenerator();
            extensionsGenerator.AddExtension(X509Extensions.AuditIdentity, false, new DerUtf8String("Test"));

            TimeStampResponse tsResp = tsRespGen.GenerateGrantedResponse(request, BigInteger.ValueOf(23),
                DateTime.UtcNow, "Okay", extensionsGenerator.Generate());

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");

            X509Extensions ext = tsToken.TimeStampInfo.TstInfo.Extensions;

            Assert.AreEqual(1, ext.GetExtensionOids().Length);

            X509Extension left = new X509Extension(false, new DerOctetString(new DerUtf8String("Test").GetEncoded()));
            Assert.True(left.Equals(ext.GetExtension(X509Extensions.AuditIdentity)));
        }

        private static void ExtensionTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();

            // --- These are test case only values
            reqGen.SetReqPolicy(X509Extensions.NoRevAvail);
            reqGen.AddExtension(X509Extensions.BiometricInfo, true, new DerOctetString(new byte[20]));
            // --- not for any real world purpose.

            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            try
            {
                request.Validate(new List<string>(), new List<string>(), new List<string>());
                Assert.Fail("expected exception");
            }
            catch (Exception ex)
            {
                Assert.True("request contains unknown algorithm" == ex.Message);
            }

            var algorithms = new List<string>() { TspAlgorithms.Sha1 };

            try
            {
                request.Validate(algorithms, new List<string>(), new List<string>());
                Assert.Fail("no exception");
            }
            catch (Exception e)
            {
                Assert.AreEqual("request contains unknown policy", e.Message);
            }

            // Testing only do not use in real world
            var policies = new List<string>() { "2.5.29.56" };

            try
            {
                request.Validate(algorithms, policies, new List<string>());
                Assert.Fail("no exception");
            }
            catch (Exception e)
            {
                Assert.AreEqual("request contains unknown extension", e.Message);
            }

            // Testing only do not use in real world
            var extensions = new List<string>() { "1.3.6.1.5.5.7.1.2" };

            // should validate with full set
            request.Validate(algorithms, policies, extensions);

            // should validate with null policy
            request.Validate(algorithms, null, extensions);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");
        }

        private static void TestNoNonce(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.MD5, "1.2.3");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20]);

            var algorithms = new List<string>() { TspAlgorithms.Sha1 };

            request.Validate(algorithms, new List<string>(), new List<string>());

            Assert.False(request.CertReq);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(24), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            tsResp.Validate(request);

            TimeStampTokenInfo tstInfo = tsToken.TimeStampInfo;

            Assert.Null(tstInfo.GenTimeAccuracy);
            Assert.AreEqual(BigInteger.ValueOf(24), tstInfo.SerialNumber);
            Assert.AreEqual("1.2.3", tstInfo.Policy);
            Assert.False(tstInfo.IsOrdered);
            Assert.Null(tstInfo.Nonce);

            //
            // test certReq
            //
            IStore<X509Certificate> store = tsToken.GetCertificates();

            var certificates = new List<X509Certificate>(store.EnumerateMatches(null));

            Assert.AreEqual(0, certificates.Count);
        }

        private static void TestAccuracyWithCertsAndOrdering(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.MD5, "1.2.3");

            tsTokenGen.SetCertificates(certs);

            tsTokenGen.SetAccuracySeconds(1);
            tsTokenGen.SetAccuracyMillis(2);
            tsTokenGen.SetAccuracyMicros(3);

            tsTokenGen.SetOrdering(true);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();

            reqGen.SetCertReq(true);

            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);


            //
            // This is different to the Java API.
            //

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsResp.Validate(request);

            TimeStampTokenInfo tstInfo = tsToken.TimeStampInfo;

            GenTimeAccuracy accuracy = tstInfo.GenTimeAccuracy;

            Assert.AreEqual(1, accuracy.Seconds);
            Assert.AreEqual(2, accuracy.Millis);
            Assert.AreEqual(3, accuracy.Micros);

            Assert.AreEqual(BigInteger.ValueOf(23), tstInfo.SerialNumber);

            Assert.AreEqual("1.2.3", tstInfo.Policy);

            IStore<X509Certificate> store = tsToken.GetCertificates();

            var certificates = new List<X509Certificate>(store.EnumerateMatches(null));

            Assert.AreEqual(2, certificates.Count);
        }

        private static void TestAccuracyZeroCerts(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.MD5, "1.2");

            tsTokenGen.SetCertificates(certs);

            tsTokenGen.SetAccuracySeconds(1);
            tsTokenGen.SetAccuracyMillis(2);
            tsTokenGen.SetAccuracyMicros(3);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();

            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsResp.Validate(request);

            TimeStampTokenInfo tstInfo = tsToken.TimeStampInfo;

            GenTimeAccuracy accuracy = tstInfo.GenTimeAccuracy;

            Assert.AreEqual(1, accuracy.Seconds);
            Assert.AreEqual(2, accuracy.Millis);
            Assert.AreEqual(3, accuracy.Micros);

            Assert.AreEqual(BigInteger.ValueOf(23), tstInfo.SerialNumber);

            Assert.AreEqual("1.2", tstInfo.Policy);

            IStore<X509Certificate> store = tsToken.GetCertificates();

            var certificates = new List<X509Certificate>(store.EnumerateMatches(null));

            Assert.AreEqual(0, certificates.Count);
        }

        private static void CertReqTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.MD5, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            reqGen.SetCertReq(false);

            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            Assert.Null(tsToken.TimeStampInfo.GenTimeAccuracy);

            Assert.AreEqual("1.2", tsToken.TimeStampInfo.Policy);

            try
            {
                tsToken.Validate(cert);
            }
            catch (TspValidationException)
            {
                Assert.Fail("certReq(false) verification of token failed.");
            }

            IStore<X509Certificate> store = tsToken.GetCertificates();

            var certsColl = new List<X509Certificate>(store.EnumerateMatches(null));

            Assert.AreEqual(0, certsColl.Count, "certReq(false) found certificates in response.");
        }

        private static void TokenEncodingTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2.3.4.5.6");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampResponse tsResponse = new TimeStampResponse(tsResp.GetEncoded());

            if (!Arrays.AreEqual(tsResponse.GetEncoded(), tsResp.GetEncoded()) ||
                !Arrays.AreEqual(tsResponse.TimeStampToken.GetEncoded(), tsResp.TimeStampToken.GetEncoded()))
            {
                Assert.Fail();
            }
        }

        private static void BadPolicyTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            reqGen.SetReqPolicy(new DerObjectIdentifier("1.1"));
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20]);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed,
                new List<string>());

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;
            Assert.Null(tsToken, "badPolicy - token not null.");

            PkiFailureInfo failInfo = tsResp.GetFailInfo();

            Assert.NotNull(failInfo, "badPolicy - failInfo set to null.");
            Assert.AreEqual(PkiFailureInfo.UnacceptedPolicy, failInfo.IntValue,
                "badPolicy - wrong failure info returned.");
        }

        private static void TimeNotAvailableTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(new DerObjectIdentifier("1.2.3.4.5"), new byte[20]);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            //
            // This is different to the java api.
            // the java version has two calls, generateGrantedResponse and generateRejectedResponse
            // See line 726 of NewTspTest
            //

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), null);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;
            Assert.Null(tsToken, "timeNotAvailable - token not null.");

            PkiFailureInfo failInfo = tsResp.GetFailInfo();
            Assert.NotNull(failInfo, "timeNotAvailable - failInfo set to null.");
            Assert.AreEqual(PkiFailureInfo.TimeNotAvailable, failInfo.IntValue,
                "timeNotAvailable - wrong failure info returned.");
        }

        private static void BadAlgorithmTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(new DerObjectIdentifier("1.2.3.4.5"), new byte[21]);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;
            Assert.Null(tsToken, "badAlgorithm - token not null.");

            PkiFailureInfo failInfo = tsResp.GetFailInfo();
            Assert.NotNull(failInfo, "badAlgorithm - failInfo set to null.");
            Assert.AreEqual(PkiFailureInfo.BadAlg, failInfo.IntValue, "badAlgorithm - wrong failure info returned.");
        }

        private static void IncorrectHashTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[16]);

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;
            Assert.Null(tsToken, "incorrect hash -- token not null");

            PkiFailureInfo failInfo = tsResp.GetFailInfo();
            Assert.NotNull(failInfo, "incorrectHash - failInfo set to null.");
            Assert.AreEqual(PkiFailureInfo.BadDataFormat, failInfo.IntValue,
                "incorrectHash - wrong failure info returned.");
        }

        private static void ResponseValidationTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.MD5, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            try
            {
                request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(101));

                tsResp.Validate(request);

                Assert.Fail("response validation failed on invalid nonce.");
            }
            catch (TspValidationException)
            {
                // ignore
            }

            try
            {
                request = reqGen.Generate(TspAlgorithms.Sha1, new byte[22], BigInteger.ValueOf(100));

                tsResp.Validate(request);

                Assert.Fail("response validation failed on wrong digest.");
            }
            catch (TspValidationException)
            {
                // ignore
            }

            try
            {
                request = reqGen.Generate(TspAlgorithms.MD5, new byte[20], BigInteger.ValueOf(100));

                tsResp.Validate(request);

                Assert.Fail("response validation failed on wrong digest.");
            }
            catch (TspValidationException)
            {
                // ignore
            }
        }

        private static void OverrideAttrsTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var c = cert.CertificateStructure;

            IssuerSerial issuerSerial = new IssuerSerial(c.Issuer, c.SerialNumber);

            var sha1 = Asn1DigestFactory.Get(OiwObjectIdentifiers.IdSha1);
            var sha256 = Asn1DigestFactory.Get(NistObjectIdentifiers.IdSha256);

            byte[] certEncoding = cert.GetEncoded();

            var certHash = DerOctetString.WithContents(X509.X509Utilities.CalculateDigest(sha1, certEncoding));
            var certHash256 = DerOctetString.WithContents(X509.X509Utilities.CalculateDigest(sha256, certEncoding));

            EssCertID essCertID = new EssCertID(certHash, issuerSerial);
            EssCertIDv2 essCertIDv2 = new EssCertIDv2(certHash256, issuerSerial);

            Asn1SignatureFactory sigfact = new Asn1SignatureFactory("SHA1WithRSA", privateKey);

            SignerInfoGenerator signerInfoGenerator = new SignerInfoGeneratorBuilder()
                .WithSignedAttributeGenerator(new TestAttrGen(essCertID, essCertIDv2))
                .Build(sigfact, cert);

            TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(signerInfoGenerator,
                Asn1DigestFactory.Get(OiwObjectIdentifiers.IdSha1), new DerObjectIdentifier("1.2"), true);

            tsTokenGen.SetCertificates(certs);


            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");
            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificateV2],
                "no signingCertificateV2 attribute found");

            SigningCertificate sigCert = SigningCertificate.GetInstance(
                table[PkcsObjectIdentifiers.IdAASigningCertificate].AttrValues[0]);

            Assert.AreEqual(cert.CertificateStructure.Issuer,
                sigCert.GetCerts()[0].IssuerSerial.Issuer.GetNames()[0].Name);
            Assert.AreEqual(cert.CertificateStructure.SerialNumber.Value,
                sigCert.GetCerts()[0].IssuerSerial.Serial.Value);
            Assert.That(Arrays.AreEqual(certHash.GetOctets(), sigCert.GetCerts()[0].CertHash.GetOctets()));

            SigningCertificate sigCertV2 = SigningCertificate.GetInstance(
                table[PkcsObjectIdentifiers.IdAASigningCertificateV2].AttrValues[0]);

            Assert.AreEqual(cert.CertificateStructure.Issuer,
                sigCertV2.GetCerts()[0].IssuerSerial.Issuer.GetNames()[0].Name);
            Assert.AreEqual(cert.CertificateStructure.SerialNumber.Value,
                sigCertV2.GetCerts()[0].IssuerSerial.Serial.Value);
            Assert.That(Arrays.AreEqual(certHash256.GetOctets(), sigCertV2.GetCerts()[0].CertHash.GetOctets()));
        }

        private static void BasicTestWithTsa(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);
            tsTokenGen.SetTsa(new GeneralName(new X509Name("CN=Test")));

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");
        }

        private static void BasicSha256Test(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            SignerInfoGenerator sInfoGenerator = MakeInfoGenerator(privateKey, cert, TspAlgorithms.Sha256, null, null);
            TimeStampTokenGenerator tsTokenGen = new TimeStampTokenGenerator(sInfoGenerator,
                Asn1DigestFactory.Get(NistObjectIdentifiers.IdSha256), new DerObjectIdentifier("1.2"), true);

            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha256, new byte[32], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            Assert.AreEqual((int)PkiStatus.Granted, tsResp.Status);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificateV2]);

            Asn1DigestFactory digCalc = Asn1DigestFactory.Get(NistObjectIdentifiers.IdSha256);

            byte[] certHash = X509.X509Utilities.CalculateDigest(digCalc, cert.GetEncoded());

            SigningCertificateV2 sigCertV2 = SigningCertificateV2.GetInstance(
                table[PkcsObjectIdentifiers.IdAASigningCertificateV2].AttrValues[0]);

            Assert.That(Arrays.AreEqual(certHash, sigCertV2.GetCerts()[0].CertHash.GetOctets()));
        }

        private static void ResolutionTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs, Resolution resolution, string timeString)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.Resolution = resolution;
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23),
                UnixEpoch.AddMilliseconds(9999));

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            // This done instead of relying on string comparison.
            Assert.AreEqual(timeString, tsToken.TimeStampInfo.TstInfo.GenTime.TimeString);

            tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), UnixEpoch.AddMilliseconds(9000));
            tsToken = tsResp.TimeStampToken;
            Assert.AreEqual("19700101000009Z", tsToken.TimeStampInfo.TstInfo.GenTime.TimeString);

            if ((int)resolution > (int)Resolution.R_HUNDREDTHS_OF_SECONDS)
            {
                tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), UnixEpoch.AddMilliseconds(9990));
                tsToken = tsResp.TimeStampToken;
                Assert.AreEqual("19700101000009.99Z", tsToken.TimeStampInfo.TstInfo.GenTime.TimeString);
            }

            if ((int)resolution > (int)Resolution.R_TENTHS_OF_SECONDS)
            {
                tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), UnixEpoch.AddMilliseconds(9900));
                tsToken = tsResp.TimeStampToken;
                Assert.AreEqual("19700101000009.9Z", tsToken.TimeStampInfo.TstInfo.GenTime.TimeString);
            }
        }

        private static void BasicTest(AsymmetricKeyParameter privateKey, X509Certificate cert,
            IStore<X509Certificate> certs)
        {
            var tsTokenGen = new TimeStampTokenGenerator(privateKey, cert, TspAlgorithms.Sha1, "1.2");
            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            tsResp = new TimeStampResponse(tsResp.GetEncoded());

            TimeStampToken tsToken = tsResp.TimeStampToken;

            tsToken.Validate(cert);

            AttributeTable table = tsToken.SignedAttributes;

            Assert.NotNull(table[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");
        }

        /// <summary>
        /// A signing-time signed attribute is the TSA's own statement of when it signed, as genTime is: a generated
        /// token carries the genTime it was given as its signing-time rather than the clock, and a token in which the
        /// two disagree fails validation, though it can still be constructed and examined (github bc-java #2590).
        /// </summary>
        [Test]
        public void SigningTimeAgreesWithGenTime()
        {
            string signDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair signKP = TspTestUtil.MakeKeyPair();
            X509Certificate signCert = TspTestUtil.MakeCACertificate(signKP, signDN, signKP, signDN);

            string origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair origKP = TspTestUtil.MakeKeyPair();
            X509Certificate origCert = TspTestUtil.MakeCertificate(origKP, origDN, signKP, signDN);

            var certList = new List<X509Certificate>() { origCert, signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            var signerInfoGenerator = MakeInfoGenerator(origKP.Private, origCert, TspAlgorithms.Sha256, null, null);
            var tsTokenGen = new TimeStampTokenGenerator(signerInfoGenerator,
                Asn1DigestFactory.Get(NistObjectIdentifiers.IdSha256), new DerObjectIdentifier("1.2"));

            tsTokenGen.SetCertificates(certs);
            tsTokenGen.SetAccuracySeconds(1);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha256, new byte[32], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);

            // a genTime well away from the clock (but inside the certificate's validity): the generator's signing-time
            // must follow it, not the clock.
            DateTime genTime = DateTimeUtilities.WithPrecisionSecond(DateTime.UtcNow).AddHours(1);
            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), genTime);

            TimeStampToken token = tsResp.TimeStampToken;

            Attribute signingTimeAttr = token.SignedAttributes[CmsAttributes.SigningTime];
            Assert.NotNull(signingTimeAttr, "no signing-time attribute on generated token");
            Assert.AreEqual(genTime, Time.GetInstance(signingTimeAttr.AttrValues[0]).ToDateTime());
            Assert.AreEqual(genTime, token.TimeStampInfo.GenTime);

            token.Validate(origCert);

            // within the accuracy plus allowance is still a consistent token; beyond it is not.
            WithSigningTime(token, genTime.AddSeconds(61), origKP.Private, origCert).Validate(origCert);
            WithSigningTime(token, genTime.AddSeconds(-61), origKP.Private, origCert).Validate(origCert);

            DateTime[] inconsistent = new DateTime[] {
                genTime.AddSeconds(62),
                genTime.AddSeconds(-62),
                DateTime.UtcNow,
            };

            for (int i = 0; i != inconsistent.Length; i++)
            {
                // an inconsistent token is still constructed, so a caller can report it rather than lose it
                TimeStampToken inconsistentToken = WithSigningTime(token, inconsistent[i], origKP.Private, origCert);

                Time signingTime = Time.GetInstance(
                    inconsistentToken.SignedAttributes[CmsAttributes.SigningTime].AttrValues[0]);

                Assert.AreEqual(
                    DateTimeUtilities.WithPrecisionSecond(inconsistent[i]),
                    DateTimeUtilities.WithPrecisionSecond(signingTime.ToDateTime()));

                Assert.True(inconsistentToken.IsSignatureValid(origCert));

                try
                {
                    inconsistentToken.Validate(origCert);
                    Assert.Fail("no exception on inconsistent signing-time " + inconsistent[i]);
                }
                catch (TspValidationException e)
                {
                    Assert.AreEqual("signing-time attribute does not agree with genTime.", e.Message);
                }

                try
                {
                    inconsistentToken.Validate(origCert, TspAlgorithms.AllowedSet);
                    Assert.Fail("no exception on inconsistent signing-time " + inconsistent[i]);
                }
                catch (TspValidationException e)
                {
                    Assert.AreEqual("signing-time attribute does not agree with genTime.", e.Message);
                }

                Properties.WithThreadProperty(Properties.TspAllowInconsistentSigningTime, bool.TrueString, () =>
                {
                    inconsistentToken.Validate(origCert);
                });
            }
        }

        /// <summary>
        /// Re-sign the token's TSTInfo with the given signing-time, keeping its other signed attributes, so the result
        /// carries a valid TSA signature over the disagreeing time.
        /// </summary>
        private TimeStampToken WithSigningTime(TimeStampToken token, DateTime signingTime,
            AsymmetricKeyParameter privateKey, X509Certificate cert)
        {
            AttributeTable signedAttrs = token.SignedAttributes
                .Remove(CmsAttributes.ContentType)
                .Remove(CmsAttributes.MessageDigest)
                .Remove(CmsAttributes.CmsAlgorithmProtect)
                .Remove(CmsAttributes.SigningTime)
                .Add(CmsAttributes.SigningTime, new Time(signingTime));

            CmsSignedDataGenerator gen = new CmsSignedDataGenerator();
            gen.AddSignerInfoGenerator(
                new SignerInfoGeneratorBuilder()
                    .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(signedAttrs))
                    .Build(new Asn1SignatureFactory("SHA256withRSA", privateKey), cert));
            gen.AddCertificates(token.GetCertificates());

            var content = new CmsProcessableByteArray(PkcsObjectIdentifiers.IdCTTstInfo,
                token.TimeStampInfo.GetEncoded());

            return new TimeStampToken(gen.Generate(content, encapsulate: true));
        }

        /// <summary>
        /// A token whose message imprint uses a hash outside <see cref="TspAlgorithms.Allowed"/> is rejected by default.
        /// </summary>
        [Test]
        public void LegacyImprintAlgorithm()
        {
            string signDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair signKP = TspTestUtil.MakeKeyPair();
            X509Certificate signCert = TspTestUtil.MakeCACertificate(signKP, signDN, signKP, signDN);

            string origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair origKP = TspTestUtil.MakeKeyPair();
            X509Certificate origCert = TspTestUtil.MakeCertificate(origKP, origDN, signKP, signDN);

            var certList = new List<X509Certificate>() { origCert, signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            var signerInfoGenerator = MakeInfoGenerator(origKP.Private, origCert, TspAlgorithms.Sha256, null, null);
            var tsTokenGen = new TimeStampTokenGenerator(signerInfoGenerator,
                Asn1DigestFactory.Get(NistObjectIdentifiers.IdSha256), new DerObjectIdentifier("1.2"));

            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest md5Request = reqGen.Generate(TspAlgorithms.MD5, new byte[16], BigInteger.ValueOf(100));

            TimeStampResponse rejected = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed)
                .Generate(md5Request, BigInteger.ValueOf(23), DateTime.UtcNow);
            Assert.AreEqual((int)PkiStatus.Rejection, rejected.Status);
            Assert.Null(rejected.TimeStampToken);

            TimeStampToken md5Token = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Legacy)
                .Generate(md5Request, BigInteger.ValueOf(23), DateTime.UtcNow).TimeStampToken;

            try
            {
                md5Token.Validate(origCert);
                Assert.Fail("MD5 imprint accepted by default");
            }
            catch (TspValidationException e)
            {
                Assert.AreEqual("message imprint algorithm not allowed.", e.Message);
                Assert.AreEqual(PkiFailureInfo.BadAlg, e.FailureCode);
            }

            try
            {
                md5Token.Validate(origCert, TspAlgorithms.AllowedSet);
                Assert.Fail("MD5 imprint accepted under Allowed");
            }
            catch (TspValidationException e)
            {
                Assert.AreEqual(PkiFailureInfo.BadAlg, e.FailureCode);
            }

            md5Token.Validate(origCert, TspAlgorithms.LegacySet);

            Properties.WithThreadProperty(Properties.TspAllowedImprintAlgorithms, "SHA-256, md5", () =>
            {
                md5Token.Validate(origCert);
            });

            // a caller's own set narrower than ALLOWED.
            var sha512Only = new HashSet<DerObjectIdentifier>() { NistObjectIdentifiers.IdSha512 };

            TimeStampToken sha256Token = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed)
                .Generate(reqGen.Generate(TspAlgorithms.Sha256, new byte[32], BigInteger.ValueOf(101)),
                BigInteger.ValueOf(24),
                DateTime.UtcNow)
                .TimeStampToken;

            sha256Token.Validate(origCert);
            try
            {
                sha256Token.Validate(origCert, sha512Only);
                Assert.Fail("SHA-256 imprint accepted under a SHA-512 only set");
            }
            catch (TspValidationException e)
            {
                Assert.AreEqual(PkiFailureInfo.BadAlg, e.FailureCode);
            }

            // the property narrows the default as well as widening it, and takes OIDs as well as names.
            string[] sha512Lists = new string[] { "SHA512", TspAlgorithms.Sha512 };
            for (int i = 0; i != sha512Lists.Length; i++)
            {
                Properties.WithThreadProperty(Properties.TspAllowedImprintAlgorithms, sha512Lists[i], () =>
                {
                    try
                    {
                        sha256Token.Validate(origCert);
                        Assert.Fail("SHA-256 imprint accepted with property " + sha512Lists[i]);
                    }
                    catch (TspValidationException e)
                    {
                        Assert.AreEqual(PkiFailureInfo.BadAlg, e.FailureCode);
                    }
                });
            }

            // an unknown name is an error rather than being ignored.
            Properties.WithThreadProperty(Properties.TspAllowedImprintAlgorithms, "SHA-256,SHA-257", () =>
            {
                try
                {
                    sha256Token.Validate(origCert);
                    Assert.Fail("unknown digest name accepted");
                }
                catch (TspValidationException)
                {
                    Assert.Fail("unknown digest name reported as a validation failure");
                }
                catch (TspException e)
                {
                    Assert.AreEqual($"unknown digest algorithm in {Properties.TspAllowedImprintAlgorithms}: SHA-257",
                        e.Message);
                }
            });

            var shared = new ISet<DerObjectIdentifier>[]{ TspAlgorithms.AllowedSet, TspAlgorithms.LegacySet };
            for (int i = 0; i != shared.Length; i++)
            {
                try
                {
                    shared[i].Add(PkcsObjectIdentifiers.MD5);
                    Assert.Fail("shared algorithm set is modifiable");
                }
                catch (NotSupportedException)
                {
                    // expected
                }
            }

            Assert.False(TspAlgorithms.Allowed.Contains(TspAlgorithms.MD5));
            Assert.False(TspAlgorithms.AllowedSet.Contains(PkcsObjectIdentifiers.MD5));
        }

        [Test]
        public void NoSignedAttributes()
        {
            string signDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair signKP = TspTestUtil.MakeKeyPair();
            X509Certificate signCert = TspTestUtil.MakeCACertificate(signKP, signDN, signKP, signDN);

            string origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair origKP = TspTestUtil.MakeKeyPair();
            X509Certificate origCert = TspTestUtil.MakeCertificate(origKP, origDN, signKP, signDN);

            var certList = new List<X509Certificate>() { origCert, signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            var signerInfoGenerator = MakeInfoGenerator(origKP.Private, origCert, TspAlgorithms.Sha1, null, null);
            var tsTokenGen = new TimeStampTokenGenerator(signerInfoGenerator,
                Asn1DigestFactory.Get(OiwObjectIdentifiers.IdSha1), new DerObjectIdentifier("1.2"));

            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);
            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            TimeStampToken validToken = tsResp.TimeStampToken;

            // Surgically rewrite the single SignerInfo so it carries NO signed (authenticated) attributes at
            // all -> SignerInformation.SignedAttributes returns null. The token must be rejected with a typed
            // TspValidationException, NOT a raw NullReferenceException from dereferencing the null table.
            SignedData signedData = SignedData.GetInstance(validToken.ToCmsSignedData().ContentInfo.Content);

            Asn1Set signerInfos = signedData.SignerInfos;
            Assert.AreEqual(1, signerInfos.Count);

            SignerInfo signerInfo = SignerInfo.GetInstance(signerInfos[0]);

            SignerInfo corruptedSignerInfo = new SignerInfo(
                signerInfo.SignerID,
                signerInfo.DigestAlgorithm,
                (Attributes)null,
                signerInfo.SignatureAlgorithm,
                signerInfo.Signature,
                signerInfo.UnsignedAttrs == null ? null : Attributes.GetInstance(signerInfo.UnsignedAttrs));

            SignedData corruptedSignedData = new SignedData(
                signedData.DigestAlgorithms,
                signedData.EncapContentInfo,
                signedData.Certificates,
                signedData.CRLs,
                new DerSet(corruptedSignerInfo));

            ContentInfo corruptedContentInfo = new ContentInfo(CmsObjectIdentifiers.SignedData, corruptedSignedData);

            try
            {
                new TimeStampToken(corruptedContentInfo);
                Assert.Fail("no exception on time-stamp token without signed attributes");
            }
            catch (TspException e)
            {
                Assert.AreEqual("no signing certificate attribute found, time stamp invalid.", e.Message);
            }
        }

        [Test]
        public void EmptyEssCertsSequence()
        {
            string signDN = "O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair signKP = TspTestUtil.MakeKeyPair();
            X509Certificate signCert = TspTestUtil.MakeCACertificate(signKP, signDN, signKP, signDN);

            string origDN = "CN=Eric H. Echidna, E=eric@bouncycastle.org, O=Bouncy Castle, C=AU";
            AsymmetricCipherKeyPair origKP = TspTestUtil.MakeKeyPair();
            X509Certificate origCert = TspTestUtil.MakeCertificate(origKP, origDN, signKP, signDN);

            var certList = new List<X509Certificate>() { origCert, signCert };
            var certs = CollectionUtilities.CreateStore(certList);

            var signerInfoGenerator = MakeInfoGenerator(origKP.Private, origCert, TspAlgorithms.Sha1, null, null);
            var tsTokenGen = new TimeStampTokenGenerator(signerInfoGenerator,
                Asn1DigestFactory.Get(OiwObjectIdentifiers.IdSha1), new DerObjectIdentifier("1.2"));

            tsTokenGen.SetCertificates(certs);

            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            TimeStampRequest request = reqGen.Generate(TspAlgorithms.Sha1, new byte[20], BigInteger.ValueOf(100));

            TimeStampResponseGenerator tsRespGen = new TimeStampResponseGenerator(tsTokenGen, TspAlgorithms.Allowed);
            TimeStampResponse tsResp = tsRespGen.Generate(request, BigInteger.ValueOf(23), DateTime.UtcNow);

            // the well-formed token parses fine: its signing-certificate attribute carries exactly one ESSCertID.
            TimeStampToken validToken = tsResp.TimeStampToken;
            Assert.NotNull(validToken.SignedAttributes[PkcsObjectIdentifiers.IdAASigningCertificate],
                "no signingCertificate attribute found");

            // Surgically rewrite the single SignerInfo so the id-aa-signingCertificate attribute carries a
            // SigningCertificate whose inner `certs SEQUENCE OF ESSCertID` is EMPTY (the value SET itself is non-empty,
            // so the outer attribute-value guard is satisfied and only the inner ESSCertID guard can trip).
            SignedData signedData = SignedData.GetInstance(validToken.ToCmsSignedData().ContentInfo.Content);

            Asn1Set signerInfos = signedData.SignerInfos;
            Assert.AreEqual(1, signerInfos.Count);

            SignerInfo signerInfo = SignerInfo.GetInstance(signerInfos[0]);

            Asn1Set authAttrSet = signerInfo.SignedAttrs;
            Attributes authAttrs = Attributes.GetInstance(authAttrSet);

            // SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, policies ... OPTIONAL }
            // build one with an empty certs SEQUENCE: the outer SEQUENCE size is still 1, which the
            // util-layer SigningCertificate constructor accepts.
            SigningCertificate emptyCertsSigningCertificate = SigningCertificate.GetInstance(
                new DerSequence(new DerSequence()));

            Asn1EncodableVector rebuilt = new Asn1EncodableVector();
            bool replaced = false;
            Attribute[] attrArr = authAttrs.GetAttributes();
            for (int i = 0; i != attrArr.Length; i++)
            {
                Attribute attr = attrArr[i];
                if (PkcsObjectIdentifiers.IdAASigningCertificate.Equals(attr.AttrType))
                {
                    rebuilt.Add(new Attribute(PkcsObjectIdentifiers.IdAASigningCertificate,
                        new DerSet(emptyCertsSigningCertificate)));
                    replaced = true;
                }
                else
                {
                    rebuilt.Add(attr);
                }
            }

            Assert.True(replaced, "test fixture failed to locate the signing-certificate attribute");

            SignerInfo corruptedSignerInfo = new SignerInfo(
                signerInfo.SignerID,
                signerInfo.DigestAlgorithm,
                new Attributes(rebuilt),
                signerInfo.SignatureAlgorithm,
                signerInfo.Signature,
                signerInfo.UnsignedAttrs == null ? null : Attributes.GetInstance(signerInfo.UnsignedAttrs));

            SignedData corruptedSignedData = new SignedData(
                signedData.DigestAlgorithms,
                signedData.EncapContentInfo,
                signedData.Certificates,
                signedData.CRLs,
                new DerSet(corruptedSignerInfo));

            ContentInfo corruptedContentInfo = new ContentInfo(CmsObjectIdentifiers.SignedData, corruptedSignedData);

            try
            {
                new TimeStampToken(corruptedContentInfo);
                Assert.Fail("no exception on empty ESS certs SEQUENCE");
            }
            catch (TspException e)
            {
                Assert.AreEqual("signing certificate attribute MUST contain at least one ESSCertID", e.Message);
            }
        }

        internal static SignerInfoGenerator MakeInfoGenerator(AsymmetricKeyParameter key, X509Certificate cert,
            string digestOid, AttributeTable signedAttr, AttributeTable unsignedAttr)
        {
            TspUtil.ValidateCertificate(cert);

            //
            // Add the ESSCertID attribute
            //
            IDictionary<DerObjectIdentifier, object> signedAttrs;
            if (signedAttr != null)
            {
                signedAttrs = signedAttr.ToDictionary();
            }
            else
            {
                signedAttrs = new Dictionary<DerObjectIdentifier, object>();
            }

            string signatureName = TspTestUtil.GetSignatureName(key, digestOid);

            Asn1SignatureFactory sigfact = new Asn1SignatureFactory(signatureName, key);
            return new SignerInfoGeneratorBuilder()
                .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(signedAttrs)))
                .WithUnsignedAttributeGenerator(new SimpleAttributeTableGenerator(unsignedAttr))
                .Build(sigfact, cert);
        }

        private class TestAttrGen
            : CmsAttributeTableGenerator
        {
            private readonly EssCertID m_essCertID;
            private readonly EssCertIDv2 m_essCertIDv2;

            public TestAttrGen(EssCertID essCertID, EssCertIDv2 essCertIDv2)
            {
                m_essCertID = essCertID ?? throw new ArgumentNullException(nameof(essCertID));
                m_essCertIDv2 = essCertIDv2 ?? throw new ArgumentNullException(nameof(essCertIDv2));
            }

            public EssCertID EssCertID => m_essCertID;

            public EssCertIDv2 EssCertIDv2 => m_essCertIDv2;

            public AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters)
            {
                CmsAttributeTableGenerator attrGen = new DefaultSignedAttributeTableGenerator();

                AttributeTable table = attrGen.GetAttributes(parameters);

                return table.Add(
                    new Attribute(PkcsObjectIdentifiers.IdAASigningCertificate,
                        new DerSet(new SigningCertificate(EssCertID))),
                    new Attribute(PkcsObjectIdentifiers.IdAASigningCertificateV2,
                        new DerSet(new SigningCertificateV2(EssCertIDv2))));
            }
        }
    }
}
