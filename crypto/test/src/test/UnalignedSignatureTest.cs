using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cmp;
using Org.BouncyCastle.Crmf;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Tests
{
    /// <summary>
    /// A signature or MAC BIT STRING with unused bits is accepted when parsed, but must then fail verification
    /// in the normal way rather than with the exception from <see cref="DerBitString.GetOctets"/>.
    /// </summary>
    [TestFixture]
    public class UnalignedSignatureTest
    {
        [Test]
        public void Certificate()
        {
            var caKeyPair = TestUtilities.GenerateRsaKeyPair();
            var caCert = TestUtilities.GenerateRootCert(caKeyPair);
            var eeKeyPair = TestUtilities.GenerateRsaKeyPair();
            var eeCert = TestUtilities.GenerateEndEntityCert(eeKeyPair.Public, caKeyPair.Private, caCert);

            Assert.IsTrue(eeCert.IsSignatureValid(caKeyPair.Public));

            var unaligned = new X509Certificate(Unalign(eeCert.CertificateStructure));

            Assert.AreEqual(1, unaligned.CertificateStructure.Signature.PadBits);
            Assert.IsFalse(unaligned.IsSignatureValid(caKeyPair.Public));
            Assert.Throws<InvalidKeyException>(() => unaligned.Verify(caKeyPair.Public));
            Assert.IsNotNull(unaligned.ToString());
        }

        [Test]
        public void Crl()
        {
            var caKeyPair = TestUtilities.GenerateRsaKeyPair();
            var caCert = TestUtilities.GenerateRootCert(caKeyPair);
            var crl = TestUtilities.CreateCrl(caCert, caKeyPair.Private, BigInteger.Two);

            Assert.IsTrue(crl.IsSignatureValid(caKeyPair.Public));

            var unaligned = new X509Crl(Unalign(crl.CertificateList));

            Assert.AreEqual(1, unaligned.CertificateList.Signature.PadBits);
            Assert.IsFalse(unaligned.IsSignatureValid(caKeyPair.Public));
            Assert.Throws<InvalidKeyException>(() => unaligned.Verify(caKeyPair.Public));
            Assert.IsNotNull(unaligned.ToString());
        }

        [Test]
        public void CertPath()
        {
            var rootKeyPair = TestUtilities.GenerateRsaKeyPair();
            var rootCert = TestUtilities.GenerateRootCert(rootKeyPair);
            var intKeyPair = TestUtilities.GenerateRsaKeyPair();
            var intCert = TestUtilities.GenerateIntermediateCert(intKeyPair.Public, rootKeyPair.Private, rootCert);
            var eeKeyPair = TestUtilities.GenerateRsaKeyPair();
            var eeCert = TestUtilities.GenerateEndEntityCert(eeKeyPair.Public, intKeyPair.Private, intCert);

            var pkixParams = new PkixParameters(new TrustAnchor(rootCert, null));
            pkixParams.IsRevocationEnabled = false;

            var validator = new PkixCertPathValidator();

            validator.Validate(new PkixCertPath(new List<X509Certificate>{ eeCert, intCert }), pkixParams);

            // Unaligned signature on a certificate checked against the trust anchor
            {
                var unalignedInt = new X509Certificate(Unalign(intCert.CertificateStructure));
                var certPath = new PkixCertPath(new List<X509Certificate>{ eeCert, unalignedInt });

                Assert.Throws<PkixCertPathValidatorException>(() => validator.Validate(certPath, pkixParams));
            }

            // Unaligned signature on a certificate checked against another certificate in the path
            {
                var unalignedEE = new X509Certificate(Unalign(eeCert.CertificateStructure));
                var certPath = new PkixCertPath(new List<X509Certificate>{ unalignedEE, intCert });

                var e = Assert.Throws<PkixCertPathValidatorException>(() => validator.Validate(certPath, pkixParams));
                Assert.AreEqual(0, e.Index);
                Assert.AreEqual(PkixCertPathValidatorReason.InvalidSignature, e.Reason);
            }
        }

        [Test]
        public void PkiMessageProtection()
        {
            var sender = new GeneralName(new X509Name("CN=Sender"));
            var recipient = new GeneralName(new X509Name("CN=Recip"));
            var body = new PkiBody(PkiBody.TYPE_INIT_REP,
                CertRepMessage.GetInstance(DerSequence.FromElement(new DerSequence())));

            // Signature
            {
                var keyPair = TestUtilities.GenerateRsaKeyPair();

                var message = new ProtectedPkiMessageBuilder(sender, recipient)
                    .SetBody(body)
                    .Build(new Asn1SignatureFactory("SHA256withRSA", keyPair.Private));

                Assert.IsTrue(message.Verify(keyPair.Public));
                Assert.IsFalse(Unalign(message).Verify(keyPair.Public));
            }

            // MAC
            {
                char[] password = "testpass".ToCharArray();

                var message = new ProtectedPkiMessageBuilder(sender, recipient)
                    .SetBody(body)
                    .Build(new PKMacBuilder().Build(password));

                Assert.IsTrue(message.Verify(new PKMacBuilder(), password));
                Assert.IsFalse(Unalign(message).Verify(new PKMacBuilder(), password));
            }
        }

        /// <summary>Re-encode a SIGNED structure with an unaligned signature value.</summary>
        private static byte[] Unalign(Asn1Encodable signed)
        {
            Asn1Sequence seq = Asn1Sequence.GetInstance(signed.ToAsn1Object());
            Assert.AreEqual(3, seq.Count);

            return new DerSequence(seq[0], seq[1], Unalign(DerBitString.GetInstance(seq[2]))).GetEncoded();
        }

        private static ProtectedPkiMessage Unalign(ProtectedPkiMessage message)
        {
            PkiMessage pkiMessage = message.ToAsn1Message();

            return new ProtectedPkiMessage(new PkiMessage(pkiMessage.Header, pkiMessage.Body,
                Unalign(pkiMessage.Protection), pkiMessage.GetExtraCerts()));
        }

        /// <summary>The same octets, but with the last bit cleared and declared unused.</summary>
        private static DerBitString Unalign(DerBitString bitString)
        {
            byte[] octets = bitString.GetOctets();
            octets[octets.Length - 1] &= 0xFE;
            return new DerBitString(octets, 1);
        }
    }
}
