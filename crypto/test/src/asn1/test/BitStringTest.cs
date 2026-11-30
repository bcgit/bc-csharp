using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Asn1.Tests
{
    [TestFixture]
    public class BitStringTest
    {
        [Test]
        public void Constructed()
        {
            DerBitString s1 = new BerBitString(new byte[1500], 1);
            DerBitString s2 = DerBitString.GetInstance(s1.GetEncoded());
        }

        [Test]
        public void ZeroLengthStrings()
        {
            // basic construction
            DerBitString s1 = new DerBitString(new byte[0], 0);

            // check GetBytes()
            s1.GetBytes();

            // check encoding/decoding
            DerBitString derBit = (DerBitString)Asn1Object.FromByteArray(s1.GetEncoded());

            if (!Arrays.AreEqual(s1.GetEncoded(), Hex.Decode("030100")))
            {
                Assert.Fail("zero encoding wrong");
            }

            try
            {
                new DerBitString(null, 1);
                Assert.Fail("exception not thrown");
            }
            catch (ArgumentNullException)
            {
            }

            try
            {
                new DerBitString(new byte[0], 1);
                Assert.Fail("exception not thrown");
            }
            catch (ArgumentException)
            {
            }

            try
            {
                new DerBitString(new byte[1], 8);
                Assert.Fail("exception not thrown");
            }
            catch (ArgumentException)
            {
            }

            DerBitString s2 = new DerBitString(0);
            if (!Arrays.AreEqual(s1.GetEncoded(), s2.GetEncoded()))
            {
                Assert.Fail("zero encoding wrong");
            }
        }

        [Test]
        public void RandomPadBits()
        {
            byte[] test = Hex.Decode("030206c0");

            byte[] test1 = Hex.Decode("030206f0");
            byte[] test2 = Hex.Decode("030206c1");
            byte[] test3 = Hex.Decode("030206c7");
            byte[] test4 = Hex.Decode("030206d1");

            EncodingCheck(test, test1);
            EncodingCheck(test, test2);
            EncodingCheck(test, test3);
            EncodingCheck(test, test4);
        }

        [Test]
        public void EncodableConstructor()
        {
            var v = new Asn1EncodableVector(2)
            {
                DerInteger.ValueOf(4095),
                new DerOctetString(new byte[]{ 1, 2, 3, 4 }),
            };

            // BER-flavoured input exercises the DER conversion in the constructor
            Asn1Encodable[] objs = new Asn1Encodable[]{
                DerInteger.ValueOf(127),
                new DerSequence(v),
                new BerSequence(v),
                new DerUtf8String("bit string contents")
            };

            for (int i = 0; i != objs.Length; i++)
            {
                Asn1Encodable obj = objs[i];
                byte[] derEncoding = obj.ToAsn1Object().GetEncoded(Asn1Encodable.Der);

                DerBitString derBits = new DerBitString(obj);
                Assert.That(Arrays.AreEqual(new DerBitString(derEncoding, 0).GetEncoded(), derBits.GetEncoded()),
                    "DerBitString from encodable [" + i + "]");
                Assert.That(Arrays.AreEqual(derEncoding, derBits.GetOctets()), "DerBitString bytes [" + i + "]");

                DLBitString dlBits = new DLBitString(obj);
                Assert.That(Arrays.AreEqual(new DLBitString(derEncoding, 0).GetEncoded(), dlBits.GetEncoded()),
                    "DLBitString from encodable [" + i + "]");
                Assert.That(Arrays.AreEqual(derEncoding, dlBits.GetOctets()), "DLBitString bytes [" + i + "]");

                // round-trip
                DerBitString parsed = DerBitString.GetInstance(derBits.GetEncoded());
                Assert.That(Arrays.AreEqual(derEncoding, parsed.GetOctets()), "round-trip [" + i + "]");
            }
        }

        [Test]
        public void Basic()
        {
            KeyUsage k = new KeyUsage(KeyUsage.DigitalSignature);
            if ((k.GetBytes()[0] != (byte)KeyUsage.DigitalSignature) || (k.PadBits != 7))
            {
                Assert.Fail("failed digitalSignature");
            }

            k = new KeyUsage(KeyUsage.NonRepudiation);
            if ((k.GetBytes()[0] != (byte)KeyUsage.NonRepudiation) || (k.PadBits != 6))
            {
                Assert.Fail("failed nonRepudiation");
            }

            k = new KeyUsage(KeyUsage.KeyEncipherment);
            if ((k.GetBytes()[0] != (byte)KeyUsage.KeyEncipherment) || (k.PadBits != 5))
            {
                Assert.Fail("failed keyEncipherment");
            }

            k = new KeyUsage(KeyUsage.CrlSign);
            if ((k.GetBytes()[0] != (byte)KeyUsage.CrlSign)  || (k.PadBits != 1))
            {
                Assert.Fail("failed cRLSign");
            }

            k = new KeyUsage(KeyUsage.DecipherOnly);
            if ((k.GetBytes()[1] != (byte)(KeyUsage.DecipherOnly >> 8))  || (k.PadBits != 7))
            {
                Assert.Fail("failed decipherOnly");
            }

            // test for zero length bit string
            try
            {
                Asn1Object.FromByteArray(new DerBitString(new byte[0], 0).GetEncoded());
            }
            catch (IOException e)
            {
                Assert.Fail(e.ToString());
            }
        }

        private static void EncodingCheck(byte[] derData, byte[] dlData)
        {
            if (Arrays.AreEqual(derData, Asn1Object.FromByteArray(dlData).GetEncoded()))
            {
                Assert.Fail("failed DL check");
            }

            DerBitString dl = DerBitString.GetInstance(dlData);
            Assert.True(dl is DLBitString, "DL test failed");

            if (!Arrays.AreEqual(derData, Asn1Object.FromByteArray(dlData).GetDerEncoded()))
            {
                Assert.Fail("failed DER check");
            }
            try
            {
                // GetInstance should work for "an object that can be converted into [a DerBitString]".
                DerBitString.GetInstance(dlData);
            }
            catch (ArgumentException)
            {
                Assert.Fail("failed DL encoding conversion");
            }
            DerBitString der = DerBitString.GetInstance(derData);
            Assert.True(typeof(DerBitString) == der.GetType(), "DER test failed");
        }
    }
}
