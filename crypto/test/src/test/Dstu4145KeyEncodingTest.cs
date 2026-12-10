using NUnit.Framework;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Tests
{
    /// <summary>Checks the decoding of DSTU 4145 keys from SubjectPublicKeyInfo/PrivateKeyInfo.</summary>
    [TestFixture]
    public class Dstu4145KeyEncodingTest
    {
        /// <summary>
        /// Decode the key pair from bc-java's GeneralKeyTest.testDstu4145: explicit Dstu4145Params under the
        /// big-endian key algorithm OID, with the private key as an ECPrivateKey repeating the parameters.
        /// </summary>
        [Test]
        public void BCJavaKeyPair()
        {
            byte[] encPub = Base64.Decode(
                "MIGMMG8GDSqGJAIBAQEBAwEBAQEwXjBcMA8CAgCtMAkCAQECAQICAQoCAQAEFhCFdsgEmdsvwW7d9oU7uyePa2+0N9kCFggA" +
                "AAAAAAAAAAAAGJtOZ2BuOCW7KDEEFgC+ZijsPmepGk5HCJT7pytSxRX4rukDGQAEFgojyiWbwNI5uQ/H6/7tj5c1iJ6YMa4=");
            byte[] encPriv = Base64.Decode(
                "MIH1AgEAMG8GDSqGJAIBAQEBAwEBAQEwXjBcMA8CAgCtMAkCAQECAQICAQoCAQAEFhCFdsgEmdsvwW7d9oU7uyePa2+0N9kC" +
                "FggAAAAAAAAAAAAAGJtOZ2BuOCW7KDEEFgC+ZijsPmepGk5HCJT7pytSxRX4rukEfzB9AgEBBBYA8jtdMuBv99mSmoocSNbx" +
                "aJd+UvHioGAwXjBcMA8CAgCtMAkCAQECAQICAQoCAQAEFhCFdsgEmdsvwW7d9oU7uyePa2+0N9kCFggAAAAAAAAAAAAAGJtO" +
                "Z2BuOCW7KDEEFgC+ZijsPmepGk5HCJT7pytSxRX4ruk=");

            // The 173-bit DSTU 4145 curve, with the base point used in the DSTU 4145 standard's example
            F2mCurve curve = new F2mCurve(173, 1, 2, 10, BigInteger.Zero,
                new BigInteger("108576C80499DB2FC16EDDF6853BBB278F6B6FB437D9", 16), null, null);
            ECPoint g = curve.CreatePoint(
                new BigInteger("BE6628EC3E67A91A4E470894FBA72B52C515F8AEE9", 16),
                new BigInteger("D9DEEDF655CF5412313C11CA566CDC71F4DA57DB45C", 16));
            BigInteger n = new BigInteger("800000000000000000000189B4E67606E3825BB2831", 16);
            ECDomainParameters domain = new ECDomainParameters(curve, g, n);

            var publicKey = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(encPub);
            var privateKey = (ECPrivateKeyParameters)PrivateKeyFactory.CreateKey(encPriv);

            Assert.AreEqual(domain, publicKey.Parameters);
            Assert.AreEqual(domain, privateKey.Parameters);

            // A DSTU 4145 public key is Q = -dG
            Assert.AreEqual(g.Multiply(privateKey.D).Negate().Normalize(), publicKey.Q);
        }
    }
}
