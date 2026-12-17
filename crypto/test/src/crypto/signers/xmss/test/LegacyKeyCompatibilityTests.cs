using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Crypto.Signers.Xmss.Tests
{
    /// <summary>
    /// Keys and signatures written by released bc-java jars (bc-test-data pqc/crypto/xmss/legacy-keys), which derived
    /// WOTS+ private keys as PRF(PRF(SK_SEED, ADRS), toByte(i, 32)) and, from 1.85, hashed the n = 24 sets with a
    /// toByte(x, 24) prefix. A key they stored has to go on signing the way it did: its public key was computed so.
    /// </summary>
    /// <remarks>
    /// The XMSS half of bc-java's <c>LegacyKeyCompatibilityTests</c>. Of the releases there, only 1.87 writes the
    /// binary state encoding (version 1); 1.84 and 1.85 keep the state as a Java serialized object, which this port
    /// does not read, so a stored 1.85 key is checked only through its signatures and its seeds. The key files are
    /// PKCS#8 and X.509, which the key factories read once they arrive; here the raw key is taken out of them by hand,
    /// the parameter set's four byte identifier ahead of it.
    /// </remarks>
    [TestFixture]
    public class LegacyKeyCompatibilityTests
    {
        private const string Home = "pqc/crypto/xmss/legacy-keys";

        private static readonly byte[] Message = Strings.ToByteArray("XMSS legacy key compatibility");

        /// <summary>The releases with n = 24 sets, which arrived in 1.85.</summary>
        private static readonly string[] Releases = { "1.85", "1.87" };
        /// <summary>The releases whose stored state this port reads.</summary>
        private static readonly string[] BinaryStateReleases = { "1.87" };
        private static readonly string[] N32Sets = { "XMSS-SHA2_10_256" };
        private static readonly string[] N24Sets = { "XMSS-SHA2_10_192", "XMSS-SHAKE256_10_192" };

        [Test]
        public void TestN32Keys()
        {
            foreach (string release in Releases)
            {
                foreach (string set in N32Sets)
                {
                    CheckSignatures(release, set, false);
                }
            }
            foreach (string release in BinaryStateReleases)
            {
                foreach (string set in N32Sets)
                {
                    CheckStoredKey(release, set, false);
                }
            }
        }

        [Test]
        public void TestN24Keys()
        {
            foreach (string release in Releases)
            {
                foreach (string set in N24Sets)
                {
                    CheckSignatures(release, set, true);
                }
            }
            foreach (string release in BinaryStateReleases)
            {
                foreach (string set in N24Sets)
                {
                    CheckStoredKey(release, set, true);
                }
            }
        }

        /// <summary>
        /// The same keys rebuilt from their seeds and root alone, with no stored state to say what they are: the root
        /// tells them apart, and they sign as the releases that wrote them did.
        /// </summary>
        [Test]
        [Explicit] // slow: two height 10 trees per key
        public void TestKeysRebuiltFromSeeds()
        {
            foreach (string release in Releases)
            {
                foreach (string set in N32Sets)
                {
                    CheckRebuiltKey(release, set);
                }
                foreach (string set in N24Sets)
                {
                    CheckRebuiltKey(release, set);
                }
            }
        }

        /// <summary>
        /// n = 32 signatures verify as they always did; n = 24 ones only under a public key carrying the legacy
        /// parameter set, which a public key decoded on its own never has.
        /// </summary>
        private static void CheckSignatures(string release, string set, bool n24)
        {
            string label = release + "/" + set;

            XmssParameters parameters = XmssParameters.LookupByOid(ReadOid(release, set));
            XmssPublicKeyParameters pub = ReadPublicKey(release, set, parameters);
            XmssPublicKeyParameters legacyPub = ReadPublicKey(release, set, parameters.WithLegacy(true));
            for (int i = 0; i != 3; i++)
            {
                byte[] sig = Read(release, set, "sig" + i + ".bin");
                Assert.AreEqual(!n24, Verify(pub, sig), label + ": sig" + i + " by default");
                Assert.IsTrue(Verify(legacyPub, sig), label + ": sig" + i + " under the legacy parameter set");
            }
        }

        /// <summary>
        /// The stored key is recognised as legacy from its state's version, and signs at index 2 as the release that
        /// wrote it did.
        /// </summary>
        private static void CheckStoredKey(string release, string set, bool n24)
        {
            string label = release + "/" + set;

            byte[] body = ReadPrivateKeyBody(release, set);
            XmssPrivateKeyParameters priv = new XmssPrivateKeyParameters.Builder(
                    XmssParameters.LookupByOid((int)Pack.BE_To_UInt32(body, 0)))
                .WithPrivateKey(Arrays.CopyOfRange(body, 4, body.Length)).Build();

            Assert.AreEqual(2, priv.Index, label + ": index");
            Assert.IsTrue(priv.Parameters.HasLegacyKeyDerivation, label + ": legacy derivation");
            Assert.AreEqual(n24, priv.Parameters.HasLegacyHashPrefix, label + ": legacy prefix");
            Assert.IsTrue(Arrays.AreEqual(Read(release, set, "sig2.bin"), Sign(priv)),
                label + ": signature from stored key");

            // the key carries its legacy parameter set through storage
            XmssPrivateKeyParameters reread = new XmssPrivateKeyParameters.Builder(priv.Parameters)
                .WithPrivateKey(priv.GetEncoded()).Build();
            Assert.IsTrue(reread.Parameters.HasLegacyKeyDerivation, label + ": legacy after storing");
        }

        /// <summary>
        /// The key's seeds and root, read out of the raw key by position - index(4) || SK_SEED(n) || SK_PRF(n) ||
        /// SEED(n) || root(n) - so that a key whose stored state this port does not read can still be rebuilt.
        /// </summary>
        private static void CheckRebuiltKey(string release, string set)
        {
            string label = release + "/" + set;

            byte[] body = ReadPrivateKeyBody(release, set);
            XmssParameters parameters = XmssParameters.LookupByOid((int)Pack.BE_To_UInt32(body, 0));
            int n = parameters.TreeDigestSize;
            int off = 4;
            int index = (int)Pack.BE_To_UInt32(body, off);
            off += 4;
            byte[] secretKeySeed = Arrays.CopyOfRange(body, off, off + n);
            off += n;
            byte[] secretKeyPrf = Arrays.CopyOfRange(body, off, off + n);
            off += n;
            byte[] publicSeed = Arrays.CopyOfRange(body, off, off + n);
            off += n;
            byte[] root = Arrays.CopyOfRange(body, off, off + n);

            XmssPrivateKeyParameters rebuilt = new XmssPrivateKeyParameters.Builder(parameters)
                .WithIndex(index).WithSecretKeySeed(secretKeySeed).WithSecretKeyPrf(secretKeyPrf)
                .WithPublicSeed(publicSeed).WithRoot(root).Build();
            Assert.IsTrue(rebuilt.Parameters.HasLegacyKeyDerivation, label + ": rebuilt legacy");
            Assert.IsTrue(Arrays.AreEqual(Read(release, set, "sig2.bin"), Sign(rebuilt)),
                label + ": signature from seeds");
        }

        /// <summary>
        /// The body of the PKCS#8 encoding: an OCTET STRING holding the parameter set's identifier and then the key as
        /// <see cref="XmssPrivateKeyParameters.GetEncoded"/> writes it.
        /// </summary>
        private static byte[] ReadPrivateKeyBody(string release, string set)
        {
            PrivateKeyInfo info = PrivateKeyInfo.GetInstance(Read(release, set, "priv.der"));
            return Asn1OctetString.GetInstance(info.ParsePrivateKey()).GetOctets();
        }

        private static int ReadOid(string release, string set) =>
            (int)Pack.BE_To_UInt32(ReadPrivateKeyBody(release, set), 0);

        /// <summary>The public key out of the X.509 encoding: identifier || root || public seed.</summary>
        private static XmssPublicKeyParameters ReadPublicKey(string release, string set, XmssParameters parameters)
        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.GetInstance(Read(release, set, "pub.der"));
            byte[] body = info.PublicKey.GetOctets();
            int n = parameters.TreeDigestSize;
            Assert.AreEqual(4 + 2 * n, body.Length);
            Assert.AreEqual(parameters.ParameterSetOid, (int)Pack.BE_To_UInt32(body, 0));
            return new XmssPublicKeyParameters.Builder(parameters).WithRoot(Arrays.CopyOfRange(body, 4, 4 + n))
                .WithPublicSeed(Arrays.CopyOfRange(body, 4 + n, 4 + 2 * n)).Build();
        }

        private static bool Verify(XmssPublicKeyParameters pub, byte[] sig)
        {
            XmssSigner signer = new XmssSigner();
            signer.Init(false, pub);
            return XmssHarnessTests.Verify(signer, Message, sig);
        }

        private static byte[] Sign(XmssPrivateKeyParameters priv)
        {
            XmssSigner signer = new XmssSigner();
            signer.Init(true, priv);
            return XmssHarnessTests.Sign(signer, Message);
        }

        private static byte[] Read(string release, string set, string file)
        {
            using (Stream input = SimpleTest.FindTestResource(Home, release + "/" + set + "/" + file))
            {
                return Streams.ReadAll(input);
            }
        }
    }
}
