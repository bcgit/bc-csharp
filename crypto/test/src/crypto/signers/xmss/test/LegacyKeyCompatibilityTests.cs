using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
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
    /// bc-java's <c>LegacyKeyCompatibilityTests</c>, XMSS and XMSS^MT. Of the releases there, only 1.87 writes the
    /// binary state encoding (version 1); 1.84 and 1.85 keep the state as a Java serialized object, which this port
    /// does not read, so their stored keys are checked through their signatures and their seeds. The key files are
    /// PKCS#8 and X.509: <see cref="TestKeysThroughFactories"/> reads them with the key factories, and the rest take
    /// the raw key out of them by hand.
    /// 1.85 and 1.87 write it as the parameter set's four byte identifier ahead of the key; 1.84 writes the older
    /// <c>PQCObjectIdentifiers</c> form, an ASN.1 SEQUENCE, and has no n = 24 sets.
    /// </remarks>
    [TestFixture]
    public class LegacyKeyCompatibilityTests
    {
        private const string Home = "pqc/crypto/xmss/legacy-keys";

        private static readonly byte[] Message = Strings.ToByteArray("XMSS legacy key compatibility");

        private static readonly string[] Releases = { "1.84", "1.85", "1.87" };
        /// <summary>The releases with n = 24 sets, which arrived in 1.85.</summary>
        private static readonly string[] N24Releases = { "1.85", "1.87" };
        /// <summary>The release writing the older ASN.1 key form.</summary>
        private const string Asn1KeyRelease = "1.84";
        /// <summary>The releases whose stored state this port reads.</summary>
        private static readonly string[] BinaryStateReleases = { "1.87" };
        private static readonly string[] N32Sets = { "XMSS-SHA2_10_256", "XMSSMT-SHA2_20-2_256" };
        private static readonly string[] N24Sets =
            { "XMSS-SHA2_10_192", "XMSS-SHAKE256_10_192", "XMSSMT-SHA2_20-2_192" };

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
            foreach (string release in N24Releases)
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

        private static System.Collections.Generic.IEnumerable<TestCaseData> RebuiltKeys()
        {
            foreach (string release in Releases)
            {
                foreach (string set in N32Sets)
                {
                    yield return new TestCaseData(release, set);
                }
            }
            foreach (string release in N24Releases)
            {
                foreach (string set in N24Sets)
                {
                    yield return new TestCaseData(release, set);
                }
            }
        }

        /// <summary>
        /// The same keys rebuilt from their seeds and root alone, with no stored state to say what they are: the root
        /// tells them apart, and they sign as the releases that wrote them did. Each builds two or more height 10
        /// trees: an XMSS^MT key the top layer's twice to read the root, and both layers' to sign at index 2.
        /// </summary>
        [TestCaseSource(nameof(RebuiltKeys))]
        public void TestKeysRebuiltFromSeeds(string release, string set)
        {
            CheckRebuiltKey(release, set);
        }

        /// <summary>
        /// The key files through the key factories: every public key reads, and its signatures verify as
        /// <see cref="CheckSignatures"/> has them do; a 1.87 private key reads as the legacy key it is and signs at
        /// index 2 as 1.87 did, and goes on being one when written out and read again; a 1.84 or 1.85 private key,
        /// whose state is a Java serialized object, is refused.
        /// </summary>
        [Test]
        public void TestKeysThroughFactories()
        {
            foreach (string release in Releases)
            {
                foreach (string set in N32Sets)
                {
                    CheckFactories(release, set, false);
                }
            }
            foreach (string release in N24Releases)
            {
                foreach (string set in N24Sets)
                {
                    CheckFactories(release, set, true);
                }
            }
        }

        private static void CheckFactories(string release, string set, bool n24)
        {
            string label = release + "/" + set;

            AsymmetricKeyParameter pub = PublicKeyFactory.CreateKey(Read(release, set, "pub.der"));
            Assert.AreEqual(IsMT(set), pub is XmssMTPublicKeyParameters, label + ": public key family");
            for (int i = 0; i != 3; i++)
            {
                Assert.AreEqual(!n24, Verify(pub, Read(release, set, "sig" + i + ".bin")),
                    label + ": sig" + i + " by default");
            }

            byte[] privDer = Read(release, set, "priv.der");
            if (Array.IndexOf(BinaryStateReleases, release) < 0)
            {
                ArgumentException e = Assert.Throws<ArgumentException>(() => PrivateKeyFactory.CreateKey(privDer),
                    label);
                StringAssert.Contains("unrecognized BDS state encoding", e.Message, label);
                return;
            }

            AsymmetricKeyParameter priv = PrivateKeyFactory.CreateKey(privDer);
            Assert.AreEqual(IsMT(set), priv is XmssMTPrivateKeyParameters, label + ": private key family");
            Assert.IsTrue(IsLegacy(priv), label + ": legacy from the factory");

            AsymmetricKeyParameter reread = PrivateKeyFactory.CreateKey(
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(priv).GetEncoded());
            Assert.IsTrue(IsLegacy(reread), label + ": legacy after storing");

            Assert.IsTrue(Arrays.AreEqual(Read(release, set, "sig2.bin"), Sign(priv)),
                label + ": signature from the factory's key");
        }

        private static bool IsLegacy(AsymmetricKeyParameter priv) => (priv is XmssMTPrivateKeyParameters mt)
            ? mt.Parameters.HasLegacyKeyDerivation
            : ((XmssPrivateKeyParameters)priv).Parameters.HasLegacyKeyDerivation;

        /// <summary>
        /// n = 32 signatures verify as they always did; n = 24 ones only under a public key carrying the legacy
        /// parameter set, which a public key decoded on its own never has.
        /// </summary>
        private static void CheckSignatures(string release, string set, bool n24)
        {
            string label = release + "/" + set;

            AsymmetricKeyParameter pub = ReadPublicKey(release, set, false);
            AsymmetricKeyParameter legacyPub = ReadPublicKey(release, set, true);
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
            int oid = (int)Pack.BE_To_UInt32(body, 0);
            byte[] key = Arrays.CopyOfRange(body, 4, body.Length);

            AsymmetricKeyParameter priv;
            long index;
            bool legacyDerivation, legacyPrefix;
            byte[] reencoded;
            if (IsMT(set))
            {
                XmssMTPrivateKeyParameters mtKey = new XmssMTPrivateKeyParameters.Builder(
                    XmssMTParameters.LookupByOid(oid)).WithPrivateKey(key).Build();
                priv = mtKey;
                index = mtKey.Index;
                legacyDerivation = mtKey.Parameters.HasLegacyKeyDerivation;
                legacyPrefix = mtKey.Parameters.HasLegacyHashPrefix;
                reencoded = mtKey.GetEncoded();
            }
            else
            {
                XmssPrivateKeyParameters xmssKey = new XmssPrivateKeyParameters.Builder(
                    XmssParameters.LookupByOid(oid)).WithPrivateKey(key).Build();
                priv = xmssKey;
                index = xmssKey.Index;
                legacyDerivation = xmssKey.Parameters.HasLegacyKeyDerivation;
                legacyPrefix = xmssKey.Parameters.HasLegacyHashPrefix;
                reencoded = xmssKey.GetEncoded();
            }

            Assert.AreEqual(2, index, label + ": index");
            Assert.IsTrue(legacyDerivation, label + ": legacy derivation");
            Assert.AreEqual(n24, legacyPrefix, label + ": legacy prefix");

            // the key carries its legacy parameter set through storage, read back under the parameter set as
            // registered: its state, not the parameter set asked for, says what it is
            if (IsMT(set))
            {
                XmssMTPrivateKeyParameters reread = new XmssMTPrivateKeyParameters.Builder(
                    XmssMTParameters.LookupByOid(oid)).WithPrivateKey(reencoded).Build();
                Assert.IsTrue(reread.Parameters.HasLegacyKeyDerivation, label + ": legacy after storing");
            }
            else
            {
                XmssPrivateKeyParameters reread = new XmssPrivateKeyParameters.Builder(
                    XmssParameters.LookupByOid(oid)).WithPrivateKey(reencoded).Build();
                Assert.IsTrue(reread.Parameters.HasLegacyKeyDerivation, label + ": legacy after storing");
            }

            Assert.IsTrue(Arrays.AreEqual(Read(release, set, "sig2.bin"), Sign(priv)),
                label + ": signature from stored key");
        }

        /// <summary>
        /// The key's seeds and root, read out of the raw key - index || SK_SEED(n) || SK_PRF(n) || SEED(n) || root(n),
        /// the index 4 bytes for XMSS and ceil(h / 8) for XMSS^MT, or the same fields of 1.84's SEQUENCE - so that a
        /// key whose stored state this port does not read can still be rebuilt.
        /// </summary>
        private static void CheckRebuiltKey(string release, string set)
        {
            string label = release + "/" + set;

            int oid = ReadOid(release, set);
            bool mt = IsMT(set);
            int n = mt ? XmssMTParameters.LookupByOid(oid).TreeDigestSize : XmssParameters.LookupByOid(oid).TreeDigestSize;
            int indexSize = mt ? (XmssMTParameters.LookupByOid(oid).Height + 7) / 8 : 4;
            long index;
            byte[] secretKeySeed, secretKeyPrf, publicSeed, root;
            if (release == Asn1KeyRelease)
            {
                // SEQUENCE { version 0, SEQUENCE { index, SK_SEED, SK_PRF, SEED, root }, [0] state }
                Asn1Sequence key = Asn1Sequence.GetInstance(ReadPrivateKeyBody(release, set));
                Assert.AreEqual(0, DerInteger.GetInstance(key[0]).IntValueExact, label + ": version");
                Asn1Sequence fields = Asn1Sequence.GetInstance(key[1]);
                index = DerInteger.GetInstance(fields[0]).LongValueExact;
                secretKeySeed = Asn1OctetString.GetInstance(fields[1]).GetOctets();
                secretKeyPrf = Asn1OctetString.GetInstance(fields[2]).GetOctets();
                publicSeed = Asn1OctetString.GetInstance(fields[3]).GetOctets();
                root = Asn1OctetString.GetInstance(fields[4]).GetOctets();
            }
            else
            {
                byte[] body = ReadPrivateKeyBody(release, set);
                Assert.AreEqual(oid, (int)Pack.BE_To_UInt32(body, 0), label + ": identifier");
                int off = 4;
                index = 0;
                for (int i = 0; i != indexSize; i++)
                {
                    index = (index << 8) | body[off++];
                }
                secretKeySeed = Arrays.CopyOfRange(body, off, off + n);
                off += n;
                secretKeyPrf = Arrays.CopyOfRange(body, off, off + n);
                off += n;
                publicSeed = Arrays.CopyOfRange(body, off, off + n);
                off += n;
                root = Arrays.CopyOfRange(body, off, off + n);
            }
            Assert.AreEqual(2, index, label + ": index");

            AsymmetricKeyParameter rebuilt;
            bool legacy;
            if (mt)
            {
                XmssMTPrivateKeyParameters mtKey = new XmssMTPrivateKeyParameters.Builder(
                        XmssMTParameters.LookupByOid(oid))
                    .WithIndex(index).WithSecretKeySeed(secretKeySeed).WithSecretKeyPrf(secretKeyPrf)
                    .WithPublicSeed(publicSeed).WithRoot(root).Build();
                rebuilt = mtKey;
                legacy = mtKey.Parameters.HasLegacyKeyDerivation;
            }
            else
            {
                XmssPrivateKeyParameters xmssKey = new XmssPrivateKeyParameters.Builder(XmssParameters.LookupByOid(oid))
                    .WithIndex((int)index).WithSecretKeySeed(secretKeySeed).WithSecretKeyPrf(secretKeyPrf)
                    .WithPublicSeed(publicSeed).WithRoot(root).Build();
                rebuilt = xmssKey;
                legacy = xmssKey.Parameters.HasLegacyKeyDerivation;
            }
            Assert.IsTrue(legacy, label + ": rebuilt legacy");
            Assert.IsTrue(Arrays.AreEqual(Read(release, set, "sig2.bin"), Sign(rebuilt)),
                label + ": signature from seeds");
        }

        private static bool IsMT(string set) => set.StartsWith("XMSSMT-");

        /// <summary>
        /// The body of the PKCS#8 encoding: an OCTET STRING holding the parameter set's identifier and then the key as
        /// <see cref="XmssPrivateKeyParameters.GetEncoded"/> writes it, or, for 1.84, the key's ASN.1 SEQUENCE.
        /// </summary>
        private static byte[] ReadPrivateKeyBody(string release, string set)
        {
            PrivateKeyInfo info = PrivateKeyInfo.GetInstance(Read(release, set, "priv.der"));
            if (release == Asn1KeyRelease)
                return info.PrivateKey.GetOctets();
            return Asn1OctetString.GetInstance(info.ParsePrivateKey()).GetOctets();
        }

        /// <summary>The parameter set's identifier, the first four bytes of the public key.</summary>
        private static int ReadOid(string release, string set) =>
            (int)Pack.BE_To_UInt32(ReadPublicKeyBody(release, set), 0);

        /// <summary>
        /// The public key's bytes in the X.509 encoding: identifier || root || public seed, which 1.84 wraps in an
        /// OCTET STRING.
        /// </summary>
        private static byte[] ReadPublicKeyBody(string release, string set)
        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.GetInstance(Read(release, set, "pub.der"));
            byte[] body = info.PublicKey.GetOctets();
            return release == Asn1KeyRelease ? Asn1OctetString.GetInstance(body).GetOctets() : body;
        }

        /// <summary>
        /// The public key under its registered parameter set, or that set as a key of the release that wrote it
        /// carries it.
        /// </summary>
        private static AsymmetricKeyParameter ReadPublicKey(string release, string set, bool legacy)
        {
            byte[] body = ReadPublicKeyBody(release, set);
            int oid = (int)Pack.BE_To_UInt32(body, 0);
            if (IsMT(set))
            {
                XmssMTParameters parameters = XmssMTParameters.LookupByOid(oid).WithLegacy(legacy);
                int n = parameters.TreeDigestSize;
                Assert.AreEqual(4 + 2 * n, body.Length);
                return new XmssMTPublicKeyParameters.Builder(parameters).WithRoot(Arrays.CopyOfRange(body, 4, 4 + n))
                    .WithPublicSeed(Arrays.CopyOfRange(body, 4 + n, 4 + 2 * n)).Build();
            }
            else
            {
                XmssParameters parameters = XmssParameters.LookupByOid(oid).WithLegacy(legacy);
                int n = parameters.TreeDigestSize;
                Assert.AreEqual(4 + 2 * n, body.Length);
                return new XmssPublicKeyParameters.Builder(parameters).WithRoot(Arrays.CopyOfRange(body, 4, 4 + n))
                    .WithPublicSeed(Arrays.CopyOfRange(body, 4 + n, 4 + 2 * n)).Build();
            }
        }

        private static bool Verify(AsymmetricKeyParameter pub, byte[] sig)
        {
            if (pub is XmssMTPublicKeyParameters)
            {
                XmssMTSigner mtSigner = new XmssMTSigner();
                mtSigner.Init(false, pub);
                return XmssHarnessTests.Verify(mtSigner, Message, sig);
            }
            XmssSigner signer = new XmssSigner();
            signer.Init(false, pub);
            return XmssHarnessTests.Verify(signer, Message, sig);
        }

        private static byte[] Sign(AsymmetricKeyParameter priv)
        {
            if (priv is XmssMTPrivateKeyParameters)
            {
                XmssMTSigner mtSigner = new XmssMTSigner();
                mtSigner.Init(true, priv);
                return XmssHarnessTests.Sign(mtSigner, Message);
            }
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
