using System;
using System.Collections.Generic;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Bcpg.Sig;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp.Tests
{
    /// <summary>
    /// Regression test: merging certificates must not let an invalid copy of a signature displace the genuine one.
    /// </summary>
    /// <remarks>
    /// <see cref="PgpPublicKeyRing.Join(PgpPublicKeyRing, PgpPublicKeyRing)"/> treated two signatures as copies of one
    /// another when their signature values matched, and kept the copy it already held. A copy of a genuine revocation
    /// with its signature type and hashed creation time rewritten and the signature value left as it was no longer
    /// verifies, but matched - so once it had been merged, the genuine revocation arriving later, or after it in the
    /// same update, was discarded as its duplicate and the key, subkey or user ID stayed usable. Two copies of one
    /// signature may only differ in their unhashed area, which is what the merge now requires.
    /// <para>
    /// Two further merge defects are covered on the way: the merge added to the first ring's own user ID signature
    /// lists, so joining changed the ring passed in, and merging two copies of a version 4 signature whose value is
    /// a native encoding (Ed25519) rather than MPIs lost that value, leaving a ring that could not be encoded.
    /// </para>
    /// </remarks>
    [TestFixture]
    public class PgpSignatureMergeTest
    {
        private static readonly string UserID = "Alice <alice@example.com>";

        private const int KEY = 0;
        private const int SUBKEY = 1;
        private const int USER_ID_TARGET = 2;

        [Test]
        public void Basic()
        {
            int[] versions = new int[]{ PublicKeyPacket.Version4, PublicKeyPacket.Version6 };
            int[] targets = new int[]{ KEY, SUBKEY, USER_ID_TARGET };

            for (int i = 0; i != versions.Length; i++)
            {
                for (int j = 0; j != targets.Length; j++)
                {
                    RevocationSurvivesRelabelledCopy(versions[i], targets[j]);
                }
                SameSignatureIsStillMerged(versions[i]);
            }
        }

        private void RevocationSurvivesRelabelledCopy(int version, int target)
        {
            string label = "v" + version + " " + new string[]{ "key", "subkey", "user ID" }[target] + " revocation";

            PgpSecretKeyRing key = GenerateKey(version);
            PgpPublicKeyRing trusted = key.ToCertificate();
            byte[] trustedEncoding = trusted.GetEncoded();

            PgpSignature genuine = Revocation(key, target);
            PgpSignature relabelled = Relabel(genuine);

            Assert.True(Verifies(trusted, genuine, target), "test setup: " + label + " should verify");
            Assert.True(!Verifies(trusted, relabelled, target),
                "test setup: relabelled " + label + " should not verify");
            Assert.True(PgpSignature.IsSignatureEncodingEqual(genuine, relabelled),
                "test setup: relabelled " + label + " should keep the signature value");

            // control: the genuine revocation first
            PgpPublicKeyRing control = PgpPublicKeyRing.Join(trusted, With(trusted, target, genuine, relabelled));
            Assert.AreEqual(1, Count(control, target, genuine),
                "genuine " + label + " must be stored when it arrives first");
            Assert.True(IsRevoked(control, target), "genuine " + label + " must take effect when it arrives first");

            // the invalid copy in one update, the genuine revocation in the next
            PgpPublicKeyRing twoUpdates = PgpPublicKeyRing.Join(
                PgpPublicKeyRing.Join(trusted, With(trusted, target, relabelled)),
                With(trusted, target, genuine));
            Assert.AreEqual(1, Count(twoUpdates, target, genuine),
                "genuine " + label + " must be stored after a relabelled copy was merged");
            Assert.True(IsRevoked(twoUpdates, target),
                "genuine " + label + " must take effect after a relabelled copy was merged");

            // both in one update, the invalid copy first
            PgpPublicKeyRing oneUpdate = PgpPublicKeyRing.Join(trusted, With(trusted, target, relabelled, genuine));
            Assert.AreEqual(1, Count(oneUpdate, target, genuine),
                "genuine " + label + " must be stored behind a relabelled copy in the same update");
            Assert.True(IsRevoked(oneUpdate, target),
                "genuine " + label + " must take effect behind a relabelled copy in the same update");

            Assert.True(Arrays.AreEqual(trustedEncoding, trusted.GetEncoded()),
                "merging must leave the " + label + " test's original ring unchanged");
        }

        private void SameSignatureIsStillMerged(int version)
        {
            PgpSecretKeyRing key = GenerateKey(version);
            PgpPublicKeyRing trusted = key.ToCertificate();

            PgpSignature genuine = Revocation(key, KEY);
            PgpPublicKeyRing withRevocation = With(trusted, KEY, genuine);

            PgpPublicKeyRing merged = PgpPublicKeyRing.Join(withRevocation, withRevocation);
            Assert.AreEqual(1, Count(merged, KEY, genuine),
                "v" + version + " signature merged with itself must be stored once");
            Assert.AreEqual(SignatureCount(withRevocation.GetPublicKey()), SignatureCount(merged.GetPublicKey()),
                "v" + version + " signature merged with itself must leave the other signatures alone");
        }

        /// <summary>
        /// Generate an Ed25519 primary key carrying the user ID, with an X25519 encryption subkey, created a day ago.
        /// </summary>
        private PgpSecretKeyRing GenerateKey(int version)
        {
            SecureRandom random = new SecureRandom();
            DateTime creationTime = DateTime.UtcNow.AddDays(-1);

            Ed25519KeyPairGenerator edKp = new Ed25519KeyPairGenerator();
            edKp.Init(new Ed25519KeyGenerationParameters(random));
            // TODO[pgp] Prefer PublicKeyAlgorithmTag.Ed25519 once supported
            PgpKeyPair primary = CreateKeyPair(version, PublicKeyAlgorithmTag.EdDsa_Legacy, edKp.GenerateKeyPair(),
                creationTime);

            PgpSignatureSubpacketGenerator hashed = new PgpSignatureSubpacketGenerator();
            hashed.SetSignatureCreationTime(true, creationTime);
            hashed.SetIssuerFingerprint(true, primary.PublicKey);
            hashed.SetKeyFlags(true, KeyFlags.CertifyOther | KeyFlags.SignData);

            PgpKeyRingGenerator gen = new PgpKeyRingGenerator(PgpSignature.PositiveCertification, primary, UserID,
                SymmetricKeyAlgorithmTag.Null, HashAlgorithmTag.Sha1, (byte[])null, true, hashed.Generate(), null, random);

            hashed = new PgpSignatureSubpacketGenerator();
            hashed.SetSignatureCreationTime(true, creationTime);
            hashed.SetIssuerFingerprint(true, primary.PublicKey);
            hashed.SetKeyFlags(true, KeyFlags.EncryptComms | KeyFlags.EncryptStorage);

            X25519KeyPairGenerator xdhKp = new X25519KeyPairGenerator();
            xdhKp.Init(new X25519KeyGenerationParameters(random));
            // TODO[pgp] Prefer PublicKeyAlgorithmTag.X25519 once supported
            PgpKeyPair subKey = CreateKeyPair(version, PublicKeyAlgorithmTag.ECDH, xdhKp.GenerateKeyPair(),
                creationTime).AsSubkey();

            gen.AddSubKey(subKey, hashed.Generate(), null);

            return gen.GenerateSecretKeyRing();
        }

        private PgpKeyPair CreateKeyPair(int version, PublicKeyAlgorithmTag algorithm, AsymmetricCipherKeyPair keyPair,
            DateTime creationTime)
        {
            //return new PgpKeyPair(version, algorithm, keyPair, creationTime);
            return new PgpKeyPair(algorithm, keyPair, creationTime);
        }

        private PgpSignature Revocation(PgpSecretKeyRing key, int target)
        {
            PgpPublicKey primary = key.GetPublicKey();
            PgpPrivateKey privateKey = key.GetSecretKey().ExtractPrivateKey(passPhrase: null);

            PgpSignatureGenerator gen = new PgpSignatureGenerator(primary.Algorithm, HashAlgorithmTag.Sha512, primary);
            gen.InitSign(RevocationType(target), privateKey);

            PgpSignatureSubpacketGenerator subpackets = new PgpSignatureSubpacketGenerator();
            subpackets.SetSignatureCreationTime(true, DateTime.UtcNow);
            subpackets.SetIssuerFingerprint(true, primary);
            subpackets.SetRevocationReason(true,
                target == USER_ID_TARGET ? RevocationReasonTag.UserNoLongerValid : RevocationReasonTag.KeyCompromised,
                "");
            gen.SetHashedSubpackets(subpackets.Generate());

            if (target == KEY)
                return gen.GenerateCertification(primary);

            if (target == SUBKEY)
                return gen.GenerateCertification(primary, Subkey(key.ToCertificate()));

            return gen.GenerateCertification(UserID, primary);
        }

        private static int RevocationType(int target)
        {
            return target == KEY    ? PgpSignature.KeyRevocation
                :  target == SUBKEY ? PgpSignature.SubkeyRevocation
                :                     PgpSignature.CertificationRevocation;
        }

        /// <summary>
        /// Return a copy of the signature with its type changed to the corresponding certification and its hashed
        /// creation time moved on a second, but the signature value, and salt, left as they were.
        /// </summary>
        private PgpSignature Relabel(PgpSignature signature)
        {
            SignaturePacket p = (SignaturePacket)BcpgInputStream.Wrap(
                new MemoryStream(signature.GetEncoded(), writable: false)).ReadPacket();

            int type = p.SignatureType == PgpSignature.KeyRevocation ? PgpSignature.DirectKey
                : p.SignatureType == PgpSignature.SubkeyRevocation ? PgpSignature.SubkeyBinding
                : PgpSignature.PositiveCertification;

            SignatureSubpacket[] hashed = p.GetHashedSubPackets();
            SignatureSubpacket[] relabelled = new SignatureSubpacket[hashed.Length];
            for (int i = 0; i != hashed.Length; i++)
            {
                if (hashed[i].SubpacketType == SignatureSubpacketTag.CreationTime)
                {
                    DateTime time = ((SignatureCreationTime)hashed[i]).GetTime();
                    relabelled[i] = new SignatureCreationTime(true, time.AddSeconds(1));
                }
                else
                {
                    relabelled[i] = hashed[i];
                }
            }

            SignaturePacket copy;
            if (p.GetSignature() == null)
            {
                // native signature encoding (e.g. Ed25519), with the salt for a version 6 signature
                copy = new SignaturePacket(p.Version, type, p.KeyId, p.KeyAlgorithm, p.HashAlgorithm,
                    relabelled, p.GetUnhashedSubPackets(), p.GetFingerprint(), p.GetSignatureBytes(), p.GetSalt());
            }
            else
            {
                copy = new SignaturePacket(p.Version, p.HasNewPacketFormat, type, p.KeyId, p.KeyAlgorithm,
                    p.HashAlgorithm, relabelled, p.GetUnhashedSubPackets(), p.GetFingerprint(), p.GetSignature());
            }

            MemoryStream bOut = new MemoryStream();
            using (BcpgOutputStream pOut = new BcpgOutputStream(bOut))
            {
                copy.Encode(pOut);
            }

            return ((PgpSignatureList)new PgpObjectFactory(bOut.ToArray()).NextPgpObject())[0];
        }

        private bool Verifies(PgpPublicKeyRing ring, PgpSignature signature, int target)
        {
            PgpPublicKey primary = ring.GetPublicKey();
            signature.InitVerify(primary);

            if (target == KEY)
                return signature.VerifyCertification(primary);

            if (target == SUBKEY)
                return signature.VerifyCertification(primary, Subkey(ring));

            return signature.VerifyCertification(UserID, primary);
        }

        private PgpPublicKeyRing With(PgpPublicKeyRing ring, int target, PgpSignature first) =>
            With(ring, target, first, null);

        /// <summary>Return the ring with the given signatures, in order, attached to the target.</summary>
        private PgpPublicKeyRing With(PgpPublicKeyRing ring, int target, PgpSignature first, PgpSignature second)
        {
            PgpPublicKey key = target == SUBKEY ? Subkey(ring) : ring.GetPublicKey();
            PgpSignature[] signatures = second == null ? new PgpSignature[]{ first } : new PgpSignature[]{ first, second };
            for (int i = 0; i != signatures.Length; i++)
            {
                key = target == USER_ID_TARGET
                    ? PgpPublicKey.AddCertification(key, UserID, signatures[i])
                    : PgpPublicKey.AddCertification(key, signatures[i]);
            }
            return PgpPublicKeyRing.InsertPublicKey(ring, key);
        }

        private IEnumerable<PgpSignature> Signatures(PgpPublicKeyRing ring, int target)
        {
            PgpPublicKey key = target == SUBKEY ? Subkey(ring) : ring.GetPublicKey();
            return target == USER_ID_TARGET ? key.GetSignaturesForId(UserID) : key.GetSignatures();
        }

        private int Count(PgpPublicKeyRing ring, int target, PgpSignature signature)
        {
            IEnumerable<PgpSignature> it = Signatures(ring, target);

            byte[] encoding = signature.GetEncoded();
            int count = 0;
            foreach (PgpSignature sig in it)
            {
                if (Arrays.AreEqual(encoding, sig.GetEncoded()))
                {
                    count++;
                }
            }
            return count;
        }

        private int SignatureCount(PgpPublicKey key)
        {
            int count = 0;
            foreach (PgpSignature sig in key.GetSignatures())
            {
                count++;
            }
            return count;
        }

        /// <summary>
        /// Return true if the target carries a revocation that verifies.
        /// </summary>
        private bool IsRevoked(PgpPublicKeyRing ring, int target)
        {
            // re-parse from the wire, as a relying party would
            PgpPublicKeyRing parsed = new PgpPublicKeyRing(ring.GetEncoded());
            int type = RevocationType(target);
            foreach (PgpSignature signature in Signatures(parsed, target))
            {
                if (signature.SignatureType == type && Verifies(parsed, signature, target))
                    return true;
            }
            return false;
        }

        private PgpPublicKey Subkey(PgpPublicKeyRing ring)
        {
            foreach (PgpPublicKey key in ring.GetPublicKeys())
            {
                if (!key.IsMasterKey && key.IsEncryptionKey)
                    return key;
            }
            Assert.Fail("test setup: certificate should carry an encryption subkey");
            return null;
        }
    }
}
