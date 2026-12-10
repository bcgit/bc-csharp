using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// Once an encryption has used a key and nonce, a second message on the same instance without a new Init would
    /// be encrypted under the same nonce (for the CTR based modes, the same keystream). CCM, KCCM, EAX and OCB now
    /// refuse that, as GcmBlockCipher and ChaCha20Poly1305 already did; decryption stays reusable.
    /// </summary>
    [TestFixture]
    public class AeadEncryptionReuseTest
    {
        private static readonly SecureRandom Random = new SecureRandom();

        public sealed class Case
        {
            internal readonly string Name;
            internal readonly Func<IAeadCipher> Create;
            internal readonly int KeySize, NonceSize;
            internal readonly bool Streaming;
            // granularity of the associated data and message lengths the mode accepts (KCCM: whole blocks only)
            internal readonly int Unit;

            internal Case(string name, Func<IAeadCipher> create, int keySize, int nonceSize, bool streaming,
                int unit = 1)
            {
                Name = name;
                Create = create;
                KeySize = keySize;
                NonceSize = nonceSize;
                Streaming = streaming;
                Unit = unit;
            }

            // n rounded up to a length the mode accepts
            internal int Size(int n) => (n + Unit - 1) / Unit * Unit;

            public override string ToString() => Name;
        }

        private static IEnumerable<Case> Cases()
        {
            yield return new Case("CCM", () => new CcmBlockCipher(AesUtilities.CreateEngine()), 16, 12, false);
            yield return new Case("KCCM", () => new KCcmBlockCipher(new Dstu7624Engine(128)), 16, 16, false, 16);
            yield return new Case("EAX", () => new EaxBlockCipher(AesUtilities.CreateEngine()), 16, 12, true);
            yield return new Case("OCB",
                () => new OcbBlockCipher(AesUtilities.CreateEngine(), AesUtilities.CreateEngine()), 16, 12, true);
        }

        private static IEnumerable<Case> StreamingCases()
        {
            foreach (Case c in Cases())
            {
                if (c.Streaming)
                    yield return c;
            }
        }

        [TestCaseSource(nameof(Cases))]
        public void SecondEncryptionWithoutInitIsRefused(Case c)
        {
            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, RandomBytes(c.KeySize), RandomBytes(c.NonceSize)));

            Encrypt(cipher, RandomBytes(32));

            var e = Assert.Throws<InvalidOperationException>(() => Encrypt(cipher, RandomBytes(32)), c.Name);
            StringAssert.Contains("cannot be reused for encryption", e.Message, c.Name);

            // and still refused after Reset(), which does not choose a new nonce
            cipher.Reset();
            Assert.Throws<InvalidOperationException>(() => Encrypt(cipher, RandomBytes(32)), c.Name);
        }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        [TestCaseSource(nameof(Cases))]
        public void SecondEncryptionWithoutInitIsRefused_Span(Case c)
        {
            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, RandomBytes(c.KeySize), RandomBytes(c.NonceSize)));

            byte[] input = RandomBytes(32);
            byte[] output = new byte[cipher.GetOutputSize(input.Length)];
            int len = cipher.ProcessBytes(input.AsSpan(), output.AsSpan());
            cipher.DoFinal(output.AsSpan(len));

            Assert.Throws<InvalidOperationException>(() =>
            {
                byte[] output2 = new byte[cipher.GetOutputSize(input.Length)];
                int len2 = cipher.ProcessBytes(input.AsSpan(), output2.AsSpan());
                cipher.DoFinal(output2.AsSpan(len2));
            }, c.Name);
        }
#endif

        [Test]
        public void CcmSecondProcessPacketIsRefused()
        {
            var cipher = new CcmBlockCipher(AesUtilities.CreateEngine());
            cipher.Init(true, new AeadParameters(new KeyParameter(RandomBytes(16)), 128, RandomBytes(12)));

            cipher.ProcessPacket(RandomBytes(32), 0, 32);

            Assert.Throws<InvalidOperationException>(() => cipher.ProcessPacket(RandomBytes(32), 0, 32));
        }

        [TestCaseSource(nameof(Cases))]
        public void InitWithNewNonceAllowsEncryption(Case c)
        {
            byte[] key = RandomBytes(c.KeySize);
            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, key, RandomBytes(c.NonceSize)));
            Encrypt(cipher, RandomBytes(32));

            byte[] nonce = RandomBytes(c.NonceSize), message = RandomBytes(32);
            cipher.Init(true, Parameters(c, key, nonce));
            byte[] ciphertext = Encrypt(cipher, message);

            IAeadCipher decryptor = c.Create();
            decryptor.Init(false, Parameters(c, key, nonce));
            Assert.IsTrue(Arrays.AreEqual(message, Decrypt(decryptor, ciphertext)), c.Name);
        }

        [TestCaseSource(nameof(Cases))]
        public void ResetBeforeAnyDataMatchesFreshInit(Case c)
        {
            byte[] key = RandomBytes(c.KeySize), nonce = RandomBytes(c.NonceSize);
            byte[] initialAad = RandomBytes(c.Size(20)), aad = RandomBytes(c.Size(24));
            byte[] message = RandomBytes(c.Size(40));
            byte[] expected = EncryptFresh(c, key, nonce, initialAad, aad, message);

            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, key, nonce, initialAad));
            cipher.Reset();

            cipher.ProcessAadBytes(aad, 0, aad.Length);
            Assert.IsTrue(Arrays.AreEqual(expected, Encrypt(cipher, message)), c.Name);
        }

        [TestCaseSource(nameof(Cases))]
        public void ResetAfterAssociatedDataOnlyMatchesFreshInit(Case c)
        {
            byte[] key = RandomBytes(c.KeySize), nonce = RandomBytes(c.NonceSize);
            byte[] initialAad = RandomBytes(c.Size(20)), aad = RandomBytes(c.Size(24));
            byte[] message = RandomBytes(c.Size(40));
            byte[] expected = EncryptFresh(c, key, nonce, initialAad, aad, message);

            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, key, nonce, initialAad));

            // no message data yet, so nothing has been encrypted under the nonce; Reset() must discard this
            // associated data and process the initial associated data again
            byte[] discarded = RandomBytes(c.Size(36));
            cipher.ProcessAadBytes(discarded, 0, discarded.Length);
            cipher.Reset();

            cipher.ProcessAadBytes(aad, 0, aad.Length);
            Assert.IsTrue(Arrays.AreEqual(expected, Encrypt(cipher, message)), c.Name);
        }

        [TestCaseSource(nameof(Cases))]
        public void EncryptDoFinalRetryAfterShortBufferMatchesSingleCall(Case c)
        {
            byte[] key = RandomBytes(c.KeySize), nonce = RandomBytes(c.NonceSize), message = RandomBytes(c.Size(20));
            byte[] expected = EncryptFresh(c, key, nonce, null, null, message);

            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, key, nonce));
            CheckDoFinalRetry(c, cipher, message, expected);
        }

        [TestCaseSource(nameof(Cases))]
        public void DecryptDoFinalRetryAfterShortBufferMatchesSingleCall(Case c)
        {
            byte[] key = RandomBytes(c.KeySize), nonce = RandomBytes(c.NonceSize), message = RandomBytes(c.Size(20));
            byte[] ciphertext = EncryptFresh(c, key, nonce, null, null, message);

            IAeadCipher cipher = c.Create();
            cipher.Init(false, Parameters(c, key, nonce));
            CheckDoFinalRetry(c, cipher, ciphertext, message);
        }

        [TestCaseSource(nameof(StreamingCases))]
        public void ResetAfterStreamedDataUsesTheNonce(Case c)
        {
            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, RandomBytes(c.KeySize), RandomBytes(c.NonceSize)));

            // a partial message has already produced ciphertext under the nonce
            byte[] output = new byte[64];
            cipher.ProcessBytes(RandomBytes(48), 0, 48, output, 0);
            cipher.Reset();

            Assert.Throws<InvalidOperationException>(() => Encrypt(cipher, RandomBytes(32)), c.Name);
        }

        [TestCaseSource(nameof(Cases))]
        public void DecryptionIsStillReusable(Case c)
        {
            byte[] key = RandomBytes(c.KeySize), nonce = RandomBytes(c.NonceSize), message = RandomBytes(32);

            IAeadCipher encryptor = c.Create();
            encryptor.Init(true, Parameters(c, key, nonce));
            byte[] ciphertext = Encrypt(encryptor, message);

            IAeadCipher decryptor = c.Create();
            decryptor.Init(false, Parameters(c, key, nonce));
            Assert.IsTrue(Arrays.AreEqual(message, Decrypt(decryptor, ciphertext)), c.Name);
            Assert.IsTrue(Arrays.AreEqual(message, Decrypt(decryptor, ciphertext)), c.Name);
        }

        private static void CheckDoFinalRetry(Case c, IAeadCipher cipher, byte[] input, byte[] expected)
        {
            byte[] output = new byte[cipher.GetOutputSize(input.Length)];
            int len = cipher.ProcessBytes(input, 0, input.Length, output, 0);

            // too short for what DoFinal has to output: it must be refused before anything is written or the
            // cipher state changes, so that a retry with enough room gives the same result as a single call
            int finalSize = cipher.GetOutputSize(0);
            Assert.IsTrue(finalSize > 0, c.Name);
            byte[] shortBuf = new byte[finalSize - 1];
            Assert.Throws<OutputLengthException>(() => cipher.DoFinal(shortBuf, 0), c.Name);
            Assert.IsTrue(Arrays.AreAllZeroes(shortBuf, 0, shortBuf.Length), c.Name);

            len += cipher.DoFinal(output, len);
            Assert.IsTrue(Arrays.AreEqual(expected, Arrays.CopyOf(output, len)), c.Name);
        }

        private static byte[] EncryptFresh(Case c, byte[] key, byte[] nonce, byte[] initialAad, byte[] aad,
            byte[] message)
        {
            IAeadCipher cipher = c.Create();
            cipher.Init(true, Parameters(c, key, nonce, initialAad));
            if (aad != null)
            {
                cipher.ProcessAadBytes(aad, 0, aad.Length);
            }
            return Encrypt(cipher, message);
        }

        private static byte[] Encrypt(IAeadCipher cipher, byte[] input)
        {
            byte[] output = new byte[cipher.GetOutputSize(input.Length)];
            int len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            len += cipher.DoFinal(output, len);
            return Arrays.CopyOf(output, len);
        }

        private static byte[] Decrypt(IAeadCipher cipher, byte[] input)
        {
            byte[] output = new byte[cipher.GetOutputSize(input.Length)];
            int len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            len += cipher.DoFinal(output, len);
            return Arrays.CopyOf(output, len);
        }

        private static ICipherParameters Parameters(Case c, byte[] key, byte[] nonce) =>
            Parameters(c, key, nonce, null);

        private static ICipherParameters Parameters(Case c, byte[] key, byte[] nonce, byte[] initialAad) =>
            new AeadParameters(new KeyParameter(key), 128, nonce, initialAad);

        private static byte[] RandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            Random.NextBytes(bytes);
            return bytes;
        }
    }
}
