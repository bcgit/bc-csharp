using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// The span <see cref="ChaCha7539Engine.ProcessBytes(ReadOnlySpan{byte}, Span{byte})"/> routes block-aligned
    /// data through the multi-block SIMD paths, bypassing the byte-array path's per-byte keyStream loop. Its
    /// output must match the byte-array path exactly, across the dispatch boundaries at 64, 128 and 512 bytes,
    /// for non-block-aligned tails, and when a call continues from mid-block.
    /// </summary>
    [TestFixture]
    public class ChaCha7539SpanPathTest
    {
        [Test]
        public void SpanMatchesByteArrayPath()
        {
            foreach (int length in new[] { 1, 63, 64, 65, 127, 128, 129, 511, 512, 513, 640, 1024, 1025 })
            {
                CheckSequenceMatches(length, 512);
            }
        }

        [Test]
        public void SpanMatchesByteArrayPathVariedLengths()
        {
            var lengths = new int[100];
            for (int i = 0; i < lengths.Length; i++)
            {
                lengths[i] = (i * 37) % 2047 + 1;
            }
            CheckSequenceMatches(lengths);
        }

        [Test]
        public void SpanMatchesByteArrayPathFromMidBlock()
        {
            // A partial write leaves the engine mid-block; the next (larger) call must still agree with the
            // byte-array path, whether or not it can use the fast path.
            CheckSequenceMatches(4, 512);
            CheckSequenceMatches(100, 700);
        }

        [Test]
        public void SpanMatchesByteArrayPathInPlace()
        {
            var key = new byte[32];
            var nonce = new byte[12];

            var input = new byte[1025];
            for (int i = 0; i < input.Length; i++)
            {
                input[i] = (byte)i;
            }

            var plaintext = (byte[])input.Clone();

            var engine = new ChaCha7539Engine();
            engine.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
            engine.ProcessBytes(input.AsSpan(), input.AsSpan());

            var reference = new byte[1025];
            var referenceEngine = new ChaCha7539Engine();
            referenceEngine.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
            referenceEngine.ProcessBytes(plaintext, 0, plaintext.Length, reference, 0);

            Assert.IsTrue(Arrays.AreEqual(reference, input), "in-place output");
        }

        private static void CheckSequenceMatches(params int[] lengths)
        {
            var key = new byte[32];
            var nonce = new byte[12];
            for (int i = 0; i < key.Length; i++)
            {
                key[i] = (byte)i;
            }
            for (int i = 0; i < nonce.Length; i++)
            {
                nonce[i] = (byte)(i + 100);
            }

            var arrayEngine = new ChaCha7539Engine();
            arrayEngine.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));

            var spanEngine = new ChaCha7539Engine();
            spanEngine.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));

            foreach (int length in lengths)
            {
                var input = new byte[length];
                for (int i = 0; i < input.Length; i++)
                {
                    input[i] = (byte)(i * 7);
                }

                var arrayOutput = new byte[length];
                arrayEngine.ProcessBytes(input, 0, length, arrayOutput, 0);

                var spanOutput = new byte[length];
                spanEngine.ProcessBytes(input.AsSpan(), spanOutput);

                Assert.IsTrue(Arrays.AreEqual(arrayOutput, spanOutput), "length " + length);
            }
        }
    }
}
#endif
