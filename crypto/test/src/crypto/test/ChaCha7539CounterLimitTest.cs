using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// <see cref="ChaCha7539Engine"/> at the end of its 32-bit block counter: RFC 8439 allows counter 0xFFFFFFFF, and
    /// no block may follow it.
    /// </summary>
    /// <remarks>
    /// Reaching the end of the counter from 0 takes 2^32 blocks (256 GiB), so the tests start the counter near the end
    /// through the internal engine state.
    /// </remarks>
    [TestFixture]
    public class ChaCha7539CounterLimitTest
    {
        // Wycheproof chacha20_counter_test.json (C2SP/wycheproof), ChaCha20-IETF group: all-zero key and nonce, so the
        // ciphertext of an all-zero message is the keystream. tcId 35 starts at counter 0xFFFFFFFE (128 bytes); tcId
        // 39 at 0xFFFFFFFF (64 bytes) is its second half. tcIds 40-42 (0xFFFFFFFF, 65+ bytes) must be refused.
        private const string KeystreamFFFFFFFE =
              "032cc123482c31711f94c941af5ab1f4155784332ed5348fe79aec5ead4c06c3"
            + "f13c280d8cc49925e4a6a5922ec80e13a4cdfa840c70a1427a3cb699166991a5";
        private const string KeystreamFFFFFFFF =
              "ace4cd09e294d1912d4ad205d06f95d9c2f2bfcf453e8753f128765b62215f4d"
            + "92c74f2f626c6a640c0b1284d839ec81f1696281dafc3e684593937023b58b1d";

        private static ChaCha7539Engine CreateEngine(uint initialCounter)
        {
            var engine = new ChaCha7539Engine();
            engine.Init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
            engine.engineState[12] = initialCounter;
            return engine;
        }

        private static byte[] ProcessBytes(ChaCha7539Engine engine, int length)
        {
            byte[] output = new byte[length];
            engine.ProcessBytes(new byte[length], 0, length, output, 0);
            return output;
        }

        // An output buffer filled with a non-zero value, to show that a refused call wrote nothing.
        private static byte[] CreateSentinelBuffer(int length)
        {
            byte[] buffer = new byte[length];
            Arrays.Fill(buffer, 0xA5);
            return buffer;
        }

        // A subclass whose GenerateKeyStream doesn't call the base method, so it skips the check there.
        private sealed class NoCheckGenerateKeyStreamEngine
            : ChaCha7539Engine
        {
            protected override void GenerateKeyStream(byte[] output) =>
                ChaChaEngine.ChaChaCore(rounds, engineState, output);
        }

        [Test]
        public void LastCounterBlockIsUsable()
        {
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(ProcessBytes(CreateEngine(0xFFFFFFFFU), 64)));
        }

        [Test]
        public void LastTwoCounterBlocksAreUsable()
        {
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF,
                Hex.ToHexString(ProcessBytes(CreateEngine(0xFFFFFFFEU), 128)));
        }

        [Test]
        public void LastCounterBlockIsUsableByteByByte()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = new byte[64];
            for (int i = 0; i < output.Length; ++i)
            {
                output[i] = engine.ReturnByte(0);
            }
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(output));

            Assert.Throws<InvalidOperationException>(() => engine.ReturnByte(0));
        }

        // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        [Test]
        public void LastCounterBlockIsUsableSpan()
        {
            var engine = CreateEngine(0xFFFFFFFEU);
            byte[] output = new byte[128];
            engine.ProcessBytes(new byte[128], output);
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF, Hex.ToHexString(output));
        }
#endif

        [Test]
        public void BlockPastTheLastIsRefused()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 65));
        }

        [Test]
        public void BlockPastTheLastIsRefusedBeforeAnyOutput()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = CreateSentinelBuffer(65);
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBytes(new byte[65], 0, 65, output, 0));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(65), output));

            // Nothing was consumed, so the whole last block is still available.
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(ProcessBytes(engine, 64)));
        }

        [Test]
        public void BlockPastTheLastIsRefusedBeforeAnyOutputMidBlock()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] head = ProcessBytes(engine, 10);

            // 54 bytes of the last block are left.
            byte[] output = CreateSentinelBuffer(55);
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBytes(new byte[55], 0, 55, output, 0));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(55), output));

            byte[] tail = ProcessBytes(engine, 54);
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(Arrays.Concatenate(head, tail)));
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
        }

        // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        [Test]
        public void BlockPastTheLastIsRefusedBeforeAnyOutputSpan()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = CreateSentinelBuffer(65);
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBytes(new byte[65], output));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(65), output));
        }

        [Test]
        public void LastEightCounterBlocksAreUsableSpan()
        {
            var engine = CreateEngine(0xFFFFFFF8U);
            byte[] output = new byte[512];
            engine.ProcessBytes(new byte[512], output);

            // Whichever SIMD width processed the blocks, the result matches the byte-array path, and the
            // last two blocks are the known keystream.
            Assert.AreEqual(Hex.ToHexString(ProcessBytes(CreateEngine(0xFFFFFFF8U), 512)),
                Hex.ToHexString(output));
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF, Hex.ToHexString(output, 384, 128));

            // The counter has wrapped to 0: a further block would repeat the keystream of counter 0.
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
        }

        [Test]
        public void BlocksPastTheLastAreRefusedSpan()
        {
            var engine = CreateEngine(0xFFFFFFFBU);
            byte[] output = CreateSentinelBuffer(512);
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBytes(new byte[512], output));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(512), output));

            // Nothing was consumed, so the five remaining blocks are still available.
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF,
                Hex.ToHexString(ProcessBytes(engine, 320), 192, 128));
        }

        [Test]
        public void BlockPastTheLastIsRefusedBeforeAnyOutputSpanMidBlock()
        {
            var engine = CreateEngine(0xFFFFFFFEU);
            byte[] head = ProcessBytes(engine, 10);

            // 54 bytes of the first block and the whole last block (118 bytes) are left.
            byte[] output = CreateSentinelBuffer(200);
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBytes(new byte[200], output));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(200), output));

            output = new byte[118];
            engine.ProcessBytes(new byte[118], output);
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF,
                Hex.ToHexString(Arrays.Concatenate(head, output)));
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
        }
#endif

        [Test]
        public void BlockPastTheLastIsRefusedInLaterCalls()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(ProcessBytes(engine, 64)));

            // The counter has wrapped to 0: a further block would repeat the keystream of counter 0.
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
        }

        [Test]
        public void ResetClearsTheExhaustedCounter()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            ProcessBytes(engine, 64);
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));

            engine.Reset();

            var fresh = new ChaCha7539Engine();
            fresh.Init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
            Assert.IsTrue(Arrays.AreEqual(ProcessBytes(fresh, 64), ProcessBytes(engine, 64)));
        }

        [Test]
        public void ProcessBlocksAllowsTheLastCounterBlock()
        {
            var engine = CreateEngine(0xFFFFFFFEU);
            byte[] output = new byte[128];
            // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            int processed = engine.ProcessBlocks(new byte[128], output);
#else
            int processed = engine.ProcessBlocks(new byte[128], 0, 128, output, 0);
#endif
            Assert.AreEqual(128, processed);
            Assert.AreEqual(KeystreamFFFFFFFE + KeystreamFFFFFFFF, Hex.ToHexString(output));

            // Whichever path processed the blocks (scalar or SIMD), the counter is now exhausted.
            Assert.Throws<InvalidOperationException>(() => ProcessBytes(engine, 1));
        }

        [Test]
        public void ProcessBlocksRefusesBlocksPastTheLast()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = new byte[128];
            // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<MaxBytesExceededException>(() => engine.ProcessBlocks(new byte[128], output));
#else
            Assert.Throws<MaxBytesExceededException>(() => engine.ProcessBlocks(new byte[128], 0, 128, output, 0));
#endif
        }

        [Test]
        public void ProcessBlockAllowsTheLastCounterBlockAndRefusesTheNext()
        {
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = new byte[64];
            // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            engine.ProcessBlock(new byte[64], output);
#else
            engine.ProcessBlock(new byte[64], 0, output, 0);
#endif
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(output));

            byte[] next = CreateSentinelBuffer(64);
            // NOTE: .NET Core 3.1 has Span<T>, but is tested against our .NET Standard 2.0 assembly.
//#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<MaxBytesExceededException>(() => engine.ProcessBlock(new byte[64], next));
#else
            Assert.Throws<MaxBytesExceededException>(() => engine.ProcessBlock(new byte[64], 0, next, 0));
#endif
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(64), next));
        }

        [Test]
        public void DoFinalAllowsTheLastCounterBlock()
        {
            var engine = CreateEngine(0xFFFFFFFEU);
            byte[] output = new byte[100];
            engine.DoFinal(new byte[100], 0, 100, output, 0);
            Assert.AreEqual((KeystreamFFFFFFFE + KeystreamFFFFFFFF).Substring(0, 200), Hex.ToHexString(output));
        }

        [Test]
        public void DoFinalRefusesTrailingPartialBlockPastTheLast()
        {
            // The full block fits (counter 0xFFFFFFFF), but the trailing partial block would need one more.
            var engine = CreateEngine(0xFFFFFFFFU);
            byte[] output = CreateSentinelBuffer(65);
            Assert.Throws<MaxBytesExceededException>(() => engine.DoFinal(new byte[65], 0, 65, output, 0));
            Assert.IsTrue(Arrays.AreEqual(CreateSentinelBuffer(65), output));

            // Nothing was consumed, so the whole last block is still available.
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(ProcessBytes(engine, 64)));
        }

        [Test]
        public void AdvanceCounterRefusesEvenIfGenerateKeyStreamIsOverridden()
        {
            var engine = new NoCheckGenerateKeyStreamEngine();
            engine.Init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
            engine.engineState[12] = 0xFFFFFFFFU;

            byte[] output = new byte[64];
            for (int i = 0; i < output.Length; ++i)
            {
                output[i] = engine.ReturnByte(0);
            }
            Assert.AreEqual(KeystreamFFFFFFFF, Hex.ToHexString(output));

            // ReturnByte has no up-front length check, and GenerateKeyStream is overridden, so this is refused by
            // AdvanceCounter alone, before the wrapped (counter 0) keystream is used.
            Assert.Throws<InvalidOperationException>(() => engine.ReturnByte(0));
            Assert.Throws<InvalidOperationException>(() => engine.ReturnByte(0));
        }
    }
}
