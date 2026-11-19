using System;
using System.Collections.Generic;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Pqc.Crypto.Hqc;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Pqc.Crypto.Tests
{
    /**
     * HQC's Reed-Solomon code against the reference implementation's kats/rs vectors (v5.1.0), which place symbol
     * errors deliberately, up to the correction capacity and beyond. The KEM known-answer tests cannot do that: they
     * decapsulate honest ciphertexts, which leave the Reed-Solomon decoder at most the few symbol errors decryption
     * happens to produce (more than it can correct only with the negligible decryption failure rate), and how a
     * tampered ciphertext's symbol errors are corrected cannot be observed through the KEM, since it is rejected.
     * <p>
     * Encoding is checked for every sample, and decoding against the expected message for the scenarios within the
     * correction capacity. Beyond the capacity the specification's RS.Decode returns a deterministic best-effort
     * message, found by evaluating the error locator at the message positions; this implementation finds its roots
     * with an FFT over all positions instead and may return a different message there. That cannot be seen through
     * HQC-KEM.Decaps, whose re-encryption check fails either way, so for those scenarios decoding only has to complete.
     * </p>
     */
    [TestFixture]
    public class HqcReedSolomonTest
    {
        private static readonly Dictionary<string, HqcParameters> Parameters = new Dictionary<string, HqcParameters>()
        {
            { "hqc-1/rs.tv", HqcParameters.hqc128 },
            { "hqc-3/rs.tv", HqcParameters.hqc192 },
            { "hqc-5/rs.tv", HqcParameters.hqc256 },
        };

        private static readonly IEnumerable<string> TestVectorFiles = Parameters.Keys;

        private static readonly HashSet<string> WithinCapacity = new HashSet<string>()
        {
            "clean_codeword_no_errors",
            "message_part_errors_only",
            "exactly_t1_errors_message_part_only",
            "parity_part_errors_only",
            "message_and_parity_errors_mixed",
            "exactly_t1_errors_any_position",
        };

        private static readonly HashSet<string> BeyondCapacity = new HashSet<string>()
        {
            "exceeds_t1_errors_any_position",
            "full_codeword_corruption",
        };

        [TestCaseSource(nameof(TestVectorFiles))]
        [Parallelizable(ParallelScope.All)]
        public void Vectors(string testVectorFile)
        {
            var engine = Parameters[testVectorFile].Engine;
            var samplesPerScenario = new Dictionary<string, int>();

            foreach (var sample in ReadSamples(testVectorFile))
            {
                string scenario = sample.Scenario;
                Assert.True(WithinCapacity.Contains(scenario) || BeyondCapacity.Contains(scenario),
                    testVectorFile + ": unknown scenario " + scenario);

                samplesPerScenario.TryGetValue(scenario, out int count);
                samplesPerScenario[scenario] = count + 1;

                string label = testVectorFile + " " + scenario + " #" + (count + 1);
                byte[] message = sample.Values["message"];
                byte[] codeword = sample.Values["codeword"];
                byte[] corrupted = sample.Values["corrupted"];

                byte[] encoded = new byte[codeword.Length];
                engine.ReedSolomonEncode(encoded, message);
                Assert.True(Arrays.AreEqual(codeword, encoded), label + ": encode");

                byte[] corruptedCopy = Arrays.Clone(corrupted);
                byte[] decoded = new byte[message.Length];
                engine.ReedSolomonDecode(decoded, corrupted);
                Assert.True(Arrays.AreEqual(corruptedCopy, corrupted), label + ": decode modified its input");

                if (WithinCapacity.Contains(scenario))
                {
                    Assert.True(Arrays.AreEqual(sample.Values["decoded"], decoded), label + ": decode");
                }
            }

            // every scenario of the file was present, with its 100 samples
            Assert.AreEqual(WithinCapacity.Count + BeyondCapacity.Count, samplesPerScenario.Count,
                testVectorFile + ": scenarios");
            foreach (var entry in samplesPerScenario)
            {
                Assert.AreEqual(100, entry.Value, testVectorFile + ": samples in " + entry.Key);
            }
        }

        private sealed class Sample
        {
            internal readonly string Scenario;
            internal readonly Dictionary<string, byte[]> Values = new Dictionary<string, byte[]>();

            internal Sample(string scenario)
            {
                Scenario = scenario;
            }
        }

        // Each sample is a block of "name = hex bytes" lines ended by "---" or by the end of its scenario; comment
        // lines carry the scenario boundaries ("# ===== BEGIN SCENARIO: name (count=100) =====") and sample numbers.
        private static IEnumerable<Sample> ReadSamples(string testVectorFile)
        {
            const string BeginScenario = "# ===== BEGIN SCENARIO: ";

            using (var src = new StreamReader(SimpleTest.FindTestResource("pqc/crypto/hqc", testVectorFile)))
            {
                string scenario = null;
                Sample sample = null;

                string line;
                while ((line = src.ReadLine()) != null)
                {
                    line = line.Trim();

                    if (line.StartsWith(BeginScenario, StringComparison.Ordinal))
                    {
                        string rest = line.Substring(BeginScenario.Length);
                        scenario = rest.Substring(0, rest.IndexOf(' '));
                        continue;
                    }

                    if (line == "---" || line.StartsWith("# ===== END SCENARIO", StringComparison.Ordinal))
                    {
                        if (sample != null)
                        {
                            yield return sample;
                        }

                        sample = null;
                        continue;
                    }

                    if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    int eq = line.IndexOf('=');
                    Assert.True(eq > 0, testVectorFile + ": malformed line '" + line + "'");
                    Assert.NotNull(scenario, testVectorFile + ": sample outside a scenario");

                    if (sample == null)
                    {
                        sample = new Sample(scenario);
                    }

                    string name = line.Substring(0, eq).Trim();
                    string hex = line.Substring(eq + 1).Replace(" ", "");
                    sample.Values[name] = Hex.Decode(hex);
                }

                if (sample != null)
                {
                    yield return sample;
                }
            }
        }
    }
}
