namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    internal static class FastFourierTransform
    {
        /**
         * The scratch of one <see cref="Fft"/> and <see cref="FastFourierTransformGetError"/> pair, carved from the
         * caller's <see cref="HqcArena"/>, which wipes it, and sized by the parameter set's FFT exponent. The
         * recursion's shape depends only on public values (that exponent, the coefficient count delta + 1 and the FFT
         * basis), so each recursion level has one frame: <see cref="ComputeFftRec"/> runs its u-branch to completion
         * before its v-branch, and every entry a call reads from a frame was written earlier in the same call (only
         * the prefix a level uses is), so sibling calls at the same level can share it. Most of these slots hold
         * values derived from the secret error locator.
         */
        internal sealed class Workspace
        {
            internal readonly struct RadixFrame
            {
                internal readonly ArenaSlice<int> Q, R, Q0, Q1, R0, R1;

                internal RadixFrame(HqcArena arena, int fft)
                {
                    int fftSize = 1 << (fft - 2);
                    Q = arena.Ints(2 * fftSize + 1);
                    R = arena.Ints(2 * fftSize + 1);
                    Q0 = arena.Ints(fftSize);
                    Q1 = arena.Ints(fftSize);
                    R0 = arena.Ints(fftSize);
                    R1 = arena.Ints(fftSize);
                }
            }

            internal readonly struct RecFrame
            {
                internal readonly ArenaSlice<int> Fx0, Fx1, GammaSet, DeltaSet, GammaSumSet, USet, VSet, TempSet;

                internal RecFrame(HqcArena arena, int fft, int m)
                {
                    int fftSize = 1 << (fft - 2);
                    int mSize = 1 << (m - 2);
                    Fx0 = arena.Ints(fftSize);
                    Fx1 = arena.Ints(fftSize);
                    GammaSet = arena.Ints(m - 2);
                    DeltaSet = arena.Ints(m - 2);
                    GammaSumSet = arena.Ints(mSize);
                    USet = arena.Ints(mSize);
                    VSet = arena.Ints(mSize);
                    TempSet = arena.Ints(m - fft + 1);
                }
            }

            // Fft
            internal readonly ArenaSlice<int> F0, F1, Deltas, U, V, Betas, BetaSum;

            // FastFourierTransformGetError
            internal readonly ArenaSlice<int> ErrorGammaSet, ErrorGammaSumSet;

            // ComputeRadixBig, indexed by mf; it is only reached for mf > 4
            internal readonly RadixFrame[] Radix;

            // ComputeFftRec, indexed by noCoeffsPlus (1 to fft - 1)
            internal readonly RecFrame[] Rec;

            internal Workspace(HqcArena arena, int fft)
            {
                int m = HqcParameters.PARAM_M;
                int mSize = 1 << (m - 1);

                F0 = arena.Ints(1 << fft);
                F1 = arena.Ints(1 << fft);
                Deltas = arena.Ints(m - 1);
                U = arena.Ints(mSize);
                V = arena.Ints(mSize);
                Betas = arena.Ints(m - 1);
                BetaSum = arena.Ints(mSize);

                ErrorGammaSet = arena.Ints(m - 1);
                ErrorGammaSumSet = arena.Ints(mSize);

                Radix = new RadixFrame[fft + 1];
                for (int mf = 5; mf <= fft; ++mf)
                {
                    Radix[mf] = new RadixFrame(arena, fft);
                }

                Rec = new RecFrame[fft];
                for (int noCoeffsPlus = 1; noCoeffsPlus < fft; ++noCoeffsPlus)
                {
                    Rec[noCoeffsPlus] = new RecFrame(arena, fft, m);
                }
            }
        }

        internal static void Fft(ArenaSlice<int> output, ArenaSlice<int> elements, int noCoefs, int fft, Workspace ws)
        {
            int m = HqcParameters.PARAM_M;

            ArenaSlice<int> f0 = ws.F0;
            ArenaSlice<int> f1 = ws.F1;
            ArenaSlice<int> deltas = ws.Deltas;
            ArenaSlice<int> u = ws.U;
            ArenaSlice<int> v = ws.V;

            // Step 1: Compute betas
            ArenaSlice<int> betas = ws.Betas;
            ArenaSlice<int> betaSum = ws.BetaSum;

            ComputeFftBetas(betas, m);
            ComputeSubsetSum(betaSum, betas, m - 1);

            // Step 2: Compute radix
            ComputeRadix(f0, f1, elements, fft, fft, ws);

            // Step 3: Compute deltas
            for (int i = 0; i < m - 1; i++)
            {
                int beta_i = betas[i];
                deltas[i] = GF.Sqr(beta_i) ^ beta_i;
            }

            // Step 5:
            ComputeFftRec(u, f0, (noCoefs + 1) / 2, m - 1, fft - 1, deltas, fft, m, ws);
            ComputeFftRec(v, f1, noCoefs / 2, m - 1, fft - 1, deltas, fft, m, ws);

            // Step 6.7
            int k = 1 << (m - 1);

            ArenaSlice<int>.Copy(v, 0, output, k, k);

            output[0] = u[0];
            output[k] ^= u[0];

            for (int i = 1; i < k; i++)
            {
                int ti = u[i] ^ GF.Mul(betaSum[i], v[i]);
                output[i] = ti;
                output[k + i] ^= ti;
            }
        }

        internal static void ComputeFftBetas(ArenaSlice<int> betas, int m)
        {
            for (int i = 0; i < m - 1; i++)
            {
                betas[i] = 1 << (m - 1 - i);
            }
        }

        internal static void ComputeSubsetSum(ArenaSlice<int> subsetSum, ArenaSlice<int> set, int size)
        {
            subsetSum[0] = 0;

            for (int i = 0; i < size; i++)
            {
                for (int j = 0; j < (1 << i); j++)
                {
                    subsetSum[(1 << i) + j] = set[i] ^ subsetSum[j];
                }
            }
        }

        internal static void ComputeRadix(ArenaSlice<int> f0, ArenaSlice<int> f1, ArenaSlice<int> f, int mf, int fft,
            Workspace ws)
        {
            switch (mf)
            {
            case 4:
            {
                f0[4] = f[8] ^ f[12];
                f0[6] = f[12] ^ f[14];
                f0[7] = f[14] ^ f[15];
                f1[5] = f[11] ^ f[13];
                f1[6] = f[13] ^ f[14];
                f1[7] = f[15];
                f0[5] = f[10] ^ f[12] ^ f1[5];
                f1[4] = f[9] ^ f[13] ^ f0[5];

                f0[0] = f[0];
                f1[3] = f[7] ^ f[11] ^ f[15];
                f0[3] = f[6] ^ f[10] ^ f[14] ^ f1[3];
                f0[2] = f[4] ^ f0[4] ^ f0[3] ^ f1[3];
                f1[1] = f[3] ^ f[5] ^ f[9] ^ f[13] ^ f1[3];
                f1[2] = f[3] ^ f1[1] ^ f0[3];
                f0[1] = f[2] ^ f0[2] ^ f1[1];
                f1[0] = f[1] ^ f0[1];
                break;
            }
            case 3:
            {
                f0[0] = f[0];
                f0[2] = f[4] ^ f[6];
                f0[3] = f[6] ^ f[7];
                f1[1] = f[3] ^ f[5] ^ f[7];
                f1[2] = f[5] ^ f[6];
                f1[3] = f[7];
                f0[1] = f[2] ^ f0[2] ^ f1[1];
                f1[0] = f[1] ^ f0[1];
                break;
            }
            case 2:
            {
                f0[0] = f[0];
                f0[1] = f[2] ^ f[3];
                f1[0] = f[1] ^ f0[1];
                f1[1] = f[3];
                break;
            }
            case 1:
            {
                f0[0] = f[0];
                f1[0] = f[1];
                break;
            }
            default:
            {
                ComputeRadixBig(f0, f1, f, mf, fft, ws);
                break;
            }
            }
        }

        internal static void ComputeRadixBig(ArenaSlice<int> f0, ArenaSlice<int> f1, ArenaSlice<int> f, int mf, int fft,
            Workspace ws)
        {
            int n = 1 << (mf - 2);

            var frame = ws.Radix[mf];
            ArenaSlice<int> Q = frame.Q;
            ArenaSlice<int> R = frame.R;

            ArenaSlice<int> Q0 = frame.Q0;
            ArenaSlice<int> Q1 = frame.Q1;
            ArenaSlice<int> R0 = frame.R0;
            ArenaSlice<int> R1 = frame.R1;

            ArenaSlice<int>.Copy(f, 3 * n, Q, 0, n);
            ArenaSlice<int>.Copy(f, 3 * n, Q, n, n);
            ArenaSlice<int>.Copy(f, 0, R, 0, 2 * n);

            for (int i = 0; i < n; ++i)
            {
                int qi = Q[i] ^ f[2 * n + i];
                Q[i] = qi;
                R[n + i] ^= qi;
            }

            ComputeRadix(Q0, Q1, Q, mf - 1, fft, ws);
            ComputeRadix(R0, R1, R, mf - 1, fft, ws);

            ArenaSlice<int>.Copy(R0, 0, f0, 0, n);
            ArenaSlice<int>.Copy(Q0, 0, f0, n, n);
            ArenaSlice<int>.Copy(R1, 0, f1, 0, n);
            ArenaSlice<int>.Copy(Q1, 0, f1, n, n);
        }

        internal static void ComputeFftRec(ArenaSlice<int> output, ArenaSlice<int> func, int noCoeffs, int noOfBetas,
            int noCoeffsPlus, ArenaSlice<int> betaSet, int fft, int m, Workspace ws)
        {
            var frame = ws.Rec[noCoeffsPlus];
            ArenaSlice<int> fx0 = frame.Fx0;
            ArenaSlice<int> fx1 = frame.Fx1;
            ArenaSlice<int> gammaSet = frame.GammaSet;
            ArenaSlice<int> deltaSet = frame.DeltaSet;
            ArenaSlice<int> gammaSumSet = frame.GammaSumSet;
            ArenaSlice<int> uSet = frame.USet;
            ArenaSlice<int> vSet = frame.VSet;
            ArenaSlice<int> tempSet = frame.TempSet;

            if (noCoeffsPlus == 1)
            {
                for (int i = 0; i < noOfBetas; i++)
                {
                    tempSet[i] = GF.Mul(betaSet[i], func[1]);
                }

                output[0] = func[0];
                int x = 1;
                for (int j = 0; j < noOfBetas; j++)
                {
                    for (int t = 0; t < x; t++)
                    {
                        output[x + t] = output[t] ^ tempSet[j];
                    }
                    x <<= 1;
                }
                return;
            }

            int betaM = betaSet[noOfBetas - 1];
            if (betaM != 1)
            {
                int betaMPow = 1;
                int x = 1 << noCoeffsPlus;
                for (int i = 1; i < x; i++)
                {
                    betaMPow = GF.Mul(betaMPow, betaM);
                    func[i] = GF.Mul(betaMPow, func[i]);
                }
            }

            ComputeRadix(fx0, fx1, func, noCoeffsPlus, fft, ws);

            // TODO betaSet derives only from the FFT basis (public, fixed by m and fft), so the gamma, delta and
            // gamma-sum sets of every recursion level could be precomputed once into static tables.
            int betaMInv = GF.Inv(betaM);
            for (int i = 0; i < noOfBetas - 1; i++)
            {
                int gamma_i = GF.Mul(betaSet[i], betaMInv);
                gammaSet[i] = gamma_i;
                deltaSet[i] = GF.Sqr(gamma_i) ^ gamma_i;
            }

            ComputeSubsetSum(gammaSumSet, gammaSet, noOfBetas - 1);

            ComputeFftRec(uSet, fx0, (noCoeffs + 1) / 2, noOfBetas - 1, noCoeffsPlus - 1, deltaSet, fft, m, ws);

            int k = 1 << ((noOfBetas - 1) & 0xF);
            if (noCoeffs <= 3)
            {
                output[0] = uSet[0];
                output[k] = uSet[0] ^ fx1[0];
                for (int i = 1; i < k; i++)
                {
                    int ti = uSet[i] ^ GF.Mul(gammaSumSet[i], fx1[0]);
                    output[i] = ti;
                    output[k + i] = ti ^ fx1[0];
                }
            }
            else
            {
                ComputeFftRec(vSet, fx1, noCoeffs / 2, noOfBetas - 1, noCoeffsPlus - 1, deltaSet, fft, m, ws);

                ArenaSlice<int>.Copy(vSet, 0, output, k, k);

                int t0 = uSet[0];
                output[0] = t0;
                output[k] ^= t0;

                for (int i = 1; i < k; i++)
                {
                    int ti = uSet[i] ^ GF.Mul(gammaSumSet[i], vSet[i]);
                    output[i] = ti;
                    output[k + i] ^= ti;
                }
            }
        }

        internal static void FastFourierTransformGetError(ArenaSlice<byte> errorSet, ArenaSlice<int> input, int mSize,
            int[] logArrays, Workspace ws)
        {
            int m = HqcParameters.PARAM_M;
            int gfMulOrder = HqcParameters.GF_MUL_ORDER;

            ArenaSlice<int> gammaSet = ws.ErrorGammaSet;
            ArenaSlice<int> gammaSumSet = ws.ErrorGammaSumSet;

            ComputeFftBetas(gammaSet, m);
            ComputeSubsetSum(gammaSumSet, gammaSet, m - 1);

            errorSet[0] ^= (byte)(1 ^ Utils.ToUnsigned16Bits(-input[0] >> 15));
            errorSet[0] ^= (byte)(1 ^ Utils.ToUnsigned16Bits(-input[mSize] >> 15));

            // input[i] is a field element (0 to 255) and is zero exactly at a root of the error locator polynomial, so
            // -input[i] >> 15 is -1 for a non-root and 0 for a root. Its low bit is taken with a mask rather than with
            // Math.Abs, which tests the sign of its argument and so may branch on this secret-derived value.
            for (int i = 1; i < mSize; i++)
            {
                int tmp = gfMulOrder - logArrays[gammaSumSet[i]];
                errorSet[tmp] ^= (byte)(1 ^ ((-input[i] >> 15) & 1));

                tmp = gfMulOrder - logArrays[gammaSumSet[i] ^ 1];
                errorSet[tmp] ^= (byte)(1 ^ ((-input[mSize + i] >> 15) & 1));
            }
        }
    }
}
