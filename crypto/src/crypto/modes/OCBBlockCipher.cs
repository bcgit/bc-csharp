using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    /// <summary>An implementation of <a href="https://tools.ietf.org/html/rfc7253">RFC 7253 on The OCB
    /// Authenticated-Encryption Algorithm</a>.</summary>
    /// <remarks>
    /// For those still concerned about the original patents around this, please see:
    /// <para>https://mailarchive.ietf.org/arch/msg/cfrg/qLTveWOdTJcLn4HP3ev-vrj05Vg/</para>
    /// Text reproduced below:
    /// <para>
    /// Phillip Rogaway&lt;rogaway@cs.ucdavis.edu&gt; Sat, 27 February 2021 02:46 UTC
    ///
    /// I can confirm that I have abandoned all OCB patents and placed into the public domain all OCB-related IP of
    /// mine. While I have been telling people this for quite some time, I don't think I ever made a proper announcement
    /// to the CFRG or on the OCB webpage. Consider that done.
    /// </para>
    /// </remarks>
    public class OcbBlockCipher
        : IAeadBlockCipher
    {
        private const int BLOCK_SIZE = 16;

        private readonly IBlockCipher hashCipher;
        private readonly IBlockCipher mainCipher;

        /*
         * CONFIGURATION
         */
        private bool forEncryption;
        private int macSize;
        private byte[] initialAssociatedText;

        /*
         * KEY-DEPENDENT
         */
        // NOTE: elements are lazily calculated
        private IList<byte[]> L;
        private byte[] L_Asterisk, L_Dollar;

        /*
         * NONCE-DEPENDENT
         */
        private byte[] KtopInput = null;
        private byte[] Stretch = new byte[24];
        private byte[] OffsetMAIN_0 = new byte[16];

        // Previous (nonce, key) seen on Init(true, ...) - used only to reject nonce reuse for encryption.
        private byte[] lastN = null;
        private byte[] lastKey = null;

        /*
         * PER-ENCRYPTION/DECRYPTION
         */
        private byte[] hashBlock, mainBlock;
        private int hashBlockPos, mainBlockPos;
        private long hashBlockCount, mainBlockCount;
        private byte[] OffsetHASH;
        private byte[] Sum;
        private byte[] OffsetMAIN = new byte[16];
        private byte[] Checksum;

        // NOTE: The MAC value is preserved after doFinal
        private byte[] macBlock;
        // Set once an encryption has used the current key and nonce - a completed DoFinal, or a Reset() after message
        // data has been processed (ciphertext may already have been released) - and cleared only by Init: a second
        // message under them would reuse the nonce, so it is refused, as GcmBlockCipher and ChaCha20Poly1305 do.
        private bool nonceUsed;

        /// <summary>Create a new <see cref="OcbBlockCipher"/>.</summary>
        /// <param name="hashCipher">The hash cipher.</param>
        /// <param name="mainCipher">The main cipher.</param>
        public OcbBlockCipher(IBlockCipher hashCipher, IBlockCipher mainCipher)
        {
            if (hashCipher == null)
                throw new ArgumentNullException("hashCipher");
            if (hashCipher.GetBlockSize() != BLOCK_SIZE)
                throw new ArgumentException("must have a block size of " + BLOCK_SIZE, "hashCipher");
            if (mainCipher == null)
                throw new ArgumentNullException("mainCipher");
            if (mainCipher.GetBlockSize() != BLOCK_SIZE)
                throw new ArgumentException("must have a block size of " + BLOCK_SIZE, "mainCipher");

            if (!hashCipher.AlgorithmName.Equals(mainCipher.AlgorithmName))
                throw new ArgumentException("'hashCipher' and 'mainCipher' must be the same algorithm");

            this.hashCipher = hashCipher;
            this.mainCipher = mainCipher;
        }

        /// <inheritdoc/>
        public virtual string AlgorithmName => mainCipher.AlgorithmName + "/OCB";

        /// <inheritdoc/>
        public virtual IBlockCipher UnderlyingCipher => mainCipher;

        /// <inheritdoc/>
        public virtual void Init(bool forEncryption, ICipherParameters parameters)
        {
            bool oldForEncryption = this.forEncryption;
            this.forEncryption = forEncryption;
            this.macBlock = null;

            KeyParameter keyParameter = null;
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ReadOnlySpan<byte> N;
#else
            byte[] N;
#endif
            if (parameters is AeadParameters aeadParameters)
            {
                int macSizeInBits = aeadParameters.MacSize;
                if (macSizeInBits < 64 || macSizeInBits > 128 || macSizeInBits % 8 != 0)
                    throw new ArgumentException("Invalid value for MAC size: " + macSizeInBits);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                N = aeadParameters.Nonce;
#else
                N = aeadParameters.GetNonce();
#endif
                initialAssociatedText = aeadParameters.GetAssociatedText();
                macSize = macSizeInBits / 8;
                keyParameter = aeadParameters.Key;
            }
            else if (parameters is ParametersWithIV withIV)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                N = withIV.InternalIV;
#else
                N = withIV.GetIV();
#endif
                initialAssociatedText = null;
                macSize = 16;

                if (withIV.Parameters != null)
                {
                    keyParameter = withIV.Parameters as KeyParameter
                        ?? throw new ArgumentException("invalid parameters passed to OCB");
                }
            }
            else
            {
                throw new ArgumentException("invalid parameters passed to OCB");
            }

            this.hashBlock = new byte[16];
            this.mainBlock = new byte[forEncryption ? BLOCK_SIZE : (BLOCK_SIZE + macSize)];

            if (N.Length > 15)
                throw new ArgumentException("IV must be no more than 15 bytes");

            // RFC 7253 sec. 5.1 ("It is crucial that, as one encrypts, one does not repeat a nonce"),
            // and the general AEAD rule of RFC 5116 sec. 2.1, require a distinct nonce per encryption
            // under a given key; reuse collapses OCB's security (offset and keystream reuse, and per
            // RFC 7253 makes forgery trivial). That obligation is the caller's, so this guard enforces
            // it defensively, mirroring GcmBlockCipher. A null key parameter (explicit key re-use) with
            // a repeated nonce is also caught. The check does not apply to a fresh nonce or key, or to Init
            // for decryption; Reset() does not make a used nonce reusable (see nonceUsed).
            if (forEncryption)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                if (lastN != null && N.SequenceEqual(lastN))
#else
                if (lastN != null && Arrays.AreEqual(lastN, N))
#endif
                {
                    if (keyParameter == null)
                        throw new ArgumentException("cannot reuse nonce for OCB encryption");

                    if (lastKey != null && keyParameter.FixedTimeEquals(lastKey))
                        throw new ArgumentException("cannot reuse nonce for OCB encryption");
                }
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            lastN = N.ToArray();
#else
            lastN = N;
#endif
            if (keyParameter != null)
            {
                lastKey = keyParameter.GetKey();
            }

            /*
             * KEY-DEPENDENT INITIALISATION
             */

            if (keyParameter != null)
            {
                // hashCipher always used in forward mode
                hashCipher.Init(true, keyParameter);
                mainCipher.Init(forEncryption, keyParameter);
                KtopInput = null;
            }
            else if (oldForEncryption != forEncryption)
            {
                throw new ArgumentException("cannot change encrypting state without providing key.");
            }

            this.L_Asterisk = new byte[16];
            hashCipher.ProcessBlock(L_Asterisk, 0, L_Asterisk, 0);

            this.L_Dollar = OCB_double(L_Asterisk);

            this.L = new List<byte[]>();
            this.L.Add(OCB_double(L_Dollar));

            /*
             * NONCE-DEPENDENT AND PER-ENCRYPTION/DECRYPTION INITIALISATION
             */

            int bottom = ProcessNonce(N);

            int bits = bottom % 8, bytes = bottom / 8;
            if (bits == 0)
            {
                Array.Copy(Stretch, bytes, OffsetMAIN_0, 0, 16);
            }
            else
            {
                for (int i = 0; i < 16; ++i)
                {
                    uint b1 = Stretch[bytes];
                    uint b2 = Stretch[++bytes];
                    this.OffsetMAIN_0[i] = (byte) ((b1 << bits) | (b2 >> (8 - bits)));
                }
            }

            this.hashBlockPos = 0;
            this.mainBlockPos = 0;

            this.hashBlockCount = 0;
            this.mainBlockCount = 0;

            this.OffsetHASH = new byte[16];
            this.Sum = new byte[16];
            Array.Copy(OffsetMAIN_0, 0, OffsetMAIN, 0, 16);
            this.Checksum = new byte[16];

            this.nonceUsed = false;

            if (initialAssociatedText != null)
            {
                ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
            }
        }

        /// <summary>Process the nonce.</summary>
        /// <param name="N">The nonce.</param>
        /// <returns>The bit offset ("bottom") into the stretched nonce from which Offset_0 is taken.</returns>
        protected virtual int ProcessNonce(byte[] N)
        {
            byte[] nonce = new byte[16];
            Array.Copy(N, 0, nonce, nonce.Length - N.Length, N.Length);
            nonce[0] = (byte)(macSize << 4);
            nonce[15 - N.Length] |= 1;

            int bottom = nonce[15] & 0x3F;
            nonce[15] &= 0xC0;

            /*
             * When used with incrementing nonces, the cipher is only applied once every 64 inits.
             */
            if (KtopInput == null || !Arrays.AreEqual(nonce, KtopInput))
            {
                byte[] Ktop = new byte[16];
                KtopInput = nonce;
                hashCipher.ProcessBlock(KtopInput, 0, Ktop, 0);
                Array.Copy(Ktop, 0, Stretch, 0, 16);
                for (int i = 0; i < 8; ++i)
                {
                    Stretch[16 + i] = (byte)(Ktop[i] ^ Ktop[i + 1]);
                }
            }

            return bottom;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private int ProcessNonce(ReadOnlySpan<byte> N)
        {
            // TODO[api] Redesign to avoid this exceptional case
            // Avoid problems if ProcessNonce() was overridden before this method even existed.
            if (GetType() != typeof(OcbBlockCipher))
                return ProcessNonce(N.ToArray());

            Span<byte> nonce = stackalloc byte[16];
            N.CopyTo(nonce[^N.Length..]);
            nonce[0] = (byte)(macSize << 4);
            nonce[15 - N.Length] |= 1;

            int bottom = nonce[15] & 0x3F;
            nonce[15] &= 0xC0;

            /*
             * When used with incrementing nonces, the cipher is only applied once every 64 inits.
             */
            if (KtopInput == null || !nonce.SequenceEqual(KtopInput))
            {
                KtopInput = nonce.ToArray();

                Span<byte> Ktop = stackalloc byte[16];
                hashCipher.ProcessBlock(KtopInput, Ktop);
                Ktop.CopyTo(Stretch);
                for (int i = 0; i < 8; ++i)
                {
                    Stretch[16 + i] = (byte)(Ktop[i] ^ Ktop[i + 1]);
                }
            }

            return bottom;
        }
#endif

        /// <inheritdoc/>
        public virtual int GetBlockSize()
        {
            return BLOCK_SIZE;
        }

        /// <inheritdoc/>
        public virtual byte[] GetMac()
        {
            return macBlock == null
                ? new byte[macSize]
                : Arrays.Clone(macBlock);
        }

        /// <inheritdoc/>
        public virtual int GetOutputSize(int len)
        {
            int totalData = len + mainBlockPos;
            if (forEncryption)
            {
                return totalData + macSize;
            }
            return totalData < macSize ? 0 : totalData - macSize;
        }

        /// <inheritdoc/>
        public virtual int GetUpdateOutputSize(int len)
        {
            int totalData = len + mainBlockPos;
            if (!forEncryption)
            {
                if (totalData < macSize)
                {
                    return 0;
                }
                totalData -= macSize;
            }
            return totalData - totalData % BLOCK_SIZE;
        }

        /// <inheritdoc/>
        public virtual void ProcessAadByte(byte input)
        {
            hashBlock[hashBlockPos] = input;
            if (++hashBlockPos == hashBlock.Length)
            {
                ProcessHashBlock();
            }
        }

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(byte[] input, int off, int len)
        {
            for (int i = 0; i < len; ++i)
            {
                hashBlock[hashBlockPos] = input[off + i];
                if (++hashBlockPos == hashBlock.Length)
                {
                    ProcessHashBlock();
                }
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            for (int i = 0; i < input.Length; ++i)
            {
                hashBlock[hashBlockPos] = input[i];
                if (++hashBlockPos == hashBlock.Length)
                {
                    ProcessHashBlock();
                }
            }
        }
#endif

        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, byte[] output, int outOff)
        {
            CheckNonceUnused();

            mainBlock[mainBlockPos] = input;
            if (++mainBlockPos == mainBlock.Length)
            {
                ProcessMainBlock(output, outOff);
                return BLOCK_SIZE;
            }
            return 0;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, Span<byte> output)
        {
            CheckNonceUnused();

            mainBlock[mainBlockPos] = input;
            if (++mainBlockPos == mainBlock.Length)
            {
                ProcessMainBlock(output);
                return BLOCK_SIZE;
            }
            return 0;
        }
#endif

        /// <inheritdoc/>
        public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff)
        {
            CheckNonceUnused();
            Check.DataLength(input, inOff, len, "input buffer too short");

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ProcessBytes(input.AsSpan(inOff, len), Spans.FromNullable(output, outOff));
#else
            int resultLen = 0;

            for (int i = 0; i < len; ++i)
            {
                mainBlock[mainBlockPos] = input[inOff + i];
                if (++mainBlockPos == mainBlock.Length)
                {
                    ProcessMainBlock(output, outOff + resultLen);
                    resultLen += BLOCK_SIZE;
                }
            }

            return resultLen;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            CheckNonceUnused();

            int len = input.Length;
            int resultLen = 0;

            for (int i = 0; i < len; ++i)
            {
                mainBlock[mainBlockPos] = input[i];
                if (++mainBlockPos == mainBlock.Length)
                {
                    ProcessMainBlock(output[resultLen..]);
                    resultLen += BLOCK_SIZE;
                }
            }

            return resultLen;
        }
#endif

        /// <inheritdoc/>
        public virtual int DoFinal(byte[] output, int outOff)
        {
            CheckNonceUnused();

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return DoFinal(output.AsSpan(outOff));
#else
            /*
             * Check the output length before any state changes, so that a short buffer leaves nothing output and a
             * retry gives the same result as a single call. For decryption, get the tag from the end of the message.
             */
            byte[] tag = null;
            if (forEncryption)
            {
                Check.OutputLength(output, outOff, mainBlockPos + macSize, "output buffer too short");
            }
            else
            {
                if (mainBlockPos < macSize)
                    throw new InvalidCipherTextException("data too short");

                Check.OutputLength(output, outOff, mainBlockPos - macSize, "output buffer too short");

                mainBlockPos -= macSize;
                tag = new byte[macSize];
                Array.Copy(mainBlock, mainBlockPos, tag, 0, macSize);
            }

            /*
             * HASH: Process any final partial block; compute final hash value
             */
            if (hashBlockPos > 0)
            {
                OCB_extend(hashBlock, hashBlockPos);
                UpdateHASH(L_Asterisk);
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any final partial block
             */
            if (mainBlockPos > 0)
            {
                if (forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }

                Xor(OffsetMAIN, L_Asterisk);

                byte[] Pad = new byte[16];
                hashCipher.ProcessBlock(OffsetMAIN, 0, Pad, 0);

                Xor(mainBlock, Pad);

                Array.Copy(mainBlock, 0, output, outOff, mainBlockPos);

                if (!forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Compute raw tag
             */
            Xor(Checksum, OffsetMAIN);
            Xor(Checksum, L_Dollar);
            hashCipher.ProcessBlock(Checksum, 0, Checksum, 0);
            Xor(Checksum, Sum);

            this.macBlock = new byte[macSize];
            Array.Copy(Checksum, 0, macBlock, 0, macSize);

            /*
             * Validate or append tag and reset this cipher for the next run
             */
            int resultLen = mainBlockPos;

            if (forEncryption)
            {
                nonceUsed = true;

                // Append tag to the message
                Array.Copy(macBlock, 0, output, outOff + resultLen, macSize);
                resultLen += macSize;
            }
            else
            {
                // Compare the tag from the message with the calculated one
                if (!Arrays.FixedTimeEquals(macBlock, tag))
                {
                    // GetMac() must not return the expected tag: it is a valid tag for the rejected input
                    macBlock = null;
                    throw new InvalidCipherTextException("mac check in OCB failed");
                }
            }

            Reset(false);

            return resultLen;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            CheckNonceUnused();

            /*
             * Check the output length before any state changes, so that a short buffer leaves nothing output and a
             * retry gives the same result as a single call. For decryption, get the tag from the end of the message.
             */
            byte[] tag = null;
            if (forEncryption)
            {
                Check.OutputLength(output, mainBlockPos + macSize, "output buffer too short");
            }
            else
            {
                if (mainBlockPos < macSize)
                    throw new InvalidCipherTextException("data too short");

                Check.OutputLength(output, mainBlockPos - macSize, "output buffer too short");

                mainBlockPos -= macSize;
                tag = new byte[macSize];
                Array.Copy(mainBlock, mainBlockPos, tag, 0, macSize);
            }

            /*
             * HASH: Process any final partial block; compute final hash value
             */
            if (hashBlockPos > 0)
            {
                OCB_extend(hashBlock, hashBlockPos);
                UpdateHASH(L_Asterisk);
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any final partial block
             */
            if (mainBlockPos > 0)
            {
                if (forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }

                Xor(OffsetMAIN, L_Asterisk);

                byte[] Pad = new byte[16];
                hashCipher.ProcessBlock(OffsetMAIN, 0, Pad, 0);

                Xor(mainBlock, Pad);

                mainBlock.AsSpan(0, mainBlockPos).CopyTo(output);

                if (!forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Compute raw tag
             */
            Xor(Checksum, OffsetMAIN);
            Xor(Checksum, L_Dollar);
            hashCipher.ProcessBlock(Checksum, 0, Checksum, 0);
            Xor(Checksum, Sum);

            this.macBlock = new byte[macSize];
            Array.Copy(Checksum, 0, macBlock, 0, macSize);

            /*
             * Validate or append tag and reset this cipher for the next run
             */
            int resultLen = mainBlockPos;

            if (forEncryption)
            {
                nonceUsed = true;

                // Append tag to the message
                macBlock.AsSpan(0, macSize).CopyTo(output[resultLen..]);
                resultLen += macSize;
            }
            else
            {
                // Compare the tag from the message with the calculated one
                if (!Arrays.FixedTimeEquals(macBlock, tag))
                {
                    // GetMac() must not return the expected tag: it is a valid tag for the rejected input
                    macBlock = null;
                    throw new InvalidCipherTextException("mac check in OCB failed");
                }
            }

            Reset(false);

            return resultLen;
        }
#endif

        /// <summary>
        /// Reset the cipher to the state it had after the last <see cref="Init(bool, ICipherParameters)"/>,
        /// discarding any associated text and message data processed since then. Initial associated text from the
        /// parameters is kept.
        /// </summary>
        /// <remarks>
        /// When encrypting, this does not make a used nonce usable again. After a completed <c>DoFinal</c>, or once
        /// message data has been processed, a further encryption is refused with
        /// <see cref="InvalidOperationException"/> until <see cref="Init(bool, ICipherParameters)"/> is called with a
        /// fresh nonce (or key). A Reset() before any message data, or when decrypting, has no such effect.
        /// </remarks>
        public virtual void Reset()
        {
            // ciphertext may already have been released under the nonce; this errs on the safe side when it has
            // not (a partly filled block is not output until it is complete or DoFinal is called)
            if (forEncryption && (mainBlockCount > 0 || mainBlockPos > 0))
            {
                nonceUsed = true;
            }

            Reset(true);
        }

        private void CheckNonceUnused()
        {
            if (nonceUsed)
                throw new InvalidOperationException("OCB cipher cannot be reused for encryption");
        }

        /// <summary>Set all the bytes of a block to zero.</summary>
        /// <param name="bs">The block.</param>
        protected virtual void Clear(byte[] bs)
        {
            if (bs != null)
            {
                Array.Clear(bs, 0, bs.Length);
            }
        }

        /// <summary>Get the L value for the given index, extending the table of L values if necessary.</summary>
        /// <param name="n">The index.</param>
        /// <returns>The L value.</returns>
        protected virtual byte[] GetLSub(int n)
        {
            while (n >= L.Count)
            {
                L.Add(OCB_double(L[L.Count - 1]));
            }
            return L[n];
        }

        /// <summary>Process a full block of associated data.</summary>
        protected virtual void ProcessHashBlock()
        {
            /*
             * HASH: Process any whole blocks
             */
            UpdateHASH(GetLSub(OCB_ntz(++hashBlockCount)));
            hashBlockPos = 0;
        }

        /// <summary>Process a full block of the main message.</summary>
        /// <param name="output">The buffer to receive the output.</param>
        /// <param name="outOff">The offset into <paramref name="output"/> at which to start writing.</param>
        protected virtual void ProcessMainBlock(byte[] output, int outOff)
        {
            Check.OutputLength(output, outOff, BLOCK_SIZE, "output buffer too short");

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any whole blocks
             */

            if (forEncryption)
            {
                Xor(Checksum, mainBlock);
                mainBlockPos = 0;
            }

            Xor(OffsetMAIN, GetLSub(OCB_ntz(++mainBlockCount)));

            Xor(mainBlock, OffsetMAIN);
            mainCipher.ProcessBlock(mainBlock, 0, mainBlock, 0);
            Xor(mainBlock, OffsetMAIN);

            Array.Copy(mainBlock, 0, output, outOff, 16);

            if (!forEncryption)
            {
                Xor(Checksum, mainBlock);
                Array.Copy(mainBlock, BLOCK_SIZE, mainBlock, 0, macSize);
                mainBlockPos = macSize;
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Process a full block of the main message.</summary>
        /// <param name="output">The buffer to receive the output.</param>
        protected virtual void ProcessMainBlock(Span<byte> output)
        {
            Check.OutputLength(output, BLOCK_SIZE, "output buffer too short");

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any whole blocks
             */

            if (forEncryption)
            {
                Xor(Checksum, mainBlock);
                mainBlockPos = 0;
            }

            Xor(OffsetMAIN, GetLSub(OCB_ntz(++mainBlockCount)));

            Xor(mainBlock, OffsetMAIN);
            mainCipher.ProcessBlock(mainBlock, 0, mainBlock, 0);
            Xor(mainBlock, OffsetMAIN);

            mainBlock.AsSpan(0, BLOCK_SIZE).CopyTo(output);

            if (!forEncryption)
            {
                Xor(Checksum, mainBlock);
                Array.Copy(mainBlock, BLOCK_SIZE, mainBlock, 0, macSize);
                mainBlockPos = macSize;
            }
        }
#endif

        /// <summary>Reset the cipher.</summary>
        /// <param name="clearMac">true to clear the MAC value as well.</param>
        protected virtual void Reset(bool clearMac)
        {
            Clear(hashBlock);
            Clear(mainBlock);

            hashBlockPos = 0;
            mainBlockPos = 0;

            hashBlockCount = 0;
            mainBlockCount = 0;

            Clear(OffsetHASH);
            Clear(Sum);
            Array.Copy(OffsetMAIN_0, 0, OffsetMAIN, 0, 16);
            Clear(Checksum);

            if (clearMac)
            {
                macBlock = null;
            }

            if (initialAssociatedText != null)
            {
                ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
            }
        }

        /// <summary>Update the hash of the associated data with an L value.</summary>
        /// <param name="LSub">The L value to use.</param>
        protected virtual void UpdateHASH(byte[] LSub)
        {
            Xor(OffsetHASH, LSub);
            Xor(hashBlock, OffsetHASH);
            hashCipher.ProcessBlock(hashBlock, 0, hashBlock, 0);
            Xor(Sum, hashBlock);
        }

        /// <summary>Double a block in GF(2^128).</summary>
        /// <param name="block">The block.</param>
        /// <returns>The doubled block.</returns>
        protected static byte[] OCB_double(byte[] block)
        {
            byte[] result = new byte[16];
            int carry = ShiftLeft(block, result);

            /*
             * NOTE: This construction is an attempt at a constant-time implementation.
             */
            result[15] ^= (byte)(0x87 >> ((1 - carry) << 3));

            return result;
        }

        /// <summary>
        /// Pad a partial block in place with OCB 10* padding: a 0x80 byte at pos, then zero bytes up to the end of
        /// the 16-byte block.
        /// </summary>
        /// <param name="block">The block, whose first <paramref name="pos"/> bytes hold the partial data.</param>
        /// <param name="pos">The position at which the padding starts.</param>
        protected static void OCB_extend(byte[] block, int pos)
        {
            block[pos] = (byte) 0x80;
            while (++pos < 16)
            {
                block[pos] = 0;
            }
        }

        /// <summary>Count the number of trailing zero bits of a value.</summary>
        /// <param name="x">The value.</param>
        /// <returns>The number of trailing zero bits.</returns>
        protected static int OCB_ntz(long x)
        {
            return Longs.NumberOfTrailingZeros(x);
        }

        /// <summary>Shift a block one bit to the left.</summary>
        /// <param name="block">The block to shift.</param>
        /// <param name="output">The buffer to receive the shifted block.</param>
        /// <returns>The bit shifted out of the top.</returns>
        protected static int ShiftLeft(byte[] block, byte[] output)
        {
            int i = 16;
            uint bit = 0;
            while (--i >= 0)
            {
                uint b = block[i];
                output[i] = (byte) ((b << 1) | bit);
                bit = (b >> 7) & 1;
            }
            return (int)bit;
        }

        /// <summary>Exclusive-or one block into another.</summary>
        /// <param name="block">The block that is updated.</param>
        /// <param name="val">The block to exclusive-or in.</param>
        protected static void Xor(byte[] block, byte[] val)
        {
            Bytes.XorTo(16, val, block);
        }
    }
}
