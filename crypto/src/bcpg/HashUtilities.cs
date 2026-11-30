using System;

namespace Org.BouncyCastle.Bcpg
{
    public static class HashUtilities
    {
        /// <summary>
        /// Return the length of the salt per hash algorithm, used in OpenPGP v6 signatures.
        /// </summary>
        /// <param name="hashAlgorithm">Hash algorithm tag.</param>
        /// <returns>Size of the salt for the given hash algorithm in bytes.</returns>
        /// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#hash-algorithms-registry">
        /// OpenPGP - Salt Size declarations
        /// </seealso>
        public static int GetV6SignatureSaltSizeInBytes(HashAlgorithmTag hashAlgorithm)
        {
#pragma warning disable CS0618 // Type or member is obsolete
            switch (hashAlgorithm)
            {
            case HashAlgorithmTag.Sha256:
            case HashAlgorithmTag.Sha224:
            case HashAlgorithmTag.Sha3_256:
            case HashAlgorithmTag.Sha3_256_Old:
                return 16;
            case HashAlgorithmTag.Sha384:
                return 24;
            case HashAlgorithmTag.Sha512:
            case HashAlgorithmTag.Sha3_512:
            case HashAlgorithmTag.Sha3_512_Old:
                return 32;
            default:
                throw new ArgumentException("Salt size not specified for Hash Algorithm with ID " + hashAlgorithm);
            }
#pragma warning restore CS0618 // Type or member is obsolete
        }
    }
}
