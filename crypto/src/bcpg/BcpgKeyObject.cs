namespace Org.BouncyCastle.Bcpg
{
    /// <summary>Base class for a PGP key object.</summary>
    public abstract class BcpgKeyObject
        : BcpgObject, IBcpgKey
    {
        /// <summary>The format, as a string, always "PGP".</summary>
        public string Format => "PGP";
    }
}
