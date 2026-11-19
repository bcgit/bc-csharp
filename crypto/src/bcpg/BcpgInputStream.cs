using System;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    /// <remarks>Reader for PGP objects.</remarks>
    // TODO[api] Make sealed
    public class BcpgInputStream
        : BaseInputStream
    {
        internal const int MinPartialBufferSize = 512; // RFC 9580 sec. 4.2.1.4: first partial length >= 512 octets

        private readonly Stream m_in;
        private bool next = false;
        private int nextB;

        internal static BcpgInputStream Wrap(Stream inStr)
        {
            if (inStr is BcpgInputStream bcpg)
                return bcpg;

            return new BcpgInputStream(inStr);
        }

        /// <summary>Create a new <see cref="BcpgInputStream"/>.</summary>
        /// <param name="inputStream">The input stream.</param>
        public BcpgInputStream(Stream inputStream)
        {
            m_in = inputStream;
        }

        /// <inheritdoc/>
        public override int ReadByte()
        {
            if (next)
            {
                next = false;
                return nextB;
            }

            return m_in.ReadByte();
        }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (!next)
                return m_in.Read(buffer, offset, count);

            Streams.ValidateBufferArguments(buffer, offset, count);

            if (nextB < 0)
                return 0;

            buffer[offset] = (byte)nextB;
            next = false;
            return 1;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            if (!next)
                return m_in.Read(buffer);

            if (nextB < 0)
                return 0;

            buffer[0] = (byte)nextB;
            next = false;
            return 1;
        }
#endif

        /// <summary>Read the stream to its end.</summary>
        /// <returns>The data read.</returns>
        public byte[] ReadAll() => Streams.ReadAll(this);

        /// <summary>Read until the buffer is full.</summary>
        /// <param name="buffer">The buffer to fill.</param>
        /// <param name="offset">The offset into <paramref name="buffer"/> at which to start.</param>
        /// <param name="count">The number of bytes to read.</param>
        /// <exception cref="EndOfStreamException">The stream ended before the buffer was filled.</exception>
        public void ReadFully(byte[] buffer, int offset, int count) =>
            StreamUtilities.RequireBytes(this, buffer, offset, count);

        /// <summary>Read until the buffer is full.</summary>
        /// <param name="buffer">The buffer to fill.</param>
        /// <exception cref="EndOfStreamException">The stream ended before the buffer was filled.</exception>
        public void ReadFully(byte[] buffer) => StreamUtilities.RequireBytes(this, buffer);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Read until the buffer is full.</summary>
        /// <param name="buffer">The buffer to fill.</param>
        /// <exception cref="EndOfStreamException">The stream ended before the buffer was filled.</exception>
        public void ReadFully(Span<byte> buffer) => StreamUtilities.RequireBytes(this, buffer);
#endif

        /// <summary>Read a byte, which must be available.</summary>
        /// <returns>The byte read.</returns>
        /// <exception cref="EndOfStreamException">The end of the stream was reached.</exception>
        public byte RequireByte() => StreamUtilities.RequireByte(this);

        /// <summary>Returns the next packet tag in the stream.</summary>
        public PacketTag NextPacketTag()
        {
            if (!next)
            {
                try
                {
                    nextB = m_in.ReadByte();
                }
                catch (EndOfStreamException)
                {
                    nextB = -1;
                }

                next = true;
            }

            if (nextB < 0)
                return (PacketTag)nextB;

            int maskB = nextB & 0x3f;
            if ((nextB & 0x40) == 0)    // old
            {
                maskB >>= 2;
            }
            return (PacketTag)maskB;
        }

        /// <summary>Read the next packet from the stream.</summary>
        /// <returns>The packet, or null if the end of the stream was reached.</returns>
        public Packet ReadPacket()
        {
            int hdr = ReadByte();
            if (hdr < 0)
                return null;

            if ((hdr & 0x80) == 0)
                throw new IOException("invalid header encountered");

            bool newPacketFormat = (hdr & 0x40) != 0;
            PacketTag tag = 0;

            uint bodyLen;
            bool partial = false;

            if (newPacketFormat)
            {
                tag = (PacketTag)(hdr & 0x3f);
                bodyLen = StreamUtilities.RequireBodyLen(this, out var streamFlags);
                partial = streamFlags.HasFlag(StreamUtilities.StreamFlags.Partial);

                if (partial &&
                    bodyLen < MinPartialBufferSize &&
                    Properties.GetBoolean(Properties.OpenPgpStrictPartialBodyLength, false))
                {
                    throw new IOException($"first partial body length less than {MinPartialBufferSize} octets");
                }
            }
            else
            {
                int lengthType = hdr & 0x3;

                tag = (PacketTag)((hdr & 0x3f) >> 2);

                switch (lengthType)
                {
                case 0:
                    bodyLen = StreamUtilities.RequireByte(this);
                    break;
                case 1:
                    bodyLen = StreamUtilities.RequireUInt16BE(this);
                    break;
                case 2:
                    bodyLen = StreamUtilities.RequireUInt32BE(this);
                    break;
                case 3:
                    bodyLen = 0U;
                    partial = true;
                    break;
                default:
                    throw new IOException("unknown length type encountered");
                }
            }

            BcpgInputStream objStream;
            if (bodyLen == 0U && partial)
            {
                objStream = this;
            }
            else
            {
                Debug.Assert(!this.next);
                PartialInputStream pis = new PartialInputStream(m_in, partial, bodyLen);
                objStream = new BcpgInputStream(new BufferedStream(pis));
            }

            switch (tag)
            {
            case PacketTag.Reserved:
                return new ReservedPacket(objStream, newPacketFormat);
            case PacketTag.PublicKeyEncryptedSession:
                return new PublicKeyEncSessionPacket(objStream, newPacketFormat);
            case PacketTag.Signature:
                return new SignaturePacket(objStream, newPacketFormat);
            case PacketTag.SymmetricKeyEncryptedSessionKey:
                return new SymmetricKeyEncSessionPacket(objStream, newPacketFormat);
            case PacketTag.OnePassSignature:
                return new OnePassSignaturePacket(objStream, newPacketFormat);
            case PacketTag.SecretKey:
                return new SecretKeyPacket(objStream, newPacketFormat);
            case PacketTag.PublicKey:
                return new PublicKeyPacket(objStream, newPacketFormat);
            case PacketTag.SecretSubkey:
                return new SecretSubkeyPacket(objStream, newPacketFormat);
            case PacketTag.CompressedData:
                return new CompressedDataPacket(objStream, newPacketFormat);
            case PacketTag.SymmetricKeyEncrypted:
                return new SymmetricEncDataPacket(objStream, newPacketFormat);
            case PacketTag.Marker:
                return new MarkerPacket(objStream, newPacketFormat);
            case PacketTag.LiteralData:
                return new LiteralDataPacket(objStream, newPacketFormat);
            case PacketTag.Trust:
                return new TrustPacket(objStream, newPacketFormat);
            case PacketTag.UserId:
                return new UserIdPacket(objStream, newPacketFormat);
            case PacketTag.UserAttribute:
                return new UserAttributePacket(objStream, newPacketFormat);
            case PacketTag.PublicSubkey:
                return new PublicSubkeyPacket(objStream, newPacketFormat);
            case PacketTag.SymmetricEncryptedIntegrityProtected:
                return new SymmetricEncIntegrityPacket(objStream, newPacketFormat);
            case PacketTag.ModificationDetectionCode:
                return new ModDetectionCodePacket(objStream, newPacketFormat);
            case PacketTag.AeadEncData:
                return new AeadEncDataPacket(objStream, newPacketFormat);
            case PacketTag.Padding:
                return new PaddingPacket(objStream, newPacketFormat);
            case PacketTag.Experimental1:
            case PacketTag.Experimental2:
            case PacketTag.Experimental3:
            case PacketTag.Experimental4:
                return new ExperimentalPacket(tag, objStream, newPacketFormat);
            default:
                return new UnknownPacket(tag, objStream, newPacketFormat);
            }
        }

        /// <summary>Skip any marker packets at the current position.</summary>
        /// <returns>The tag of the next packet, or -1 if there is none.</returns>
        public PacketTag SkipMarkerPackets()
        {
            PacketTag tag;
            while ((tag = NextPacketTag()) == PacketTag.Marker)
            {
                ReadPacket();
            }

            return tag;
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                m_in.Dispose();
            }
            base.Dispose(disposing);
        }

        /// <summary>
        /// A stream that overlays our input stream, allowing the user to only read a segment of it.
        /// </summary>
        /// <remarks>
        /// If <c>partial</c> is <c>true</c>, <c>dataLength</c> should only be up to 2^30 bytes. Otherwise it's a
        /// non-partial packet and can be larger.
        /// </remarks>
        private class PartialInputStream
            : BaseInputStream
        {
            private readonly Stream m_in;
            private bool m_partial;
            private uint m_dataLength;

            internal PartialInputStream(Stream inStr, bool partial, uint dataLength)
            {
                m_in = inStr;
                m_partial = partial;
                m_dataLength = dataLength;
            }

            public override int ReadByte()
            {
                do
                {
                    if (m_dataLength > 0U)
                    {
                        int ch = m_in.ReadByte();
                        if (ch < 0)
                            throw new EndOfStreamException("Premature end of stream in PartialInputStream");

                        --m_dataLength;
                        return ch;
                    }
                }
                while (m_partial && ReadPartialDataLength());

                return -1;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                Streams.ValidateBufferArguments(buffer, offset, count);

                do
                {
                    if (m_dataLength > 0U)
                    {
                        int readLen = (uint)count < m_dataLength ? count : (int)m_dataLength;
                        int len = m_in.Read(buffer, offset, readLen);
                        if (len < 1)
                            throw new EndOfStreamException("Premature end of stream in PartialInputStream");

                        m_dataLength -= (uint)len;
                        return len;
                    }
                }
                while (m_partial && ReadPartialDataLength());

                return 0;
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            public override int Read(Span<byte> buffer)
            {
                do
                {
                    if (m_dataLength > 0U)
                    {
                        int count = buffer.Length;
                        int readLen = (uint)count < m_dataLength ? count : (int)m_dataLength;
                        int len = m_in.Read(buffer[..readLen]);
                        if (len < 1)
                            throw new EndOfStreamException("Premature end of stream in PartialInputStream");

                        m_dataLength -= (uint)len;
                        return len;
                    }
                }
                while (m_partial && ReadPartialDataLength());

                return 0;
            }
#endif

            private bool ReadPartialDataLength()
            {
                uint bodyLen = StreamUtilities.ReadBodyLen(m_in, out var streamFlags);
                if (streamFlags.HasFlag(StreamUtilities.StreamFlags.Eof))
                {
                    m_partial = false;
                    m_dataLength = 0U;
                    return false;
                }

                m_partial = streamFlags.HasFlag(StreamUtilities.StreamFlags.Partial);
                m_dataLength = bodyLen;
                return true;
            }
        }
    }
}
