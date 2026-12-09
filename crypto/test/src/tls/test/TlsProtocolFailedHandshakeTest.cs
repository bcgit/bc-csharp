using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Tests
{
    /// <summary>
    /// Once the initial handshake has failed (or the connection closed during it), application data calls must report
    /// the closed connection - an <see cref="IOException"/>, or end of stream for a read after a clean close - rather
    /// than the <see cref="InvalidOperationException"/> reserved for calls made while the handshake is still pending.
    /// Blocking stream callers commonly catch only IOException.
    /// </summary>
    /// <remarks>The peer is canned input, so no second thread or real handshake is needed.</remarks>
    [TestFixture]
    public class TlsProtocolFailedHandshakeTest
    {
        // Not a TLS record: the content type 'H' (72) is invalid.
        private static readonly byte[] InvalidRecord = Strings.ToByteArray("HTTP/1.1 400 Bad Request\r\n\r\n");

        // A TLS 1.2 alert record: fatal(2) handshake_failure(40).
        private static readonly byte[] FatalAlert = new byte[]{ 21, 3, 3, 0, 2, 2, 40 };

        // The peer closes the transport before sending anything.
        private static readonly byte[] EndOfStream = new byte[0];

        [Test]
        public void TestClientInvalidRecord() => CheckUseAfterFailure(FailClient(InvalidRecord));

        [Test]
        public void TestClientFatalAlert() => CheckUseAfterFailure(FailClient(FatalAlert));

        [Test]
        public void TestClientEndOfStream() => CheckUseAfterFailure(FailClient(EndOfStream));

        [Test]
        public void TestServerInvalidRecord() => CheckUseAfterFailure(FailServer(InvalidRecord));

        [Test]
        public void TestServerFatalAlert() => CheckUseAfterFailure(FailServer(FatalAlert));

        [Test]
        public void TestServerEndOfStream() => CheckUseAfterFailure(FailServer(EndOfStream));

        [Test]
        public void TestNonBlockingClientFailure()
        {
            TlsClientProtocol protocol = new TlsClientProtocol();
            protocol.Connect(new MockTlsClient(null));

            Assert.Catch<IOException>(() => protocol.OfferInput(InvalidRecord),
                "OfferInput() accepted an invalid record during the handshake");

            Assert.IsTrue(protocol.IsClosed);
            CheckNonBlockingUseAfterClose(protocol);
        }

        [Test]
        public void TestNonBlockingClientClosedDuringHandshake()
        {
            TlsClientProtocol protocol = new TlsClientProtocol();
            protocol.Connect(new MockTlsClient(null));

            // A close, not a failure: the handshake is abandoned with user_canceled and close_notify
            protocol.Close();

            Assert.IsTrue(protocol.IsClosed);
            CheckNonBlockingUseAfterClose(protocol);
        }

        private static TlsProtocol FailClient(byte[] peerInput)
        {
            TlsClientProtocol protocol = new TlsClientProtocol(new MemoryStream(peerInput, false), new MemoryStream());
            Assert.Catch<IOException>(() => protocol.Connect(new MockTlsClient(null)),
                "Connect() succeeded against a failing peer");
            return protocol;
        }

        private static TlsProtocol FailServer(byte[] peerInput)
        {
            TlsServerProtocol protocol = new TlsServerProtocol(new MemoryStream(peerInput, false), new MemoryStream());
            Assert.Catch<IOException>(() => protocol.Accept(new MockTlsServer()),
                "Accept() succeeded against a failing peer");
            return protocol;
        }

        private static void CheckUseAfterFailure(TlsProtocol protocol)
        {
            Assert.IsTrue(protocol.IsClosed);

            // NOTE: The Stream property is null until the handshake completes; the stream delegates to
            // ReadApplicationData/WriteApplicationData.
            byte[] buf = new byte[16];

            // Twice each: a repeated call must not change the answer
            for (int i = 0; i < 2; ++i)
            {
                Assert.Catch<IOException>(() => protocol.ReadApplicationData(buf, 0, buf.Length),
                    "ReadApplicationData() after a failed handshake did not throw");
                Assert.Catch<IOException>(() => protocol.WriteApplicationData(buf, 0, buf.Length),
                    "WriteApplicationData() after a failed handshake did not throw");
            }
        }

        private static void CheckNonBlockingUseAfterClose(TlsClientProtocol protocol)
        {
            byte[] buf = new byte[16];

            for (int i = 0; i < 2; ++i)
            {
                Assert.AreEqual(0, protocol.ReadInput(buf, 0, buf.Length));
                Assert.Catch<IOException>(() => protocol.WriteApplicationData(buf, 0, buf.Length),
                    "WriteApplicationData() after the handshake ended did not throw");
                Assert.Catch<IOException>(() => protocol.OfferInput(buf),
                    "OfferInput() after the handshake ended did not throw");
            }
        }
    }
}
