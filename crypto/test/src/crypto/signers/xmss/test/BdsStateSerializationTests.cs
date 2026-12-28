using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Signers.Xmss.Tests
{
    /// <summary>
    /// The versioned binary form <see cref="BdsStateCodec"/> writes the BDS traversal state of a private key in.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The three methods of the Java fixture of this name are all about XMSS^MT state maps, and two of them about
    /// state Java object serialization wrote, which is not ported (see <see cref="XmssUtilities.Deserialize"/>).
    /// The third is <see cref="TestDecodedStateMapCanBeCopiedBeforeItsDigestIsNamed"/>; the rest is the codec,
    /// both halves, checked against encodings bc-java produced for the same seeds: e40316b for version 1, the legacy
    /// derivation, and 70ece0fdc for version 2.
    /// </para>
    /// <para>
    /// The Java vectors were made with <c>new BDS(params, publicSeed, secretSeed, new byte[32], index)</c>, the
    /// public seed being the bytes 0, 1, ..., n - 1 and the secret seed 0x80, 0x81, ..., and encoded with
    /// <c>BDSStateCodec.encode(state, publicSeed)</c>; the "next" vectors are <c>getNextState</c> of that state.
    /// </para>
    /// </remarks>
    [TestFixture]
    public class BdsStateSerializationTests
    {
        // bc-java 70ece0fdc: version 2, SP 800-208 key derivation and n = 24 prefix
        private const string Sha256H4I5Root = "41211de963e10d318681c4f658b34c6051d8d0f4f211a4da1d94a0eb1884feb4";
        private const string Sha256H4I5Encoding =
            "424453000000000200000004000000020000000f000000050001000000040000002041211de963e10d318681c4f658b3" +
            "4c6051d8d0f4f211a4da1d94a0eb1884feb4000000040000000000000020b80fe362471efd89777136cac66bee3d56bb" +
            "da10e6b2b84ed6dcd6259744c64d00000001000000207ca7ac28e5cbb3fc3dc2ae7c6d2481bad54689322e378ade95c5" +
            "8b85773adc1a0000000200000020ca61ae13a3fe6972d63d6b183790c55e7378e530478fd8cbf9b9b20f31521e6e0000" +
            "00030000002024a1831cfed416b8a2b69cea0d4caa5be592d952849e9d9e180f2d762667af6d00000001000000020000" +
            "00010000000200000020f32497f709004a4c01cc15118cc7973a55316d4def397a03691eb987f4b645d6000000000000" +
            "00020000000000000000000000070101010000000000000020683b08e4879122e4100d67cb1766f85680d6971e8f4b0b" +
            "2a5cf2787c7b7d2ccf00000001000000000000000b01000100000000000000200d4a497ad915d230a84e2faa6e7df6f0" +
            "750221cf6e38f740cfc90a8c792ec1ab00000002000000000000000000000020d7aa9146fde02eeb472496ee54c77434" +
            "2294b7299aea368c1b27cee586bf18670000000200000002000000207aa918454eed51a85040478c4395503d3a524808" +
            "50d0aa6abbe697ad0ec0798ded3cd4f2515d2ed16a684af9be5ee9912bad9da9465aef925a3c2e3b9d3ef920";
        private const string Sha256H4I5NextEncoding =
            "424453000000000200000004000000020000000f000000060001000000040000002041211de963e10d318681c4f658b3" +
            "4c6051d8d0f4f211a4da1d94a0eb1884feb4000000040000000000000020683b08e4879122e4100d67cb1766f85680d6" +
            "971e8f4b0b2a5cf2787c7b7d2ccf0000000100000020479d578194f45a8feb9a1ea725df3e8d227ec8fa5f98813ff66b" +
            "bd1ab3d654d50000000200000020ca61ae13a3fe6972d63d6b183790c55e7378e530478fd8cbf9b9b20f31521e6e0000" +
            "00030000002024a1831cfed416b8a2b69cea0d4caa5be592d952849e9d9e180f2d762667af6d00000001000000020000" +
            "00010000000200000020f32497f709004a4c01cc15118cc7973a55316d4def397a03691eb987f4b645d6000000000000" +
            "0002000000000000000000000009010101000000000000002076d15cbd8dc1187da9c505763a12b4655fd910dcc8d331" +
            "e5e8f1504751c0095c00000001000000000000000b01000100000000000000200d4a497ad915d230a84e2faa6e7df6f0" +
            "750221cf6e38f740cfc90a8c792ec1ab000000010000000200000002000000207aa918454eed51a85040478c4395503d" +
            "3a52480850d0aa6abbe697ad0ec0798d5af593722bdc896faa9b03346bee7d871975bbae1ee30bdc5530b4c31feb64d3";

        private const string Shake256192H6I11Root = "f2e3fab45556bc9feb766b4f64f08650665061dce64f7a7c";
        private const string Shake256192H6I11Encoding =
            "424453000000000200000006000000020000003f0000000b00010000000600000018f2e3fab45556bc9feb766b4f64f0" +
            "8650665061dce64f7a7c000000060000000000000018798fc698125e470806ec9b0c3d07d790910e9d9a380e204a0000" +
            "000100000018b6fd5a6cb74f3901aef1432dc65ee22f5b8a032264ad6ac8000000020000001872e736965cb8334d63da" +
            "73eb6228d7f6c81e07c304e10d2a000000030000001886f14f62623185a2c291351286cbf96b64435de91f97fb1a0000" +
            "000400000018ab448232e3b794f64c37b9e67690605d97be7bb95e095a480000000500000018c4c36b1d0b11eb7920c5" +
            "de23aa8ac212db991cfccc004bc6000000010000000400000001000000040000001828992375692a8b0c4cce9572f773" +
            "fcf07eae9ec20021a407000000000000000400000000000000000000000d01010100000000000000181b1cabd77f726a" +
            "a1c28d8e9f48a6d427c7510b2a6586621a00000001000000000000000f0101010000000100000018ebca8b91f0eee8c1" +
            "77851a3dd1dc832b613f9fcb63daacb700000002000000000000001701010100000002000000187dfe428de572568d62" +
            "a03aeb2b906ff05813c8033034b591000000030000000300000000000101000000030000001820812fed49b7ba361e22" +
            "dbb8d77ab913163ea188c168b39b00000002000000010000000100000018825224c7f8b2f5490371860ac67e101ced11" +
            "78fb676c2e100000000300000003000000183529b922fa8ce41b4bc87ee842e8422d6b9268f0b08e64b44c692a97ff93" +
            "3654d3154000005e9c288a767497537f8cda28ad6b3f48019809";
        private const string Shake256192H6I11NextEncoding =
            "424453000000000200000006000000020000003f0000000c00010000000600000018f2e3fab45556bc9feb766b4f64f0" +
            "8650665061dce64f7a7c0000000600000000000000181b1cabd77f726aa1c28d8e9f48a6d427c7510b2a6586621a0000" +
            "000100000018ebca8b91f0eee8c177851a3dd1dc832b613f9fcb63daacb7000000020000001898cea634277bf5656493" +
            "cf66cd6240bd8b927d1d1fed547e000000030000001886f14f62623185a2c291351286cbf96b64435de91f97fb1a0000" +
            "000400000018ab448232e3b794f64c37b9e67690605d97be7bb95e095a480000000500000018c4c36b1d0b11eb7920c5" +
            "de23aa8ac212db991cfccc004bc6000000010000000400000001000000040000001828992375692a8b0c4cce9572f773" +
            "fcf07eae9ec20021a407000000000000000400000000000000000000000f01010100000000000000188ac5ddbe70afab" +
            "34cb8a319bf25683b2b5775a1a91b14783000000010000000000000013010001000000000000001847117d13bb599adb" +
            "2989a75a68bc22f45d07dd191bb681f900000002000000000000001701010100000002000000187dfe428de572568d62" +
            "a03aeb2b906ff05813c8033034b591000000030000000300000000000101000000030000001820812fed49b7ba361e22" +
            "dbb8d77ab913163ea188c168b39b000000010000000300000003000000183529b922fa8ce41b4bc87ee842e8422d6b92" +
            "68f0b08e64b40851a846bede43f1b89e324517b309f7420d66b97f4fd09d3791fb57b59d4384";

        // bc-java e40316b: version 1, the key derivation and n = 24 prefix of bc-java 1.87 and earlier
        private const string LegacySha256H4I5Root = "f2874d44455b127025c0aa718567ee143c959b2ad5a00961112c640413a7fe65";
        private const string LegacySha256H4I5Encoding =
            "424453000000000100000004000000020000000f0000000500010000000400000020f2874d44455b127025c0aa718567" +
            "ee143c959b2ad5a00961112c640413a7fe65000000040000000000000020610bcaf9592b89a2d55fb947f9f06c0a24b3" +
            "286c4bfc73dba08276313dfa593f0000000100000020398c477863caa47c4b045b42c096bec7c8229f6871f81d0ced40" +
            "2f63e1c0c4550000000200000020d3ba649151e0a6a6ea852228decf5ae80cd3e44683d29b90b6092ce67b7bbdc50000" +
            "0003000000206fc6ec661320956fc98f15eb9e118b009a872d3ef47d7c4a9273b4c5fc215afe00000001000000020000" +
            "000100000002000000209152955b778ea0166075fb1a463fea4ca905ed2a5597daf55c1c55c5c2f6d2e1000000000000" +
            "00020000000000000000000000070101010000000000000020819d31ed4fa017a6f9eefd3a4ec0613ffc3b8df85e79fa" +
            "bb7861c8698e63c25e00000001000000000000000b0100010000000000000020372e0d88a1f0dd3272b421cd6c692e56" +
            "112f3e61d3b75eee9cc9e7c5d548d6ec0000000200000000000000000000002011175c3fe4a9f319f00326e508a235d1" +
            "a0e066914022ff9a374adeed813252500000000200000002000000206c877b82c30728f125761f212d1d0bcad0a34b29" +
            "1387a0fbcf65dfa8afb364793f848125987212758e4126833bb7bc58cc274461209c4eae9c0fd41b61115e56";
        private const string LegacySha256H4I5NextEncoding =
            "424453000000000100000004000000020000000f0000000600010000000400000020f2874d44455b127025c0aa718567" +
            "ee143c959b2ad5a00961112c640413a7fe65000000040000000000000020819d31ed4fa017a6f9eefd3a4ec0613ffc3b" +
            "8df85e79fabb7861c8698e63c25e00000001000000200515e40d7379f2afad0e8a45921faeb0d0f9d361c2753f43015f" +
            "9b413ca4c1da0000000200000020d3ba649151e0a6a6ea852228decf5ae80cd3e44683d29b90b6092ce67b7bbdc50000" +
            "0003000000206fc6ec661320956fc98f15eb9e118b009a872d3ef47d7c4a9273b4c5fc215afe00000001000000020000" +
            "000100000002000000209152955b778ea0166075fb1a463fea4ca905ed2a5597daf55c1c55c5c2f6d2e1000000000000" +
            "00020000000000000000000000090101010000000000000020ece98b704a906e2fc55f718a240ed402983204361db0e9" +
            "dc7b543ea294852e6b00000001000000000000000b0100010000000000000020372e0d88a1f0dd3272b421cd6c692e56" +
            "112f3e61d3b75eee9cc9e7c5d548d6ec000000010000000200000002000000206c877b82c30728f125761f212d1d0bca" +
            "d0a34b291387a0fbcf65dfa8afb36479e451f682cba134c50ce7ef2d41d1c930d7e86f8617ad7cd13e28efaf747203ee";

        private const string LegacyShake256192H6I11Root = "ebfc3ed9ad05f2d41287dfcd5e7b161ebeae58d55a58da6f";
        private const string LegacyShake256192H6I11Encoding =
            "424453000000000100000006000000020000003f0000000b00010000000600000018ebfc3ed9ad05f2d41287dfcd5e7b" +
            "161ebeae58d55a58da6f0000000600000000000000180adb5ea1ec22e1dfc8240b89bc609457598dd3b54aa845e20000" +
            "000100000018a191f9498538c3b589c33a0a861e330c8c653462703b42ac0000000200000018541e52b4642ff257e183" +
            "1bc90307a0f8faea2979f24e049500000003000000184f314878e202d0e99ce753b6c532efb92d15d6b8f768802a0000" +
            "000400000018fec2fde4ffb7cdfb36de833066d52c31dc281fa7d8cb21970000000500000018634c838d79cc8f58b18b" +
            "7120b508edf0c1688099098b1e0300000001000000040000000100000004000000187a61fe17efef73b45a0fb56f1188" +
            "82b33b9dbd498ca4256a000000000000000400000000000000000000000d0101010000000000000018917a9c8d181f50" +
            "d746024074f34317bec7eab2b3f4812e6700000001000000000000000f0101010000000100000018169f83989bef87a1" +
            "b20116f2b892e5e6f80c213250da7b410000000200000000000000170101010000000200000018453c08d4bb59caf06c" +
            "7610cf8b72eb17dcf7812132a8991e00000003000000030000000000010100000003000000184e63bb75df954971b2e0" +
            "fe9ded712fd5daed14dcad9087dc000000020000000100000001000000186bd6adb18bd7032a894664d77bd397c7a7a0" +
            "528b537152fa00000003000000030000001855f5ef98318cc93c3ad518ad10a3dfdee4c8a1bb29f512814be2f947be16" +
            "d8a007a4ae62b2a188d93398d75094c532c1a25c48e6b7b85f18";
        private const string LegacyShake256192H6I11NextEncoding =
            "424453000000000100000006000000020000003f0000000c00010000000600000018ebfc3ed9ad05f2d41287dfcd5e7b" +
            "161ebeae58d55a58da6f000000060000000000000018917a9c8d181f50d746024074f34317bec7eab2b3f4812e670000" +
            "000100000018169f83989bef87a1b20116f2b892e5e6f80c213250da7b410000000200000018dd6fcf55725b9f83f6ea" +
            "4bbe6ec9ff47f1afc93545be940600000003000000184f314878e202d0e99ce753b6c532efb92d15d6b8f768802a0000" +
            "000400000018fec2fde4ffb7cdfb36de833066d52c31dc281fa7d8cb21970000000500000018634c838d79cc8f58b18b" +
            "7120b508edf0c1688099098b1e0300000001000000040000000100000004000000187a61fe17efef73b45a0fb56f1188" +
            "82b33b9dbd498ca4256a000000000000000400000000000000000000000f0101010000000000000018d16d6d2c089f4e" +
            "a97750b00ac294b92e993b13b08c661a9c000000010000000000000013010001000000000000001835007db4a2698df5" +
            "0501faca83a33ec0adcc0a8f34e4694e0000000200000000000000170101010000000200000018453c08d4bb59caf06c" +
            "7610cf8b72eb17dcf7812132a8991e00000003000000030000000000010100000003000000184e63bb75df954971b2e0" +
            "fe9ded712fd5daed14dcad9087dc0000000100000003000000030000001855f5ef98318cc93c3ad518ad10a3dfdee4c8" +
            "a1bb29f51281ee307ef3470d0b85d49521e489c7896909342cb1af6c4457b16b7ddbb1560c73";

        private const string LegacySha256H8I125Root =
            "a7e3097b99c15486257883f848d20f4d7068b1fe79b3be5d388ad407bad5c1f1";
        private const string LegacySha256H8I125Encoding =
            "42445300000000010000000800000002000000ff0000007d00010000000800000020a7e3097b99c15486257883f848d2" +
            "0f4d7068b1fe79b3be5d388ad407bad5c1f10000000800000000000000201716efe2c451270fb2cf5e93ca65fa57e2cb" +
            "582ef35a29c845cf27239b341067000000010000002024a874f393388aa552abfb4178876b0599362bc5e4cf6f18b7a8" +
            "6eab1c6861a5000000020000002086453ed90a014292ce1e71c93918cee24044fd26e946b59a494b93f1bcb1156f0000" +
            "0003000000206429553d0f1a95fc4e9195e5ff5fbc7193acfa53d178117b75a849cebb2b892a0000000400000020b3f3" +
            "60136593c14005dbd032345f774e1e526340e1e933185fc3908ea78579c90000000500000020555f704740af0b0591dd" +
            "7eaa286151d305a2d6962a9bd9b8f92bab00279c194900000006000000207c0ffd83b868c71d0f8ffe37ebd178cfe563" +
            "47810723fe29e89a1558b58f2fa60000000700000020b5d2f2d930185f0b448c9af53b6b3a6a2776462ac9a894017a96" +
            "726e36e650350000000100000006000000010000000600000020e0907c967942a21c92c1d504fafcd3e95b6df3f64b20" +
            "11fffe2f0e651069ebca0000000300000003000000202ab08651086516ea8873e8f05cf2aed74fa7442eaacae8ec8fcc" +
            "281d7257d5920000000100000020be100d46d6031c51122b5ee6082fa107cfd249a62cb0aee6f1caa3afbbdc9cce0000" +
            "000000000020a021cbee1eb09acdad90e83d266ac9c2ce6fd56e98052ad6ba0a630655c8144300000006000000000000" +
            "00000000007f010101000000000000002044d27e1bea7db6dea18e58f171fc6d5467b4cd33ef0b3f8f3f6435dbf897f4" +
            "da000000010000000000000083010101000000010000002014cae4d344f5f84aaff20c6d401004d217688be3bc5fed3f" +
            "36738abf6f922b0900000002000000000000008701010100000002000000209c4396f9468333b686a42a14eb9341c490" +
            "9b61448f98dbe5b91d16b345490ae100000003000000000000008f0101010000000300000020f3fa114a95021c684db2" +
            "a3a04a74369b99ce774b94f67c53afa9e7081d42543000000004000000000000009f010101000000040000002026c6f4" +
            "10dd29398ee55090c47e4378961117420bcbd7d98b50e1daf94a3b69050000000500000000000000bb01000100000004" +
            "000000206961b6bb2720dcddc5b8a371ed9aa5f8d7ca0c969d011269b545050443739787000000020000000000000000" +
            "0000002007e832cb8d084b40827a0638a6181a7a987d02a52ad341b24dfaf49bd65b9599000000060000000600000020" +
            "f0b182c18e53e9744547cea840b40ec8a583b688bab7d3d8caade9de37edb18439dd9a5d84c164027d20f0c03414267c" +
            "d8de38c4db16caedb3da354c17fe9690";
        private const string LegacySha256H8I125NextEncoding =
            "42445300000000010000000800000002000000ff0000007e00010000000800000020a7e3097b99c15486257883f848d2" +
            "0f4d7068b1fe79b3be5d388ad407bad5c1f100000008000000000000002044d27e1bea7db6dea18e58f171fc6d5467b4" +
            "cd33ef0b3f8f3f6435dbf897f4da0000000100000020e1c5cefbecd2def388e64ec174376fbe3ce0388ad39ea44564b2" +
            "94356dfd72a9000000020000002086453ed90a014292ce1e71c93918cee24044fd26e946b59a494b93f1bcb1156f0000" +
            "0003000000206429553d0f1a95fc4e9195e5ff5fbc7193acfa53d178117b75a849cebb2b892a0000000400000020b3f3" +
            "60136593c14005dbd032345f774e1e526340e1e933185fc3908ea78579c90000000500000020555f704740af0b0591dd" +
            "7eaa286151d305a2d6962a9bd9b8f92bab00279c194900000006000000207c0ffd83b868c71d0f8ffe37ebd178cfe563" +
            "47810723fe29e89a1558b58f2fa60000000700000020b5d2f2d930185f0b448c9af53b6b3a6a2776462ac9a894017a96" +
            "726e36e650350000000100000006000000010000000600000020e0907c967942a21c92c1d504fafcd3e95b6df3f64b20" +
            "11fffe2f0e651069ebca0000000300000003000000202ab08651086516ea8873e8f05cf2aed74fa7442eaacae8ec8fcc" +
            "281d7257d5920000000200000020a949780c7af9ab3723ed8fbb343e810550b71a89b824572513da270252d7a8bb0000" +
            "00000000002027f6ad59ea316cf81ea5c5b929c766ef24600854ff4d92b81f91fd82119e7b8200000006000000000000" +
            "00000000008101010100000000000000209ecae2d618a5237ea180e04a6b189176360e1d8ad13ad6c8381b0cc244be00" +
            "e8000000010000000000000083010101000000010000002014cae4d344f5f84aaff20c6d401004d217688be3bc5fed3f" +
            "36738abf6f922b0900000002000000000000008701010100000002000000209c4396f9468333b686a42a14eb9341c490" +
            "9b61448f98dbe5b91d16b345490ae100000003000000000000008f0101010000000300000020f3fa114a95021c684db2" +
            "a3a04a74369b99ce774b94f67c53afa9e7081d42543000000004000000000000009f010101000000040000002026c6f4" +
            "10dd29398ee55090c47e4378961117420bcbd7d98b50e1daf94a3b69050000000500000000000000bd01000100000004" +
            "000000206961b6bb2720dcddc5b8a371ed9aa5f8d7ca0c969d011269b545050443739787000000010000000600000006" +
            "00000020f0b182c18e53e9744547cea840b40ec8a583b688bab7d3d8caade9de37edb1840c4082bad0f5abcad618694a" +
            "00bfd0fc66953cb884e1efda308f3bc550a92baf";

        private const string LegacySha256H7I21Root = "318b7e492064b91da9965c7dbd154b19c924c75e4da0440faecafe1fd2cf0bf6";
        private const string LegacySha256H7I21Encoding =
            "424453000000000100000007000000030000007f0000001500010000000700000020318b7e492064b91da9965c7dbd15" +
            "4b19c924c75e4da0440faecafe1fd2cf0bf60000000700000000000000201585a7693a28bf94d1be4a5ab8abe2bca110" +
            "c764671161424e6001b0091945c200000001000000203a13b5ffb8444420ed3129d549b8128b19313fc769b81d6ebeb3" +
            "910d9d3cd98200000002000000206e06787015a3b3c772c64a75a415479c9e8791d7c30636312bf7e63b6fe3f0540000" +
            "00030000002038e66c578f3affa0384d0d37e034c6ba8ec0da607869aff741fe970d93b411890000000400000020f287" +
            "4d44455b127025c0aa718567ee143c959b2ad5a00961112c640413a7fe650000000500000020d86acbd184639d98f363" +
            "c9807663fb4a8dd575ca14ab1c3c84c99cfb54342ae70000000600000020f0b182c18e53e9744547cea840b40ec8a583" +
            "b688bab7d3d8caade9de37edb1840000000200000004000000030000000400000020d77abe569ccd335a57e8a6096efb" +
            "7b9ec2b84196162d3e5c00a41b1d47e095f90000000400000020ceba31d56b8aab2aaa57e678db60f9675008354011aa" +
            "20b6857f911d728d31c200000004000000209aa80635008ba716d7d6eaf3bdcbe197d411daccde2163bd0e6416c45923" +
            "bd6e00000005000000010000000500000020abd123fe4e8b476cf948e6514ec59937586c0d14f4a4f476386f8206d13b" +
            "6de2000000000000000400000000000000000000001701010100000000000000209060f1a28478bd6db1dcd4e505578e" +
            "c8c86ef7d00bdd5b1a2c45abd0c060367600000001000000000000001b0101010000000100000020901ae6a7989c7760" +
            "527f094da19a43c204f0d337182495740b1c67a996eb117b00000002000000000000001f010101000000020000002097" +
            "f5da223d5d27e092a81039152f51c6f3c6976c9550134a6a42642700bc91680000000300000000000000290100010000" +
            "00000000002004da7027ec57a691ed6498620fc1bb3d914df1d57f6e22c8e20a382d6ee06bd500000003000000000000" +
            "00000000002015aae165d9195ad240b7f453bff52c0283933a1d7a7d255ad8653ea158c8cd0700000002000000020000" +
            "00208554365826d74ffbf2d43c885042e05c403de56c1e11658a0aaddc5602a83ca8000000040000000400000020315a" +
            "a66fc8635e2a2945d100f5f50cfc9c7cf2ca2b1127b17f6dcbd4d22e6d489b2956b97584cde27f4f7d275e5b31184ab1" +
            "cfc7c354a4230957257d7cd0a178";
        private const string LegacySha256H7I21NextEncoding =
            "424453000000000100000007000000030000007f0000001600010000000700000020318b7e492064b91da9965c7dbd15" +
            "4b19c924c75e4da0440faecafe1fd2cf0bf60000000700000000000000209060f1a28478bd6db1dcd4e505578ec8c86e" +
            "f7d00bdd5b1a2c45abd0c06036760000000100000020dfbee072d17d2125ee77cbee01f278814ef8fcabac7c59473d7c" +
            "ca7d75ed83cc00000002000000206e06787015a3b3c772c64a75a415479c9e8791d7c30636312bf7e63b6fe3f0540000" +
            "00030000002038e66c578f3affa0384d0d37e034c6ba8ec0da607869aff741fe970d93b411890000000400000020f287" +
            "4d44455b127025c0aa718567ee143c959b2ad5a00961112c640413a7fe650000000500000020d86acbd184639d98f363" +
            "c9807663fb4a8dd575ca14ab1c3c84c99cfb54342ae70000000600000020f0b182c18e53e9744547cea840b40ec8a583" +
            "b688bab7d3d8caade9de37edb1840000000200000004000000030000000400000020d77abe569ccd335a57e8a6096efb" +
            "7b9ec2b84196162d3e5c00a41b1d47e095f90000000400000020ceba31d56b8aab2aaa57e678db60f9675008354011aa" +
            "20b6857f911d728d31c200000004000000209aa80635008ba716d7d6eaf3bdcbe197d411daccde2163bd0e6416c45923" +
            "bd6e00000005000000010000000500000020abd123fe4e8b476cf948e6514ec59937586c0d14f4a4f476386f8206d13b" +
            "6de200000000000000040000000000000000000000190101010000000000000020f70be51682e353b4719ac70c4fc2e0" +
            "ba4f1c6309792b18d3199c13f036aff1dd00000001000000000000001b0101010000000100000020901ae6a7989c7760" +
            "527f094da19a43c204f0d337182495740b1c67a996eb117b00000002000000000000001f010101000000020000002097" +
            "f5da223d5d27e092a81039152f51c6f3c6976c9550134a6a42642700bc916800000003000000010000002a0100010000" +
            "00010000002030a66c272567dab69b13d569a0e2e25afb83e41481a9e830e07a6a5c59da50e600000002000000020000" +
            "0002000000208554365826d74ffbf2d43c885042e05c403de56c1e11658a0aaddc5602a83ca800000004000000040000" +
            "0020315aa66fc8635e2a2945d100f5f50cfc9c7cf2ca2b1127b17f6dcbd4d22e6d4879205b1710aad80bb58174b179b2" +
            "892f5f7cedd34e8ad406b3e7d0517a750ee5";

        [Test]
        public void EncodingMatchesJava_Sha256()
        {
            CheckAgainstJava(new XmssParameters(4, NistObjectIdentifiers.IdSha256), 5, Sha256H4I5Root,
                Sha256H4I5Encoding, Sha256H4I5NextEncoding);
        }

        [Test]
        public void EncodingMatchesJava_Shake256_192()
        {
            CheckAgainstJava(new XmssParameters(6, NistObjectIdentifiers.IdShake256Len, 24), 11,
                Shake256192H6I11Root, Shake256192H6I11Encoding, Shake256192H6I11NextEncoding);
        }

        /// <summary>
        /// The state of a key bc-java 1.87 and earlier generated is built, encoded (as version 1) and advanced as
        /// those releases did: a stored key of theirs goes on walking the tree its public key was computed from.
        /// </summary>
        [Test]
        public void EncodingMatchesJava_Legacy_Sha256()
        {
            CheckAgainstJava(new XmssParameters(4, NistObjectIdentifiers.IdSha256).WithLegacy(true), 5,
                LegacySha256H4I5Root, LegacySha256H4I5Encoding, LegacySha256H4I5NextEncoding);
        }

        [Test]
        public void EncodingMatchesJava_Legacy_Shake256_192()
        {
            CheckAgainstJava(new XmssParameters(6, NistObjectIdentifiers.IdShake256Len, 24).WithLegacy(true), 11,
                LegacyShake256192H6I11Root, LegacyShake256192H6I11Encoding, LegacyShake256192H6I11NextEncoding);
        }

        /// <summary>
        /// A height 8 state at index 125 holds three nodes on its stack, so the order the stack is written in is
        /// part of what is compared.
        /// </summary>
        [Test]
        [Explicit] // slow: ~18s
        public void EncodingMatchesJava_Legacy_Sha256_StackOrder()
        {
            CheckAgainstJava(new XmssParameters(8, NistObjectIdentifiers.IdSha256).WithLegacy(true), 125,
                LegacySha256H8I125Root, LegacySha256H8I125Encoding, LegacySha256H8I125NextEncoding);
        }

        /// <summary>
        /// A height 7 state (k = 3) at index 21 keeps three nodes and retains at two heights, three nodes deep at
        /// one of them, so the order of both maps and of a retain queue is part of what is compared.
        /// </summary>
        [Test]
        public void EncodingMatchesJava_Legacy_Sha256_KeepAndRetainOrder()
        {
            CheckAgainstJava(new XmssParameters(7, NistObjectIdentifiers.IdSha256).WithLegacy(true), 21,
                LegacySha256H7I21Root, LegacySha256H7I21Encoding, LegacySha256H7I21NextEncoding);
        }

        /// <summary>
        /// A Java encoding decodes, re-encodes to the same bytes, and once its digest is named advances to the
        /// state Java advanced it to.
        /// </summary>
        [Test]
        public void JavaEncodingDecodesAndAdvances()
        {
            CheckDecodesAndAdvances(new XmssParameters(4, NistObjectIdentifiers.IdSha256), Sha256H4I5Encoding,
                Sha256H4I5Root, Sha256H4I5NextEncoding, false);
        }

        /// <summary>
        /// A version 1 encoding, written by bc-java 1.87 and earlier, decodes as the state of a legacy key: it is
        /// refused under the parameter set as SP 800-208 specifies it, whose one-time keys its tree was not built from,
        /// and advances, under the legacy parameter set, to the state those releases advanced it to.
        /// </summary>
        [Test]
        public void JavaLegacyEncodingDecodesAndAdvances()
        {
            CheckDecodesAndAdvances(new XmssParameters(4, NistObjectIdentifiers.IdSha256), LegacySha256H4I5Encoding,
                LegacySha256H4I5Root, LegacySha256H4I5NextEncoding, true);
        }

        /// <summary>
        /// A version this codec does not know is refused, rather than read as one of the two it does: the version is
        /// what says how the key's one-time keys are derived.
        /// </summary>
        [Test]
        public void UnknownStateVersionRefused()
        {
            XmssParameters p = new XmssParameters(4, NistObjectIdentifiers.IdSha256);
            byte[] publicSeed = Seed(p, 0x00);
            byte[] encoding = Hex.Decode(Sha256H4I5Encoding);
            byte[] body = Arrays.CopyOfRange(encoding, 0, encoding.Length - 32);

            foreach (uint version in new uint[]{ 0, 3, 0x80000001 })
            {
                byte[] modified = Arrays.Clone(body);
                Pack.UInt32_To_BE(version, modified, 4);
                IOException e = Assert.Throws<IOException>(
                    () => BdsStateCodec.DecodeBds(WithChecksum(modified, publicSeed), publicSeed));
                Assert.AreEqual("unsupported BDS state version", e.Message);
            }
        }

        private static void CheckDecodesAndAdvances(XmssParameters p, string encodingHex, string rootHex,
            string nextEncodingHex, bool legacy)
        {
            byte[] publicSeed = Seed(p, 0x00);
            byte[] encoding = Hex.Decode(encodingHex);

            Bds decoded = BdsStateCodec.DecodeBds(encoding, publicSeed);

            Assert.AreEqual(legacy, decoded.IsLegacy);
            Assert.AreEqual(5, decoded.Index);
            Assert.AreEqual(15, decoded.MaxIndex);
            Assert.IsTrue(Arrays.AreEqual(encoding, BdsStateCodec.Encode(decoded, publicSeed)));

            // the state's record and the parameter set have to agree
            InvalidOperationException e = Assert.Throws<InvalidOperationException>(
                () => decoded.Validate(p.WithLegacy(!legacy), 5));
            Assert.AreEqual("BDS state does not match XMSS parameters", e.Message);

            XmssParameters keyParams = p.WithLegacy(legacy);
            decoded.Validate(keyParams, 5);
            decoded.ValidateRoot(Hex.Decode(rootHex));

            Bds next = decoded.WithWotsDigest(keyParams.TreeDigestOid, keyParams.TreeDigestSize)
                .GetNextState(publicSeed, Seed(p, 0x80), new byte[32]);

            Assert.IsTrue(Arrays.AreEqual(Hex.Decode(nextEncodingHex), BdsStateCodec.Encode(next, publicSeed)));
        }

        [Test]
        public void SerializeAndDeserializeDispatchOnTheEncoding()
        {
            XmssParameters p = new XmssParameters(4, NistObjectIdentifiers.IdSha256);
            byte[] publicSeed = Seed(p, 0x00);
            byte[] encoding = Hex.Decode(LegacySha256H4I5Encoding);

            Bds state = (Bds)XmssUtilities.Deserialize(encoding, typeof(Bds), publicSeed);

            Assert.IsTrue(Arrays.AreEqual(encoding, XmssUtilities.Serialize(state, publicSeed)));

            // a map magic in front of what is asked for as a single state
            byte[] mapMagic = Arrays.Clone(encoding);
            mapMagic[2] = 0x4d;
            Assert.Throws<IOException>(() => XmssUtilities.Deserialize(mapMagic, typeof(Bds), publicSeed));

            // no magic at all: Java would hand this to its legacy object-serialization reader, which is not ported
            byte[] noMagic = Arrays.Clone(encoding);
            noMagic[0] ^= 0x01;
            Assert.Throws<IOException>(() => XmssUtilities.Deserialize(noMagic, typeof(Bds), publicSeed));

            Assert.Throws<ArgumentException>(() => XmssUtilities.Serialize("not a state", publicSeed));
            Assert.Throws<ArgumentException>(() => XmssUtilities.Serialize(null, publicSeed));
        }

        /// <summary>
        /// Every proper prefix of an encoding is refused with an <see cref="IOException"/>, both as it stands - the
        /// checksum stops it - and with the checksum recomputed over the prefix, which takes it past the checksum to
        /// the reader, which has to run out of data with an <see cref="IOException"/> as well.
        /// </summary>
        [Test]
        public void TruncatedEncodingsAreRefused()
        {
            XmssParameters p = new XmssParameters(4, NistObjectIdentifiers.IdSha256);
            byte[] publicSeed = Seed(p, 0x00);
            byte[] encoding = Hex.Decode(LegacySha256H4I5Encoding);
            int bodyLength = encoding.Length - 32;

            for (int len = 0; len < encoding.Length; len++)
            {
                byte[] prefix = Arrays.CopyOfRange(encoding, 0, len);

                Assert.Catch<IOException>(() => BdsStateCodec.DecodeBds(prefix, publicSeed), "prefix " + len);
            }

            for (int len = 0; len < bodyLength; len++)
            {
                byte[] rechecked = WithChecksum(Arrays.CopyOfRange(encoding, 0, len), publicSeed);

                Assert.Catch<IOException>(() => BdsStateCodec.DecodeBds(rechecked, publicSeed), "body " + len);
            }

            Assert.Catch<IOException>(() => BdsStateCodec.DecodeBds(null, publicSeed));
        }

        /// <summary>
        /// Trailing data inside the checksummed body, and every single-byte change to the body with the checksum
        /// recomputed, is either refused with an <see cref="IOException"/> or decodes to a state that still passes
        /// the structural checks - never anything else.
        /// </summary>
        [Test]
        public void RecheckedBodyCorruptionsFailCleanly()
        {
            XmssParameters p = new XmssParameters(4, NistObjectIdentifiers.IdSha256);
            byte[] publicSeed = Seed(p, 0x00);
            byte[] encoding = Hex.Decode(LegacySha256H4I5Encoding);
            byte[] body = Arrays.CopyOfRange(encoding, 0, encoding.Length - 32);

            byte[] trailing = WithChecksum(Arrays.Append(body, 0x00), publicSeed);
            IOException e = Assert.Throws<IOException>(() => BdsStateCodec.DecodeBds(trailing, publicSeed));
            Assert.AreEqual("unexpected data at end of BDS state", e.Message);

            foreach (byte flip in new byte[]{ 0x01, 0x80, 0xff })
            {
                for (int i = 0; i < body.Length; i++)
                {
                    byte[] corrupt = Arrays.Clone(body);
                    corrupt[i] ^= flip;
                    byte[] rechecked = WithChecksum(corrupt, publicSeed);

                    try
                    {
                        BdsStateCodec.DecodeBds(rechecked, publicSeed).Validate();
                    }
                    catch (IOException)
                    {
                    }
                }
            }
        }

        [Test]
        public void EncodingSizeBounds()
        {
            Assert.Throws<IOException>(() => BdsStateCodec.CheckEncodingSize(null));
            Assert.Throws<IOException>(() => BdsStateCodec.CheckEncodingSize(new byte[7]));
            BdsStateCodec.CheckEncodingSize(new byte[8]);
            BdsStateCodec.CheckEncodingSize(new byte[4 * 1024 * 1024]);
            Assert.Throws<IOException>(() => BdsStateCodec.CheckEncodingSize(new byte[4 * 1024 * 1024 + 1]));
        }

        /// <summary>
        /// A state map that has just been decoded carries no WOTS+ instance in any of its layers until a digest is
        /// named for it. Copying one before that, then naming the digest on the copy, and handing one straight to
        /// the key builder with no digest named at all, all leave a state map a key can sign through.
        /// </summary>
        [Test]
        public void TestDecodedStateMapCanBeCopiedBeforeItsDigestIsNamed()
        {
            XmssMTParameters parameters = new XmssMTParameters(MTHeight, MTLayers, new Sha256Digest());
            XmssMTPrivateKeyParameters privKey = GenerateMTKey(parameters);

            byte[] encoded = XmssEngine.GetEncodedBdsState(privKey.GetBdsState(), privKey.GetPublicSeed());
            BdsStateMap decoded = XmssEngine.GetBdsStateMapFromEncoding(encoded, privKey.GetPublicSeed());

            // the copy constructor, on a map no digest has been named for
            BdsStateMap copy = new BdsStateMap(decoded, decoded.MaxIndex);

            Assert.AreEqual(decoded.MaxIndex, copy.MaxIndex);

            // and the digest named afterwards, on the copy - the resulting map signs, so what came back is a state
            // and not a shell
            SignsThrough(KeyOn(parameters, privKey,
                copy.WithWotsDigest(parameters.TreeDigestOid, parameters.TreeDigestSize)));

            // and straight to the builder with no digest named at all. Signing past the first subtree is the half
            // that matters: a top layer state with no WOTS+ instance is not read until the layer below it runs out
            // of leaves, so one signature says nothing about it.
            SignsThrough(KeyOn(parameters, privKey, decoded));
        }

        /*
         * A state map as bc-java wrote it: the traversal state of the XMSS^MT SHA-256 h4/d2 key of
         * XmssMTPrivateKeyTests.JavaVectors_Sha256_H4D2 after one signature, taken from that key's encoding. Its
         * public seed is 0x40, 0x41, ..., 0x5f, and its two layers are each a height 2 state. The first is
         * bc-java 70ece0fdc's, version 2; the Legacy one is e40316b's, version 1, from JavaVectors_Legacy_Sha256_H4D2.
         */
        private const string Sha256H4D2Priv1StateMap =
            "42444d0000000002000000000000000f0000000200000000000000020000000200000003000000010001000000020000" +
            "002008716fd60cef6ff802b665f1efc2e8587f9f2b09117d9a3ec2749dc73a6fd03c000000020000000000000020c6a3" +
            "fcd5b7c3048a3063dadc1f4fc429796c12365009651c174226e2d5baf4c00000000100000020cefe1c92752f4bfd78cd" +
            "0def71f15478f8c74388d8a430a481f4137833110f66000000010000000000000001000000000000002013176f9bafe7" +
            "d8bbb6936f59119d18d5c29f5033630d57ba8a03e775e7ad5fc100000000000000000000000100000000000000000000" +
            "00209221f8c38d423ba9d07078692d30d7ea3a8fd86bb7d79a8df17b1b2756c7b9840000000100000002000000020000" +
            "000300000000000100000002000000204754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9" +
            "000000020000000000000020bcd0e2a8fa5b8fbcfb9d13ccf6765b79fdcb9fea3a5cd3644f668fab422e4e2b00000001" +
            "00000020147eb735e5267f74efd72fc98c25a67e65cc759de26fa06ed5df89438cefc0cf000000010000000000000001" +
            "000000000000002073a5dd43d0ebe0466464de7c106f6cca0ab275a307ba54ea5d4cae01ccd1b8c30000000000000000" +
            "0000000065bfe5e59481a192f8821834be171838631b77b74c5af910868fd1de19d61fca";

        private const string LegacySha256H4D2Priv1StateMap =
            "42444d0000000001000000000000000f00000002000000000000000200000002000000030000000100010000000200" +
            "000020459a423afd247679ab8102df23c4e781f3a8df70a3d54403bffbed62bce8d3730000000200000000000000200c" +
            "9f44bad769c5866af8d63b5f84adaa6a404aacddef42ebc96f7e9f7460b07f0000000100000020e27018bee1e998af86" +
            "1210b1037bfd8ac9b74df3f14a76d40721e9059be195f500000001000000000000000100000000000000201c00478182" +
            "7c563cab8ad5b6ac41dcd569d3c0a6115417692b8fd580680ab2180000000000000000000000010000000000000000000" +
            "000202caf15d3d48449094727d18cabe762d012b82643b52ddbeed788b06e37bb916300000001000000020000000200" +
            "0000030000000000010000000200000020cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d2042376217" +
            "9900000002000000000000002033f925bca69b9e81c6153d57b8346b23cceca97a2b851b81f598b06e6b114414000000" +
            "0100000020403421e4177823bbbc1b3c7056f9a5949f7d5721fecad65c64ea4f7b64fb73690000000100000000000000" +
            "010000000000000020e12c101fd563e637d92ff2794e16d2c827dffe463f3f2f328b903f5c0375f64c000000000000000" +
            "00000000097195a6d78234c5c77c32049afd776f9a68a466dfccf0210c813d2fe9b7917dc";

        /// <summary>
        /// The Java state map decodes, to two layer states carrying the maximum index it recorded and the version it
        /// was written in, and encodes back to the same bytes.
        /// </summary>
        [Test]
        public void StateMapEncodingMatchesJava()
        {
            CheckStateMapEncoding(Sha256H4D2Priv1StateMap, false);
        }

        [Test]
        public void StateMapEncodingMatchesJava_Legacy()
        {
            CheckStateMapEncoding(LegacySha256H4D2Priv1StateMap, true);
        }

        private static void CheckStateMapEncoding(string hex, bool legacy)
        {
            byte[] publicSeed = MTPublicSeed();
            byte[] encoding = Hex.Decode(hex);

            BdsStateMap map = BdsStateCodec.DecodeBdsStateMap(encoding, publicSeed);

            Assert.AreEqual(legacy, map.IsLegacy);
            Assert.AreEqual(15, map.MaxIndex);
            Assert.AreEqual(1, map.Get(0).Index);
            Assert.AreEqual(0, map.Get(1).Index);
            Assert.AreEqual(legacy, map.Get(0).IsLegacy);
            Assert.AreEqual(legacy, map.Get(1).IsLegacy);
            Assert.IsNull(map.Get(2));
            Assert.IsTrue(Arrays.AreEqual(encoding, BdsStateCodec.Encode(map, publicSeed)));

            // and once the digest is named, as a key does with it, it still encodes the same
            BdsStateMap named = map.WithWotsDigest(NistObjectIdentifiers.IdSha256, 32);
            Assert.IsTrue(Arrays.AreEqual(encoding, XmssUtilities.Serialize(named, publicSeed)));

            // no layer sits on the last leaf of a subtree at index 1, so the secret seed is never read
            XmssMTParameters parameters = new XmssMTParameters(4, 2, NistObjectIdentifiers.IdSha256);
            named.Validate(parameters.WithLegacy(legacy), 1L, publicSeed, new byte[32]);

            // and under the other kind of parameter set it is refused, a map with no layers as much as this one
            InvalidOperationException e = Assert.Throws<InvalidOperationException>(
                () => named.Validate(parameters.WithLegacy(!legacy), 1L, publicSeed, new byte[32]));
            Assert.AreEqual("BDS state map does not match XMSSMT parameters", e.Message);
            e = Assert.Throws<InvalidOperationException>(
                () => new BdsStateMap(15L, !legacy).Validate(parameters.WithLegacy(!legacy)));
            Assert.AreEqual("BDS state map does not match XMSSMT parameters", e.Message);
        }

        [Test]
        public void StateMapSerializeAndDeserializeDispatchOnTheEncoding()
        {
            byte[] publicSeed = MTPublicSeed();
            byte[] mapEncoding = Hex.Decode(Sha256H4D2Priv1StateMap);
            byte[] bdsEncoding = Hex.Decode(Sha256H4I5Encoding);
            byte[] bdsSeed = Seed(new XmssParameters(4, NistObjectIdentifiers.IdSha256), 0x00);

            BdsStateMap map = (BdsStateMap)XmssUtilities.Deserialize(mapEncoding, typeof(BdsStateMap), publicSeed);
            Assert.IsTrue(Arrays.AreEqual(mapEncoding, XmssUtilities.Serialize(map, publicSeed)));

            // each family's encoding refused where the other family's is asked for
            IOException e = Assert.Throws<IOException>(
                () => XmssUtilities.Deserialize(mapEncoding, typeof(Bds), publicSeed));
            Assert.AreEqual("unexpected BDS state map encoding", e.Message);
            e = Assert.Throws<IOException>(() => XmssUtilities.Deserialize(bdsEncoding, typeof(BdsStateMap), bdsSeed));
            Assert.AreEqual("unexpected BDS state encoding", e.Message);

            // and a state map bound to another key's public seed
            byte[] otherSeed = Arrays.Clone(publicSeed);
            otherSeed[0] ^= 1;
            e = Assert.Throws<IOException>(() => BdsStateCodec.DecodeBdsStateMap(mapEncoding, otherSeed));
            Assert.AreEqual("BDS state checksum does not match", e.Message);
        }

        /// <summary>
        /// Every proper prefix of a state map encoding, as it stands and with the checksum recomputed over it, and
        /// every single-byte change to its body with the checksum recomputed, is refused with an
        /// <see cref="IOException"/> or decodes to a map whose layers still pass the structural checks.
        /// </summary>
        [Test]
        public void StateMapTruncationsAndCorruptionsFailCleanly()
        {
            byte[] publicSeed = MTPublicSeed();
            byte[] encoding = Hex.Decode(Sha256H4D2Priv1StateMap);
            byte[] body = Arrays.CopyOfRange(encoding, 0, encoding.Length - 32);

            for (int len = 0; len < encoding.Length; len++)
            {
                byte[] prefix = Arrays.CopyOfRange(encoding, 0, len);

                Assert.Catch<IOException>(() => BdsStateCodec.DecodeBdsStateMap(prefix, publicSeed), "prefix " + len);
            }
            for (int len = 0; len < body.Length; len++)
            {
                byte[] rechecked = WithChecksum(Arrays.CopyOfRange(body, 0, len), publicSeed);

                Assert.Catch<IOException>(() => BdsStateCodec.DecodeBdsStateMap(rechecked, publicSeed),
                    "body " + len);
            }

            byte[] trailing = WithChecksum(Arrays.Append(body, 0x00), publicSeed);
            IOException e = Assert.Throws<IOException>(() => BdsStateCodec.DecodeBdsStateMap(trailing, publicSeed));
            Assert.AreEqual("unexpected data at end of BDS state", e.Message);

            foreach (byte flip in new byte[]{ 0x01, 0x80, 0xff })
            {
                for (int i = 0; i < body.Length; i++)
                {
                    byte[] corrupt = Arrays.Clone(body);
                    corrupt[i] ^= flip;
                    byte[] rechecked = WithChecksum(corrupt, publicSeed);

                    try
                    {
                        BdsStateMap map = BdsStateCodec.DecodeBdsStateMap(rechecked, publicSeed);
                        for (int layer = 0; layer != 2; layer++)
                        {
                            map.Get(layer)?.Validate();
                        }
                    }
                    catch (IOException)
                    {
                    }
                }
            }
        }

        /// <summary>
        /// The state map's own header: a maximum index no key can carry, a layer count past the bound, and layers
        /// out of order or repeated are each refused by name.
        /// </summary>
        [Test]
        public void StateMapHeaderRefusals()
        {
            byte[] publicSeed = MTPublicSeed();
            byte[] body = Arrays.CopyOfRange(Hex.Decode(Sha256H4D2Priv1StateMap), 0,
                Hex.Decode(Sha256H4D2Priv1StateMap).Length - 32);

            // magic(4) || version(4) || maxIndex(8) || count(4) || layer(4) || state ...
            byte[] negative = Arrays.Clone(body);
            negative[8] = 0x80;
            CheckMapRefused(negative, publicSeed, "negative BDS state map maxIndex");

            byte[] tooMany = Arrays.Clone(body);
            tooMany[19] = 65;
            CheckMapRefused(tooMany, publicSeed, "BDS state map size out of bounds");

            byte[] negativeCount = Arrays.Clone(body);
            negativeCount[16] = 0xff;
            CheckMapRefused(negativeCount, publicSeed, "BDS state map size out of bounds");

            // the second layer renumbered to the first's number, then below it
            int secondLayer = SecondLayerOffset(body);
            foreach (byte layer in new byte[]{ 0, 0xff })
            {
                byte[] reordered = Arrays.Clone(body);
                for (int i = 0; i != 4; i++)
                {
                    reordered[secondLayer + i] = layer;
                }
                CheckMapRefused(reordered, publicSeed, "invalid BDS state map layer");
            }

            // and an empty map, which is what a spent key carries, still decodes
            byte[] empty = Arrays.CopyOfRange(body, 0, 20);
            empty[19] = 0;
            Assert.AreEqual(15, BdsStateCodec.DecodeBdsStateMap(WithChecksum(empty, publicSeed), publicSeed)
                .MaxIndex);
        }

        /// <summary>
        /// Where the second layer's number sits in the state map body: after the header, the first layer's number,
        /// and the first layer's state, whose length is found by encoding that state on its own.
        /// </summary>
        private static int SecondLayerOffset(byte[] body)
        {
            byte[] publicSeed = MTPublicSeed();
            BdsStateMap map = BdsStateCodec.DecodeBdsStateMap(WithChecksum(body, publicSeed), publicSeed);
            // magic, version and checksum framing the single state's encoding, against the map's per layer body
            int firstStateLength = BdsStateCodec.Encode(map.Get(0), publicSeed).Length - 8 - 32;
            int offset = 20 + 4 + firstStateLength;
            Assert.AreEqual(1, (int)Org.BouncyCastle.Crypto.Utilities.Pack.BE_To_UInt32(body, offset));
            return offset;
        }

        private static void CheckMapRefused(byte[] body, byte[] publicSeed, string message)
        {
            IOException e = Assert.Throws<IOException>(
                () => BdsStateCodec.DecodeBdsStateMap(WithChecksum(body, publicSeed), publicSeed));
            Assert.AreEqual(message, e.Message);
        }

        private static byte[] MTPublicSeed()
        {
            byte[] seed = new byte[32];
            for (int i = 0; i < seed.Length; i++)
            {
                seed[i] = (byte)(0x40 + i);
            }
            return seed;
        }

        private const int MTHeight = 4;
        private const int MTLayers = 2;

        /// <summary>
        /// The key <paramref name="privKey"/>'s fields describe, carrying the given traversal state, through the
        /// builder setter that copies what it is given.
        /// </summary>
        private static XmssMTPrivateKeyParameters KeyOn(XmssMTParameters parameters,
            XmssMTPrivateKeyParameters privKey, BdsStateMap state)
        {
            return new XmssMTPrivateKeyParameters.Builder(parameters)
                .WithSecretKeySeed(privKey.GetSecretKeySeed()).WithSecretKeyPrf(privKey.GetSecretKeyPrf())
                .WithPublicSeed(privKey.GetPublicSeed()).WithRoot(privKey.GetRoot())
                .WithIndex(privKey.Index)
                .WithBdsState(state).Build();
        }

        private static XmssMTPrivateKeyParameters GenerateMTKey(XmssMTParameters parameters)
        {
            XmssMTKeyPairGenerator kpg = new XmssMTKeyPairGenerator();

            kpg.Init(new XmssMTKeyGenerationParameters(new SecureRandom(), parameters));

            return (XmssMTPrivateKeyParameters)kpg.GenerateKeyPair().Private;
        }

        /// <summary>
        /// Sign with the key over more leaves than one subtree holds, so that every layer above the bottom one is
        /// advanced at least once - which is where a state a WOTS+ instance was never built for is first read.
        /// </summary>
        private static void SignsThrough(XmssMTPrivateKeyParameters privKey)
        {
            XmssMTSigner signer = new XmssMTSigner();
            XmssMTPrivateKeyParameters key = privKey;
            int leavesPerSubtree = 1 << (MTHeight / MTLayers);

            for (int i = 0; i != leavesPerSubtree + 1; i++)
            {
                signer.Init(true, key);
                signer.BlockUpdate(new byte[]{ (byte)i }, 0, 1);

                Assert.IsNotNull(signer.GenerateSignature());

                key = (XmssMTPrivateKeyParameters)signer.GetUpdatedPrivateKey();
            }
        }

        private static void CheckAgainstJava(XmssParameters p, int index, string root, string encoding,
            string nextEncoding)
        {
            byte[] publicSeed = Seed(p, 0x00);
            byte[] secretSeed = Seed(p, 0x80);

            Bds state = new Bds(p, publicSeed, secretSeed, new byte[32], index);

            Assert.AreEqual(index, state.Index);
            Assert.IsTrue(Arrays.AreEqual(Hex.Decode(root), state.Root.GetValue()));
            Assert.IsTrue(Arrays.AreEqual(Hex.Decode(encoding), BdsStateCodec.Encode(state, publicSeed)));

            Bds next = state.GetNextState(publicSeed, secretSeed, new byte[32]);

            Assert.IsTrue(Arrays.AreEqual(Hex.Decode(nextEncoding), BdsStateCodec.Encode(next, publicSeed)));
            // the state it was taken from is not moved by it
            Assert.IsTrue(Arrays.AreEqual(Hex.Decode(encoding), BdsStateCodec.Encode(state, publicSeed)));
        }

        internal static byte[] Seed(XmssParameters p, int start)
        {
            byte[] seed = new byte[p.TreeDigestSize];
            for (int i = 0; i < seed.Length; i++)
            {
                seed[i] = (byte)(start + i);
            }
            return seed;
        }

        /// <summary>
        /// The body with the checksum the codec puts after it: SHA-256 of the public seed and the body.
        /// </summary>
        internal static byte[] WithChecksum(byte[] body, byte[] publicSeed)
        {
            Sha256Digest digest = new Sha256Digest();
            digest.BlockUpdate(publicSeed, 0, publicSeed.Length);
            digest.BlockUpdate(body, 0, body.Length);

            byte[] result = new byte[body.Length + 32];
            Array.Copy(body, 0, result, 0, body.Length);
            digest.DoFinal(result, body.Length);
            return result;
        }
    }
}
