import unittest

from uds_decoder import IsoTpDecoder, decode_uds_payload, parse_can_id_filter


class UdsDecoderTests(unittest.TestCase):
    def test_decodes_single_frame_positive_response(self):
        decoder = IsoTpDecoder()
        payload = decoder.feed(0x7E8, bytes.fromhex("06 62 F1 90 12 34 56 00"))

        self.assertEqual(
            payload,
            bytes.fromhex("62 F1 90 12 34 56"),
        )
        self.assertIn("DID 0xF190", decode_uds_payload(payload))

    def test_decodes_negative_response_code(self):
        self.assertIn(
            "conditionsNotCorrect",
            decode_uds_payload(bytes.fromhex("7F 22 22")),
        )

    def test_reassembles_first_and_consecutive_frames(self):
        decoder = IsoTpDecoder()
        self.assertIsNone(decoder.feed(0x7E8, bytes.fromhex("10 0A 62 F1 90 01 02 03")))

        payload = decoder.feed(0x7E8, bytes.fromhex("21 04 05 06 07 08 00 00"))

        self.assertEqual(payload, bytes.fromhex("62 F1 90 01 02 03 04 05 06 07"))

    def test_discards_consecutive_frame_with_wrong_sequence(self):
        decoder = IsoTpDecoder()
        decoder.feed(0x7E8, bytes.fromhex("10 0A 62 F1 90 01 02 03"))

        self.assertIsNone(decoder.feed(0x7E8, bytes.fromhex("22 04 05 06 07 08 00 00")))
        self.assertIsNone(decoder.feed(0x7E8, bytes.fromhex("21 04 05 06 07 08 00 00")))

    def test_ignores_zero_length_first_frame(self):
        decoder = IsoTpDecoder()

        self.assertIsNone(decoder.feed(0x7E8, bytes.fromhex("10 00 62 F1 90 00 00 00")))
        self.assertIsNone(decoder.feed(0x7E8, bytes.fromhex("21 01 02 03 04 05 06 07")))

    def test_parses_comma_separated_can_ids(self):
        self.assertEqual(parse_can_id_filter("7E8, 0x7e9"), {0x7E8, 0x7E9})
        self.assertIsNone(parse_can_id_filter(""))

    def test_rejects_invalid_can_id_filter(self):
        with self.assertRaises(ValueError):
            parse_can_id_filter("7E8,xyz")


if __name__ == "__main__":
    unittest.main()
