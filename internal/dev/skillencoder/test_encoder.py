"""Integration checks with local pinned weights. Set MINILM_DIR to enable."""
import os
import unittest

import numpy as np


@unittest.skipUnless(os.environ.get("MINILM_DIR"), "requires a local MiniLM snapshot")
class EncoderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from encoder import Encoder
        cls.model = Encoder(os.environ["MINILM_DIR"])

    def test_tail_and_padding(self):
        docs = ["cat " * 254, "cat " * 254 + "dog"]
        batches = list(self.model.windows(docs))
        self.assertEqual(len(batches), 1)
        owners, ids = batches[0]
        self.assertEqual(owners, [0, 1, 1])
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(ids[2].index(102), 34)
        for text in ("", " ", "bad\0text"):
            with self.assertRaises(ValueError):
                list(self.model.windows([text]))

    def test_mean_pool_semantics(self):
        a = "A child is playing with a puppy."
        b = "A little kid plays with a dog."
        c = "The price of oil rose on global markets."
        x, idx = self.model.encode([a, b, c, a])
        np.testing.assert_array_equal(idx, np.arange(4))
        np.testing.assert_allclose(np.linalg.norm(x, axis=1), 1., atol=1e-5)
        np.testing.assert_allclose(x[0], x[3], atol=1e-5)
        self.assertGreater(float(x[0] @ x[1]), float(x[0] @ x[2]) + .25)
        solo, _ = self.model.encode([a])
        self.assertGreater(float(solo[0] @ x[0]), .9999)


if __name__ == "__main__":
    unittest.main()
