import unittest

import numpy as np

from head import cutoff, fit, pool, predict


class HeadTests(unittest.TestCase):
    def test_duplicates_and_stability(self):
        val, grad = pool(np.array([1000., 1000., -1000.]), np.array([0, 0, 1]))
        np.testing.assert_allclose(val, [1000, -1000])
        np.testing.assert_allclose(grad, [.5, .5, 1])

    def test_gradient(self):
        z, index = np.array([1., -2., 4.]), np.array([0, 0, 1])
        _, g = pool(z, index)
        for i in range(len(z)):
            d = np.eye(3)[i] * 1e-6
            approx = (pool(z+d, index)[0].sum() - pool(z-d, index)[0].sum()) / 2e-6
            self.assertAlmostEqual(g[i], approx)

    def test_learning(self):
        x = np.array([[1., 0.], [1., 0.], [-1., 1.]])
        owners = np.array([0, 0, 1])
        weights, bias = fit(x, owners, np.array([0, 1]))
        prob, _ = predict(x, owners, weights, bias)
        self.assertLess(prob[0], 0.1)
        self.assertGreater(prob[1], 0.9)

    def test_strict_threshold(self):
        scores = np.array([.81, .7, .8, .2])
        y = np.array([1, 0, 0, 1])
        t = cutoff(scores, y)
        self.assertEqual(t, .8)
        self.assertFalse((scores[y == 0] > t).any())
        with self.assertRaises(ValueError):
            cutoff(scores, np.ones_like(y))


if __name__ == "__main__":
    unittest.main()
