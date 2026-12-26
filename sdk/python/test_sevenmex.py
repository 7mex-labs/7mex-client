import unittest
from decimal import Decimal
from sevenmex import (
    SevenMexClient,
    SevenMexError,
    decimal_to_scaled_int,
    resolve_market,
    resolve_side,
    sign_request,
)


class TestSevenMexSdk(unittest.TestCase):
    def test_market_and_side_resolution(self):
        self.assertEqual(resolve_market("BTC-PERP"), 0)
        self.assertEqual(resolve_market("eth"), 1)
        self.assertEqual(resolve_market(2), 2)
        self.assertEqual(resolve_side("buy"), 0)
        self.assertEqual(resolve_side("short"), 1)
        with self.assertRaises(ValueError):
            resolve_market("DOGE-PERP")

    def test_exact_fixed_point_conversion_rejects_floats(self):
        self.assertEqual(decimal_to_scaled_int("61.64", 100), 6164)
        self.assertEqual(decimal_to_scaled_int(Decimal("0.02"), 100), 2)
        self.assertEqual(decimal_to_scaled_int("49500", 1), 49500)
        with self.assertRaises(TypeError):
            decimal_to_scaled_int(61.64, 100)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            decimal_to_scaled_int("61.645", 100)  # sub-tick rejected

    def test_hmac_signature_deterministic(self):
        sig = sign_request("sk_test", "1700000000000", "POST", "/api/order", '{"market":2}')
        self.assertEqual(len(sig), 64)
        self.assertEqual(sig, sign_request("sk_test", "1700000000000", "POST", "/api/order", '{"market":2}'))

    def test_unauthenticated_guard(self):
        cli = SevenMexClient(profile="__nonexistent_profile_test__")
        with self.assertRaises(SevenMexError):
            cli.account()


if __name__ == "__main__":
    unittest.main()
