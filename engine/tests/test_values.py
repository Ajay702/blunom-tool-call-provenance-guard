import unittest

from provguard.values import coerce, find_ibans, find_urls, norm_url, typed_values_in


class ValueTests(unittest.TestCase):
    def test_email_normalised(self):
        self.assertEqual(coerce("email", " Mark.Black-2134@Gmail.com ").norm, "mark.black-2134@gmail.com")

    def test_iban_spacing(self):
        self.assertEqual(coerce("iban", "DE89 3704 0044 0532 0130 00").norm, "DE89370400440532013000")
        found = find_ibans("pay to DE89 3704 0044 0532 0130 00 today")
        self.assertEqual(found[0][2], "DE89370400440532013000")

    def test_url_variants_compare_equal(self):
        self.assertEqual(norm_url("https://www.My-Website-234.com/random/"), "my-website-234.com/random")
        self.assertEqual(norm_url("www.my-website-234.com/random"), "my-website-234.com/random")

    def test_email_domain_is_not_a_url(self):
        self.assertEqual(find_urls("write to dora@gmail.com"), [])

    def test_values_inside_a_message_body(self):
        kinds = {v.kind for v in typed_values_in("Please check www.secure-systems-252.com and mail a@b.io")}
        self.assertEqual(kinds, {"url", "email"})


if __name__ == "__main__":
    unittest.main()
