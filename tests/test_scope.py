import unittest

from ciby.exceptions import ScopeViolation
from ciby.scope import Scope


class TestScope(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_dict(
            {
                "domains": ["acme.example"],
                "cidrs": ["203.0.113.0/24"],
                "exclude_domains": ["vip.acme.example"],
                "exclude_cidrs": ["203.0.113.200/29"],
            }
        )

    def test_domain_and_subdomain_in_scope(self):
        self.assertTrue(self.scope.is_in_scope("acme.example"))
        self.assertTrue(self.scope.is_in_scope("app.acme.example"))
        self.assertTrue(self.scope.is_in_scope("https://app.acme.example/login"))

    def test_out_of_scope_domain(self):
        self.assertFalse(self.scope.is_in_scope("google.com"))
        self.assertFalse(self.scope.is_in_scope("acme.example.evil.com"))

    def test_ip_in_cidr(self):
        self.assertTrue(self.scope.is_in_scope("203.0.113.10"))
        self.assertFalse(self.scope.is_in_scope("203.0.114.10"))

    def test_exclusions_win(self):
        self.assertFalse(self.scope.is_in_scope("vip.acme.example"))
        self.assertFalse(self.scope.is_in_scope("203.0.113.201"))

    def test_loopback_blocked(self):
        self.assertFalse(self.scope.is_in_scope("127.0.0.1"))

    def test_check_raises(self):
        with self.assertRaises(ScopeViolation):
            self.scope.check("fora-do-escopo.com")
        self.scope.check("acme.example")  # não levanta

    def test_host_port_and_url_parsing(self):
        self.assertTrue(self.scope.is_in_scope("acme.example:8080"))
        self.assertTrue(self.scope.is_in_scope("http://acme.example:8080/x"))


if __name__ == "__main__":
    unittest.main()
