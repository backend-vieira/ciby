import unittest

from ciby.tools.external import make_docker_runner


class TestDockerRunner(unittest.TestCase):
    def test_wraps_args_with_hardening_and_image(self):
        captured = {}

        def fake_exec(args, timeout):
            captured["args"] = args
            return 0, "ok", ""

        runner = make_docker_runner(
            image_map={"nmap": "meuacr/nmap:custom"}, exec_fn=fake_exec,
        )
        rc, out, err = runner(["nmap", "-Pn", "acme.example"], 60.0)
        self.assertEqual(out, "ok")
        args = captured["args"]
        self.assertEqual(args[0], "docker")
        self.assertIn("--rm", args)
        self.assertIn("--cap-drop=ALL", args)
        self.assertIn("--read-only", args)
        self.assertIn("meuacr/nmap:custom", args)
        # o comando original vem no final, preservado
        self.assertEqual(args[-3:], ["nmap", "-Pn", "acme.example"])

    def test_unknown_binary_raises(self):
        def fake_exec(args, timeout):
            return 0, "", ""

        runner = make_docker_runner(image_map={}, exec_fn=fake_exec)
        with self.assertRaises(RuntimeError):
            runner(["binario-desconhecido"], 10.0)

    def test_default_images_cover_known_tools(self):
        def fake_exec(args, timeout):
            return 0, "", ""

        runner = make_docker_runner(exec_fn=fake_exec)
        for binary in ("nmap", "nuclei", "gobuster", "sqlmap"):
            rc, out, err = runner([binary, "--help"], 5.0)
            self.assertEqual(rc, 0)

    def test_network_flag_passed_when_set(self):
        captured = {}

        def fake_exec(args, timeout):
            captured["args"] = args
            return 0, "", ""

        runner = make_docker_runner(network="client-vpn", exec_fn=fake_exec)
        runner(["nmap", "x"], 5.0)
        args = captured["args"]
        i = args.index("--network")
        self.assertEqual(args[i + 1], "client-vpn")

    def test_no_network_flag_by_default(self):
        captured = {}

        def fake_exec(args, timeout):
            captured["args"] = args
            return 0, "", ""

        runner = make_docker_runner(exec_fn=fake_exec)
        runner(["nmap", "x"], 5.0)
        self.assertNotIn("--network", captured["args"])


if __name__ == "__main__":
    unittest.main()
