#!/usr/bin/env python3
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sshconfdoctor as scd


class Audit(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o700)
        self.cfg = os.path.join(self.dir, "config")

    def write(self, text, name="config", mode=0o600):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def levels(self, findings):
        return [(f.level, f.message) for f in findings]

    def test_clean_config_no_findings(self):
        key = self.write("not-a-real-key", "id_test", 0o600)
        self.write("Host web\n  HostName example.com\n  User deploy\n"
                   "  IdentityFile %s\nHost *\n  ServerAliveInterval 60\n"
                   % key)
        findings, _ = scd.audit(self.cfg, home=self.dir, ssh_home=self.dir)
        self.assertEqual(findings, [])

    def test_missing_and_open_identity_and_pub(self):
        open_key = self.write("x", "id_open", 0o644)
        self.write("Host a\n  IdentityFile %s/nope\n"
                   "Host b\n  IdentityFile %s\n"
                   "Host c\n  IdentityFile ~/.ssh/id.pub\n"
                   % (self.dir, open_key))
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("does not exist" in m for m in msgs))
        self.assertTrue(any("too open" in m for m in msgs))
        self.assertTrue(any("public key" in m for m in msgs))

    def test_wildcard_first_shadows_later_host(self):
        self.write("Host *\n  User root\nHost web\n  User deploy\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("never takes effect" in m and "web" in m
                            for m in msgs))

    def test_specific_first_then_wildcard_no_shadow(self):
        self.write("Host web\n  User deploy\nHost *\n  User root\n")
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])

    def test_identityfile_accumulates_not_shadowed(self):
        k1 = self.write("x", "k1", 0o600)
        k2 = self.write("x", "k2", 0o600)
        self.write("Host *\n  IdentityFile %s\nHost web\n"
                   "  IdentityFile %s\n" % (k1, k2))
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])

    def test_negated_pattern_not_applied(self):
        self.write("Host * !web\n  User root\nHost web\n  User deploy\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertFalse(any("never takes effect" in m for m in msgs))

    def test_proxyjump_cycle_and_self(self):
        self.write("Host a\n  ProxyJump b\nHost b\n  ProxyJump a\n"
                   "Host c\n  ProxyJump c\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("cycle" in m for m in msgs))

    def test_proxyjump_chain_to_hostname_ok(self):
        self.write("Host web\n  ProxyJump deploy@bastion.example.com:2222\n")
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])

    def test_include_glob_empty_and_followed(self):
        self.write("Host inc\n  User frominclude\n", "extra.conf")
        self.write("Include extra.conf\nInclude missing-*.conf\n"
                   "Host inc\n  User later\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("matched no files" in m for m in msgs))
        self.assertTrue(any("never takes effect" in m for m in msgs))

    def test_include_cycle(self):
        self.write("Include config\nHost a\n  User x\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("cycle" in m.lower() for m in msgs))

    def test_dangerous_options(self):
        self.write("Host a\n  StrictHostKeyChecking no\n"
                   "  UserKnownHostsFile /dev/null\n"
                   "  ForwardAgent yes\n  Port 99999\n"
                   "  PermitRootLogin yes\n")
        rows = self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])
        msgs = [m for _, m in rows]
        for needle in ("impersonate", "/dev/null", "ForwardAgent",
                       "not 1-65535", "sshd_config"):
            self.assertTrue(any(needle in m for m in msgs), needle)

    def test_equals_syntax_and_match_exec(self):
        self.write("Match exec \"true\"\n  User x\nHost a\n  Port=2222\n")
        msgs = [m for _, m in self.levels(scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("Match exec" in m for m in msgs))
        self.assertFalse(any("Port" in m for m in msgs))

    def test_missing_config(self):
        findings, _ = scd.audit(os.path.join(self.dir, "absent"))
        self.assertEqual(findings[0].level, "error")

    def test_client_valid_keywords_not_server_only(self):
        self.write("Host a\n  PasswordAuthentication yes\n"
                   "  PubkeyAuthentication yes\n"
                   "  KbdInteractiveAuthentication yes\n")
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])

    def test_include_context_restored_and_conditional(self):
        self.write("Host c\n  User carol\n", "inc.conf")
        self.write("Include inc.conf\nUser alice-main\n"
                   "Host web\n  User deploy\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        # alice-main is global and shadows web's deploy: exactly that.
        self.assertTrue(any("web" in m and "never takes effect" in m
                            for m in msgs))
        self.assertFalse(any("'c'" in m for m in msgs))
        self.write("Host a\n  Include inc.conf\n  User alice-for-a\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("conditional" in m for m in msgs))
        self.assertFalse(any("never takes effect" in m for m in msgs))

    def test_quoted_identity_with_space_and_relative(self):
        key = self.write("x", "my key", 0o600)
        self.write('Host a\n  IdentityFile "%s"\n' % key)
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])
        self.write("x", "id_rel", 0o600)
        self.write("Host a\n  IdentityFile id_rel\n")
        self.assertEqual(scd.audit(self.cfg, ssh_home=self.dir)[0], [])

    def test_proxyjump_wildcard_loop_and_shadowed_value(self):
        self.write("Host *\n  ProxyJump bastion\nHost bastion\n"
                   "  HostName example.com\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("cycle" in m for m in msgs))
        self.write("Host a\n  ProxyJump none\nHost a\n  ProxyJump b\n"
                   "Host b\n  ProxyJump a\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertFalse(any("cycle" in m for m in msgs))

    def test_match_all_exec_anywhere_and_missing_arg(self):
        self.write("Match all\n  User alice\nHost web\n  User deploy\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("never takes effect" in m for m in msgs))
        self.write("Match final exec \"true\"\n  User x\nHost\nUser\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("Match exec" in m for m in msgs))
        self.assertTrue(any("no pattern" in m for m in msgs))
        self.assertTrue(any("no argument" in m for m in msgs))

    def test_forwardagent_path_and_knownhosts_none(self):
        self.write("Host a\n  ForwardAgent /tmp/agent.sock\n"
                   "  UserKnownHostsFile none\n  ForwardX11 yes\n")
        msgs = [m for _, m in self.levels(
            scd.audit(self.cfg, ssh_home=self.dir)[0])]
        self.assertTrue(any("ForwardAgent" in m for m in msgs))
        self.assertTrue(any("never remembered" in m for m in msgs))
        self.assertTrue(any("ForwardX11" in m for m in msgs))

    def test_missing_pub_is_error(self):
        self.write("Host a\n  IdentityFile %s/gone.pub\n" % self.dir)
        findings, _ = scd.audit(self.cfg, home=self.dir, ssh_home=self.dir)
        self.assertTrue(any(f.level == "error" and "does not exist"
                            in f.message for f in findings))

    def test_match_exec_equals_form_warns(self):
        self.write("Match exec=/bin/true\n  User x\n")
        findings, _ = scd.audit(self.cfg, home=self.dir, ssh_home=self.dir)
        self.assertTrue(any("Match exec" in f.message for f in findings))

    def test_host_pattern_brackets_and_case_are_literal(self):
        # verified against ssh -G: Host web[12] does not match web1,
        # Host FOO does not match foo
        self.assertFalse(scd._pattern_matches("web[12]", "web1"))
        self.assertTrue(scd._pattern_matches("web[12]", "web[12]"))
        self.assertFalse(scd._pattern_matches("FOO", "foo"))
        self.assertTrue(scd._pattern_matches("web*", "web1"))

    def test_main_exit_codes(self):
        self.write("Host a\n  StrictHostKeyChecking no\n")
        self.assertEqual(scd.main([self.cfg]), 1)
        self.write("Host a\n  User x\n")
        self.assertEqual(scd.main([self.cfg]), 0)


if __name__ == "__main__":
    unittest.main()


class Regression012(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); os.chmod(self.dir, 0o700)
        self.cfg = os.path.join(self.dir, "config")
    def write(self, text, name="config", mode=0o600):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f: f.write(text)
        os.chmod(path, mode); return path
    def msgs(self):
        return [(f.level, f.message) for f in
                scd.audit(self.cfg, home=self.dir, ssh_home=self.dir)[0]]
    def test_conditional_include_host_still_audited(self):
        self.write("Host web\n  StrictHostKeyChecking no\n"
                   "  IdentityFile %s/nope\n" % self.dir, "extra.conf")
        self.write("Host *\n  Include extra.conf\n")
        m = self.msgs()
        self.assertTrue(any("impersonate" in x for _, x in m))
        self.assertTrue(any("does not exist" in x for _, x in m))
    def test_dead_dangerous_is_warning_not_error(self):
        self.write("Host *\n  StrictHostKeyChecking yes\n"
                   "Host web\n  StrictHostKeyChecking no\n")
        m = self.msgs()
        self.assertTrue(any(l == "warning" and "impersonate" in x
                            for l, x in m))
        self.assertFalse(any(l == "error" and "impersonate" in x
                             for l, x in m))
    def test_match_final_does_not_shadow_first_pass(self):
        self.write("Match final all\n  User final-user\n"
                   "Host web\n  User deploy\n")
        self.assertFalse(any("never takes effect" in x
                             for _, x in self.msgs()))
    def test_wildcard_only_and_repeated_star_shadow(self):
        self.write("Host *\n  User root\nHost *.corp\n  User deploy\n")
        self.assertTrue(any("never takes effect" in x
                            for _, x in self.msgs()))
        self.write("Host *\n  User root\nHost *\n  User deploy\n")
        self.assertTrue(any("never takes effect" in x
                            for _, x in self.msgs()))
    def test_proxyjump_target_self_loop(self):
        self.write("Host *\n  ProxyJump bastion\n"
                   "Host web\n  ProxyJump bastion\n")
        self.assertTrue(any("cycle" in x for _, x in self.msgs()))
    def test_port_unicode_no_crash_and_booleans(self):
        self.write("Host a\n  Port \u00b2\n  ForwardAgent off\n"
                   "  ForwardX11 on\n  ListenAddress 0.0.0.0\n")
        m = self.msgs()
        self.assertTrue(any("not 1-65535" in x for _, x in m))
        self.assertFalse(any("ForwardAgent" in x for _, x in m))
        self.assertTrue(any("ForwardX11" in x for _, x in m))
        self.assertTrue(any("sshd_config" in x for _, x in m))
    def test_included_writable_config_is_error(self):
        self.write("Host a\n  User x\n", "extra.conf", 0o666)
        self.write("Include extra.conf\n")
        self.assertTrue(any(l == "error" and "group/other-writable" in x
                            for l, x in self.msgs()))
