#!/usr/bin/env python3
"""Exercise the built CLI with synthetic credentials and a local curl replacement."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

if os.name != "nt":
    import fcntl

BINARY = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 else Path("zig-out/bin/codex-auth").resolve()
ACCOUNT_ID = "11111111-1111-4111-8111-111111111111"
USER_ID = "user-refresh-regression"
KEY = USER_ID + "::" + ACCOUNT_ID
EMAIL = "refresh-regression@example.test"


def encode(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def token(exp):
    return encode({"alg": "none"}) + "." + encode({
        "email": EMAIL, "exp": exp,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": ACCOUNT_ID, "chatgpt_user_id": USER_ID,
            "chatgpt_plan_type": "plus",
        },
    }) + ".synthetic"


MOCK_CURL = r"""import json,os,sys,time
from pathlib import Path
root=Path(os.environ['REFRESH_TEST_ROOT']); mode=os.environ['REFRESH_TEST_MODE']
config=sys.stdin.read(); kind='oauth' if '/oauth/token' in config else 'usage' if '/wham/usage' in config else 'other'
old=(root/'old-token').read_text(); initial=kind=='usage' and old in config
with (root/'requests.jsonl').open('a') as output:
 output.write(json.dumps({'kind':kind,'initial':initial})+'\n')
def reply(value,status=200): print(json.dumps(value)+'\n'+str(status),end='')
if kind=='oauth':
 if mode=='server-failure':reply({},503);sys.exit(0)
 if mode=='held-response':
  deadline=time.monotonic()+5
  while not (root/'release-response').exists() and time.monotonic()<deadline:time.sleep(0.01)
  if not (root/'release-response').exists():sys.exit(28)
 if mode=='unsent':print('\nappconnect=0.000000',file=sys.stderr);print('\n000',end='');sys.exit(28)
 if mode=='login-required':reply({'error':{'code':'refresh_token_reused'}},401);sys.exit(0)
 if mode in ('timeout','forced-timeout'):print('\nappconnect=0.412000',file=sys.stderr);print('\n000',end='');sys.exit(28)
 if mode=='concurrent':time.sleep(0.3)
 if mode=='persistence':os.chmod(Path(os.environ['CODEX_HOME'])/'accounts',0o500)
 reply(json.loads((root/'response.json').read_text()));sys.exit(0)
if kind=='usage':
 if mode in ('replay-failure','forced-timeout') and initial:reply({'error':{'code':'token_expired'}},401);sys.exit(0)
 if mode=='revoked' and initial:reply({'error':{'code':'token_revoked'}},401);sys.exit(0)
 if mode=='unknown-rejection':reply({'error':{'code':'unauthorized'}},401);sys.exit(0)
 if mode=='replay-failure':sys.exit(7)
 if mode=='concurrent' and initial:
  deadline=time.monotonic()+5
  while time.monotonic()<deadline:
   events=[json.loads(line) for line in (root/'requests.jsonl').read_text().splitlines()]
   if sum(event['kind']=='usage' and event['initial'] for event in events)>=2:break
   time.sleep(0.01)
  reply({'error':{'code':'token_expired'}},401);sys.exit(0)
 reply({'plan_type':'plus','rate_limit':{'primary_window':{'used_percent':10,'limit_window_seconds':18000,'reset_at':4102444800}}});sys.exit(0)
reply({'accounts':{}})
"""


@unittest.skipIf(os.name == "nt", "POSIX curl launcher and permission fault injection")
class RefreshCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="codex-auth-refresh-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "codex"
        self.accounts = self.home / "accounts"
        self.accounts.mkdir(parents=True)
        self.addCleanup(lambda: self.accounts.chmod(0o700))
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        curl = fake_bin / "curl"
        curl.write_text("#!" + sys.executable + "\n" + MOCK_CURL)
        curl.chmod(0o700)
        self.log = self.root / "requests.jsonl"
        self.log.write_text("")
        self.snapshot = self.accounts / (base64.urlsafe_b64encode(KEY.encode()).decode().rstrip("=") + ".auth.json")
        self.env = dict(os.environ, CODEX_HOME=str(self.home),
                        REFRESH_TEST_ROOT=str(self.root), REFRESH_TEST_MODE="success",
                        PATH=str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
        self.seed()

    def seed(self, fresh=False, lifetime=None, active=False):
        """Stored accounts are refreshed by this tool; the active one by native Codex."""
        now = int(time.time())
        if lifetime is None:
            lifetime = 9 * 86400 if fresh else -60
        old_access = token(now + lifetime)
        self.expires_at = now + lifetime
        self.auth = {"auth_mode": "chatgpt", "tokens": {
            "access_token": old_access, "id_token": token(now + 86400),
            "refresh_token": "synthetic-old", "account_id": ACCOUNT_ID,
        }, "last_refresh": "2026-01-01T00:00:00Z"}
        self.snapshot.write_text(json.dumps(self.auth))
        if active:
            (self.home / "auth.json").write_text(json.dumps(self.auth))
        else:
            (self.home / "auth.json").unlink(missing_ok=True)
        (self.root / "old-token").write_text(old_access)
        (self.root / "response.json").write_text(json.dumps({
            "access_token": token(now + 864000), "refresh_token": "synthetic-rotated",
            "id_token": token(now + 864000),
        }))
        record = {"account_key": KEY, "chatgpt_account_id": ACCOUNT_ID,
                  "chatgpt_user_id": USER_ID, "email": EMAIL, "alias": "regression",
                  "account_name": None, "plan": "plus", "auth_mode": "chatgpt",
                  "created_at": now, "last_used_at": None, "last_usage": None,
                  "last_usage_at": None, "last_local_rollout": None}
        (self.accounts / "registry.json").write_text(json.dumps({
            "schema_version": 4, "active_account_key": KEY if active else None,
            "previous_active_account_key": None, "accounts": [record],
        }))

    def run_cli(self, *args):
        return subprocess.run([str(BINARY), *args], cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=20)

    def events(self, kind):
        return [event for line in self.log.read_text().splitlines()
                if (event := json.loads(line))["kind"] == kind]

    def start_cli(self, *args):
        process = subprocess.Popen([str(BINARY), *args], cwd=self.root, env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def stop():
            if process.poll() is None:
                process.kill()
                process.communicate()
        self.addCleanup(stop)
        return process

    def wait_until(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        self.fail("timed out waiting for synthetic operation")

    def test_sync_waits_for_publication_and_reads_the_new_native_auth(self):
        self.seed(fresh=True, active=True)
        with (self.accounts / ".credentials.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = self.start_cli("list", "--skip-api", "--json")
            time.sleep(0.2)
            self.assertIsNone(process.poll(), "sync bypassed the credential publication lock")
            updated = dict(self.auth, tokens=dict(self.auth["tokens"], refresh_token="synthetic-rotated"))
            (self.home / "auth.json").write_text(json.dumps(updated))
            self.snapshot.write_text(json.dumps(updated))
            fcntl.flock(lock, fcntl.LOCK_UN)
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(json.loads(self.snapshot.read_text())["tokens"]["refresh_token"], "synthetic-rotated")
        self.assertEqual(len(self.events("oauth")), 0)

    def test_interrupted_publish_recovers_the_journal_without_another_post(self):
        self.env["REFRESH_TEST_MODE"] = "held-response"
        process = self.start_cli("list", "--json")
        self.wait_until(lambda: len(self.events("oauth")) == 1)
        with (self.accounts / ".credentials.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            (self.root / "release-response").touch()
            def response_journaled():
                states = list(self.accounts.glob("*.refresh-state.json"))
                return states and json.loads(states[0].read_text()).get("auth") is not None
            self.wait_until(response_journaled)
            process.kill()
            process.communicate(timeout=10)
            self.assertEqual(json.loads(self.snapshot.read_text())["tokens"]["refresh_token"], "synthetic-old")
            fcntl.flock(lock, fcntl.LOCK_UN)
        self.env["REFRESH_TEST_MODE"] = "success"
        recovered = self.run_cli("list", "--json")
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertEqual(self.refresh_token(), "synthetic-rotated")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_account_activated_during_refresh_receives_the_new_credential(self):
        self.env["REFRESH_TEST_MODE"] = "held-response"
        process = self.start_cli("list", "--json")
        self.wait_until(lambda: len(self.events("oauth")) == 1)
        (self.home / "auth.json").write_text(json.dumps(self.auth))
        (self.root / "release-response").touch()
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stderr)
        for path in [self.snapshot, self.home / "auth.json"]:
            self.assertEqual(json.loads(path.read_text())["tokens"]["refresh_token"], "synthetic-rotated")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_new_user_import_waits_for_refresh_and_is_preserved(self):
        self.env["REFRESH_TEST_MODE"] = "held-response"
        refreshing = self.start_cli("list", "--json")
        self.wait_until(lambda: len(self.events("oauth")) == 1)
        replacement = dict(self.auth, tokens=dict(self.auth["tokens"], refresh_token="synthetic-user-login"))
        source = self.root / "user-login.json"
        source.write_text(json.dumps(replacement))
        importing = self.start_cli("import", str(source))
        time.sleep(0.2)
        self.assertIsNone(importing.poll(), "import bypassed the in-flight account refresh")
        (self.root / "release-response").touch()
        for process in [refreshing, importing]:
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(json.loads(self.snapshot.read_text())["tokens"]["refresh_token"], "synthetic-user-login")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_successful_refresh_rotates_tokens_with_three_root_keys(self):
        result = self.run_cli("list", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.events("oauth")), 1)
        self.assertEqual(self.refresh_token(), "synthetic-rotated")
        self.assertFalse(list(self.accounts.glob("*.refresh-state.json")))

    def test_timeout_is_not_retried_by_a_later_invocation(self):
        self.env["REFRESH_TEST_MODE"] = "timeout"
        for _ in range(2):
            result = self.run_cli("list", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            refresh = json.loads(result.stdout)["accounts"][0]["usage"]["refresh"]
            self.assertEqual(refresh["error_code"], "RefreshUncertain")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_server_failure_blocks_switch_to_an_expired_account(self):
        self.env["REFRESH_TEST_MODE"] = "server-failure"
        result = self.run_cli("switch", EMAIL, "--json")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.home / "auth.json").exists())
        self.assertEqual(len(self.events("oauth")), 1)

    def test_replay_transport_failure_remains_an_error(self):
        self.seed(fresh=True)
        self.env["REFRESH_TEST_MODE"] = "replay-failure"
        result = self.run_cli("list", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        refresh = json.loads(result.stdout)["accounts"][0]["usage"]["refresh"]
        self.assertEqual(refresh["status"], "error")
        self.assertEqual(refresh["error_code"], "RequestFailed")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_forced_refresh_timeout_preserves_its_error(self):
        self.seed(fresh=True)
        self.env["REFRESH_TEST_MODE"] = "forced-timeout"
        result = self.run_cli("list", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        refresh = json.loads(result.stdout)["accounts"][0]["usage"]["refresh"]
        self.assertEqual(refresh["error_code"], "RefreshUncertain")
        self.assertEqual(len(self.events("oauth")), 1)

    def test_failed_save_blocks_switch(self):
        self.env["REFRESH_TEST_MODE"] = "persistence"
        result = self.run_cli("switch", EMAIL, "--json")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.home / "auth.json").exists())
        self.assertEqual(len(self.events("oauth")), 1)

    def account(self, *args):
        result = self.run_cli("list", "--json", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["accounts"][0]

    def refresh_token(self):
        return json.loads(self.snapshot.read_text())["tokens"]["refresh_token"]

    def age_retry(self):
        """Move a recorded retry time into the past instead of waiting for it."""
        path, = self.accounts.glob("*.refresh-retry.json")
        path.write_text(json.dumps(dict(json.loads(path.read_text()), retry_at=1)))

    def test_stored_account_refreshes_days_before_expiry(self):
        self.seed(lifetime=4 * 86400)
        account = self.account()
        self.assertEqual(account["usage"]["refresh"]["status"], "ok")
        self.assertIsNone(account["credential_refresh_error"])
        self.assertGreater(account["access_token_expires_at"], self.expires_at)
        self.assertEqual(self.refresh_token(), "synthetic-rotated")
        self.seed(lifetime=6 * 86400)
        self.assertEqual(self.account()["access_token_expires_at"], self.expires_at)
        self.assertEqual(len(self.events("oauth")), 1)

    def test_unsent_request_keeps_usage_readable_and_retries_later(self):
        self.seed(lifetime=4 * 86400)
        self.env["REFRESH_TEST_MODE"] = "unsent"
        for _ in range(2):  # The second poll is inside the retry delay.
            account = self.account()
            self.assertEqual(account["usage"]["refresh"]["status"], "ok")
            self.assertEqual(account["credential_refresh_error"], "RefreshTransient")
            self.assertEqual(account["access_token_expires_at"], self.expires_at)
        self.assertEqual(len(self.events("oauth")), 1)
        self.assertFalse(list(self.accounts.glob("*.refresh-state.json")))
        self.age_retry()
        self.env["REFRESH_TEST_MODE"] = "success"
        self.assertIsNone(self.account()["credential_refresh_error"])
        self.assertEqual(self.refresh_token(), "synthetic-rotated")
        self.assertFalse(list(self.accounts.glob("*.refresh-retry.json")))

    def test_unsent_request_on_an_expired_token_is_transient_not_locked(self):
        self.env["REFRESH_TEST_MODE"] = "unsent"
        self.assertEqual(self.account()["usage"]["refresh"]["error_code"], "RefreshTransient")
        # An explicit switch does not wait for the background retry delay.
        self.env["REFRESH_TEST_MODE"] = "success"
        result = self.run_cli("switch", EMAIL, "--json")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.home / "auth.json").read_text())["tokens"]["refresh_token"], "synthetic-rotated")

    def test_server_failure_is_retried_later(self):
        self.seed(lifetime=4 * 86400)
        self.env["REFRESH_TEST_MODE"] = "server-failure"
        self.assertEqual(self.account()["credential_refresh_error"], "RefreshTransient")
        self.assertFalse(list(self.accounts.glob("*.refresh-state.json")))

    def test_ambiguous_result_keeps_the_valid_token_usable(self):
        self.seed(lifetime=4 * 86400)
        self.env["REFRESH_TEST_MODE"] = "timeout"
        for _ in range(2):
            account = self.account()
            self.assertEqual(account["usage"]["refresh"]["status"], "ok")
            self.assertEqual(account["credential_refresh_error"], "RefreshUncertain")
        result = self.run_cli("switch", EMAIL, "--json")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.events("oauth")), 1, "an ambiguous token was sent twice")

    def test_login_required_is_remembered_until_the_credential_changes(self):
        self.seed(lifetime=4 * 86400)
        self.env["REFRESH_TEST_MODE"] = "login-required"
        for _ in range(2):
            account = self.account()
            self.assertEqual(account["usage"]["refresh"]["status"], "ok")
            self.assertEqual(account["credential_refresh_error"], "RefreshLoginRequired")
        self.assertEqual(len(self.events("oauth")), 1)
        self.auth["tokens"]["refresh_token"] = "synthetic-user-login"
        self.snapshot.write_text(json.dumps(self.auth))
        self.env["REFRESH_TEST_MODE"] = "success"
        self.assertIsNone(self.account()["credential_refresh_error"])
        self.assertEqual(self.refresh_token(), "synthetic-rotated")

    def test_revoked_access_token_is_refreshed_once(self):
        self.seed(fresh=True)
        self.env["REFRESH_TEST_MODE"] = "revoked"
        account = self.account()
        self.assertEqual(account["usage"]["refresh"]["status"], "ok")
        self.assertIsNone(account["credential_refresh_error"])
        self.assertEqual(self.refresh_token(), "synthetic-rotated")
        self.assertEqual(len(self.events("oauth")), 1)
        self.assertEqual([event["initial"] for event in self.events("usage")], [True, False])

    def test_unknown_usage_rejection_does_not_spend_the_refresh_token(self):
        self.seed(fresh=True)
        self.env["REFRESH_TEST_MODE"] = "unknown-rejection"
        refresh = self.account()["usage"]["refresh"]
        self.assertEqual((refresh["http_status"], refresh["error_code"]), (401, "unauthorized"))
        self.assertEqual(self.refresh_token(), "synthetic-old")
        self.assertEqual(len(self.events("oauth")), 0)

    def test_active_account_is_left_to_native_codex(self):
        for lifetime in (4 * 86400, -60):
            self.seed(lifetime=lifetime, active=True)
            before = (self.home / "auth.json").read_text()
            self.account()
            self.assertEqual((self.home / "auth.json").read_text(), before)
        self.env["REFRESH_TEST_MODE"] = "replay-failure"  # The usage API rejects the token.
        self.seed(fresh=True, active=True)
        refresh = self.account()["usage"]["refresh"]
        self.assertEqual((refresh["http_status"], refresh["error_code"]), (401, "token_expired"))
        self.assertEqual(len(self.events("oauth")), 0)

    def test_concurrent_expired_usage_replays_for_both_callers(self):
        self.seed(fresh=True)
        self.env["REFRESH_TEST_MODE"] = "concurrent"
        processes = [subprocess.Popen([str(BINARY), "list", "--json"], cwd=self.root,
                    env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for _ in range(2)]
        try:
            for process in processes:
                stdout, stderr = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout)["accounts"][0]["usage"]["refresh"]["status"], "ok")
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
        self.assertEqual(len(self.events("oauth")), 1)


if __name__ == "__main__":
    unittest.main()
