import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_DIR = Path(__file__).resolve().parents[1]
if str(KIT_DIR) not in sys.path:
    sys.path.insert(0, str(KIT_DIR))

import openclaw_doctor as doc  # noqa: E402


class OpenClawDoctorTests(unittest.TestCase):
    def _mock_hw(self, *args, **kwargs):
        return {
            "os": "Windows",
            "gpu_name": "Mock GPU",
            "vram_gb": 20.0,
            "tier": "16-24GB+ Full Local",
            "recommended_context": 65536,
            "recommended_model": "gemma4:12b",
            "ollama_reachable": True,
            "installed_models": ["gemma4:12b"],
            "env_ollama_context_length": 65536,
        }

    def test_01_redact_text_hides_windows_and_posix_homes(self) -> None:
        raw = r"C:\Users\alice\openclaw-local and /home/bob/project"
        red = doc.redact_text(raw)
        self.assertNotIn("alice", red)
        self.assertNotIn("bob", red)
        self.assertIn("~", red)

    def test_02_init_generates_zero_issue_hardened_stack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "openclaw-local"
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                init_res = doc.init_shield_stack(target, model="gemma4:12b", vram_gb=20.0)
                aud = doc.audit_stack(target)
            self.assertEqual(init_res["context_window"], 65536)
            self.assertEqual(aud["critical_and_high_count"], 0)
            self.assertEqual(aud["estimated_monthly_cloud_usd"], 0.0)

    def test_03_init_selects_32k_for_8gb_gpu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "openclaw-8gb"
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                init_res = doc.init_shield_stack(target, vram_gb=8.0)
            self.assertEqual(init_res["context_window"], 32768)

    def test_04_detects_port_0_0_0_0_exposure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(
                "services:\n  gw:\n    ports:\n      - '18789:18789'\n    extra_hosts:\n      - host.docker.internal:host-gateway\n    cap_drop: [ALL]\n    security_opt: [no-new-privileges:true]\n",
                encoding="utf-8",
            )
            (d / "openclaw.json").write_text(json.dumps(doc.build_hardened_openclaw_json()), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            ids = {f["id"] for f in aud["findings"]}
            self.assertIn("port_0_0_0_0_exposed", ids)

    def test_05_detects_docker_sock_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(
                doc.build_hardened_compose() + "\n      - /var/run/docker.sock:/var/run/docker.sock\n",
                encoding="utf-8",
            )
            (d / "openclaw.json").write_text(json.dumps(doc.build_hardened_openclaw_json()), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("docker_sock_mounted", {f["id"] for f in aud["findings"]})

    def test_06_detects_wide_host_home_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(
                doc.build_hardened_compose().replace("./workspace:/workspace:rw", "~:/host_home:rw"),
                encoding="utf-8",
            )
            (d / "openclaw.json").write_text(json.dumps(doc.build_hardened_openclaw_json()), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("wide_host_mount", {f["id"] for f in aud["findings"]})

    def test_07_detects_missing_cap_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(
                "services:\n  gw:\n    ports:\n      - '127.0.0.1:18789:18789'\n    extra_hosts:\n      - host.docker.internal:host-gateway\n",
                encoding="utf-8",
            )
            (d / "openclaw.json").write_text(json.dumps(doc.build_hardened_openclaw_json()), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("missing_container_hardening", {f["id"] for f in aud["findings"]})

    def test_08_detects_capital_baseURL_typo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(doc.build_hardened_compose(), encoding="utf-8")
            bad_cfg = doc.build_hardened_openclaw_json()
            val = bad_cfg["models"]["providers"]["ollama"].pop("baseUrl")
            bad_cfg["models"]["providers"]["ollama"]["baseURL"] = val
            (d / "openclaw.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("baseurl_capital_typo", {f["id"] for f in aud["findings"]})

    def test_09_detects_trailing_v1_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(doc.build_hardened_compose(), encoding="utf-8")
            bad_cfg = doc.build_hardened_openclaw_json()
            bad_cfg["models"]["providers"]["ollama"]["baseUrl"] = "http://host.docker.internal:11434/v1"
            (d / "openclaw.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("v1_endpoint_breaks_tools", {f["id"] for f in aud["findings"]})

    def test_10_detects_docker_localhost_trap_and_missing_apikey(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(doc.build_hardened_compose(), encoding="utf-8")
            bad_cfg = doc.build_hardened_openclaw_json()
            bad_cfg["models"]["providers"]["ollama"]["baseUrl"] = "http://localhost:11434"
            bad_cfg["models"]["providers"]["ollama"]["apiKey"] = ""
            (d / "openclaw.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            ids = {f["id"] for f in aud["findings"]}
            self.assertIn("docker_localhost_trap", ids)
            self.assertIn("missing_dummy_api_key", ids)

    def test_11_detects_small_4k_context_and_cloud_heartbeat_burn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(doc.build_hardened_compose(), encoding="utf-8")
            bad_cfg = doc.build_hardened_openclaw_json(context_window=4096)
            bad_cfg["agents"]["defaults"]["heartbeat"]["model"] = "anthropic/claude-opus-4-6"
            (d / "openclaw.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            ids = {f["id"] for f in aud["findings"]}
            self.assertIn("context_window_too_small", ids)
            self.assertIn("cloud_heartbeat_burn", ids)
            self.assertGreater(aud["estimated_monthly_cloud_usd"], 0.0)

    def test_12_detects_bare_metal_without_compose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "openclaw.json").write_text(json.dumps(doc.build_hardened_openclaw_json(inside_docker=False)), encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertIn("missing_compose", {f["id"] for f in aud["findings"]})

    def test_13_strips_json5_comments_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "docker-compose.yml").write_text(doc.build_hardened_compose(), encoding="utf-8")
            cfg_txt = "// comment line\n" + json.dumps(doc.build_hardened_openclaw_json(), indent=2)
            (d / "openclaw.json").write_text(cfg_txt, encoding="utf-8")
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                aud = doc.audit_stack(d)
            self.assertEqual(aud["critical_and_high_count"], 0)

    def test_14_render_html_scorecard_uses_white_and_yellow_never_beige(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "openclaw-local"
            with mock.patch.object(doc, "detect_hardware_profile", side_effect=self._mock_hw):
                doc.init_shield_stack(d)
                aud = doc.audit_stack(d)
            html_out = doc.render_html_scorecard(aud)
            self.assertIn("#FFFFFF", html_out)
            self.assertIn("#FACC15", html_out)
            self.assertNotIn("#f5f0" + "e4", html_out.lower())
            self.assertIn("0 Critical", html_out)


if __name__ == "__main__":
    unittest.main()
