"""v2_redesign 自动化测试：含实时进度任务、安全取消、保护锁、隔离区还原与 HTTP Job API。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

V2_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if V2_ROOT not in sys.path:
    sys.path.insert(0, V2_ROOT)

from ai_cleaner.cleaner import CleanEngine
from ai_cleaner.explorer import FileExplorer
from ai_cleaner.jobs import JobManager
from ai_cleaner.models import CleanerConfig, RISK_SAFE
from ai_cleaner.scanner import SCAN_STEPS, Scanner
from ai_cleaner.safety import EnvironmentPaths, SafetyPolicy
from ai_cleaner.server import CleanerAppState, _make_handler


def _touch(path: Path, content: str = "x", age_days: int = 30) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    old_ts = time.time() - age_days * 86400
    os.utime(path, (old_ts, old_ts))
    return path


class TestCleanQ(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aicleaner_v2_")
        base = Path(self._tmp.name)
        self.home = base / "User"
        self.appdata = self.home / "AppData" / "Roaming"
        self.localappdata = self.home / "AppData" / "Local"
        self.documents = self.home / "Documents"
        self.desktop = self.home / "Desktop"
        self.temp = self.localappdata / "Temp"
        self.d_drive = base / "DDrive"
        self.workspace = base / "V2App"
        for d in (self.home, self.appdata, self.localappdata, self.documents, self.desktop, self.temp, self.d_drive, self.workspace):
            d.mkdir(parents=True, exist_ok=True)

        self.env = EnvironmentPaths(
            home=str(self.home),
            appdata=str(self.appdata),
            localappdata=str(self.localappdata),
            documents=str(self.documents),
            desktop=str(self.desktop),
            temp=str(self.temp),
            d_drive=str(self.d_drive),
            workspace_dir=str(self.workspace),
        )
        # Fixture
        _touch(self.home / ".codex" / "sessions" / "2026" / "11" / "chat.jsonl", "keep")
        _touch(self.home / ".codex" / "auth.json", "SECRET")
        _touch(self.home / ".codex" / ".sandbox" / "sandbox.2026-08-01.log", "oldlog1", age_days=40)
        _touch(self.home / ".codex" / ".sandbox" / "sandbox.2026-08-02.log", "oldlog2", age_days=40)
        _touch(self.home / ".codex" / ".sandbox" / "sandbox.2026-08-03.log", "oldlog3", age_days=40)
        (self.documents / "Codex" / "2026-07-28").mkdir(parents=True, exist_ok=True)
        _touch(self.documents / "Codex" / "2026-10-01" / "task" / "outputs" / "final.docx", "KEEP")
        _touch(self.appdata / "Antigravity" / "Cache" / "Cache_Data" / "c1", "cache")
        _touch(self.d_drive / "DeepSeek Harness" / "version", "44.11.5")
        _touch(self.d_drive / "DeepSeek Harness.new-{aaa}" / "version", "44.7.0")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _wait_job(self, jm: JobManager, jid: str) -> dict:
        deadline = time.time() + 10.0
        while time.time() < deadline:
            info = jm.get(jid)
            if info and info["status"] != "running":
                return info
            time.sleep(0.02)
        self.fail(f"Job {jid} timed out")

    def test_scan_job_progress_monotonic_and_steps(self) -> None:
        jm = JobManager()
        sc = Scanner(self.env, CleanerConfig(retention_days=7))
        job = jm.start(kind="scan", title="scan", steps=SCAN_STEPS, worker=lambda r: sc.scan(reporter=r))
        info = self._wait_job(jm, job.job_id)
        self.assertEqual(info["status"], "done")
        self.assertEqual(info["percent"], 100.0)
        self.assertEqual(len(info["steps"]), len(SCAN_STEPS))
        self.assertGreaterEqual(info["result"]["stats"]["safe_count"], 4)

    def test_clean_job_events_protection_and_restore(self) -> None:
        policy = SafetyPolicy(self.env)
        eng = CleanEngine(self.env, policy, base_data_dir=str(self.workspace))
        jm = JobManager()
        logs = [
            str(self.home / ".codex" / ".sandbox" / f"sandbox.2026-08-0{i}.log")
            for i in (1, 2, 3)
        ]
        out_doc = str(self.documents / "Codex" / "2026-10-01" / "task" / "outputs" / "final.docx")
        job = jm.start(
            kind="clean",
            title="clean",
            steps=["校验", "移动", "复查"],
            worker=lambda r: eng.execute(logs + [out_doc], mode="quarantine", dry_run=False, reporter=r),
        )
        info = self._wait_job(jm, job.job_id)
        self.assertEqual(info["status"], "done")
        self.assertEqual(info["percent"], 100.0)
        self.assertEqual(info["counters"]["succeeded"], 3)
        self.assertEqual(info["counters"]["skipped"], 1)
        self.assertEqual(len(info["events"]), 4)
        self.assertTrue(os.path.exists(out_doc))
        for p in logs:
            self.assertFalse(os.path.exists(p))

        batches = eng.list_quarantine_batches()
        self.assertEqual(len(batches), 1)
        rjob = jm.start(
            kind="restore",
            title="restore",
            steps=["还原"],
            worker=lambda r: eng.restore_quarantine_entry(batches[0]["batch_id"], reporter=r),
        )
        rinfo = self._wait_job(jm, rjob.job_id)
        self.assertEqual(rinfo["result"]["restored"], 3)
        for p in logs:
            self.assertTrue(os.path.exists(p))

    def test_clean_cancel_checkpoint(self) -> None:
        policy = SafetyPolicy(self.env)
        eng = CleanEngine(self.env, policy, base_data_dir=str(self.workspace))
        jm = JobManager()
        job = jm.start(
            kind="clean",
            title="clean-cancel",
            steps=["校验"],
            worker=lambda r: eng.execute(
                [str(self.home / ".codex" / ".sandbox" / "sandbox.2026-08-01.log")],
                mode="quarantine",
                dry_run=True,
                reporter=r,
            ),
        )
        # 手动测试预取消路径
        jm.cancel(job.job_id)
        info = self._wait_job(jm, job.job_id)
        self.assertIn(info["status"], ("cancelled", "done"))

    def test_http_job_api_and_breadcrumbs(self) -> None:
        state = CleanerAppState(workspace_dir=str(self.workspace))
        state.env = self.env
        state.scanner = Scanner(self.env, state.config)
        state.explorer = FileExplorer(self.env, state.scanner.policy, state.scanner.meta)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        state.server = srv
        state.port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{state.port}"
        hdr = {"X-Cleaner-Token": state.token, "Content-Type": "application/json"}
        try:
            # 无 token 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/api/jobs/scan", data=b"{}")
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # 异步扫描 Job
            req = urllib.request.Request(f"{base}/api/jobs/scan", data=b"{}", headers=hdr, method="POST")
            with urllib.request.urlopen(req) as r:
                jid = json.loads(r.read())["job_id"]
            for _ in range(100):
                with urllib.request.urlopen(urllib.request.Request(f"{base}/api/jobs/{jid}", headers=hdr)) as r:
                    j = json.loads(r.read())
                if j["status"] != "running":
                    break
                time.sleep(0.03)
            self.assertEqual(j["status"], "done")
            self.assertEqual(j["percent"], 100.0)

            # 清理确认缺失 -> 400
            req_bad = urllib.request.Request(
                f"{base}/api/jobs/clean",
                data=json.dumps({"paths": [], "confirmed": False}).encode("utf-8"),
                headers=hdr,
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_bad)
            self.assertEqual(ctx2.exception.code, 400)
            ctx2.exception.close()

            # 浏览器面包屑
            target = str(self.documents / "Codex" / "2026-10-01")
            with urllib.request.urlopen(urllib.request.Request(f"{base}/api/explore?path={urllib.parse.quote(target)}", headers=hdr)) as r:
                ex = json.loads(r.read())
            self.assertGreaterEqual(len(ex["breadcrumbs"]), 3)
            self.assertEqual(ex["breadcrumbs"][-1]["label"], "2026-10-01")

            # 异步日期聚合 Job
            with urllib.request.urlopen(urllib.request.Request(f"{base}/api/jobs/dates", data=b"{}", headers=hdr, method="POST")) as r:
                djid = json.loads(r.read())["job_id"]
            for _ in range(100):
                with urllib.request.urlopen(urllib.request.Request(f"{base}/api/jobs/{djid}", headers=hdr)) as r:
                    dj = json.loads(r.read())
                if dj["status"] != "running":
                    break
                time.sleep(0.03)
            self.assertEqual(dj["status"], "done")
            self.assertGreaterEqual(dj["result"]["count"], 3)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_purge_handles_readonly_and_long_paths_and_removes_from_list(self) -> None:
        import stat
        policy = SafetyPolicy(self.env)
        eng = CleanEngine(self.env, policy, base_data_dir=str(self.workspace))
        q_root = Path(eng._quarantine_root_for_drive(Path(self.workspace).drive))
        bid = "20261227_000001_testro"
        bdir = q_root / bid
        # 1. 创建只读 .git 对象风格文件
        ro_file = bdir / "001_repo" / ".git" / "objects" / "ab" / "cdef123456"
        ro_file.parent.mkdir(parents=True, exist_ok=True)
        ro_file.write_text("readonly-obj", encoding="utf-8")
        os.chmod(ro_file, stat.S_IREAD)
        # 2. 创建超过 260 字符的超长路径文件
        deep_dir = bdir / "002_deep" / ("longfolder_" * 4) / ("nested_sub_" * 4) / ("extra_deep_" * 4) / ("tail_dir_" * 4)
        deep_ext = "\\\\?\\" + str(deep_dir) if os.name == "nt" else str(deep_dir)
        os.makedirs(deep_ext, exist_ok=True)
        deep_file = os.path.join(deep_ext, "deep_payload.txt")
        with open(deep_file, "w", encoding="utf-8") as f:
            f.write("deep-content")
        # 写入 manifest
        mf = {
            "batch_id": bid,
            "created_at": "2026-12-27 00:00:01",
            "drive": Path(self.workspace).drive.upper(),
            "entries": [
                {
                    "index": 1,
                    "original_path": str(self.home / "dummy"),
                    "quarantine_path": str(bdir / "001_repo"),
                    "size_bytes": 12,
                    "file_count": 1,
                    "app": "antigravity",
                    "title": "repo",
                    "risk": "review",
                    "restored": False,
                }
            ],
        }
        (bdir / "manifest.json").write_text(json.dumps(mf), encoding="utf-8")

        # 确认列表中可见
        batches_before = eng.list_quarantine_batches()
        self.assertTrue(any(b["batch_id"] == bid for b in batches_before))

        # 异步彻底清空
        jm = JobManager()
        pjob = jm.start(
            kind="purge",
            title="purge",
            steps=["统计", "删除", "复查"],
            worker=lambda r: eng.purge_quarantine_batch(bid, batch_dir=str(bdir), reporter=r),
        )
        pinfo = self._wait_job(jm, pjob.job_id)
        self.assertEqual(pinfo["status"], "done")
        self.assertTrue(pinfo["result"]["verified_gone"], f"Purge failed: {pinfo['result']}")
        self.assertEqual(pinfo["result"]["failed_count"], 0)
        self.assertFalse(bdir.exists())

        # 确认列表中已彻底移除不再显示
        batches_after = eng.list_quarantine_batches()
        self.assertFalse(any(b["batch_id"] == bid for b in batches_after))

    def test_permanent_delete_respects_protection_and_requires_double_confirm(self) -> None:
        import stat
        policy = SafetyPolicy(self.env)
        eng = CleanEngine(self.env, policy, base_data_dir=str(self.workspace))
        ro_target = _touch(self.home / ".codex" / ".sandbox" / "sandbox.2026-07-01.log", "ro-old", age_days=40)
        os.chmod(ro_target, stat.S_IREAD)
        protected_out = str(self.documents / "Codex" / "2026-10-01" / "task" / "outputs" / "final.docx")

        rep = eng.execute([str(ro_target), protected_out], mode="permanent", dry_run=False)
        self.assertEqual(rep["succeeded"], 1)
        self.assertEqual(rep["skipped"], 1)
        self.assertFalse(ro_target.exists())
        self.assertTrue(os.path.exists(protected_out), "PROTECTED OUTPUT MUST SURVIVE PERMANENT DELETE")

        # HTTP 接口：permanent 缺少 permanent_confirmed=true 必须返回 400
        state = CleanerAppState(workspace_dir=str(self.workspace))
        state.env = self.env
        state.scanner = Scanner(self.env, state.config)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        state.server = srv
        state.port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            hdr = {"X-Cleaner-Token": state.token, "Content-Type": "application/json"}
            req_bad = urllib.request.Request(
                f"http://127.0.0.1:{state.port}/api/jobs/clean",
                data=json.dumps({"paths": [], "mode": "permanent", "confirmed": True, "permanent_confirmed": False}).encode("utf-8"),
                headers=hdr,
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_bad)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
