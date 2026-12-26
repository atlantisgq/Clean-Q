"""线程安全的后台任务管理器，为前端提供真实百分比进度、当前处理项与安全取消能力。"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable


class JobCancelled(Exception):
    """任务在安全检查点被用户取消。"""


class ProgressReporter:
    """传递给扫描/清理/索引函数的轻量进度上报器。"""

    def __init__(self, job: "JobRecord", lock: threading.RLock):
        self._job = job
        self._lock = lock

    @property
    def cancelled(self) -> bool:
        return self._job.cancel_event.is_set()

    def check_cancelled(self) -> None:
        if self._job.cancel_event.is_set():
            raise JobCancelled("已按请求在安全检查点停止")

    def update(
        self,
        *,
        percent: float | None = None,
        phase: str | None = None,
        current_item: str | None = None,
        done: int | None = None,
        total: int | None = None,
        step_index: int | None = None,
        counters: dict[str, Any] | None = None,
        item_event: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            if percent is not None:
                # 进度只增不减，避免 UI 回跳
                self._job.percent = max(self._job.percent, min(100.0, float(percent)))
            if phase is not None:
                self._job.phase = phase
            if current_item is not None:
                self._job.current_item = current_item
            if done is not None:
                self._job.done = done
            if total is not None:
                self._job.total = total
            if step_index is not None:
                self._job.step_index = step_index
            if counters:
                self._job.counters.update(counters)
            if item_event is not None:
                self._job.events.append(item_event)
                if len(self._job.events) > 260:
                    self._job.events = self._job.events[-260:]
            self._job.updated_at = time.time()


@dataclass
class JobRecord:
    job_id: str
    kind: str  # scan | dates | preview_clean | clean | restore
    title: str
    steps: list[str] = field(default_factory=list)
    status: str = "running"  # running | done | cancelled | error
    percent: float = 0.0
    phase: str = "准备中…"
    current_item: str = ""
    done: int = 0
    total: int = 0
    step_index: int = 0
    counters: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    result: Any = None
    error: str = ""
    started_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    def to_dict(self, include_result: bool = True) -> dict[str, Any]:
        end = self.finished_at or time.time()
        payload: dict[str, Any] = {
            "job_id": self.job_id,
            "kind": self.kind,
            "title": self.title,
            "steps": self.steps,
            "status": self.status,
            "percent": round(self.percent, 1),
            "phase": self.phase,
            "current_item": self.current_item,
            "done": self.done,
            "total": self.total,
            "step_index": self.step_index,
            "counters": dict(self.counters),
            "events": list(self.events[-120:]),
            "error": self.error,
            "elapsed_sec": round(max(0.0, end - self.started_at), 2),
        }
        if include_result and self.status in ("done", "cancelled"):
            payload["result"] = self.result
        return payload


class JobManager:
    def __init__(self, max_keep: int = 24):
        self._lock = threading.RLock()
        self._jobs: dict[str, JobRecord] = {}
        self._max_keep = max_keep

    def start(
        self,
        *,
        kind: str,
        title: str,
        steps: list[str],
        worker: Callable[[ProgressReporter], Any],
    ) -> JobRecord:
        job_id = f"{kind}_{uuid.uuid4().hex[:10]}"
        job = JobRecord(job_id=job_id, kind=kind, title=title, steps=list(steps))
        with self._lock:
            self._jobs[job_id] = job
            if len(self._jobs) > self._max_keep:
                finished = [
                    j for j in self._jobs.values()
                    if j.status != "running"
                ]
                finished.sort(key=lambda x: x.started_at)
                for old in finished[: max(0, len(self._jobs) - self._max_keep)]:
                    self._jobs.pop(old.job_id, None)

        reporter = ProgressReporter(job, self._lock)

        def _run() -> None:
            try:
                res = worker(reporter)
                with self._lock:
                    if job.cancel_event.is_set() and job.status == "running":
                        job.status = "cancelled"
                        job.phase = "已安全取消"
                    else:
                        job.status = "done"
                        job.percent = 100.0
                        job.phase = "已完成"
                        job.step_index = max(0, len(job.steps) - 1)
                    job.result = res
                    job.finished_at = time.time()
                    job.updated_at = job.finished_at
            except JobCancelled:
                with self._lock:
                    job.status = "cancelled"
                    job.phase = "已在安全检查点取消"
                    job.finished_at = time.time()
                    job.updated_at = job.finished_at
            except Exception as exc:
                with self._lock:
                    job.status = "error"
                    job.error = str(exc)
                    job.phase = "执行出错"
                    job.finished_at = time.time()
                    job.updated_at = job.finished_at

        t = threading.Thread(target=_run, daemon=True, name=f"job-{job_id}")
        t.start()
        return job

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return j.to_dict(include_result=True) if j else None

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j or j.status != "running":
                return False
            j.cancel_event.set()
            j.phase = "正在安全停止（等待当前项完成）…"
            return True

    def list_recent(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._jobs.values(), key=lambda x: x.started_at, reverse=True)
            return [j.to_dict(include_result=False) for j in items[:12]]
