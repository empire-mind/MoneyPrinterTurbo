"""Path-containment regression tests for the task-deletion endpoint.

EMP-9073 / EMP-9074 (CodeQL py/path-injection, alerts 10/11):
``delete_video`` fed the user-controlled ``task_id`` path parameter
straight into ``os.path.join(tasks_dir, task_id)`` -> ``shutil.rmtree``
with no containment check, so an id such as ``../victim`` deleted
directories outside the tasks base. The fix resolves the target through
``file_security.resolve_directory_within_directory`` and rejects escapes
with 403 before any deletion happens.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.controllers.v1 import video as video_controller
from app.models import const
from app.models.exception import HttpException
from app.utils import file_security


def _completed_task(task_id: str) -> dict:
    return {
        "task_id": task_id,
        "state": const.TASK_STATE_COMPLETE,
        "progress": 100,
        "cross_post_state": const.CROSS_POST_STATE_COMPLETE,
    }


class TestResolveDirectoryWithinDirectory(unittest.TestCase):
    """Unit contract for the directory resolver used by delete_video."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name) / "tasks"
        self.base.mkdir()

    def test_legit_id_resolves_inside_base_even_when_dir_missing(self):
        resolved = file_security.resolve_directory_within_directory(
            str(self.base), "task-123"
        )
        self.assertEqual(resolved, os.path.realpath(self.base / "task-123"))

    def test_traversal_and_base_itself_are_rejected(self):
        for bad in ("..", "../..", ".", "", "../victim", "a/../../victim"):
            with self.subTest(task_id=bad), self.assertRaises(ValueError):
                file_security.resolve_directory_within_directory(str(self.base), bad)

    def test_absolute_path_outside_base_is_rejected(self):
        outside = Path(self._tmp.name) / "victim"
        outside.mkdir()
        with self.assertRaises(ValueError):
            file_security.resolve_directory_within_directory(
                str(self.base), str(outside)
            )

    def test_symlink_escape_is_rejected(self):
        outside = Path(self._tmp.name) / "victim"
        outside.mkdir()
        link = self.base / "linked-task"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks are unavailable: {exc}")
        with self.assertRaises(ValueError):
            file_security.resolve_directory_within_directory(
                str(self.base), "linked-task"
            )


class TestDeleteVideoPathTraversalEmp9073(unittest.TestCase):
    """EMP-9073: a traversal task_id must be refused and delete nothing."""

    def _request(self):
        return SimpleNamespace(headers={"x-task-id": "request-123"}, method="DELETE")

    def test_traversal_ids_refused_and_outside_dirs_untouched(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            base = root / "tasks"
            base.mkdir()
            victim = root / "victim"
            victim.mkdir()
            (victim / "keep.txt").write_text("must survive", encoding="utf-8")
            inner_victim = base / "inner"
            inner_victim.mkdir()

            for task_id in ("../victim", str(victim), "..", "."):
                with (
                    self.subTest(task_id=task_id),
                    patch.object(
                        video_controller.sm.state,
                        "get_task",
                        return_value=_completed_task(task_id),
                    ),
                    patch.object(
                        video_controller.utils,
                        "task_dir",
                        return_value=str(base),
                    ),
                    patch.object(
                        video_controller.sm.state, "delete_task"
                    ) as delete_task,
                    self.assertRaises(HttpException) as raised,
                ):
                    video_controller.delete_video(self._request(), task_id=task_id)

                self.assertEqual(raised.exception.status_code, 403)
                delete_task.assert_not_called()
                self.assertTrue((victim / "keep.txt").exists())
                self.assertTrue(inner_victim.exists())
                self.assertTrue(base.exists())

    def test_symlink_escape_refused_and_target_untouched(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            base = root / "tasks"
            base.mkdir()
            victim = root / "victim"
            victim.mkdir()
            (victim / "keep.txt").write_text("must survive", encoding="utf-8")
            link = base / "linked-task"
            try:
                link.symlink_to(victim, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlinks are unavailable: {exc}")

            with (
                patch.object(
                    video_controller.sm.state,
                    "get_task",
                    return_value=_completed_task("linked-task"),
                ),
                patch.object(
                    video_controller.utils, "task_dir", return_value=str(base)
                ),
                patch.object(video_controller.sm.state, "delete_task") as delete_task,
                self.assertRaises(HttpException) as raised,
            ):
                video_controller.delete_video(self._request(), task_id="linked-task")

            self.assertEqual(raised.exception.status_code, 403)
            delete_task.assert_not_called()
            self.assertTrue((victim / "keep.txt").exists())


class TestDeleteVideoLegitDeleteEmp9074(unittest.TestCase):
    """EMP-9074: a legitimate in-base task directory still deletes."""

    def _request(self):
        return SimpleNamespace(headers={"x-task-id": "request-123"}, method="DELETE")

    def test_legit_task_directory_is_deleted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir) / "tasks"
            task_dir = base / "task-123"
            task_dir.mkdir(parents=True)
            (task_dir / "final-1.mp4").write_bytes(b"fake-video")
            sibling = base / "task-456"
            sibling.mkdir()
            (sibling / "final-1.mp4").write_bytes(b"other-video")

            with (
                patch.object(
                    video_controller.sm.state,
                    "get_task",
                    return_value=_completed_task("task-123"),
                ),
                patch.object(
                    video_controller.utils, "task_dir", return_value=str(base)
                ),
                patch.object(video_controller.sm.state, "delete_task") as delete_task,
            ):
                response = video_controller.delete_video(
                    self._request(), task_id="task-123"
                )

            self.assertEqual(response["status"], 200)
            delete_task.assert_called_once_with("task-123")
            self.assertFalse(task_dir.exists())
            self.assertTrue((sibling / "final-1.mp4").exists())
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
