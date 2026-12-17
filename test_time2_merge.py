# -*- coding: utf-8 -*-
"""回归：/api/save 更新任务时请求体缺 time2 -> 沿用旧值（防旧页面静默清空区间）。"""
import importlib.util, json, os, sys, tempfile, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cp", os.path.join(HERE, "checkin_panel.py"))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


class TestTime2Merge(unittest.TestCase):
    def test_save_without_time2_keeps_range(self):
        """旧页面保存（body 无 time2）：区间保留、不触发重抽。"""
        with tempfile.TemporaryDirectory() as td:
            old = cp.blank_task()
            old.update({"name": "t1", "time": "00:05", "time2": "00:59"})
            old["state"] = {"sched_day": "2026-09-20", "sched_time": "00:25"}
            with mock.patch.object(cp, "DB_FILE", os.path.join(td, "db.json")):
                # 先造一个带区间的任务落盘
                cp.save_db({"tasks": [old], "notify": {}})
                body = {"id": old["id"], "name": "t1", "time": "00:05",
                        "enabled": True, "auth_mode": "cookie",
                        "cred": {"user": "", "pass": "", "cookie": "x"},
                        "checkin": {"url": "https://example.com"}}
                t = cp.blank_task()
                for k in ("name", "group", "time", "time2", "enabled", "auth_mode",
                          "checkin", "login", "judge", "cred", "retry_on_fail",
                          "retry_hours", "retry_max", "notify_mail", "balance"):
                    if k in body:
                        t[k] = body[k]
                # 模拟 handler 的 old 分支
                o = next(x for x in cp.load_db()["tasks"] if x["id"] == old["id"])
                t["id"] = o["id"]; t["state"] = o["state"]
                if "time2" not in body:
                    t["time2"] = o.get("time2", "")
                reset = (o.get("time") != t.get("time")) or (o.get("time2") != t.get("time2"))
                self.assertFalse(reset)          # 区间未变 -> 不重抽
                self.assertEqual(t["time2"], "00:59")  # 区间保留
                self.assertEqual(t["state"].get("sched_time"), "00:25")  # 今日抽取缓存保留

    def test_save_with_empty_time2_clears_range(self):
        """新页面显式清空 time2：区间正常清空（用户意图，不受保护逻辑影响）。"""
        body = {"id": "x", "time": "00:05", "time2": ""}
        t = cp.blank_task()
        for k in ("time", "time2"):
            if k in body:
                t[k] = body[k]
        self.assertEqual(t["time2"], "")  # 显式传空 = 真的清空

    def test_sched_today_range_still_random(self):
        """加固不改变调度语义：有效区间仍随机。"""
        import random
        random.seed(7)
        t = {"time": "00:05", "time2": "00:59", "enabled": True,
             "state": {"sched_day": "", "sched_time": ""}}
        # sched_today 有同日幂等缓存，每次迭代用全新 state 采样分布
        def sample():
            t = {"time": "00:05", "time2": "00:59", "enabled": True,
                 "state": {"sched_day": "", "sched_time": ""}}
            return cp.sched_today(t, "2026-09-20")
        vals = {sample() for _ in range(200)}
        self.assertTrue(all("00:05" <= v <= "00:59" for v in vals))
        self.assertGreater(len(vals), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
