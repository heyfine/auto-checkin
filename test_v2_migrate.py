# -*- coding: utf-8 -*-
"""验证 v2 数据库改名与迁移逻辑：防旧实例抢签的隔离措施。"""
import json, os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
tmpdir = tempfile.mkdtemp()
import checkin_panel as cp

cp.BASE = tmpdir
cp.DB_FILE = os.path.join(tmpdir, "checkin_tasks_v2.json")
cp._LEGACY_DB = os.path.join(tmpdir, "checkin_tasks.json")


def test_migrate_copies_legacy_data():
    legacy = {"tasks": [{"id": "a1", "name": "t1", "time": "00:05", "time2": "00:59"}], "notify": {}}
    with open(cp._LEGACY_DB, "w", encoding="utf-8") as f:
        json.dump(legacy, f, ensure_ascii=False)
    cp.migrate_legacy_db()
    got = json.load(open(cp.DB_FILE, encoding="utf-8"))
    assert got["tasks"][0]["name"] == "t1", "迁移应拷贝任务数据"
    assert got["tasks"][0]["time2"] == "00:59", "迁移应保留区间字段"
    # 旧文件保持原样（幽灵实例继续读它，但内容很快会被清空）
    assert os.path.exists(cp._LEGACY_DB), "旧文件不应被删除"
    print("PASS: 旧库数据完整迁移到 v2，旧文件保留")


def test_migrate_noop_when_v2_exists():
    v2 = {"tasks": [{"id": "b2", "name": "new-only"}], "notify": {}}
    with open(cp.DB_FILE, "w", encoding="utf-8") as f:
        json.dump(v2, f, ensure_ascii=False)
    cp.migrate_legacy_db()  # 不应覆盖 v2
    got = json.load(open(cp.DB_FILE, encoding="utf-8"))
    assert got["tasks"][0]["id"] == "b2", "v2 已存在时迁移必须跳过"
    print("PASS: v2 已存在时不覆盖")


def test_migrate_noop_when_no_legacy():
    os.remove(cp.DB_FILE)
    os.remove(cp._LEGACY_DB)
    cp.migrate_legacy_db()  # 旧文件不存在：静默跳过，不报错
    assert not os.path.exists(cp.DB_FILE)
    print("PASS: 无旧库时静默跳过")


def test_v2_isolated_from_legacy():
    """核心场景：新面板写 v2，旧实例读旧文件，两边互不可见。"""
    with open(cp._LEGACY_DB, "w", encoding="utf-8") as f:
        json.dump({"tasks": []}, f)
    cp.migrate_legacy_db()
    db = cp.load_db()
    db["tasks"].append({"id": "c3", "name": "written-to-v2"})
    cp.save_db(db)
    legacy = json.load(open(cp._LEGACY_DB, encoding="utf-8"))
    v2 = cp.load_db()
    assert not any(t["name"] == "written-to-v2" for t in legacy.get("tasks", [])), "旧文件不该收到 v2 的写入"
    assert any(t["name"] == "written-to-v2" for t in v2["tasks"]), "v2 应收到写入"
    print("PASS: v2 与旧文件完全隔离")


test_migrate_copies_legacy_data()
test_migrate_noop_when_v2_exists()
test_migrate_noop_when_no_legacy()
test_v2_isolated_from_legacy()
print("ALL PASS")