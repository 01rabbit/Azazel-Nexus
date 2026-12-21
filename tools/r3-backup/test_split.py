import stat

import pytest

import transfer as t


def records():
    return {"R": {}, "S": {"etc/azazel": [stat.S_IFDIR],
                           "etc/azazel/ui": [stat.S_IFDIR],
                           **{name: [stat.S_IFREG] for name in t.FILES}}}


def test_exact_leaves():
    result = t.split_config(records())
    assert set(result["R"]) == {"etc/azazel/ui/display.ini"}
    assert "etc/azazel/ui/checkpoint" in result["S"]
    assert result["R"].keys().isdisjoint(result["S"])


@pytest.mark.parametrize("mode", [stat.S_IFLNK, stat.S_IFSOCK, stat.S_IFDIR, stat.S_IFIFO])
@pytest.mark.parametrize("name", list(t.FILES))
def test_config_substitution(name, mode):
    data = records()
    data["S"][name] = [mode]
    with pytest.raises(ValueError):
        t.split_config(data)


@pytest.mark.parametrize("name", list(t.FILES))
def test_missing_leaf(name):
    data = records()
    del data["S"][name]
    with pytest.raises(ValueError):
        t.split_config(data)


def test_mapping_changes_plan(monkeypatch):
    plan = {key: (roots, {}, []) for key, roots in t.ROOTS.items()}
    plan["offline"] = (["delivery"], {}, [])
    before = t.validate(plan)
    monkeypatch.setitem(t.FILES, "etc/azazel/ui/display.ini", "S")
    assert before != t.validate(plan)
