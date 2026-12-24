"""Read-only GPT/kernel comparison. Input: sfdisk -J via stdin, pinned disk path."""
import json
import sys
from pathlib import Path

TYPES = ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "0FC63DAF-8483-4772-8E79-3D69D8477DE4")


def require(ok):
    if not ok:
        raise ValueError("layout mismatch")


def check(table, disk, sectors, children):
    require(table["device"] == disk and table["label"] == "gpt" and table["sectorsize"] == 512)
    end = (sectors - 33) // 2048 * 2048
    require(end > 2099200 and table["lastlba"] == sectors - 34)
    require(table["firstlba"] <= 2048)
    require(len(table["partitions"]) == len(children) == 2)
    for i, (start, size) in enumerate(((2048, 2097152), (2099200, end - 2099200)), 1):
        p = table["partitions"][i-1]
        require(p["type"].upper() == TYPES[i-1])
        require((p["start"], p["size"]) == (start, size))
        require(children[i] == (p["node"], start, size))


def number(path):
    return int(path.read_text().strip())


def main():
    disk = Path(sys.argv[1]).resolve(strict=True)
    require(disk.is_block_device())
    base = (Path("/sys/class/block") / disk.name).resolve(strict=True)
    require(not (base / "partition").exists())
    require(number(base / "queue/logical_block_size") == 512)
    children = {}
    for entry in base.glob("*/partition"):
        i = number(entry)
        require(i not in children)
        node = entry.parent
        children[i] = ("/dev/" + node.name, number(node / "start"), number(node / "size"))
    check(json.load(sys.stdin)["partitiontable"], str(disk), number(base / "size"), children)
    print("GPT-KERNEL-MATCH")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        sys.exit("GPT-KERNEL-STOP")
