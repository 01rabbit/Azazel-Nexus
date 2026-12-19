"""Atomic mirrored OS guard for one-table loss. Review only."""

import hashlib

from tools.os_guard_controller import Nft, Unsafe


PRIMARY = "inet azazel_management_boundary"
SECONDARY = "inet azazel_management_mirror"


def mirrored(batch):
    # Called only with internal Guard transactions. Never mirror arbitrary input.
    if PRIMARY not in batch or SECONDARY in batch or not batch.endswith("\n"):
        raise Unsafe("invalid guard transaction")
    return batch + batch.replace(PRIMARY, SECONDARY)


class MirroredNft(Nft):
    def commit(self, batch):
        super().commit(mirrored(batch))

    def fingerprint(self):
        digest = hashlib.sha256()
        for table in (PRIMARY, SECONDARY):
            policy = self._run(["-n", "-s", "-t", "list", "table", *table.split()])
            if not policy:
                raise Unsafe("missing guard")
            digest.update(len(policy).to_bytes(8, "big"))
            digest.update(policy)
        return digest.hexdigest()


def start_from_hold(*, wan, management, epoch, ledger, uid, authority, hold_hash, web_hash):
    """OS-only entry point after both boot guards have been verified."""
    from tools.os_edge_verifier import EdgeReader
    from tools.os_guard_controller import Guard

    reader = EdgeReader(ledger, uid, authority)
    guard = Guard(wan, management, epoch, reader, backend=MirroredNft())
    guard.deploy(hold_hash=hold_hash, web_hash=web_hash, previous_hash=hold_hash)
    guard.reconcile()
    return guard
