"""C prime review gates. No mutation, credential or activation capability."""
import hashlib

from azazel_nexus.edge_issuer import decode_floor
from azazel_r3_backup_review import require
from recovery_points import review_points

OLD = "sha256:adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b"
NEW = "sha256:4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6"
IMAGE = "01bc152bf62e09e2c7176a6ca438de17bd4f7b5e81d16fd87cbb62de659de6da"
WEB = "/etc/azazel/decoy/edge-redirect-policy.yaml"
EMBEDDED = "/opt/azazel/edge-core/config/redirect_policy.yaml"
GUARDS = {"os_static", "hold_or_verified_web", "protected_bridge", "wan_isolated",
          "console", "no_ssh_redirect", "no_external_writer", "audit_prefix"}


def review_boundary(evidence, readers, expected_units, web_bytes):
    """Consume independently collected records, never infer truth from absent units."""
    require(type(evidence) is dict and set(evidence) == GUARDS
            and all(v is True for v in evidence.values()), "containment")
    require(type(web_bytes) is bytes and hashlib.sha256(web_bytes).hexdigest() ==
            "bb5e36803633f6d5690d0d2e650c0bdf3ce48a5ba55205b811909cf591759781"
            and type(readers) is dict
            and expected_units and set(readers) == set(expected_units)
            and set(readers) <= {"azazel-edge-core.service", "azazel-edge-gateway.service"},
            "unknown or external enforcer")
    for path, content, digest in readers.values():
        require(path in (WEB, EMBEDDED) and content == web_bytes
                and digest == IMAGE, "unreviewed running image or policy")


def before_restore(first, current, *, prefix_verified, containment):
    """Only an offline R staging decision. No authorization to start old services."""
    require(prefix_verified is True and containment is True, "recovery hold")
    a, b = decode_floor(first), decode_floor(current)
    require(a == b and (a.version, a.package_digest) == ("0.2.3", OLD),
            "forward repair only")


def review_recovery(floors, points, **kwargs):
    """Post-recovery evidence only. Never use a future checkpoint to authorize restore."""
    require(len(floors) == 3, "floor checkpoints")
    baseline = decode_floor(floors[0])
    require((baseline.version, baseline.package_digest) == ("0.2.3", OLD)
            and all(decode_floor(raw) == baseline for raw in floors), "floor changed")
    return review_points(points, **kwargs)
