"""Private planning arithmetic only. No device access or approval."""
from capacity import STATE, ADDED, positive, check


def budget(*, usable, reserve, closed, post_sets, scratch_on_mac=False,
           raw=None, boot_copy=None):
    """Return signed remaining bytes. Negative means stop. Pre-capture totals."""
    for n in (usable, reserve, closed):
        positive(n)
    check(type(post_sets) is int and 0 <= post_sets <= 2)
    check(type(scratch_on_mac) is bool)
    retained = closed + STATE + ADDED * post_sets
    extra = 0
    if scratch_on_mac:
        positive(raw)
        positive(boot_copy)
        check(boot_copy >= raw)
        extra = retained + raw + boot_copy
    else:
        check(raw is None and boot_copy is None)
    return usable - reserve - retained - extra
