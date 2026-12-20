FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    linux-image-amd64 initramfs-tools systemd-sysv udev iproute2 diffutils nftables kmod && \
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin azazel-os-hold && \
    update-initramfs -u -k all && test -f /boot/initrd.img-*
# Disposable guest only. Never export signing keys or use a host SSH agent.
RUN DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server openssh-client && \
    systemctl disable ssh.service && useradd -m -s /bin/sh guestcheck && \
    test -f /usr/lib/systemd/system/ssh.socket && test -f /usr/lib/systemd/system/systemd-networkd.service
COPY ssh-test.sh /opt/ssh-test.sh
COPY guard-*.service /etc/systemd/system/
COPY probe.sh /opt/probe.sh
