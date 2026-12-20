FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    linux-image-amd64 initramfs-tools systemd-sysv udev iproute2 diffutils nftables kmod && \
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin azazel-os-hold && \
    update-initramfs -u -k all && test -f /boot/initrd.img-*
# Extract the distribution socket only. Do not install sshd or generate keys.
RUN apt-get download openssh-server && dpkg-deb -x openssh-server_*.deb /tmp/ssh && \
    cp /tmp/ssh/usr/lib/systemd/system/ssh.socket /etc/systemd/system/ssh.socket && \
    test -f /usr/lib/systemd/system/systemd-networkd.service
COPY guard-*.service /etc/systemd/system/
COPY probe.sh /opt/probe.sh
